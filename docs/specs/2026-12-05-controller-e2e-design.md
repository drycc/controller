# Controller Component E2E Design

**Date:** 2026-12-05
**Status:** Implemented

## 1. Purpose

Add a Controller-owned end-to-end suite that runs the real Controller image and chart
against a real Kubernetes API server (kind), real PostgreSQL and Valkey, and the external
resources Controller provisions. It verifies the contracts that unit tests cannot:
Kubernetes API acceptance, admission webhook behavior, chart/RBAC wiring, the Celery deploy
pipeline, and cross-component artifacts such as Gateway API objects and CSI-backed volumes.

It intentionally does not test the full Drycc user journey through the CLI. That is a
different suite with different owners, triggers, and cost.

## 2. Why this suite exists

`api/tests` and `scheduler/tests` already exercise the API, model methods, scheduler payloads,
and state transitions with a full in-process Kubernetes mock (`scheduler.mock.MockSchedulerClient`).
That coverage is broad and should not be duplicated.

The remaining risk is drift:

- The mock can accept a payload that a real API server rejects (schema, CRD version,
  admission, resource quotas, immutable fields).
- The chart can render a Deployment/RBAC/webhook that never becomes healthy in a real cluster.
- The `mutate` webhook uses `failurePolicy: Fail`; a broken install can block scale and
  Job status updates cluster-wide.
- Controller produces artifacts consumed by other repos (storage CSI, Gateway API,
  cert-manager). Unit tests cannot prove those consumers can use the artifacts.
- Celery, cronjobs, migrations, outbox delivery, and archive/unarchive only exist as real
  runtime paths in a deployed Controller.

The uncommitted `_tests/` artifact test illustrates the gap: it renders PV/PVC templates
offline and never runs `Volume._save_pv/_save_pvc`, so it does not exercise Controller's real
provisioning path.

## 3. Goals

- One command (`make test-e2e`) installs Controller into a disposable kind cluster and runs
  the scenarios below.
- A PR-sized smoke subset finishes quickly enough to gate Controller changes.
- Every assertion is made through a real boundary: HTTP API, real Kubernetes API, real
  admission webhook, real Celery worker, or a real consumer (CSI driver, Gateway API).
- Failures leave enough diagnostics to debug without reproducing locally.
- The suite is self-contained in this repository and does not require a full Drycc install.

## 4. Non-goals

- Replacing or duplicating unit tests for validation, error envelopes, model logic, or
  scheduler payload fields.
- The CLI user journey, `git push` builds, builder/imagebuilder, registry, sample language
  stacks, or application access through a real data plane.
- Production HA, scale, performance, broad release-upgrade matrices, or disaster-recovery
  testing. The focused fixed-name migration Job upgrade regression remains in scope.
- Proving storage's CSI driver itself. Storage owns that; this suite only proves
  Controller-produced volume artifacts can be consumed.
- Installing the full `drycc/workflow` umbrella chart or using `drycc-up` on a multi-node
  cluster.
- Envoy/cert-manager data-plane correctness in the MVP. Object acceptance is in scope;
  certificate issuance and live routing are later.

## 5. Anti-goals

- A suite that mocks Kubernetes.
- Offline template rendering presented as end-to-end coverage.
- A slow, flaky suite on every Controller PR.
- Re-asserting fields that unit tests already pin.
- Coupling Controller's PR pipeline to unrelated component releases.

## 6. Constraints

- Runtime stack: the Controller chart installs `api`, `celery` (three queues), `metric`,
  `mutate`, an upgrade Job, and cronjobs. It expects PostgreSQL, Valkey, and a Kubernetes
  API server.
- The API Deployment and upgrade Job use a `python-dev:latest` init container to wait for
  dependencies, so that image must be available in the kind node.
- `Deployment.create/update` waits for rollout readiness; test workloads must actually
  become Ready.
- Application creation needs a Namespace, a ResourceQuota (`drycc-app`) and a NetworkPolicy.
  The first deploy creates a Gateway and HTTPRoute, so Gateway API CRDs are required even
  before networking scenarios.
- TLS/Domain refresh creates cert-manager `Issuer`/`Certificate` objects, so cert-manager
  CRDs are required for networking scenarios.
- The `mutate` webhook is installed with `failurePolicy: Fail` and intercepts
  `deployments/scale` and `jobs/status` for objects labelled `heritage: drycc`.
- `POST /v2/apps/{id}/build/` is the public Build endpoint (`BuildViewSet`); its
  `perform_create` creates the Release and dispatches the Celery pipeline when autodeploy is
  enabled. The build hook is a separate component contract and needs Passport OAuth; the
  public endpoint does not.
- Manager and Quickwit are optional, but `ManagerAPI` is constructed at import time and
  eagerly fetches a Passport client-credentials token when `WORKFLOW_MANAGER_URL` is set.
  Any profile that enables the Manager must have a Passport token stub ready before the API
  starts.
- Token authentication (`Token <key>`) does not require Passport. Manager and Quickwit calls
  are optional and must be unset or stubbed.
- The suite runs on the same Woodpecker exec pool as storage's `csi-e2e.sh`. That pool
  provides podman, kind, kubectl, helm, and `/dev/fuse`; controller adds its own pipeline
  file but does not provision runners.
- Follow the existing functional-test conventions: `_tests/`, bash orchestration, podman,
  kind, and the storage `csi-e2e.sh` patterns for image loading, cleanup, and diagnostics.

## 7. Approaches considered

| Approach | What it covers | Trade-offs | Decision |
|---|---|---|---|
| **A. Controller component E2E** | Real K8s API, admission, chart wiring, Celery, cross-component artifacts | Medium cost; owned by Controller; can gate PRs | **Chosen** |
| B. Full workflow + CLI E2E | User journey, CLI contract, builder/registry/router | Slow, flaky, cross-repo ownership; needs a real cluster | Separate suite, not this repo |
| C. Artifact/contract only | Offline-rendered templates consumed by storage CSI | Cheap but bypasses Controller's real path; narrow | Fold into A's volume scenario, or leave in storage |

A is chosen because Controller is the producer of Kubernetes objects and the entry point for
every user action, and because the existing mock already covers logic. B is valuable but is a
release-train concern, not a Controller PR gate. C is not an end-to-end test of Controller.

## 8. Design

### 8.1 Topology

- One kind cluster per run, named `drycc-controller-e2e-<suffix>`; `E2E_REUSE=1` keeps a
  fixed cluster for development.
- Controller and test dependencies run in the `drycc` namespace.
- App workloads run in their own namespaces, exactly as in production.
- Images are built from the current tree, saved with podman, and loaded into kind; every
  external image the chart references is preloaded so the kind node needs no registry access.
- Cluster-scoped fixtures: Gateway API CRDs in the core profile; cert-manager CRDs (and
  Envoy, if used) in the extended profile.

### 8.2 Test harness layout

```text
_tests/
  controller-e2e.sh     # orchestrator: cluster, fixtures, chart, scenarios, cleanup
  e2e_lib.sh            # logging, wait helpers, kind/image helpers, diagnostics
  e2e_client.py         # REST client + Kubernetes assertions, Python stdlib only
  deps.yaml             # PostgreSQL and Valkey fixtures
  sample-app/           # tiny HTTP server image used as the deployed workload
  README.md             # how to run, environment variables, failure artifacts
```

`controller-e2e.sh` orchestrates install, fixtures, and scenario order, mirroring storage's
`csi-e2e.sh`. API-heavy assertions live as subcommands in `e2e_client.py` so JSON handling
stays in one place. The client talks to the API with `urllib` and to Kubernetes with
`kubectl -o json` through subprocess.

### 8.3 Install profile

The Controller chart runs in "external dependencies" mode rather than through the umbrella
chart:

- PostgreSQL: a single-instance fixture in `deps.yaml`; set `databaseUrl`.
- Valkey: a single-instance fixture in `deps.yaml`; set `valkeyUrl`. Set
  `databaseReplicaUrl` to the same PostgreSQL so the chart's init containers receive a
  complete argument list; read/write routing is not enabled in this profile.
- Disable unrelated chart toggles: `database.enabled=false`, `valkey.enabled=false`,
  `passport.enabled=false`, `victoriametrics.enabled=false`, `registry.enabled=false`,
  `quickwit` URLs unset, `workflowManagerUrl` unset.
- `imagePullPolicy=IfNotPresent` and `imageTag` unique per run so reloaded images actually
  roll.
- Gateway API standard-channel CRDs are installed in the core profile because the first
  deploy creates a Gateway and HTTPRoute.
- cert-manager CRDs are installed in the networking profile; the full cert-manager
  controller is optional.
- Envoy Gateway is optional and belongs to an extended networking profile, not the PR gate.
- **Profile composition:** each profile is its own disposable cluster and install. The core
  profile installs only what the core scenarios need. The extended profile installs the
  superset used by its scenarios (cert-manager and Gateway API CRDs, Envoy if used, storage's
  CSI chart, and a combined Passport/Manager stub). Do not run extended scenarios against a
  core install by mutating install-time values at runtime.
- **Split install and upgrade/rollback migration lifecycle:** install keeps the Job as a
  regular release resource because `helm install --wait` waits for regular resources before
  running post-install hooks, while Controller readiness requires these migrations. Upgrade
  and rollback render the fixed-name Job as a pre-upgrade/pre-rollback hook with
  `before-hook-creation` and `hook-succeeded`. Helm completes the migration Job before
  updating regular resources, changed image tags and values do not patch its immutable Pod
  template, and successful hook Jobs are removed. A post-upgrade/post-rollback hook instead
  deadlocks under `--wait` when the target image has a pending migration: regular Pods cannot
  become Ready before the hook that would apply it. Rollback migration Jobs apply migrations
  known to the target release; they do not reverse migrations absent from that release, so
  schema compatibility remains a release requirement.

  The `upgrade-job` scenario covers migration from the released fixed-name non-hook Job and
  generates a target-only, reversible no-op migration in a disposable image. It proves the
  migration is pending before upgrade and applied with ready Pods afterward, checks
  `loaddata` and cleanup, then resets the harmless applied marker and covers the same ordering
  through a real rollback to an upgrade revision. `E2E_INITIAL_CHART` can point to an actual
  released chart for a focused run.

Production settings remain in use (`DJANGO_SETTINGS_MODULE=api.settings.production`); the
suite does not use `api.settings.testing`.

### 8.4 Authentication seed

After the API Deployment is Ready:

1. Run a one-shot `python manage.py shell -c ...` inside the API Pod to get or create the
   user, one Workspace per scenario, the corresponding WorkspaceMembers, and a Token. The
   seed helper takes the workspace name so scenarios stay independent and the App limit test
   is isolated.
2. Pass the Token to `e2e_client.py` through an environment variable.
3. All subsequent operations, including Build creation, go through the public REST API with
   `Token <key>`.

This deliberately avoids Passport in the core profile. It still exercises the real token
authentication, permission, archived-App, and Manager-disabled paths. Passport is not on the
request path for token-authenticated API calls; the extended usage profile adds a stub only
because `ManagerAPI` needs a client-credentials token.

### 8.5 Scenario matrix

**Core profile (PR gate)**

1. `install`
   - Create kind, load images, install CRDs, dependencies, and the Controller chart.
   - Let Helm wait for the regular install-time migration Job and Controller Deployments;
     assert Job completion, its lack of a hook annotation, and the seeded limit data.
   - Assert `/healthz`, `/readiness`, the `MutatingWebhookConfiguration` with a non-empty
     CA bundle, `failurePolicy: Ignore`, `sideEffects: NoneOnDryRun`, the cronjobs
     (including the quarter job and its `sync_app_replicas` container), and the
     ServiceAccount/RBAC bindings.
2. `auth`
   - Seed identity, then assert authenticated and unauthenticated behavior.
3. `app-lifecycle`
   - Create an App: Namespace, `drycc-app` ResourceQuota, NetworkPolicy.
   - Read/update it, then delete it and assert the Namespace is gone.
4. `deploy-scale`
   - Create a Build through `POST /v2/apps/{id}/build/` with a preloaded sample image and a
     `web` procfile; this creates a Release and dispatches the pipeline.
   - Wait for the Celery pipeline to finish and assert the Deployment, Service, env Secret,
     Gateway, HTTPRoute, and Ready Pod.
   - Change config through `POST /v2/apps/{id}/config/` and assert a new Release and rollout.
   - Scale through the API and assert replicas; enable autoscale through AppSettings and
     assert the HPA.
5. `admission`
   - `kubectl scale` the app Deployment and assert the webhook writes the new replica count
     back to `App.structure` through the API.
   - Create/complete a labelled Job and assert the webhook updates `App.structure` for the
     Job's `type` label.
   - Run a server-side dry-run scale and assert `App.structure` is not written.
6. `archive`
   - Archive: workloads scale to zero and HPAs are disabled.
   - Assert every archived-App API request is rejected except unarchive.
   - Unarchive and assert workloads are restored.
7. `resource-quota`
   - Set `DRYCC_WORKSPACE_MAX_APPS=2` for the suite and give this scenario its own Workspace.
   - Assert the third App is rejected with `409`, and `GET /v2/apps/{id}/quota/` returns the
     managed quota.
8. `upgrade-job`
   - Start with a completed fixed-name non-hook Job from the released chart behavior.
   - Build a target-only image with a generated reversible no-op migration; do not commit a
     dummy product migration. Assert its `django_migrations` row is absent before upgrade.
   - Change the image and an environment value, then require `helm upgrade --wait` to apply
     the migration and reach Ready without manually deleting the old Job. Post-upgrade hooks
     fail this scenario by waiting for migration-dependent regular Pods first.
   - Modify a seeded limit row before upgrading and require the hook's `loaddata` command to
     restore it. Assert successful hook Job cleanup independently of the migration assertion.
   - Upgrade back to the base image, delete only the fixture's applied marker, and roll back
     with `--wait` to the target upgrade revision. Its stored pre-rollback hook must apply the
     pending migration before target Pods become Ready and then clean up the Job. The no-op
     fixture is schema-compatible in both directions; arbitrary schema reversal is not claimed.

**Extended profile (main/tag/nightly)**

9. `networking`
   - Install Gateway API and cert-manager CRDs (and optionally Envoy Gateway).
   - Add a Domain, enable TLS/certs, and assert Gateway listeners, ListenerSets,
     HTTPRoute rules, Issuer, and Certificate objects.
10. `volumes-nfs`
   - Create an NFS volume through the API, assert PV/PVC, mount it to the App, and assert
     the Pod mounts it (using a local NFS fixture).
11. `volumes-oss`
    - Install storage's chart with the CSI driver (`mountpoint` and `geesefs` matrix at
      release time), create a bucket, and create an OSS volume through the API.
    - Assert PV/PVC/Secret, mount it to the App, and verify read/write and remount behavior.
    - Assert credentials are absent from logs, the PV spec, and the mount Pod command.
    - This replaces the uncommitted `controller-oss-e2e.sh`; the assertions survive, the
      offline renderer does not.
12. `usage-outbox`
    - Deploy a combined Passport/Manager stub before the API starts: it serves
      `/oauth/token/` (client credentials) and `/usage/`.
    - Set `passportUrl`, `passportKey`, `passportSecret`, `passportScopes`, and
      `workflowManagerUrl`; the API's eager `ManagerAPI` construction must succeed.
    - Create an App and assert the outbox row is delivered by Celery with the expected
      payload.
    - Run `upload_pending_usage` twice and assert idempotent delivery.
13. `reconcile`
    - Configure autoscale, delete the managed HPA, run `load_db_state_to_k8s`, and assert
      the HPA is repaired.
    - Delete a managed Deployment/Route, run `load_db_state_to_k8s`, and assert it is
      recreated.
    - Archive an App, run the same command, and assert its workloads are not recreated.
14. `sync-replicas`
    - Change `Deployment.spec.replicas` without the scale subresource, run
      `sync_app_replicas`, and assert `App.structure` mirrors the new value.
    - Suspend the quarter CronJob for the scenario so the command, not the schedule,
      is what changes state.

### 8.6 Assertion rules

- Assert public API responses and real Kubernetes objects, never internal Python state.
- Use condition-based waits with bounded timeouts; no fixed sleeps.
- Isolate each scenario in its own App/Namespace and clean up after it.
- Prefer capability endpoints (`/healthz`, `/readiness`, quota, pods, events) over reading
  Controller logs for pass/fail.
- Treat warnings and non-fatal health checks as assertions only when the contract requires
  them; do not turn best-effort log delivery into a gate.

### 8.7 Diagnostics and cleanup

- `E2E_KEEP=1` preserves the cluster and artifacts for debugging.
- On failure, dump: Pods and events, Controller and Celery logs, the webhook configuration,
  Gateway/Route/TLS objects, PV/PVC/Secrets, and `kubectl get all -A`.
- Cleanup deletes the `MutatingWebhookConfiguration` before deleting namespaces, because
  `failurePolicy: Fail` can otherwise wedge namespace deletion when the mutate Pod is gone.
- Unique kind names and image tags allow concurrent runs and avoid podman tag collisions.
- Reuse storage's bounded retry for `kind load image-archive`, which is known to race.

### 8.8 CI and local entry points

- Runner capability: confirmed to reuse the Woodpecker exec pool that runs storage's
  `csi-e2e.sh` (`type: exec`, `platform: linux/amd64`), which provides podman, kind,
  kubectl, helm, and `/dev/fuse`. Setup still asserts each tool and capability; volume
  scenarios fail with a clear message rather than silently skipping when `/dev/fuse` is
  unavailable.
- `.woodpecker/e2e-linux.yml`:
  - `e2e-smoke` on `pull_request`, `push`, `tag`, `cron`.
  - `e2e-extended` on `push`, `tag`, `cron`, with the volume backend matrix at release time.
  - `depends_on: test-linux`. Because no pipeline currently runs on `pull_request`, add
    `pull_request` to `test-linux` so the PR gate has its unit-test prerequisite, or remove
    the dependency for PRs. Adding `pull_request` to `test-linux` is the preferred change:
    unit and style checks should also gate PRs.
- `Makefile`:
  - Add `test-e2e` (core) and `test-e2e-extended` (extended).
  - Remove `test-functional` from the `test` target so `make test` stays style + unit only;
    make `test-functional` delegate to `test-e2e` when invoked explicitly, or delete it.
  - Remove the stale `test-integration` pointer to the removed `drycc/workflow-e2e`
    repository.
- Local development uses the same script with `E2E_REUSE=1` and optionally
  `E2E_KEEP=1`. Changed image tags and values use `helm upgrade`; the migration Job's
  upgrade/rollback hook deletion policies handle recreation and successful cleanup (see 8.3).
- The suite uses the project `make podman-build` image path and does not install Django on
  the runner.

### 8.9 Fate of the uncommitted `_tests/` files

- Do not commit them as-is. `controller-oss-e2e.sh` sources a `csi-e2e.sh` that does not
  exist in this repository, and storage's CI still references files that were removed from
  storage.
- `render-controller-volume.py` is superseded by the API-driven OSS scenario and should be
  deleted after that scenario lands.
- Keep the valuable assertions from `controller-oss-e2e.sh`: read/write, remount after
  workload restart, and credential non-leakage. Move them into `volumes-oss`.
- If a template-only check is still wanted, keep it in the consumer repository (storage),
  where the CSI driver and its fixtures already live.

## 9. Decisions made in this design

These are my calls, open to correction:

- Drive the suite through the REST API plus real `kubectl`, not the Django test client.
- Use `POST /v2/apps/{id}/build/` for the deploy path; `manage.py shell` seeds identity and
  Workspaces only.
- Bash orchestration plus a stdlib-only Python client; no pytest dependency.
- External-dependency chart mode (`databaseUrl`/`valkeyUrl`) instead of umbrella subcharts.
- One disposable cluster and install per profile; core does not install extended fixtures.
- Seed identity with `manage.py shell`; no Passport, Manager, or Quickwit in the core
  profile. The extended usage profile uses a combined Passport/Manager stub.
- One Workspace per scenario, so scenarios are independent and the App-limit test is
  isolated.
- Gateway API CRDs in the core profile; cert-manager, Envoy, and storage CSI in the extended
  profile.
- OSS/CSI volume coverage in the extended profile, parameterized by backend.
- PR gate is the core profile; add `pull_request` to `test-linux` and run `e2e-smoke` on
  PRs. `make test` stays style + unit.
- The extended profile runs on main, tags, and nightly.
- CI runs on the same exec pool as storage's e2e; controller does not provision runners.

## 10. Left to the builder

- Pin exact versions for kind, Gateway API CRDs, cert-manager, PostgreSQL, Valkey, and
  storage's chart, and assert the installed CRD/API versions at setup.
- Choose the sample app image contents and port behavior.
- Decide runner resource limits and timeouts, and whether smoke runs in parallel with
  `test-linux`.
- Decide artifact retention and whether the exec runner can upload them.
- Implement the combined Passport/Manager stub for the extended usage profile.

## 11. Risks

- **Webhook wedge:** `failurePolicy: Fail` plus a missing mutate Pod can block scale and
  Job status updates, including cleanup. Mitigation: delete the webhook configuration first
  in cleanup, and fail loudly if the mutate Deployment is not Ready during install.
- **Image drift:** the chart references images outside the Controller build. Mitigation:
  preload an explicit list and assert each is present; revisit when chart images change.
- **Kind flakiness:** image loading and node readiness are the common failure points.
  Mitigation: bounded retries and condition waits, as storage does.
- **Runner capability:** the suite shares storage's exec pool, so kind, podman, helm, and
  `/dev/fuse` are expected to be present. Core scenarios do not need `/dev/fuse`; volume
  scenarios must fail with a clear message if it is unavailable.
- **Networking dependency weight:** Envoy Gateway and cert-manager can dominate runtime.
  Mitigation: keep data-plane components out of the PR gate.
- **Pipeline timing:** Celery deploy is asynchronous. Mitigation: wait on Release state and
  Kubernetes conditions, not on API request completion alone.
- **Security of seeded credentials:** the seed exists only inside a disposable cluster.
  Mitigation: unset Manager/Passport, never reuse the cluster, and keep the token in the
  test process only.

## 12. Rollout

1. Harness, install, auth, app lifecycle, deploy/scale, admission, and archive; wire the PR
   smoke job.
2. Networking, resource quota, and the reconcile cronjob scenario.
3. NFS and OSS/CSI volumes; remove the superseded uncommitted artifacts.
4. Usage outbox and the remaining extended scenarios.