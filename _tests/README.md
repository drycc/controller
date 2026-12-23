# Controller E2E tests

End-to-end coverage for the Controller chart and image against a real Kubernetes
API server (kind), PostgreSQL, Valkey, and the resources Controller provisions.
The design lives in `docs/specs/2026-12-05-controller-e2e-design.md`.

## Usage

```bash
# List scenarios
_tests/controller-e2e.sh --list

# Run the core profile
PROFILE=core _tests/controller-e2e.sh

# Run one scenario
_tests/controller-e2e.sh --only install

# Run the legacy non-hook Job to hook Job upgrade scenario
_tests/controller-e2e.sh --only upgrade-job

# Development: reuse a fixed kind cluster
E2E_REUSE=1 _tests/controller-e2e.sh --only deploy-scale

# Keep the cluster and artifacts after a failure
E2E_KEEP=1 _tests/controller-e2e.sh --only install
```

Smoke check for the harness itself:

```bash
_tests/controller-e2e.sh --list | grep -qx install
```

## Profiles

- `core` (default): install, auth, app lifecycle, deploy/scale, admission,
  archive, resource quota, and the legacy upgrade Job migration. This is the PR gate.
- `extended`: adds Addon contract lifecycle, networking, issuer-mode networking,
  NFS and OSS/CSI volumes, usage outbox, reconciliation, replica synchronization,
  and orphan Namespace cleanup. Runs on main, tags, and nightly.

## Make targets

```bash
make test              # style + unit only
make test-e2e-harness  # shell-only diagnostics regression
make test-e2e          # harness + core profile
make test-e2e-extended # harness + extended profile
```

The harness regression uses command doubles and needs neither kind nor a Kubernetes
cluster. Both cluster profiles run it before creating or using a cluster.

CI runs `e2e-smoke` (core) on pull requests, pushes, tags, and cron, and
`e2e-extended` on pushes, tags, and cron. Both reuse the same Woodpecker exec
pool as storage's `csi-e2e.sh`; the pool must provide podman, kind, kubectl,
helm, and `/dev/fuse`. The script installs kind if it is missing.

### Runner requirements

Nested kind is CPU and disk-I/O sensitive. Do not run the e2e pipeline on the
same agent as `build-linux`/`chart`.

- Minimum: 4 vCPU, 8 GiB RAM, 20 GiB free SSD.
- Recommended for extended: 8 vCPU, 16 GiB RAM.
- A dedicated e2e agent (its own Woodpecker label) is preferable to sharing
  with image builds.
- The script logs `cpus=` and `mem_kb=` before creating kind; attach that line
  to resource-related failures.

## Scenarios

Core: `install`, `auth`, `app-lifecycle`, `deploy-scale`, `admission`,
`archive`, `resource-quota`, `upgrade-job`.

Extended: `addons`, `networking`, `networking-selfsigned`, `networking-external`,
`volumes-nfs`, `volumes-oss`, `usage-outbox`, `reconcile`, `sync-replicas`,
`namespace-cleanup`.

The `addons` scenario installs the shared API chart's AddonClass CRD and a local
Generic CRD/AddonClass whose explicit plural is `generics`, not `generic`. It exercises
REST creation and idempotent upsert, XR identity, complete parameter replacement,
plan defaults and overrides, connection status and Secret decoding, App deletion
protection, deletion, and deletion when the XR is already absent. The fixture needs
no runtime provider or cloud service. Set `E2E_ADDON_API_CHART` when the shared API
chart is not checked out at `../api/charts/api` relative to this repository. The extended
Woodpecker step uses `_tests/with-addon-api.sh` to clone the pinned API commit from the
checked-in git bundle into a temporary checkout and pass its chart through
`E2E_ADDON_API_CHART`; it does not use a pre-existing sibling checkout.

Regenerate the pinned bundle whenever the Addon API source advances. Run these
commands from the Controller repository root with the intended API commit checked
out at `../api`:

```bash
api_commit=$(git -C ../api rev-parse HEAD)
api_short=$(git -C ../api rev-parse --short=8 HEAD)
api_bundle="$PWD/_tests/fixtures/addon-api-${api_short}.bundle"
git -C ../api bundle create "$api_bundle" refs/heads/feat/addon-platform
git bundle list-heads "$api_bundle"
git bundle verify "$api_bundle"
test "$(git bundle list-heads "$api_bundle" refs/heads/feat/addon-platform \
  | awk '{print $1}')" = "$api_commit"
```

Set both defaults in `_tests/with-addon-api.sh`, the expected bundle path and
commit in `_tests/e2e-harness-test.sh`, and the environment table below to the
same commit. Remove the superseded bundle and advance Workflow and provider-helm
API source pins in the same delivery. Confirm clean default provisioning and
pin agreement with:

```bash
export api_commit
env -u E2E_ADDON_API_REPOSITORY -u E2E_ADDON_API_COMMIT -u E2E_ADDON_API_CHART \
  _tests/with-addon-api.sh bash -c \
  'test "$(git -C "${E2E_ADDON_API_CHART%/charts/api}" rev-parse HEAD)" = "$api_commit"'
make test-e2e-harness
```

The issuer-mode scenarios upgrade the chart with `E2E_ISSUER_MODE=selfSigned`
and `E2E_ISSUER_MODE=external` respectively. They assert the per-app Issuer and
automatic Certificate objects without requiring certificate issuance.

The `upgrade-job` scenario upgrades an existing fixed-name non-hook Job to the
current pre-upgrade hook Job. It builds a disposable target image containing a generated,
reversible no-op Django migration after the latest real migration; no test migration is
added to the product source. The scenario requires the migration to be pending before
`helm upgrade --wait`, applied and Ready afterward, and the successful hook Job to be
removed. Restoring a deliberately modified limit row also proves `loaddata` completed.

For rollback coverage, the scenario upgrades back to the base image, resets only the no-op
migration's applied marker, and runs `helm rollback --wait` to the target upgrade revision.
Its stored pre-rollback hook must apply the pending migration before target Pods become
Ready. The fixture changes no schema, so both directions are compatible; this does not imply
that an old image can reverse arbitrary newer schema migrations.

Set `E2E_INITIAL_CHART` to a released chart directory to start from its actual install
behavior; without it, the scenario creates the legacy non-hook state from the current chart.
`E2E_UPGRADE_CHART` overrides the upgrade target for regression testing.

The `install` scenario verifies that the regular install-time Job completes and loads the
initial limit data. It must not become a post-install hook: `helm install --wait` waits for
regular resources before that hook, while Controller readiness requires its migrations.
The scenario also verifies that only the daily publisher's Python process clears
`DRYCC_DATABASE_ROUTERS`; other CronJob containers do not clear it.
The `reconcile` scenario checks existing-replica preservation before creating an HPA,
then verifies Deployment, HTTPRoute and HPA recovery, unmanaged autoscaling/v2 behavior
and custom/archive metadata, unchanged App `updated`, and archived-App protection. It also
runs archive and daily reconcile concurrently with a missing Deployment and with a
desired-but-missing HPA, asserting that no positive unannotated Deployment or enabled
unannotated HPA survives in the archived namespace. These checks use the standard kind
environment and need no additional variables.

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `PROFILE` | `core` | `core` or `extended` |
| `E2E_ONLY` | unset | Run one scenario |
| `E2E_REUSE` | `0` | Reuse a fixed kind cluster |
| `E2E_KEEP` | `0` | Keep the cluster and artifacts |
| `E2E_INITIAL_CHART` | current chart | Initial chart, such as a released non-hook Job chart |
| `E2E_UPGRADE_CHART` | current chart | Target chart for the `upgrade-job` scenario |
| `E2E_ADDON_API_CHART` | `../api/charts/api` | Shared Addon API chart used by the `addons` scenario |
| `E2E_ADDON_API_REPOSITORY` | `_tests/fixtures/addon-api-52d33170.bundle` | API git bundle cloned by `_tests/with-addon-api.sh` |
| `E2E_ADDON_API_COMMIT` | `52d33170e2cea6b1454dc7b08af7c13aa37ba496` | Exact detached API commit required by `_tests/with-addon-api.sh` |
| `E2E_HELM_TIMEOUT` | `600s` | Helm install/upgrade/rollback wait timeout |
| `E2E_ISSUER_MODE` | `acme` | Per-app issuer mode for issuer-mode scenarios |
| `DEV_REGISTRY` | set by Woodpecker secret (no default) | Registry for the built image |
| `CODENAME` | set by Woodpecker secret (no default) | Base image codename |
| `VERSION` | `git-<short SHA>` | Image tag |
| `BACKEND` | `mountpoint` | OSS CSI backend (`mountpoint` or `geesefs`) |
| `E2E_STORAGE_ACCESS_KEY` | `e2e-access-key` | Storage fixture credentials |
| `E2E_STORAGE_SECRET_KEY` | generated test value | Storage fixture credentials |
| `STORAGE_REF` | `main` | drycc/storage git ref used for the CSI chart |
| `STORAGE_IMAGE_TAG` | `canary` | drycc/storage image tag |
| `GATEWAY_API_VERSION` | `v1.7.0` | Gateway API CRD release |
| `CERT_MANAGER_VERSION` | `v1.21.3` | cert-manager CRD release |
| `CLUSTER` | generated | kind cluster name |
| `KUBECONFIG` | generated | kind kubeconfig path |

## Known limitations

- The suite uses the Controller's production settings but installs PostgreSQL,
  Valkey, Gateway API/cert-manager CRDs, and a lightweight Quickwit stub in the
  cluster. It does not install Envoy Gateway, so Gateway/Route objects are
  asserted for API acceptance, not live traffic.
- Certificate issuance is not required; the networking scenario asserts Issuer
  and Certificate objects.
- The usage profile installs a Passport/Manager stub. The storage CSI mount Pod
  carries keys in environment variables; the credential assertion covers the PV,
  logs, and the mount Pod command/args, which is Controller's boundary.
- App cascade deletion does not remove cluster-scoped volume PVs. The test
  cleanup removes PVs whose `claimRef` names the scenario App so reruns bind
  cleanly.

## Failure artifacts

On failure the script prints the `drycc` Pods, events, webhook configuration,
and the artifact directory. `E2E_KEEP=1` preserves everything for debugging.

The extended profile includes 18 scenarios, including both OSS backends on release tags.
