# Controller Component E2E Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Controller-owned kind-based E2E suite that installs the real Controller chart and image, drives it through the public REST API, and asserts real Kubernetes, admission, Celery, and cross-component behavior.

**Architecture:** A bash orchestrator (`_tests/controller-e2e.sh`) owns the kind cluster, dependency fixtures, chart install, scenario order, and diagnostics. A stdlib-only Python client (`_tests/e2e_client.py`) owns API calls, JSON assertions, Kubernetes reads, and waits. Each scenario is a Python function invoked by the shell, so a failure is attributable to one named scenario. The core profile is the PR gate; the extended profile adds networking, volumes, usage, and reconciliation.

**Tech Stack:** bash, Python stdlib (`urllib`, `json`, `subprocess`, `http.server`), kind, podman, kubectl, helm, PostgreSQL, Valkey, Gateway API, cert-manager, drycc/storage CSI.

**Spec:** `docs/specs/2026-12-05-controller-e2e-design.md`

## Global Constraints

- Use `DJANGO_SETTINGS_MODULE=api.settings.production`; do not use `api.settings.testing`.
- Real Kubernetes only; never mock the API server in this suite.
- One Workspace per scenario; delete each scenario's Apps before the next scenario.
- Core profile installs Gateway API CRDs; extended adds cert-manager, Envoy (optional), and storage CSI.
- Reuse the Woodpecker exec pool used by storage's `csi-e2e.sh`; do not provision runners.
- Unique kind cluster names and image tags per run; `E2E_REUSE=1` and `E2E_KEEP=1` are development aids.
- Delete the `MutatingWebhookConfiguration` before namespaces during cleanup.
- Keep the install-time migration Job as a regular resource so `helm install --wait` cannot
  deadlock on migration-dependent readiness. Render it as a pre-upgrade/pre-rollback hook
  with `before-hook-creation,hook-succeeded`; migrations finish before regular resource
  updates, and changed image tags and values require no manual Job deletion. Post hooks would
  deadlock whenever the target image has a pending migration. Rollback requires schema
  compatibility with the target release because its `migrate` command does not reverse
  migrations that are absent from that release.
- Use `POST /v2/apps/{id}/build/` for the deploy path.
- `make test` stays style + unit; E2E is `make test-e2e` / `make test-e2e-extended`.

## Review Focus

- `failurePolicy: Fail` webhook when the mutate Pod is gone during namespace deletion: cleanup must delete the webhook configuration first.
- Sample image entrypoint and port mismatch: the image must listen on `$PORT` and the Build must omit `procfile` so no extra args are appended.
- Celery-asynchronous scale/config/archive: wait on Release state and Kubernetes conditions, not on HTTP 202/204.
- `ManagerAPI` import-time Passport fetch: in the usage profile the stub must serve `/oauth/token/` before the API starts.
- Workspace-scoped App limit counts archived Apps: each scenario needs its own Workspace and must clean up Apps.

---

### Task 1: Harness skeleton, CLI, and diagnostics

**Files:**
- Create: `_tests/e2e_lib.sh`
- Create: `_tests/controller-e2e.sh`
- Create: `_tests/README.md`
- Modify: `Makefile` (`SHELL_SCRIPTS`)

**Interfaces:**
- Produces in `e2e_lib.sh`: `log`, `warn`, `fail`, `require_cmd`, `wait_for <timeout> <command...>`, `kind_load_retry <archive>`, `dump_diagnostics`, `cleanup`.
- Produces in `controller-e2e.sh`: env `PROFILE` (`core`|`extended`), `E2E_REUSE`, `E2E_KEEP`, `E2E_ONLY`; `--list` prints one scenario name per line; `main` dispatches `scenario_<name>`.
- Scenario names: `install`, `auth`, `app-lifecycle`, `deploy-scale`, `admission`, `archive`, `resource-quota`, `networking`, `volumes-nfs`, `volumes-oss`, `usage-outbox`, `reconcile`.

- [ ] **Step 1: Write the failing CLI test**

Add a shell check in `_tests/README.md` and run it:

```bash
_tests/controller-e2e.sh --list | grep -qx install
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --list`
Expected: `No such file or directory`.

- [ ] **Step 3: Implement the skeleton**

Create `e2e_lib.sh` with the interfaces above. `fail` prints diagnostics and exits 1. `cleanup` kills the port-forward, deletes the cluster unless `E2E_KEEP=1` or `E2E_REUSE=1`, and removes `E2E_TMP`. Create `controller-e2e.sh` with `set -Eeuo pipefail`, env defaults, an empty `scenario_<name>()` for every name, `--list`, and a `main` that runs only `E2E_ONLY` or all core scenarios (extended scenarios only when `PROFILE=extended`). Add `$(wildcard _tests/*.sh)` to `SHELL_SCRIPTS` in `Makefile`.

- [ ] **Step 4: Run to verify it passes**

Run: `bash -n _tests/*.sh && _tests/controller-e2e.sh --list | grep -qx install`
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_lib.sh _tests/controller-e2e.sh _tests/README.md Makefile
git commit -m "test(e2e): add controller e2e harness skeleton"
```

---

### Task 2: Cluster, dependency fixtures, and Controller install

**Files:**
- Create: `_tests/deps.yaml`
- Modify: `_tests/controller-e2e.sh`
- Modify: `_tests/e2e_lib.sh`

**Interfaces:**
- Produces: `setup_kind`, `build_and_load`, `install_deps`, `install_controller`, `scenario_install`.
- `deps.yaml` deploys `Deployment/postgres` + `Service/postgres` and `Deployment/valkey` + `Service/valkey` in `drycc`.
- `install_controller` calls `helm dependency build charts/controller` then `helm upgrade --install drycc-controller charts/controller` with the values in the spec.

- [ ] **Step 1: Write the failing install scenario**

`scenario_install` asserts all of these exist and are Ready:

```bash
kubectl -n drycc rollout status deployment/drycc-controller-api --timeout=300s
kubectl -n drycc rollout status deployment/drycc-controller-celery --timeout=300s
kubectl -n drycc rollout status deployment/drycc-controller-mutate --timeout=300s
kubectl -n drycc wait --for=condition=complete job/drycc-controller-job-upgrade --timeout=300s
kubectl get mutatingwebhookconfiguration drycc-controller-mutate -o jsonpath='{.webhooks[0].clientConfig.caBundle}' | grep -q .
kubectl -n drycc exec deployment/drycc-controller-api -- curl -fsS localhost:8000/healthz
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only install`
Expected: fail at missing `deps.yaml` or `setup_kind`.

- [ ] **Step 3: Implement cluster, dependencies, and install**

`setup_kind` creates one control-plane node, installs kind if absent, and waits for the node. `build_and_load` runs `make podman-build`, saves the image with podman, loads it with `kind_load_retry`, and preloads `python-dev:latest`, `postgres:17-alpine`, and `valkey/valkey:8-alpine`. `install_deps` applies `deps.yaml` and waits for both rollouts. `install_controller` uses:

```bash
helm dependency build charts/controller
helm upgrade --install drycc-controller charts/controller \
  --namespace drycc --create-namespace \
  --set imageRegistry="$DEV_REGISTRY" --set imageOrg=drycc \
  --set imageTag="$VERSION" --set imagePullPolicy=IfNotPresent \
  --set databaseUrl="postgres://postgres:postgres@postgres.drycc.svc:5432/controller" \
  --set databaseReplicaUrl="postgres://postgres:postgres@postgres.drycc.svc:5432/controller" \
  --set valkeyUrl="redis://valkey.drycc.svc:6379/0" \
  --set database.enabled=false --set valkey.enabled=false \
  --set passport.enabled=false --set victoriametrics.enabled=false \
  --set registry.enabled=false \
  --wait --timeout 600s
```

Install Gateway API standard-channel CRDs before the chart in the core profile. Add the CRD version pin to `e2e_lib.sh`.

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only install`
Expected: `PASS install`.

- [ ] **Step 5: Commit**

```bash
git add _tests/deps.yaml _tests/controller-e2e.sh _tests/e2e_lib.sh
git commit -m "test(e2e): install controller and dependencies on kind"
```

---

### Task 3: Python API client, identity seed, and auth scenario

**Files:**
- Create: `_tests/e2e_client.py`
- Modify: `_tests/controller-e2e.sh`
- Modify: `_tests/e2e_lib.sh`

**Interfaces:**
- Produces in `e2e_client.py`:
  - `class ApiError(Exception)` with `status: int`, `body: dict | None`.
  - `class Api` with `__init__(base_url: str, token: str | None)`, `get(path: str) -> dict`, `post(path: str, body: dict | None = None) -> dict`, `patch(path: str, body: dict | None = None) -> dict`, `delete(path: str) -> None`, `request(method: str, path: str, body: dict | None = None) -> tuple[int, dict | None]`.
  - `kubectl_json(kind: str, name: str, namespace: str | None = None) -> dict`.
  - `run_kubectl(*args: str) -> str`, returning stripped stdout.
  - `raises(exception_type)`, a context manager exposing `.value`.
  - `wait_until(fn: Callable[[], Any], timeout: int, interval: float = 1.0) -> Any`.
  - `@scenario(name)` decorator, `--list`, and `python e2e_client.py <name>`.
  - Env: `DRYCC_API_URL`, `DRYCC_TOKEN`.
- Produces in shell: `start_port_forward` (sets `DRYCC_API_URL=http://127.0.0.1:8000`), `seed_user` (prints a Token).
- Produces in Python: `ensure_workspace(api, name)`, which `GET`s `/v2/workspaces/{name}` and `POST`s `/v2/workspaces` with `{"id": name, "email": f"{name}@example.test"}` when absent; the creator becomes admin.

- [ ] **Step 1: Write the failing auth scenario**

In `e2e_client.py`:

```python
@scenario("auth")
def auth():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    assert api.get("/v2/apps")["count"] >= 0
    anonymous = Api(env("DRYCC_API_URL"), None)
    with raises(ApiError) as error:
        anonymous.get("/v2/apps")
    assert error.value.status == 401
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only auth`
Expected: fail because `e2e_client.py` and the seed helpers do not exist.

- [ ] **Step 3: Implement the client and seed**

Implement the client with `urllib.request`; raise `ApiError` for HTTP >= 400. Implement `seed_user` with `kubectl -n drycc exec deployment/drycc-controller-api -- python manage.py shell -c` creating a user, a Token, and printing the key. Implement `ensure_workspace` in Python through the workspace API. Start the port-forward in `main` before the auth scenario and kill it in `cleanup`.

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only auth`
Expected: `PASS auth`.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_client.py _tests/controller-e2e.sh _tests/e2e_lib.sh
git commit -m "test(e2e): add API client, identity seed, and auth scenario"
```

---

### Task 4: App lifecycle scenario

**Files:**
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- Consumes: `Api`, `kubectl_json`, `wait_until`.
- Produces: `scenario_app_lifecycle()` and helpers `create_app(api, app, workspace) -> dict`, `delete_app(api, app) -> None`, `delete_if_exists(api, app) -> None`, `wait_namespace_gone(app, timeout)`.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("app-lifecycle")
def app_lifecycle():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = "e2e-lifecycle"
    ensure_workspace(api, "e2e-lifecycle")
    delete_if_exists(api, app)
    body = api.post("/v2/apps", {"id": app, "workspace": "e2e-lifecycle"})
    assert body["id"] == app
    kubectl_json("namespace", app)
    assert kubectl_json("resourcequota", "drycc-app", app)
    assert kubectl_json("networkpolicy", None, app)["items"]
    api.delete(f"/v2/apps/{app}")
    wait_namespace_gone(app, 120)
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only app-lifecycle`
Expected: fail with `scenario app-lifecycle is not implemented`.

- [ ] **Step 3: Implement the scenario helpers**

Implement the helpers and register the scenario. `delete_if_exists` treats 404 as success. `wait_namespace_gone` polls `kubectl get namespace` until it returns NotFound.

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only app-lifecycle`
Expected: `PASS app-lifecycle`.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_client.py
git commit -m "test(e2e): add app lifecycle scenario"
```

---

### Task 5: Sample app image and build/deploy scenario

**Files:**
- Create: `_tests/sample-app/Dockerfile`
- Create: `_tests/sample-app/server.py`
- Modify: `_tests/controller-e2e.sh` (`build_and_load`)
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- `server.py` listens on `int(os.environ.get("PORT", "8080"))` and returns 200 for `/`.
- `build_and_load` builds `$DEV_REGISTRY/drycc/controller-e2e-sample:$VERSION` and loads it into kind.
- Produces: `scenario_deploy_scale()` with `prepare_deployed_app(api, workspace) -> str`, `latest_release(api, app) -> dict`, `wait_release(api, app, version, timeout)`, `wait_pod_ready(app, labels, timeout)`, and `assert_workload(app, version)`.
- The shell exports `E2E_SAMPLE_IMAGE` after loading the sample image.

- [ ] **Step 1: Write the failing deploy scenario**

```python
@scenario("deploy-scale")
def deploy_scale():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = "e2e-deploy"
    ensure_workspace(api, "e2e-deploy")
    delete_if_exists(api, app)
    api.post("/v2/apps", {"id": app, "workspace": "e2e-deploy"})
    image = env("E2E_SAMPLE_IMAGE")
    build = api.post(f"/v2/apps/{app}/build", {"image": image, "stack": "container"})
    assert build["image"] == image
    version = latest_release(api, app)["version"]
    wait_release(api, app, version, timeout=300)
    assert_workload(app, version)
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only deploy-scale`
Expected: fail with `scenario deploy-scale is not implemented`.

- [ ] **Step 3: Implement the sample image and scenario**

Create a two-line `server.py` HTTP server and a `FROM python:3.12-slim` Dockerfile with `CMD ["python", "/app/server.py"]`. Do **not** send a `procfile`; the image entrypoint supplies the command and the Deployment injects `PORT=8080`. Implement `build_app`, `latest_release` (max `version` from `GET /v2/apps/{app}/releases`), `wait_release` (poll `/v2/apps/{app}/releases/v{version}` until `failed is False and state == "succeed"`), `wait_pod_ready`, and `assert_workload` (Deployment, Service, env Secret, Gateway, HTTPRoute, Ready Pod).

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only deploy-scale`
Expected: `PASS deploy-scale`.

- [ ] **Step 5: Commit**

```bash
git add _tests/sample-app _tests/controller-e2e.sh _tests/e2e_client.py
git commit -m "test(e2e): deploy a build through the public API"
```

---

### Task 6: Config publish, scale, and autoscale scenario

**Files:**
- Modify: `_tests/e2e_client.py` (extend `deploy_scale` or add `scenario_scale`)

**Interfaces:**
- Uses `POST /v2/apps/{id}/config/` with `{"values": [{"name": "E2E_VALUE", "value": "1"}]}`.
- Uses `POST /v2/apps/{id}/ptypes/scale/` with `{"web": 2}`.
- Uses `POST /v2/apps/{id}/settings/` with `{"autoscale": {"web": {"min": 1, "max": 3, "cpu_percent": 50}}}`.
- Produces: `latest_release` reused; `wait_deployment_replicas(app, ptype, replicas, timeout)`; `wait_hpa(app, ptype, timeout)` polling HPA `{app}-{ptype}`.

- [ ] **Step 1: Write the failing assertions**

Extend `deploy_scale` after the first release:

```python
config = api.post(f"/v2/apps/{app}/config", {"values": [{"name": "E2E_VALUE", "value": "1"}]})
assert config["values"][0]["value"] == "1"
version = latest_release(api, app)["version"]
wait_release(api, app, version, timeout=300)
api.post(f"/v2/apps/{app}/ptypes/scale", {"web": 2})
wait_deployment_replicas(app, "web", 2, timeout=180)
api.post(f"/v2/apps/{app}/settings", {
    "autoscale": {"web": {"min": 1, "max": 3, "cpu_percent": 50}}})
wait_hpa(app, "web", timeout=120)
assert api.get(f"/v2/apps/{app}")["structure"]["web"] == 2
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only deploy-scale`
Expected: fail at the config or scale assertion because the helpers are missing.

- [ ] **Step 3: Implement the waits**

`wait_deployment_replicas` polls `deployment.status.readyReplicas`. `wait_hpa` polls `kubectl get hpa` for the expected min/max. Scale is asynchronous through Celery, so poll Kubernetes and the App API; do not assert immediately after the 204.

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only deploy-scale`
Expected: `PASS deploy-scale`.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_client.py
git commit -m "test(e2e): cover config publish, scale, and autoscale"
```

---

### Task 7: Admission webhook scenario

**Files:**
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- Produces: `scenario_admission()` using `kubectl scale deployment/{app}-web -n {app} --replicas=3` and `kubectl create job` with labels `heritage=drycc,type=run`.
- Asserts `GET /v2/apps/{app}` `structure["web"] == 3` after the scale subresource update.
- Asserts `structure["run"]` reflects the Job's active/succeeded transitions.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("admission")
def admission():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-admission")
    run_kubectl("scale", "deployment", f"{app}-web", "-n", app, "--replicas=3")
    wait_app_structure(api, app, "web", 3, timeout=120)
    run_kubectl("create", "job", "e2e-run", "-n", app,
                f"--image={env('E2E_SAMPLE_IMAGE')}",
                "--labels=heritage=drycc,type=run", "--", "sh", "-c", "sleep 5")
    wait_app_structure(api, app, "run", 1, timeout=120)
    wait_app_structure(api, app, "run", 0, timeout=120)
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only admission`
Expected: fail with `scenario admission is not implemented`.

- [ ] **Step 3: Implement the scenario**

Reuse `prepare_deployed_app` from Task 5. Wait for the webhook to write the DB by polling the App API, not by sleeping. For the Job, assert the structure returns to `0` after the Job succeeds; keep the wait bounded.

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only admission`
Expected: `PASS admission`.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_client.py
git commit -m "test(e2e): exercise the mutate admission webhook"
```

---

### Task 8: Archive and unarchive scenario

**Files:**
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- Produces: `scenario_archive()` using `POST /v2/apps/{id}/archive` and `POST /v2/apps/{id}/unarchive`.
- Asserts archived App requests return `409`, workloads scale to zero, HPA scale-up is disabled, and unarchive restores the Deployment.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("archive")
def archive():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-archive")
    api.post(f"/v2/apps/{app}/archive")
    with raises(ApiError) as error:
        api.get(f"/v2/apps/{app}/pods")
    assert error.value.status == 409
    assert deployment_replicas(app, "web") == 0
    assert hpa_scale_up_disabled(app, "web")
    api.post(f"/v2/apps/{app}/unarchive")
    wait_deployment_replicas(app, "web", 1, timeout=180)
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only archive`
Expected: fail with `scenario archive is not implemented`.

- [ ] **Step 3: Implement the scenario**

Check the archive endpoint paths in `rootfs/api/urls.py` before writing the request. Assert the HPA annotation `drycc.dev/archive` and `spec.behavior.scaleUp.selectPolicy: Disabled`. Reuse `prepare_deployed_app`.

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only archive`
Expected: `PASS archive`.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_client.py
git commit -m "test(e2e): cover app archive and unarchive"
```

---

### Task 9: Resource quota and workspace App limit scenario

**Files:**
- Modify: `_tests/e2e_client.py`
- Modify: `_tests/controller-e2e.sh` (set `DRYCC_WORKSPACE_MAX_APPS=2` in chart values)

**Interfaces:**
- Produces: `scenario_resource_quota()` using a dedicated Workspace `e2e-quota`.
- Asserts the third App returns 409 and `GET /v2/apps/{id}/quota/` returns `metadata.name == "drycc-app"`, `spec.hard`, and `status.used`.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("resource-quota")
def resource_quota():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    ensure_workspace(api, "e2e-quota")
    for name in ("e2e-quota-1", "e2e-quota-2"):
        api.post("/v2/apps", {"id": name, "workspace": "e2e-quota"})
    with raises(ApiError) as error:
        api.post("/v2/apps", {"id": "e2e-quota-3", "workspace": "e2e-quota"})
    assert error.value.status == 409
    quota = api.get("/v2/apps/e2e-quota-1/quota")
    assert quota["name"] == "drycc-app"
    assert "hard" in quota and "used" in quota
```

- [ ] **Step 2: Run to verify it fails**

Run: `_tests/controller-e2e.sh --only resource-quota`
Expected: fail with `scenario resource-quota is not implemented`.

- [ ] **Step 3: Implement the scenario and setting**

Add `--set environment.DRYCC_WORKSPACE_MAX_APPS=2` to `install_controller`. Use the exact quota response keys from `App.quota` and the `quota` view. Clean up all three Apps at the end.

- [ ] **Step 4: Run to verify it passes**

Run: `_tests/controller-e2e.sh --only resource-quota`
Expected: `PASS resource-quota`.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_client.py _tests/controller-e2e.sh
git commit -m "test(e2e): cover resource quota and workspace app limit"
```

---

### Task 10: Make targets, core CI pipeline, and README

**Files:**
- Modify: `Makefile`
- Create: `.woodpecker/e2e-linux.yml`
- Modify: `.woodpecker/test-linux.yml`
- Modify: `_tests/README.md`

**Interfaces:**
- `make test-e2e` runs `PROFILE=core _tests/controller-e2e.sh`.
- `make test-e2e-extended` runs `PROFILE=extended _tests/controller-e2e.sh`.
- `make test` remains `test-style test-unit`.
- `.woodpecker/e2e-linux.yml` defines `e2e-smoke` and `e2e-extended` with `depends_on: test-linux`.

- [ ] **Step 1: Write the failing checks**

```bash
make -n test-e2e | grep -q controller-e2e.sh
grep -q 'pull_request' .woodpecker/test-linux.yml
grep -q 'e2e-smoke' .woodpecker/e2e-linux.yml
```

- [ ] **Step 2: Run to verify they fail**

Run the three commands.
Expected: first fails on missing target; the others fail on missing content.

- [ ] **Step 3: Implement the targets and pipeline**

Add `test-e2e` and `test-e2e-extended`; remove `test-functional` from `test`; make `test-functional` delegate to `test-e2e`; remove the stale `test-integration` echo. Add `pull_request` to `test-linux`'s event list. Create `e2e-linux.yml` with `type: exec`, `platform: linux/amd64`, the two steps, the env secrets used by storage (`codename`, `dev_registry`), and `depends_on: test-linux`. Document env vars, profiles, `E2E_REUSE`, `E2E_KEEP`, and failure artifacts in `_tests/README.md`.

- [ ] **Step 4: Run to verify they pass**

Run the three commands again plus `make test-style` if available.
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add Makefile .woodpecker/e2e-linux.yml .woodpecker/test-linux.yml _tests/README.md
git commit -m "test(e2e): wire core smoke profile into CI"
```

---

### Task 11: Extended networking scenario

**Files:**
- Modify: `_tests/controller-e2e.sh` (extended install values)
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- Extended install adds cert-manager CRDs and, optionally, Envoy Gateway.
- Produces: `scenario_networking()` using `POST /v2/apps/{id}/domains/`, `POST /v2/apps/{id}/tls/`, and `GET /v2/apps/{id}/domains/`.
- Asserts Gateway listeners, ListenerSets, HTTPRoute rules, Issuer, and Certificate.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("networking")
def networking():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-networking")
    api.post(f"/v2/apps/{app}/domains", {"domain": f"{app}.example.test"})
    api.post(f"/v2/apps/{app}/tls", {"https_enforced": True, "certs_auto_enabled": True})
    wait_route_hostname(app, f"{app}.example.test", timeout=180)
    kubectl_json("listenerset", f"{app}-http-80", app)
    kubectl_json("issuer", app, app)
    kubectl_json("certificate", f"{app}-auto-tls", app)
```

- [ ] **Step 2: Run to verify it fails**

Run: `PROFILE=extended _tests/controller-e2e.sh --only networking`
Expected: fail with `scenario networking is not implemented`.

- [ ] **Step 3: Implement the scenario**

Install pinned Gateway API and cert-manager CRDs in the extended install. Implement `wait_route_hostname` by polling the HTTPRoute `spec.hostnames`. Do not require certificate issuance or live traffic in this profile.

- [ ] **Step 4: Run to verify it passes**

Run: `PROFILE=extended _tests/controller-e2e.sh --only networking`
Expected: `PASS networking`.

- [ ] **Step 5: Commit**

```bash
git add _tests/controller-e2e.sh _tests/e2e_client.py
git commit -m "test(e2e): add extended networking scenario"
```

---

### Task 12: Extended NFS volume scenario

**Files:**
- Modify: `_tests/controller-e2e.sh` (NFS fixture)
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- Creates `Deployment/nfs-server` + `Service/nfs-server` in `drycc` as the fixture.
- Produces: `scenario_volumes_nfs()` using `POST /v2/apps/{id}/volumes/` and `PATCH /v2/apps/{id}/volumes/{name}/path/` with `{"path": {"web": "/data"}}`.
- Produces: `find_pv_for_claim(app, volume) -> dict`, finding the PV whose `spec.claimRef` matches the App namespace and PVC name.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("volumes-nfs")
def volumes_nfs():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-nfs")
    api.post(f"/v2/apps/{app}/volumes", {
        "name": "data", "type": "nfs", "size": "1G",
        "parameters": {"nfs": {"server": "nfs-server.drycc.svc", "path": "/"}},
    })
    find_pv_for_claim(app, "data")
    kubectl_json("persistentvolumeclaim", "data", app)
    api.patch(f"/v2/apps/{app}/volumes/data/path", {"path": {"web": "/data"}})
    wait_deployment_mount(app, "web", "data", timeout=180)
```

- [ ] **Step 2: Run to verify it fails**

Run: `PROFILE=extended _tests/controller-e2e.sh --only volumes-nfs`
Expected: fail with `scenario volumes-nfs is not implemented`.

- [ ] **Step 3: Implement the scenario**

Add the NFS fixture to `deps.yaml` (or a separate `nfs.yaml`). Use a preloaded NFS server image. Assert the Deployment's `volumeMounts` and `volumes` reference the PVC. The mount path endpoint body is the `Volume.path` shape.

- [ ] **Step 4: Run to verify it passes**

Run: `PROFILE=extended _tests/controller-e2e.sh --only volumes-nfs`
Expected: `PASS volumes-nfs`.

- [ ] **Step 5: Commit**

```bash
git add _tests/controller-e2e.sh _tests/e2e_client.py _tests/deps.yaml
git commit -m "test(e2e): add NFS volume scenario"
```

---

### Task 13: Extended OSS/CSI volume scenario and removal of the old artifact scripts

**Files:**
- Modify: `_tests/controller-e2e.sh` (install storage chart, create bucket)
- Modify: `_tests/e2e_client.py`
- Delete: `_tests/controller-oss-e2e.sh`
- Delete: `_tests/render-controller-volume.py`
- Delete: `_tests/HANDOFF.md`

**Interfaces:**
- Extended install installs `drycc/storage` with `csi.enabled=true` and preloads its images.
- Produces: `scenario_volumes_oss()` using `POST /v2/apps/{id}/volumes/` with `type=oss` and `parameters.oss.bucket/server/access_key/secret_key/backend/path_style`, plus `PATCH /v2/apps/{id}/volumes/objects/path/`.
- Asserts the PV (found by claimRef), PVC, Secret `objects-oss-creds`, mount, read/write, remount after Pod restart, and credential non-leakage.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("volumes-oss")
def volumes_oss():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-oss")
    api.post(f"/v2/apps/{app}/volumes", {
        "name": "objects", "type": "oss", "size": "1G",
        "parameters": {"oss": {
            "bucket": "e2e-bucket", "server": "http://drycc-storage.drycc.svc:9000",
            "access_key": "e2e-access-key", "secret_key": "e2e-secret-key",
            "backend": "mountpoint", "path_style": True,
        }},
    })
    find_pv_for_claim(app, "objects")
    kubectl_json("persistentvolumeclaim", "objects", app)
    kubectl_json("secret", "objects-oss-creds", app)
    api.patch(f"/v2/apps/{app}/volumes/objects/path", {"path": {"web": "/objects"}})
    wait_deployment_mount(app, "web", "objects", timeout=300)
    assert_file_roundtrip(app, "web", "/objects", "hello-e2e")
    restart_deployment(app, "web")
    assert_file_roundtrip(app, "web", "/objects", "hello-e2e")
    assert_no_secret_in_pv_or_logs(app, "objects")
```

- [ ] **Step 2: Run to verify it fails**

Run: `PROFILE=extended _tests/controller-e2e.sh --only volumes-oss`
Expected: fail with `scenario volumes-oss is not implemented`.

- [ ] **Step 3: Implement the scenario and remove the old artifacts**

Install storage with `helm dependency build charts/storage` from a shallow clone or published chart, set `csi.enabled=true`, and create the bucket through the storage service. Implement `assert_file_roundtrip` with `kubectl exec` into the app Pod. `assert_no_secret_in_pv_or_logs` greps the PV spec, the mount Pod command, and driver logs. Delete the three old files after the scenario passes.

- [ ] **Step 4: Run to verify it passes**

Run: `PROFILE=extended _tests/controller-e2e.sh --only volumes-oss`
Expected: `PASS volumes-oss`.

- [ ] **Step 5: Commit**

```bash
git add _tests/controller-e2e.sh _tests/e2e_client.py
git rm _tests/controller-oss-e2e.sh _tests/render-controller-volume.py _tests/HANDOFF.md
git commit -m "test(e2e): replace OSS artifact script with API-driven CSI scenario"
```

---

### Task 14: Extended usage outbox scenario

**Files:**
- Create: `_tests/stub/passport_manager.py`
- Modify: `_tests/controller-e2e.sh` (extended install values)
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- `passport_manager.py` serves `POST /oauth/token/` returning `{"access_token": "stub", "expires_in": 3600}` and `POST /usage/` returning 202, recording bodies to `STUB_USAGE_LOG`.
- Extended install sets `passportUrl`, `passportKey`, `passportSecret`, `passportScopes`, and `workflowManagerUrl`.
- Produces: `scenario_usage_outbox()` using `POST /v2/apps` and then polling the stub log.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("usage-outbox")
def usage_outbox():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    ensure_workspace(api, "e2e-usage")
    api.post("/v2/apps", {"id": "e2e-usage", "workspace": "e2e-usage"})
    wait_stub_usage("e2e-usage", timeout=180)
    run_kubectl("-n", "drycc", "exec", "deployment/drycc-controller-api", "--",
                "python", "manage.py", "upload_pending_usage")
    assert_usage_count("e2e-usage", exactly=1)
```

- [ ] **Step 2: Run to verify it fails**

Run: `PROFILE=extended _tests/controller-e2e.sh --only usage-outbox`
Expected: fail with `scenario usage-outbox is not implemented`.

- [ ] **Step 3: Implement the stub and scenario**

Deploy the stub before the Controller in the extended usage profile; wait for it to be Ready. Assert the payload contains the App identifier and that a second `upload_pending_usage` does not duplicate delivery.

- [ ] **Step 4: Run to verify it passes**

Run: `PROFILE=extended _tests/controller-e2e.sh --only usage-outbox`
Expected: `PASS usage-outbox`.

- [ ] **Step 5: Commit**

```bash
git add _tests/stub/passport_manager.py _tests/controller-e2e.sh _tests/e2e_client.py
git commit -m "test(e2e): add usage outbox scenario with passport/manager stub"
```

---

### Task 15: Extended reconciliation scenario

**Files:**
- Modify: `_tests/e2e_client.py`

**Interfaces:**
- Produces: `scenario_reconcile()` running `manage.py load_db_state_to_k8s` inside the API Pod.
- Asserts a deleted Deployment/Route is recreated, and an archived App's workloads are not recreated.

- [ ] **Step 1: Write the failing scenario**

```python
@scenario("reconcile")
def reconcile():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-reconcile")
    run_kubectl("-n", app, "delete", "deployment", f"{app}-web")
    run_kubectl("-n", "drycc", "exec", "deployment/drycc-controller-api", "--",
                "python", "manage.py", "load_db_state_to_k8s")
    wait_deployment_replicas(app, "web", 1, timeout=180)
    api.post(f"/v2/apps/{app}/archive")
    run_kubectl("-n", app, "delete", "deployment", f"{app}-web")
    run_kubectl("-n", "drycc", "exec", "deployment/drycc-controller-api", "--",
                "python", "manage.py", "load_db_state_to_k8s")
    assert_resource_absent("deployment", f"{app}-web", app)
```

- [ ] **Step 2: Run to verify it fails**

Run: `PROFILE=extended _tests/controller-e2e.sh --only reconcile`
Expected: fail with `scenario reconcile is not implemented`.

- [ ] **Step 3: Implement the scenario**

Reuse `prepare_deployed_app`, `wait_deployment_replicas`, and `assert_resource_absent`. The command is synchronous; still wait on Kubernetes conditions.

- [ ] **Step 4: Run to verify it passes**

Run: `PROFILE=extended _tests/controller-e2e.sh --only reconcile`
Expected: `PASS reconcile`.

- [ ] **Step 5: Commit**

```bash
git add _tests/e2e_client.py
git commit -m "test(e2e): cover load_db_state_to_k8s reconciliation"
```

---

### Task 16: Extended CI matrix, final cleanup, and documentation

**Files:**
- Modify: `.woodpecker/e2e-linux.yml`
- Modify: `_tests/README.md`
- Modify: `docs/specs/2026-12-05-controller-e2e-design.md` (status only)

**Interfaces:**
- `e2e-extended` runs `PROFILE=extended`; on tags it runs the OSS backend matrix `BACKEND=mountpoint` and `BACKEND=geesefs`.
- README documents every scenario, env var, and known limitation.

- [ ] **Step 1: Write the failing checks**

```bash
grep -q 'PROFILE=extended' .woodpecker/e2e-linux.yml
grep -q 'BACKEND=geesefs' .woodpecker/e2e-linux.yml
```

- [ ] **Step 2: Run to verify they fail**

Expected: both fail because the extended step is not yet wired.

- [ ] **Step 3: Implement the extended matrix and docs**

Add the extended step and the release-time backend matrix. Document how to run each profile, the dependency on the storage exec pool, `E2E_REUSE`/`E2E_KEEP`, and how to read failure artifacts. Mark the design status as `Implemented` only after all scenarios pass.

- [ ] **Step 4: Run the full suite**

Run: `make test-e2e` and `make test-e2e-extended`.
Expected: all scenarios `PASS`.

- [ ] **Step 5: Commit**

```bash
git add .woodpecker/e2e-linux.yml _tests/README.md docs/specs/2026-12-05-controller-e2e-design.md
git commit -m "test(e2e): add extended CI matrix and documentation"
```