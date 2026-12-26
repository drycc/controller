#!/usr/bin/env python3
"""Controller E2E REST and Kubernetes assertions (Python stdlib only)."""
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

SCENARIOS = {}


class ApiError(Exception):
    def __init__(self, status, body=None):
        self.status = status
        self.body = body
        super().__init__(f"HTTP {status}: {body}")


class Api:
    def __init__(self, base_url, token=None):
        self.base_url = base_url.rstrip("/")
        self.token = token

    def request(self, method, path, body=None):
        url = f"{self.base_url}/{path.lstrip('/')}"
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Token {self.token}"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, self._parse(response.read())
        except urllib.error.HTTPError as error:
            raise ApiError(error.code, self._parse(error.read())) from error

    @staticmethod
    def _parse(payload):
        if not payload:
            return {}
        text = payload.decode("utf-8")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw": text}

    def get(self, path):
        return self.request("GET", path)[1] or {}

    def post(self, path, body=None):
        return self.request("POST", path, body)[1] or {}

    def patch(self, path, body=None):
        return self.request("PATCH", path, body)[1] or {}

    def delete(self, path):
        self.request("DELETE", path)
        return None


def run_kubectl(*args):
    result = subprocess.run(
        ["kubectl", *args], check=True, text=True, capture_output=True)
    return result.stdout.strip()


def kubectl_json(kind, name=None, namespace=None):
    args = ["get", kind]
    if name:
        args.append(name)
    if namespace:
        args.extend(["-n", namespace])
    args.extend(["-o", "json"])
    return json.loads(run_kubectl(*args))


def kubectl_json_if_exists(kind, name, namespace):
    output = run_kubectl(
        "get", kind, name, "-n", namespace, "--ignore-not-found", "-o", "json")
    return json.loads(output) if output else None


def apply_manifest(manifest):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as manifest_file:
        json.dump(manifest, manifest_file)
        path = manifest_file.name
    try:
        run_kubectl("apply", "-f", path)
    finally:
        os.unlink(path)


class raises:
    def __init__(self, exception_type):
        self.exception_type = exception_type
        self.value = None

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception, traceback):
        if exception_type is None:
            raise AssertionError(f"expected {self.exception_type.__name__}")
        if not issubclass(exception_type, self.exception_type):
            return False
        self.value = exception
        return True


def wait_until(function, timeout, interval=1.0):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            result = function()
            if result:
                return result
        except Exception as error:  # noqa: BLE001 - keep polling through transient errors
            last_error = error
        time.sleep(interval)
    if last_error is not None:
        raise last_error
    raise TimeoutError(f"condition not met within {timeout}s")


def env(name, default=None):
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise RuntimeError(f"environment variable {name} is required")
    return value


def ensure_workspace(api, name):
    try:
        return api.get(f"/v2/workspaces/{name}")
    except ApiError as error:
        if error.status != 404:
            raise
    return api.post("/v2/workspaces", {
        "id": name,
        "email": f"{name}@example.test",
    })


def workspace_name(app):
    """Workspace ids only allow [0-9a-z]; App ids may contain hyphens."""
    return app.replace("-", "")


def create_app(api, app, workspace):
    return api.post("/v2/apps", {"id": app, "workspace": workspace})


def delete_app(api, app):
    api.delete(f"/v2/apps/{app}")


def delete_if_exists(api, app):
    try:
        api.delete(f"/v2/apps/{app}")
    except ApiError as error:
        if error.status == 409:
            # The App is archived; archived Apps reject deletes until restored.
            api.post(f"/v2/apps/{app}/unarchive")
            api.delete(f"/v2/apps/{app}")
        elif error.status != 404:
            raise
    # A failed create can leave an orphan namespace that would make the next
    # create return 409; clear it before the scenario retries.
    if run_kubectl("get", "namespace", app, "--ignore-not-found", "-o", "name"):
        run_kubectl("delete", "namespace", app, "--ignore-not-found", "--wait=true")
    for persistent_volume in kubectl_json("pv").get("items", []):
        claim = persistent_volume.get("spec", {}).get("claimRef", {})
        if claim.get("namespace") == app:
            run_kubectl(
                "delete", "pv", persistent_volume["metadata"]["name"],
                "--ignore-not-found", "--wait=true")


def wait_namespace_gone(app, timeout):
    wait_until(
        lambda: run_kubectl(
            "get", "namespace", app, "--ignore-not-found", "-o", "name") == "",
        timeout,
    )


def build_app(api, app):
    image = env("E2E_SAMPLE_IMAGE")
    build = api.post(
        f"/v2/apps/{app}/build", {"image": image, "stack": "container"})
    assert build["image"] == image
    return build


def latest_release(api, app):
    body = api.get(f"/v2/apps/{app}/releases")
    releases = body.get("results", body) if isinstance(body, dict) else body
    return max(releases, key=lambda release: release["version"])


def wait_release(api, app, version, timeout):
    def succeeded():
        release = api.get(f"/v2/apps/{app}/releases/v{version}")
        if release.get("failed"):
            raise AssertionError(json.dumps(release))
        if release.get("state") != "succeed":
            return None
        return release
    return wait_until(succeeded, timeout)


def _pod_ready(pod):
    for condition in pod.get("status", {}).get("conditions", []):
        if condition.get("type") == "Ready":
            return condition.get("status") == "True"
    return False


def wait_pod_ready(app, labels, timeout):
    selector = ",".join(f"{key}={value}" for key, value in labels.items())

    def ready():
        body = json.loads(
            run_kubectl("get", "pods", "-n", app, "-l", selector, "-o", "json"))
        return next((pod for pod in body["items"] if _pod_ready(pod)), None)

    return wait_until(ready, timeout)


def wait_deployment_replicas(app, ptype, replicas, timeout):
    def ready():
        deployment = kubectl_json("deployment", f"{app}-{ptype}", app)
        return deployment.get("status", {}).get("readyReplicas", 0) == replicas

    return wait_until(ready, timeout)


def wait_hpa(app, ptype, minimum=1, maximum=3, timeout=120):
    def ready():
        hpa = kubectl_json("hpa", f"{app}-{ptype}", app)
        spec = hpa.get("spec", {})
        if spec.get("minReplicas") != minimum or spec.get("maxReplicas") != maximum:
            return None
        return hpa

    return wait_until(ready, timeout)


def wait_app_structure(api, app, ptype, replicas, timeout):
    def matches():
        structure = api.get(f"/v2/apps/{app}").get("structure", {})
        return structure.get(ptype) == replicas

    return wait_until(matches, timeout)


def deployment_replicas(app, ptype):
    deployment = kubectl_json("deployment", f"{app}-{ptype}", app)
    return deployment.get("spec", {}).get("replicas", 0)


def hpa_scale_up_disabled(app, ptype):
    hpa = kubectl_json("hpa", f"{app}-{ptype}", app)
    annotations = hpa.get("metadata", {}).get("annotations", {})
    scale_up = hpa.get("spec", {}).get("behavior", {}).get("scaleUp", {})
    return (
        "drycc.dev/archive" in annotations
        and scale_up.get("selectPolicy") == "Disabled"
    )


def wait_listener_hostname(app, hostname, timeout):
    def attached():
        body = kubectl_json("listenerset", None, app)
        for listener_set in body["items"]:
            for listener in listener_set.get("spec", {}).get("listeners", []):
                if listener.get("hostname") == hostname:
                    return listener
        return None

    return wait_until(attached, timeout)


def find_pv_for_claim(app, volume):
    for persistent_volume in kubectl_json("pv").get("items", []):
        claim = persistent_volume.get("spec", {}).get("claimRef", {})
        if claim.get("namespace") == app and claim.get("name") == volume:
            return persistent_volume
    raise AssertionError(f"no PV claims {app}/{volume}")


def wait_deployment_mount(app, ptype, volume, timeout):
    def mounted():
        deployment = kubectl_json("deployment", f"{app}-{ptype}", app)
        spec = deployment.get("spec", {}).get("template", {}).get("spec", {})
        volumes = {item.get("name"): item for item in spec.get("volumes", [])}
        claim = volumes.get(volume, {}).get("persistentVolumeClaim", {})
        if claim.get("claimName") != volume:
            return None
        for container in spec.get("containers", []):
            for mount in container.get("volumeMounts", []):
                if mount.get("name") == volume:
                    return mount
        return None

    return wait_until(mounted, timeout)


def wait_mounted_pod_ready(app, ptype, volume, timeout):
    def ready():
        for pod in kubectl_json("pods", None, app)["items"]:
            labels = pod.get("metadata", {}).get("labels", {})
            if labels.get("type") != ptype:
                continue
            claims = {
                item.get("name"): item.get(
                    "persistentVolumeClaim", {}).get("claimName")
                for item in pod.get("spec", {}).get("volumes", [])
            }
            if claims.get(volume) != volume:
                continue
            if _pod_ready(pod):
                return pod
        return None

    return wait_until(ready, timeout)


def create_run_job(app, name, seconds=5):
    manifest = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": name,
            "namespace": app,
            "labels": {"heritage": "drycc", "type": "run"},
        },
        "spec": {
            "template": {
                "metadata": {"labels": {"heritage": "drycc", "type": "run"}},
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{
                        "name": "run",
                        "image": env("E2E_SAMPLE_IMAGE"),
                        "command": ["sh", "-c", f"sleep {seconds}"],
                        "resources": {
                            "limits": {"cpu": "100m", "memory": "128Mi"},
                        },
                    }],
                },
            },
        },
    }
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as manifest_file:
        json.dump(manifest, manifest_file)
        path = manifest_file.name
    try:
        run_kubectl("apply", "-f", path)
    finally:
        os.unlink(path)


def assert_workload(app, version):
    kubectl_json("deployment", f"{app}-web", app)
    kubectl_json("service", app, app)
    kubectl_json("secret", f"{app}-web-v{version}-env", app)
    kubectl_json("gateway", app, app)
    kubectl_json("httproute", app, app)
    wait_pod_ready(app, {"type": "web", "version": f"v{version}"}, timeout=300)


def prepare_deployed_app(api, base):
    workspace = workspace_name(base)
    ensure_workspace(api, workspace)
    delete_if_exists(api, base)
    create_app(api, base, workspace)
    build_app(api, base)
    version = latest_release(api, base)["version"]
    wait_release(api, base, version, timeout=300)
    assert_workload(base, version)
    return base


def scenario(name):
    def register(function):
        SCENARIOS[name] = function
        return function
    return register


@scenario("install")
def install():
    cronjobs = kubectl_json("cronjobs", None, "drycc")["items"]
    overrides = []
    for cronjob in cronjobs:
        pod_spec = cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        containers = pod_spec.get("initContainers", []) + pod_spec.get("containers", [])
        for container in containers:
            for variable in container.get("env", []):
                assert not (
                    variable.get("name") == "DRYCC_DATABASE_ROUTERS"
                    and variable.get("value") == ""
                ), (cronjob["metadata"]["name"], container["name"])
            command = container.get("command", []) + container.get("args", [])
            if any("DRYCC_DATABASE_ROUTERS=''" in argument for argument in command):
                overrides.append((cronjob["metadata"]["name"], container["name"]))
    assert overrides == [(
        "drycc-controller-cronjob-daily",
        "drycc-controller-load-db-state-to-k8s",
    )], overrides


@scenario("auth")
def auth():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    assert api.get("/v2/apps")["count"] >= 0
    anonymous = Api(env("DRYCC_API_URL"), None)
    with raises(ApiError) as error:
        anonymous.get("/v2/apps")
    assert error.value.status == 401


@scenario("app-lifecycle")
def app_lifecycle():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = "e2e-lifecycle"
    workspace = workspace_name(app)
    target_workspace = "e2etarget"
    ensure_workspace(api, workspace)
    ensure_workspace(api, target_workspace)
    delete_if_exists(api, app)
    body = create_app(api, app, workspace)
    assert body["id"] == app
    namespace = kubectl_json("namespace", app)
    assert namespace["metadata"]["labels"]["drycc.dev/workspace"] == workspace
    assert namespace["metadata"]["annotations"]["drycc.dev/workspace"] == workspace
    assert kubectl_json("resourcequota", "drycc-app", app)
    assert kubectl_json("networkpolicy", None, app)["items"]

    run_kubectl("label", "namespace", app, "e2e.drycc.dev/custom=keep")
    run_kubectl("annotate", "namespace", app, "e2e.drycc.dev/custom=keep")
    api.patch(f"/v2/apps/{app}", {"workspace": target_workspace})
    assert api.get(f"/v2/apps/{app}")["workspace"] == target_workspace
    namespace = kubectl_json("namespace", app)
    labels = namespace["metadata"]["labels"]
    annotations = namespace["metadata"]["annotations"]
    assert labels["drycc.dev/workspace"] == target_workspace
    assert annotations["drycc.dev/workspace"] == target_workspace
    assert labels["e2e.drycc.dev/custom"] == "keep"
    assert annotations["e2e.drycc.dev/custom"] == "keep"
    assert labels["heritage"] == "drycc"
    assert labels["drycc.dev/app"] == app
    assert annotations["app.kubernetes.io/managed-by"] == "drycc"

    api.patch(f"/v2/apps/{app}", {"workspace": target_workspace})
    delete_app(api, app)
    wait_namespace_gone(app, 120)


@scenario("deploy-scale")
def deploy_scale():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = "e2e-deploy"
    workspace = workspace_name(app)
    ensure_workspace(api, workspace)
    delete_if_exists(api, app)
    create_app(api, app, workspace)
    image = env("E2E_SAMPLE_IMAGE")
    build = api.post(f"/v2/apps/{app}/build", {"image": image, "stack": "container"})
    assert build["image"] == image
    version = latest_release(api, app)["version"]
    wait_release(api, app, version, timeout=300)
    assert_workload(app, version)

    config = api.post(
        f"/v2/apps/{app}/config",
        {"values": [{"name": "E2E_VALUE", "value": "1", "group": "global"}]})
    assert config["values"][0]["value"] == "1"
    version = latest_release(api, app)["version"]
    wait_release(api, app, version, timeout=300)
    secret = kubectl_json("secret", f"{app}-web-v{version}-env", app)
    assert "e2e-value" in secret.get("data", {})
    api.post(f"/v2/apps/{app}/ptypes/scale", {"web": 2})
    wait_deployment_replicas(app, "web", 2, timeout=180)
    api.post(f"/v2/apps/{app}/settings", {
        "autoscale": {"web": {"min": 1, "max": 3, "cpu_percent": 50}}})
    wait_hpa(app, "web", 1, 3, timeout=120)
    wait_app_structure(api, app, "web", 2, timeout=60)
    delete_if_exists(api, app)


@scenario("admission")
def admission():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-admission")
    run_kubectl("scale", "deployment", f"{app}-web", "-n", app, "--replicas=3")
    wait_app_structure(api, app, "web", 3, timeout=120)
    create_run_job(app, "e2e-run", seconds=5)
    wait_app_structure(api, app, "run", 1, timeout=120)
    wait_app_structure(api, app, "run", 0, timeout=120)
    run_kubectl(
        "scale", "deployment", f"{app}-web", "-n", app,
        "--replicas=4", "--dry-run=server")
    time.sleep(2)
    assert api.get(f"/v2/apps/{app}")["structure"]["web"] == 3
    delete_if_exists(api, app)


@scenario("archive")
def archive():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-archive")
    api.post(f"/v2/apps/{app}/settings", {
        "autoscale": {"web": {"min": 1, "max": 3, "cpu_percent": 50}}})
    wait_hpa(app, "web", 1, 3, timeout=120)
    api.post(f"/v2/apps/{app}/archive")
    with raises(ApiError) as error:
        api.get(f"/v2/apps/{app}/pods")
    assert error.value.status == 409
    wait_until(lambda: deployment_replicas(app, "web") == 0, 120)
    wait_until(lambda: hpa_scale_up_disabled(app, "web"), 60)
    api.post(f"/v2/apps/{app}/unarchive")
    wait_deployment_replicas(app, "web", 1, timeout=180)
    delete_if_exists(api, app)


@scenario("resource-quota")
def resource_quota():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    workspace = "e2equota"
    ensure_workspace(api, workspace)
    names = ("e2e-quota-1", "e2e-quota-2", "e2e-quota-3")
    for name in names:
        delete_if_exists(api, name)
    try:
        for name in names[:2]:
            create_app(api, name, workspace)
        with raises(ApiError) as error:
            create_app(api, names[2], workspace)
        assert error.value.status == 409
        quota = api.get(f"/v2/apps/{names[0]}/quota")
        assert quota["name"] == "drycc-app"
        assert "hard" in quota and "used" in quota
    finally:
        for name in names:
            delete_if_exists(api, name)


@scenario("networking")
def networking():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-networking")
    domain = f"{app}.example.test"
    api.post(f"/v2/apps/{app}/domains", {"domain": domain, "ptype": "web"})
    api.post(f"/v2/apps/{app}/tls", {"https_enforced": True})
    api.post(f"/v2/apps/{app}/tls", {"certs_auto_enabled": True})
    wait_listener_hostname(app, domain, timeout=180)
    kubectl_json("listenerset", f"{app}-http-80", app)
    kubectl_json("issuer", app, app)
    kubectl_json("certificate", f"{app}-auto-tls", app)
    delete_if_exists(api, app)


def assert_not_found(kind, name, namespace):
    try:
        kubectl_json(kind, name, namespace)
    except subprocess.CalledProcessError as error:
        assert "NotFound" in error.stderr or "not found" in error.stderr, error.stderr
        return
    raise AssertionError(f"{kind}/{name} exists in {namespace}")


def networking_tls_mode(api, app, mode):
    workspace = workspace_name(app)
    ensure_workspace(api, workspace)
    delete_if_exists(api, app)
    create_app(api, app, workspace)
    domain = f"{app}.example.test"
    api.post(f"/v2/apps/{app}/domains", {"domain": domain, "ptype": "web"})
    api.post(f"/v2/apps/{app}/tls", {"https_enforced": True})
    api.post(f"/v2/apps/{app}/tls", {"certs_auto_enabled": True})
    # Listener rendering is covered by networking; these modes only change issuance.
    if mode == "external":
        assert_not_found("issuer", app, app)
        assert_not_found("certificate", f"{app}-auto-tls", app)
    else:
        issuer = kubectl_json("issuer", app, app)
        if mode == "selfSigned":
            assert issuer["spec"].get("selfSigned") == {}, issuer
            assert "acme" not in issuer["spec"], issuer
        else:
            assert "acme" in issuer["spec"], issuer
        assert kubectl_json("certificate", f"{app}-auto-tls", app)
    delete_if_exists(api, app)


@scenario("networking-selfsigned")
def networking_selfsigned():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    networking_tls_mode(api, "e2e-net-selfsigned", "selfSigned")


@scenario("networking-external")
def networking_external():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    networking_tls_mode(api, "e2e-net-external", "external")


@scenario("volumes-nfs")
def volumes_nfs():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-nfs")
    api.post(f"/v2/apps/{app}/volumes", {
        "name": "data", "type": "nfs", "size": "1G",
        "parameters": {"nfs": {
            "server": "nfs-server.drycc.svc", "path": "/nfsshare"}},
    })
    find_pv_for_claim(app, "data")
    kubectl_json("persistentvolumeclaim", "data", app)
    api.patch(f"/v2/apps/{app}/volumes/data/path", {"path": {"web": "/data"}})
    wait_deployment_mount(app, "web", "data", timeout=180)
    delete_if_exists(api, app)


@scenario("volumes-oss")
def volumes_oss():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-oss")
    api.post(f"/v2/apps/{app}/volumes", {
        "name": "objects", "type": "oss", "size": "1G",
        "parameters": {"oss": {
            "bucket": "e2e-bucket",
            "server": "http://drycc-storage.drycc.svc:9000",
            "access_key": env("E2E_STORAGE_ACCESS_KEY"),
            "secret_key": env("E2E_STORAGE_SECRET_KEY"),
            "backend": env("E2E_OSS_BACKEND", "mountpoint"), "path_style": True,
        }},
    })
    find_pv_for_claim(app, "objects")
    kubectl_json("persistentvolumeclaim", "objects", app)
    kubectl_json("secret", "objects-oss-creds", app)
    api.patch(f"/v2/apps/{app}/volumes/objects/path", {"path": {"web": "/objects"}})
    wait_deployment_mount(app, "web", "objects", timeout=300)
    pod = wait_mounted_pod_ready(app, "web", "objects", timeout=300)
    assert_file_roundtrip(
        app, "web", "/objects", "hello-e2e", pod=pod["metadata"]["name"])
    restart_deployment(app, "web")
    pod = wait_mounted_pod_ready(app, "web", "objects", timeout=300)
    assert_file_roundtrip(
        app, "web", "/objects", "hello-e2e", pod=pod["metadata"]["name"])
    assert_no_secret_in_pv_or_logs(app, "objects")
    delete_if_exists(api, app)


def assert_file_roundtrip(app, ptype, path, value, pod=None):
    target = f"{path}/e2e-roundtrip.txt"
    target_ref = pod or f"deployment/{app}-{ptype}"
    run_kubectl(
        "exec", target_ref, "-n", app, "--",
        "sh", "-c", f"set -e; printf '%s' '{value}' > {target}")
    output = run_kubectl(
        "exec", target_ref, "-n", app, "--", "cat", target)
    assert output == value, output


def restart_deployment(app, ptype):
    run_kubectl("rollout", "restart", f"deployment/{app}-{ptype}", "-n", app)
    run_kubectl(
        "rollout", "status", f"deployment/{app}-{ptype}", "-n", app,
        "--timeout=300s")


def assert_no_secret_in_pv_or_logs(app, volume):
    secret = env("E2E_STORAGE_SECRET_KEY")
    persistent_volume = find_pv_for_claim(app, volume)
    assert secret not in json.dumps(persistent_volume)
    logs = run_kubectl(
        "logs", "-n", "drycc", "-l", "app=drycc-storage-csi-mount",
        "--tail=200")
    assert secret not in logs
    for pod in kubectl_json("pods", None, "drycc")["items"]:
        labels = pod.get("metadata", {}).get("labels", {})
        if labels.get("app") != "drycc-storage-csi-mount":
            continue
        for container in pod.get("spec", {}).get("containers", []):
            command = container.get("command", []) + container.get("args", [])
            assert secret not in json.dumps(command)


def run_manage_command(command):
    return run_kubectl(
        "exec", "deployment/drycc-controller-api", "-n", "drycc", "--",
        "env", "LD_LIBRARY_PATH=/opt/drycc/python/lib",
        "/workspace/.venv/bin/python", "/workspace/manage.py", command)


def run_concurrent_archive_and_reconcile(api, app):
    start = threading.Barrier(3)

    def archive():
        start.wait()
        api.post(f"/v2/apps/{app}/archive")

    def reconcile():
        start.wait()
        run_manage_command("load_db_state_to_k8s")

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(archive), executor.submit(reconcile)]
        start.wait()
        for future in futures:
            future.result(timeout=180)


def assert_archived_deployment_if_present(app, replicas):
    deployment = kubectl_json_if_exists("deployment", f"{app}-web", app)
    if deployment is None:
        return
    assert deployment["spec"]["replicas"] == 0, deployment
    annotations = deployment["metadata"].get("annotations", {})
    restore = json.loads(annotations["drycc.dev/archive"])
    assert restore == {"spec": {"replicas": replicas}}, restore


def assert_archived_hpa_if_present(app):
    hpa = kubectl_json_if_exists("hpa", f"{app}-web", app)
    if hpa is None:
        return
    assert hpa["spec"]["minReplicas"] == 1, hpa
    assert hpa["spec"]["maxReplicas"] == 3, hpa
    scale_up = hpa["spec"].get("behavior", {}).get("scaleUp", {})
    assert scale_up.get("selectPolicy") == "Disabled", hpa
    annotations = hpa["metadata"].get("annotations", {})
    restore = json.loads(annotations["drycc.dev/archive"])
    behavior = restore.get("spec", {}).get("behavior", {})
    assert "scaleUp" in behavior, restore
    assert behavior["scaleUp"] is None or isinstance(behavior["scaleUp"], dict), restore


def usage_lines():
    output = run_kubectl(
        "exec", "deployment/passport-manager-stub", "-n", "drycc", "--",
        "sh", "-c", "cat /tmp/usage.jsonl 2>/dev/null || true")
    return [line for line in output.splitlines() if line.strip()]


def usage_count(app_id):
    return sum(1 for line in usage_lines() if app_id in line)


def wait_stub_usage(app_id, timeout):
    return wait_until(lambda: usage_count(app_id) > 0, timeout)


def set_quarter_cron_suspended(suspended):
    run_kubectl(
        "-n", "drycc", "patch", "cronjob", "drycc-controller-cronjob-quarter",
        "--type=merge", "-p", json.dumps({"spec": {"suspend": suspended}}))


@scenario("addons")
def addons():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = "e2e-addons"
    addon = "generic-abc123"
    workspace = workspace_name(app)
    addon_path = f"/v2/apps/{app}/addons/{addon}"
    ensure_workspace(api, workspace)
    try:
        api.delete(addon_path)
    except ApiError as error:
        if error.status != 404:
            raise
    delete_if_exists(api, app)
    create_app(api, app, workspace)
    try:
        addon_class = api.get("/v2/addon-classes/generic")
        assert addon_class["kind"] == "Generic"
        parameters = {
            "image": {"repository": "example.test/generic", "tag": "v1"},
            "replicas": 2,
        }
        payload = {"kind": "Generic", "plan": "micro", "parameters": parameters}
        status, created = api.request("PUT", addon_path, payload)
        assert status == 201, created
        assert created["kind"] == "Generic"
        assert "resource_plural" not in created
        xr = kubectl_json("generics", addon, app)
        assert xr["apiVersion"] == "addons.drycc.dev/v1"
        assert xr["kind"] == "Generic"
        assert xr["metadata"]["name"] == addon
        assert xr["metadata"]["namespace"] == app
        assert xr["spec"]["parameters"] == parameters
        assert xr["spec"]["defaults"] == {
            "imagePullPolicy": "IfNotPresent", "replicas": 1,
        }
        assert xr["spec"]["overrides"] == {
            "service": {"enabled": True, "type": "ClusterIP"},
        }

        status, repeated = api.request("PUT", addon_path, payload)
        assert status == 200, repeated
        repeated_xr = kubectl_json("generics", addon, app)
        assert repeated_xr["metadata"]["uid"] == xr["metadata"]["uid"]
        assert api.get(f"/v2/apps/{app}/addons")["count"] == 1

        updated_parameters = {
            "image": {"repository": "example.test/generic", "tag": "v2"},
        }
        payload["parameters"] = updated_parameters
        status, updated = api.request("PUT", addon_path, payload)
        assert status == 200, updated
        xr = kubectl_json("generics", addon, app)
        assert xr["spec"]["parameters"] == updated_parameters
        assert "replicas" not in xr["spec"]["parameters"]
        assert xr["spec"]["defaults"]["replicas"] == 1
        assert xr["spec"]["overrides"]["service"]["type"] == "ClusterIP"

        connection_secret = f"{addon}-connection"
        apply_manifest({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": connection_secret, "namespace": app},
            "stringData": {"host": "generic.example.test", "port": "6379"},
        })
        run_kubectl(
            "patch", "generics", addon, "-n", app,
            "--subresource=status", "--type=merge", "-p", json.dumps({
                "status": {"connectionSecretName": connection_secret},
            }))
        xr = kubectl_json("generics", addon, app)
        assert xr["status"]["connectionSecretName"] == connection_secret
        assert api.get(f"{addon_path}/connection") == {
            "host": "generic.example.test", "port": "6379",
        }

        with raises(ApiError) as error:
            api.delete(f"/v2/apps/{app}")
        assert error.value.status == 400
        status, _ = api.request("DELETE", addon_path)
        assert status == 204
        assert_resource_absent("generics", addon, app)
        assert api.get(f"/v2/apps/{app}/addons")["count"] == 0

        status, recreated = api.request("PUT", addon_path, payload)
        assert status == 201, recreated
        run_kubectl("delete", "generics", addon, "-n", app)
        status, _ = api.request("DELETE", addon_path)
        assert status == 204
        assert api.get(f"/v2/apps/{app}/addons")["count"] == 0
    finally:
        try:
            api.delete(addon_path)
        except ApiError as error:
            if error.status != 404:
                raise
        delete_if_exists(api, app)


@scenario("usage-outbox")
def usage_outbox():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    workspace = "e2eusage"
    ensure_workspace(api, workspace)
    delete_if_exists(api, "e2e-usage")
    try:
        set_quarter_cron_suspended(True)
        app = create_app(api, "e2e-usage", workspace)
        api.post(f"/v2/apps/e2e-usage/volumes", {
            "name": "usage-vol", "type": "nfs", "size": "1G",
            "parameters": {"nfs": {
                "server": "nfs-server.drycc.svc", "path": "/nfsshare"}},
        })
        wait_stub_usage(app["uuid"], timeout=180)
        assert any('"identifier"' in line for line in usage_lines())
        before = usage_count(app["uuid"])
        run_manage_command("upload_pending_usage")
        after = usage_count(app["uuid"])
        assert after == before, (before, after)
        run_manage_command("upload_pending_usage")
        assert usage_count(app["uuid"]) == after
    finally:
        set_quarter_cron_suspended(False)
        delete_if_exists(api, "e2e-usage")


@scenario("reconcile")
def reconcile():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-reconcile")

    # Patch the main resource to bypass the scale-subresource admission mirror.
    # No HPA exists yet, so nothing else can correct this direct scale operation.
    set_quarter_cron_suspended(True)
    try:
        run_kubectl(
            "-n", app, "patch", "deployment", f"{app}-web",
            "--type=merge", "-p", '{"spec":{"replicas":2}}')
        updated = api.get(f"/v2/apps/{app}")["updated"]

        def run_daily_reconcile():
            run_manage_command("load_db_state_to_k8s")
            assert api.get(f"/v2/apps/{app}")["updated"] == updated

        assert deployment_replicas(app, "web") == 2
        assert api.get(f"/v2/apps/{app}")["structure"]["web"] == 1
        run_daily_reconcile()
        assert deployment_replicas(app, "web") == 2

        run_manage_command("sync_app_replicas")
        wait_app_structure(api, app, "web", 2, timeout=180)
    finally:
        set_quarter_cron_suspended(False)

    run_kubectl("-n", app, "delete", "deployment", f"{app}-web")
    run_daily_reconcile()
    wait_deployment_replicas(app, "web", 2, timeout=180)
    run_kubectl("-n", app, "delete", "httproute", app)
    run_daily_reconcile()
    wait_until(lambda: kubectl_json("httproute", app, app), 180)

    api.post(f"/v2/apps/{app}/settings", {
        "autoscale": {"web": {"min": 1, "max": 3, "cpu_percent": 50}}})
    wait_hpa(app, "web", 1, 3, timeout=120)
    run_kubectl("-n", app, "delete", "hpa", f"{app}-web")
    run_daily_reconcile()
    wait_hpa(app, "web", 1, 3, timeout=180)

    behavior = {
        "scaleUp": {
            "selectPolicy": "Max",
            "stabilizationWindowSeconds": 30,
            "policies": [{"type": "Percent", "value": 50, "periodSeconds": 60}],
        },
        "scaleDown": {
            "selectPolicy": "Min",
            "stabilizationWindowSeconds": 120,
            "policies": [{"type": "Pods", "value": 1, "periodSeconds": 60}],
        },
    }
    archive = json.dumps(
        {"spec": {"behavior": {"scaleUp": behavior["scaleUp"]}}},
        separators=(",", ":"))
    run_kubectl(
        "-n", app, "patch", "horizontalpodautoscalers.v2.autoscaling", f"{app}-web",
        "--type=merge", "-p", json.dumps({
            "metadata": {
                "annotations": {
                    "drycc.dev/archive": archive,
                    "e2e.drycc.dev/preserved": "annotation",
                },
                "labels": {"e2e.drycc.dev/preserved": "label"},
            },
            "spec": {"maxReplicas": 5, "behavior": behavior},
        }))
    run_daily_reconcile()
    hpa = wait_hpa(app, "web", 1, 3, timeout=180)
    assert hpa["apiVersion"] == "autoscaling/v2"
    assert hpa["spec"]["behavior"] == behavior
    assert hpa["metadata"]["annotations"]["drycc.dev/archive"] == archive
    assert hpa["metadata"]["annotations"]["e2e.drycc.dev/preserved"] == "annotation"
    assert hpa["metadata"]["labels"]["e2e.drycc.dev/preserved"] == "label"

    # Remove synthetic archive state before exercising the real archive lifecycle.
    run_kubectl(
        "-n", app, "patch", "horizontalpodautoscalers.v2.autoscaling", f"{app}-web",
        "--type=merge", "-p", json.dumps({
            "metadata": {"annotations": {"drycc.dev/archive": None}},
            "spec": {"behavior": None},
        }))

    # Either reconcile creates first and archive archives that exact object, or
    # archive wins and reconcile creates nothing. Both orders must be safe.
    run_kubectl("-n", app, "delete", "deployment", f"{app}-web")
    run_concurrent_archive_and_reconcile(api, app)
    assert_archived_deployment_if_present(app, 2)
    assert_archived_hpa_if_present(app)
    api.post(f"/v2/apps/{app}/unarchive")
    run_daily_reconcile()
    wait_deployment_replicas(app, "web", 2, timeout=180)
    wait_hpa(app, "web", 1, 3, timeout=180)

    # Repeat with a desired-but-missing HPA. No enabled, unannotated HPA may
    # survive in the archived namespace regardless of which call wins.
    run_kubectl("-n", app, "delete", "hpa", f"{app}-web")
    run_concurrent_archive_and_reconcile(api, app)
    assert_archived_deployment_if_present(app, 2)
    assert_archived_hpa_if_present(app)
    api.post(f"/v2/apps/{app}/unarchive")
    run_daily_reconcile()
    wait_deployment_replicas(app, "web", 2, timeout=180)
    wait_hpa(app, "web", 1, 3, timeout=180)

    api.post(f"/v2/apps/{app}/archive")
    archived_hpa = kubectl_json("hpa", f"{app}-web", app)
    assert "drycc.dev/archive" in archived_hpa["metadata"]["annotations"]
    run_kubectl("-n", app, "delete", "deployment", f"{app}-web")
    run_manage_command("load_db_state_to_k8s")
    assert_resource_absent("deployment", f"{app}-web", app)
    current_hpa = kubectl_json("hpa", f"{app}-web", app)
    assert current_hpa["spec"]["behavior"] == archived_hpa["spec"]["behavior"]
    assert current_hpa["metadata"]["annotations"] == archived_hpa["metadata"]["annotations"]
    delete_if_exists(api, app)


def assert_resource_absent(kind, name, namespace):
    output = run_kubectl(
        "get", kind, name, "-n", namespace, "--ignore-not-found", "-o", "name")
    assert output == "", output


@scenario("sync-replicas")
def sync_replicas():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    app = prepare_deployed_app(api, "e2e-sync")
    try:
        set_quarter_cron_suspended(True)
        run_kubectl(
            "-n", app, "patch", "deployment", f"{app}-web",
            "--type=merge", "-p", '{"spec":{"replicas":4}}')
        run_manage_command("sync_app_replicas")
        wait_app_structure(api, app, "web", 4, timeout=180)
        deployment = kubectl_json("deployment", f"{app}-web", app)
        assert deployment["spec"]["replicas"] == 4
    finally:
        set_quarter_cron_suspended(False)
        delete_if_exists(api, app)


@scenario("namespace-cleanup")
def namespace_cleanup():
    api = Api(env("DRYCC_API_URL"), env("DRYCC_TOKEN"))
    active = "e2e-ns-active"
    orphan = "e2e-ns-orphan"
    unmanaged = "e2e-ns-unmanaged"
    no_managed_by = "e2e-ns-no-managed"
    mismatched = "e2e-ns-mismatch"
    raw_namespaces = (orphan, unmanaged, no_managed_by, mismatched)
    ensure_workspace(api, workspace_name(active))
    delete_if_exists(api, active)
    try:
        for name in raw_namespaces:
            run_kubectl(
                "delete", "namespace", name, "--ignore-not-found", "--wait=false")
        create_app(api, active, workspace_name(active))
        for name in raw_namespaces:
            run_kubectl("create", "namespace", name)

        for name in (orphan, no_managed_by, mismatched):
            run_kubectl("label", "namespace", name, "heritage=drycc")
        run_kubectl("label", "namespace", orphan, f"drycc.dev/app={orphan}")
        run_kubectl("label", "namespace", no_managed_by, f"drycc.dev/app={no_managed_by}")
        run_kubectl("label", "namespace", mismatched, "drycc.dev/app=e2e-other-owner")
        run_kubectl(
            "annotate", "namespace", orphan, "app.kubernetes.io/managed-by=drycc")
        run_kubectl(
            "annotate", "namespace", mismatched, "app.kubernetes.io/managed-by=drycc")

        output = run_manage_command("cleanup_app_namespaces")
        assert "failed=0" in output, output
        wait_namespace_gone(orphan, 120)
        for name in (active, unmanaged, no_managed_by, mismatched):
            kubectl_json("namespace", name)
    finally:
        delete_if_exists(api, active)
        for name in raw_namespaces:
            run_kubectl(
                "delete", "namespace", name, "--ignore-not-found", "--wait=false")


def main():
    if len(sys.argv) != 2:
        print("usage: e2e_client.py <scenario>", file=sys.stderr)
        return 2
    name = sys.argv[1]
    if name == "--list":
        print("\n".join(sorted(SCENARIOS)))
        return 0
    function = SCENARIOS.get(name)
    if function is None:
        print(f"unknown scenario: {name}", file=sys.stderr)
        return 2
    function()
    return 0


if __name__ == "__main__":
    sys.exit(main())