#!/usr/bin/env bash
# Shared helpers for the Controller E2E suite.
#
# This file is sourced by controller-e2e.sh. It intentionally does not enable
# `set -e`; the orchestrator owns shell options.

if [ -z "${E2E_TMP:-}" ]; then
  E2E_TMP=$(mktemp -d "${TMPDIR:-/tmp}/drycc-controller-e2e.XXXXXX")
fi
mkdir -p "$E2E_TMP/bin"

STORAGE_ACCESS_KEY=${STORAGE_ACCESS_KEY:-e2e-access-key}
STORAGE_SECRET_KEY=${STORAGE_SECRET_KEY:-e2e-secret-key-7c0f9a2b4d}
export E2E_STORAGE_ACCESS_KEY="$STORAGE_ACCESS_KEY"
export E2E_STORAGE_SECRET_KEY="$STORAGE_SECRET_KEY"

log() { printf '\033[32m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mWARN: %s\033[0m\n' "$*" >&2; }
fail() {
  printf '\033[31mFAIL: %s\033[0m\n' "$*" >&2
  dump_diagnostics
  exit 1
}

require_cmd() {
  local name
  for name in "$@"; do
    if ! command -v "$name" > /dev/null 2>&1; then
      fail "required command not found: $name"
    fi
  done
}

# wait_for <timeout-seconds> <command...>
wait_for() {
  local timeout=$1
  shift
  local deadline=$((SECONDS + timeout))
  until "$@"; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      return 1
    fi
    sleep 2
  done
}

# kind_load_retry <archive>
kind_load_retry() {
  local archive=$1
  local attempt
  for attempt in 1 2 3; do
    if kind load image-archive "$archive" --name "$CLUSTER"; then
      return 0
    fi
    warn "kind load failed, retry $attempt/3"
    sleep 3
  done
  return 1
}

setup_kind() {
  local kind_version=${KIND_VERSION:-v0.33.0}
  if ! command -v kind > /dev/null 2>&1; then
    log "install kind $kind_version"
    curl -fsSL --retry 3 -o "$E2E_TMP/bin/kind" \
      "https://kind.sigs.k8s.io/dl/${kind_version}/kind-linux-amd64"
    chmod +x "$E2E_TMP/bin/kind"
  fi
  if [ "${E2E_REUSE:-0}" = "1" ] && kind get clusters 2> /dev/null | grep -qx "$CLUSTER"; then
    log "reuse kind cluster $CLUSTER"
    return
  fi
  log "create kind cluster $CLUSTER"
  log "runner: cpus=$(nproc 2>/dev/null || echo unknown) mem_kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo unknown)"
  local config="$E2E_TMP/kind-$CLUSTER.yaml"
  cat > "$config" << EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
EOF
  if [ -e /dev/fuse ]; then
    cat >> "$config" << EOF
  extraMounts:
  - hostPath: /dev/fuse
    containerPath: /dev/fuse
EOF
  fi
  kind create cluster --name "$CLUSTER" --config "$config" --kubeconfig "$KUBECONFIG" \
    || fail "kind cluster creation failed; check the exec runner CPU/memory/disk"
  kubectl wait --for=condition=Ready nodes --all --timeout=180s
}

preload_images() {
  local images=(
    "$DEV_REGISTRY/drycc/python-dev:latest"
    "docker.io/library/postgres:17-alpine"
    "docker.io/valkey/valkey:8-alpine"
    "docker.io/library/busybox:1.37"
  )
  local image archive
  for image in "${images[@]}"; do
    podman image exists "$image" || podman pull "$image"
    archive="$E2E_TMP/$(echo "$image" | tr '/:' '__').tar"
    podman save --format docker-archive -o "$archive" "$image" > /dev/null
    kind_load_retry "$archive"
    rm -f "$archive"
  done
}

build_and_load() {
  # shellcheck disable=SC2153  # VERSION is exported by controller-e2e.sh
  local image="$DEV_REGISTRY/drycc/controller:$VERSION"
  local archive="$E2E_TMP/controller-image-$CLUSTER.tar"
  log "build controller image $image"
  DRYCC_REGISTRY="$DEV_REGISTRY" VERSION="$VERSION" make -C "$REPO_ROOT" podman-build
  podman save --format docker-archive -o "$archive" "$image" > /dev/null
  kind_load_retry "$archive"
  rm -f "$archive"

  local sample_image="$DEV_REGISTRY/drycc/controller-e2e-sample:$VERSION"
  log "build sample app image $sample_image"
  podman build -t "$sample_image" "$SCRIPT_DIR/sample-app" > /dev/null
  archive="$E2E_TMP/sample-image-$CLUSTER.tar"
  podman save --format docker-archive -o "$archive" "$sample_image" > /dev/null
  kind_load_retry "$archive"
  rm -f "$archive"
  export E2E_SAMPLE_IMAGE="$sample_image"

  preload_images
}

build_upgrade_migration_fixture() {
  local fixture_dir="$E2E_TMP/upgrade-migration"
  local base_image="$DEV_REGISTRY/drycc/controller:$VERSION"
  E2E_UPGRADE_IMAGE_TAG="$VERSION-pending-migration"
  local target_image="$DEV_REGISTRY/drycc/controller:$E2E_UPGRADE_IMAGE_TAG"
  local archive="$E2E_TMP/controller-upgrade-migration-$CLUSTER.tar"
  mkdir -p "$fixture_dir"
  E2E_UPGRADE_MIGRATION=$(python3 - "$REPO_ROOT/rootfs/api/migrations" "$fixture_dir" <<'PY'
from pathlib import Path
import sys

migrations_dir = Path(sys.argv[1])
fixture_dir = Path(sys.argv[2])
latest = max(
    migrations_dir.glob('[0-9][0-9][0-9][0-9]_*.py'),
    key=lambda path: int(path.name.split('_', 1)[0]),
)
migration_name = (
    f"{int(latest.name.split('_', 1)[0]) + 1:04d}_e2e_upgrade_readiness"
)
(fixture_dir / f'{migration_name}.py').write_text(
    f"""from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [('api', '{latest.stem}')]
    operations = [
        migrations.RunPython(migrations.RunPython.noop, migrations.RunPython.noop),
    ]
"""
)
print(migration_name)
PY
)
  export E2E_UPGRADE_IMAGE_TAG E2E_UPGRADE_MIGRATION
  cat > "$fixture_dir/Dockerfile" << EOF
FROM $base_image
COPY --chown=1001:1001 $E2E_UPGRADE_MIGRATION.py /workspace/api/migrations/$E2E_UPGRADE_MIGRATION.py
EOF
  log "build target-only pending-migration image $target_image"
  podman build -t "$target_image" "$fixture_dir" > /dev/null
  podman save --format docker-archive -o "$archive" "$target_image" > /dev/null
  kind_load_retry "$archive"
  rm -f "$archive"
}

install_gateway_crds() {
  local version=${GATEWAY_API_VERSION:-v1.7.0}
  log "install Gateway API CRDs $version"
  kubectl apply -f \
    "https://github.com/kubernetes-sigs/gateway-api/releases/download/${version}/standard-install.yaml"
  kubectl wait --for=condition=Established \
    crd/gateways.gateway.networking.k8s.io --timeout=120s
  kubectl wait --for=condition=Established \
    crd/httproutes.gateway.networking.k8s.io --timeout=120s
}

install_cert_manager_crds() {
  local version=${CERT_MANAGER_VERSION:-v1.21.3}
  log "install cert-manager CRDs $version"
  kubectl apply -f \
    "https://github.com/cert-manager/cert-manager/releases/download/${version}/cert-manager.crds.yaml"
  kubectl wait --for=condition=Established \
    crd/issuers.cert-manager.io --timeout=120s
  kubectl wait --for=condition=Established \
    crd/certificates.cert-manager.io --timeout=120s
}

install_addon_fixtures() {
  local api_chart=${E2E_ADDON_API_CHART:-$REPO_ROOT/../api/charts/api}
  if [ ! -f "$api_chart/Chart.yaml" ]; then
    fail "shared Addon API chart not found: $api_chart"
  fi
  log "install shared Addon API from $api_chart and Generic fixture"
  helm template drycc-addons-api "$api_chart" | kubectl apply -f -
  kubectl wait --for=condition=Established \
    crd/addonclasses.addons.drycc.dev --timeout=120s
  kubectl apply -f - <<'EOF'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: generics.addons.drycc.dev
spec:
  group: addons.drycc.dev
  scope: Namespaced
  names:
    plural: generics
    singular: generic
    kind: Generic
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              properties:
                defaults:
                  type: object
                  x-kubernetes-preserve-unknown-fields: true
                parameters:
                  type: object
                  x-kubernetes-preserve-unknown-fields: true
                overrides:
                  type: object
                  x-kubernetes-preserve-unknown-fields: true
            status:
              type: object
              properties:
                connectionSecretName:
                  type: string
      subresources:
        status: {}
---
apiVersion: addons.drycc.dev/v1
kind: AddonClass
metadata:
  name: generic
spec:
  description: Generic Controller contract fixture
  storageModel: custom
  visiblePaths: [name, description, allowCreate, allowUpdate]
  targetResource:
    apiVersion: addons.drycc.dev/v1
    kind: Generic
    plural: generics
  plans:
    - name: micro
      description: Explicit plural contract fixture
      defaults:
        imagePullPolicy: IfNotPresent
        replicas: 1
      overrides:
        service:
          enabled: true
          type: ClusterIP
      allowCreate: [image.repository, image.tag, replicas]
      allowUpdate: [image.tag, replicas]
EOF
  kubectl wait --for=condition=Established \
    crd/generics.addons.drycc.dev --timeout=120s
}

install_deps() {
  log "install PostgreSQL and Valkey fixtures"
  kubectl create namespace drycc --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -f "$SCRIPT_DIR/deps.yaml"
  kubectl -n drycc rollout status deployment/postgres --timeout=180s
  kubectl -n drycc rollout status deployment/valkey --timeout=180s
  kubectl -n drycc rollout status deployment/quickwit-stub --timeout=120s
}

install_nfs_fixture() {
  local image="docker.io/itsthenetwork/nfs-server-alpine:12"
  local archive
  archive="$E2E_TMP/$(echo "$image" | tr '/:' '__').tar"
  log "install NFS fixture"
  podman image exists "$image" || podman pull "$image"
  podman save --format docker-archive -o "$archive" "$image" > /dev/null
  kind_load_retry "$archive"
  rm -f "$archive"
  kubectl apply -f "$SCRIPT_DIR/nfs.yaml"
  kubectl -n drycc rollout status deployment/nfs-server --timeout=120s
}

install_controller() {
  local chart_dir=${1:-$REPO_ROOT/charts/controller}
  if [ "$#" -gt 0 ]; then
    shift
  fi
  log "install Controller chart $chart_dir ($VERSION)"
  helm dependency build "$chart_dir" > /dev/null
  local usage_args=()
  if [ "${ENABLE_USAGE_STUB:-0}" = "1" ]; then
    usage_args=(
      --set passportUrl=http://passport-manager-stub.drycc.svc:8080
      --set passportKey=stub --set passportSecret=stub
      --set passportScopes=stub
      --set workflowManagerUrl=http://passport-manager-stub.drycc.svc:8080
    )
  fi
  local helm_args=(
    upgrade --install drycc-controller "$chart_dir"
    --namespace drycc --create-namespace
    -f "$SCRIPT_DIR/values.yaml"
    --set imageRegistry="$DEV_REGISTRY" --set imageOrg=drycc
    --set imageTag="$VERSION" --set imagePullPolicy=IfNotPresent
    --set appImagePullPolicy=IfNotPresent
    --set appGatewayClass=e2e
    --set databaseUrl="postgres://postgres:postgres@postgres.drycc.svc:5432/controller"
    --set databaseReplicaUrl="postgres://postgres:postgres@postgres.drycc.svc:5432/controller"
    --set valkeyUrl="redis://valkey.drycc.svc:6379/0"
    --set database.enabled=false --set valkey.enabled=false
    --set passport.enabled=false --set victoriametrics.enabled=false
    # The e2e Passport is a plain-HTTP stub, so no platform certificate or CA
    # bundle is involved; acme disables the self-signed CA injection by default.
    --set "global.certificateIssuer=${E2E_ISSUER_MODE:-acme}"
    --set registry.enabled=true
    --set environment.DRYCC_CONTROLLER_THROTTLE_RATES_USER=10000/min
    --set environment.DRYCC_CONTROLLER_THROTTLE_RATES_ANON=10000/min
    --set environment.DRYCC_WORKSPACE_MAX_APPS=2
    "${usage_args[@]}"
    "$@"
    --wait --timeout "${E2E_HELM_TIMEOUT:-600s}"
  )
  helm "${helm_args[@]}"
  if ! kubectl get mutatingwebhookconfiguration drycc-controller-mutate \
    > /dev/null 2>&1; then
    warn "mutate webhook missing after upgrade; forcing recreation"
    helm "${helm_args[@]}" --force
  fi
  # ConfigMap-only changes (templates, throttle rates) do not roll Pods.
  kubectl -n drycc rollout restart deployment/drycc-controller-api \
    deployment/drycc-controller-celery deployment/drycc-controller-metric \
    deployment/drycc-controller-mutate > /dev/null
  kubectl -n drycc rollout status deployment/drycc-controller-api --timeout=300s
  kubectl -n drycc rollout status deployment/drycc-controller-celery --timeout=300s
  kubectl -n drycc rollout status deployment/drycc-controller-metric --timeout=300s
  kubectl -n drycc rollout status deployment/drycc-controller-mutate --timeout=300s
  # The webhook uses failurePolicy: Fail; wait for its Service endpoints so an
  # early scale request cannot race the mutate Pod becoming reachable.
  wait_for 120 bash -c \
    'kubectl -n drycc get endpoints drycc-controller-mutate -o jsonpath="{.subsets[*].addresses[*].ip}" 2>/dev/null | grep -q .'
}

install_usage_stub() {
  local image="$DEV_REGISTRY/drycc/controller-e2e-stub:$VERSION"
  local archive="$E2E_TMP/stub-image-$CLUSTER.tar"
  log "install passport/manager stub"
  podman build -t "$image" "$SCRIPT_DIR/stub" > /dev/null
  podman save --format docker-archive -o "$archive" "$image" > /dev/null
  kind_load_retry "$archive"
  rm -f "$archive"
  kubectl apply -f - << EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: passport-manager-stub
  namespace: drycc
  labels:
    heritage: drycc
    component: e2e-passport-manager
spec:
  replicas: 1
  selector:
    matchLabels:
      component: e2e-passport-manager
  template:
    metadata:
      labels:
        component: e2e-passport-manager
    spec:
      containers:
      - name: stub
        image: $image
        imagePullPolicy: IfNotPresent
        ports:
        - name: http
          containerPort: 8080
        readinessProbe:
          httpGet:
            path: /healthz
            port: 8080
          initialDelaySeconds: 2
          periodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: passport-manager-stub
  namespace: drycc
  labels:
    heritage: drycc
    component: e2e-passport-manager
spec:
  selector:
    component: e2e-passport-manager
  ports:
  - name: http
    port: 8080
    targetPort: http
EOF
  kubectl -n drycc rollout status deployment/passport-manager-stub --timeout=120s
}

prepare_environment() {
  require_cmd podman kubectl helm git curl python3
  setup_kind
  build_and_load
  install_gateway_crds
  install_cert_manager_crds
  install_deps
  if [ "${ENABLE_USAGE_STUB:-0}" = "1" ]; then
    install_usage_stub
  fi
  install_controller "${E2E_INITIAL_CHART:-$REPO_ROOT/charts/controller}"
}

install_storage() {
  local tag=${STORAGE_IMAGE_TAG:-canary}
  local src=${STORAGE_SRC:-$E2E_TMP/storage}
  local ref=${STORAGE_REF:-main}
  require_cmd rclone
  if [ ! -e /dev/fuse ]; then
    fail "OSS volumes require /dev/fuse on the kind node"
  fi
  if [ ! -d "$src/charts/storage" ]; then
    log "clone drycc/storage ($ref)"
    git clone --depth 1 --branch "$ref" https://github.com/drycc/storage "$src" > /dev/null 2>&1
  fi
  local images=(
    "$DEV_REGISTRY/drycc/storage:$tag"
    "registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.15.0"
    "registry.k8s.io/sig-storage/livenessprobe:v2.16.0"
  )
  local image archive
  for image in "${images[@]}"; do
    podman image exists "$image" || podman pull "$image"
    archive="$E2E_TMP/$(echo "$image" | tr '/:' '__').tar"
    podman save --format docker-archive -o "$archive" "$image" > /dev/null
    kind_load_retry "$archive"
    rm -f "$archive"
  done
  log "install storage chart with CSI"
  helm dependency build "$src/charts/storage" > /dev/null
  helm upgrade --install drycc-storage "$src/charts/storage" \
    --namespace drycc \
    --set replicas=2 --set zones=1 --set drivesPerNode=1 \
    --set otelcolResources.limits.memory=512Mi \
    --set imageRegistry="$DEV_REGISTRY" --set imageOrg=drycc \
    --set imageTag="$tag" --set imagePullPolicy=IfNotPresent \
    --set accesskey="$STORAGE_ACCESS_KEY" --set secretkey="$STORAGE_SECRET_KEY" \
    --set csi.enabled=true --wait --timeout 600s
  kubectl -n drycc rollout status statefulset/drycc-storage --timeout=300s
  kubectl -n drycc rollout status daemonset/drycc-storage-csi --timeout=300s
}

create_storage_bucket() {
  local bucket=${1:-e2e-bucket}
  log "create storage bucket $bucket"
  kubectl -n drycc port-forward svc/drycc-storage 19000:9000 > /dev/null 2>&1 &
  local forward_pid=$!
  if ! wait_for 60 bash -c 'exec 3<>/dev/tcp/127.0.0.1/19000'; then
    kill "$forward_pid" 2> /dev/null
    fail "storage service did not become reachable"
  fi
  RCLONE_CONFIG_STORAGE_TYPE=s3 \
  RCLONE_CONFIG_STORAGE_PROVIDER=Other \
  RCLONE_CONFIG_STORAGE_ENDPOINT=http://127.0.0.1:19000 \
  RCLONE_CONFIG_STORAGE_ACCESS_KEY_ID="$STORAGE_ACCESS_KEY" \
  RCLONE_CONFIG_STORAGE_SECRET_ACCESS_KEY="$STORAGE_SECRET_KEY" \
    rclone mkdir "storage:$bucket" || true
  kill "$forward_pid" 2> /dev/null
}

start_port_forward() {
  log "port-forward Controller API"
  kubectl -n drycc port-forward service/drycc-controller-api 8000:80 > /dev/null 2>&1 &
  PORT_FORWARD_PID=$!
  export DRYCC_API_URL=${DRYCC_API_URL:-http://127.0.0.1:8000}
  if ! wait_for 60 curl -fsS "$DRYCC_API_URL/healthz" > /dev/null; then
    fail "Controller API did not become reachable at $DRYCC_API_URL"
  fi
}

restart_port_forward() {
  # A Service port-forward does not reliably survive replacement of its backend
  # Pod during upgrade or rollback. Reconnect before the next API scenario.
  if [ -n "${PORT_FORWARD_PID:-}" ]; then
    kill "$PORT_FORWARD_PID" 2> /dev/null || true
    wait "$PORT_FORWARD_PID" 2> /dev/null || true
  fi
  start_port_forward
}

seed_user() {
  kubectl -n drycc exec deployment/drycc-controller-api -- \
    env LD_LIBRARY_PATH=/opt/drycc/python/lib \
    /workspace/.venv/bin/python /workspace/manage.py shell -c '
from django.contrib.auth import get_user_model
from api.models.base import Token
User = get_user_model()
user = User.objects.filter(username="e2e").first()
if user is None:
    last_id = User.objects.order_by("-id").values_list("id", flat=True).first() or 0
    user = User.objects.create(
        id=last_id + 1, username="e2e", email="e2e@example.test", is_active=True)
if not user.is_active:
    user.is_active = True
    user.save(update_fields=["is_active"])
token = Token.objects.filter(owner=user).first()
if token is None:
    token = Token.objects.create(owner=user, oauth={
        "access_token": "e2e", "expires_in": 604800,
        "token_type": "Bearer", "scope": "openid", "refresh_token": "e2e"})
print(token.key)
' 2> /dev/null | tail -n 1
}

prepare_test_access() {
  wait_for_webhook
  start_port_forward
  DRYCC_TOKEN=$(seed_user)
  if [ -z "$DRYCC_TOKEN" ]; then
    fail "failed to seed a Controller API token"
  fi
  export DRYCC_TOKEN
}

wait_for_webhook() {
  log "probe mutate webhook"
  kubectl create namespace e2e-webhook-probe --dry-run=client -o yaml | kubectl apply -f - > /dev/null
  kubectl label namespace e2e-webhook-probe drycc.dev/app=e2e-webhook-probe --overwrite > /dev/null
  kubectl -n e2e-webhook-probe create deployment probe \
    --image=docker.io/library/busybox:1.37 --replicas=1 \
    -- sh -c 'sleep 3600' > /dev/null 2>&1 || true
  if ! wait_for 180 bash -c \
    'kubectl -n e2e-webhook-probe scale deployment probe --replicas=2 >/dev/null 2>&1'; then
    fail "mutate webhook did not become callable"
  fi
  # failurePolicy: Ignore lets the scale succeed even when the webhook is down;
  # require the mutate Pod to have received the admission request.
  if ! wait_for 60 bash -c \
    'kubectl -n drycc logs deployment/drycc-controller-mutate --since=60s 2>/dev/null | grep -q "POST /v2/mutate"'; then
    fail "mutate webhook did not receive the probe scale"
  fi
  kubectl delete namespace e2e-webhook-probe --wait=true > /dev/null 2>&1
}

dump_diagnostics() (
  trap - ERR
  set +e
  local dir="$E2E_TMP/diagnostics"
  mkdir -p "$dir"
  printf '\n===== diagnostics (%s) =====\n' "$dir" >&2
  if [ -n "${CLUSTER:-}" ] && command -v kubectl > /dev/null 2>&1 \
    && [ -f "${KUBECONFIG:-}" ]; then
    kubectl get all -A > "$dir/all.txt" 2>&1
    kubectl -n drycc get events --sort-by=.lastTimestamp > "$dir/events.txt" 2>&1
    kubectl -n drycc logs deployment/drycc-controller-api --tail=300 > "$dir/api.log" 2>&1
    for queue in low middle high; do
      kubectl -n drycc logs deployment/drycc-controller-celery \
        -c "drycc-controller-celery-$queue" --tail=300 > "$dir/celery-$queue.log" 2>&1
    done
    kubectl get mutatingwebhookconfiguration -o yaml > "$dir/webhooks.yaml" 2>&1
    kubectl get gateway,httproute,listenerset -A -o yaml > "$dir/networking.yaml" 2>&1
    kubectl get pv,pvc,secret -A -o yaml > "$dir/storage.yaml" 2>&1
    tail -20 "$dir/all.txt" >&2
    tail -20 "$dir/api.log" >&2
  fi
  return 0
)

cleanup() {
  trap - ERR
  set +e
  if [ -n "${PORT_FORWARD_PID:-}" ]; then
    kill "$PORT_FORWARD_PID" 2> /dev/null
    PORT_FORWARD_PID=
  fi
  if [ "${E2E_KEEP:-0}" != "1" ] && [ "${E2E_REUSE:-0}" != "1" ] && [ -n "${CLUSTER:-}" ]; then
    # Remove the observational mutate webhook before deleting the namespace.
    # the cluster so namespace teardown cannot block on a missing mutate Pod.
    if command -v kubectl > /dev/null 2>&1; then
      kubectl delete mutatingwebhookconfiguration "${CLUSTER}-controller-mutate" --ignore-not-found > /dev/null 2>&1
      kubectl delete mutatingwebhookconfiguration drycc-controller-mutate --ignore-not-found > /dev/null 2>&1
    fi
    kind delete cluster --name "$CLUSTER" --kubeconfig "${KUBECONFIG:-}" 2> /dev/null
    [ -n "${KUBECONFIG:-}" ] && rm -f "$KUBECONFIG"
  fi
  if [ "${E2E_KEEP:-0}" != "1" ] && [ -n "${E2E_TMP:-}" ]; then
    rm -rf "$E2E_TMP"
  fi
}