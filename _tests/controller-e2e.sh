#!/usr/bin/env bash
# Controller component E2E orchestrator.
#
# Usage:
#   _tests/controller-e2e.sh --list
#   _tests/controller-e2e.sh [--only <scenario>]
#
# Environment:
#   PROFILE        core (default) or extended
#   E2E_REUSE=1    reuse a fixed kind cluster for development
#   E2E_KEEP=1     keep the cluster and artifacts when the run fails
#   E2E_ONLY       run one scenario
set -Eeuo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=/dev/null
source "$SCRIPT_DIR/e2e_lib.sh"

PROFILE=${PROFILE:-core}
E2E_REUSE=${E2E_REUSE:-0}
E2E_KEEP=${E2E_KEEP:-0}
E2E_ONLY=${E2E_ONLY:-}
: "${DEV_REGISTRY:?DEV_REGISTRY must be set by Woodpecker; no default is allowed}"
: "${CODENAME:?CODENAME must be set by Woodpecker; no default is allowed}"
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
VERSION=${VERSION:-git-$(git -C "$REPO_ROOT" rev-parse --short HEAD 2> /dev/null || echo local)}
BACKEND=${BACKEND:-mountpoint}
export DEV_REGISTRY CODENAME VERSION
export E2E_OSS_BACKEND="$BACKEND"

if [ "${E2E_REUSE:-0}" = "1" ]; then
  CLUSTER=${CLUSTER:-drycc-controller-e2e-dev}
  mkdir -p "$HOME/.cache/drycc-controller-e2e"
  export KUBECONFIG=${KUBECONFIG:-$HOME/.cache/drycc-controller-e2e/kubeconfig-$CLUSTER}
else
  CLUSTER=${CLUSTER:-drycc-controller-e2e-$$-$(date +%s)}
  export KUBECONFIG=${KUBECONFIG:-$E2E_TMP/kubeconfig}
fi
export CLUSTER KUBECONFIG
export PATH="$E2E_TMP/bin:$PATH"
if ! command -v docker > /dev/null 2>&1 && command -v podman > /dev/null 2>&1; then
  export KIND_EXPERIMENTAL_PROVIDER=podman
fi

CORE_SCENARIOS=(install auth app-lifecycle deploy-scale admission archive resource-quota upgrade-job)
EXTENDED_SCENARIOS=(addons networking networking-selfsigned networking-external volumes-nfs volumes-oss usage-outbox reconcile sync-replicas namespace-cleanup)

scenario_install() {
  kubectl -n drycc rollout status deployment/drycc-controller-api --timeout=300s
  kubectl -n drycc rollout status deployment/drycc-controller-celery --timeout=300s
  kubectl -n drycc rollout status deployment/drycc-controller-mutate --timeout=300s
  kubectl -n drycc wait --for=condition=complete job/drycc-controller-job-upgrade \
    --timeout=300s
  if [ -n "$(kubectl -n drycc get job drycc-controller-job-upgrade \
    -o jsonpath='{.metadata.annotations.helm\.sh/hook}')" ]; then
    fail "install-time migration Job must not be a post-install hook"
  fi
  [ "$(kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -tAc \
    "SELECT disabled FROM api_limitspec WHERE id = 'std1'")" = "f" ]
  kubectl get mutatingwebhookconfiguration drycc-controller-mutate \
    -o jsonpath='{.webhooks[0].clientConfig.caBundle}' | grep -q .
  [ "$(kubectl get mutatingwebhookconfiguration drycc-controller-mutate \
    -o jsonpath='{.webhooks[0].failurePolicy}')" = "Ignore" ]
  [ "$(kubectl get mutatingwebhookconfiguration drycc-controller-mutate \
    -o jsonpath='{.webhooks[0].sideEffects}')" = "NoneOnDryRun" ]
  kubectl -n drycc exec deployment/drycc-controller-api -- curl -fsS localhost:8000/healthz
  kubectl -n drycc exec deployment/drycc-controller-api -- curl -fsS localhost:8000/readiness
  [ "$(kubectl -n drycc get cronjob -o name | wc -l)" -ge 2 ]
  kubectl -n drycc get cronjob drycc-controller-cronjob-quarter > /dev/null
  [ "$(kubectl -n drycc get cronjob drycc-controller-cronjob-quarter \
    -o jsonpath='{.spec.schedule}')" = "*/15 * * * *" ]
  kubectl -n drycc get cronjob drycc-controller-cronjob-quarter \
    -o jsonpath='{.spec.jobTemplate.spec.template.spec.containers[*].name}' \
    | grep -q 'drycc-controller-sync-app-replicas'
  [ "$(kubectl -n drycc get cronjob drycc-controller-cronjob-daily \
    -o jsonpath='{.spec.schedule}')" = "0 1 * * *" ]
  kubectl -n drycc get cronjob drycc-controller-cronjob-daily \
    -o jsonpath='{.spec.jobTemplate.spec.template.spec.containers[*].name}' \
    | grep -q 'drycc-controller-cleanup-app-namespaces'
  kubectl -n drycc get serviceaccount drycc-controller > /dev/null
  kubectl get clusterrole drycc:drycc-controller > /dev/null
  kubectl get clusterrolebinding drycc:drycc-controller > /dev/null
  python3 "$SCRIPT_DIR/e2e_client.py" install
}
scenario_auth() {
  python3 "$SCRIPT_DIR/e2e_client.py" auth
}
scenario_app_lifecycle() {
  python3 "$SCRIPT_DIR/e2e_client.py" app-lifecycle
}
scenario_deploy_scale() {
  python3 "$SCRIPT_DIR/e2e_client.py" deploy-scale
}
scenario_admission() {
  python3 "$SCRIPT_DIR/e2e_client.py" admission
}
scenario_archive() {
  python3 "$SCRIPT_DIR/e2e_client.py" archive
}
scenario_resource_quota() {
  python3 "$SCRIPT_DIR/e2e_client.py" resource-quota
}
scenario_upgrade_job() {
  local job_name=drycc-controller-job-upgrade
  local upgrade_chart=${E2E_UPGRADE_CHART:-$REPO_ROOT/charts/controller}
  if ! kubectl -n drycc get job "$job_name" > /dev/null 2>&1; then
    local legacy_chart="$E2E_TMP/legacy-chart/controller"
    mkdir -p "$E2E_TMP/legacy-chart"
    cp -R "$REPO_ROOT/charts/controller" "$legacy_chart"
    sed -i '/helm.sh\/hook:/d; /helm.sh\/hook-delete-policy:/d' \
      "$legacy_chart/templates/controller-job-upgrade.yaml"
    install_controller "$legacy_chart" \
      --set environment.DRYCC_E2E_UPGRADE_PHASE=legacy
  fi
  kubectl -n drycc wait --for=condition=complete "job/$job_name" --timeout=300s
  if [ -n "$(kubectl -n drycc get job "$job_name" \
    -o jsonpath='{.metadata.annotations.helm\.sh/hook}')" ]; then
    fail "legacy upgrade Job unexpectedly has a Helm hook annotation"
  fi

  build_upgrade_migration_fixture
  local migration_query="SELECT EXISTS (SELECT 1 FROM django_migrations WHERE app = 'api' AND name = '$E2E_UPGRADE_MIGRATION')"
  [ "$(kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -tAc "$migration_query")" = "f" ]

  # Dirtying this seeded row proves the hook's loaddata command completed;
  # the target-only migration marker independently proves migrate ran.
  kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -v ON_ERROR_STOP=1 -c \
    "UPDATE api_limitspec SET disabled = TRUE WHERE id = 'std1'" > /dev/null
  [ "$(kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -tAc \
    "SELECT disabled FROM api_limitspec WHERE id = 'std1'")" = "t" ]

  install_controller "$upgrade_chart" \
    --set imageTag="$E2E_UPGRADE_IMAGE_TAG" \
    --set environment.DRYCC_E2E_UPGRADE_PHASE=upgraded
  [ "$(kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -tAc "$migration_query")" = "t" ]
  [ "$(kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -tAc \
    "SELECT disabled FROM api_limitspec WHERE id = 'std1'")" = "f" ]
  [ "$(kubectl -n drycc exec deployment/drycc-controller-api -- \
    printenv DRYCC_E2E_UPGRADE_PHASE)" = "upgraded" ]
  kubectl -n drycc exec deployment/drycc-controller-api -- \
    curl -fsS localhost:8000/readiness
  if ! wait_for 60 bash -c \
    '! kubectl -n drycc get job drycc-controller-job-upgrade > /dev/null 2>&1'; then
    fail "successful upgrade hook Job was not cleaned up"
  fi

  # Roll back to an upgrade revision so its stored manifest contains the
  # rollback hook. Reset only the no-op fixture's applied marker: the base
  # image remains schema-compatible and ignores this unknown migration row.
  local target_revision
  target_revision=$(helm history drycc-controller --namespace drycc --output json \
    | python3 -c 'import json, sys; print(max(item["revision"] for item in json.load(sys.stdin)))')
  install_controller "$REPO_ROOT/charts/controller" \
    --set imageTag="$VERSION" \
    --set environment.DRYCC_E2E_UPGRADE_PHASE=base-again
  kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -v ON_ERROR_STOP=1 -c \
    "DELETE FROM django_migrations WHERE app = 'api' AND name = '$E2E_UPGRADE_MIGRATION'" \
    > /dev/null
  [ "$(kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -tAc "$migration_query")" = "f" ]
  helm rollback drycc-controller "$target_revision" --namespace drycc \
    --wait --timeout "${E2E_HELM_TIMEOUT:-600s}"
  [ "$(kubectl -n drycc exec deployment/postgres -- \
    psql -U postgres -d controller -tAc "$migration_query")" = "t" ]
  [ "$(kubectl -n drycc exec deployment/drycc-controller-api -- \
    printenv DRYCC_E2E_UPGRADE_PHASE)" = "upgraded" ]
  kubectl -n drycc exec deployment/drycc-controller-api -- \
    curl -fsS localhost:8000/readiness
  if ! wait_for 60 bash -c \
    '! kubectl -n drycc get job drycc-controller-job-upgrade > /dev/null 2>&1'; then
    fail "successful rollback hook Job was not cleaned up"
  fi
  restart_port_forward
}
scenario_addons() {
  install_addon_fixtures
  python3 "$SCRIPT_DIR/e2e_client.py" addons
}
scenario_networking() {
  python3 "$SCRIPT_DIR/e2e_client.py" networking
}
scenario_networking_selfsigned() {
  # The platform CA mount needs a Secret even though Passport is disabled here.
  kubectl -n drycc create secret generic drycc-tls --from-literal=tls.crt= \
    --dry-run=client -o yaml | kubectl apply -f -
  E2E_ISSUER_MODE=selfSigned install_controller "$REPO_ROOT/charts/controller"
  restart_port_forward
  python3 "$SCRIPT_DIR/e2e_client.py" networking-selfsigned
}

scenario_networking_external() {
  E2E_ISSUER_MODE=external install_controller "$REPO_ROOT/charts/controller"
  restart_port_forward
  python3 "$SCRIPT_DIR/e2e_client.py" networking-external
}

scenario_volumes_nfs() {
  python3 "$SCRIPT_DIR/e2e_client.py" volumes-nfs
}
scenario_volumes_oss() {
  python3 "$SCRIPT_DIR/e2e_client.py" volumes-oss
}
scenario_usage_outbox() {
  python3 "$SCRIPT_DIR/e2e_client.py" usage-outbox
}
scenario_reconcile() {
  python3 "$SCRIPT_DIR/e2e_client.py" reconcile
}

scenario_sync_replicas() {
  python3 "$SCRIPT_DIR/e2e_client.py" sync-replicas
}

scenario_namespace_cleanup() {
  python3 "$SCRIPT_DIR/e2e_client.py" namespace-cleanup
}

selected_scenarios() {
  local all=("${CORE_SCENARIOS[@]}")
  if [ "$PROFILE" = "extended" ]; then
    all+=("${EXTENDED_SCENARIOS[@]}")
  fi
  if [ -n "$E2E_ONLY" ]; then
    printf '%s\n' "$E2E_ONLY"
    return
  fi
  printf '%s\n' "${all[@]}"
}

run_scenario() {
  local name=$1
  local function_name="scenario_${name//-/_}"
  if ! declare -F "$function_name" > /dev/null; then
    fail "unknown scenario: $name"
  fi
  log "scenario $name"
  "$function_name"
  log "PASS $name"
}

main() {
  if [ "${1:-}" = "--list" ]; then
    selected_scenarios
    return
  fi
  if [ "${1:-}" = "--only" ]; then
    E2E_ONLY=${2:?scenario name required}
  fi

  local scenario status
  trap cleanup EXIT
  trap 'status=$?; dump_diagnostics; exit "$status"' ERR
  while IFS= read -r scenario; do
    if ! declare -F "scenario_${scenario//-/_}" > /dev/null; then
      fail "unknown scenario: $scenario"
    fi
  done < <(selected_scenarios)

  if selected_scenarios | grep -qx usage-outbox; then
    export ENABLE_USAGE_STUB=1
  fi

  prepare_environment
  if selected_scenarios | grep -qx volumes-oss; then
    install_storage
    create_storage_bucket
  fi
  if selected_scenarios | grep -qx volumes-nfs; then
    install_nfs_fixture
  fi
  prepare_test_access

  while IFS= read -r scenario; do
    run_scenario "$scenario"
  done < <(selected_scenarios)
}

main "$@"