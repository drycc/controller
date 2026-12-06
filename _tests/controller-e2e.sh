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
DEV_REGISTRY=${DEV_REGISTRY:-registry.drycc.cc}
CODENAME=${CODENAME:-trixie}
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

CORE_SCENARIOS=(install auth app-lifecycle deploy-scale admission archive resource-quota)
EXTENDED_SCENARIOS=(networking volumes-nfs volumes-oss usage-outbox reconcile sync-replicas namespace-cleanup)

scenario_install() {
  kubectl -n drycc rollout status deployment/drycc-controller-api --timeout=300s
  kubectl -n drycc rollout status deployment/drycc-controller-celery --timeout=300s
  kubectl -n drycc rollout status deployment/drycc-controller-mutate --timeout=300s
  kubectl -n drycc wait --for=condition=complete job/drycc-controller-job-upgrade --timeout=300s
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
scenario_networking() {
  python3 "$SCRIPT_DIR/e2e_client.py" networking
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