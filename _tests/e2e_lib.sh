#!/usr/bin/env bash
# Shared helpers for the Controller E2E suite.
#
# This file is sourced by controller-e2e.sh. It intentionally does not enable
# `set -e`; the orchestrator owns shell options.

if [ -z "${E2E_TMP:-}" ]; then
  E2E_TMP=$(mktemp -d "${TMPDIR:-/tmp}/drycc-controller-e2e.XXXXXX")
fi
mkdir -p "$E2E_TMP"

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

dump_diagnostics() {
  set +e
  printf '\n===== diagnostics =====\n' >&2
  if [ -n "${CLUSTER:-}" ] && command -v kubectl > /dev/null 2>&1; then
    kubectl -n drycc get pods -o wide 2>&1
    kubectl -n drycc get events --sort-by=.lastTimestamp 2>&1 | tail -40
    kubectl get mutatingwebhookconfiguration 2>&1
  fi
  if [ -n "${E2E_TMP:-}" ] && [ -d "$E2E_TMP" ]; then
    printf 'artifacts: %s\n' "$E2E_TMP" >&2
  fi
}

cleanup() {
  set +e
  if [ -n "${PORT_FORWARD_PID:-}" ]; then
    kill "$PORT_FORWARD_PID" 2> /dev/null
    PORT_FORWARD_PID=
  fi
  if [ -n "${CLUSTER:-}" ] && command -v kubectl > /dev/null 2>&1; then
    # The mutate webhook uses failurePolicy: Fail; remove it before namespaces.
    kubectl delete mutatingwebhookconfiguration "${CLUSTER}-controller-mutate" --ignore-not-found > /dev/null 2>&1
    kubectl delete mutatingwebhookconfiguration drycc-controller-mutate --ignore-not-found > /dev/null 2>&1
  fi
  if [ "${E2E_KEEP:-0}" != "1" ] && [ "${E2E_REUSE:-0}" != "1" ] && [ -n "${CLUSTER:-}" ]; then
    kind delete cluster --name "$CLUSTER" --kubeconfig "${KUBECONFIG:-}" 2> /dev/null
    [ -n "${KUBECONFIG:-}" ] && rm -f "$KUBECONFIG"
  fi
  if [ "${E2E_KEEP:-0}" != "1" ] && [ -n "${E2E_TMP:-}" ]; then
    rm -rf "$E2E_TMP"
  fi
}