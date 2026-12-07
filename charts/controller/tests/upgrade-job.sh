#!/usr/bin/env bash
set -euo pipefail

chart_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
cp -R "$chart_dir" "$workdir/controller"

helm dependency build "$workdir/controller" >/dev/null

render_job() {
  local image_tag=$1
  shift
  helm template controller-upgrade-job-regression-1234567890123456789 \
    "$workdir/controller" \
    --show-only templates/controller-job-upgrade.yaml \
    --set imageTag="$image_tag" "$@"
}

before="$(render_job before)"
after="$(render_job after --is-upgrade)"

grep -Fq 'name: drycc-controller-job-upgrade' <<<"$before"
grep -Fq 'name: drycc-controller-job-upgrade' <<<"$after"
grep -Fq 'controller:before' <<<"$before"
grep -Fq 'controller:after' <<<"$after"

if grep -Eq 'helm.sh/hook:' <<<"$before"; then
  echo "a post-install hook deadlocks helm install --wait because Controller readiness requires its migrations" >&2
  exit 1
fi
if ! grep -Eq 'helm.sh/hook: pre-upgrade,pre-rollback' <<<"$after" ||
  ! grep -Eq 'helm.sh/hook-delete-policy: .*before-hook-creation' <<<"$after"; then
  echo "pending migrations must run before upgraded or rolled-back Controller Pods become readiness blockers; use pre-upgrade/pre-rollback with before-hook-creation" >&2
  exit 1
fi
if ! grep -Eq 'helm.sh/hook-delete-policy: .*hook-succeeded' <<<"$after"; then
  echo "successful upgrade hook Jobs must be cleaned up" >&2
  exit 1
fi
if [ "$after" != "$(render_job after --is-upgrade)" ]; then
  echo "upgrade Job rendering is not idempotent" >&2
  exit 1
fi

printf 'PASS upgrade/rollback Job lifecycle\n'
