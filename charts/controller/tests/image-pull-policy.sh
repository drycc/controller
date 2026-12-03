#!/usr/bin/env bash
set -euo pipefail

chart_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
cp -R "$chart_dir" "$workdir/controller"

helm dependency build "$workdir/controller" >/dev/null
rendered="$(helm template test "$workdir/controller" \
  --set imagePullPolicy=IfNotPresent \
  --set workflowManagerUrl=https://manager.example.test)"

if grep -Eq '^[[:space:]]*imagePullPolicy:[[:space:]]*$' <<<"$rendered"; then
  echo "rendered chart contains an empty imagePullPolicy" >&2
  exit 1
fi
grep -q 'imagePullPolicy: IfNotPresent' <<<"$rendered"
