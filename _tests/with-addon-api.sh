#!/usr/bin/env bash
# Run a command with the shared Addon API chart from a pinned git checkout.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  printf 'usage: %s <command> [args...]\n' "$0" >&2
  exit 2
fi

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repository=${E2E_ADDON_API_REPOSITORY:-$script_dir/fixtures/addon-api-de5415c7.bundle}
commit=${E2E_ADDON_API_COMMIT:-de5415c7ee18d88e65df3d2f123e24821a8e0ea4}
checkout=$(mktemp -d "${TMPDIR:-/tmp}/drycc-addon-api.XXXXXX")
trap 'rm -rf "$checkout"' EXIT

git clone --no-checkout "$repository" "$checkout/api"
git -C "$checkout/api" checkout --detach "$commit"
actual_commit=$(git -C "$checkout/api" rev-parse HEAD)
if [ "$actual_commit" != "$commit" ]; then
  printf 'Addon API checkout resolved to %s, expected %s\n' \
    "$actual_commit" "$commit" >&2
  exit 1
fi

export E2E_ADDON_API_CHART="$checkout/api/charts/api"
if [ ! -f "$E2E_ADDON_API_CHART/Chart.yaml" ]; then
  printf 'shared Addon API chart not found: %s\n' "$E2E_ADDON_API_CHART" >&2
  exit 1
fi
printf 'shared Addon API chart: %s (commit %s)\n' \
  "$E2E_ADDON_API_CHART" "$actual_commit" >&2
"$@"
