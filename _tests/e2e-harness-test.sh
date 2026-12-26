#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"
export REPO_ROOT="$repo_root"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

export E2E_LIB="$script_dir/e2e_lib.sh"
export CLUSTER=e2e-harness
export KUBECONFIG="$workdir/kubeconfig"
export PATH="$workdir/bin:$PATH"
mkdir -p "$workdir/bin"
touch "$KUBECONFIG"

cat > "$workdir/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$E2E_TMP/kubectl-calls"
exit 17
EOF
cat > "$workdir/bin/tail" <<'EOF'
#!/usr/bin/env bash
exit 42
EOF
chmod +x "$workdir/bin/kubectl" "$workdir/bin/tail"

cat > "$workdir/caller-state.sh" <<'EOF'
set -Eeuo pipefail
source "$E2E_LIB"
: > "$E2E_TMP/diagnostics"
trap 'exit 91' ERR
dump_diagnostics
false
printf 'FALSE PASS\n'
EOF

cat > "$workdir/original-status.sh" <<'EOF'
set -Eeuo pipefail
source "$E2E_LIB"
scenario() { return 23; }
run() {
  trap 'status=$?; dump_diagnostics; exit "$status"' ERR
  scenario
  printf 'FALSE PASS\n'
}
run
EOF

cat > "$workdir/best-effort.sh" <<'EOF'
set -Eeuo pipefail
source "$E2E_LIB"
dump_diagnostics
EOF

cat > "$workdir/cleanup.sh" <<'EOF'
set -Eeuo pipefail
source "$E2E_LIB"
true &
PORT_FORWARD_PID=$!
wait "$PORT_FORWARD_PID"
trap 'status=$?; dump_diagnostics; exit "$status"' ERR
trap cleanup EXIT
printf 'MAIN PASS\n'
EOF

cat > "$workdir/restart-port-forward.sh" <<'EOF'
set -Eeuo pipefail
source "$E2E_LIB"
sleep 30 &
old_pid=$!
PORT_FORWARD_PID=$old_pid
start_port_forward() {
  PORT_FORWARD_PID=999
  printf 'restarted\n' > "$E2E_TMP/restarted"
}
restart_port_forward
if kill -0 "$old_pid" 2> /dev/null; then
  printf 'old port-forward is still running\n' >&2
  exit 1
fi
grep -Fqx restarted "$E2E_TMP/restarted"
EOF

cat > "$workdir/addon-api-provisioning.sh" <<'EOF'
set -Eeuo pipefail
mkdir -p "$E2E_TMP"
expected_commit=27054e27a38df986a09020f083db4260c9976daa
expected_repository="$REPO_ROOT/_tests/fixtures/addon-api-e7a979f7.bundle"
unset E2E_ADDON_API_REPOSITORY E2E_ADDON_API_COMMIT E2E_ADDON_API_CHART

cat > "$E2E_TMP/verify.sh" <<'VERIFY'
set -Eeuo pipefail
: "${E2E_ADDON_API_CHART:?extended CI did not set E2E_ADDON_API_CHART}"
[ "$E2E_ADDON_API_CHART" != "$EXPECTED_ADDON_API_REPOSITORY/charts/api" ]
[ "$E2E_ADDON_API_CHART" != "$REPO_ROOT/../api/charts/api" ]
[ -f "$E2E_ADDON_API_CHART/Chart.yaml" ]
[ "$(git -C "$E2E_ADDON_API_CHART/../.." rev-parse HEAD)" = \
  "$EXPECTED_ADDON_API_COMMIT" ]
[ "$(git -C "$E2E_ADDON_API_CHART/../.." remote get-url origin)" = \
  "$EXPECTED_ADDON_API_REPOSITORY" ]
printf '%s' "$E2E_ADDON_API_CHART" > "$E2E_TMP/provisioned-addon-chart"
VERIFY

ci_command=$(awk '
  $0 == "- name: e2e-extended" { extended = 1; next }
  extended && /^[[:space:]]*- PROFILE=extended / {
    sub(/^[[:space:]]*- /, "")
    print
    exit
  }
' "$REPO_ROOT/.woodpecker/e2e-linux.yml")
case "$ci_command" in
  *_tests/controller-e2e.sh) ;;
  *)
    printf 'extended CI command not found: %s\n' "$ci_command" >&2
    exit 1
    ;;
esac
prefix=${ci_command%_tests/controller-e2e.sh}
export EXPECTED_ADDON_API_REPOSITORY="$expected_repository"
export EXPECTED_ADDON_API_COMMIT="$expected_commit"
cd "$REPO_ROOT"
eval "${prefix}bash \"$E2E_TMP/verify.sh\""
chart=$(cat "$E2E_TMP/provisioned-addon-chart")
[ ! -e "$chart" ]
EOF

run_case() {
  local name=$1 expected=$2 status
  if E2E_TMP="$workdir/$name" bash "$workdir/$name.sh" \
    > "$workdir/$name.out" 2>&1; then
    status=0
  else
    status=$?
  fi
  if [ "$status" -ne "$expected" ]; then
    printf 'FAIL %s: expected exit %s, got %s\n' "$name" "$expected" "$status" >&2
    cat "$workdir/$name.out" >&2
    return 1
  fi
  printf 'PASS %s\n' "$name"
}

failures=0
run_case caller-state 91 || failures=$((failures + 1))
run_case original-status 23 || failures=$((failures + 1))
run_case best-effort 0 || failures=$((failures + 1))
run_case cleanup 0 || failures=$((failures + 1))
run_case restart-port-forward 0 || failures=$((failures + 1))
run_case addon-api-provisioning 0 || failures=$((failures + 1))

for name in caller-state original-status; do
  if grep -Fq 'FALSE PASS' "$workdir/$name.out"; then
    printf 'FAIL %s: printed FALSE PASS\n' "$name" >&2
    failures=$((failures + 1))
  fi
done
if ! grep -Fqx 'get pv,pvc,secret -A -o yaml' \
  "$workdir/best-effort/kubectl-calls" 2> /dev/null; then
  printf 'FAIL best-effort: storage collection was not attempted\n' >&2
  failures=$((failures + 1))
fi

[ "$failures" -eq 0 ]
