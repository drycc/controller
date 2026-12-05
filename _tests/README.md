# Controller E2E tests

End-to-end coverage for the Controller chart and image against a real Kubernetes
API server (kind), PostgreSQL, Valkey, and the resources Controller provisions.
The design lives in `docs/specs/2026-12-05-controller-e2e-design.md`.

## Usage

```bash
# List scenarios
_tests/controller-e2e.sh --list

# Run the core profile
PROFILE=core _tests/controller-e2e.sh

# Run one scenario
_tests/controller-e2e.sh --only install

# Development: reuse a fixed kind cluster
E2E_REUSE=1 _tests/controller-e2e.sh --only deploy-scale

# Keep the cluster and artifacts after a failure
E2E_KEEP=1 _tests/controller-e2e.sh --only install
```

Smoke check for the harness itself:

```bash
_tests/controller-e2e.sh --list | grep -qx install
```

## Profiles

- `core` (default): install, auth, app lifecycle, deploy/scale, admission,
  archive, and resource quota. This is the PR gate.
- `extended`: adds networking, NFS and OSS/CSI volumes, usage outbox, and
  `load_db_state_to_k8s` reconciliation. Runs on main, tags, and nightly.

## Make targets

```bash
make test              # style + unit only
make test-e2e          # core profile
make test-e2e-extended # extended profile
```

CI runs `e2e-smoke` (core) on pull requests, pushes, tags, and cron, and
`e2e-extended` on pushes, tags, and cron. Both reuse the same Woodpecker exec
pool as storage's `csi-e2e.sh`; the pool must provide podman, kind, kubectl,
helm, and `/dev/fuse`. The script installs kind if it is missing.

## Scenarios

Core: `install`, `auth`, `app-lifecycle`, `deploy-scale`, `admission`,
`archive`, `resource-quota`.

Extended: `networking`, `volumes-nfs`, `volumes-oss`, `usage-outbox`,
`reconcile`.

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `PROFILE` | `core` | `core` or `extended` |
| `E2E_ONLY` | unset | Run one scenario |
| `E2E_REUSE` | `0` | Reuse a fixed kind cluster |
| `E2E_KEEP` | `0` | Keep the cluster and artifacts |
| `DEV_REGISTRY` | `registry.drycc.cc` | Registry for the built image |
| `CODENAME` | `trixie` | Base image codename |
| `VERSION` | current short SHA | Image tag |

## Failure artifacts

On failure the script prints the `drycc` Pods, events, webhook configuration,
and the artifact directory. `E2E_KEEP=1` preserves everything for debugging.