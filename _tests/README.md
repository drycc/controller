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
- `extended`: adds networking, NFS and OSS/CSI volumes, usage outbox,
  reconciliation, replica synchronization, and orphan Namespace cleanup. Runs on main,
  tags, and nightly.

## Make targets

```bash
make test              # style + unit only
make test-e2e-harness  # shell-only diagnostics regression
make test-e2e          # harness + core profile
make test-e2e-extended # harness + extended profile
```

The harness regression uses command doubles and needs neither kind nor a Kubernetes
cluster. Both cluster profiles run it before creating or using a cluster.

CI runs `e2e-smoke` (core) on pull requests, pushes, tags, and cron, and
`e2e-extended` on pushes, tags, and cron. Both reuse the same Woodpecker exec
pool as storage's `csi-e2e.sh`; the pool must provide podman, kind, kubectl,
helm, and `/dev/fuse`. The script installs kind if it is missing.

### Runner requirements

Nested kind is CPU and disk-I/O sensitive. Do not run the e2e pipeline on the
same agent as `build-linux`/`chart`.

- Minimum: 4 vCPU, 8 GiB RAM, 20 GiB free SSD.
- Recommended for extended: 8 vCPU, 16 GiB RAM.
- A dedicated e2e agent (its own Woodpecker label) is preferable to sharing
  with image builds.
- The script logs `cpus=` and `mem_kb=` before creating kind; attach that line
  to resource-related failures.

## Scenarios

Core: `install`, `auth`, `app-lifecycle`, `deploy-scale`, `admission`,
`archive`, `resource-quota`.

Extended: `networking`, `volumes-nfs`, `volumes-oss`, `usage-outbox`,
`reconcile`, `sync-replicas`, `namespace-cleanup`.

The `install` scenario verifies that only the daily publisher's Python process clears
`DRYCC_DATABASE_ROUTERS`; other CronJob containers do not clear it.
The `reconcile` scenario checks existing-replica preservation before creating an HPA,
then verifies Deployment, HTTPRoute and HPA recovery, unmanaged autoscaling/v2 behavior
and custom/archive metadata, unchanged App `updated`, and archived-App protection. It also
runs archive and daily reconcile concurrently with a missing Deployment and with a
desired-but-missing HPA, asserting that no positive unannotated Deployment or enabled
unannotated HPA survives in the archived namespace. These checks use the standard kind
environment and need no additional variables.

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `PROFILE` | `core` | `core` or `extended` |
| `E2E_ONLY` | unset | Run one scenario |
| `E2E_REUSE` | `0` | Reuse a fixed kind cluster |
| `E2E_KEEP` | `0` | Keep the cluster and artifacts |
| `DEV_REGISTRY` | `registry.drycc.cc` | Registry for the built image |
| `CODENAME` | `trixie` | Base image codename |
| `VERSION` | `git-<short SHA>` | Image tag |
| `BACKEND` | `mountpoint` | OSS CSI backend (`mountpoint` or `geesefs`) |
| `E2E_STORAGE_ACCESS_KEY` | `e2e-access-key` | Storage fixture credentials |
| `E2E_STORAGE_SECRET_KEY` | generated test value | Storage fixture credentials |
| `STORAGE_REF` | `main` | drycc/storage git ref used for the CSI chart |
| `STORAGE_IMAGE_TAG` | `canary` | drycc/storage image tag |
| `GATEWAY_API_VERSION` | `v1.7.0` | Gateway API CRD release |
| `CERT_MANAGER_VERSION` | `v1.21.3` | cert-manager CRD release |
| `CLUSTER` | generated | kind cluster name |
| `KUBECONFIG` | generated | kind kubeconfig path |

## Known limitations

- The suite uses the Controller's production settings but installs PostgreSQL,
  Valkey, Gateway API/cert-manager CRDs, and a lightweight Quickwit stub in the
  cluster. It does not install Envoy Gateway, so Gateway/Route objects are
  asserted for API acceptance, not live traffic.
- Certificate issuance is not required; the networking scenario asserts Issuer
  and Certificate objects.
- The usage profile installs a Passport/Manager stub. The storage CSI mount Pod
  carries keys in environment variables; the credential assertion covers the PV,
  logs, and the mount Pod command/args, which is Controller's boundary.
- App cascade deletion does not remove cluster-scoped volume PVs. The test
  cleanup removes PVs whose `claimRef` names the scenario App so reruns bind
  cleanly.
- Changed image tags or install-time values require deleting the upgrade Job and
  reinstalling; see the design.

## Failure artifacts

On failure the script prints the `drycc` Pods, events, webhook configuration,
and the artifact directory. `E2E_KEEP=1` preserves everything for debugging.

The extended profile includes 14 scenarios, including both OSS backends on release tags.