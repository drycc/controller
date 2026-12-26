# Explicit Kubernetes Reconciliation Contract

## Intent

Before this change, `load_db_state_to_k8s` used model `save()` calls to trigger
Kubernetes writes. This coupled recovery to database timestamps, signals, compensation and
stale model instances. Replace that implicit behavior with explicit, idempotent
DB-to-Kubernetes reconciliation while preserving normal business writes.

## Goals

- Add a small `K8sReconcileMixin` contract with `reconcile_to_k8s() -> None`.
- Make `App.reconcile_to_k8s()` the management command's only per-App entry point.
- Reuse existing infrastructure, networking, Deployment and HPA implementations.
- Never call `App.save()` or replay model creation side effects during daily recovery.
- Do not change `App.updated`, `App.structure`, `App.archived` or Workspace ownership.
- Keep `sync_app_replicas` as the independent Kubernetes-to-DB replica mirror.
- Isolate failures per App and return `CommandError` after any incomplete pass.

## Non-goals

- No reconciliation of StatefulSets, Addons or other currently unsupported resources.
- No changes to CronJob cadence, admission behavior or the replica-sync algorithm.
- No automatic mixin discovery, subclass registration, service layer or result schema.
- No repair of missing default Config, Release, AppSettings or TLS rows. Apps entering
  reconciliation are expected to have completed initialization; broken initialization
  is reported rather than repaired by the daily Kubernetes publisher.

## Contract

`reconcile_to_k8s()` means:

- reconcile the implementer's persisted, owned Kubernetes state idempotently;
- do not use an unconditional model `save()` as the implementation;
- do not emit user-create Usage or replay post-commit creation compensation;
- keep failures observable and aggregable;
- permit only the existing targeted derived-field updates in `refresh_networking()`.

The contract is not an auto-discovery mechanism. Execution order remains explicit.

## App orchestration

For each non-archived App loaded from the primary database:

1. Acquire the App's session-level lifecycle lock, re-read lifecycle state and stop if
   archived. Release the lock in `finally` after all recovery stages.
2. Ensure Namespace, ResourceQuota and NetworkPolicy through a helper shared with
   `App.create()`; do not create default database rows in the recovery path.
3. Reconcile Volumes and Services through their contract implementations.
4. Call `refresh_networking(issuer=True, certificate=True, gateways=True, routes=True,
   prune_routes=True)` to reuse its consistent snapshot, derived-field updates and
   operation de-duplication.
5. Reconcile Secrets for currently associated user certificates.
6. Independently attempt missing-Deployment repair and managed-HPA repair, retaining
   the first failure and logging subsequent failures so both branches are attempted.

A missing required default row is an initialization invariant failure, not a request
to create it. Existing valid Releases without a Build keep their current skip behavior.

## Resource reuse

- Extract Namespace/Quota/NetworkPolicy provisioning from `App.create()` into
  `_ensure_infrastructure_to_k8s(creating=False)`. The helper calls `_ensure_namespace(creating)`
  before the Quota/NetworkPolicy helpers. Initial creation passes `creating=True`; existing
  saves, deploys and daily recovery use `False`, so recovery never owns initial Namespace cleanup.
- Move the existing `Volume.save_to_k8s()` and `Service.refresh_k8s_svc()` bodies to
  `reconcile_to_k8s()` and update normal business callers to use the same implementation.
- `Certificate.reconcile_to_k8s()` iterates its current `domain_set` and reuses
  `attach_in_kubernetes()` for each associated Domain.
- Keep `Gateway.refresh_to_k8s()`, `Route.refresh_to_k8s()` and the granular TLS methods
  inside `App.refresh_networking()`; do not add pass-through contract wrappers.
- Keep `App.state_to_k8s()` limited to missing, positive-replica Deployments.
- Keep `App.sync_autoscale()` as the HPA reconciliation implementation.

## HPA ownership and archive

Periodic HPA repair uses the existing HPA manifest to patch only Controller-owned
fields. It must preserve `spec.behavior`, `drycc.dev/archive` and other unmanaged fields.
`sync_autoscale()` re-reads `archived` before any HPA operation. Stale archived App
instances must not run infrastructure, networking, Deployment or HPA writes.

Archive, unarchive and reconciliation share `App.lifecycle_lock()`, a PostgreSQL
session-level advisory lock on the default connection. Its acquisition timeout is only a
wait bound, not a lease TTL, and readiness waits cannot expire an already-held lock. Each
operation releases explicitly in `finally`; session termination is the automatic cleanup
backstop. No long database transaction or lease-renewal task surrounds Kubernetes calls.
Reconcile re-reads `archived` after lock acquisition, returns for an archived App and raises
`ServiceUnavailable` when acquisition fails. The existing refresh guards in
`state_to_k8s()` and `sync_autoscale()` remain defense in depth without nested lifecycle
locks, so recovery takes exactly one lifecycle lock and never enters normal deploy.

## Failure semantics

- `AlreadyExists` for an in-progress Deployment remains a non-fatal skip.
- Expected operational errors are logged with App and stage context.
- Independent Deployment and HPA branches are both attempted.
- One App failure does not stop later Apps.
- Any real reconciliation failure produces a final `CommandError`.
- A Deployment GET response other than 200/404 is a failure, not proof of latest state.

## Database consistency

The daily publisher loads Apps with `.using('default')`. Its CronJob container invokes
Python with `DRYCC_DATABASE_ROUTERS=''`, so every ORM query in that recovery process,
including related snapshots and deployment helpers, uses primary without changing global
router behavior or threading a database alias through business methods. Manual execution
from the API Pod already has no replica router. The command must not depend on a
maintenance write to trigger `DefaultReplicaRouter` pinning. The reverse replica mirror
keeps its existing primary-only and conditional-update rules.

## Usage

Daily recovery never saves App, so `_save_app()` and its timestamp restoration disappear.
Normal business saves still update `App.updated`; historical Usage attribution remains
unchanged. Replace compensation tests with stronger no-App-write tests and retain the
historical Usage backfill regression coverage.

## Verification

Unit tests cover contract behavior, no model-save side effects, HPA field preservation,
archive guards, error aggregation, primary reads and unchanged reverse replica sync.

The existing real-cluster `reconcile` scenario continues to verify HPA, Deployment and
HTTPRoute recovery and archived-App behavior. Extend it to prove that an existing
Deployment's replicas are not reset and that daily reconciliation does not change the
App `updated` marker. HPA drift repair must also preserve unmanaged autoscaling/v2
behavior and custom/archive metadata against the real API server. Concurrent archive and
daily reconciliation runs cover both missing-Deployment and desired-missing-HPA interleavings;
either ordered outcome must leave no live unarchived workload or enabled unannotated HPA in
the archived namespace. Install checks prove that only the daily publisher process clears
`DRYCC_DATABASE_ROUTERS`. Run the complete unit suite, style checks and extended E2E profile.
