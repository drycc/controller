# K8s Reconcile Contract Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace maintenance-time model saves with explicit, idempotent DB-to-Kubernetes reconciliation.

**Architecture:** The command loads active Apps from primary and calls only
`App.reconcile_to_k8s()`. App explicitly orchestrates existing resource implementations,
with independent Deployment and HPA failure branches. `sync_app_replicas` remains the
separate Kubernetes-to-DB mirror.

**Tech Stack:** Django 5.2, DRF, PostgreSQL, Kubernetes scheduler client, Django tests,
kind E2E.

**Spec:** `docs/specs/2026-12-05-k8s-reconcile-contract-design.md`

## Global Constraints

- No daily `App.save()` or other model saves used only to trigger Kubernetes writes.
- Do not create missing default Config, Release, AppSettings or TLS rows in daily recovery.
- Do not change App `updated`, `structure`, `archived` or Workspace ownership.
- Preserve existing Deployment replicas; only missing positive-replica Deployments are created.
- Reuse `refresh_networking()` and its targeted derived-field updates.
- Keep `sync_app_replicas` independent and unchanged in responsibility.
- Attempt Deployment and HPA repair independently; any real failure ends in `CommandError`.
- No auto-discovery, service layer, result objects or outer App lock.
- Update `AGENTS.md` in the commit that changes these conventions.

## Review Focus

- Archive during reconciliation must not permit HPA archive-field overwrite (Tasks 3, 4).
- Direct Kubernetes scale followed by daily reconciliation must not reset replicas (Tasks 4, 5).
- Deployment GET 500 must fail the pass rather than report latest state (Task 4).
- One App or branch failure must not prevent independent work, but must fail the Job (Task 4).
- Removing maintenance saves must not cause stale replica reads (Tasks 1, 4).

---

### Task 1: Contract and pure infrastructure reconciliation

**Files:**
- Modify: `rootfs/api/models/base.py`
- Modify: `rootfs/api/models/app.py`
- Test: `rootfs/api/tests/test_app.py`
- Test: `rootfs/api/tests/test_app_archive.py`

**Interfaces:**
- Produces `K8sReconcileMixin.reconcile_to_k8s(self) -> None`.
- Produces `App._ensure_infrastructure_to_k8s(self) -> None` for Namespace, ResourceQuota
  and NetworkPolicy only; `App.create()` and later recovery both consume it.

- [ ] **Step 1: Write failing tests**
  Cover shared infrastructure behavior, no default-row creation, preservation of existing
  Quota/NetworkPolicy, and no App save or field mutation during direct reconciliation.
- [ ] **Step 2: Run the focused tests and confirm failure**
  Run `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_app api.tests.test_app_archive`.
  If the worktree has no `.venv`, use the original checkout's absolute `.venv/bin/python`.
- [ ] **Step 3: Implement the contract and extraction**
  Follow `api/admissions.py:BaseHandler` for the plain mixin. Extract only infrastructure
  from `App.create()` without changing normal initialization order.
- [ ] **Step 4: Re-run focused tests and confirm pass**
  Use the Step 2 command.
- [ ] **Step 5: Commit**
  Commit as `refactor: add explicit Kubernetes reconcile contract`.

### Task 2: Independent resource contract implementations

**Files:**
- Modify: `rootfs/api/models/volume.py`
- Modify: `rootfs/api/models/service.py`
- Modify: `rootfs/api/models/certificate.py`
- Test: `rootfs/api/tests/test_volume.py`
- Test: `rootfs/api/tests/test_service.py`
- Test: `rootfs/api/tests/test_certificate.py`

**Interfaces:**
- Consumes `K8sReconcileMixin`.
- Produces `Volume.reconcile_to_k8s()`, `Service.reconcile_to_k8s()` and
  `Certificate.reconcile_to_k8s()`, all returning `None`.

- [ ] **Step 1: Write failing tests**
  Prove direct reconciliation has no model-save/create-Usage side effects, normal business
  paths reuse the same implementation, and Certificate iterates current `domain_set` while
  reusing `attach_in_kubernetes()`.
- [ ] **Step 2: Run focused tests and confirm failure**
  Run the three test modules with the project testing settings.
- [ ] **Step 3: Implement the contract methods**
  Move existing K8s bodies and update internal callers; avoid redundant compatibility wrappers.
- [ ] **Step 4: Re-run focused tests and confirm pass**
  Use the Step 2 command.
- [ ] **Step 5: Commit**
  Commit as `refactor: reconcile independent resources without model saves`.

### Task 3: HPA field ownership and archive protection

**Files:**
- Modify: `rootfs/api/models/app.py`
- Modify: `rootfs/scheduler/resources/hpa.py` only if the existing patch API needs adjustment
- Test: `rootfs/api/tests/test_app_settings.py`
- Test: `rootfs/scheduler/tests/test_hpa.py`
- Test: `rootfs/scheduler/tests/test_archiver.py`

**Interfaces:**
- Keeps `App.sync_autoscale(self) -> None`.
- Consumes existing `hpa.manifest()` and `hpa.patch()`.

- [ ] **Step 1: Write failing tests**
  Cover HPA drift repair, preservation of behavior/archive/unmanaged fields, stale archived
  App skip, real stale-delete 404, and create/update/delete error propagation.
- [ ] **Step 2: Run focused tests and confirm failure**
  Run `api.tests.test_app_settings`, `scheduler.tests.test_hpa` and
  `scheduler.tests.test_archiver` with testing settings.
- [ ] **Step 3: Implement HPA merge-patch repair and archived guard**
  Generate Controller-owned fields from `manifest()` and merge-patch them. Re-read archived
  before HPA work. Do not add an outer App lock.
- [ ] **Step 4: Re-run focused tests and confirm pass**
  Use the Step 2 command.
- [ ] **Step 5: Commit**
  Commit as `fix: preserve unmanaged HPA fields during reconciliation`.

### Task 4: App aggregate and management command

**Files:**
- Modify: `rootfs/api/models/app.py`
- Modify: `rootfs/api/management/commands/load_db_state_to_k8s.py`
- Modify: `charts/controller/templates/controller-cronjob-daily.yaml`
- Test: `rootfs/api/tests/test_app_archive.py`
- Test: `rootfs/api/tests/test_domain.py`
- Test: `rootfs/api/tests/test_gateway.py`
- Test: `rootfs/api/tests/test_usage.py`
- Test: `rootfs/api/tests/test_app_replica_sync.py`
- Test: `_tests/e2e_client.py` install assertion for the primary-only process override is Task 5

**Interfaces:**
- Produces `App.reconcile_to_k8s(self) -> None`.
- Consumes earlier contract methods plus `state_to_k8s()`, `sync_autoscale()` and
  `refresh_networking(issuer=True, certificate=True, gateways=True, routes=True,
  prune_routes=True)`.
- The command no longer exposes `_save_app()` or `save_apps()` and calls only the App contract.

- [ ] **Step 1: Write failing tests**
  Cover no maintenance saves or App field changes, primary reads, existing Domain/Gateway
  recovery, no existing-replica reset, independent Deployment/HPA attempts, per-App isolation,
  final CommandError, Deployment GET non-200 failure, stale archived skip, and unchanged
  reverse replica sync. Replace `_save_app()` compensation tests with no-App-write assertions.
- [ ] **Step 2: Run focused tests and confirm failure**
  Run the listed API test modules with testing settings.
- [ ] **Step 3: Implement aggregate orchestration and command simplification**
  Load Apps with `.using('default')` and invoke the daily Python process with
  `DRYCC_DATABASE_ROUTERS=''` in its CronJob container so all related recovery queries also
  use primary. Do not change the global router. Run independent branches using the existing
  AppSettings error-collection pattern. Convert Deployment GET statuses other than 200/404
  into aggregable failures.
- [ ] **Step 4: Re-run focused tests and confirm pass**
  Use the Step 2 command.
- [ ] **Step 5: Commit**
  Commit as `refactor: publish database state through app reconciliation`.

### Task 5: E2E and project conventions

**Files:**
- Modify: `_tests/e2e_client.py`
- Modify: `_tests/controller-e2e.sh` only if scenario wiring needs adjustment
- Modify: `_tests/README.md`
- Modify: `AGENTS.md`
- Modify: `docs/specs/2026-12-05-app-replica-usage-sync-design.md`

**Interfaces:**
- Preserve CronJob names/schedules and `sync_app_replicas` interfaces.
- Extend the existing `reconcile` scenario.

- [ ] **Step 1: Extend E2E assertions and documentation**
  Preserve HPA/Deployment/HTTPRoute recovery and archive checks. Add existing-replica
  preservation, HPA archive-field preservation where practical, and unchanged App `updated`.
  Extend the install checks to assert that only the daily publisher process overrides
  `DRYCC_DATABASE_ROUTERS=''`. Document the contract and remove the obsolete `_save_app()`
  timestamp-compensation rule.
- [ ] **Step 2: Run the complete unit suite**
  Run `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api scheduler.tests --parallel=8`, using the original checkout's absolute Python if necessary.
- [ ] **Step 3: Run style checks**
  Run `make test-style` and confirm success.
- [ ] **Step 4: Run real-cluster verification**
  Run `make test-e2e-extended` and confirm the extended profile, especially admission,
  reconcile and sync-replicas, passes. If infrastructure is unavailable, report that
  explicitly rather than claiming E2E success.
- [ ] **Step 5: Commit**
  Commit as `test: verify explicit Kubernetes reconciliation contract`.

### Task 6: Integrate main Namespace lifecycle and restore post-deploy ordering

**Files:**
- Merge: `main` commit `a3d7328d` into the isolated worktree
- Modify: `rootfs/api/models/app.py`
- Modify: `rootfs/api/tests/test_app.py`
- Test: `rootfs/api/tests/test_app_create_rollback.py`
- Test: `rootfs/api/tests/test_app_namespace_cleanup.py`
- Test: `rootfs/api/tests/test_app_archive.py`
- Modify: `AGENTS.md`, `_tests/README.md` and the contract design for the combined behavior

**Interfaces:**
- Changes `App._ensure_infrastructure_to_k8s(self, creating=False)` to consume main's
  `_ensure_namespace(creating)` before the existing Quota/NetworkPolicy helpers.
- Initial `App.create(creating=True)` preserves main's creation conflicts, locks, rollback and
  explicit TLS refresh; daily recovery uses `creating=False` and never gains cleanup ownership.
- Normal `App.deploy()` passes the routable-sorted mapping to `_post_deploy()` exactly once;
  recovery continues to use `_repair_deployments()` without entering `_post_deploy()`.

- [ ] **Step 1: Merge main without committing and resolve the App.create conflict**
  Use main as the authority for App.save, advisory locks, Namespace identity/lifecycle,
  transfer and TLS initialization. Add only the infrastructure-helper seam; keep the cleanup
  container and restrict the empty-router override to the publisher. Commit the merge after
  the focused creation/cleanup and reconciliation tests pass.
- [ ] **Step 2: Write a failing normal-deploy ordering regression**
  On the merged code, assert that post-deploy receives the same routable-sorted ptype order
  produced by `_deploy()`, executes exactly once, and remains unreachable from recovery. Run
  the focused test and capture RED on the unsorted mapping.
- [ ] **Step 3: Restore the ordered mapping with the smallest fix**
  Share the sorted mapping between normal execution and post-deploy without moving recovery
  back into post-deploy. Re-run the focused test and relevant App/recovery modules for GREEN.
- [ ] **Step 4: Reconcile combined documentation**
  Preserve both AGENTS sections, correct the stale Workspace quota lock description to
  AdvisoryLock, and keep E2E scenario counts consistent with main's added namespace-cleanup
  scenario (14 extended scenarios).
- [ ] **Step 5: Run complete verification on the final commit**
  Run the complete unit suite, `make test-style` with the CI-injected
  `CODENAME`/`DEV_REGISTRY` secrets, and `make test-e2e-extended`; require all
  14 extended scenarios, including namespace-cleanup
  and reconcile, to pass. Report any unavailable gate explicitly.
- [ ] **Step 6: Commit the ordering fix and combined documentation**
  Commit as `fix: preserve deploy post-processing order`.
