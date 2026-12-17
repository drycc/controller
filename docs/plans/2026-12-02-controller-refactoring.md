# Controller Complete Refactoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One thorough refactoring: fix the real bugs found by the whole-project audit (security/correctness), make the Celery task layer ID-based and fix its retry semantics, implement the usage outbox per the existing design, and finish with structural convergence and cleanliness work.

**Architecture:** 5 phases, each independently deliverable and mergeable. Phase 1 fixes real bugs (each an independent commit); Phase 2's task-layer ID-ification is a prerequisite for Phase 3's outbox (trigger-only tasks depend on it); Phase 3 follows `docs/specs/2026-11-18-controller-usage-outbox-design.md`; Phase 4 moves layering after the first three phases have stabilized; Phase 5 is the cleanliness wrap-up.

**Tech Stack:** Django 5.2 / DRF 3.18 / Celery + Valkey / PostgreSQL / Kubernetes / Helm.

**Spec:** The authoritative spec for Phase 3 is `docs/specs/2026-11-18-controller-usage-outbox-design.md` (implementers must read it in parallel). The basis for Phases 1/2/4/5 is the 2026-12-02 whole-project audit findings (each task cites file:line inline).

## Global Constraints

- AGENTS.md is the single source of truth for conventions: fat model (NO Service Classes), flake8 99 cols / complexity max 12, `api/migrations` not linted.
- Tests: `DryccTestCase` + `@requests_mock.Mocker(real_http=True, adapter=adapter)`; `task_always_eager=True` (testing.py:19).
- Each task is an independent commit in conventional-commit style (`fix(...)`/`refactor(...)`/`feat(...)`).
- Do not change the HTTP contract of the CLI/SDK (URLs, payloads, response fields).
- Migration number: the outbox uses **0036** (the 0035 written in the spec is already taken by `0035_app_archived.py`).
- Unified test command prefix: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput <modules>`.
- Before each task's commit, run `cd rootfs && ../.venv/bin/flake8 <changed files>`.
- **Scheduling rule:** all Celery task scheduling uniformly uses `transaction.on_commit(lambda: task.delay(...))` — under autocommit it executes immediately (zero behavior change), inside a transaction it is deferred until after commit (a correctness safeguard). In TestCases use `captureOnCommitCallbacks` to execute callbacks explicitly.
- Verified facts (do not re-litigate): no `ATOMIC_REQUESTS`; `Build`/`Release` models have no transactions; all task call sites that pass model instances are outside transactions, so ID reloads are safe.

## Review Focus

Prioritize the input/failure modes the spec does not spell out but that are most likely to bite:

1. **Concurrent scheduler clients:** when two clients for different Apps alternate over resources, metadata must stay isolated (the test anchor for Task 1).
2. **Objects deleted after enqueue:** when the worker of an ID-based task reloads and hits `DoesNotExist`, it must treat it as a terminal outcome rather than blindly retrying (per-task tests in Phase 2).
3. **Old pickle messages left in the broker at the JSON switchover:** residual messages at the deployment switchover instant must not cause the worker to deserialize and execute them, or crash (the migration steps in Task 12).
4. **Long pipelines exceeding the hard time limit:** the scenario where watch 3600s > the global task_time_limit 1800s (Task 17).
5. **Duplicate outbox delivery:** re-enqueueing the same identifier must not reset the backoff or produce a second logical delivery (the test anchor for Task 23).
6. **Ghost usage after a transaction rollback:** usage enqueued from post_save must not be sent after the rollback (a whole-phase constraint in Phase 3).

---

## Phase 1 — Security and Correctness Fixes

### Task 1: Scheduler client instance isolation (CRITICAL)

**Files:** `scheduler/__init__.py:44,52-91`; `scheduler/mock.py:1115-1130`; test `scheduler/tests/test_client.py` (create if absent).

**Problem:** `resource_mapping` is a class attribute; every `__init__` rebuilds the class-level mapping and binds the latest client — `first.deployment.client is second` has been reproduced, with cross-App metadata leaking.

- [ ] **Step 1:** Write a failing test: create two `KubeHTTPClient`s with different metadata, alternate access to resources such as `deployment`, and assert each resource instance's `.client` and `.metadata` belong to its own client.
- [ ] **Step 2:** Run the test and confirm FAIL (`first.deployment.client is second`).
- [ ] **Step 3:** In `KubeHTTPClient.__init__`, change to `self.resource_mapping = OrderedDict()` (instance-level) and never write the class attribute; resource instances bind only to their owning client; `MockSchedulerClient` reuses the same instance-level initialization.
- [ ] **Step 4:** Run the test and confirm PASS; regression-run `scheduler.tests`.
- [ ] **Step 5:** `git commit -m "fix(scheduler): isolate resource instances per client"`.

### Task 2: WorkspaceMember detail filter bypass (verified)

**Files:** `rootfs/api/views/workspace.py:78-84`; `rootfs/api/tests/test_workspace.py`.

**Problem:** `get_object()` bypasses the membership-filtered `get_queryset()`, so any authenticated user can read other workspaces' members' roles/emails.

- [ ] **Step 1:** Write a failing test: a non-member user retrieving `/workspaces/{id}/members/{user}/` must get 404 (currently returns 200, leaking data).
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Change `get_object()` to `get_object_or_404(self.get_queryset(), user__username=self.kwargs['user'])` plus `self.check_object_permissions(self.request, obj)`.
- [ ] **Step 4:** Confirm PASS; existing tests for legitimate member access do not regress.
- [ ] **Step 5:** `git commit -m "fix(workspace): enforce membership filtering on member detail"`.

### Task 3: App transfer target-Workspace permission (verified)

**Files:** `rootfs/api/views/app.py:137-146`; `rootfs/api/models/app.py`; `rootfs/api/tests/test_app.py`.

**Problem:** Only the source workspace admin is checked; the target is resolved via the global manager — an App can be transferred to any workspace.

- [ ] **Step 1:** Write a failing test: when the operator is not a member of the target workspace, or is a plain member/viewer, the transfer must return 403/404; admins on both sides succeed.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Add `App.transfer_to(workspace)` (ownership change + quota check + provisioning orchestration moved down into the model); the view requires admin on both source and target workspaces, with the target resolved from the authorized queryset (non-member gets 404).
- [ ] **Step 4:** Confirm PASS; existing `DRYCC_WORKSPACE_MAX_APPS` tests for the transfer scenario do not regress.
- [ ] **Step 5:** `git commit -m "fix(apps): require admin on both workspaces for transfer"`.

### Task 4: LimitPlan detail bypasses the disabled filter

**Files:** `rootfs/api/views/limit.py:33-47`; `rootfs/api/tests/test_limit.py`.

- [ ] **Step 1:** Failing test: a disabled plan's detail must return 404.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Change the detail endpoint to `get_object_or_404(self.get_queryset(), ...)` while keeping the object permission check.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(limits): hide disabled plans from detail endpoint"`.

### Task 5: Volume expand validation + move down into the model

**Files:** `rootfs/api/views/volume.py:26-36`; `rootfs/api/models/volume.py`; `rootfs/api/serializers/__init__.py:726-737` (validate_size reuse); `rootfs/api/tests/test_volume.py`.

- [ ] **Step 1:** Failing tests: over-limit / invalid format / missing size / non-CSI / shrink each return 400 (currently some give 500 or skip validation).
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Add `Volume.expand(size)`: CSI-type restriction, shrink rejection, persistence orchestration moved down; the view validates via the serializer's size validator and then calls the model method.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(volumes): validate size on expand and move logic to model"`.

### Task 6: Build loopback image constraint consistent across both entry points

**Files:** `rootfs/api/views/app.py:158-165`; `rootfs/api/views/hooks.py:105-107`; `rootfs/api/models/build.py`; `rootfs/api/tests/test_build.py`, `test_hooks.py`.

**Problem:** REST saves first and then checks loopback (a failure leaves a dirty record); BuildHook performs no check at all.

- [ ] **Step 1:** Failing tests: after an illegal-image REST request the DB holds no Build; the Hook honors the same constraint and creates no Release.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Move the loopback validation ahead of the Build model's save/publish (shared by both real entry points), executed before any DB write.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(builds): enforce loopback image constraint before persistence"`.

### Task 7: Gateway/Route upsert correctness

**Files:** `rootfs/api/views/gateway.py:23-62`; `rootfs/api/tests/test_gateway.py`.

- [ ] **Step 1:** Failing tests: a new Gateway with empty `ports` no longer 500s; the K8s refresh/signal fan-out happens only once (assert with mock counters, not just the response).
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Guard the empty-list branch with `gateway is not None` first; delete the second explicit `save()` after `serializer.save()`; treat Route the same way.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(gateway): avoid duplicate save and empty-ports 500 in upsert"`.

### Task 8: Domain changes explicitly trigger automatic certificate refresh

**Files:** `rootfs/api/signals.py:201-213`; `rootfs/api/tests/test_domain.py` or `test_certificate*.py`.

**Problem:** With auto TLS plus an existing 443 listener, adding a second Domain does not enter the certificate dnsNames (when `change_default_tls()` returns False there is only `refresh_to_k8s()`, which does not trigger Gateway post_save).

- [ ] **Step 1:** Failing test: with automatic TLS enabled and the default listener already present, after adding/removing a Domain the certificate dnsNames stay in sync.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Domain post_save/post_delete explicitly invoke the owning App's automatic certificate refresh (`tls.refresh_certificate_to_k8s()`), not relying on the Gateway.save side effect.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(domains): refresh auto certificate on domain changes"`.

### Task 9: Gateway deletion refresh dependencies

**Files:** `rootfs/api/signals.py:180-187`; `rootfs/api/tests/test_gateway.py`.

- [ ] **Step 1:** Failing test: after deleting a Gateway, Issuer parent_refs and affected Routes drop the deleted object.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Add a post_delete handler for Gateway (refreshes Issuer and Route); handle the App cascade delete — do no pointless refreshes during namespace deletion.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(gateway): refresh issuer and routes on gateway deletion"`.

### Task 10: apply_tasks whole-batch wait + lambda late binding

**Files:** `rootfs/api/utils.py:222-236`; `rootfs/api/models/app.py:449-465,468-481`; `rootfs/api/tests/test_utils.py`.

**Problem:** The first exception is raised immediately and `executor.shutdown(wait=True)` is skipped, so rollback and unfinished tasks concurrently write the same Deployment.

- [ ] **Step 1:** Failing test: when one task fails, the exception is raised only after the remaining tasks finish; the cleanup callback always executes.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Make `apply_tasks()` use `with ThreadPoolExecutor(...)` + a whole-batch `wait()` before raising the aggregated exception; register the callback regardless of success; pin the `scale_type` lambdas at `app.py:449-465` with default arguments.
- [ ] **Step 4:** PASS; deploy/rollback-related tests do not regress.
- [ ] **Step 5:** `git commit -m "fix(utils): wait for all deploy tasks before failing"`.

### Task 11: CacheLock/DeployLock atomicity

**Files:** `rootfs/api/utils.py:299-365`; `rootfs/api/tests/test_lock.py`.

**Problem:** `release()` does a non-atomic get→compare→delete; the DeployLock ptype list does a non-atomic RMW; it is written back even without holding the lock.

- [ ] **Step 1:** Failing tests: after a lock expires and is taken by someone else, the old holder's release must not delete the new lock; concurrent release/acquire must not overwrite each other's ptype lists.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Implement an atomic compare-and-delete on Valkey/Redis (a Lua `EVAL` or the backend's equivalent capability); make the ptype set use atomic operations or a DB row lock; allow modifying the protected data only while actually holding the lock.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(utils): make cache locks atomic"`.

### Task 12: K8s upsert enters create only on 404

**Files:** `rootfs/api/models/gateway.py:107-129,227-244,447-456,470-482`, `service.py:143-157`, `tls.py:89-97,149-161`, `volume.py:139-153,175-187`; the corresponding tests.

- [ ] **Step 1:** Failing test: when get returns 403/500/network error, create must not be called, and the original exception is preserved.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Change each upsert to create only on an explicit 404; converge on a local helper (manifest construction stays in each model — no generic Service layer).
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(models): only create on 404 in k8s upserts"`.

### Task 13: Login upstream timeout and error mapping

**Files:** `rootfs/api/views/auth.py:60-85`; `rootfs/api/tests/test_authentication.py`.

- [ ] **Step 1:** Failing tests: upstream timeout/connection failure/5xx → 503 (not 500/400); upstream 4xx passes through per the auth contract.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Add a timeout to `requests.post()`; map network failures and upstream 5xx to 503; JSON parse failures no longer mis-report 400.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(auth): add upstream timeout and correct error mapping"`.

### Task 14: Health check 503 + Config exception status mapping

**Files:** `rootfs/api/views/health.py:11-27`, `rootfs/api/views/app.py:214-225`; `rootfs/api/tests/test_healthz.py`, `test_config.py`.

- [ ] **Step 1:** Failing tests: readiness failure returns 503 (currently 500); during Config publication a `ServiceUnavailable` is no longer flattened to 400, and the failed Config is still cleaned up.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Change the health check to an APIView or return a Django 503 response directly; Config post_save no longer catches `BaseException` — clean up and then re-raise as-is (the `AlreadyExists` semantics are preserved).
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(views): correct health-check and config-publish error semantics"`.

---

## Phase 2 — Celery Task Layer

### Task 15: ID-ify all tasks + worker reload + on_commit scheduling

**Files:** `rootfs/api/tasks.py`; callers `views/pods.py:37,67,85`, `views/volume.py:63`, `models/release.py:207`; tests `api/tests/test_tasks.py` (new) + the existing integration tests.

**Interfaces (new signatures, all JSON-compatible):**
```python
scale_app(app_id: str, user_id: int, structure: dict)
run_pipeline(release_id: str, ptypes: list | None, force_deploy: bool = False)
restart_app(app_id: str, ptype: str)          # internally app.restart(type=ptype)
delete_pod(app_id: str, pod_name: str)
mount_app(app_id: str, user_id: int, volume_id: str, path: dict)
```

- [ ] **Step 1:** Write tests: worker reload semantics (execution uses current DB values, not the enqueue-time snapshot); a reload hitting `DoesNotExist` is terminal and does not auto-retry; in eager mode the existing `test_volume_mount/unmount` and `test_pods` integration chains keep passing.
- [ ] **Step 2:** Confirm the new tests FAIL (the old signatures do not accept IDs).
- [ ] **Step 3:** Change the 5 task signatures and the in-worker reload (`Volume.objects.get(pk=volume_id, app=app)` scopes ownership); change all call sites to pass IDs; scheduling uniformly `transaction.on_commit(lambda: ...)`; the `run_pipeline` producer does `list(ptypes) if ptypes is not None else None`.
- [ ] **Step 4:** PASS + full regression of the related modules.
- [ ] **Step 5:** `git commit -m "refactor(tasks): pass ids instead of model instances"`.

### Task 16: Switch the Celery serializer to JSON

**Files:** `rootfs/api/settings/celery.py:9-15`.

- [ ] **Step 1:** Config assertion test: task_serializer/accept_content/result_accept_content are all json.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** `task_serializer='json'`, `accept_content={'json'}`, `result_accept_content={'json'}`. **Write the migration path into the commit message and the deployment docs:** first drain pickle messages (or upgrade producers first and only then stop accepting pickle), never switch directly with old messages in flight.
- [ ] **Step 4:** PASS + regression of the task chains (relies on Task 15's JSON-compatible parameters).
- [ ] **Step 5:** `git commit -m "fix(celery): switch task serialization to json"`.

### Task 17: Retry semantics fixes (5 tasks)

**Files:** `rootfs/api/tasks.py`; `rootfs/api/models/app.py:168-186,366-409,858-867`.

- [ ] **Step 1:** Failing tests: `restart_app` with a transient scheduler failure → the ServiceUnavailable retry takes effect; `delete_pod` converts non-404 K8s failures to ServiceUnavailable (a 404 is a success, ignored); `mount_app` re-raises bare; `run_pipeline` gets well-defined semantics — a transient K8s failure records state and re-raises (keeping pipeline run/deploy re-entrant first), or, if a Release failure is terminal, remove the invalid autoretry_for.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Implement: `App.restart()` logs and then raises ServiceUnavailable for transient failures; `delete_pod` converts at its exception boundary; `mount_app`'s exception swallowing becomes a bare raise; `App.pipeline()` follows the semantics chosen above.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(tasks): make retry semantics actually work"`.

### Task 18: dispatch_alert_message — one task per recipient

**Files:** `rootfs/api/tasks.py:141-160`; `rootfs/api/views/hooks.py:140`.

- [ ] **Step 1:** Failing tests: one recipient's failure does not affect the others; retry retries only the failed recipient (no duplicate sends).
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Change the signature to `dispatch_alert_message(username: str, message: dict)`; the hooks view fans out; retry only on network/429/5xx.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(alerts): dispatch messages per recipient"`.

### Task 19: send_app_log and App.log() failure isolation

**Files:** `rootfs/api/tasks.py:32-42`; `rootfs/api/utils.py:125-146`; `rootfs/api/models/app.py:105-108` (the 8 model log() sites of the same shape).

- [ ] **Step 1:** Failing tests: Quickwit 4xx/5xx are recorded instead of silently succeeding; a broker publish failure does not affect the business path or the local log.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** `utils.send_app_log()` checks the response status; the task drops the invalid bare `retry_kwargs` or enables a real autoretry (either one; lean toward best-effort + explicit logging); `App.log()` writes the local logger first, and the `send_app_log` dispatch is wrapped in `try/except` to isolate broker failures.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(logs): isolate log shipping failures from business path"`.

### Task 20: Fill in retry_backoff + delete_pod routing

**Files:** `rootfs/api/tasks.py`; `rootfs/api/settings/celery.py:22-79`.

- [ ] **Step 1:** Config assertion test: tasks with transient failures all have `retry_backoff=2`, `retry_backoff_max=60`, `retry_jitter=True`; `delete_pod` has an explicit route.
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Implement (depends on Task 17 fixing the swallowed exceptions first, otherwise backoff is meaningless).
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(tasks): add retry backoff and explicit delete_pod route"`.

### Task 21: run_pipeline time limits

**Files:** `rootfs/api/settings/celery.py:17`; `rootfs/api/settings/production.py:380-381`.

- [ ] **Step 1:** Failing test: run_pipeline's soft/hard limits cover the full pipeline budget (hard > a single watch 3600s + the deploy budget; the soft limit leaves lead time for state writes and lock cleanup).
- [ ] **Step 2:** Confirm FAIL.
- [ ] **Step 3:** Set task soft/hard time limits specifically for run_pipeline; leave the global 1800 untouched.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(celery): size pipeline task time limits to watch budget"`.

### Task 22: Delete the HTTP signal boilerplate

**Files:** `rootfs/api/tasks.py` in full; `rootfs/api/settings/testing.py:18-22` (if it holds related masking).

**Rationale:** the DB/cache cleanup for `request_started`/`request_finished` is already handled by the Celery Django fixup at task postrun; `got_request_exception` has no receivers. Delete rather than extract a decorator.

- [ ] **Step 1:** Take a full task-test baseline.
- [ ] **Step 2:** Delete the random UUID + the three HTTP signal sends + the try/except that exists only for the signals; rearrange the task body into direct calls.
- [ ] **Step 3:** Full task regression PASS.
- [ ] **Step 4:** `git commit -m "refactor(tasks): drop redundant http signal boilerplate"`.

---

## Phase 3 — Usage Outbox

> Read the matching spec section before executing each task; what follows are task anchors — the spec governs the details.

### Task 23: Event factory `build_usage_event()`

**Files:** new `rootfs/api/usage.py`, `rootfs/api/tests/test_usage.py`.

**Interfaces:** `build_usage_event(*, app_id, workspace, name, type, unit, usage, kwargs, timestamp, event_key=None) -> dict` (spec §5); identifier = SHA-256 over the canonical JSON of 8 fields (usage excluded from the hash).

- [ ] **Step 1:** Failing tests: a fixed canonical SHA-256 example, numeric-string normalization, and rejection of negative/NaN/infinity/bad UUID/empty name/unknown fields/non-object kwargs (spec §14.1).
- [ ] **Step 2:** FAIL → **Step 3:** implement (including the module contract docstring) → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "feat(usage): add canonical usage event factory"`.

### Task 24: Model producer migration

**Files:** `rootfs/api/models/app.py:1232-1254`, `volume.py:74-86`, `gateway.py:163-176`.

**Interfaces:** `to_usage(timestamp, event_key=None)` delegates to `build_usage_event()`; delete the old App-UUID/Gateway-MD5 identifiers; periodic timestamps per spec §5.3 (App/Gateway at the current hour boundary, network/volume at the start of the previous complete hour).

- [ ] **Step 1:** Failing tests: different ptype/period/Pod/PVC/Gateway/direction → different identifiers.
- [ ] **Step 2:** FAIL → **Step 3:** implement (call sites still go through the old send_usage — a legitimate intermediate state) → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(usage): delegate producers to canonical event factory"`.

### Task 25: UsageOutbox model + migration 0036

**Files:** new `rootfs/api/models/usage.py`, `rootfs/api/migrations/0036_usageoutbox.py`.

**Interfaces:** fields `identifier` (unique 64), `payload`, `status` (pending/delivered/failed), `attempts`, `available_at` (indexed), `delivered_at`, `last_error` (truncated to 2048); a `(status, available_at)` composite index (spec §7).

- [ ] **Step 1:** Failing tests: fields/unique constraints/indexes/status default.
- [ ] **Step 2:** FAIL → **Step 3:** model + hand-written migration → **Step 4:** PASS + `makemigrations --check --dry-run` clean.
- [ ] **Step 5:** `git commit -m "feat(usage): add UsageOutbox model"`.

### Task 26: enqueue_usage() transactional enrollment

**Files:** `rootfs/api/usage.py`.

**Interfaces:** `enqueue_usage(events: list[dict], *, available_at: datetime | None = None) -> list[UsageOutbox]` — the ten rules of spec §8: unset URL/empty batch returns empty without writing; over 1000 rejected; validate before writing; identifier idempotency; same id + same payload returns the existing row without resetting the backoff; same id + different payload raises DryccException and rolls back the whole batch; `send_usage` is scheduled only after `transaction.on_commit()`.

- [ ] **Step 1:** Failing tests per spec §14.2: scheduling only after commit (`captureOnCommitCallbacks` executes explicitly), rollback leaves no rows and no delivery, duplicate enrollment, conflicting batch fully rolled back, empty batch/1001-item batch, no Manager URL means zero side effects.
- [ ] **Step 2:** FAIL → **Step 3:** implement → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "feat(usage): add transactional outbox enrollment"`.

### Task 27: Switch producers to enqueue_usage

**Files:** `rootfs/api/signals.py:140-149,227-247`; the 4 `upload_{app,gateway,volume,network}_usage.py` commands.

**Key decisions (review corrections merged in):**
- Config signals use **`instance.app.to_usage(...)`** (Config has no to_usage);
- the signals keep the existing `ManagerAPI().enabled and ...` guard (the short-circuit where to_usage is not executed when disabled is unchanged);
- live events get a fresh `event_key=uuid.uuid4().hex`;
- commands do `enqueue_usage(batch, available_at=start_time + timedelta(seconds=random.randint(1, 3600)))` (the ETA base = the command's start instant; semantics unchanged);
- command tops get a lightweight early-exit predicate (no longer constructing ManagerAPI — eliminating N+1 auth I/O);
- `len(batch) >= 1000` flushes; empty batches are not enqueued.

- [ ] **Step 1:** Failing tests: the trigger/non-trigger conditions of the three signal classes (update_fields/created exactness), to_usage never called when disabled, and the command's enabled path with exact payload + call counts.
- [ ] **Step 2:** FAIL → **Step 3:** implement + fix signals.py's contract docstring (replacing the wrong "Data models for the Drycc API.") → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(usage): route producers through outbox"`.

### Task 28: ManagerAPI.send_usage 202 contract

**Files:** `rootfs/api/clients.py:93-98`.

- [ ] **Step 1:** Failing tests: 202 returns the decoded body; non-202 raises; automatic redirects disabled; timeout preserved; an empty URL counts as disabled.
- [ ] **Step 2:** FAIL → **Step 3:** implement; `get_status()` gains an exact method-level docstring (only Timeout fails open, the synthesized result is cached 1800s, a missing is_active defaults to allow — no behavior change) → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(clients): require 202 and validate usage responses"`.

### Task 29: deliver_pending_usage() + claim lease

**Files:** `rootfs/api/usage.py`.

**Interfaces:** `deliver_pending_usage(limit: int = 1000) -> int`; the spec §9.1 protocol (select_for_update skip_locked → attempts+1, available_at+10min → HTTP outside the transaction → a new transaction writes the terminal state); the full §10.3 mapping table (accepted/pending/duplicate→delivered; rejected→that event failed; 401/403/429/5xx/network→pending with backoff; 400/409/422/other permanent 4xx/unexpected redirects→the whole batch failed); backoff 60–3600s with bounded jitter and no cap; a late-finishing worker must not roll back a terminal state; logs record only identifier/status/counts/HTTP status/sanitized errors.

- [ ] **Step 1:** Failing tests per spec §14.3: the four statuses, partial batches, duplicate/conflict, ack lost→duplicate, missing/unknown/duplicate response ids, malformed JSON, non-202, timeout/401/429/5xx/permanent 4xx, claim mutual-exclusion/lease expiry/process restart, terminal states not rolled back, log sanitization.
- [ ] **Step 2:** FAIL → **Step 3:** implement → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "feat(usage): add leased outbox delivery"`.

### Task 30: send_usage becomes trigger-only

**Files:** `rootfs/api/tasks.py:13-29`.

- [ ] **Step 1:** Failing test: the task has no payload parameter and calls `deliver_pending_usage()` exactly once; the task name/route is unchanged.
- [ ] **Step 2:** FAIL → **Step 3:** implement (remove the 32-retry dependency; write the tasks.py contract docstring) → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(tasks): make send_usage a trigger-only wrapper"`.

### Task 31: upload_pending_usage recovery command

**Files:** new `rootfs/api/management/commands/upload_pending_usage.py`.

- [ ] **Step 1:** Failing tests: loop-drain until no due pending (backoff does not busy-loop); purge delivered older than 7 days (`DRYCC_USAGE_OUTBOX_RETENTION_SECONDS` default 604800); pending/failed retained forever; `--retry-failed` resets failed→pending only when explicitly invoked.
- [ ] **Step 2:** FAIL → **Step 3:** implement → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "feat(usage): add outbox recovery and retention command"`.

### Task 32: Chart wiring

**Files:** `charts/controller/templates/_helpers.tpl`, `charts/controller/templates/controller-cronjob-usage-outbox.yaml` (new, modeled on `controller-cronjob-hourly.yaml`), `charts/controller/values.yaml`.

- [ ] **Step 1:** Rendering assertions: when `workflowManagerUrl` is non-empty, API/Celery/hourly producers/recovery Job all contain `WORKFLOW_MANAGER_URL`; the recovery CronJob `*/5 * * * *`, `concurrencyPolicy: Forbid`, `restartPolicy: OnFailure`, history 1; community mode (empty URL) has neither this env nor this CronJob.
- [ ] **Step 2:** FAIL → **Step 3:** implement (single-reference convention for env helpers) → **Step 4:** `helm template` rendering assertions PASS in both modes.
- [ ] **Step 5:** `git commit -m "feat(charts): wire manager url and usage outbox recovery cronjob"`.

---

## Phase 4 — Structural Convergence

### Task 33: Pure mount refactor (B)

**Files:** `rootfs/api/models/app.py:358-364`, `rootfs/api/tasks.py`, `rootfs/api/tests/test_volume.py`.

**Iron rule: keep the original order exactly** merge → `volume.save()` → structure derivation → Release/Build validation → `_mount()` (validating earlier would change the persisted outcome when no build exists).

- [ ] **Step 1:** Model-level tests: a `build_deploy()` + `refresh_from_db()` fixture; mount then unmount (`{"web": None}`); assert both the DB path and the scheduler patch target; the docstring notes "trusted internal interface — path must be validated by the view."
- [ ] **Step 2:** FAIL → **Step 3:** `App.mount(user, volume, path)` signature change (the only caller is the task) + the task becomes a thin wrapper → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(apps): move mount orchestration into App.mount"`.

### Task 34: Push view business logic down into models

**Files:** `rootfs/api/views/workspace.py:186-206` (invitations), `views/app.py:173-212` (Config publication orchestration), `views/app.py:247-261` (Release ptype derivation), `views/pods.py:70-80` (Ptype cleanup decision), `views/metrics.py:67-95` (metric identity processing → monitor).

- [ ] **Step 1:** Add behavior tests for each site (including the duplicate-invitation response returning the real object, Config publication failure cleanup, and illegal ptype rejection).
- [ ] **Step 2:** FAIL → **Step 3:** sink each into `WorkspaceInvitation`/`Config`/`Release`/`App` model methods and the `monitor` function; the views only validate input and call one model method → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(views): move business rules onto models"`.

### Task 35: Fill in the get_object() permission contract

**Files:** `rootfs/api/views/app.py:32-33,47-55,233-236`, `settings.py:25-37,50-51,72-75`, `gateway.py:20-21,48-49`, `addon.py:100-103`.

- [ ] **Step 1:** Tests: object permission behavior for each resource's non-member/viewer/archived scenarios (404/403/409 per HasAppAccess semantics).
- [ ] **Step 2:** FAIL → **Step 3:** following `AppVolumesViewSet`/`AddonInstanceViewSet`, add explicit `check_object_permissions()`, reusing the already-resolved App to avoid duplicate queries → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(views): enforce object permission checks in get_object"`.

### Task 36: Unify the Kube→HTTP exception boundary

**Files:** `rootfs/api/exceptions.py`, `rootfs/api/views/addon.py:44-56`, `views/settings.py:29-37`.

- [ ] **Step 1:** Failing tests: Kube 404→NotFound, 409→Conflict, connection/upstream unavailable→503; an AddonClass list failure no longer appears as an empty directory; a unified error response format (no more dual-track `error` vs `detail`); the IDN bare except is narrowed to the specific encoding exception.
- [ ] **Step 2:** FAIL → **Step 3:** implement the unified translation layer → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(exceptions): unify kubernetes error translation"`.

### Task 37: Serializer-ize action input validation

**Files:** `rootfs/api/views/app.py:99-100`, `pods.py:34-35`, `hooks.py:91-92,116-117`, `admission.py:21-24`, `auth.py:92-99`, `metrics.py:178-187`.

- [ ] **Step 1:** Failing tests: empty body/wrong type/missing field/illegal number all 400 (currently 500).
- [ ] **Step 2:** FAIL → **Step 3:** write dedicated serializers for the action config; raw JSON interface boundaries explicitly convert JSON/Unicode/missing-field errors → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(views): validate custom action input with serializers"`.

### Task 38: App-level refresh_networking() unified entry point

**Files:** `rootfs/api/signals.py`, `rootfs/api/models/gateway.py:104,130-132,246-260,307-314,395-403`.

- [ ] **Step 1:** Failing tests: on TLS/Domain/Gateway/Route changes each resource is refreshed at most once (count assertions, killing the O(Gateway×Route) fan-out); prefetching TLS/Domain/Certificate/Service eliminates N+1.
- [ ] **Step 2:** FAIL → **Step 3:** add the App-level `refresh_networking()`: prefetch + per-resource dedup; signals only register changes and no longer orchestrate the resource graph by saving each other → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "refactor(networking): deduplicate refresh fan-out behind app entry point"`.

### Task 39: DB/K8s boundary — validation precedes side effects

**Files:** `rootfs/api/models/volume.py:46-53`, `appsettings.py:83-107,155-180`, `tls.py:118-121`, `domain.py:28-37`.

- [ ] **Step 1:** Failing tests: when `check_path()` fails, no PV/PVC writes occur; after a transaction rollback there is no K8s drift.
- [ ] **Step 2:** FAIL → **Step 3:** move all input and cross-object validation ahead of external side effects; change the cross-model refresh in signals to idempotent `transaction.on_commit()` operations → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(models): validate before kubernetes side effects"`.

### Task 40: Scheduler Resource base-class convergence

**Files:** `rootfs/scheduler/resources/__resource.py` and the deviating resources (daemonset/statefulset/gateway/deployment/pod/rc/rs/service/hpa/cert_manager/events/secret/namespace/addon).

- [ ] **Step 1:** Contract tests: unified signatures (`ignore_exception`, `**kwargs`, cluster-scoped omits namespace); fix the `namespace.py` parameter names; defaults stay as-is (**no mechanical global replacement**).
- [ ] **Step 2:** FAIL → **Step 3:** add the `_resource_url()`/`_get_response()`/`_merge_patch()`/`_delete_response()` protected helpers to the base class; simple resources reuse the base get/delete; specialized overrides are kept → **Step 4:** PASS + `scheduler.tests` regression.
- [ ] **Step 5:** `git commit -m "refactor(scheduler): converge resource crud contracts"`.

### Task 41: Split utils.py + cut the reverse dependency

**Files:** `rootfs/api/utils.py`; `scheduler/__init__.py:14`, `resources/pod.py:12`, `pvc.py:3`, `pv.py:3`, `networkpolicy.py:1`, `resourcequota.py:1`.

- [ ] **Step 1:** Move the Django-free data functions (jsonpath/dict_diff/dict_merge) to a neutral module so the scheduler no longer imports api.utils; `validate_*` → `api/validators.py`; locks → `api/locks.py`; `generate_app_name`/`fingerprint`/`unit_to_bytes` return to the App/Key/Volume domains; delete `SyncIterToAsyncIter` after confirming it has no callers.
- [ ] **Step 2:** Full regression PASS (pure moves, no behavior change).
- [ ] **Step 3:** `git commit -m "refactor(utils): split by responsibility and drop scheduler back-imports"`.

---

## Phase 5 — Wrap-up

### Task 42: Long-function splitting

**Files:** `scheduler/resources/deployment.py:218-300,353-416,35-100,517-537`, `pod.py:135-198,293-313`, `api/models/app.py:442-497,722-769,366-409,1379-1401`, `config.py:221-250`, `gateway.py:484-525`.

- [ ] **Step 1:** Split into decision-stage functions per the audit's suggestions (e.g. `in_progress()` → `_load_rollout_context`/`_calculate_rollout_timeout`/`_get_latest_replicaset`/`_rollout_decision`); behavior unchanged.
- [ ] **Step 2:** Full regression PASS → **Step 3:** `git commit -m "refactor: split long functions into decision stages"`.

### Task 43: mock.py duplicate initialization + field selector alignment

**Files:** `scheduler/mock.py:1115-1212`, `568-667`.

- [ ] **Step 1:** Failing tests: the initialization pre-seeding runs only once; `filter_data()` uses `filters['fields']` consistently with the production side's `query_params()` behavior.
- [ ] **Step 2:** FAIL → **Step 3:** delete the duplicate pre-seeding, reuse the parent class's resource registration, align the field selector → **Step 4:** full regression PASS.
- [ ] **Step 5:** `git commit -m "fix(mock): deduplicate init and honor field selectors"`.

### Task 44: Consumers global-configuration isolation

**Files:** `rootfs/api/consumers.py:71-81`.

- [ ] **Step 1:** Failing test: two consecutive consumer accesses do not overwrite each other's process-level `Configuration`.
- [ ] **Step 2:** FAIL → **Step 3:** switch to `ApiClient(configuration=config)` with an independent instance, without calling `set_default()` → **Step 4:** PASS.
- [ ] **Step 5:** `git commit -m "fix(consumers): avoid process-global kubernetes configuration"`.

### Task 45: Contract docstring completion + full regression

**Files:** `rootfs/api/clients.py` (module-level), `rootfs/api/views/__init__.py` (keep the re-export contract description), `AGENTS.md` (sync structural changes).

- [ ] **Step 1:** Complete the remaining contract docstrings (dashboard discipline: state the module's responsibility, call surface, and invariants).
- [ ] **Step 2:** Full verification:
```bash
cd rootfs && ../.venv/bin/flake8 api
../.venv/bin/python manage.py makemigrations --settings=api.settings.testing --check --dry-run
../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api scheduler.tests
```
- [ ] **Step 3:** `git commit -m "docs: add contract docstrings and update agent instructions"`.

---

## Explicitly Excluded (separate efforts, not in this plan)

- A full rewrite of the mock K8s control plane / envtest real-API contract tests.
- Fully typed Scheduler manifests / deployment parameter-object adoption.
- A generic DB→K8s persistence outbox (distinct from Phase 3's usage outbox).
- Aligning the Workflow repository's implementation plan (the cross-repo documentation action required by spec §15, done alongside Phase 3).

## Execution Order and Merge Strategy

Execute Phase 1 → 2 → 3 → 4 → 5 in order; within Phase 1 the tasks are independent and can run in parallel; in Phase 2, Task 15 → 16 are dependent and 17 → 20 are dependent; in Phase 3, 23 → 24 → 25 → 26 → 27 are strictly ordered, with 28/29/30/31/32 following. At the end of each phase, run the full regression and then merge.
