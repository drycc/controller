# App Access Permission Convergence and Commercial Gate Boundary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Converge the App access permission architecture: delete the empty-shell overrides left behind by the archive refactoring; close the real gaps in the commercial gate (App create/transfer checking Workspace commercial status) and harden the `ManagerAPI.get_status()` failure policy first; pin down the "`get_object()` must authorize" contract with the existing test matrix and add the two untested viewsets.

**Architecture principle (the boundary ruling for this plan):** remote commercial checks follow "resource consumption", not "entity registration" — auth checks user status (already present), Workspace creation does only local authorization (never checks remote; a new workspace is necessarily unknown to Dashboard), **App create/transfer checks workspace status (added by this plan)**, and App and sub-resource access checks archived + workspace status (already present).

**Tech Stack:** Django 5.2 / DRF 3.18 / PostgreSQL / Valkey / requests.

**Spec:** `docs/specs/2026-11-18-controller-commercial-status-design.md` (the §4/§7 failure policy and the §6.1 caller semantics are the authoritative basis).

## Global Constraints

- AGENTS.md is the single source of truth for conventions: fat model, flake8 99 cols / complexity max 12, single quotes.
- Test command: `cd rootfs && DRYCC_DATABASE_URL='postgres://postgres:@127.0.0.1:5432/postgres' DRYCC_VALKEY_URL='redis://:@127.0.0.1:6379' ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput <modules>` (local devservices containers, postgres trust auth).
- Each task is an independent commit in conventional-commit style; run `../.venv/bin/flake8 <changed files>` before committing.
- The 404/403/409 semantics, hooks, consumers, and the 11 manual checks in `get_object()` are **all untouched** (adversarial review already rejected the front-door and template-method approaches).
- Verified facts (do not re-litigate): repo-wide only `AppViewSet.perform_create` (app.py:146) passes a Workspace object to `HasAppAccess`; testing.py has Manager off by default (`WORKFLOW_MANAGER_URL` commented out); `custom_exception_handler` can convert `Http404`/`ServiceUnavailable` into the unified error envelope.

## Review Focus

1. **The directionality of fail-open:** transient failures (Timeout/ConnectionError/5xx) → allow and **do not cache**; 4xx/invalid responses → `ServiceUnavailable`. Do not get it backwards and turn 4xx into allow as well (current bug: a missing `is_active` defaults to True).
2. **Shared auth-chain changes:** `get_user_status` goes through the same `get_status`, so any change to the failure modes of user authentication after the hardening must be covered by `test_authentication.py`.
3. **Chicken-and-egg guard:** nowhere may a status check be used against a workspace that "does not yet exist / is not yet bound" to block creation; an unknown workspace's App creation being rejected is the **accepted commercial model** (bind payment first, then open apps) and needs a test to pin it down.
4. **Message passthrough:** the inactive manager message enters the 403 envelope as-is; sanitized logs must not contain tokens/secrets.
5. **Test matrix registration rule:** any new app-scoped viewset with a custom `get_object()` must go into `TestAppScopedObjectPermissions.object_cases`.

---

### Task 1: Delete the BaseAppViewSet empty-shell override (Stage 0)

**Files:** `rootfs/api/viewsets.py:46-67`; test anchor `rootfs/api/tests/test_app_archive.py`.

**Background:** the `check_object_permissions` override is down to a `super()` passthrough — a leftover after the f93e0580 archive refactoring moved the logic into `HasAppAccess`. DRF's default implementation is byte-for-byte equivalent.

- [ ] **Step 1:** Run `api.tests.test_app_archive` and confirm the baseline PASSes.
- [ ] **Step 2:** Delete `viewsets.py` lines 66-67 (the whole `def check_object_permissions` method).
- [ ] **Step 3:** Run `api.tests.test_app_archive` and confirm it still PASSes (especially `test_non_app_object_is_configuration_error` — the `ImproperlyConfigured` comes from `HasAppAccess`, triggered via the default DRF path).
- [ ] **Step 4:** `../.venv/bin/flake8 api/viewsets.py`; commit `git commit -m "refactor(viewsets): drop dead check_object_permissions override"`.

### Task 2: Manager failure-policy hardening + Workspace commercial status extension (Stage 1)

**Files:** `rootfs/api/clients.py:129-151`, `rootfs/api/permissions.py:27-48`, `rootfs/api/views/app.py:149-163`; tests `rootfs/api/tests/test_clients.py`, `rootfs/api/tests/test_app_archive.py`, `rootfs/api/tests/test_app.py`, `rootfs/api/tests/test_authentication.py`, `AGENTS.md`.

**Background:** ① `get_status` catches only `Timeout`: ConnectionError→500, 5xx HTML→JSONDecodeError→500, 4xx JSON `{}`→allow by default — the design doc §7 already lists these as targets. ② App create/transfer does not check Workspace commercial status: a workspace in arrears can still open new K8s footprints (namespace/quota/networkpolicy).

**New semantics (design doc §7):**

| Case | Behavior |
|---|---|
| Manager not configured | `(True, None)`, no HTTP (unchanged) |
| Valid 200 with `is_active` a bool | cache (only this case writes the cache) and return |
| Timeout / ConnectionError / HTTP ≥500 | transient fail-open: `(True, message)`, **no cache write** |
| Auth failure / other 4xx / non-200 | `ServiceUnavailable` |
| 200 but invalid JSON, non-dict, missing `is_active`, non-bool, or `message` not a str | `ServiceUnavailable` |

- [ ] **Step 1 (RED clients):** add the failure matrix to `test_clients.py`: Timeout/ConnectionError/500/503-HTML → fail-open and `cache.set` not called; 401/404 → `ServiceUnavailable`; non-JSON/list/missing `is_active`/non-bool → `ServiceUnavailable`; valid active/inactive → exact tuple + `cache.set` once; cache hit → no HTTP. Run the tests and confirm FAIL (currently 4xx/missing fields allow, and ConnectionError raises an uncaught exception).
- [ ] **Step 2 (GREEN clients):** rewrite `get_status()` per the table above; `from api.exceptions import ServiceUnavailable` (no circular import). Update the docstring and module-header line 10 in sync. Run the Step 1 tests to PASS.
- [ ] **Step 3:** Re-check the existing cases in `test_authentication.py` on the path shared with `get_user_status`, adjust the expectations to the new semantics, and run them all.
- [ ] **Step 4 (RED permissions):** add `test_workspace_object_checks_manager_workspace_status` to `test_app_archive.py`: a Workspace object + a mocked `get_workspace_status` returning `(False, 'workspace inactive')` → `PermissionDenied` (message identical, called with the slug, and the caller's action is create's role requirement); the success path returns True. Run and confirm FAIL (currently Workspace objects are allowed through directly).
- [ ] **Step 5 (GREEN permissions):** `HasAppAccess`: add an `isinstance(obj, Workspace)` branch to `has_object_permission`; extract `_check_workspace_status(workspace_id)` for reuse by both `_has_app_access` and the Workspace branch. Run Step 4 to PASS.
- [ ] **Step 6 (RED transfer/create):** `test_app.py`: ① Manager on + workspace inactive → `POST /v2/apps` → 403 (no App created, no namespace scheduler calls); ② transfer to an inactive target → 403, workspace unchanged; ③ creation allowed on Manager timeout (fail-open pinned). Run and confirm FAIL (currently create/transfer succeed).
- [ ] **Step 7 (GREEN transfer):** `AppViewSet.update()`: after the target-admin check and before `transfer_to()`, add `self.check_object_permissions(self.request, workspace)`. Run Step 6 to PASS (① and ③ take effect naturally via Step 5's Workspace branch).
- [ ] **Step 8:** Checkpoint: for cases that enable `WORKFLOW_MANAGER_URL` — `test_config.py:169,569,589,615,636`, `test_volume.py:220-298`, `test_app.py:1061`, etc. — if they create an App inside a settings context, add a mock `get_workspace_status`.
- [ ] **Step 9:** AGENTS.md: change the Workspace-object semantics sentence to "App creation and transfer targets additionally require the Manager Workspace status"; add the `get_status` failure policy and accepted-risk (fail-open + the cache is not a hard boundary); note the "entity registration does not check remote, only resource consumption does" boundary. Full `api scheduler.tests`; flake8; commit `feat(perms): gate app create and transfer on workspace commercial status`.
- [ ] **Step 10 (wrap-up):** Before going live, verify cross-repo how Dashboard responds to an unknown workspace (recorded as an AGENTS.md note; does not block this commit).

### Task 3: Test matrix completion (Stage 2)

**Files:** `rootfs/api/tests/test_perm.py:213-301`, `AGENTS.md`.

**Background:** `TestAppScopedObjectPermissions` is the enforcer of "every custom `get_object()` must authorize", but `object_cases` is missing `AppVolumesViewSet` (volume.py:20-25) and `AddonInstanceViewSet` (addon.py:72-77). Production code is untouched.

- [ ] **Step 1:** Add a Volume fixture to setUp (fields per the existing construction in `test_volume.py`); append to `object_cases` `('volume', AppVolumesViewSet, {'name': 'test-volume'})` and `('addon instance', AddonInstanceViewSet, {'name': 'test-addon'})` (reusing the existing addon fixture).
- [ ] **Step 2:** Run `api.tests.test_perm`: the two new cases must pass the existing four assertion groups (non-member PermissionDenied, viewer write PermissionDenied, archived Conflict, viewer read success). If anything fails → the production code has a bug; handle it per systematic-debugging.
- [ ] **Step 3:** Add the registration rule to the class docstring: "any new app-scoped viewset with a custom `get_object()` must be added to `object_cases`".
- [ ] **Step 4:** Append "and register it in `TestAppScopedObjectPermissions.object_cases`" to the AGENTS.md permission rule; in the archive section, reword "`BaseAppViewSet.check_object_permissions()`" to "via `HasAppAccess` (invoked by `check_object_permissions`)". Full `api scheduler.tests`; flake8; commit `test(perms): cover volume and addon instance object permissions`.

---

## Explicitly Excluded (adversarial-review rulings, not done)

- The `HasAppAccess.has_permission` request-level front door: all three critics rejected it (existence enumeration, throttle ordering, OPTIONS behavior, double execution).
- A checked template method (`_get_object`): a single-call-site abstraction, over-engineered.
- A remote check on Workspace creation: chicken-and-egg (a new workspace is necessarily unknown to Dashboard → could never be created); if "create-and-activate" is ever needed, the correct shape is a commercial activation call (a separate cross-repo effort).
- Pre-existing items: the Filer bare webdav proxy, the Consumers 1h permission cache, and the inconsistency of sub-resource non-member 403 vs AppViewSet 404 — recorded, not changed.

## Execution Order

Task 1 → Task 2 → Task 3, each an independent commit. Full verification commands are in Global Constraints.
