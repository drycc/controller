# Controller Quarter CronJob Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Consolidate Controller's 15-minute jobs into one `drycc-controller-cronjob-quarter` workload, starting with Usage outbox recovery.

**Architecture:** Move the existing Usage recovery container from its schedule-specific template into a shared quarter CronJob. Remove the standalone template and its Chart value; preserve the Manager URL guard and `Forbid` concurrency policy.

**Tech Stack:** Helm 4 / Kubernetes CronJob YAML

**Spec:** `docs/specs/2026-12-05-controller-quarter-cronjob-design.md`

## Global Constraints

- Quarter schedule is exactly `*/15 * * * *`.
- CronJob name is exactly `drycc-controller-cronjob-quarter`.
- Component label is exactly `drycc-controller-conjob-quarter` (existing chart spelling).
- Keep `concurrencyPolicy: Forbid`.
- Render the workload only when `.Values.workflowManagerUrl` is set.
- Keep the container name `drycc-controller-upload-pending-usage` and command `python -u /workspace/manage.py upload_pending_usage`.
- Do not change the hourly or daily CronJobs.
- Do not alter unrelated local changes, especially in `_tests/e2e_lib.sh`.

## Review Focus

- Manager URL unset: no Quarter CronJob and no invalid empty workload.
- Manager URL set: exactly one Quarter CronJob, with the Usage container and environment intact.
- E2E chart install no longer references the removed `usageOutbox.schedule` value.
- Hourly and daily schedules remain unchanged.
- Documentation no longer instructs operators to configure a separate Usage CronJob schedule.

---

### Task 1: Replace the Usage CronJob with the Quarter CronJob

**Files:**
- Create: `charts/controller/templates/controller-cronjob-quarter.yaml`
- Delete: `charts/controller/templates/controller-cronjob-usage-outbox.yaml`
- Modify: `charts/controller/values.yaml:67-69`
- Modify: `_tests/e2e_lib.sh:210`
- Modify: `docs/specs/2026-11-18-controller-usage-outbox-design.md:472-483,502,568`
- Modify: `AGENTS.md` (add CronJob conventions)
- Test: Helm template rendering via `helm template`; `bash -n` for the touched shell file

**Interfaces:**
- Consumes: existing `upload_pending_usage` management command and `controller-job.envs` Helm helper.
- Produces: Kubernetes CronJob `drycc-controller-cronjob-quarter` with container `drycc-controller-upload-pending-usage`.

- [ ] **Step 1: Write the failing render assertion**

Run:

```bash
helm template drycc-controller charts/controller \
  --set workflowManagerUrl=http://manager.example/ \
  > /tmp/controller-quarter-before.yaml
grep -q '^  name: drycc-controller-cronjob-quarter$' /tmp/controller-quarter-before.yaml
```

Expected: FAIL because the current chart renders `drycc-controller-cronjob-usage-outbox`, not the quarter CronJob.

- [ ] **Step 2: Create the Quarter CronJob template**

Copy the current Usage CronJob body into
`charts/controller/templates/controller-cronjob-quarter.yaml`, then change only:

- CronJob name to `drycc-controller-cronjob-quarter`
- component label to `drycc-controller-conjob-quarter`
- schedule to `"*/15 * * * *"`

Keep the outer `{{- if .Values.workflowManagerUrl }}` guard, `concurrencyPolicy: Forbid`, init container, service account, environment helper, container command, and config volume.

- [ ] **Step 3: Remove the standalone Usage CronJob and Chart value**

Delete `charts/controller/templates/controller-cronjob-usage-outbox.yaml`.

Remove the complete `usageOutbox` block from `charts/controller/values.yaml`:

```yaml
# Usage outbox recovery CronJob configuration
usageOutbox:
  schedule: "*/5 * * * *"
```

Remove this exact E2E override from `_tests/e2e_lib.sh`:

```bash
    --set usageOutbox.schedule="0 0 1 1 *"
```

- [ ] **Step 4: Update the historical usage outbox design references**

In `docs/specs/2026-11-18-controller-usage-outbox-design.md`:

- Replace the recovery CronJob path with `controller-cronjob-quarter.yaml`.
- State that the shared quarter CronJob uses a fixed `*/15 * * * *` schedule and no dedicated Chart value.
- Replace the “every five minutes” verification statement with “every fifteen minutes”.

In `AGENTS.md`, add a short CronJob convention stating that new 15-minute tasks belong in
`controller-cronjob-quarter.yaml`, Usage recovery currently runs there behind the Manager URL
guard with `Forbid`, and hourly/daily schedules must not be folded into it.

- [ ] **Step 5: Verify both render modes**

Run:

```bash
helm template drycc-controller charts/controller \
  --set workflowManagerUrl=http://manager.example/ \
  > /tmp/controller-quarter-enabled.yaml

test "$(grep -c '^  name: drycc-controller-cronjob-quarter$' \
  /tmp/controller-quarter-enabled.yaml)" -eq 1
grep -q 'schedule: "\*/15 \* \* \* \*"' /tmp/controller-quarter-enabled.yaml
grep -q 'concurrencyPolicy: Forbid' /tmp/controller-quarter-enabled.yaml
grep -q 'drycc-controller-upload-pending-usage' /tmp/controller-quarter-enabled.yaml
grep -q 'python -u /workspace/manage.py upload_pending_usage' \
  /tmp/controller-quarter-enabled.yaml
grep -q 'drycc-controller-cronjob-hourly' /tmp/controller-quarter-enabled.yaml
grep -q 'drycc-controller-cronjob-daily' /tmp/controller-quarter-enabled.yaml
! grep -q 'drycc-controller-cronjob-usage-outbox' \
  /tmp/controller-quarter-enabled.yaml
! grep -R 'usageOutbox' charts/controller _tests/e2e_lib.sh

helm template drycc-controller charts/controller \
  > /tmp/controller-quarter-disabled.yaml
! grep -q 'drycc-controller-cronjob-quarter' \
  /tmp/controller-quarter-disabled.yaml
```

Expected: all commands complete successfully; the enabled render has exactly one Quarter CronJob, and the disabled render has none.

- [ ] **Step 6: Lint and syntax-check**

Run:

```bash
helm lint charts/controller
helm lint charts/controller --set workflowManagerUrl=http://manager.example/
bash -n _tests/e2e_lib.sh
```

Expected: both lint commands report `1 chart(s) linted, 0 chart(s) failed`; shell syntax check exits 0.

- [ ] **Step 7: Review the final diff**

Run:

```bash
git diff -- charts/controller _tests/e2e_lib.sh AGENTS.md \
  docs/specs/2026-11-18-controller-usage-outbox-design.md
git status --short
```

Expected: only the intended Chart, E2E override, documentation, and new design/plan files are changed by this task; pre-existing unrelated modifications remain untouched.

- [ ] **Step 8: Commit only this task's files**

```bash
git add charts/controller/templates/controller-cronjob-quarter.yaml \
  charts/controller/values.yaml \
  _tests/e2e_lib.sh \
  AGENTS.md \
  docs/specs/2026-11-18-controller-usage-outbox-design.md \
  docs/specs/2026-12-05-controller-quarter-cronjob-design.md \
  docs/plans/2026-12-05-controller-quarter-cronjob.md
git rm charts/controller/templates/controller-cronjob-usage-outbox.yaml
git commit -m "feat(charts): consolidate 15-minute jobs into quarter cronjob"
```