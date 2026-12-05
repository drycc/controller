# Controller Quarter CronJob Design

**Date:** 2026-12-05

## Purpose

Give Controller one shared CronJob for work that must run every 15 minutes, starting
with Usage outbox recovery. Future 15-minute tasks belong in the same workload instead
of creating another schedule-specific template and values key.

## Goals

- Add `drycc-controller-cronjob-quarter` with schedule `*/15 * * * *`.
- Move the existing `upload_pending_usage` recovery container into that CronJob.
- Remove the standalone `controller-cronjob-usage-outbox.yaml` template.
- Remove the `usageOutbox.schedule` Chart value and its E2E override.
- Keep Usage behavior unchanged: the recovery workload renders only when
  `workflowManagerUrl` is configured, and it forbids concurrent runs.

## Non-Goals

- Changing Usage delivery, retry, backoff, retention, or Manager API behavior.
- Changing the hourly or daily CronJob schedules.
- Making `quarter` render an empty or placeholder workload when no 15-minute task
  applies. The current workload is Usage-only, so its existing Manager URL guard
  remains.

## Constraints

- Follow the existing `controller-cronjob-hourly.yaml` and
  `controller-cronjob-daily.yaml` template structure and `drycc-controller-*`
  resource naming.
- Preserve the Usage CronJob's `concurrencyPolicy: Forbid`; it is stricter than the
  Chart-wide default.
- Preserve unrelated local changes in `_tests/e2e_lib.sh`.

## Approaches

1. **Shared quarter template with the existing Manager guard (chosen).** Rename the
   responsibility rather than leaving two templates. Minimal manifest change and no
   empty CronJob edge case.
2. **Always-rendered quarter template.** More directly reusable for future tasks, but
   today it would need a placeholder or no-op container when Manager is unset. That is
   extra machinery with no current caller.
3. **Keep the usage-outbox template and add an empty quarter template.** Creates two
   15-minute schedules and does not meet the consolidation goal.

## Design

- Create `charts/controller/templates/controller-cronjob-quarter.yaml` based on the
  existing Usage CronJob.
- Name the CronJob `drycc-controller-cronjob-quarter`; label its component
  `drycc-controller-conjob-quarter`, matching the existing chart spelling.
- Set `schedule: "*/15 * * * *"`, `concurrencyPolicy: Forbid`, UTC timezone, and the
  same history limits, init container, service account, environment, and config mount
  as the current Usage recovery CronJob.
- Keep the whole resource behind `{{- if .Values.workflowManagerUrl }}`.
- Keep the container name `drycc-controller-upload-pending-usage` and command
  `python -u /workspace/manage.py upload_pending_usage`.
- Delete `controller-cronjob-usage-outbox.yaml` and the `usageOutbox` values block.
- Remove the `usageOutbox.schedule` override from `_tests/e2e_lib.sh`.

## Verification

- Render with `workflowManagerUrl` unset and confirm the Quarter CronJob is absent.
- Render with `workflowManagerUrl` set and confirm:
  - only `drycc-controller-cronjob-quarter` exists for this workload;
  - schedule is `*/15 * * * *`;
  - concurrency policy is `Forbid`;
  - the `upload_pending_usage` container and its environment remain present.
- Run `helm lint` for the Controller chart.