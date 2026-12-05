# Controller Quarter CronJob Design

**Date:** 2026-12-05

## Purpose

Give Controller one shared CronJob for work that must run every 15 minutes. It hosts
Usage outbox recovery and the community App replica synchronization. Future 15-minute
tasks belong in the same workload instead of creating another schedule-specific
template and values key.

## Goals

- Add `drycc-controller-cronjob-quarter` with configurable default schedule
  `*/15 * * * *`.
- Move the existing `upload_pending_usage` recovery container into that CronJob.
- Add `sync_app_replicas` as a second container in the same CronJob.
- Remove the standalone `controller-cronjob-usage-outbox.yaml` and
  `controller-cronjob-app-replica-sync.yaml` templates.
- Remove the `usageOutbox.schedule` and `appReplicaSync` Chart values.
- Always render the quarter CronJob because replica synchronization is a community
  feature. Usage recovery remains safe when `workflowManagerUrl` is unset.
- Forbid concurrent runs.

## Non-Goals

- Changing Usage delivery, retry, backoff, retention, or Manager API behavior.
- Changing the hourly or daily CronJob schedules.
- Separating the two quarter containers into distinct schedules.

## Constraints

- Follow the existing `controller-cronjob-hourly.yaml` and
  `controller-cronjob-daily.yaml` template structure and `drycc-controller-*`
  resource naming.
- Preserve the Usage CronJob's `concurrencyPolicy: Forbid`; it is stricter than the
  Chart-wide default.
- Preserve unrelated local changes in `_tests/e2e_lib.sh`.

## Approaches

1. **Always-rendered shared quarter template (chosen).** Hosts both Usage recovery and
   replica synchronization. Replica synchronization is community behavior, so the
   schedule cannot be Manager-gated.
2. **Manager-gated quarter template with a separate replica CronJob.** Preserves the
   old Usage gate but creates the duplicate 15-minute schedule this consolidation
   removes.
3. **Manager-gated quarter template without replica reconciliation.** Leaves
   community replica state unmanaged.

## Design

- Create `charts/controller/templates/controller-cronjob-quarter.yaml` based on the
  existing Usage CronJob.
- Name the CronJob `drycc-controller-cronjob-quarter`; label its component
  `drycc-controller-conjob-quarter`, matching the existing chart spelling.
- Set `schedule: {{ .Values.quarter.schedule }}`, default `*/15 * * * *`,
  `concurrencyPolicy: Forbid`, UTC timezone, and the same history limits, init
  container, service account, environment, and config mount as the Usage recovery
  CronJob.
- Keep the container names `drycc-controller-upload-pending-usage` and
  `drycc-controller-sync-app-replicas`.
- Run `python -u /workspace/manage.py upload_pending_usage` in the first container and
  `python /workspace/manage.py sync_app_replicas` in the second. The command reads
  `DRYCC_APP_REPLICA_SYNC_BATCH_SIZE` (default 200) from the Chart's existing
  `environment` map.
- Delete `controller-cronjob-usage-outbox.yaml`,
  `controller-cronjob-app-replica-sync.yaml`, the `usageOutbox` values block, and the
  `appReplicaSync` value.
- Remove the `usageOutbox.schedule` override from `_tests/e2e_lib.sh`.

## Verification

- Render with `workflowManagerUrl` unset and confirm the Quarter CronJob exists with
  the replica-sync container and without Manager usage delivery.
- Render with `workflowManagerUrl` set and confirm:
  - only `drycc-controller-cronjob-quarter` exists for this workload;
  - schedule is `*/15 * * * *`;
  - concurrency policy is `Forbid`;
  - both `upload_pending_usage` and `sync_app_replicas` containers are present.
- Run `helm lint` for the Controller chart.