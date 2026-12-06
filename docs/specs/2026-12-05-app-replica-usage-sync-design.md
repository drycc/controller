# App Replica Usage and State Sync Design

**Date:** 2026-12-05  
**Status:** Implemented; integrated into quarter CronJob; full suite 881 tests passed

## 1. Intent

HPA and direct Kubernetes scaling can change an App's replica count while the
Controller or PostgreSQL is unavailable. The existing Admission webhook normally
mirrors those changes into `App.structure`, but a missed write leaves the database
stale and currently affects subsequent App Usage.

This design makes three separable guarantees:

1. App limits Usage uses observed Kubernetes replica data and retains the current
   business rule: for each App, ptype, Plan, and complete UTC hour, bill the
   maximum observed replica count.
2. Admission callbacks remain as a low-latency database mirror, but Controller,
   webhook, or PostgreSQL failures must not block Kubernetes scaling or other
   workload admission handled by these observational callbacks.
3. The `sync_app_replicas` periodic task provides eventual consistency between
   Kubernetes replica state and `App.structure`, while the database remains
   authoritative for managed workload configuration and HPA settings.

The Plan determines the fixed resources and price of one replica. This design does
not meter actual CPU or memory utilization and does not change the Usage wire
shape.

## 2. Existing Behavior and Constraints

The relevant existing implementations are:

- `rootfs/api/admissions.py`: `DeploymentsScaleHandler` handles
  `apps/deployments/scale` and atomically writes the request's `spec.replicas`
  into `App.structure` with `jsonb_set`.
- `charts/controller/templates/mutate/controller-mutate-webhook.yaml`: the
  webhook currently uses `failurePolicy: Fail` and includes Deployment scale and
  Job status callbacks.
- `rootfs/api/models/app.py`: `UsageMixin.to_usage()` emits `name=Plan`,
  `usage=App.structure[ptype]`, and `kwargs={'ptype': ptype}`.
  `StateMixin.state_to_k8s()` recreates missing Deployments but does not reconcile
  replica drift or HPA objects.
- `rootfs/api/management/commands/load_db_state_to_k8s.py`: the daily command
  publishes database state to Kubernetes.
- `rootfs/api/management/commands/upload_app_usage.py`: the hourly command
  currently produces a database-backed snapshot for the current hour.
- `rootfs/api/monitor.py` and the network/volume producers: VictoriaMetrics is
  already the historical observation path for other Usage types.
- `rootfs/api/usage.py`: periodic Usage identifiers are deterministic and exclude
  the measured quantity. An existing identifier cannot be reused with a different
  payload.
- The Workflow/Dashboard Usage contract treats `limits` events as gauge
  observations. Compute aggregation takes one maximum observation per canonical
  App/ptype/hour; it does not sum every gauge sample.

Kubernetes HPA changes the workload's Scale subresource. For this design,
`Deployment.spec.replicas` is the billable replica observation: it is the target
that HPA or a user actually set in Kubernetes. `status.replicas`,
`status.readyReplicas`, and `status.availableReplicas` remain runtime health and
rollout observations, not the billable quantity.

PostgreSQL is authoritative for undelivered Usage outbox rows and desired managed
configuration. VictoriaMetrics is authoritative for historical replica
observations. Neither a missing observation nor a failed Kubernetes query may be
converted to zero Usage.

## 3. Goals

- Preserve the existing `limits` Usage schema, Plan identity, ptype dimension, and
  hourly-maximum business rule.
- Recover hourly Usage that was not generated while Controller, Celery, or
  PostgreSQL was unavailable, within the configured metrics/backfill retention.
- Keep Admission-based mirroring for low latency and direct `kubectl scale`
  compatibility.
- Prevent observational webhook or database failures from blocking Kubernetes
  workload operations.
- Periodically repair missed replica mirror writes without fighting newer scale
  operations.
- Extend the existing daily database-to-Kubernetes publisher to repair missing or
  drifted HPA configuration from the latest `AppSettings`; do not widen the
  replica sync command into a general state reconciler.
- Preserve missing-Deployment repair and archived-App behavior.
- Make drift, missing observations, conflicts, and failed synchronization visible
  to operators.

## 4. Non-Goals and Anti-Goals

- No charging by CPU/memory utilization, Ready replicas, or time-weighted
  replica-seconds. Those are different billing semantics.
- No change to the nine-field Usage event or the `(cluster, identifier)`
  deduplication contract.
- No new long-running watch loop as the sole recovery mechanism. Kubernetes watch
  history is not a durable Usage log.
- No rewriting of an accepted Usage event when a later observation changes its
  value. Closed-period correction remains an explicit Dashboard adjustment flow.
- No bulk overwrite of operator-managed ResourceQuota or NetworkPolicy objects.
- No interpretation of an unreachable cluster, missing Deployment, or missing
  metric as proof of zero replicas.
- No resurrection of archived Apps or arbitrary unmanaged Kubernetes resources.
- No reconstruction of Usage for App identities that no longer exist and cannot
  supply their App, Workspace, and Plan attribution; such cases require existing
  records or explicit operator recovery.

## 5. Approaches Considered

### 5.1 Periodic replica mirroring only

Read the latest `Deployment.spec.replicas` every few minutes and update
`App.structure`; continue generating Usage from the database.

This is the smallest repair and restores current-state consistency. It cannot
recover an hourly maximum when several scale operations occurred during an
outage. For example, `2 -> 8 -> 3` is indistinguishable from `2 -> 3` after the
outage. This is useful as one component, but insufficient for billing recovery.

### 5.2 Periodic mirroring plus historical metrics, selected

Combine periodic replica mirroring with hourly `max_over_time` observations from
VictoriaMetrics. Admission remains a fast path, `sync_app_replicas` is the state
backstop, and Usage no longer depends on the webhook having successfully written
PostgreSQL at scale time.

This preserves the current hourly-maximum billing contract and allows missing
complete hours to be regenerated idempotently. It adds a commercial Usage
dependency on replica metrics and requires explicit missing-data handling.

### 5.3 Event-sourced scaling or a separate observed-state model

Persist every scale event in a new durable log, or separate desired and observed
replica structures throughout the API and deployment model.

This could support more general accounting but is a substantially larger schema,
API, deployment, and Dashboard change. It is unnecessary for the confirmed
hourly-maximum gauge semantics.

## 6. Architecture

```text
                         fast, best-effort mirror
HPA / kubectl scale ------------------------------+
          |                                      |
          v                                      v
Deployment.spec.replicas                 App.structure
          |                                      ^
          |                                      |
          |                    periodic sync_app_replicas
          |
          +--> kube-state-metrics --> VictoriaMetrics
                                         |
                                         v
                         hourly maximum per App / ptype / Plan
                                         |
                                         v
                              canonical Usage events
                                         |
                                         v
                              durable UsageOutbox

Latest AppSettings.autoscale --> daily load_db_state_to_k8s --> Kubernetes
Latest Release/App.structure --> missing Deployment repair --> Kubernetes
```

The three replica paths have different responsibilities:

| Path | Responsibility | May block scaling? |
| --- | --- | --- |
| Admission webhook | Low-latency `App.structure` mirror | No |
| `sync_app_replicas` | Eventual current-state consistency | No |
| VictoriaMetrics Usage producer | Historical hourly billing observation | No |

## 7. Replica Observation and Hourly Usage

### 7.1 Metric and resource mapping

Add an App replica Usage PromQL template following the existing network and volume
template pattern. The query evaluates `kube_deployment_spec_replicas` over a
complete hour and groups by at least `namespace` and `deployment`:

```promql
max by (namespace, deployment) (
  max_over_time(
    kube_deployment_spec_replicas{namespace=~"{{namespaces}}"}[{{duration}}]
  )
)
```

The final template may include only necessary label or tenant adaptations required
by the installed VictoriaMetrics/kube-state-metrics stack. It must retain the
`namespace` and `deployment` output dimensions.

Build the `(namespace, deployment) -> (App, ptype)` map from current Apps and
`App.get_deploy_name(ptype)` rather than splitting ptype names on `-`. Batch Apps
using the existing metrics-producer pattern. A Deployment that cannot be mapped to
a current App/ptype is logged and not assigned invented billing identity.

### 7.2 Complete-hour semantics

For a run at UTC hour boundary `stop`:

- Evaluate the instant query at `time=stop` so `max_over_time` covers
  `[stop - 3600, stop)` rather than the wall-clock execution time.
- Reject metric samples whose returned timestamp falls outside that hour.
- Set the Usage event timestamp to `stop - 3600`, matching network/volume
  complete-hour conventions.
- Emit one `limits`/`number` event per observed App, ptype, and Plan with the
  maximum `spec.replicas` sample in that hour.
- Obtain the Plan and ptype set active at the target hour from Config history.
  Apps with no Config at that hour predate their first deployment and are skipped.
  Plan changes and real-time keyed gauge events retain their existing semantics;
  this work does not introduce time-weighted Plan pricing.
- Keep existing real-time gauge events. The hourly-maximum consumer rule makes
  them additional observations, not additive deltas.

Example: observations `2 -> 8 -> 3` in one hour produce an hourly periodic Usage
quantity of `8`.

### 7.3 Recovery and idempotency

The hourly producer processes the latest complete hour and scans a configurable
bounded lookback for missing hourly periodic events. The initial default lookback
is 24 hours; operators can invoke an explicit start/end backfill for longer
outages within VictoriaMetrics retention.

No new checkpoint model is required for this iteration:

- Derive the deterministic event identity from the existing canonical App,
  Workspace, Plan, type, unit, ptype, and hour material.
- Use existing `UsageOutbox` rows to skip already enrolled periodic identities and
  enqueue only missing observations.
- Re-observe the latest complete hour even when its identities exist so a changed
  maximum is logged as an immutable conflict. Older missing hours are the recovery
  priority; a late correction older than the latest complete hour requires the
  explicit adjustment flow.
- Redelivery continues through the existing outbox recovery CronJob.
- Kubernetes CronJob missed-schedule catch-up is not relied upon; the producer's
  lookback owns Usage recovery.

The default lookback is an operational bound, not a claim that unlimited history
is recoverable. Backfill must not exceed available metrics retention. Automatic
lookback uses the Plan active at the target hour. It skips an hour and raises an
exception when `App.updated` is later than the target hour boundary, because this
iteration has no historical Workspace snapshot with which to prove attribution
unchanged. The daily `load_db_state_to_k8s` command reconciles through
`App.reconcile_to_k8s()` without saving App, so it leaves `App.updated` unchanged and
cannot permanently exclude an hour from lookback retry. Operators resolve real
Plan/Workspace changes through explicit manual adjustment rather than moving historical
Usage to a current identity.

Explicit manual backfill may extend beyond the local delivered-outbox retention
when the events remain within VictoriaMetrics retention. At that point local
duplicate detection is unavailable, so delivery relies on Dashboard's
`(cluster, identifier)` idempotency. Identical events return `duplicate`; changed
payloads are rejected and require intervention.

If the same identifier already exists with an identical payload, it is a duplicate.
If it exists with a different quantity, preserve the original row, exclude the
conflict from the batch, log/alert it, and continue processing unrelated Apps.
Never overwrite the old payload to force acceptance. Conflicting previously
emitted observations follow the explicit commercial adjustment process.

### 7.4 Missing or stale data

- A real metric sample of zero is a valid observed value.
- No sample for an expected Deployment is `unknown`, not zero.
- If required metrics are unavailable for a commercial hourly run, do not silently
  fall back to stale `App.structure` and do not invent Usage. Leave the hour
  available for a later lookback retry and surface the failure.
- A late metrics query that changes an already emitted hourly value creates a
  reconciliation exception; it does not mutate historical Usage.
- Community behavior remains unchanged when no Manager URL is configured. A
  commercial deployment must have the required VictoriaMetrics and
  kube-state-metrics replica metrics enabled.

### 7.5 One-off `run` Usage

`run` remains outside the Deployment replica metric and automatic historical
lookback. `upload_app_usage` retains its existing database-backed `run` behavior
and timestamp for the current hour, so this work neither drops one-off run Usage
nor claims that historical run observations can be reconstructed from Deployment
metrics.

## 8. Admission Availability

Keep `DeploymentsScaleHandler` and its atomic `jsonb_set` update. It remains useful
for immediate API state, direct `kubectl scale`, and reducing the chance that a
later deployment starts from a stale replica value.

Change the availability contract as follows:

- A transient PostgreSQL connection/timeout failure is logged and returns an
  allowed Admission response; `sync_app_replicas` repairs the mirror later.
- The observational webhook configuration uses `failurePolicy: Ignore`, so an
  unavailable Controller/mutate service does not block HPA, direct scaling, Job
  status updates, or other resources matched by this non-security webhook.
- Explicit Admission denials produced by a reachable, correctly configured
  endpoint remain denials. `failurePolicy: Ignore` handles webhook invocation
  failures; it does not turn an explicit `allowed: false` response into success.
- Dry-run requests do not write PostgreSQL. Declare the matching admission
  side-effects semantics rather than claiming the current database write has no
  side effects.

The webhook is not a Usage delivery mechanism and does not enqueue historical
Usage. Its only replica responsibility is the current database mirror.

## 9. Periodic Replica State Sync

### 9.1 Command, naming, and schedule

Add a focused `sync_app_replicas` management command. The name describes its only
responsibility: synchronize Kubernetes replica state into `App.structure`.

Use these names consistently:

| Location | Name |
| --- | --- |
| Management command | `sync_app_replicas` |
| Helm values | `quarter.schedule`; batch size through `environment` |
| CronJob | `drycc-controller-cronjob-quarter` |
| Template | `controller-cronjob-quarter.yaml` |
| Logs and metrics | `app replica sync` |

The shared quarter CronJob runs every 15 minutes by default:

```cron
*/15 * * * *
```

Admission normally mirrors scale operations immediately. Usage reads historical
metrics and does not wait for this command, so a five-minute interval would add
database and Kubernetes read load without improving billing accuracy.

Add `sync_app_replicas` as a container in the existing quarter CronJob rather than
creating another schedule. The quarter job:

- uses `concurrencyPolicy: Forbid`;
- keeps a bounded active deadline shorter than the normal interval;
- uses the existing Controller job environment and RBAC;
- exposes the cadence through `quarter.schedule`; the batch size comes from
  `DRYCC_APP_REPLICA_SYNC_BATCH_SIZE` (default 200) through the Chart's existing
  `environment` map;
- reads and writes the primary PostgreSQL connection;
- always renders because replica synchronization is a community feature, including
  when `workflowManagerUrl` is unset. The Usage recovery container remains harmless
  when no Manager delivery is configured.

The daily `load_db_state_to_k8s` command remains the broader
networking/resource and HPA backstop. It gains HPA repair from the latest
`AppSettings.autoscale`; `sync_app_replicas` does not own HPA or Deployment
creation.

### 9.2 Per-App algorithm

For each non-archived App:

1. Read only the App fields needed for the comparison from the primary database,
   including the original `structure` values used for conditional updates.
2. List Drycc-managed Deployments for that App and map current ptypes through their
   Drycc labels/names.
3. For every known current ptype with an existing Deployment, read
   `spec.replicas`. Compare it with the original `App.structure[ptype]`.
4. Equal values do not enter the update set and produce no database write.
5. A missing Deployment, failed read, or unexpected non-200 response never writes
   replica zero. Daily resource repair owns missing Deployment recreation.
6. Isolate errors per App, continue other Apps, then return a failed command result
   if any Kubernetes read or batch update failed so the Job and alerts expose the
   incomplete pass.

Only known current ptypes are mirrored. An orphaned or unmanaged Deployment must
not add a new ptype to `App.structure`. Existing cleanup paths own obsolete
resource removal.

### 9.3 Batched conditional updates

Accumulate drift corrections by App. When `DRYCC_APP_REPLICA_SYNC_BATCH_SIZE`
(default 200) Apps are ready, execute one parameterized
`UPDATE ... FROM (VALUES ...)` statement. Each
App appears at most once per statement and its patch contains only changed ptypes.

The SQL must:

- merge the patch with `structure || patch` so unrelated ptypes are preserved;
- require `archived = FALSE`;
- require `structure @> expected` so every changed ptype still holds the value
  observed at read time;
- guard absent keys with `NOT structure ?| missing_keys`;
- include `structure IS DISTINCT FROM structure || patch` so even a concurrent or
  composite no-op does not create a new row version;
- use the primary database connection.

If a row is not updated, a newer database write won the race or the values became
equal. Do not overwrite it with the older observation; the next pass compares
again.

Do not use an ordinary whole-structure ORM `bulk_update()`: it can overwrite
concurrent changes to other ptypes. Use a JSONB partial patch.

### 9.4 Consistency and lifecycle rules

- Kubernetes `Deployment.spec.replicas` is authoritative for the current replica
  mirror, for both HPA and direct scaling.
- PostgreSQL remains authoritative for Release/configuration content and expected
  HPA settings.
- Include `archived=False` in replica updates. Archived Apps intentionally have
  zero actual workloads while retaining their pre-archive `App.structure`; the
  command must not overwrite it with zero.
- Convert Kubernetes HTTP/connection errors per App so one namespace failure does
  not abort the batch. Drift-correction logs include App, ptype, old, and new
  values; HPA repair logs identify the failing ptype.
- `run` Jobs are not Deployments and are not included in this replica sync command.
  Their existing Usage/lifecycle semantics are unchanged.
- Equal values produce no database write. Successful no-drift passes are quiet
  apart from normal summary logging.
- All operations are idempotent and safe to retry after partial failure.

The conditional update prevents the common stale-write race without introducing a
new resource-version schema. A later pass remains the final backstop for any
interleaving.

## 10. Observability and Operations

At minimum, structured logs must identify App, ptype, hour where applicable, old
and new replica values, and the failed synchronization stage. Aggregate Job
failure, drift correction, missing metrics, and identifier conflicts into the
existing monitoring/alerting path.

Operators need to distinguish:

- `synced`: current database state was repaired;
- `pending observation`: an hour has no billable event yet and remains eligible
  for retry/backfill;
- `conflict`: an immutable Usage identity already has another payload and needs
  commercial reconciliation;
- `unknown`: Kubernetes or metrics was unavailable and no zero/absence conclusion
  was made.

Document `sync_app_replicas`, `quarter.schedule`,
`DRYCC_APP_REPLICA_SYNC_BATCH_SIZE`, the hourly lookback setting, explicit
backfill command arguments, metrics retention requirement, and failure runbook.

## 11. Rollout

1. Add and verify replica metrics and the new Usage query in a non-production
   cluster, including a real HPA scale-up and scale-down.
2. Introduce `sync_app_replicas` and non-blocking Admission behavior.
3. Enable historical App Usage production at an hour boundary. The lookback fills
   only missing hours; existing conflicting events are reported, never replaced.
4. Compare the new hourly maxima against current database-backed observations for
   one validation window. Differences are evidence of drift, not a reason to
   rewrite already accepted Usage.
5. Retain the existing outbox delivery and recovery jobs unchanged apart from any
   batching needed by historical App production.

## 12. Acceptance and Failure Tests

### Unit and producer tests

- HPA target replicas, not Ready replicas, determine the Usage quantity.
- A sequence such as `2 -> 8 -> 3` produces hourly maximum `8`.
- Zero observations and missing observations are distinguished.
- Plan and ptype identity, canonical identifiers, 1000-event batching, and
  complete-hour timestamps are preserved.
- Lookback retries missing hours without duplicating identical outbox events.
- Conflicting identifiers do not block unrelated Apps and never rewrite payloads.
- Webhook database/transient service failures cannot reject a scale operation.
- Dry-run Admission does not write the database.
- `sync_app_replicas` updates drift only when the conditional old value still
  matches, batches changes by App, and performs no write when values are equal.
- Missing Kubernetes resources and API errors never become zero replicas.
- Missing/drifted/extra managed HPAs are repaired by `load_db_state_to_k8s`.
- Archived Apps and unrelated/orphan Deployments are not modified.
- One App failure does not prevent synchronization of another App, and the command
  ultimately reports failure.

### Integration/failure injection

- Scale through HPA while Controller API/Celery is stopped; recover and verify the
  correct hourly maximum is enrolled.
- Scale while PostgreSQL is unavailable; verify Kubernetes scaling is not blocked,
  the next replica sync repairs `App.structure`, and Usage is recovered from
  metrics.
- Stop the mutate service and verify matched workload operations still succeed.
- Miss several hourly CronJob schedules and verify lookback, not Kubernetes
  CronJob catch-up, restores the missing complete hours.
- Delete a managed Deployment/HPA and verify the daily publisher repairs it
  without touching archived Apps.
- Confirm Dashboard aggregates periodic and real-time gauges by hourly maximum,
  not by summing gauge events.

## 13. Implementation Choices Left to the Builder

The builder may choose the precise helper decomposition inside the existing App
mixins and management commands, PromQL batching details, and metric/log
instrumentation names, provided the source-of-truth, failure, idempotency, and
archived-App rules above remain unchanged.
