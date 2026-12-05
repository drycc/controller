# Controller Durable Usage Delivery Design

**Date:** 2026-11-18  
**Status:** Target architecture; not implemented

## 1. Purpose

Add canonical Usage identities and durable, recoverable delivery to Dashboard
without changing Controller's Workspace, membership, authorization, or App
resource model.

The design replaces direct, payload-bearing Celery delivery with a PostgreSQL
outbox. Delivery is at-least-once; Dashboard prevents duplicate billing through
`(cluster_uuid, identifier)` deduplication.

The authoritative cross-component contract is the sibling Workflow repository's
`docs/superpowers/specs/2026-11-13-organization-billing-integration-design.md`.
This document owns only Controller's internal implementation design.

## 2. Existing Constraints

Static review established the following current behavior:

- App Usage reuses the App UUID as `identifier`, so periods and ptypes collide.
- Real-time Volume Usage has no `identifier`.
- Gateway, network, and metric Volume producers use incomplete MD5 identities.
- App and Gateway periodic commands use the current time, so same-period reruns
  create new identities rather than idempotent deliveries.
- Producers call `api.tasks.send_usage` directly with full payloads.
- `ManagerAPI.send_usage()` does not check HTTP status, require HTTP 202, or
  process per-event results.
- Celery retries stop after 32 attempts, and no database-backed recovery exists.
- The Chart's `workflowManagerUrl` environment block is empty.

Workspace, WorkspaceMember, WorkspaceInvitation, the App-to-Workspace foreign
key, and local resource permissions already match the target architecture and
must remain unchanged.

## 3. Non-Goals

- Moving Workspace or membership data to Passport or Dashboard.
- Adding Organization, Payment, Stripe, Billing, or Cluster fields to Controller
  models or Usage payloads.
- Changing Passport's shared deployment or OAuth/OIDC implementation.
- Requiring per-Cluster Passport deployments or OAuth Applications merely to
  identify a Cluster.
- Implementing Dashboard ingestion, attribution, billing, or commercial UI.
- Changing direct CLI/SDK Controller access, existing Builder behavior, or the
  separate ManagerAPI commercial status contract.

## 4. Architecture

```text
App / Config / Volume / Gateway / metrics producers
                    |
                    v
          build_usage_event()
       validation, normalization, SHA-256
                    |
                    v
             enqueue_usage()
       UsageOutbox in the business transaction
                    |
          transaction.on_commit()
                    v
             Celery send_usage
          trigger only; no Usage payload
                    |
                    v
         deliver_pending_usage()
       claim due rows -> HTTP -> final state
                    |
                    v
ManagerAPI -> {WORKFLOW_MANAGER_URL}/usage/
                    |
                    v
                Dashboard

Recovery:
upload_pending_usage CronJob -> deliver_pending_usage()
```

PostgreSQL is the source of truth for undelivered Usage. Celery and Valkey are
only dispatch mechanisms. A lost Celery task, broker restart, worker crash, or
Dashboard outage must not discard an outbox row.

A commercial Controller uses a Cluster-scoped Manager URL such as:

```text
https://dashboard.example.test/v1/clusters/{cluster_uuid}
```

The Cluster-scoped route supplies Cluster context and the shared Passport
authenticates the service request. Controller continues to send Usage to the
configured base URL plus `/usage/`; it does not parse or duplicate the Cluster
ID in each event.

## 5. Canonical Usage Events

Create `rootfs/api/usage.py` with:

```python
build_usage_event(
    *,
    app_id: str,
    workspace: str,
    name: str,
    type: str,
    unit: str,
    usage: float | int | str,
    kwargs: dict,
    timestamp: float | int,
    event_key: str | None = None,
) -> dict
```

### 5.1 Wire shape

Every event contains exactly:

```text
app_id
workspace
name
type
unit
usage
kwargs
timestamp
identifier
```

Validation and normalization rules:

- `app_id` and `workspace` are normalized to strings and validated as UUIDs.
- `workspace` comes from the App's Controller-local Workspace UUID.
- `name` is a non-empty string.
- `type` is one of `limits`, `network`, `volume`, or `gateway`.
- `unit` is `number` or `bytes`.
- `usage` is a finite, non-negative JSON number. Numeric strings are normalized;
  booleans, NaN, infinity, negative values, and malformed numbers are rejected.
- `kwargs` is an object.
- `timestamp` is finite and non-negative, then normalized with `int(timestamp)`
  to Unix seconds; sub-second precision is truncated as in existing producers.
- `identifier` is a 64-character lowercase SHA-256 hexadecimal string.
- No additional top-level fields are accepted.

Commercial producer failures must be visible; invalid Usage must not be silently
dropped. Community producers retain their existing behavior when no Manager URL
is configured.

### 5.2 Identifier material

The identifier hashes a canonical JSON object containing:

```text
app_id
workspace
name
type
unit
kwargs
timestamp
event_key, only when supplied
```

Canonical serialization is:

```python
json.dumps(
    material,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=True,
)
```

The measured `usage` value is not part of the identifier material. It remains in
the payload so reuse of an identifier with a changed measurement can be rejected
as a conflict rather than silently overwriting the original event.

Periodic events omit `event_key` and are deterministic for a resource and
period. Real-time signals supply a fresh `uuid.uuid4().hex` per emission so two
changes in the same Unix second cannot collide. Multiple events in one emission,
such as different App ptypes, remain distinct because their other identifier
material differs.

### 5.3 Periodic occurrence time

| Producer | `timestamp` |
| --- | --- |
| App limits periodic command | Current hour boundary: `now - now % 3600` |
| Gateway periodic command | Current hour boundary |
| Network metric command | Start of the previous complete hour |
| Volume metric command | Start of the previous complete hour |
| Real-time App, Config, or Volume signal | Actual emission time plus a fresh `event_key` |

This preserves the existing metric-window semantics while making App and
Gateway command reruns deterministic within their period.

## 6. Producer Enrollment

### 6.1 Model producers

Change these methods to accept `event_key: str | None = None` and delegate all
event construction to `build_usage_event()`:

- `UsageMixin.to_usage()` in `rootfs/api/models/app.py`;
- `Volume.to_usage()` in `rootfs/api/models/volume.py`;
- `Gateway.to_usage()` in `rootfs/api/models/gateway.py`.

Remove the old App UUID and Gateway MD5 identifier logic. Volume gains the same
complete identifier contract as the other producers.

Tests must prove distinct App ptypes, periods, Apps, Pod names, PVC names,
Gateway names, and network directions produce distinct identifiers where
appropriate.

### 6.2 Metric commands

Update:

- `rootfs/api/management/commands/upload_network_usage.py`;
- `rootfs/api/management/commands/upload_volume_usage.py`.

Both commands call `build_usage_event()` instead of assembling payloads and MD5
identifiers directly. Network identity covers App, Workspace, direction, Pod,
and hour. Metric Volume identity covers App, Workspace, storage class, PVC, and
hour. Prometheus numeric strings are normalized by the factory.

### 6.3 Real-time signals

Keep the existing triggers in `rootfs/api/signals.py`:

- App `structure` updates;
- Config creation or `limits` updates;
- Volume creation.

Replace direct `send_usage.apply_async()` calls with `enqueue_usage()` and pass
a fresh `event_key`. Outbox insertion participates in the surrounding business
transaction; Celery scheduling occurs only after commit.

### 6.4 Periodic commands and batches

Update all four Usage upload commands to call `enqueue_usage()` instead of
Celery directly.

Batch rules:

- Flush when `len(batch) >= 1000`, not only on a modulo boundary.
- Never enqueue or schedule an empty batch.
- Each batch contains at most 1000 events.
- Periodic batches may retain the existing random 1–3600 second delivery delay
  through `available_at`; real-time events are immediately due.
- Re-enqueueing an identical event returns its existing row without resetting
  its retry schedule or creating another logical delivery.
- Re-enqueueing the same identifier with a different canonical payload fails
  visibly and never overwrites the stored payload.

## 7. UsageOutbox

Create:

- `rootfs/api/models/usage.py`;
- `rootfs/api/migrations/0035_usageoutbox.py`.

`UsageOutbox` extends `UuidAuditedModel` and contains:

| Field | Contract |
| --- | --- |
| `identifier` | Unique 64-character string |
| `payload` | JSON object containing the complete canonical event |
| `status` | `pending`, `delivered`, or `failed`; default `pending` |
| `attempts` | Non-negative integer; default zero |
| `available_at` | Indexed next-due time and short-term claim lease |
| `delivered_at` | Nullable, indexed acknowledgement time |
| `last_error` | Blank text, sanitized and application-truncated to 2048 characters |

Add an index on `(status, available_at)`.

State meanings:

- `pending`: not yet durably acknowledged, including retryable failures;
- `delivered`: Dashboard durably handled the event, including an unassigned
  Dashboard `pending` result;
- `failed`: permanent rejection requiring intervention; not automatically
  retried.

Pending and failed rows are never automatically deleted.

## 8. Transactional Enrollment

`rootfs/api/usage.py` exposes:

```python
enqueue_usage(
    events: list[dict],
    *,
    available_at: datetime | None = None,
) -> list[UsageOutbox]
```

The optional `available_at` preserves periodic backpressure without changing
real-time delivery. It refines the original cross-repository implementation
plan and must be reflected there before execution.

Enrollment rules:

1. Return an empty list without database writes or task scheduling when the
   Manager URL is unset.
2. Return an empty list for an empty event batch.
3. Reject batches larger than 1000 events.
4. Validate every event before writing.
5. Insert the batch transactionally using `identifier` as the idempotency key.
6. Compare duplicate payloads using canonical JSON, including `usage`.
7. Return an existing row for an identical identifier and payload without
   scheduling another logical event.
8. Raise `DryccException` for the same identifier with a different payload.
9. Roll back new rows from a conflicting batch and discard its commit callbacks.
10. Schedule `api.tasks.send_usage` through `transaction.on_commit()` only after
    successful persistence.

Celery tasks do not carry event payloads or act as another source of truth.

## 9. Delivery and Claim Leases

`rootfs/api/usage.py` exposes:

```python
deliver_pending_usage(limit: int = 1000) -> int
```

It returns the number of rows newly marked delivered by one batch.

### 9.1 Claim protocol

Avoid holding a database transaction open during HTTP and avoid adding a
distributed lock or a `sending` state. Use `available_at` as a short-term claim
lease:

1. In a short transaction, select due `pending` rows ordered by `available_at`
   and `created`, limited to 1000, using `select_for_update(skip_locked=True)`.
2. Increment `attempts` atomically and set `available_at` to ten minutes in the
   future.
3. Commit, releasing the row locks before network I/O.
4. Send the claimed payloads outside the transaction.
5. Apply the validated result in a new transaction.

Other workers and CronJobs cannot claim the rows during the lease. If a process
crashes, the rows become eligible again when the lease expires. No lock cleanup
or separate ownership table is required.

A delayed completion from an old worker must never change a row already marked
`delivered` back to `pending` or `failed`. Terminal update logic must enforce
this invariant even if a lease expired while an HTTP request was in flight.

### 9.2 Celery wrapper

Keep the existing `api.tasks.send_usage` task name and low-priority route, but
change it into a thin wrapper around one `deliver_pending_usage()` batch.
Remove reliance on the old maximum of 32 Celery retries for durability.
Unexpected task failure leaves the database row available for lease recovery.

## 10. Manager API and Response Contract

### 10.1 HTTP client

Update `ManagerAPI.send_usage()` in `rootfs/api/clients.py` to:

- POST to `{WORKFLOW_MANAGER_URL}/usage/` using the shared Passport Bearer;
- retain the existing request timeout;
- disable automatic redirects so credentials are not forwarded unexpectedly;
- call `raise_for_status()`;
- require HTTP 202;
- return the decoded response body.

Do not change unrelated `get_status()` behavior. Treat a blank Manager URL as
disabled rather than enabled merely because the environment variable exists.

### 10.2 Validate before mutation

For every HTTP 202 response, validate the entire result set before updating any
row:

- The body is an object containing a `results` array.
- Every result has a valid `identifier` and `status`.
- Every request identifier occurs exactly once.
- No unknown, missing, or duplicate response identifiers exist.

A malformed or incomplete successful response is a retryable protocol failure.
No event in that batch is acknowledged, and retries reuse the same identifiers
and payloads.

### 10.3 Result and failure mapping

| Result | Outbox behavior |
| --- | --- |
| Event `accepted` | Mark `delivered` |
| Event `pending` | Mark `delivered`; Dashboard persisted an unassigned event |
| Event `duplicate` | Mark `delivered` |
| Event `rejected` | Mark only that event `failed` |
| Network error or timeout | Keep `pending` and back off |
| HTTP 401/403 | Keep `pending` and back off until credentials are fixed |
| HTTP 429 | Keep `pending` and back off |
| HTTP 5xx | Keep `pending` and back off |
| HTTP 202 with invalid result coverage | Keep the whole batch retryable |
| HTTP 400/409/422 | Mark the request batch `failed` |
| Other permanent 4xx | Mark the request batch `failed` |
| Unexpected redirect | Mark the request batch `failed`; do not forward credentials |

Apply per-event terminal states atomically only after full response validation.
A rejected event does not prevent other valid results in the same 202 response
from being recorded.

### 10.4 Retry, logging, and acknowledgement loss

Retryable delivery uses exponential backoff from 60 seconds to 3600 seconds with
bounded jitter and no maximum retry count. Every retry preserves identifier and
payload.

Logs contain only identifiers, statuses, counts, attempts, HTTP status, and
sanitized error summaries. Never log Authorization headers, OAuth access or
refresh tokens, Passport secrets, complete request headers, or unsanitized
response bodies.

The required acknowledgement-loss sequence is:

1. Dashboard persists an event, but its response is lost.
2. Controller leaves the outbox row pending and retries the identical event.
3. Dashboard returns `duplicate` without creating another billable event.
4. Controller marks the row delivered.

## 11. Recovery Command and Retention

Create `rootfs/api/management/commands/upload_pending_usage.py`.

Default operation:

- repeatedly call `deliver_pending_usage(limit=1000)` until no currently due
  pending rows remain;
- avoid busy-looping when failures move rows to a future backoff time;
- purge delivered rows older than
  `DRYCC_USAGE_OUTBOX_RETENTION_SECONDS`, defaulting to 604800 seconds (7 days);
- retain all pending and failed rows.

Support explicit operator recovery:

```bash
python manage.py upload_pending_usage --retry-failed
```

This resets failed rows to pending, preserves their identifiers and payloads,
clears `delivered_at`, and makes them immediately due. Automated CronJobs must
not use `--retry-failed`.

## 12. Helm Design

### 12.1 Shared environment

Update `charts/controller/templates/_helpers.tpl` so a non-empty
`workflowManagerUrl` emits:

```yaml
- name: WORKFLOW_MANAGER_URL
  value: {{ .Values.workflowManagerUrl | quote }}
```

The shared `controller.envs` helper propagates this value to the API, Celery,
hourly producers, and recovery Job. No additional Cluster ID environment
variable or new Passport credential is required.

### 12.2 Recovery CronJob

Add the recovery container to the shared
`charts/controller/templates/controller-cronjob-quarter.yaml` with:

- fixed `*/15 * * * *` schedule;
- `concurrencyPolicy: Forbid`;
- `restartPolicy: OnFailure`;
- successful and failed Job history limits of one;
- command `python -u /workspace/manage.py upload_pending_usage`;
- rendering only when `workflowManagerUrl` is non-empty.

The quarter CronJob uses a fixed schedule and has no dedicated Chart value.

When the Manager URL is empty, community rendering contains neither the Manager
environment variable nor the outbox CronJob. The additive database migration may
create an empty table, but community operation creates no rows, Dashboard calls,
or new authentication requirements.

## 13. File Boundaries

Create:

- `rootfs/api/usage.py` — event factory, enrollment, claiming, delivery, retry,
  response validation, and retention helpers;
- `rootfs/api/models/usage.py` — `UsageOutbox` persistence;
- `rootfs/api/migrations/0035_usageoutbox.py` — additive schema migration;
- `rootfs/api/management/commands/upload_pending_usage.py` — recovery and
  retention entry point;
- `rootfs/api/tests/test_usage.py` — focused contract and failure-injection
  tests;
- `charts/controller/templates/controller-cronjob-quarter.yaml` — shared
  15-minute workload containing the recovery container.

Modify only the existing producers, signals, Manager client, Celery wrapper,
production settings, related tests, shared Chart environment, Chart values, and
project documentation required by this design. The existing Celery task name and
route remain stable, so no routing rename is needed.

Do not modify Workspace models, Workspace authorization, App's Workspace
foreign key, Passport, controller-sdk-go, or workflow-cli for this work package.

## 14. Verification Design

### 14.1 Event and producer tests

Cover:

- a fixed canonical SHA-256 example;
- deterministic periodic events and fresh real-time `event_key` separation;
- distinct ptypes, resources, periods, Pods, PVCs, Gateways, and directions;
- complete Volume identifiers;
- numeric-string normalization;
- rejection of negative, NaN, infinite, malformed UUID, empty name, invalid
  type/unit, invalid timestamp, unknown fields, and non-object `kwargs`;
- exact wire fields from every producer.

### 14.2 Enrollment and transaction tests

Cover:

- model and migration fields and indexes;
- scheduling only after transaction commit;
- rollback without rows or delivery;
- identical duplicate enrollment and changed-payload conflict;
- batch rollback after a conflict;
- empty and 1001-event batches;
- no rows or tasks without a Manager URL;
- real-time `event_key` propagation and periodic deterministic enrollment.

Use transaction-aware tests and explicitly execute captured commit callbacks;
do not assume `APITestCase` runs outer-transaction callbacks automatically.

### 14.3 Delivery and failure-injection tests

Cover:

- all four event statuses and partial batches;
- identical duplicate and changed-payload rejection;
- acknowledgement loss followed by `duplicate`;
- missing, unknown, and duplicate response identifiers;
- malformed JSON and non-202 responses;
- timeout, 401/403, 429, 5xx, and permanent 4xx behavior;
- no maximum retry exhaustion and stable payload on every retry;
- worker/CronJob overlap, claim exclusion, lease expiry, and process restart;
- no delivered-state regression from a late worker completion;
- retention of delivered rows only after seven days and permanent retention of
  pending/failed rows;
- `--retry-failed` only through explicit command invocation;
- log redaction.

### 14.4 Chart and regression verification

Render commercial and community Charts and assert:

- the exact Cluster-scoped Manager URL reaches API, Celery, hourly producers,
  and the recovery Job;
- the recovery Job runs every fifteen minutes with `concurrencyPolicy: Forbid`;
- community output contains neither the Manager environment nor recovery Job.

Run focused Usage/producer tests, migration checks, and then the complete
Controller and Scheduler suites:

```bash
cd rootfs
../.venv/bin/python manage.py test --settings=api.settings.testing --noinput \
  api.tests.test_usage api.tests.test_config api.tests.test_volume \
  api.tests.test_gateway
../.venv/bin/python manage.py makemigrations \
  --settings=api.settings.testing --check --dry-run
../.venv/bin/python manage.py test --settings=api.settings.testing --noinput \
  api scheduler.tests
```

Final cross-repository acceptance must also prove the acknowledgement-loss,
Dashboard outage/restart, Controller outage, and two-Cluster deduplication cases
from the Workflow integration design. Passing unit tests alone do not establish
that live acceptance.

## 15. Implementation Sequence

Implement and review in this order:

1. Canonical event factory and producer migration.
2. Outbox schema and transactional enrollment.
3. Manager client, response validation, and delivery state transitions.
4. Claim leases, recovery command, retention, and failure injection.
5. Chart wiring and community/commercial rendering.
6. Full Controller regression followed by Workflow-owned live acceptance.

The existing Workflow implementation plan's Controller Tasks 2–4 should be
aligned with this design's deterministic App/Gateway periods, optional
`available_at` enrollment argument, claim lease, and complete response handling
before implementation begins.
