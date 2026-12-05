# App Replica Usage and State Sync Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bill hourly App limits usage from observed `Deployment.spec.replicas`, keep `App.structure` eventually consistent through a batched no-op-aware replica sync, and prevent the observational admission webhook from blocking Kubernetes workloads during Controller or PostgreSQL failures.

**Architecture:** VictoriaMetrics provides complete-hour `max_over_time` replica observations, while a new `sync_app_replicas` command is the K8s-to-DB fallback for the existing Admission fast path. Replica updates are grouped per App and applied with conditional JSONB `UPDATE ... FROM` batches so unchanged or concurrently changed rows are not rewritten. The daily `load_db_state_to_k8s` command keeps the opposite DB-to-K8s direction and gains HPA repair.

**Tech Stack:** Django 5.2 management commands, PostgreSQL JSONB, VictoriaMetrics PromQL, Kubernetes admission webhooks and CronJobs, Helm, Django tests.

**Spec:** `docs/specs/2026-12-05-app-replica-usage-sync-design.md`

## Global Constraints

- Bill `Deployment.spec.replicas`, never `readyReplicas` or `status.replicas`.
- For each App, ptype, Plan, and complete UTC hour, report the maximum observed replica count.
- Never treat a missing metric, failed Kubernetes read, or missing Deployment as zero Usage or zero replicas.
- Preserve the exact nine-field Usage event and the `(cluster, identifier)` idempotency contract.
- Do not overwrite an existing Usage identifier with a different `usage` payload.
- `sync_app_replicas` owns only K8s replicas to `App.structure`; `load_db_state_to_k8s` owns DB-to-K8s resource repair.
- Admission callbacks are best effort and must not reject workload operations on transient database or service failures.
- Archived Apps retain their pre-archive `App.structure`; never sync Kubernetes zero replicas into them.
- Skip unchanged values in Python and again in SQL with `IS DISTINCT FROM`.
- Batch replica updates by App with default batch size 500.
- Default schedule is `7,22,37,52 * * * *` and must be Helm-configurable.
- Preserve existing `run` current-hour Usage behavior; do not backfill `run` from Deployment metrics.
- Use single quotes and project import/style conventions; keep flake8 complexity at most 12 and line length at most 99.

## Review Focus

- A Deployment missing from Kubernetes must not turn a positive database replica count into zero.
- Two concurrent scale operations must not let an older observation overwrite a newer `App.structure` value.
- A duplicate hourly identity with a changed maximum must not block unrelated Usage batches.
- An archived App with a zero-replica Deployment must not overwrite its retained structure.
- A transient PostgreSQL error in either admission handler must still produce an allowed response.

---

### Task 1: Replica Observation Query and Configuration

**Files:**
- Create: `charts/controller/files/app-replica-usage-template.promql`
- Modify: `charts/controller/templates/controller-configmap.yaml`
- Modify: `charts/controller/values.yaml`
- Modify: `rootfs/api/settings/production.py:337-343`
- Modify: `rootfs/api/monitor.py:80-98`
- Test: `rootfs/api/tests/test_monitor.py`

**Interfaces:**
- Consumes: `monitor.query_prom(url, params)` and `settings.DRYCC_APP_REPLICA_USAGE_TEMPLATE`.
- Produces: `async query_app_replica_usage(namespaces, start, stop)` returning VictoriaMetrics result items shaped `{'metric': {'namespace': str, 'deployment': str}, 'value': [timestamp, value]}`.

- [ ] **Step 1: Write the failing monitor test**

Create `rootfs/api/tests/test_monitor.py` with a test that overrides `DRYCC_APP_REPLICA_USAGE_TEMPLATE` to `max by (namespace, deployment) (max_over_time(kube_deployment_spec_replicas{namespace=~"{{namespaces}}"}[{{duration}}]))`, patches `api.monitor.query_prom` with an `AsyncMock`, calls `async_to_sync(monitor.query_app_replica_usage)(['app-one'], 100, 3700)`, and asserts the rendered query contains `namespace=~"app-one"`, `[3600s]`, `kube_deployment_spec_replicas`, and passes `start=100`, `end=3700`. Add a second test asserting a blank template returns `[]` without calling `query_prom`.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_monitor`
Expected: FAIL because `query_app_replica_usage` and the setting do not exist.

- [ ] **Step 3: Add the template and query**

Create the PromQL file with:

```promql
max by (namespace, deployment) (
  max_over_time(
    kube_deployment_spec_replicas{namespace=~"{{namespaces}}"}[{{duration}}]
  )
)
```

Add `appReplicaUsageTemplate: ""` under `config` in `values.yaml`. Render the file in `controller-configmap.yaml` under the key `app-replica-usage-template.promql`, following the existing `volumeUsageTemplate` pattern.

Add to `production.py`:

```python
DRYCC_APP_REPLICA_USAGE_TEMPLATE = ""
DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH = os.environ.get(
    'DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH',
    '/etc/controller/app-replica-usage-template.promql')
if os.path.exists(DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH):
    with open(DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH) as fd:
        DRYCC_APP_REPLICA_USAGE_TEMPLATE = fd.read()
```

Implement `query_app_replica_usage` beside `query_volume_usage`, returning `[]` when either the URL or template is blank. Render `namespaces` with `|` and `duration` with `f'{stop-start}s'`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_monitor`
Expected: PASS.

- [ ] **Step 5: Verify Helm rendering**

Run: `helm template test charts/controller | grep -A4 'app-replica-usage-template.promql'`
Expected: the rendered ConfigMap contains `kube_deployment_spec_replicas`.

- [ ] **Step 6: Commit**

```bash
git add charts/controller/files/app-replica-usage-template.promql charts/controller/templates/controller-configmap.yaml charts/controller/values.yaml rootfs/api/settings/production.py rootfs/api/monitor.py rootfs/api/tests/test_monitor.py
git commit -m "feat: add app replica usage metric query"
```

### Task 2: Historical App Limits Usage

**Files:**
- Modify: `rootfs/api/models/app.py:1418-1438`
- Modify: `rootfs/api/management/commands/upload_app_usage.py`
- Test: `rootfs/api/tests/test_usage.py`

**Interfaces:**
- Consumes: `monitor.query_app_replica_usage`, `Config`, `UsageOutbox`, `enqueue_usage`.
- Produces: `App.to_usage(timestamp, event_key=None, *, config=None, replicas=None, ptypes=None)`; `upload_app_usage` accepts `--lookback-hours` (default from `DRYCC_APP_USAGE_LOOKBACK_HOURS`, 24) and `--start`/`--end` Unix seconds for an explicit complete-hour range.

- [ ] **Step 1: Write failing producer tests**

Add tests in `rootfs/api/tests/test_usage.py` that pin:

- `App.to_usage` accepts `config`, `replicas`, and `ptypes` without changing existing output identities.
- Observing `2 -> 8 -> 3` for one App/ptype/hour enqueues one event whose `usage` is `8`.
- Zero from metrics enqueues `usage: 0`; no metric for an expected Deployment enqueues no limits event for that ptype.
- Deployment timestamp is the start of the complete hour and Plan comes from the latest Config created at or before that hour's end.
- `run` retains a current-hour database-backed event even when no Deployment metric exists.
- Re-running the same hour creates one row; a conflicting existing identifier is logged and does not prevent a different App's event from being enqueued.
- An App whose `updated` is later than the target hour end is skipped for that historical hour and produces a warning.
- Batching still splits at 1000 events.

Use `mock.AsyncMock` for `monitor.query_app_replica_usage` and patch `timezone.now` to a fixed UTC instant.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_usage`
Expected: FAIL on missing keyword arguments and current-hour database behavior.

- [ ] **Step 3: Extend `App.to_usage`**

Change the signature to:

```python
def to_usage(self, timestamp, event_key=None, *, config=None, replicas=None, ptypes=None):
```

Use `config or self.config_set.latest()`, `replicas if replicas is not None else self.structure`, skip ptypes not in `ptypes` when supplied, and otherwise retain the existing event fields and event-key behavior.

- [ ] **Step 4: Implement the hourly producer**

In `upload_app_usage`, process complete UTC hours from the requested range or lookback. For each hour:

1. Build candidate limits identities for non-`run` ptypes using the historical Config and placeholder replica 0.
2. Exclude identifiers already present in `UsageOutbox` with the same payload and report changed-payload conflicts.
3. Query VictoriaMetrics only for hours/ptypes that still need observations.
4. Map `(namespace, deployment)` through `App.get_deploy_name(ptype)`.
5. Enqueue observed maximum values in batches of at most 1000.
6. On an enrollment conflict, isolate the failing event, log it, and continue unrelated events.

Separately enqueue current-hour `run` events using the database-backed `App.to_usage` path. Skip historical App/ptype/hour when `app.updated` is later than the hour end. A metrics or database failure must leave missing hours eligible for a later run and make the command exit unsuccessfully without inventing Usage.

Add `DRYCC_APP_USAGE_LOOKBACK_HOURS = int(os.environ.get('DRYCC_APP_USAGE_LOOKBACK_HOURS', '24'))` to production settings.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_usage api.tests.test_config api.tests.test_volume api.tests.test_gateway`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add rootfs/api/models/app.py rootfs/api/management/commands/upload_app_usage.py rootfs/api/settings/production.py rootfs/api/tests/test_usage.py
git commit -m "feat: bill app limits from observed replica maxima"
```

### Task 3: Batched Replica Sync Command

**Files:**
- Create: `rootfs/api/management/commands/sync_app_replicas.py`
- Test: `rootfs/api/tests/test_app_replica_sync.py`

**Interfaces:**
- Consumes: `App.objects.filter(archived=False)`, `App.scheduler.deployment.get(namespace, labels={'heritage': 'drycc'})`, PostgreSQL connection.
- Produces: `Command.sync_app_replicas(batch_size: int) -> tuple[int, int, int]` returning `(scanned, changed, failed)`, and CLI flag `--batch-size` default 500.

- [ ] **Step 1: Write failing command tests**

Add tests that create two Apps with different `structure` values and patch the scheduler to return Deployment items with `metadata.labels.type` and `spec.replicas`. Assert:

- Drift is written for both Apps in one command invocation.
- Equal values leave rows unchanged, including `updated` unchanged.
- A positive database value with a missing Deployment remains unchanged.
- Invalid/missing `spec.replicas` and non-200 Kubernetes responses do not write zero and make the command fail.
- Concurrent guard: change `structure` after observation is collected but before the batch executes; the conditional update touches no row and does not overwrite the newer value.
- Archived Apps are unchanged even when their Deployment reports zero.
- Orphan Deployment ptypes absent from `App.structure` do not add keys.
- Multiple ptypes changed for one App produce one SQL update and preserve unrelated keys.
- `batch_size=1` forces one App per SQL statement without changing results.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_app_replica_sync`
Expected: FAIL because the command module does not exist.

- [ ] **Step 3: Implement collection and comparison**

For each non-archived App read from the primary connection with `iterator(chunk_size=batch_size)`, list Drycc Deployments once, map only ptypes already present in `App.structure`, validate non-negative integer `spec.replicas`, and collect `(ptype, old, new)` only when different. Log and count Kubernetes failures without writing zero.

- [ ] **Step 4: Implement the conditional JSONB batch update**

Group changes per App into `patch`, `expected`, and `missing_keys`. Flush every `batch_size` Apps with one parameterized:

```sql
UPDATE <app_table> AS app
SET structure = app.structure || patch.patch
FROM (VALUES (...)) AS patch(uuid, patch, expected, missing_keys)
WHERE app.uuid = patch.uuid
  AND app.archived = FALSE
  AND app.structure @> patch.expected
  AND NOT app.structure ?| patch.missing_keys
  AND app.structure IS DISTINCT FROM (app.structure || patch.patch)
```

Use `%s::uuid`, `%s::jsonb`, and `%s::text[]` casts and `json.dumps` parameters. Use `App._meta.db_table` and `connection.ops.quote_name`; never interpolate user values into SQL.

- [ ] **Step 5: Implement command outcome**

Write a summary containing scanned, changed, unchanged, and failed counts. Raise `CommandError` after all possible work when any App read or batch failed. Return success when no drift exists.

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_app_replica_sync api.tests.test_admissions`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add rootfs/api/management/commands/sync_app_replicas.py rootfs/api/tests/test_app_replica_sync.py
git commit -m "feat: sync app replicas with conditional batches"
```

### Task 4: Non-Blocking Admission Observers

**Files:**
- Modify: `rootfs/api/admissions.py`
- Modify: `charts/controller/templates/mutate/controller-mutate-webhook.yaml`
- Modify: `rootfs/api/tests/test_admissions.py`
- Modify: `_tests/e2e_lib.sh:405`

**Interfaces:**
- Consumes: existing `JobsStatusHandler` and `DeploymentsScaleHandler` request shapes.
- Produces: both handlers return `True` on `dryRun` and on `django.db.DatabaseError`, while preserving explicit `allowed=False` behavior elsewhere.

- [ ] **Step 1: Write failing admission tests**

Add tests that patch `.update` to raise `OperationalError` for both handlers and assert `handle()` returns `True`. Add `dryRun: true` variants for both request fixtures and assert no App row changes. Keep the existing successful write assertions.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_admissions`
Expected: FAIL because database errors escape and dry-run requests write.

- [ ] **Step 3: Implement best-effort writes**

Add a shared helper that returns early for `request.get('dryRun')`, catches `DatabaseError`, logs `logger.exception`, and returns `True`. Use it from both handlers. Do not hide malformed AdmissionReview parsing in the view.

- [ ] **Step 4: Make the webhook non-blocking**

Change the webhook annotation to `sideEffects: NoneOnDryRun` and `failurePolicy: Ignore`. Update the e2e cleanup comment to describe `Ignore` accurately while retaining deletion-before-namespace cleanup.

- [ ] **Step 5: Run tests and render the chart**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_admissions`
Expected: PASS.

Run: `helm template test charts/controller | grep -E 'failurePolicy|sideEffects'`
Expected: `failurePolicy: Ignore` and `sideEffects: NoneOnDryRun`.

- [ ] **Step 6: Commit**

```bash
git add rootfs/api/admissions.py rootfs/api/tests/test_admissions.py charts/controller/templates/mutate/controller-mutate-webhook.yaml _tests/e2e_lib.sh
git commit -m "fix: keep observational admission callbacks non-blocking"
```

### Task 5: Daily HPA Repair

**Files:**
- Modify: `rootfs/api/models/app.py:1383-1415`
- Modify: `rootfs/api/management/commands/load_db_state_to_k8s.py`
- Test: `rootfs/api/tests/test_app_settings.py`
- Test: `rootfs/api/tests/test_app_archive.py`

**Interfaces:**
- Consumes: `AppSettings.autoscale`, `scheduler.hpa.get/create/update/delete`.
- Produces: `App.sync_autoscale()` that creates or updates every configured HPA and deletes managed HPAs absent from the latest autoscale settings.

- [ ] **Step 1: Write failing HPA repair tests**

Add tests for `App.sync_autoscale()` asserting: configured missing HPAs are created; drifted min/max/CPU values update; managed HPAs for removed ptypes are deleted; an already absent removed HPA is a no-op; archived Apps are not called by the daily command; a Kubernetes failure is logged and prevents the command from claiming complete success.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_app_settings api.tests.test_app_archive`
Expected: FAIL because `sync_autoscale` does not exist.

- [ ] **Step 3: Implement `App.sync_autoscale()`**

Read the latest `AppSettings.autoscale`. List managed HPA objects for the App, create/update configured entries through the existing `autoscale()` method, and delete managed entries whose ptype is no longer configured. Treat a missing HPA on removal as success.

- [ ] **Step 4: Call repair from the daily command**

Invoke `sync_autoscale()` for each non-archived App in `load_db_state_to_k8s`, isolated from Deployment repair so one failure is logged and surfaced without skipping the other App work. Do not call it from `sync_app_replicas`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api.tests.test_app_settings api.tests.test_app_archive`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add rootfs/api/models/app.py rootfs/api/management/commands/load_db_state_to_k8s.py rootfs/api/tests/test_app_settings.py rootfs/api/tests/test_app_archive.py
git commit -m "feat: repair managed HPAs during daily publish"
```

### Task 6: Helm Schedule, Documentation, and Full Verification

**Files:**
- Create: `charts/controller/templates/controller-cronjob-app-replica-sync.yaml`
- Modify: `charts/controller/values.yaml`
- Modify: `AGENTS.md`
- Modify: `docs/specs/2026-12-05-app-replica-usage-sync-design.md`
- Test: Helm render plus focused Django suite

**Interfaces:**
- Consumes: `sync_app_replicas --batch-size`, existing `controller-job.envs`.
- Produces: Chart value `appReplicaSync.schedule` default `7,22,37,52 * * * *` and `appReplicaSync.batchSize` default `500`.

- [ ] **Step 1: Add the CronJob and values**

Create a dedicated CronJob named `drycc-controller-cronjob-app-replica-sync` with `concurrencyPolicy: Forbid`, `restartPolicy: OnFailure`, `backoffLimit: 1`, an active deadline shorter than 15 minutes, the existing Controller ServiceAccount, job env helper, config mount, and command:

```text
python /workspace/manage.py sync_app_replicas --batch-size <appReplicaSync.batchSize>
```

Add the schedule and batch size under `appReplicaSync` in `values.yaml`.

- [ ] **Step 2: Document the new production behavior**

Update `AGENTS.md` with: observed hourly replica billing, `sync_app_replicas` ownership and batch/no-op rules, non-blocking admission callbacks, HPA repair ownership, and the new settings/Helm values. Mark the design document implemented only after all verification passes.

- [ ] **Step 3: Render and inspect the chart**

Run: `helm template test charts/controller > /tmp/opencode/controller-replica-sync.yaml`
Expected: one CronJob with the configured schedule, `Forbid`, `failurePolicy: Ignore`, `sideEffects: NoneOnDryRun`, the app-replica PromQL ConfigMap key, and the expected batch-size argument. Run the community render without new dependencies and confirm no Manager-specific resources are added.

- [ ] **Step 4: Run the focused full suite**

Use the local PostgreSQL/Valkey services discovered from the environment:

```bash
cd rootfs
DRYCC_DATABASE_URL='postgres://postgres:@127.0.0.1:5432/postgres' \
DRYCC_VALKEY_URL='redis://:@127.0.0.1:6379' \
../.venv/bin/python manage.py test --settings=api.settings.testing --noinput \
  api.tests.test_monitor api.tests.test_usage api.tests.test_app_replica_sync \
  api.tests.test_admissions api.tests.test_app_settings api.tests.test_app_archive \
  api.tests.test_config api.tests.test_volume api.tests.test_gateway
```

Expected: all tests pass.

- [ ] **Step 5: Run style checks**

Run: `cd rootfs && ../.venv/bin/python -m flake8 api scheduler`
Expected: no output and exit status 0.

- [ ] **Step 6: Commit**

```bash
git add charts/controller/templates/controller-cronjob-app-replica-sync.yaml charts/controller/values.yaml AGENTS.md docs/specs/2026-12-05-app-replica-usage-sync-design.md
git commit -m "feat: schedule app replica sync and document operations"
```