# Workspace App Limit and Default App ResourceQuota Design

## Goal

Add a global per-workspace App limit, provision one default Kubernetes ResourceQuota per App namespace, preserve operator-customized quotas, and expose current App quota usage through a read-only API.

## Scope

This feature intentionally uses settings instead of quota database models. It does not implement Dashboard/Organization billing, per-workspace custom plans, quota update APIs, LimitRange, Workspace-wide aggregate CPU budgets, or HPA max-replica reservation.

## Configuration

- `DRYCC_WORKSPACE_MAX_APPS`: non-negative integer, default `10`; zero disables the App limit.
- `DRYCC_RESOURCE_QUOTA_TEMPLATE`: Django template text loaded from `DRYCC_RESOURCE_QUOTA_TEMPLATE_PATH` (default `/etc/controller/resource-quota-template.json`). An empty template disables automatic provisioning.
- `DRYCC_RESOURCE_QUOTA_TEMPLATE` follows `DRYCC_NETWORK_POLICY_TEMPLATE`: it renders with the Workspace context and the resulting JSON object is merged into the ResourceQuota manifest.
- The managed ResourceQuota name is the constant `drycc-app` in every App namespace.
- Helm exposes the template as `config.resourceQuotaTemplate`; the packaged file enables a general-purpose default. Set it to `{}` to disable automatic provisioning.

A negative App limit is a configuration error. Empty strings or rendered empty objects disable provisioning; invalid template JSON fails instead of being silently ignored.

Example quota:

```json
{
  "spec": {
    "hard": {
      "pods": "20",
      "limits.cpu": "32",
      "limits.memory": "64Gi",
      "count/deployments.apps": "20",
      "count/gateways.gateway.networking.k8s.io": "10",
      "count/httproutes.gateway.networking.k8s.io": "20",
      "count/grpcroutes.gateway.networking.k8s.io": "20",
      "count/tcproutes.gateway.networking.k8s.io": "20",
      "count/tlsroutes.gateway.networking.k8s.io": "20",
      "count/udproutes.gateway.networking.k8s.io": "20",
      "services": "20",
      "persistentvolumeclaims": "10",
      "requests.storage": "1Ti"
    }
  }
}
```

The default allows 32 CPU / 64 GiB of actual container limits across 20 Pods (roughly 1.6 CPU
and 3.2 GiB per Pod), plus 1 TiB across 10 PVCs. Compute requests are intentionally unbounded at
the namespace level so scheduling stays driven by the selected LimitPlans; the CPU and memory
limits still cap actual workload growth. Kubernetes exposes aggregate PVC capacity as
`requests.storage` (there is no `limits.storage`), so storage uses that key at 1 TiB. The ratio of
roughly 2 GiB per CPU matches common general-purpose plans while leaving HPA headroom.
Deployment, Service, Gateway, Route, and PVC counts bound non-compute growth without introducing
per-container ephemeral-storage requirements that existing LimitPlans may not define. Gateways
are capped at 10 and each supported Route kind at 20. ListenerSets are intentionally not capped
because the Controller generates them internally. Addon resources do not have a generic model-level
limit: once their Kind and plural are determined, they can be capped explicitly with
`count/<determined-plural>.addons.drycc.dev`; ResourceQuota has no cross-Kind wildcard.

References: [Fly.io Machine sizing](https://docs.fly.io/launch/scale-machine),
[Heroku dyno sizes](https://devcenter.heroku.com/articles/dyno-sizes),
[Render compute plans](https://render.com/docs/compute-plans), and
[Railway plan resources](https://docs.railway.com/pricing/plans).

## Workspace App Limit

The default of 10 Apps bounds a Workspace to 200 Pods, 320 CPU, 640 GiB memory, 10 TiB storage,
and 100 Gateways at the packaged per-App ceilings. These are maxima rather than reservations, but
already represent a substantial default budget; larger Workspace limits should be a deliberate
operations decision.

The authoritative check lives in `App.save()`, not `App.create()`, because `App.create()` also runs for existing Apps during deploy and scale. Check only initial creation and transfer to a different Workspace. Ordinary saves, deploys, scale operations, archive/unarchive, and deletes do not check the limit.

All database App records, including archived and partially provisioned Apps, consume a slot. A full destination Workspace rejects App transfer with `409 Conflict`. Lowering the setting never deletes Apps; it only prevents new creations or transfers until the Workspace is below the limit.

Serialize the count-check-save sequence with the existing `CacheLock`, using `workspace:app-quota:{workspace_id}`. Hold the lock only around the database check and save, never around Kubernetes calls. Lock acquisition failure returns `503 ServiceUnavailable`. Deletes need not take the lock: a concurrent create can be rejected transiently, but cannot exceed the limit.

## Scheduler ResourceQuota

Create `scheduler/resources/resourcequota.py`, auto-registered as `scheduler.resourcequotas`.

Interfaces:

- `get(namespace, name=None, ignore_exception=False, **kwargs)` gets one quota or lists quotas.
- `create(namespace, name, ignore_exception=False, **kwargs)` merges kwargs such as `spec` into a core v1 ResourceQuota with the `heritage: drycc` label.

Do not add patch, update, or delete operations. The existing ClusterRole already grants `get` and `create` for `resourcequotas`.

## App Provisioning

`App._create_resource_quota()` runs in `App.create()` immediately after namespace provisioning and before other App resources.

When automatic provisioning is enabled:

1. GET `drycc-app` in the App namespace.
2. If it exists, return without comparing or modifying it.
3. If it is absent, create it from `DRYCC_RESOURCE_QUOTA_TEMPLATE`.
4. If concurrent creation returns 409, GET it again and accept the existing object.
5. Other Kubernetes errors become `ServiceUnavailable` and stop provisioning.

Existing Apps receive a missing quota lazily on a later provisioning operation. No migration or bulk backfill is included. Changing the settings default affects only new or missing quotas. An empty setting stops repair but never deletes existing quotas. Operator edits to `spec.hard` therefore survive later deploys; operator deletion is repaired while automatic provisioning remains enabled.

Before enabling CPU/memory quotas in production, verify that workloads have the requests/limits Kubernetes requires. Creating a quota below current usage does not evict existing Pods, but can block new Pods and rollouts.

## Quota Read API

Add `GET /v2/apps/{id}/quota/` as an `AppViewSet` action using existing App permissions.

`App.quota` (read-only property) returns the managed quota, returns no object when it is absent, and converts other Kubernetes failures to `ServiceUnavailable`. The endpoint works even when automatic provisioning is disabled, provided the quota exists.

Response:

```json
{
  "name": "drycc-app",
  "hard": {"pods": "50", "requests.cpu": "10"},
  "used": {"pods": "12", "requests.cpu": "2500m"}
}
```

- `name` comes from `metadata.name`.
- `hard` comes from `spec.hard`.
- `used` comes from `status.used`, defaulting to `{}`.
- Resource keys and quantities pass through unchanged.
- Missing quota returns 404; Kubernetes failure returns 503.
- No remaining values, percentages, or multi-quota merging are implemented.

## Runtime Behavior

Manual scale and HPA continue through their existing paths. Kubernetes rejects Pod creation that would exceed the quota. `count/deployments.apps` can bound Deployment count, but it is not a dedicated ptype counter. HPA quota rejection events are acceptable in this version.

## Testing and Rollout

Test Scheduler manifests and errors, creation and repair behavior, preservation of customized ResourceQuotas and NetworkPolicies, concurrent 409 handling, App limits and transfers, archived Apps, concurrent creation, API permissions and response mapping, and disabled-configuration compatibility.

For a cautious rollout, explicitly set `config.resourceQuotaTemplate` to `{}` so the first deployment keeps provisioning disabled. After regression verification, restore the packaged default or a considered custom value and validate new App provisioning and quota reads. Existing Apps are repaired lazily; no existing ResourceQuota or NetworkPolicy is overwritten automatically.
