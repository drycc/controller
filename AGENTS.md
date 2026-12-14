# Drycc Controller — Agent Instructions

> **When you change code patterns, conventions, or architecture, update this file
> in the same commit.** AGENTS.md is the single source of truth for project
> conventions — if it's stale, the next agent will follow wrong patterns.

## Project Structure

```
controller/
  rootfs/
    api/                    # Django application
      models/               # Django models (one file per domain)
      views/                # DRF ViewSets (one file per domain)
      serializers/          # DRF serializers (__init__.py contains all)
      migrations/           # Django migrations
      tests/                # Unit tests (test_*.py)
      settings/             # Django settings (production.py, testing.py)
      clients.py            # External service API clients
      exceptions.py         # Custom exception classes
      urls.py               # URL routing
      viewsets.py           # Base ViewSet classes
      utils.py              # HTTP, logging, scheduler factory, and task helpers
      validators.py         # Reusable model/serializer validators
      locks.py              # Cache-backed application and deployment locks
      usage.py              # Canonical Usage events and transactional outbox delivery
      tasks.py              # Celery tasks
    scheduler/              # Kubernetes API client
      __init__.py           # KubeHTTPClient (base HTTP layer)
      datautils.py          # Django-independent nested data helpers
      drycc/                # Drycc-specific operations built on the K8s client
        archiver.py         # Namespace Deployment/StatefulSet/HPA archive + restore
      resources/            # K8s resource implementations
      exceptions.py         # KubeException, KubeHTTPException
    manage.py               # Django management script
    requirements.txt        # Python dependencies
    setup.cfg               # flake8 config
  _tests/                   # Controller E2E suite (kind + real K8s)
    controller-e2e.sh       # orchestrator, scenarios, install, cleanup
    e2e_lib.sh              # cluster/fixtures/diagnostics helpers
    e2e_client.py           # REST/K8s assertions, Python stdlib only
    README.md               # profiles, env vars, known limitations
  Makefile                  # Build/test commands
```

## Code Style

- **Indentation**: 4 spaces (see `.editorconfig`)
- **Line endings**: LF
- **Line length**: 99 characters max (see `setup.cfg` flake8)
- **Complexity**: max 12 (flake8)
- **Formatter**: None configured — follow existing file style exactly
- **Quotes**: Single quotes preferred, double quotes for docstrings
- **Trailing commas**: Follow existing file patterns

### Flake8 Excludes

`api/migrations`, `templates`, `venv` — never lint these.

## Design and Simplicity

- **Inspect the closest existing implementation before designing.** New models, fields,
  serializers, views, URLs, scheduler operations, and tests must follow patterns already used
  in this repository. In a design proposal, name the existing files or methods used as the
  reference instead of relying only on framework conventions or generic best practices.
- **External projects are semantic references, not local style guides.** Reuse useful behavior
  from projects such as GoKubeDownscaler, but adapt it to this repository's model, view,
  scheduler, exception, and test conventions.
- **YAGNI is a hard constraint.** Do not add schema versions, timestamps, extra lifecycle
  states, compatibility envelopes, helper methods, metadata fields, or extension points unless
  a current requirement or caller uses them. Prefer the smallest design that satisfies the
  requested behavior and minimal file changes.
- **Do not introduce defensive abstractions for hypothetical callers.** Cover real API, hook,
  task, and model entry points used by this project; do not build global guardrails for
  theoretical future entry points without an explicit requirement.
- `editable=False` is used for system-maintained or derived fields such as UUIDs, UIDs, and
  certificate metadata. Do not add it merely as a hypothetical Django Admin policy. API
  read-only behavior belongs in serializer `read_only_fields`, following existing serializers.
- Prefer existing capability checks such as `hasattr(model, 'app')` over concrete model-type
  branches such as `model is Key` when handling App-owned resources. Follow `BaseAppViewSet`
  and `AuditedModel.scheduler` instead of introducing special cases.

## Model Conventions

### Base Classes

- `UuidAuditedModel` — UUID primary key + `created`/`updated` timestamps (most models)
- `AuditedModel` — Just `created`/`updated` timestamps

### Field Ordering

1. Primary key (uuid from base class, or custom like `id = models.SlugField`)
2. Business fields
3. Foreign keys
4. JSON fields
5. Meta class last

### Model Methods

- `save(*args, **kwargs)` — Override for K8s resource creation. Call `super().save()` first, then K8s ops if creating (`self._state.adding`).
- `delete(*args, **kwargs)` — Override for K8s cleanup. Clean K8s first, then `super().delete()`.
- `scheduler` property — Returns `get_scheduler(metadata={...})` with labels/annotations. Use this for all K8s operations.
- Helper methods prefixed with `_` (private).
- Business logic methods as instance methods on the model (NO separate Service classes).
- Post-commit model callbacks that provision Kubernetes resources capture the model primary key,
  reload the committed row, and skip provisioning when it was deleted in the same transaction.
  If a post-commit Kubernetes update fails after a user edit was persisted, restore the affected
  fields to their pre-save values with a targeted `QuerySet.update()` so the same request can retry.
  Delete unprovisioned new rows when creation fails, and enroll create Usage only after successful
  provisioning. Log compensation failures without replacing the original provisioning error.
  Usage enrollment failures after successful provisioning are logged without failing creation;
  the periodic full-upload commands enroll the missed usage on their next run. Certificate Secret
  deletion rechecks committed Domain references using the captured certificate
  primary key. Usage outbox delivery uses `transaction.on_commit(..., robust=True)` so broker
  failures do not prevent later provisioning callbacks; the recovery command retries delivery.
- App-scoped model `log()` methods delegate to `api.utils.log_app_message` with their module
  logger. It writes the local log before best-effort Celery dispatch; queueing failures are
  logged and never escape into business operations. Quickwit non-success responses are logged
  as warnings, and `send_app_log` deliberately has no automatic retry.
- `App.deploy()` initializes default limits on that Release's Config for the complete merged
  structure before gathering individual ptypes. A Config limits save must never emit Usage for
  another structure ptype whose plan is still missing; rollback must not substitute the latest
  Config for the historical Release being deployed.

### Validation Functions

- Module-level `validate_*` functions, used in field `validators=[]`
- Raise `rest_framework.exceptions.ValidationError`

### Example

```python
class MyModel(UuidAuditedModel):
    name = models.CharField(max_length=63)
    workspace = models.ForeignKey("Workspace", on_delete=models.CASCADE)
    
    class Meta:
        unique_together = [("workspace", "name")]
    
    def __str__(self):
        return self.name
    
    @property
    def scheduler(self):
        labels = {"drycc.cc/workspace": self.workspace.id}
        return get_scheduler(metadata={"labels": labels, "annotations": dict(labels)})
    
    def save(self, *args, **kwargs):
        creating = self._state.adding
        if creating:
            # validate, set derived fields
            pass
        super().save(*args, **kwargs)
        if creating:
            # K8s operations via self.scheduler
            pass
    
    def delete(self, *args, **kwargs):
        # K8s cleanup first
        try:
            self.scheduler.something.delete(...)
        except KubeException:
            pass
        return super().delete(*args, **kwargs)
    
    def update_something(self, params):
        # business logic + K8s update
        pass
```

### Service Identity

- `Service.name` is a persisted field and the real Kubernetes `metadata.name`; it is
  unique per app through `unique_together = (('app', 'name'), )`.
- `Service.ptype` is only the Pod selector (`spec.selector.type`). Multiple Services
  may use the same ptype. Never derive a Service name from ptype in new code.
- Service detail endpoints use `/services/{name}/`, matching Gateway and Route.
  Legacy `app.id` / `app.id-ptype` names belong only to data migration and the
  system-managed default web Service (`name=app.id`).

### App Networking Refresh

- `App.refresh_networking()` is the single entry point for signal-driven TLS, certificate,
  Gateway, and Route synchronization. Signals declare the changed resource categories and
  schedule the refresh with `transaction.on_commit()`; they must not save related resources
  to orchestrate refreshes or expose uncommitted state to Kubernetes. Django `TestCase`
  tests use `captureOnCommitCallbacks(execute=True)` when they depend on these refreshes.
- The entry point loads one snapshot of TLS, Domains with Certificates, Services, Gateways, and
  Routes. Networking model methods consume the matching `networking_*` properties so listener
  and route rendering does not repeat relation queries.
- Queue refresh operations by `(resource type, primary key)` so each resource is refreshed at
  most once per entry-point call. Persist derived Gateway ports and Route parent refs/rules with
  targeted `QuerySet.update()` instead of recursive `save()` calls.
- Deferred refresh callbacks retain only the App primary key and reload the App after commit.
  Skip the refresh when it no longer exists so Workspace cascades and App queryset deletes do
  not execute against deleted TLS and networking rows. Failed TLS updates and Domain creates
  compensate their persisted rows so the identical request retries the refresh. Domain/Gateway
  deletes cannot be replayed; log their refresh failure and let `load_db_state_to_k8s` reconcile
  the remaining committed rows.
- `AppSettings.save()` registers one ordered post-commit callback for routable networking and
  autoscale changes. Routable failures also restore derived Route fields. Each operation has its
  own compensation, and one failure must not prevent the other operation from running. Do not
  split these into signal/model callbacks or hide the first error with `robust=True`.

## View Conventions

### Base Classes

- `ModelViewSet` — Standard CRUD
- `AppFilterViewSet` — App-scoped resources (nested under apps)
- Views are split into separate files under `api/views/`
- Readiness and liveness endpoints explicitly set `throttle_classes = []`; shared probe source
  addresses must not consume the anonymous API throttle bucket.

### Unified App Permission Entry Points

- **REST / HTTP API:** use `BaseAppViewSet` for app-scoped ViewSets. Object permission and
  cross-cutting App state checks belong in `check_object_permissions()`, reusing the App already
  resolved by `get_app()`/`get_object()` instead of querying it again. Do not duplicate these
  rules in individual resources or actions (for example, the archived request guard must not be
  reimplemented per ViewSet). Evaluate existing object permissions before exposing archived
  conflicts, preserving the usual 404 for non-members and 403 for viewers.
- **Share App access checks through `HasAppAccess` in `api/permissions.py`.** Its
  `has_object_permission()` owns user/workspace authorization, archived handling, and
  `ManagerAPI.get_workspace_status()`. App-related checks pass `app.workspace.id`, the Workspace
  SlugField; do not pass `app.workspace_id`, which contains the UUID primary key. It raises
  `Conflict` for archived Apps and DRF `PermissionDenied` for Manager denials, preserving error
  messages without a separate AppAccessChecker or IsAppUser class. `AppPermChecker` converts
  those exceptions back to its `(ok, message)` result for Consumers.
- **Every App-scoped `get_object()` override must perform object permission checks.** After
  resolving the object and before returning it, call
  `self.check_object_permissions(self.request, obj)`. DRF's default implementation does this
  automatically, but an override can bypass it; never return the object directly without the
  check. `AppVolumesViewSet` and `AddonInstanceViewSet` are the reference implementations.
  Register each such viewset in `TestAppScopedObjectPermissions.object_cases`
  (`api/tests/test_perm.py`) so the permission contract stays enforced.
- `HasAppAccess` validates object types before access checks. App/app-related objects also get
  archived and Manager checks; Workspace objects additionally get the Manager Workspace status
  check, so App creation (`AppViewSet.perform_create`) and transfer targets
  (`AppViewSet.update`) deny commercially suspended Workspaces with 403. Workspace creation
  and other workspace-level resources stay local-only: remote commercial checks follow
  resource consumption (App provisioning), not entity registration — a freshly created
  Workspace is unknown to Dashboard by contract. Raise `ImproperlyConfigured` for unrelated
  types rather than returning True. `BaseAppViewSet` delegates this validation without
  duplicating it.
- `ManagerAPI.get_status()` fails open only for transient errors (timeout, connection
  failure, HTTP 5xx) and never caches them; other non-200 responses and malformed payloads
  raise `ServiceUnavailable`; only a well-formed HTTP 200 with a boolean `is_active` is
  cached. Requests resolve Passport headers per call so long-lived clients never pin an
  expired token. Fail-open plus the status cache TTL means the Workspace commercial gate
  is not a hard boundary — that is accepted risk shared with the existing App access
  checks. Cross-repo acceptance before enabling Manager in production: verify the live
  Dashboard v2 workspace status endpoint returns `is_active=false` for unknown or unbound
  workspaces, per `docs/specs/2026-11-18-controller-commercial-status-design.md` section 5.
- **Channels / Consumers:** use `AppPermChecker.has_perm()` as the single App permission entry.
  Resolve archived state only when an uncached App is loaded; do not add another database query
  on permission-cache hits or duplicate archived checks in individual Consumers.
- Hooks are Builder component calls, not external user authentication. `HasOAuthScope`
  authenticates the component; `receive_user` plus `HasAppAccess` authorizes the represented
  user and checks archived/Manager status in one call. Keep component authentication separate
  from delegated-user authorization. BuildHook resolves the App from `receive_repo` rather than
  the URL and must check it explicitly. ConfigHook is read-only despite using POST, but archived
  Apps reject all requests, including this hook. KeyHook users follow the same path; public key
  lookup endpoints are separate contracts.
- When adding an app-scoped entry point, connect it to one of these two permission paths instead
  of creating a parallel permission implementation.

### ViewSet Structure

```python
class MyModelViewSet(ModelViewSet):
    lookup_field = 'name'  # or 'id'
    lookup_value_regex = r'[a-z0-9]([a-z0-9-]*[a-z0-9])?'
    serializer_class = serializers.MyModelSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        queryset = models.mymodel.MyModel.objects.filter(
            workspace__workspacemember__user=self.request.user).distinct()
        workspace = self.request.query_params.get('workspace')
        if workspace:
            workspace_obj = get_object_or_404(
                models.workspace.Workspace, id=workspace)
            if not workspace_obj.has_member(self.request.user):
                raise PermissionDenied(
                    f"You are not a member of workspace '{workspace_obj.id}'")
            queryset = queryset.filter(workspace=workspace_obj)
        return queryset
    
    def get_object(self):
        return get_object_or_404(self.get_queryset(), name=self.kwargs['name'])
    
    def create(self, request, *args, **kwargs):
        # Extract workspace from request.data['workspace']
        # Create model instance directly, call instance.save()
        # Return serialized response
        pass
    
    def update(self, request, *args, **kwargs):
        instance = self.get_object()
        instance.update_something(request.data)
        serializer = self.get_serializer(instance)
        return Response(serializer.data)
    
    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        instance.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
```

### Flat Workspace Pattern

Workspace management is **flat**. Resources are NOT nested under `/workspaces/{id}/`.
Instead, they live at top-level endpoints and filter via `?workspace=` query param:

- `GET /v2/addons?workspace=myworkspace` — list filtered by workspace
- `POST /v2/addons` with `{"workspace": "myworkspace", ...}` — create in workspace

See `AppViewSet.list()` for the reference pattern.

### Transactional Config Writes

- `Config.publish()` wraps Config persistence, release publication, and Usage outbox enrollment in
  one `transaction.atomic()` block for create, replacement, and values-ref removal. Its
  `Release.pipeline_lock()` context is entered before that block. A failed publish rolls back both
  the Config and its outbox rows, and discards their commit callbacks.

### NO Service Classes

All business logic goes on the model itself. The view calls model methods directly.
This is the established pattern — see `App.create()`, `App.delete()`, etc.

### Error Handling in Views

- `DryccException("message")` — 400 status, business errors
- `ValidationError("message")` — 400 status, validation errors
- `AlreadyExists` — 409 status
- `Conflict("message")` — 409 status, lifecycle or state conflicts, including requests to an
  archived App and invalid archive/unarchive transitions
- `PermissionDenied("message")` — 403 status
- `get_object_or_404()` — 404 status

All handled HTTP errors use the public `{"error": {"code", "message", "details"?}}`
envelope from `api.exceptions.custom_exception_handler`; DRF `detail` and bare field-error
objects are converted there. `KubeHTTPException` 404/409 responses become `NotFound`/`Conflict`,
5xx responses and scheduler `KubeException` connection failures become `ServiceUnavailable`; other
Kubernetes HTTP statuses remain internal errors. Views must not collapse all scheduler failures
into 404 or silently turn failed list requests into empty results.

Custom write actions use dedicated input serializers with `is_valid(raise_exception=True)` instead
of hand-written indexing, splitting, or numeric conversion. Raw JSON/NDJSON boundaries explicitly
translate decoding, JSON syntax, container-type, and required-field failures to the same 400
validation envelope; plain Django proxy views return that envelope through `JsonResponse`.

**DO NOT** create domain-specific exception classes (e.g., `AddonNotFound`). Use `DryccException` with descriptive messages.

## Serializer Conventions

All serializers live in `api/serializers/__init__.py`.

```python
class MyModelSerializer(serializers.ModelSerializer):
    workspace = serializers.ReadOnlyField(source='workspace.id')
    
    class Meta:
        model = models.mymodel.MyModel
        fields = ['uuid', 'name', 'workspace', 'created', 'updated']
        read_only_fields = ['uuid', 'created', 'updated']
```

### `app` is URL-scoped and read-only

On app-scoped serializers, `app` is always
`serializers.SlugRelatedField(slug_field='id', read_only=True)` — the app comes
from the URL, never from the request body. Views pass it to
`serializer.save(app=...)`: `AppFilterViewSet.perform_create` covers generic
create (its `create()` resolves `self.app` and checks permissions **before**
validation), custom upserts call `save(app=self.get_app(), ...)`, and hooks
(`receive_repo`) stash `self.app` in `create()`.

### Naming Convention: snake_case API + CamelCaseJSONField

The API uses **snake_case** for all field names. K8s data stored in JSONFields
uses camelCase internally (matching K8s API conventions), but is exposed as
snake_case in API responses.

**`CamelCaseJSONField`** (in `api/serializers/__init__.py`, extends `JSONFieldSerializer`):
- **Input** (`to_internal_value`): converts snake_case keys to camelCase before
  validation and DB storage. Both snake_case and camelCase input are accepted.
- **Output** (`to_representation`): converts camelCase keys to snake_case for API
  responses.
- **DB storage**: camelCase (Python code and K8s API calls use camelCase unchanged).
- Conversion functions (`camelize`, `underscoreize`, etc.) live in `api/utils.py`.

Use `CamelCaseJSONField` for any JSONField that contains K8s camelCase data:

```python
class RouteSerializer(serializers.ModelSerializer):
    rules = CamelCaseJSONField(convert_to_str=False, required=True)
    parent_refs = serializers.JSONField(required=True)  # single-word keys, no conversion needed
```

For serializers that read from K8s CRD/API (not Django models), use `Serializer`
with `source` + `CamelCaseJSONField`:

```python
class AddonClassSerializer(serializers.Serializer):
    name = serializers.CharField(source='metadata.name', required=False)
    plans = CamelCaseJSONField(source='spec.plans', required=False)
```

**When to use CamelCaseJSONField** (K8s data with camelCase keys inside):
- `Route.rules` - K8s Gateway API (`backendRefs`, `requestRedirect`, etc.)
- `Config.healthcheck` - K8s probes (`livenessProbe`, `httpGet`, etc.)
- `Config.lifecycle` - K8s lifecycle (`postStart`, `preStop`, etc.)
- `AddonInstance.parameters` - user/Helm parameters (may have camelCase keys)
- `PodDetailSerializer.state`/`last_state` - K8s container state
- `DeploymentDetailSerializer.liveness_probe`/`readiness_probe`/`volume_mounts`

**When NOT to use CamelCaseJSONField** (single-word keys or non-K8s data):
- `Gateway.ports` - keys are `port`, `protocol` (single words)
- `Route.parent_refs` - keys are `name`, `port` (single words)
- `Config.values` - keys are `name`, `value`, `ptype` (single words)
- `Config.tags` - K8s labels (dots/hyphens, not camelCase)
- `AppSettings.autoscale` - already snake_case (`cpu_percent`), HPA code converts

## URL Conventions

URLs use `re_path` in `api/urls.py`. Workspace-managed resources are **flat** at top-level:

```python
re_path(r'^addons/?$',
        views.AddonInstanceViewSet.as_view({'get': 'list', 'post': 'create'}),
        name='addon_list'),
re_path(r'^addons/(?P<name>[-_\w]+)/?$',
        views.AddonInstanceViewSet.as_view(
            {'get': 'retrieve', 'put': 'update', 'patch': 'update', 'delete': 'destroy'}),
        name='addon_detail'),
```

Workspace sub-resources (members, invitations) are nested under `/workspaces/{id}/`:

```python
re_path(r'^workspaces/(?P<id>[-_\w]+)/members/?$',
        views.WorkspaceMemberViewSet.as_view({'get': 'list'}),
        name='workspace_member_list'),
```

- Item lookup uses `name` kwarg (not `id`)
- Trailing `/?` for optional slash
- Flat resources filter via `?workspace=` query param

## Scheduler / K8s Conventions

- The scheduler must not import `api.*`. Shared Django-independent data helpers live in
  `scheduler/datautils.py`. Application log delivery is injected by `api.utils.get_scheduler()`
  through `app_log_handler`; keep Quickwit and Django concerns out of the scheduler client.

### Resource Pattern

All resources in `scheduler/resources/` extend `Resource` base class:

```python
class MyResource(Resource):
    api_prefix = 'apis'  # or 'api' for core v1
    api_version = 'group/v1'
    short_name = 'myresources'  # optional, for KubeHTTPClient mapping
    
    def get(self, namespace, name=None, ignore_exception=True, **kwargs):
        url = self.api("/namespaces/{}/myresource/{}", namespace, name)
        response = self.http_get(url, params=self.query_params(**kwargs))
        if not ignore_exception and self.unhealthy(response.status_code):
            raise KubeHTTPException(response, 'get MyResource ' + name)
        return response
    
    def create(self, namespace, name, ignore_exception=True, **kwargs):
        manifest = kwargs["manifest"]
        url = self.api("/namespaces/{}/myresource", namespace)
        response = self.http_post(url, json=manifest)
        if not ignore_exception and self.unhealthy(response.status_code):
            raise KubeHTTPException(response, 'create MyResource "{}"', name)
        return response
```

### Cross-Resource Orchestration

- Put Drycc-specific workflows in `scheduler/drycc/`, not in `scheduler/resources/`.
  `resources/` is reserved for native Kubernetes API resources with resource-style methods
  (`get`, `create`, `put`, `patch`, `delete`) and is auto-registered by KubeHTTPClient.
- `scheduler/drycc/` contains higher-level operations that coordinate multiple resources or
  implement Drycc business semantics, such as `NamespaceArchiver.archive()/unarchive()`.
  These classes receive a scheduler client but are not Kubernetes API resources themselves.
- Keep `scheduler/drycc/__init__.py` minimal and use explicit imports. Do not add resource
  auto-discovery or registration for Drycc operation modules.

### Standard Method Signatures

**Namespaced resources:**

```python
def get(self, namespace, name=None, ignore_exception=True, **kwargs)
def create(self, namespace, name, ignore_exception=True, **kwargs)
def put(self, namespace, name, ignore_exception=True, **kwargs)
def patch(self, namespace, name, ignore_exception=True, **kwargs)
def delete(self, namespace, name, ignore_exception=True, **kwargs)
```

**Cluster-scoped resources** (e.g. `AddonClass`, `Node`, `Namespace`) omit `namespace`:

```python
def get(self, name=None, ignore_exception=True, **kwargs)
def create(self, name, ignore_exception=True, **kwargs)
def delete(self, name, ignore_exception=True, **kwargs)
```

- `namespace` — first positional arg (namespaced resources only)
- `name` — positional arg (optional for `get`)
- `ignore_exception` — controls error raising
- `**kwargs` — for resource-specific parameters (manifest, kind, etc.)

### get() Handles Both Single and List

**NEVER** create a separate `list()` method. When `name=None`, `get()` returns a list of all resources; when `name` is provided, it returns a single resource.

```python
def get(self, name=None, ignore_exception=True):
    url = self.api("/addonclasses")
    args = []
    if name is not None:
        args.append(name)
        url += "/{}"
        message = 'get AddonClass "{}"'
    else:
        message = 'get AddonClasses'
    url = self.api(url, *args)
    response = self.http_get(url)
    if not ignore_exception and self.unhealthy(response.status_code):
        raise KubeHTTPException(response, message, *args)
    return response
```

### Required kwargs

When a kwarg is required (e.g. `kind` for generic resource handlers), validate explicitly and raise `KubeException`:

```python
kind = kwargs.pop("kind", None)
if kind is None:
    raise KubeException("kind is required for AddonResource operations")
```

**NEVER** put resource-specific params like `kind`, `manifest` as positional args. Use `**kwargs`.

Use `kwargs.pop()` if the value should NOT be passed to K8s query_params (e.g., `kind`).
Use `kwargs.get()` if it's fine to pass through.

### Partial Merge Patches and Mock Behavior

- For raw partial patches, pass `manifest` directly. `Deployment.patch(..., wait=False)` is
  required when waiting for readiness would be meaningless, such as scaling to zero.
  Existing full-manifest patch behavior remains the default.
- Use `api_version='autoscaling/v2'` for HPA behavior patches; existing autoscaling/v1
  create/update paths remain unchanged.
- `scheduler.mock.merge_patch()` must preserve unspecified fields and remove keys whose
  patch value is `null`, matching Kubernetes JSON Merge Patch behavior instead of replacing
  the whole cached object or storing the key with a null value. Autoscaling v1/v2 objects share
  a canonical cache key so v1-created HPAs are visible to v2 get/patch operations.

### Accessing Resources

Resources are auto-registered and accessible via `scheduler_client.<plural_name>`:
- `scheduler.deployments` → Deployment resource
- `scheduler.addonresources` → AddonResource (generic Crossplane composite resource handler, `kind` required)
- `scheduler.addonclasses` → AddonClass resource

### Exception Handling

- `KubeException` — General K8s error
- `KubeHTTPException` — HTTP-level K8s error (has `.response` attribute)
- `ignore_exception=True/False` — Controls whether errors raise or are suppressed

## Migration Conventions

- Manual migration files in `api/migrations/`
- Numbered sequentially: `0033_xxx.py`
- If `makemigrations` fails due to serialization issues (e.g., complex validators), write the migration manually
- Dependencies: `('api', '0032_previous')`

## Celery Tasks

- Model-backed task payloads contain JSON-compatible IDs and scalars, never Django model
  instances. Reload models inside the worker so execution uses current database state, and
  handle reload `DoesNotExist` as a logged terminal outcome rather than a retryable failure.
- Producers schedule model-backed work with `transaction.on_commit(lambda: task.delay(...))`.
  Convert sets to lists before dispatch and bind loop variables used by delayed lambdas. In a
  Django `TestCase`, use `captureOnCommitCallbacks(execute=True)` when the test relies on eager
  task execution; transaction test cases and autocommit requests need no adapter.
- Scope reloaded child objects to their reloaded parent, for example
  `Volume.objects.get(pk=volume_id, app=app)`.
- `Release.pipeline_lock()` acquires `DeployLock` before the caller's atomic transaction, using the
  pipeline hard time limit as the lock TTL, and releases owned ptypes if that outer transaction
  rolls back. Config publication, Build release creation, selected deploys, and rollback enter this
  context around their full transaction so conflicts precede persisted changes. `Release.deploy()`
  persists `deployed_ptypes` and registers only Celery dispatch with `on_commit`; dispatch failure
  also releases the lock. Dispatches include both Release and App primary keys plus the owner token.
  A worker whose Release disappeared releases its owned ptypes; legacy messages without an App
  primary key remain terminal and leave any unknown lock to its normal TTL.
- Pipeline workers release only ptypes held by their owner token. Per-ptype owner sets preserve
  later holders after TTL expiry and support overlapping force deploys; `CacheLock` continues to
  use compare-and-delete for the short inner mutation lock. Local-cache releases do not rewrite
  unchanged state and preserve the remaining TTL on partial releases. Deployment callbacks do not
  perform additional non-owner unlocks; the pipeline's owner-aware finalizer releases the ptypes.

## CronJob Conventions

- Controller schedules reusable cadence buckets in `controller-cronjob-quarter.yaml`
  (fixed `*/15 * * * *` schedule, no dedicated Chart value),
  `controller-cronjob-hourly.yaml`, and `controller-cronjob-daily.yaml`. Add new
  15-minute work to the quarter template instead of creating another 15-minute
  schedule.
- Usage outbox recovery and `sync_app_replicas` currently run as containers in the
  quarter CronJob. The quarter job always renders because replica synchronization is
  a community feature; the Usage recovery command is safe when
  `WORKFLOW_MANAGER_URL` is unset. Keep `concurrencyPolicy: Forbid` and the fixed
  `*/15 * * * *` schedule.
- Do not move hourly usage producers or daily reconciliation into the quarter CronJob;
  their schedules collect different time windows.

## Migration Job Chart Lifecycle

- Keep `drycc-controller-job-upgrade` as a regular release resource during install. A
  post-install hook deadlocks `helm install --wait`: Helm waits for regular resources first,
  while Controller readiness requires the Job's migrations. During upgrade and rollback,
  render it as a fixed-name `pre-upgrade,pre-rollback` hook with
  `before-hook-creation,hook-succeeded` so migrations finish before Pod updates, Pod-template
  changes recreate the Job, and successful hooks are cleaned up. Post-upgrade/post-rollback
  hooks have the same install-style readiness deadlock. Rollback does not unapply migrations
  unknown to the target release, so schema changes must remain backward-compatible with the
  rollback target. The core `install` and `upgrade-job` scenarios cover both sides, including
  the released non-hook upgrade path and a pending target-only migration.

## Test Conventions

### Base Classes

- `DryccTestCase` — TransactionTestCase with K8s mocking
- `DryccTransactionTestCase` — TransactionTestCase variant
- Both use `@requests_mock.Mocker(real_http=True, adapter=adapter)` decorator

### Test Structure

```python
@requests_mock.Mocker(real_http=True, adapter=adapter)
class MyModelTest(DryccTestCase):
    fixtures = ['tests.json']
    
    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
    
    def test_something(self, mock_requests):
        # test implementation
        pass
```

### Running Tests

**Local testing:** Use the project's `.venv` at the project root.

**Prefer already-running local PostgreSQL and Valkey/Redis services.** Before starting
containerized dependencies or considering SQLite, check for local services on Unix sockets
(`/var/run/postgresql/.s.PGSQL.5432`, `/tmp/.s.PGSQL.5432`) or `127.0.0.1:5432` /
`127.0.0.1:6379`. Also check `podman ps` and local processes when host CLI tools are absent;
containerized local services are still local dependencies. Set `DRYCC_DATABASE_URL` and
`DRYCC_VALKEY_URL` to the discovered services. SQLite is only a fallback and cannot run tests
that use PostgreSQL-specific features such as `jsonb_set`.

```bash
cd rootfs
DRYCC_DATABASE_URL='postgres://postgres:@127.0.0.1:5432/postgres' \
DRYCC_VALKEY_URL='redis://:@127.0.0.1:6379' \
../.venv/bin/python manage.py test --settings=api.settings.testing --noinput \
  api scheduler.tests --parallel=8
```

Use the actual local database name and credentials instead of copying the example blindly.
Without environment overrides, the basic command is:

```bash
cd rootfs
../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api scheduler.tests
```

**Makefile targets:** (run inside podman container with test image)
```bash
make test          # style + unit
make test-style    # flake8 + shellcheck
make test-unit     # Django unit tests
make test-e2e-harness  # shell-only E2E diagnostics regression (no cluster)
make test-e2e      # core E2E profile (PR gate)
make test-e2e-extended  # full E2E profile
```

### New Feature Coverage (required)

Every new Controller feature must ship with tests at the layer it changes:

- **Unit tests are mandatory** for new model fields or methods, scheduler
  operations, admission handlers, Celery tasks, management commands, and
  chart-rendered behavior. Add them to `api/tests` or `scheduler/tests`.
- **E2E is mandatory** when the feature changes real Kubernetes behavior,
  admission, chart wiring, Celery/CronJob execution, volumes/CSI, usage
  delivery, networking, archive, or reconciliation. Add a scenario function in
  `_tests/controller-e2e.sh` and its assertions in `_tests/e2e_client.py`, then
  wire it into `CORE_SCENARIOS` or `EXTENDED_SCENARIOS`.
- **New CronJob work** must be asserted by the `install` scenario (CronJob
  name, containers, and schedule) and, when it mutates state, by a dedicated
  scenario. Existing examples: `usage-outbox` (outbox delivery) and
  `sync-replicas` (Kubernetes replica mirror).
- **New webhook or HPA work** must be covered by `admission` (callable
  webhook, dry-run no-write, structure mirror) and `reconcile` (managed HPA
  repair), not only unit tests.
- Update `_tests/README.md` with the scenario and any new environment
  variables. The full extended profile (`make test-e2e-extended`) must pass
  before claiming a feature complete.

## Vibe Coding Rules

- **Write tests alongside code.** Every new feature, model, view, or serializer must have corresponding test cases in `api/tests/test_<name>.py`.
- **Do not commit code without tests.** If you implement a new endpoint, model method, or scheduler resource, add tests that verify the behavior.
- **Run tests locally before reporting completion.** Use the `.venv` Python interpreter from the project root to run `api.scheduler.tests`.

## Import Conventions

```python
# Standard library (alphabetical)
import logging
import re
import uuid

# Third-party
from django.db import models
from rest_framework.exceptions import ValidationError

# Internal - api package
from api.utils import validate_reserved_names, get_scheduler
from api.exceptions import DryccException, AlreadyExists
from scheduler import KubeHTTPException, KubeException

# Internal - relative (models only)
from .base import UuidAuditedModel

# User model
User = get_user_model()
logger = logging.getLogger(__name__)
```

## Workspace Namespace

- `Workspace.namespace` property returns `f"{settings.WORKSPACE_NAMESPACE_PREFIX}{self.id}"`
- Default prefix: `drycc-workspace-`
- Configurable via `WORKSPACE_NAMESPACE_PREFIX` env var
- Use `workspace.namespace` for all K8s namespace references

## App Namespace Lifecycle

- App Namespaces reuse the existing identity metadata: labels `heritage=drycc` and
  `drycc.cc/app=<app-id>`, plus annotation `app.kubernetes.io/managed-by=drycc`. Do not add a
  parallel Namespace-type label. The App label value must equal the Namespace name before
  creation compensation or orphan cleanup may delete it.
- Initial App creation uses `App.creation_lock(app_id)` (`app:create:<app-id>`) to serialize
  same-name workers with orphan cleanup. Creation and Workspace-quota locks are PostgreSQL
  transaction-level advisory locks (`AdvisoryLock`), so they cannot expire mid-transaction and
  are released by the outermost commit, rollback, or connection termination. Existing App saves
  and reconciliation never run creation delete compensation.
- Check App and Namespace conflicts before inserting a new App. Only a successful Namespace
  create grants cleanup ownership; create conflicts and uncertain outcomes never fall back to
  name-only deletion. Initial database writes are atomic. Initial TLS networking is refreshed
  explicitly inside that orchestration with the signal callback suppressed, so a nested outer
  transaction cannot move the failure beyond the compensation boundary.
- `App.transfer_to()` holds the App row lock while it saves and merge-patches the Namespace's
  `drycc.cc/workspace` label and annotation, preserving unrelated metadata and serializing
  concurrent transfers. Transfer failures roll back the previous Workspace and never delete
  the Namespace.
- `cleanup_app_namespaces` lists only `heritage=drycc` Namespaces with `drycc.cc/app` present,
  revalidates identity metadata under the creation lock, and reads App existence from the
  primary database. It performs no database writes and never initializes missing model rows.
  Run it as `drycc-controller-cleanup-app-namespaces` in the existing daily CronJob.
- The `app-lifecycle` E2E scenario covers Workspace transfer metadata. The extended
  `namespace-cleanup` scenario covers orphan deletion and retention of active or invalidly
  identified Namespaces.

## App Archive

- `App.archived` is the API request-guard state. `NamespaceArchiver` in
  `scheduler/drycc/archiver.py`
  owns Kubernetes archive/restore behavior; App lifecycle methods update the Boolean with
  `QuerySet.update()` to avoid `App.save()` provisioning side effects.
- Do not implement archive through `App.scale()`, because it also persists zero replicas in
  `App.structure`. Archive actual Kubernetes workloads and use per-resource restore patches.
  Preserve the first `drycc.cc/archive` value on repeated archive, skip unannotated resources
  on unarchive, and raise `KubeException` for malformed restore data.
- App lifecycle transitions are fail-closed: set `archived=True` before Kubernetes archive
  operations and keep it set on failure. Set `archived=False` only after successful restore.
  Do not wrap Kubernetes calls in a database transaction. Scheduler archive/unarchive operations
  are idempotent, while invalid App lifecycle transitions return `Conflict`.
- `App.lifecycle_lock()` returns a PostgreSQL session-level `SessionAdvisoryLock` on the default
  connection. `archive()`, `unarchive()` and `reconcile_to_k8s()` must acquire this same lock
  before lifecycle-state or Kubernetes work and release it in `finally`. Its acquisition timeout
  is only a wait bound, not a lease TTL; the lock is held until explicit release or session end.
  Do not add lease renewal or a long database transaction around Kubernetes calls.
- Reconcile re-reads `archived` only after acquiring the lifecycle lock and returns if archived;
  lock acquisition failure raises `ServiceUnavailable`, not a successful skip. Recovery takes
  exactly one lifecycle lock. Keep the stale-archived refreshes in `state_to_k8s()` and
  `sync_autoscale()` as defense in depth, but never acquire nested lifecycle locks there.
- `drycc.cc/archive` stores a JSON Merge Patch directly (no schema version or envelope).
  Archive HPA scale-up before scaling workloads to zero; restore workloads before restoring HPA.
  Only set `spec.behavior.scaleUp.selectPolicy: Disabled`; do not delete or recreate HPAs and
  do not change `minReplicas` or `maxReplicas`.
- `state_to_k8s()` and `load_db_state_to_k8s` must skip archived Apps so reconciliation cannot
  recreate archived workloads. Related-model filtering uses capability checks rather than
  model-specific branches.
- `HasAppAccess` (reached through `check_object_permissions()`) rejects every request for an
  archived App except `unarchive`, including reads whose data may be stale. BuildHook requires
  its own check because it resolves the App from the request body instead of the URL.
- Do not add archive guards to Celery tasks covered by View/BuildHook producers or Admissions.
  Admissions must keep reflecting actual K8s state, and queued pre-archive work is outside this
  feature's scope. REST, Hooks, and Consumers share `HasAppAccess` for user authorization,
  archived state, and ManagerAPI status. `AppPermChecker` invokes it only when resolving
  uncached permissions, avoiding extra cache-hit queries and allowing cached permissions to
  expire naturally.

## App Replica Usage and Sync

- `upload_app_usage` bills `limits` Usage from complete-hour
  `Deployment.spec.replicas` maxima in VictoriaMetrics, not from
  `App.structure` or Ready replicas. Plan remains the per-replica pricing identity.
  The `run` ptype keeps its existing current-hour database-backed producer.
- The periodic producer uses `DRYCC_APP_USAGE_LOOKBACK_HOURS` (default 24) and
  optional `--start`/`--end` whole-hour timestamps to fill missing observations.
  It evaluates the instant query at the target hour end, uses the Plan and ptype
  set from the Config active at that hour, and never converts a missing metric into
  zero. Apps without a Config at the target hour predate their first deployment
  and are skipped.
- `load_db_state_to_k8s` reconciles through `App.reconcile_to_k8s()` without saving App or
  changing its `updated` marker, so daily recovery does not affect historical Usage
  attribution or block later lookback retries.
- Missing hourly identities are skipped. The latest complete hour is observed even
  when its identity exists so a changed maximum is logged as an immutable conflict;
  never rewrite the old payload.
- `sync_app_replicas` owns only the K8s-to-DB replica mirror. It reads
  `Deployment.spec.replicas` for known `App.structure` ptypes, skips archived Apps,
  treats missing Deployments or failed reads as unknown rather than zero, and
  never adds orphan ptypes. Kubernetes errors are converted and isolated per App;
  drift corrections log App, ptype, old, and new values.
- Replica updates are compared in Python and then batched at
  `DRYCC_APP_REPLICA_SYNC_BATCH_SIZE` (default 200). Configure overrides through the
  Chart's existing `environment` map; there is no dedicated Helm batch-size value.
  Each App appears once in a parameterized `UPDATE ... FROM (VALUES ...)` JSONB
  patch guarded by
  `structure @> expected`, `NOT structure ?| missing_keys`,
  `IS DISTINCT FROM`, and `archived = FALSE`. Do not replace this with a
  whole-structure ORM `bulk_update()`.
- `sync_app_replicas` runs in the shared quarter CronJob with
  `concurrencyPolicy: Forbid` and a fixed `*/15 * * * *` schedule;
  `DRYCC_APP_REPLICA_SYNC_BATCH_SIZE` controls batching. It explicitly reads and
  writes the primary database.
- Admission handlers remain best-effort mirrors. Dry-run requests do not write,
  transient `DatabaseError` is logged without denying admission, and the
  observational mutate webhook uses `failurePolicy: Ignore` with
  `sideEffects: NoneOnDryRun`.
- `load_db_state_to_k8s` remains the DB-to-K8s backstop and calls only
  `App.reconcile_to_k8s()` for each active App loaded with `.using('default')`. The aggregate
  re-reads archive state, then explicitly reconciles infrastructure, Volumes, Services,
  networking, current certificate Secrets, missing positive-replica Deployments, and managed
  HPAs. It never saves App or creates missing default database rows. Stage failures are
  best-effort and aggregated per App; any failure produces a final `CommandError` after later
  Apps are attempted. `sync_app_replicas` must not take over HPA creation.

## Dependencies

- Django 5.2.x
- Django REST Framework 3.18.x
- PostgreSQL (via psycopg)
- Celery + Redis
- Kubernetes Python client
- requests + requests-toolbelt
- jsonschema for validation

## Key Settings

| Setting | Default | Purpose |
|---|---|---|
| `WORKFLOW_NAMESPACE` | `drycc` | Controller's own namespace |
| `WORKSPACE_NAMESPACE_PREFIX` | `drycc-workspace-` | Workspace namespace prefix |
| `SCHEDULER_MODULE` | `scheduler` | K8s client module |
| `SCHEDULER_URL` | from env | K8s API URL |
| `K8S_API_VERIFY_TLS` | `true` | TLS verification |
| `APP_URL_REGEX` | `[a-z0-9-]+` | App name URL pattern |
| `NAME_REGEX` | `[a-z0-9]+(\-[a-z0-9]+)*` | Resource name URL pattern |
| `DRYCC_WORKSPACE_MAX_APPS` | `10` | Max Apps per Workspace; zero disables the limit |
| `DRYCC_RESOURCE_QUOTA_TEMPLATE` | `{}` | Django template for the managed App ResourceQuota |
| `DRYCC_RESOURCE_QUOTA_TEMPLATE_PATH` | `/etc/controller/resource-quota-template.json` | ResourceQuota template file |
| `DRYCC_DATABASE_REPLICA_URL` | unset | Optional replica DB connection string |
| `DRYCC_DATABASE_ROUTERS` | unset | Comma-separated Django DB routers |
| `DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH` | `/etc/controller/app-replica-usage-template.promql` | Historical replica Usage query |
| `DRYCC_APP_USAGE_LOOKBACK_HOURS` | `24` | Automatic App Usage backfill window |
| `DRYCC_APP_REPLICA_SYNC_BATCH_SIZE` | `200` | Apps per conditional replica update batch |

## Database Read/Write Splitting

- `DRYCC_DATABASE_REPLICA_URL` (optional env) adds the `replica` connection in
  `api/settings/production.py`; without it only `default` exists and every query
  uses the primary.
- `DATABASE_ROUTERS` is populated from the comma-separated `DRYCC_DATABASE_ROUTERS`
  env var. Set `api.routers.DefaultReplicaRouter` to enable read/write splitting.
- `DefaultReplicaRouter` (`api/routers.py`) sends reads to `replica` and writes to
  `default`. A per-model, thread/coroutine-local tracker pins a model to `default`
  after its first write in that execution context, so later reads of the same model
  keep read-your-writes consistency despite replica lag.
- Chart wiring: `controller.envs` injects `DRYCC_DATABASE_REPLICA_URL` when
  `databaseReplicaUrl` is set. Only `controller-job.envs` additionally injects
  `DRYCC_DATABASE_ROUTERS=api.routers.DefaultReplicaRouter`, so CronJob full-table scans can
  read from the replica while API, Celery, metric, and mutate workloads always use the
  primary. The daily `load_db_state_to_k8s` container prefixes its Python command with
  `DRYCC_DATABASE_ROUTERS=''`, keeping all related recovery queries on the primary.
  `sync_app_replicas` uses the job environment but explicitly reads and writes the primary
  because a stale replica would overwrite the replica mirror.
- The specialized env helpers (`controller-job.envs`, `controller-api.envs`,
  `controller-metric.envs`, `controller-mutate.envs`) already include
  `controller.envs`. Reference only the specialized helper — including both emits a
  duplicate `env:` key that YAML last-wins shadowing discards.

## App ResourceQuota

- `App.create()` ensures the fixed `drycc-app` ResourceQuota after namespace creation when the
  rendered `DRYCC_RESOURCE_QUOTA_TEMPLATE` is non-empty. Follow `_create_network_policy()`: render the
  Django template with Workspace context and pass the resulting kwargs to the Scheduler. Existing
  Apps are repaired lazily on later provisioning; there is no migration or bulk backfill.
- Never patch or replace an existing ResourceQuota or default NetworkPolicy. Operator ticket
  changes must survive later deploys. Changing either settings template only affects new or
  missing objects; `_create_resource_quota()` and `_create_network_policy()` both return when the
  managed object already exists and accept create-409 after re-reading it.
- The packaged `resource-quota-template.json` enables a general-purpose default quota, including
  Gateway and explicit Route counts. Do not quota ListenerSets generated internally by the
  Controller. Addon CRDs can only be counted by their determined plural and group; do not invent
  a cross-Kind wildcard or a separate Addon model quota. Set Helm `config.resourceQuotaTemplate`
  to `{}` to render an empty object and disable automatic ResourceQuota provisioning.
- A concurrent create returning Kubernetes 409 is successful after re-reading the existing
  quota. Other Kubernetes failures stop provisioning with `ServiceUnavailable`.
- `App.quota` is a read-only property returning the managed quota or `None`, following the
  Kubernetes-backed `Gateway.addresses` property pattern. `GET /v2/apps/{id}/quota/` returns its
  `metadata.name`, `spec.hard`, and `status.used` without transforming keys or quantities.
  Missing quotas return 404.
- `DRYCC_WORKSPACE_MAX_APPS` is enforced in `App.save()` only for creation and Workspace
  transfers, using the Workspace `AdvisoryLock` around count-check-save. Do not put this check in
  `App.create()`, which also runs for existing App deploy and scale operations. Archived Apps
  consume slots, and lowering the limit never deletes existing Apps.
