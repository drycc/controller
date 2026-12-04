# Addon Connection Retrieval Design

## Summary

Expose an API endpoint that returns the decoded connection Secret of an addon instance.
The endpoint fetches the addon's Kubernetes custom resource (CR), extracts the
`status.connectionSecretName` field, and returns the referenced Secret's decoded
data as plain key-value pairs.

## Requirements

- Endpoint: `GET /v2/apps/{app}/addons/{name}/connection`
- Response: decoded Secret `data` as raw key-value pairs
- Supported HTTP methods: `GET` only
- When `status.connectionSecretName` is missing or the addon CR is not found,
  return `400 Bad Request` with a descriptive message
- Reuse existing `AppFilterViewSet` permission model

## Design

### URL Routing

Add a new route in `rootfs/api/urls.py`:

```python
re_path(
    r"^apps/(?P<id>{})/addons/(?P<name>[a-z0-9]([a-z0-9-]*[a-z0-9])?)/connection/?$".format(
        settings.APP_URL_REGEX),
    views.AddonConnectionViewSet.as_view({'get': 'retrieve'}),
),
```

### Model Layer

Add `get_connection()` to `api/models/addon.py::AddonInstance`:

```python
def get_connection(self):
    """
    Return the decoded key-value data of the addon's connection Secret.

    Raises:
        DryccException: if the addon CR is not found or the connection secret
        name is not yet available.
    """
    response = self.scheduler.addonresources.get(
        self.app.id, self.name, kind=self.kind, ignore_exception=True)
    if response.status_code == 404:
        raise DryccException(
            f"Addon '{self.name}' resource not found in namespace '{self.app.id}'")
    response.raise_for_status()

    secret_name = response.json().get('status', {}).get('connectionSecretName')
    if not secret_name:
        raise DryccException(
            f"Addon '{self.name}' connection secret is not ready")

    secret_response = self.scheduler.secret.get(self.app.id, secret_name)
    return secret_response.json().get('data', {})
```

Notes:
- `scheduler.secret.get` already base64-decodes Secret values.
- The method reuses the instance's `scheduler` property for K8s calls.

### View Layer

Update `api/views/addon.py::AddonConnectionViewSet`:

```python
class AddonConnectionViewSet(AppFilterViewSet):
    """A viewset for addon connection scoped under an application."""

    def get_object(self):
        app = self.get_app()
        instance = get_object_or_404(
            models.addon.AddonInstance, app=app, name=self.kwargs['name'])
        return instance.get_connection()

    def retrieve(self, request, *args, **kwargs):
        data = self.get_object()
        return Response(data, status=status.HTTP_200_OK)
```

### Error Handling

| Scenario | HTTP Status | Source |
|---|---|---|
| App does not exist or user lacks permission | 404 / 403 | `AppFilterViewSet` |
| `AddonInstance` not found | 404 | `get_object_or_404` |
| Addon CR not found in K8s | 400 | `DryccException` |
| `connectionSecretName` missing | 400 | `DryccException` |
| Secret not found | propagates as `KubeHTTPException` | `scheduler.secret.get` |

### Testing

Add a test in `api/tests/test_addon.py`:

- Mock the addon CR response with `status.connectionSecretName`.
- Mock the Secret response with base64-encoded data.
- Assert the endpoint returns `200 OK` and the decoded key-value data.
- Add a test for the missing-secret-name case asserting `400 Bad Request`.

## Risks and Decisions

- Field path: `status.connectionSecretName` is read from the CR root `status`.
- Response shape: raw key-value, no `connection` wrapper, per user request.
- Secret not found is not explicitly remapped to `404`; it will surface as the
  underlying `KubeHTTPException`. This matches the existing scheduler behavior.
