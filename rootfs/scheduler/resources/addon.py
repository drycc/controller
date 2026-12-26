from scheduler.resources import Resource
from scheduler.exceptions import KubeException, KubeHTTPException


class AddonClass(Resource):
    api_prefix = 'apis'
    api_version = 'addons.drycc.dev/v1'
    short_name = 'addonclasses'
    resource_name = 'addonclasses'
    plural_kind = 'AddonClasses'

    def get(self, name=None, ignore_exception=True, **kwargs):
        url = self._resource_url(None, 'addonclasses', name)
        message, args = self._resource_message('get', None, name)
        params = self.query_params(**kwargs) if kwargs else None
        response = self.http_get(url, params=params)
        self._raise_for_status(response, ignore_exception, message, *args)
        return response

    def delete(self, name, ignore_exception=False, **kwargs):
        url = self._resource_url(None, 'addonclasses', name)
        message, args = self._resource_message('delete', None, name)
        return self._delete_response(url, ignore_exception, message, *args)


class AddonResource(Resource):
    api_prefix = 'apis'
    api_version = 'addons.drycc.dev/v1'

    def get(self, namespace, name=None, ignore_exception=True, **kwargs):
        kind = kwargs.pop("kind", None)
        plural = kwargs.pop("plural", None)
        if not kind:
            raise KubeException("kind is required for AddonResource operations")
        if not plural:
            raise KubeException("plural is required for AddonResource operations")
        if name is not None:
            url = self.api("/namespaces/{}/{}/{}", namespace, plural, name)
            message = 'get {} {}'.format(kind, name)
        else:
            url = self.api("/namespaces/{}/{}", namespace, plural)
            message = 'get {}s'.format(kind)
        response = self.http_get(url, params=self.query_params(**kwargs))
        if not ignore_exception and self.unhealthy(response.status_code):
            raise KubeHTTPException(response, message)
        return response

    def create(self, namespace, name, ignore_exception=True, **kwargs):
        kind = kwargs.pop("kind", None)
        plural = kwargs.pop("plural", None)
        if not kind:
            raise KubeException("kind is required for AddonResource operations")
        if not plural:
            raise KubeException("plural is required for AddonResource operations")
        manifest = kwargs["manifest"]
        url = self.api("/namespaces/{}/{}", namespace, plural)
        response = self.http_post(url, json=manifest)
        if not ignore_exception and self.unhealthy(response.status_code):
            raise KubeHTTPException(
                response, 'create {} "{}" in Namespace "{}"',
                kind, name, namespace)
        return response

    def put(self, namespace, name, ignore_exception=True, **kwargs):
        kind = kwargs.pop("kind", None)
        plural = kwargs.pop("plural", None)
        if not kind:
            raise KubeException("kind is required for AddonResource operations")
        if not plural:
            raise KubeException("plural is required for AddonResource operations")
        manifest = kwargs["manifest"]
        url = self.api("/namespaces/{}/{}/{}", namespace, plural, name)
        response = self.http_put(url, json=manifest)
        if not ignore_exception and self.unhealthy(response.status_code):
            raise KubeHTTPException(
                response, 'update {} "{}" in Namespace "{}"', kind, name, namespace)
        return response

    def delete(self, namespace, name, ignore_exception=True, **kwargs):
        kind = kwargs.pop("kind", None)
        plural = kwargs.pop("plural", None)
        if not kind:
            raise KubeException("kind is required for AddonResource operations")
        if not plural:
            raise KubeException("plural is required for AddonResource operations")
        url = self.api("/namespaces/{}/{}/{}", namespace, plural, name)
        response = self.http_delete(url)
        if not ignore_exception and self.unhealthy(response.status_code):
            raise KubeHTTPException(
                response, 'delete {} "{}" in Namespace "{}"', kind, name, namespace)
        return response
