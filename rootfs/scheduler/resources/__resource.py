import json
import logging

from scheduler.exceptions import KubeHTTPException


class ResourceRegistry(type):
    """
    A registry of all Resources subclassed
    """
    def __init__(cls, name, bases, nmspc):
        super().__init__(name, bases, nmspc)
        if not hasattr(cls, 'registry'):
            cls.registry = set()

        cls.registry.add(cls)
        cls.registry -= set(bases)  # Remove base classes

    # Meta methods, called on class objects:
    def __iter__(cls):
        return iter(cls.registry)


class Resource(metaclass=ResourceRegistry):
    """Base class for Kubernetes resources. Uses composition with KubeHTTPClient."""
    api_version = 'v1'
    api_prefix = 'api'
    short_name = None
    resource_name = None
    plural_kind = None

    def __init__(self, client):
        self.client = client

    @property
    def url(self):
        return self.client.url

    @property
    def metadata(self):
        return self.client.metadata

    def api(self, tmpl, *args):
        """Return a fully-qualified Kubernetes API URL from a string template with args."""
        return "/{}/{}".format(self.api_prefix, self.api_version) + tmpl.format(*args)

    def _resource_url(self, namespace, resource_name, name=None, api_version=None):
        """Build a collection or item URL for a namespaced or cluster resource."""
        if namespace is None:
            path = '/{}'.format(resource_name)
            args = []
        else:
            path = '/namespaces/{{}}/{}'.format(resource_name)
            args = [namespace]
        if name is not None:
            path += '/{}'
            args.append(name)
        return '/{}/{}'.format(
            self.api_prefix, api_version or self.api_version) + path.format(*args)

    def _resource_message(self, action, namespace, name):
        kind = getattr(self, 'kind', self.__class__.__name__)
        if name is None:
            message = '{} {}'.format(action, self.plural_kind or kind + 's')
            args = []
        else:
            message = '{} {} "{{}}"'.format(action, kind)
            args = [name]
        if namespace is not None:
            message += ' in Namespace "{}"'
            args.append(namespace)
        return message, args

    def _raise_for_status(self, response, ignore_exception, message, *args,
                          expected_status=None):
        if ignore_exception:
            return
        if expected_status is None:
            failed = self.unhealthy(response.status_code)
        else:
            failed = response.status_code != expected_status
        if failed:
            raise KubeHTTPException(response, message, *args)

    def _get_response(self, url, ignore_exception, message, *args, **kwargs):
        response = self.http_get(url, params=self.query_params(**kwargs))
        self._raise_for_status(response, ignore_exception, message, *args)
        return response

    def _merge_patch(self, url, manifest, ignore_exception, message, *args,
                     log_namespace=None):
        response = self.http_patch(
            url, json=manifest,
            headers={'Content-Type': 'application/merge-patch+json'})
        if log_namespace is not None and self.unhealthy(response.status_code):
            self.log(
                log_namespace, 'template: {}'.format(json.dumps(manifest, indent=4)),
                logging.DEBUG)
        self._raise_for_status(response, ignore_exception, message, *args)
        return response

    def _delete_response(self, url, ignore_exception, message, *args):
        response = self.http_delete(url)
        self._raise_for_status(response, ignore_exception, message, *args)
        return response

    def get(self, namespace, name=None, ignore_exception=False, **kwargs):
        """Fetch one namespaced resource or a list of resources."""
        url = self._resource_url(
            namespace, self.resource_name or self.__class__.__name__.lower() + 's', name)
        message, args = self._resource_message('get', namespace, name)
        return self._get_response(url, ignore_exception, message, *args, **kwargs)

    def delete(self, namespace, name, ignore_exception=False, **kwargs):
        """Delete one namespaced resource."""
        url = self._resource_url(
            namespace, self.resource_name or self.__class__.__name__.lower() + 's', name)
        message, args = self._resource_message('delete', namespace, name)
        return self._delete_response(url, ignore_exception, message, *args)

    def http_head(self, path, **kwargs):
        return self.client.http_head(path, **kwargs)

    def http_get(self, path, params=None, **kwargs):
        return self.client.http_get(path, params=params, **kwargs)

    def http_post(self, path, json=None, **kwargs):
        return self.client.http_post(path, json=json, **kwargs)

    def http_put(self, path, json=None, **kwargs):
        return self.client.http_put(path, json=json, **kwargs)

    def http_patch(self, path, json=None, **kwargs):
        return self.client.http_patch(path, json=json, **kwargs)

    def http_delete(self, path, **kwargs):
        return self.client.http_delete(path, **kwargs)

    def query_params(self, **kwargs):
        return self.client.query_params(**kwargs)

    def unhealthy(self, status_code):
        return self.client.unhealthy(status_code)

    def log(self, namespace, message, level=logging.INFO):
        return self.client.log(namespace, message, level)

    def version(self):
        return self.client.version()

    def parse_date(self, date):
        return self.client.parse_date(date)

    def __getattr__(self, name):
        """Delegate attribute access to the client for cross-resource access."""
        if name.startswith('__') and name.endswith('__'):
            raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")
        return getattr(self.client, name)
