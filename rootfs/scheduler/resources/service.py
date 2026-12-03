from scheduler.exceptions import KubeHTTPException
from scheduler.resources import Resource


class Service(Resource):
    short_name = 'svc'

    def manifest(self, namespace, name, **kwargs):
        data = {
            'kind': 'Service',
            'apiVersion': self.api_version,
            'metadata': {
                'name': name,
                'labels': {
                    'app': namespace,
                    'heritage': 'drycc'
                },
                'annotations': {}
            },
            'spec': {
                'type': kwargs.get("type", "ClusterIP"),
                'ports': kwargs.get("ports"),
                'selector': {
                    'app': namespace,
                    'heritage': 'drycc'
                }
            }
        }
        if "version" in kwargs:
            data["metadata"]["resourceVersion"] = kwargs.get("version")
        if "ptype" in kwargs:
            data["spec"]["selector"]['type'] = kwargs.get("ptype")
        return data

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        data = self.manifest(namespace, name, **kwargs)
        url = self._resource_url(namespace, 'services')
        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'create Service "{}" in Namespace "{}"',
            name, namespace)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'services', name)
        if 'data' in kwargs:
            data = kwargs['data']
        else:
            data = self.manifest(namespace, name, **kwargs)
        return self._merge_patch(
            url, data, ignore_exception, 'patch Service "{}" in Namespace "{}"',
            name, namespace)

    def update(self, namespace, name, **kwargs):
        data = kwargs.get('data')
        url = self.api("/namespaces/{}/services/{}", namespace, name)
        response = self.http_put(url, json=data)
        if self.unhealthy(response.status_code):
            raise KubeHTTPException(
                response,
                'update Service "{}" in Namespace "{}"', namespace, name
            )

        return response
