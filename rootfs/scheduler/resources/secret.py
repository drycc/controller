import base64
import json
from scheduler.resources import Resource
from scheduler.exceptions import KubeHTTPException, KubeException


class Secret(Resource):
    def get(self, namespace, name=None, ignore_exception=False, **kwargs):
        response = super().get(namespace, name, ignore_exception, **kwargs)

        # Return right away for lists and ignored error responses.
        if name is None or self.unhealthy(response.status_code):
            return response

        # Decode the base64 data.
        secrets = response.json()
        for key, value in secrets.get('data', {}).items():
            if value is None:
                secrets['data'][key] = ''
                continue

            value = base64.b64decode(value)
            value = value if isinstance(value, bytes) else bytes(str(value), 'UTF-8')
            secrets['data'][key] = value.decode(encoding='UTF-8')

        # Tell python-requests it actually hasn't consumed the data.
        response._content = bytes(json.dumps(secrets), 'UTF-8')
        return response

    def manifest(self, namespace, name, data, **kwargs):
        secret_type = kwargs.get('secret_type', 'Opaque')
        labels = kwargs.get('labels', {})
        secret_types = ['Opaque', 'kubernetes.io/dockerconfigjson']
        if secret_type not in secret_types:
            raise KubeException(
                '{} is not a supported secret type. Use one of: {}'.format(
                    secret_type, ', '.join(secret_types)
                )
            )

        manifest = {
            'kind': 'Secret',
            'apiVersion': self.api_version,
            'metadata': {
                'name': name,
                'namespace': namespace,
                'labels': {
                    'app': namespace,
                    'heritage': 'drycc'
                }
            },
            'type': secret_type,
            'data': {}
        }

        manifest['metadata']['labels'].update(labels)

        for key, value in data.items():
            if value is None:
                manifest['data'].update({key: ''})
                continue

            value = value if isinstance(value, bytes) else bytes(str(value), 'UTF-8')
            item = base64.b64encode(value).decode(encoding='UTF-8')
            manifest['data'].update({key: item})

        return manifest

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        data = kwargs.pop('data')
        manifest = self.manifest(namespace, name, data, **kwargs)
        url = self._resource_url(namespace, 'secrets')
        response = self.http_post(url, json=manifest)
        self._raise_for_status(
            response, ignore_exception,
            'failed to create Secret "{}" in Namespace "{}"', name, namespace)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        data = kwargs.pop('data')
        manifest = self.manifest(namespace, name, data, **kwargs)
        url = self._resource_url(namespace, 'secrets', name)
        return self._merge_patch(
            url, manifest, ignore_exception,
            'failed to update Secret "{}" in Namespace "{}"', name, namespace)

    def update(self, namespace, name, data, **kwargs):
        manifest = self.manifest(namespace, name, data, **kwargs)
        url = self.api("/namespaces/{}/secrets/{}", namespace, name)
        response = self.http_put(url, json=manifest)
        if self.unhealthy(response.status_code):
            raise KubeHTTPException(
                response,
                'failed to update Secret "{}" in Namespace "{}"',
                name, namespace
            )

        return response
