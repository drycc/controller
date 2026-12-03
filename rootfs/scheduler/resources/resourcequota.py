from scheduler.datautils import dict_merge
from scheduler.resources import Resource


class ResourceQuota(Resource):
    resource_name = 'resourcequotas'
    plural_kind = 'ResourceQuotas'

    def manifest(self, namespace, name, **kwargs):
        data = {
            'apiVersion': self.api_version,
            'kind': 'ResourceQuota',
            'metadata': {
                'name': name,
                'namespace': namespace,
                'labels': {'heritage': 'drycc'},
            },
        }
        return dict_merge(data, kwargs)

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        manifest = self.manifest(namespace, name, **kwargs)
        url = self._resource_url(namespace, 'resourcequotas')
        response = self.http_post(url, json=manifest)
        self._raise_for_status(
            response, ignore_exception,
            'create ResourceQuota "{}" in Namespace "{}"', name, namespace)
        return response
