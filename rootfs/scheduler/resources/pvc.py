from scheduler.datautils import dict_merge
from scheduler.resources import Resource


class PersistentVolumeClaim(Resource):
    short_name = 'pvc'

    def manifest(self, namespace, name, version=None, **kwargs):
        labels = {
            'heritage': 'drycc',
        }
        data = {
            "apiVersion": self.api_version,
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": name,
                "namespace": namespace,
                'labels': labels
            }
        }
        data = dict_merge(data, kwargs)
        if version:
            data["metadata"]["resourceVersion"] = version
        return data

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        """Create persistentvolumeclaim."""
        url = self._resource_url(namespace, 'persistentvolumeclaims')
        data = self.manifest(namespace, name, **kwargs)
        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'create persistentvolumeclaim "{}"', name)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'persistentvolumeclaims', name)
        data = self.manifest(namespace, name, **kwargs)
        return self._merge_patch(
            url, data, ignore_exception, 'update persistentvolumeclaims "{}"', name,
            log_namespace=namespace)
