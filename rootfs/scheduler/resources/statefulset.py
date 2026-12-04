from scheduler.resources import Resource


class Statefulset(Resource):
    api_prefix = 'apis'
    api_version = 'apps/v1'

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        manifest = kwargs['manifest']
        url = self._resource_url(namespace, 'statefulsets', name)
        return self._merge_patch(
            url, manifest, ignore_exception, 'patch Statefulset "{}"', name,
            log_namespace=namespace)
