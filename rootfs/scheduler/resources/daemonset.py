from scheduler.resources import Resource


class Daemonset(Resource):
    api_prefix = 'apis'
    api_version = 'apps/v1'

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        manifest = kwargs['manifest']
        url = self._resource_url(namespace, 'daemonsets', name)
        return self._merge_patch(
            url, manifest, ignore_exception, 'patch Daemonset "{}"', name,
            log_namespace=namespace)
