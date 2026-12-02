from scheduler.datautils import dict_merge
from scheduler.resources import Resource


class NetworkPolicy(Resource):
    api_prefix = 'apis'
    api_version = 'networking.k8s.io/v1'
    resource_name = 'networkpolicies'
    plural_kind = 'NetworkPolicies'

    def manifest(self, namespace, name, **kwargs):
        data = {
            "apiVersion": self.api_version,
            "kind": "NetworkPolicy",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "labels": {
                    "heritage": "drycc"
                }
            }
        }
        data = dict_merge(data, kwargs)
        if "version" in kwargs:
            data["metadata"]["resourceVersion"] = kwargs.get("version")
        return data

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'networkpolicies')
        data = self.manifest(namespace, name, **kwargs)
        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception,
            'create NetworkPolicy "{}" in Namespace "{}"', name, namespace)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'networkpolicies', name)
        data = self.manifest(namespace, name, **kwargs)
        return self._merge_patch(
            url, data, ignore_exception,
            'patch NetworkPolicy "{}" in Namespace "{}"', name, namespace)
