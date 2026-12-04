from scheduler.resources import Resource


class Gateway(Resource):
    api_prefix = 'apis'
    api_version = 'gateway.networking.k8s.io/v1'

    def manifest(self, namespace, name, **kwargs):
        data = {
            "apiVersion": self.api_version,
            "kind": "Gateway",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "annotations": kwargs.get("annotations", {}),
            },
            "spec": {
                "gatewayClassName": kwargs.get("gateway_class", "default"),
                "listeners": kwargs.get("listeners")
            }
        }
        if "allowed_listeners" in kwargs:
            data["spec"]["allowedListeners"] = kwargs.get("allowed_listeners")
        if "version" in kwargs:
            data["metadata"]["resourceVersion"] = kwargs.get("version")
        return data

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'gateways')
        data = self.manifest(namespace, name, **kwargs)
        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'create Gateway "{}" in Namespace "{}"',
            name, namespace)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'gateways', name)
        data = self.manifest(namespace, name, **kwargs)
        response = self.http_patch(
            url, json=data, headers={"Content-Type": "application/merge-patch+json"})
        if response.status_code == 409:
            return response
        self._raise_for_status(
            response, ignore_exception, 'patch Gateway "{}" in Namespace "{}"',
            name, namespace)
        return response

    def delete(self, namespace, name, ignore_exception=True, **kwargs):
        return super().delete(namespace, name, ignore_exception, **kwargs)


class ListenerSet(Resource):
    api_prefix = 'apis'
    api_version = 'gateway.networking.k8s.io/v1'
    kind = 'ListenerSet'

    def manifest(self, namespace, name, **kwargs):
        data = {
            "apiVersion": self.api_version,
            "kind": self.kind,
            "metadata": {
                "name": name,
                "namespace": namespace,
                "labels": kwargs.get("labels", {}),
                "annotations": kwargs.get("annotations", {}),
            },
            "spec": {
                "parentRef": kwargs["parent_ref"],
                "listeners": kwargs.get("listeners", [])
            }
        }
        if "version" in kwargs:
            data["metadata"]["resourceVersion"] = kwargs.get("version")
        return data

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'listenersets')
        data = self.manifest(namespace, name, **kwargs)
        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'create ListenerSet "{}" in Namespace "{}"',
            name, namespace)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        url = self._resource_url(namespace, 'listenersets', name)
        data = self.manifest(namespace, name, **kwargs)
        response = self.http_patch(
            url, json=data, headers={"Content-Type": "application/merge-patch+json"})
        if response.status_code == 409:
            return response
        self._raise_for_status(
            response, ignore_exception, 'patch ListenerSet "{}" in Namespace "{}"',
            name, namespace)
        return response

    def delete(self, namespace, name, ignore_exception=True, **kwargs):
        return super().delete(namespace, name, ignore_exception, **kwargs)


class Route(Resource):
    api_prefix = 'apis'
    api_version = 'gateway.networking.k8s.io/v1'

    def manifest(self, namespace, name, **kwargs):
        data = {
            "apiVersion": self.api_version,
            "kind": self.kind,
            "metadata": {
                "name": name,
                "namespace": namespace
            },
            "spec": {
                "parentRefs": kwargs["parent_refs"],
                "rules": kwargs["rules"]
            }
        }
        if "version" in kwargs:
            data["metadata"]["resourceVersion"] = kwargs.get("version")
        return data

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        resource_name = self.__class__.__name__.lower() + 's'
        url = self._resource_url(namespace, resource_name)
        data = self.manifest(namespace, name, **kwargs)
        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception,
            'create {} "{{}}" in Namespace "{{}}"'.format(self.kind), name, namespace)
        return response

    def patch(self, namespace, name, ignore_exception=False, **kwargs):
        resource_name = self.__class__.__name__.lower() + 's'
        url = self._resource_url(namespace, resource_name, name)
        data = self.manifest(namespace, name, **kwargs)
        return self._merge_patch(
            url, data, ignore_exception,
            'patch {} "{{}}" in Namespace "{{}}"'.format(self.kind), name, namespace)

    def delete(self, namespace, name, ignore_exception=True, **kwargs):
        return super().delete(namespace, name, ignore_exception, **kwargs)


class TCPRoute(Route):
    kind = "TCPRoute"
    api_version = 'gateway.networking.k8s.io/v1'


class UDPRoute(Route):
    kind = "UDPRoute"
    api_version = 'gateway.networking.k8s.io/v1'


class HTTPRoute(Route):
    api_prefix = 'apis'
    api_version = 'gateway.networking.k8s.io/v1'
    kind = 'HTTPRoute'


class GRPCRoute(Route):
    api_prefix = 'apis'
    api_version = 'gateway.networking.k8s.io/v1'
    kind = 'GRPCRoute'


class TLSRoute(Route):
    api_prefix = 'apis'
    api_version = 'gateway.networking.k8s.io/v1'
    kind = 'TLSRoute'
