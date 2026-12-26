from scheduler.resources import Resource


class Issuer(Resource):
    api_prefix = 'apis'
    api_version = 'cert-manager.io/v1'

    def get(self, namespace, name=None, ignore_exception=True, **kwargs):
        return super().get(namespace, name, ignore_exception, **kwargs)

    def manifest(self, namespace, name, **kwargs):
        data = {
            "apiVersion": "cert-manager.io/v1",
            "kind": "Issuer",
            "metadata": {
                "name": name,
                "namespace": namespace,
            },
            "spec": (
                {"selfSigned": {}}
                if kwargs.get("selfSigned") is not None
                else {
                    "acme": {
                        "email": "drycc@drycc.dev",
                        "privateKeySecretRef": {
                            "name": f"{name}-acme-private-key-secret"
                        },
                        "server": kwargs["server"],
                        "solvers": [{
                            "http01": {
                                "gatewayHTTPRoute": {
                                    "parentRefs": kwargs["parent_refs"]
                                }
                            }
                        }]
                    }
                }
            )
        }
        if "version" in kwargs:
            data["metadata"]["resourceVersion"] = kwargs.get("version")
        if kwargs.get("kwargs") and kwargs.get("key_secret"):
            data["spec"]["acme"]["externalAccountBinding"] = {
                "keyID": kwargs["key_id"],
                "keySecretRef": {
                    "key": "secret",
                    "name": f"{name}-acme-external-account-binding-secret"
                }
            }
        return data

    def create(self, namespace, name, ignore_exception=True, **kwargs):
        manifest = self.manifest(namespace, name, **kwargs)
        url = self._resource_url(namespace, 'issuers')
        response = self.http_post(url, json=manifest)
        self._raise_for_status(
            response, ignore_exception,
            'failed to create issuer "{}" in Namespace "{}"', name, namespace)
        return response

    def put(self, namespace, name, ignore_exception=True, **kwargs):
        manifest = self.manifest(namespace, name, **kwargs)
        url = self._resource_url(namespace, 'issuers', name)
        response = self.http_put(url, json=manifest)
        self._raise_for_status(
            response, ignore_exception,
            'failed to update issuer "{}" in Namespace "{}"', name, namespace)
        return response


class Certificate(Resource):
    api_version = 'cert-manager.io/v1'
    api_prefix = 'apis'

    @staticmethod
    def manifest(api_version, namespace, name, hosts, version=None):
        data = {
            "apiVersion": api_version,
            "kind": "Certificate",
            "metadata": {
                "name": name,
                "namespace": namespace
            },
            "spec": {
                "secretName": name,
                "issuerRef": {"name": namespace, "kind": "Issuer"},
                "dnsNames": hosts
            }
        }
        if version:
            data["metadata"]["resourceVersion"] = version
        return data

    def get(self, namespace, name=None, ignore_exception=True, **kwargs):
        return super().get(namespace, name, ignore_exception, **kwargs)

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        hosts = kwargs['hosts']
        url = self._resource_url(namespace, 'certificates')
        data = self.manifest(self.api_version, namespace, name, hosts)
        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'create certificate "{}" in Namespace "{}"',
            name, namespace, expected_status=201)
        return response

    def put(self, namespace, name, ignore_exception=False, **kwargs):
        hosts = kwargs['hosts']
        version = kwargs['version']
        url = self._resource_url(namespace, 'certificates', name)
        data = self.manifest(self.api_version, namespace, name, hosts, version)
        response = self.http_put(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'put certificate "{}" in Namespace "{}"',
            name, namespace)
        return response


class CertificateRequest(Resource):
    api_version = 'cert-manager.io/v1'
    api_prefix = 'apis'

    def get(self, namespace, name=None, ignore_exception=True, **kwargs):
        return super().get(namespace, name, ignore_exception, **kwargs)
