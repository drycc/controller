import copy

from scheduler.resources import Resource


class Namespace(Resource):
    short_name = 'ns'

    def get(self, name=None, ignore_exception=False, **kwargs):
        """Fetch a single Namespace or a list."""
        url = self._resource_url(None, 'namespaces', name)
        message, args = self._resource_message('get', None, name)
        return self._get_response(url, ignore_exception, message, *args, **kwargs)

    def create(self, name, ignore_exception=False, **kwargs):
        # labels that represent the namespace
        labels = copy.deepcopy(kwargs.get('labels', {}))
        labels.update({'heritage': 'drycc'})

        url = self._resource_url(None, 'namespaces')
        data = {
            "kind": "Namespace",
            "apiVersion": self.api_version,
            "metadata": {
                "name": name,
                "labels": labels,
            }
        }

        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'create Namespace "{}"', name, expected_status=201)
        return response

    def patch(self, name, ignore_exception=False, **kwargs):
        manifest = kwargs.pop('manifest', {})
        url = self._resource_url(None, 'namespaces', name)
        return self._merge_patch(url, manifest, ignore_exception, 'patch Namespace "{}"', name)

    def delete(self, name, ignore_exception=False, **kwargs):
        url = self._resource_url(None, 'namespaces', name)
        message, args = self._resource_message('delete', None, name)
        return self._delete_response(url, ignore_exception, message, *args)
