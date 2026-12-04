from scheduler.datautils import dict_merge
from scheduler.resources import Resource


class PersistentVolume(Resource):
    short_name = 'pv'

    def manifest(self, name, version=None, **kwargs):
        labels = {
            'heritage': 'drycc',
        }
        data = {
            "apiVersion": self.api_version,
            "kind": "PersistentVolume",
            "metadata": {
                "name": name,
                'labels': labels
            },
        }
        data = dict_merge(data, kwargs)
        if version:
            data["metadata"]["resourceVersion"] = version
        return data

    def get(self, name=None, ignore_exception=False, **kwargs):
        """Fetch a single persistentvolume or a list of persistentvolumes."""
        url = self._resource_url(None, 'persistentvolumes', name)
        message, args = self._resource_message('get', None, name)
        return self._get_response(url, ignore_exception, message, *args, **kwargs)

    def create(self, name, ignore_exception=False, **kwargs):
        """Create persistentvolume."""
        url = self._resource_url(None, 'persistentvolumes')
        data = self.manifest(name, **kwargs)
        response = self.http_post(url, json=data)
        self._raise_for_status(response, ignore_exception, 'create PersistentVolume "{}"', name)
        return response

    def patch(self, name, ignore_exception=False, **kwargs):
        url = self._resource_url(None, 'persistentvolumes', name)
        data = self.manifest(name, **kwargs)
        return self._merge_patch(
            url, data, ignore_exception, 'update persistentvolume "{}"', name)

    def delete(self, name, ignore_exception=False, **kwargs):
        """Delete persistentvolume."""
        url = self._resource_url(None, 'persistentvolumes', name)
        return self._delete_response(
            url, ignore_exception, 'delete persistentvolume ' + name)
