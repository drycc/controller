from scheduler.resources import Resource


class Node(Resource):
    short_name = 'no'

    def get(self, name=None, ignore_exception=False, **kwargs):
        """Fetch a single Node or a list."""
        url = self._resource_url(None, 'nodes', name)
        message, args = self._resource_message('get', None, name)
        return self._get_response(url, ignore_exception, message, *args, **kwargs)

    def delete(self, name, ignore_exception=False, **kwargs):
        """Delete a single Node."""
        url = self._resource_url(None, 'nodes', name)
        message, args = self._resource_message('delete', None, name)
        return self._delete_response(url, ignore_exception, message, *args)
