from scheduler.resources import Resource
from datetime import datetime
import uuid

DATETIME_FORMAT = '%Y-%m-%dT%H:%M:%SZ'


class Events(Resource):
    """Events resource."""
    api_prefix = 'apis'
    api_version = 'events.k8s.io/v1'
    short_name = 'ev'
    kind = 'Event'
    resource_name = 'events'

    def create(self, namespace, name, ignore_exception=False, **kwargs):
        message = kwargs['message']
        url = self._resource_url(namespace, 'events')
        data = {
            'kind': 'Event',
            'apiVersion': self.api_version,
            'metadata': {
                'creationTimestamp': datetime.now().strftime(DATETIME_FORMAT),
                'namespace': namespace,
                'name': name,
                'resourceVersion': kwargs.get('resourceVersion', ''),
                'uid': str(uuid.uuid4()),
            },
            'note': message,
            'type': kwargs.get('type', 'Normal'),
            'reason': kwargs.get('reason', ''),
            'regarding': kwargs.get('regarding', {})
        }

        response = self.http_post(url, json=data)
        self._raise_for_status(
            response, ignore_exception, 'create Event for Namespace "{}"', namespace,
            expected_status=201)
        return response
