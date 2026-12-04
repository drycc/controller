
from unittest import mock

from django.db import Error
from django.test import override_settings

from api.tests import DryccTestCase
from api.views.health import LivenessCheckView, ReadinessCheckView


class HealthCheckTest(DryccTestCase):

    def test_healthchecks_disable_throttling(self):
        for view in (ReadinessCheckView, LivenessCheckView):
            with self.subTest(view=view.__name__):
                self.assertEqual(view.__dict__.get('throttle_classes'), [])

    def test_healthcheck_liveness(self):
        # GET and HEAD (no auth required)
        response = self.client.get('/healthz')
        self.assertContains(response, "OK", status_code=200)

        response = self.client.head('/healthz')
        self.assertEqual(response.status_code, 200)

    def test_healthcheck_liveness_invalid(self):
        for method in ('put', 'post', 'patch', 'delete'):
            response = getattr(self.client, method)('/healthz')
            # method not allowed
            self.assertEqual(response.status_code, 405)

    def test_healthcheck_readiness(self):
        # GET and HEAD (no auth required)
        response = self.client.get('/readiness')
        self.assertContains(response, "OK", status_code=200)

        response = self.client.head('/readiness')
        self.assertEqual(response.status_code, 200)

    @override_settings(DEBUG_PROPAGATE_EXCEPTIONS=False)
    def test_healthcheck_readiness_database_unavailable(self):
        self.client.raise_request_exception = False
        with mock.patch('api.views.health.connection.cursor',
                        side_effect=Error('database unavailable')):
            response = self.client.get('/readiness')
        self.assertEqual(response.status_code, 503)

    def test_healthcheck_readiness_invalid(self):
        for method in ('put', 'post', 'patch', 'delete'):
            response = getattr(self.client, method)('/readiness')
            # method not allowed
            self.assertEqual(response.status_code, 405)
