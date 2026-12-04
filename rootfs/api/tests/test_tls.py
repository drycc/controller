from unittest import mock

import requests_mock

from django.core.cache import cache
from django.contrib.auth import get_user_model
from django.db import transaction

from api.exceptions import ServiceUnavailable
from api.models.app import App
from api.models.base import PTYPE_WEB
from api.models.domain import Domain
from api.models.tls import TLS
from api.tests import adapter, DryccTransactionTestCase
from scheduler import KubeException, KubeHTTPException

User = get_user_model()


@requests_mock.Mocker(real_http=True, adapter=adapter)
class TestTLS(DryccTransactionTestCase):
    """Tests setting and updating config values"""

    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)

    def tearDown(self):
        # make sure every test has a clean slate for k8s mocking
        cache.clear()

    def change_certs_auto(self, app_id, enabled):
        data = {'certs_auto_enabled': enabled}
        response = self.client.post(f'/v2/apps/{app_id}/tls', data)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data.get('certs_auto_enabled'), enabled, response.data)

    def test_k8s_upsert_does_not_create_after_get_failure(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        tls = app.tls_set.latest()
        operations = [
            ('issuer', tls.refresh_issuer_to_k8s),
            ('secret', tls._refresh_secret_to_k8s),
        ]
        for resource_name, refresh in operations:
            for status_code in (403, 500, None):
                with self.subTest(resource=resource_name, status_code=status_code):
                    if status_code is None:
                        error = KubeException('network failure')
                    else:
                        response = mock.Mock(status_code=status_code, reason='failure')
                        response.json.return_value = {}
                        error = KubeHTTPException(response, 'get resource')
                    with mock.patch.object(
                            TLS, 'scheduler', new_callable=mock.PropertyMock) as scheduler:
                        resource = getattr(scheduler.return_value, resource_name)
                        resource.get.side_effect = error
                        with self.assertRaises(ServiceUnavailable) as raised:
                            refresh()
                        self.assertIs(raised.exception.__cause__, error)
                        resource.create.assert_not_called()

    def test_certificate_upsert_does_not_create_after_get_failure(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        Domain.objects.create(app=app, domain='tls.example.com', ptype=PTYPE_WEB)
        tls = app.tls_set.latest()
        tls.certs_auto_enabled = True
        for status_code in (403, 500, None):
            with self.subTest(status_code=status_code):
                if status_code is None:
                    error = KubeException('network failure')
                else:
                    response = mock.Mock(status_code=status_code, reason='failure')
                    response.json.return_value = {}
                    error = KubeHTTPException(response, 'get certificate')
                with mock.patch.object(
                        TLS, 'scheduler', new_callable=mock.PropertyMock) as scheduler:
                    certificate = scheduler.return_value.certificate
                    if status_code is None:
                        certificate.get.side_effect = error
                    else:
                        certificate.get.return_value = error.response
                    with self.assertRaises(KubeException) as raised:
                        tls.refresh_certificate_to_k8s()
                    if status_code is None:
                        self.assertIs(raised.exception, error)
                    else:
                        self.assertIs(raised.exception.response, error.response)
                    certificate.create.assert_not_called()
                    certificate.put.assert_not_called()

    def test_certificate_upsert_updates_or_creates_only_for_expected_status(
            self, mock_requests):
        app = App.objects.get(id=self.create_app())
        Domain.objects.create(app=app, domain='tls.example.com', ptype=PTYPE_WEB)
        tls = app.tls_set.latest()
        tls.certs_auto_enabled = True
        for status_code in (200, 404):
            with self.subTest(status_code=status_code):
                response = mock.Mock(status_code=status_code, reason='response')
                response.json.return_value = {'metadata': {'resourceVersion': '7'}}
                with mock.patch.object(
                        TLS, 'scheduler', new_callable=mock.PropertyMock) as scheduler:
                    certificate = scheduler.return_value.certificate
                    certificate.get.return_value = response
                    tls.refresh_certificate_to_k8s()
                    if status_code == 200:
                        certificate.put.assert_called_once_with(
                            app.id, f'{app.id}-auto-tls', hosts=['tls.example.com'],
                            version='7')
                        certificate.create.assert_not_called()
                    else:
                        certificate.create.assert_called_once_with(
                            app.id, f'{app.id}-auto-tls', hosts=['tls.example.com'])
                        certificate.put.assert_not_called()

    def test_k8s_upsert_creates_after_not_found(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        tls = app.tls_set.latest()
        operations = [
            ('issuer', tls.refresh_issuer_to_k8s),
            ('secret', tls._refresh_secret_to_k8s),
        ]
        for resource_name, refresh in operations:
            with self.subTest(resource=resource_name):
                response = mock.Mock(status_code=404, reason='Not Found')
                response.json.return_value = {}
                with mock.patch.object(
                        TLS, 'scheduler', new_callable=mock.PropertyMock) as scheduler:
                    resource = getattr(scheduler.return_value, resource_name)
                    resource.get.side_effect = KubeHTTPException(response, 'get resource')
                    refresh()
                    resource.create.assert_called_once()

    def test_tls_enforced(self, mock_requests):
        """
        Test that tls redirection can be enforced
        """
        app_id = self.create_app()
        app = App.objects.get(id=app_id)

        data = {'https_enforced': True}
        response = self.client.post(
            f'/v2/apps/{app_id}/tls',
            data)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertTrue(response.data.get('https_enforced'), response.data)
        self.assertTrue(app.tls_set.latest().https_enforced)

        data = {'https_enforced': False}
        response = self.client.post(
            f'/v2/apps/{app_id}/tls',
            data)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertFalse(app.tls_set.latest().https_enforced)

        # when the same data is sent again, a 409 is returned
        conflict_response = self.client.post(
            f'/v2/apps/{app_id}/tls',
            data)
        self.assertEqual(conflict_response.status_code, 409, conflict_response.data)
        self.assertFalse(app.tls_set.latest().https_enforced)
        # also ensure that the previous tls UUID matches the latest,
        # confirming this conflicting TLS object was deleted
        self.assertEqual(response.data['uuid'], str(app.tls_set.latest().uuid))

        # sending bad data returns a 400
        data['https_enforced'] = "test"
        response = self.client.post(
            f'/v2/apps/{app_id}/tls',
            data)
        self.assertEqual(response.status_code, 400, response.data)

    def test_failed_tls_update_restores_values_for_retry(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        url = f'/v2/apps/{app_id}/tls'

        with mock.patch.object(
                App, 'refresh_networking',
                side_effect=ServiceUnavailable('network refresh unavailable')) as refresh:
            response = self.client.post(url, {'https_enforced': True})

        self.assertEqual(response.status_code, 503, response.data)
        self.assertIsNone(app.tls_set.latest().https_enforced)
        refresh.assert_called_once()

        response = self.client.post(url, {'https_enforced': True})

        self.assertEqual(response.status_code, 201, response.data)
        self.assertTrue(app.tls_set.latest().https_enforced)

    def test_tls_rollback_does_not_change_certificate(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        Domain.objects.create(
            app=app, domain='test-domain.example.com', ptype=PTYPE_WEB)
        self.change_certs_auto(app_id, True)

        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                response = self.client.post(
                    f'/v2/apps/{app_id}/tls', {'certs_auto_enabled': False})
                self.assertEqual(response.status_code, 201, response.data)
                raise RuntimeError('force rollback')

        certificate = app.scheduler.certificate.get(app_id, f'{app_id}-auto-tls')
        self.assertEqual(certificate.status_code, 200)
        self.assertEqual(
            certificate.json()['spec']['dnsNames'], ['test-domain.example.com'])
        self.assertTrue(app.tls_set.latest().certs_auto_enabled)

    def test_tls_events(self, mock_requests):
        app_id = self.create_app()

        response = self.client.post(
            '/v2/apps/{}/domains'.format(app_id),
            {'domain': 'test-domain.example.com', 'ptype': PTYPE_WEB}
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.change_certs_auto(app_id, True)
        tls = TLS.objects.get(app__id=app_id)
        tls.refresh_certificate_to_k8s()
        response = self.client.get('/v2/apps/{}/tls'.format(app_id))
        self.assertEqual(len(response.json()["events"]), 3)

    def test_tls_created_on_app_create(self, mock_requests):
        """
        Ensure that a TLS object is created for an App with default values.

        See https://github.com/drycc/controller/issues/1042
        """
        app_id = self.create_app()
        response = self.client.get('/v2/apps/{}/tls'.format(app_id))
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data['https_enforced'], None)
