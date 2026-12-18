from types import SimpleNamespace
from unittest import mock

from django.core.cache import cache
from django.contrib.auth import get_user_model

from api.models.app import App
from api.models.base import PTYPE_WEB
from api.models.domain import Domain
from api.models.tls import TLS
from api.models.workspace import Workspace
from api.tests import DryccTransactionTestCase
from scheduler import KubeHTTPException

User = get_user_model()


class FakeTLS(TLS):
    def __init__(self, fake, *args, **kwargs):
        self._fake = fake
        super().__init__(*args, **kwargs)

    @property
    def scheduler(self):
        return self._fake


def make_fake():
    response = mock.Mock(status_code=404, reason='Not Found')
    response.json.return_value = {}
    fake = SimpleNamespace(
        issuer=mock.Mock(), certificate=mock.Mock(), secret=mock.Mock())
    fake.issuer.get.side_effect = KubeHTTPException(response, 'get issuer')
    return fake


class TestTlsIssuerModes(DryccTransactionTestCase):
    """Per-app Issuer follows global.certificateIssuer."""

    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)

    def tearDown(self):
        cache.clear()

    def _app(self):
        app = App(id='tls-direct', workspace=Workspace.objects.create(id='w'))
        app.save()
        Domain.objects.create(app=app, domain='tls.example.com', ptype=PTYPE_WEB)
        return app

    def _refresh(self, tls):
        tls.refresh_issuer_to_k8s()

    def test_self_signed_issuer_replaces_acme_spec(self):
        app = self._app()
        tls = FakeTLS(make_fake(), app=app)
        with self.settings(DRYCC_CERTIFICATE_ISSUER='selfSigned'):
            self._refresh(tls)
        fake = tls._fake
        fake.issuer.create.assert_called_once()
        kwargs = fake.issuer.create.call_args.kwargs
        self.assertEqual(kwargs.get('selfSigned'), {})
        self.assertNotIn('server', kwargs)
        self.assertNotIn('parent_refs', kwargs)

    def test_acme_issuer_keeps_acme_spec_and_parent_refs(self):
        app = self._app()
        tls = FakeTLS(make_fake(), app=app)
        tls.issuer = dict(tls.issuer, key_id='kid', key_secret='sec')
        secret_response = mock.Mock(status_code=200)
        secret_response.json.return_value = {'metadata': {'resourceVersion': '7'}}
        tls._fake.secret.get.return_value = secret_response
        with self.settings(DRYCC_CERTIFICATE_ISSUER='acme'):
            self._refresh(tls)
        fake = tls._fake
        fake.issuer.create.assert_called_once()
        kwargs = fake.issuer.create.call_args.kwargs
        self.assertEqual(kwargs['server'], tls.issuer['server'])
        self.assertEqual(kwargs['key_id'], 'kid')
        self.assertEqual(kwargs['key_secret'], 'sec')
        self.assertIn('parent_refs', kwargs)
        self.assertNotIn('selfSigned', kwargs)

    def test_external_skips_issuer_and_certificate(self):
        app = self._app()
        tls = FakeTLS(make_fake(), app=app)
        with self.settings(DRYCC_CERTIFICATE_ISSUER='external'):
            self._refresh(tls)
            tls.refresh_certificate_to_k8s()
        fake = tls._fake
        fake.issuer.create.assert_not_called()
        fake.issuer.put.assert_not_called()
        fake.certificate.get.assert_not_called()
        fake.certificate.create.assert_not_called()
        fake.certificate.put.assert_not_called()

    def test_self_signed_certificate_is_created(self):
        app = self._app()
        tls = FakeTLS(make_fake(), app=app)
        tls.certs_auto_enabled = True
        response = mock.Mock(status_code=404, reason='not found')
        response.json.return_value = {'metadata': {'resourceVersion': '7'}}
        tls._fake.certificate.get.return_value = response
        with self.settings(DRYCC_CERTIFICATE_ISSUER='selfSigned'):
            tls.refresh_certificate_to_k8s()
        tls._fake.certificate.create.assert_called_once_with(
            app.id, f'{app.id}-auto-tls', hosts=['tls.example.com'])
