"""Tests for the Drycc OIDC backend request contracts."""
import json
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import override_settings
from requests import Response

from api.apps_extra.social_core.backends import DryccOIDC
from api.models.base import Token
from api.tests import DryccTestCase


OIDC_ENDPOINT = 'https://passport.example.test/oauth'
ACCESS_TOKEN_URL = f'{OIDC_ENDPOINT}/token/'
DISCOVERY_URL = f'{OIDC_ENDPOINT}/.well-known/openid-configuration'
REFRESHED_OAUTH = {
    'access_token': 'refreshed-access-token',
    'expires_in': 3600,
    'token_type': 'Bearer',
    'scope': 'openid',
    'refresh_token': 'rotated-refresh-token',
}


def json_response(payload):
    response = Response()
    response.status_code = 200
    response.headers['Content-Type'] = 'application/json'
    response._content = json.dumps(payload).encode('utf-8')
    return response


@override_settings(
    SOCIAL_AUTH_DRYCC_KEY='test-client-id',
    SOCIAL_AUTH_DRYCC_SECRET='test-client-secret',
    SOCIAL_AUTH_DRYCC_OIDC_ENDPOINT=OIDC_ENDPOINT,
)
class DryccOIDCRefreshTest(DryccTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        super().setUp()
        DryccOIDC.get_openid_configuration.invalidate()
        self.addCleanup(DryccOIDC.get_openid_configuration.invalidate)

    def create_expired_token(self):
        return Token.objects.create(
            owner=get_user_model().objects.get(username='autotest'),
            oauth={
                'access_token': 'original-access-token',
                'expires_in': -1,
                'token_type': 'Bearer',
                'scope': 'openid',
                'refresh_token': 'original-refresh-token',
            },
        )

    def mock_oidc_requests(self):
        return mock.patch('requests.request', side_effect=[
            json_response({
                'issuer': OIDC_ENDPOINT,
                'authorization_endpoint': f'{OIDC_ENDPOINT}/authorize/',
                'token_endpoint': ACCESS_TOKEN_URL,
                'userinfo_endpoint': f'{OIDC_ENDPOINT}/userinfo/',
                'jwks_uri': f'{OIDC_ENDPOINT}/jwks/',
                'token_endpoint_auth_methods_supported': ['client_secret_post'],
            }),
            json_response(REFRESHED_OAUTH),
        ])

    def test_refresh_token_uses_client_secret_post_and_writes_response(self):
        token = self.create_expired_token()

        with self.mock_oidc_requests() as requests:
            self.assertIsNone(token.refresh_token())

        self.assertEqual(len(requests.call_args_list), 2)
        refresh = requests.call_args_list[1]
        self.assertEqual(refresh.args, ('POST', ACCESS_TOKEN_URL))
        self.assertEqual(refresh.kwargs['data'], {
            'grant_type': 'refresh_token',
            'client_id': 'test-client-id',
            'client_secret': 'test-client-secret',
            'refresh_token': 'original-refresh-token',
        })
        self.assertIsNone(refresh.kwargs['json'])
        self.assertIsNone(refresh.kwargs['params'])
        self.assertIsNone(refresh.kwargs['auth'])
        self.assertEqual(token.oauth, REFRESHED_OAUTH)
        self.assertEqual(Token.objects.get(pk=token.pk).oauth, REFRESHED_OAUTH)

    def test_oidc_discovery_and_refresh_use_thirty_second_timeout(self):
        with self.mock_oidc_requests() as requests:
            response = DryccOIDC().refresh_token('original-refresh-token')

        self.assertEqual(response, REFRESHED_OAUTH)
        self.assertEqual(
            [call.args for call in requests.call_args_list],
            [('GET', DISCOVERY_URL), ('POST', ACCESS_TOKEN_URL)],
        )
        self.assertEqual(
            [call.kwargs['timeout'] for call in requests.call_args_list],
            [30, 30],
        )
