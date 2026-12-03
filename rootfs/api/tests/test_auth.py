"""Tests for browser authentication and Controller token creation."""
import json
from unittest import mock
from urllib.parse import parse_qs, urlparse

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, override_settings

from api.clients import PassportAPI
from api.models.base import Token
from api.tests import DryccTestCase
from api.views.auth import oauth_cache_manager

User = get_user_model()

OAUTH = {
    'access_token': 'browser-access-token',
    'expires_in': 3600,
    'token_type': 'Bearer',
    'scope': 'openid',
    'refresh_token': 'browser-refresh-token',
}


class AuthTest(DryccTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        super().setUp()
        self.user = User.objects.get(username='autotest')

    @mock.patch('requests.post')
    @mock.patch(
        'api.apps_extra.social_core.backends.DryccOIDC.get_key_and_secret',
        return_value=('client-id', 'client-secret'),
    )
    @mock.patch(
        'api.apps_extra.social_core.backends.DryccOIDC.access_token_url',
        return_value='https://passport.example.test/oauth/token/',
    )
    def test_login_always_uses_browser_flow(
            self, mock_token_url, mock_key_and_secret, mock_post):
        """Legacy credentials cannot bypass the browser redirect."""
        mock_post.return_value.status_code = 200
        mock_post.return_value.json.return_value = OAUTH
        bodies = (
            {},
            {
                'username': 'autotest',
                'password': 'legacy-secret',
                'grant_type': 'password',
            },
        )

        for body in bodies:
            with self.subTest(body=body):
                response = self.client.post('/v2/auth/login/', body, format='json')

                self.assertEqual(response.status_code, 302)
                mock_post.assert_not_called()
                location = urlparse(response['Location'])
                self.assertEqual(location.path, '/v2/login/drycc/')
                query = parse_qs(location.query)
                self.assertEqual(set(query), {'key'})
                self.assertEqual(len(query['key']), 1)
                self.assertRegex(query['key'][0], r'^[0-9a-f]{32}$')
                mock_post.reset_mock()

    def test_unknown_browser_key_is_pending(self):
        """An unknown browser key remains a pending 404 without creating a token."""
        response = self.client.get('/v2/auth/token/{}/'.format('0' * 32))

        self.assertEqual(response.status_code, 404)
        self.assertEqual(Token.objects.count(), 0)

    def test_cached_browser_key_creates_controller_token(self):
        """A cached OAuth bundle is exchanged for a Controller Token."""
        key = 'a' * 32
        state = 'b' * 32
        oauth_cache_manager.set_state(key, state)
        oauth_cache_manager.set_token(state, OAUTH)

        with mock.patch.object(oauth_cache_manager, 'get_user', return_value=self.user):
            response = self.client.get('/v2/auth/token/{}/?alias=browser'.format(key))

        self.assert_controller_token(response, 'browser')

    def test_direct_oauth_bundle_creates_controller_token(self):
        """The existing direct OAuth-bundle POST remains available."""
        with mock.patch.object(oauth_cache_manager, 'get_user', return_value=self.user):
            response = self.client.post(
                '/v2/auth/token/?alias=direct',
                data=json.dumps(OAUTH),
                content_type='application/json',
            )

        self.assert_controller_token(response, 'direct')

    def assert_controller_token(self, response, alias):
        self.assertEqual(response.status_code, 200)
        payload = json.loads(response.content.decode('utf8'))
        token = Token.objects.get(uuid=payload['uuid'])
        self.assertEqual(payload, {
            'uuid': str(token.uuid),
            'token': token.key,
            'username': self.user.username,
        })
        self.assertEqual(token.owner, self.user)
        self.assertEqual(token.alias, alias)
        self.assertEqual(token.oauth, OAUTH)


class PassportClientCredentialsTest(SimpleTestCase):

    @override_settings(
        DRYCC_PASSPORT_URL='https://passport.example.test',
        SOCIAL_AUTH_DRYCC_KEY='controller-client',
        SOCIAL_AUTH_DRYCC_SECRET='controller-secret',
        DRYCC_PASSPORT_SCOPES='passport:message',
    )
    def test_client_credentials_remains_available(self):
        """Controller service authentication still uses client-credentials."""
        with mock.patch('api.clients.cache.get', return_value=None), \
                mock.patch('api.clients.cache.set'), \
                mock.patch('requests.post') as mock_post:
            mock_post.return_value.json.return_value = {
                'access_token': 'service-access-token',
                'expires_in': 3600,
                'token_type': 'Bearer',
                'scope': 'passport:message',
            }
            headers = PassportAPI().headers

        mock_post.assert_called_once_with(
            'https://passport.example.test/oauth/token/',
            data={
                'grant_type': 'client_credentials',
                'client_id': 'controller-client',
                'client_secret': 'controller-secret',
                'scope': 'passport:message',
            },
            timeout=10,
        )
        self.assertEqual(headers['Authorization'], 'Bearer service-access-token')
        self.assertEqual(headers['Content-Type'], 'application/json')
