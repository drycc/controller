import json
from unittest import mock

import requests
from django.contrib.auth import get_user_model
from django.core.cache import cache
from rest_framework.test import APIRequestFactory
from rest_framework.exceptions import AuthenticationFailed

from api.authentication import DryccAuthentication
from api.tests import DryccTransactionTestCase

User = get_user_model()


class AuthenticationTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        super().setUp()
        self.factory = APIRequestFactory()
        self.auth = DryccAuthentication()
        self.user = User.objects.get(username='autotest')
        self.token_key = self.get_or_create_token(self.user)

    def test_authenticate_no_auth_header(self):
        """Test authentication without an authorization header"""
        request = self.factory.get('/')
        result = self.auth.authenticate(request)
        self.assertIsNone(result)

    def test_authenticate_invalid_header_format(self):
        """Test authentication with invalid header format"""
        # Unknown scheme
        request = self.factory.get('/', HTTP_AUTHORIZATION='unknown_scheme token')
        result = self.auth.authenticate(request)
        self.assertIsNone(result)

        # Single word header
        request = self.factory.get('/', HTTP_AUTHORIZATION='token')
        with self.assertRaises(AuthenticationFailed):
            self.auth.authenticate(request)

    @mock.patch('api.clients.ManagerAPI.get_user_status')
    @mock.patch('api.apps_extra.social_core.backends.OauthCacheManager.get_user')
    def test_authenticate_bearer_token_success(self, mock_get_user, mock_get_status):
        """Test authentication with a valid bearer token for an active user"""
        mock_get_user.return_value = self.user
        mock_get_status.return_value = (True, "User acts normally")

        request = self.factory.get('/', HTTP_AUTHORIZATION='bearer fake_bearer_token')
        user, token = self.auth.authenticate(request)

        self.assertEqual(user, self.user)
        self.assertEqual(token, 'fake_bearer_token')
        mock_get_user.assert_called_once_with('fake_bearer_token')
        mock_get_status.assert_called_once_with(self.user.id)

    @mock.patch('api.clients.ManagerAPI.get_user_status')
    @mock.patch('api.apps_extra.social_core.backends.OauthCacheManager.get_user')
    def test_authenticate_bearer_token_inactive(self, mock_get_user, mock_get_status):
        """Test authentication with a valid bearer token for an inactive user (from ManagerAPI)"""
        mock_get_user.return_value = self.user
        mock_get_status.return_value = (False, "User is inactive")

        request = self.factory.get('/', HTTP_AUTHORIZATION='bearer fake_bearer_token')
        with self.assertRaisesMessage(AuthenticationFailed, "User is inactive"):
            self.auth.authenticate(request)

    @mock.patch('api.clients.ManagerAPI.get_user_status')
    def test_authenticate_drycc_token_cache_miss_success(self, mock_get_status):
        """Test authentication with a valid drycc token, no cache hit"""
        mock_get_status.return_value = (True, "User acts normally")

        # Clear cache to force DB lookup
        cache.delete(self.token_key)

        request = self.factory.get('/', HTTP_AUTHORIZATION=f'token {self.token_key}')
        user, token = self.auth.authenticate(request)

        self.assertEqual(user, self.user)
        self.assertEqual(token, self.token_key)
        mock_get_status.assert_called_once_with(self.user.id)

    @mock.patch('api.clients.ManagerAPI.get_user_status')
    def test_authenticate_drycc_token_cache_hit(self, mock_get_status):
        """Test authentication with a valid drycc token, hitting the cache"""
        mock_get_status.return_value = (True, "User acts normally")

        # Set user in cache to simulate cache hit
        cache.set(self.token_key, self.user, timeout=300)

        request = self.factory.get('/', HTTP_AUTHORIZATION=f'token {self.token_key}')
        user, token = self.auth.authenticate(request)

        self.assertEqual(user, self.user)
        self.assertEqual(token, self.token_key)
        # Should still verify through ManagerAPI
        mock_get_status.assert_called_once_with(self.user.id)

    @mock.patch('api.clients.ManagerAPI.get_user_status')
    def test_authenticate_drycc_token_inactive(self, mock_get_status):
        """Test authentication with a valid drycc token, but user is inactive"""
        mock_get_status.return_value = (False, "Workspace inactive")

        request = self.factory.get('/', HTTP_AUTHORIZATION=f'token {self.token_key}')
        with self.assertRaisesMessage(AuthenticationFailed, "Workspace inactive"):
            self.auth.authenticate(request)

    def test_authenticate_invalid_drycc_token(self):
        """Test authentication with an invalid drycc token"""
        request = self.factory.get('/', HTTP_AUTHORIZATION='token invalid_token_abc123')
        with self.assertRaisesMessage(AuthenticationFailed, "Invalid token."):
            self.auth.authenticate(request)


@mock.patch('api.views.auth.oauth_cache_manager.drycc_oauth.get_key_and_secret',
            return_value=('client-id', 'client-secret'))
@mock.patch('api.views.auth.oauth_cache_manager.drycc_oauth.access_token_url',
            return_value='https://passport.example.com/oauth/token/')
@mock.patch('api.views.auth.requests.post')
class AuthLoginTest(DryccTransactionTestCase):

    def login(self):
        return self.client.post('/v2/auth/login/', {
            'username': 'autotest',
            'password': 'password',
        })

    def test_login_upstream_timeout(self, mock_post, mock_token_url, mock_credentials):
        mock_post.side_effect = requests.exceptions.Timeout('timed out')

        response = self.login()

        self.assertEqual(response.status_code, 503)
        mock_post.assert_called_once()

    def test_login_upstream_connection_error(self, mock_post, mock_token_url,
                                             mock_credentials):
        mock_post.side_effect = requests.exceptions.ConnectionError('connection refused')

        response = self.login()

        self.assertEqual(response.status_code, 503)

    def test_login_upstream_server_error(self, mock_post, mock_token_url, mock_credentials):
        mock_post.return_value.status_code = 502
        mock_post.return_value.text = 'Bad Gateway'
        mock_post.return_value.headers = {'Content-Type': 'text/html'}

        response = self.login()

        self.assertEqual(response.status_code, 503)

    def test_login_upstream_client_json_error(self, mock_post, mock_token_url,
                                              mock_credentials):
        mock_post.return_value.status_code = 401
        mock_post.return_value.headers = {'Content-Type': 'application/json'}
        mock_post.return_value.json.return_value = {'error': 'invalid_grant'}

        response = self.login()

        self.assertEqual(response.status_code, 401)
        self.assertEqual(json.loads(response.content), {'error': 'invalid_grant'})

    def test_login_upstream_client_non_json_error(self, mock_post, mock_token_url,
                                                  mock_credentials):
        mock_post.return_value.status_code = 401
        mock_post.return_value.text = 'Unauthorized'
        mock_post.return_value.headers = {'Content-Type': 'text/plain'}

        response = self.login()

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.content, b'Unauthorized')

    def test_login_success(self, mock_post, mock_token_url, mock_credentials):
        token = {'access_token': 'access-token', 'token_type': 'Bearer'}
        mock_post.return_value.status_code = 200
        mock_post.return_value.json.return_value = token

        response = self.login()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(mock_post.call_args.kwargs.get('timeout'), (5, 30))
        key = json.loads(response.content)['key']
        self.assertIsNotNone(key)


class AuthTokenTest(DryccTransactionTestCase):

    @mock.patch('api.views.auth.oauth_cache_manager.get_user')
    def test_token_rejects_malformed_json(self, mock_get_user):
        invalid_bodies = (
            b'',
            b'{',
            b'\xff',
            b'{}',
            b'[]',
            b'{"access_token": ["not-a-string"]}',
        )

        for body in invalid_bodies:
            with self.subTest(body=body):
                response = self.client.post(
                    '/v2/auth/token/', data=body, content_type='application/json')
                self.assertEqual(response.status_code, 400, response.content)
                payload = json.loads(response.content)
                self.assertEqual(payload['error']['code'], 'VALIDATION_ERROR')
        mock_get_user.assert_not_called()
