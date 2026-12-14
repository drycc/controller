import json
from unittest import mock

import requests_mock
from django.contrib.auth import get_user_model
from django.core.cache import cache
from rest_framework.test import APIRequestFactory
from rest_framework.exceptions import AuthenticationFailed

from api.authentication import DryccAuthentication
from api.clients import ManagerAPI
from api.exceptions import ServiceUnavailable
from api.models.base import Token
from api.tests import DryccTransactionTestCase

User = get_user_model()

REFRESHED_OAUTH = {
    'access_token': 'A1',
    'expires_in': 7200,
    'token_type': 'Bearer',
    'scope': 'openid',
    'refresh_token': 'R1',
}


class AuthenticationTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        super().setUp()
        self.factory = APIRequestFactory()
        self.auth = DryccAuthentication()
        self.user = User.objects.get(username='autotest')
        self.token_key = self.get_or_create_token(self.user)

    def set_token_oauth(self, expires_in):
        Token.objects.filter(key=self.token_key).update(oauth={
            'access_token': 'A0',
            'expires_in': expires_in,
            'token_type': 'Bearer',
            'scope': 'openid',
            'refresh_token': 'R0',
        })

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

    def test_authenticate_surfaces_manager_hard_failure_as_service_unavailable(self):
        """Manager 4xx or malformed status responses fail closed during authentication."""
        user_status_url = (
            'https://manager.example.test/v1/clusters/c1/'
            f'users/{self.user.id}/status/')
        cases = [
            ('manager 401', dict(status_code=401, json={})),
            ('malformed 200', dict(status_code=200, text='not-json{')),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                request = self.factory.get(
                    '/', HTTP_AUTHORIZATION=f'token {self.token_key}')
                with (
                    self.settings(
                        WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1'),
                    mock.patch(
                        'api.clients.PassportAPI.headers',
                        new_callable=mock.PropertyMock, return_value={}),
                    mock.patch('api.clients.cache.get', return_value=None),
                    mock.patch('api.clients.cache.set'),
                    mock.patch.object(
                        DryccAuthentication, 'manager_api', ManagerAPI()),
                    requests_mock.Mocker() as mock_requests,
                ):
                    mock_requests.get(user_status_url, **kwargs)
                    with self.assertRaises(ServiceUnavailable):
                        self.auth.authenticate(request)

    def test_expired_token_uses_refreshed_access_token_for_userinfo(self):
        self.set_token_oauth(expires_in=-1)

        def refresh(token):
            token.oauth = REFRESHED_OAUTH.copy()

        with mock.patch.object(
                Token, 'refresh_token', autospec=True, side_effect=refresh), \
                mock.patch(
                    'api.apps_extra.social_core.backends.OauthCacheManager.get_user',
                    return_value=self.user) as mock_get_user, \
                mock.patch('api.authentication.cache.set'):
            user, key = self.auth.authenticate_credentials(self.token_key)

        self.assertEqual(user, self.user)
        self.assertEqual(key, self.token_key)
        mock_get_user.assert_called_once_with('A1')

    def test_expired_token_refreshes_before_cache_write(self):
        self.set_token_oauth(expires_in=-1)
        events = []

        def refresh(token):
            events.append('refresh')
            token.oauth = REFRESHED_OAUTH.copy()

        def set_cache(key, value, timeout):
            events.append('cache')

        with mock.patch.object(
                Token, 'refresh_token', autospec=True, side_effect=refresh), \
                mock.patch(
                    'api.apps_extra.social_core.backends.OauthCacheManager.get_user',
                    return_value=self.user), \
                mock.patch('api.authentication.cache.set', side_effect=set_cache):
            self.auth.authenticate_credentials(self.token_key)

        self.assertEqual(events, ['refresh', 'cache'])

    def test_expired_token_cache_uses_refreshed_expiry(self):
        self.set_token_oauth(expires_in=-1)

        def refresh(token):
            token.oauth = REFRESHED_OAUTH.copy()

        with mock.patch.object(
                Token, 'refresh_token', autospec=True, side_effect=refresh), \
                mock.patch(
                    'api.apps_extra.social_core.backends.OauthCacheManager.get_user',
                    return_value=self.user), \
                mock.patch('api.authentication.cache.set') as mock_cache_set:
            self.auth.authenticate_credentials(self.token_key)

        mock_cache_set.assert_called_once_with(
            self.token_key, self.user, timeout=7200)

    def test_nonexpired_token_does_not_refresh(self):
        self.set_token_oauth(expires_in=3600)

        with mock.patch.object(Token, 'refresh_token', autospec=True) as mock_refresh, \
                mock.patch(
                    'api.apps_extra.social_core.backends.OauthCacheManager.get_user'
                ) as mock_get_user, \
                mock.patch('api.authentication.cache.set') as mock_cache_set:
            user, key = self.auth.authenticate_credentials(self.token_key)

        self.assertEqual(user, self.user)
        self.assertEqual(key, self.token_key)
        mock_refresh.assert_not_called()
        mock_get_user.assert_not_called()
        mock_cache_set.assert_not_called()

    def test_failed_refresh_does_not_cache_user(self):
        self.set_token_oauth(expires_in=-1)

        with mock.patch.object(
                Token, 'refresh_token', autospec=True,
                side_effect=AuthenticationFailed('Refresh failed')), \
                mock.patch(
                    'api.apps_extra.social_core.backends.OauthCacheManager.get_user',
                    return_value=self.user) as mock_get_user, \
                mock.patch('api.authentication.cache.set') as mock_cache_set:
            user, key = self.auth.authenticate_credentials(self.token_key)

        self.assertIsNone(user)
        self.assertIsNone(key)
        mock_cache_set.assert_not_called()
        mock_get_user.assert_not_called()

    def test_authenticate_invalid_drycc_token(self):
        """Test authentication with an invalid drycc token"""
        request = self.factory.get('/', HTTP_AUTHORIZATION='token invalid_token_abc123')
        with self.assertRaisesMessage(AuthenticationFailed, "Invalid token."):
            self.auth.authenticate(request)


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
