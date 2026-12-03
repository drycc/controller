"""Tests for the browser OIDC login flow."""
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

import jwt
import requests_mock
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.cache import cache
from django.test import override_settings
from jwt.algorithms import RSAAlgorithm
from social_core.exceptions import AuthSessionError

from api.apps_extra.social_core.backends import DryccOIDC
from api.models.base import Token
from api.tests import DryccTestCase
from api.views.auth import oauth_cache_manager


OIDC_ENDPOINT = 'https://passport.example.test/oauth'
AUTHORIZATION_URL = f'{OIDC_ENDPOINT}/authorize/'
ACCESS_TOKEN_URL = f'{OIDC_ENDPOINT}/token/'
USERINFO_URL = f'{OIDC_ENDPOINT}/userinfo/'
JWKS_URI = f'{OIDC_ENDPOINT}/jwks/'
DISCOVERY_URL = f'{OIDC_ENDPOINT}/.well-known/openid-configuration'
BROWSER_KEY = 'a' * 32
PASSPORT_USER = {
    'id': 42,
    'sub': '42',
    'preferred_username': 'alice',
    'username': 'alice',
    'email': 'alice@example.com',
    'name': 'Alice Liddell',
    'given_name': 'Alice',
    'family_name': 'Liddell',
    'first_name': 'Alice',
    'last_name': 'Liddell',
    'is_staff': False,
    'is_active': True,
    'is_superuser': False,
}


@override_settings(
    SOCIAL_AUTH_DRYCC_KEY='test-client-id',
    SOCIAL_AUTH_DRYCC_SECRET='test-client-secret',
    SOCIAL_AUTH_DRYCC_OIDC_ENDPOINT=OIDC_ENDPOINT,
)
class LoginViewTest(DryccTestCase):

    def setUp(self):
        super().setUp()
        cache.clear()
        DryccOIDC.get_openid_configuration.invalidate()
        DryccOIDC.get_jwks_keys_for_uri.invalidate()
        self.addCleanup(DryccOIDC.get_openid_configuration.invalidate)
        self.addCleanup(DryccOIDC.get_jwks_keys_for_uri.invalidate)
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def register_discovery(self, mocker):
        mocker.get(DISCOVERY_URL, json={
            'issuer': OIDC_ENDPOINT,
            'authorization_endpoint': AUTHORIZATION_URL,
            'token_endpoint': ACCESS_TOKEN_URL,
            'userinfo_endpoint': USERINFO_URL,
            'jwks_uri': JWKS_URI,
            'token_endpoint_auth_methods_supported': ['client_secret_post'],
        })

    def register_callback(self, mocker, nonce):
        public_jwk = json.loads(RSAAlgorithm.to_jwk(self.private_key.public_key()))
        public_jwk.update({'kid': 'test-key', 'use': 'sig', 'alg': 'RS256'})
        now = int(time.time())
        id_token = jwt.encode(
            {
                'sub': '42',
                'aud': 'test-client-id',
                'iss': OIDC_ENDPOINT,
                'iat': now,
                'exp': now + 300,
                'nonce': nonce,
            },
            self.private_key,
            algorithm='RS256',
            headers={'kid': 'test-key'},
        )
        mocker.get(JWKS_URI, json={'keys': [public_jwk]})
        mocker.post(ACCESS_TOKEN_URL, json={
            'access_token': 'token-abc',
            'refresh_token': 'refresh-abc',
            'token_type': 'Bearer',
            'expires_in': 3600,
            'scope': 'openid profile email',
            'id_token': id_token,
        })
        mocker.get(USERINFO_URL, json=PASSPORT_USER)

    def begin_login(self, mocker):
        self.register_discovery(mocker)
        response = self.client.get('/v2/login/drycc/', {'key': BROWSER_KEY})
        self.assertEqual(response.status_code, 302)
        location = urlsplit(response['Location'])
        self.assertEqual(location.scheme, 'https')
        self.assertEqual(location.netloc, 'passport.example.test')
        self.assertEqual(location.path, '/oauth/authorize/')
        query = parse_qs(location.query)
        self.assertEqual(cache.get(f'oidc_key_{BROWSER_KEY}'), query['state'][0])
        return query

    def test_login_redirects_with_s256_challenge_and_existing_state(self):
        with requests_mock.Mocker() as mocker:
            query = self.begin_login(mocker)

        self.assertEqual(query['client_id'], ['test-client-id'])
        self.assertEqual(query['redirect_uri'], ['http://testserver/v2/complete/drycc/'])
        self.assertEqual(query['response_type'], ['code'])
        self.assertEqual(query['scope'], ['openid profile email'])
        self.assertTrue(query['state'][0])
        self.assertTrue(query['nonce'][0])
        self.assertIn('code_challenge', query)
        self.assertTrue(query['code_challenge'][0])
        self.assertEqual(query['code_challenge_method'], ['S256'])
        self.assertNotIn('code_verifier', query)

    def test_callback_posts_matching_verifier_and_caches_controller_token(self):
        with requests_mock.Mocker() as mocker:
            begin_query = self.begin_login(mocker)
            state = begin_query['state'][0]
            self.register_callback(mocker, begin_query['nonce'][0])

            response = self.client.get(
                '/v2/complete/drycc/',
                {'state': state, 'code': 'test-authorization-code'},
            )

            self.assertEqual(response.status_code, 302)
            token_requests = [request for request in mocker.request_history
                              if request.method == 'POST']
            self.assertEqual(len(token_requests), 1)
            self.assertEqual(token_requests[0].url, ACCESS_TOKEN_URL)
            body = parse_qs(token_requests[0].text)
            self.assertEqual(body['grant_type'], ['authorization_code'])
            self.assertEqual(body['code'], ['test-authorization-code'])
            self.assertEqual(body['redirect_uri'], begin_query['redirect_uri'])
            self.assertIn('code_verifier', body)
            verifier = body['code_verifier'][0]
            self.assertTrue(verifier)
            expected_challenge = base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
            self.assertIn('code_challenge', begin_query)
            self.assertEqual(begin_query['code_challenge'], [expected_challenge])

            cached = oauth_cache_manager.get_token(BROWSER_KEY)
            self.assertEqual(cached['access_token'], 'token-abc')
            self.assertEqual(cached['refresh_token'], 'refresh-abc')
            token_response = self.client.get(
                f'/v2/auth/token/{BROWSER_KEY}/?alias=browser-pkce')

        self.assertEqual(token_response.status_code, 200, token_response.content)
        payload = json.loads(token_response.content.decode('utf8'))
        token = Token.objects.get(uuid=payload['uuid'])
        self.assertEqual(token.owner.username, 'alice')
        self.assertEqual(token.alias, 'browser-pkce')
        self.assertEqual(token.oauth, cached)
        self.assertEqual(self.client.session['_auth_user_id'], str(token.owner_id))

    def test_callback_with_lost_session_cannot_create_controller_token(self):
        with requests_mock.Mocker() as mocker:
            begin_query = self.begin_login(mocker)
            self.client.cookies.clear()

            with self.assertRaises(AuthSessionError) as raised:
                self.client.get(
                    '/v2/complete/drycc/',
                    {'state': begin_query['state'][0], 'code': 'test-authorization-code'},
                )

            self.assertEqual(raised.exception.code, 'session_context_missing')
            self.assertEqual(
                [request for request in mocker.request_history if request.method == 'POST'],
                [],
            )
            token_response = self.client.get(f'/v2/auth/token/{BROWSER_KEY}/')

        self.assertEqual(token_response.status_code, 404)
        self.assertFalse(Token.objects.exists())
        self.assertEqual(oauth_cache_manager.get_token(BROWSER_KEY), {})
        self.assertNotIn('_auth_user_id', self.client.session)
