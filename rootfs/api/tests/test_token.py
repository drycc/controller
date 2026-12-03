# -*- coding: utf-8 -*-
"""
Unit tests for the Drycc api app.

Run the tests with "./manage.py test api"
"""
from concurrent.futures import ThreadPoolExecutor
import threading
from unittest import mock

from django.contrib.auth import get_user_model
from django.db import connections
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
import requests_mock

from api.models.base import Token
from api.tests import adapter, DryccTransactionTestCase

User = get_user_model()

REFRESHED_OAUTH = {
    'access_token': 'refreshed-access-token',
    'expires_in': 3600,
    'token_type': 'Bearer',
    'scope': 'openid',
    'refresh_token': 'rotated-refresh-token',
}
THREAD_TIMEOUT = 10


class AlwaysReplicaReadRouter:
    def db_for_read(self, model, **hints):
        return 'replica'


@requests_mock.Mocker(real_http=True, adapter=adapter)
class TokenTest(DryccTransactionTestCase):
    """Tests setting and updating config values"""

    fixtures = ['tests.json']

    def test_token(self, *args, **kwargs):
        user = User.objects.get(username='autotest')
        key1 = self.get_or_create_token(user)
        url = '/v2/tokens'
        response = self.client.get(url, HTTP_AUTHORIZATION='token {}'.format(key1))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['count'], 1)
        token = Token.objects.create(
            owner=user,
            alias="workflow-cli",
            oauth={
                "access_token": "test",
                "expires_in": 3600 * 24 * 7,
                "token_type": "Bearer",
                "scope": "openid",
                "refresh_token": "test",
            },
        )
        uuid, key2 = token.pk, token.key
        response = self.client.get(url, HTTP_AUTHORIZATION='token {}'.format(key2))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['count'], 2)
        self.assertEqual(
            [item["alias"] for item in response.json()["results"]], ['', 'workflow-cli'])

        response = self.client.delete(
            '%s/%s' % (url, uuid), HTTP_AUTHORIZATION='Token {}'.format(key2))
        self.assertEqual(response.status_code, 204)

        response = self.client.get(url, HTTP_AUTHORIZATION='token {}'.format(key1))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['count'], 1)

        response = self.client.get(url, HTTP_AUTHORIZATION='token {}'.format(key2))
        self.assertEqual(response.status_code, 401)


class TokenRefreshTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        super().setUp()
        self.user = User.objects.get(username='autotest')

    def create_token(self, expires_in):
        return Token.objects.create(
            owner=self.user,
            oauth={
                'access_token': 'original-access-token',
                'expires_in': expires_in,
                'token_type': 'Bearer',
                'scope': 'openid',
                'refresh_token': 'original-refresh-token',
            },
        )

    def test_stale_instances_share_one_refresh_and_synchronize(self):
        token = self.create_token(expires_in=-1)
        first = Token.objects.get(pk=token.pk)
        second = Token.objects.get(pk=token.pk)

        with mock.patch(
                'api.apps_extra.social_core.backends.DryccOIDC.refresh_token',
                return_value=REFRESHED_OAUTH.copy()) as upstream:
            self.assertIsNone(first.refresh_token())
            self.assertIsNone(second.refresh_token())

        persisted = Token.objects.get(pk=token.pk)
        upstream.assert_called_once_with('original-refresh-token')
        self.assertEqual(persisted.oauth, REFRESHED_OAUTH)
        for instance in (first, second):
            self.assertEqual(instance.oauth, REFRESHED_OAUTH)
            self.assertEqual(instance.updated, persisted.updated)

    def test_concurrent_stale_instances_refresh_once(self):
        token = self.create_token(expires_in=-1)
        start = threading.Barrier(3)
        upstream_started = threading.Event()
        release_upstream = threading.Event()
        upstream_calls = []
        calls_lock = threading.Lock()

        def refresh(refresh_token):
            with calls_lock:
                upstream_calls.append(refresh_token)
                call_number = len(upstream_calls)
            if call_number == 1:
                upstream_started.set()
                if not release_upstream.wait(timeout=THREAD_TIMEOUT):
                    raise AssertionError('Timed out waiting to release the upstream refresh')
            return REFRESHED_OAUTH.copy()

        def worker():
            try:
                stale = Token.objects.get(pk=token.pk)
                start.wait(timeout=THREAD_TIMEOUT)
                stale.refresh_token()
                return stale.oauth, stale.updated
            finally:
                connections.close_all()

        with mock.patch(
                'api.apps_extra.social_core.backends.DryccOIDC.refresh_token',
                side_effect=refresh):
            with ThreadPoolExecutor(max_workers=2) as executor:
                futures = [executor.submit(worker) for _ in range(2)]
                start.wait(timeout=THREAD_TIMEOUT)
                try:
                    self.assertTrue(
                        upstream_started.wait(timeout=THREAD_TIMEOUT),
                        'No upstream refresh started',
                    )
                finally:
                    release_upstream.set()
                states = [future.result(timeout=THREAD_TIMEOUT) for future in futures]

        persisted = Token.objects.get(pk=token.pk)
        self.assertEqual(upstream_calls, ['original-refresh-token'])
        self.assertEqual(persisted.oauth, REFRESHED_OAUTH)
        for oauth, updated in states:
            self.assertEqual(oauth, REFRESHED_OAUTH)
            self.assertEqual(updated, persisted.updated)

    def test_nonexpired_locked_row_is_reused_and_synchronizes_caller(self):
        token = self.create_token(expires_in=3600)
        current = Token.objects.get(pk=token.pk)
        stale = Token.objects.get(pk=token.pk)
        stale.oauth.update({
            'access_token': 'stale-access-token',
            'expires_in': -1,
            'refresh_token': 'stale-refresh-token',
        })
        stale.updated = current.updated

        with mock.patch(
                'api.apps_extra.social_core.backends.DryccOIDC.refresh_token',
                return_value=REFRESHED_OAUTH.copy()) as upstream:
            self.assertIsNone(stale.refresh_token())

        persisted = Token.objects.get(pk=token.pk)
        upstream.assert_not_called()
        self.assertEqual(stale.oauth, current.oauth)
        self.assertEqual(stale.updated, persisted.updated)
        self.assertEqual(persisted.oauth, current.oauth)
        self.assertEqual(persisted.updated, current.updated)

    def test_upstream_exception_preserves_state_and_retry_succeeds(self):
        token = self.create_token(expires_in=-1)
        caller = Token.objects.get(pk=token.pk)
        original_oauth = caller.oauth.copy()
        original_updated = caller.updated

        with mock.patch(
                'api.apps_extra.social_core.backends.DryccOIDC.refresh_token',
                side_effect=[RuntimeError('upstream unavailable'), REFRESHED_OAUTH.copy()]
        ) as upstream:
            with self.assertRaisesRegex(RuntimeError, 'upstream unavailable'):
                caller.refresh_token()

            persisted = Token.objects.get(pk=token.pk)
            self.assertEqual(caller.oauth, original_oauth)
            self.assertEqual(caller.updated, original_updated)
            self.assertEqual(persisted.oauth, original_oauth)
            self.assertEqual(persisted.updated, original_updated)

            caller.refresh_token()

        persisted = Token.objects.get(pk=token.pk)
        self.assertEqual(upstream.call_args_list, [
            mock.call('original-refresh-token'),
            mock.call('original-refresh-token'),
        ])
        self.assertEqual(caller.oauth, REFRESHED_OAUTH)
        self.assertEqual(caller.updated, persisted.updated)
        self.assertEqual(persisted.oauth, REFRESHED_OAUTH)

    def test_refresh_locks_and_reads_default_under_replica_routing(self):
        token = self.create_token(expires_in=3600)
        caller = Token.objects.get(pk=token.pk)

        with override_settings(DATABASE_ROUTERS=[AlwaysReplicaReadRouter()]), \
                mock.patch.object(
                    Token.objects, 'using', wraps=Token.objects.using) as using, \
                mock.patch(
                    'api.apps_extra.social_core.backends.DryccOIDC.refresh_token',
                    return_value=REFRESHED_OAUTH.copy()) as upstream, \
                CaptureQueriesContext(connections['default']) as queries:
            caller.refresh_token()

        using.assert_called_once_with('default')
        upstream.assert_not_called()
        selects = [
            query['sql'] for query in queries.captured_queries
            if query['sql'].startswith('SELECT')
        ]
        self.assertEqual(len(selects), 1)
        self.assertIn('FOR UPDATE', selects[0])
