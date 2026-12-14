from unittest import mock

import requests
import requests_mock
from django.conf import settings
from django.test import SimpleTestCase, override_settings
from requests_toolbelt import user_agent

from api import __version__ as drycc_version
from api.clients import ManagerAPI, PassportAPI
from api.exceptions import ServiceUnavailable


@override_settings(
    DRYCC_PASSPORT_URL='https://passport.example.test',
    SOCIAL_AUTH_DRYCC_KEY='controller-client',
    SOCIAL_AUTH_DRYCC_SECRET='controller-secret',
    DRYCC_PASSPORT_SCOPES='passport:message',
)
class PassportAPITest(SimpleTestCase):

    expected_headers = {
        'Authorization': 'Bearer service-access-token',
        'Content-Type': 'application/json',
        'User-Agent': user_agent('Drycc Controller', drycc_version),
    }

    @mock.patch('api.clients.cache.set')
    @mock.patch('api.clients.cache.get')
    @mock.patch('api.clients.requests.post')
    def test_headers_match_for_cached_and_new_tokens(
            self, post, cache_get, cache_set):
        cache_get.side_effect = ['service-access-token', None]
        post.return_value.json.return_value = {
            'access_token': 'service-access-token',
            'expires_in': 3600,
            'token_type': 'Bearer',
            'scope': 'passport:message',
        }

        with mock.patch.object(
                PassportAPI, 'get_scopes', return_value={'passport:message'}):
            cached_headers = PassportAPI().headers
            fetched_headers = PassportAPI().headers

        post.assert_called_once_with(
            'https://passport.example.test/oauth/token/',
            data={
                'grant_type': 'client_credentials',
                'client_id': 'controller-client',
                'client_secret': 'controller-secret',
                'scope': 'passport:message',
            },
            timeout=10,
        )
        post.return_value.raise_for_status.assert_called_once_with()
        cache_set.assert_called_once_with(
            PassportAPI.TOKEN_CACHE_KEY, 'service-access-token', timeout=3540)
        self.assertEqual(cached_headers, self.expected_headers)
        self.assertEqual(fetched_headers, self.expected_headers)
        self.assertEqual(cached_headers, fetched_headers)

    @mock.patch('api.clients.cache.get', return_value='service-access-token')
    @mock.patch('api.clients.requests.post')
    def test_send_message_posts_json_with_cached_token_headers(self, post, cache_get):
        post.return_value.status_code = 201

        with mock.patch.object(
                PassportAPI, 'get_scopes', return_value={'passport:message'}):
            result = PassportAPI().send_message(
                'autotest', {'title': 'Deployment complete', 'severity': 'success'})

        self.assertIsNone(result)
        post.assert_called_once_with(
            'https://passport.example.test/messages/',
            json={
                'title': 'Deployment complete',
                'severity': 'success',
                'username': 'autotest',
            },
            headers=self.expected_headers,
            timeout=10,
        )
        post.return_value.raise_for_status.assert_called_once_with()


class ManagerAPITest(SimpleTestCase):

    @override_settings(
        WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    @mock.patch(
        'api.clients.PassportAPI.headers',
        new_callable=mock.PropertyMock,
        return_value={},
    )
    @mock.patch('api.clients.cache.get', return_value=None)
    @mock.patch('api.clients.cache.set')
    def test_workspace_status_request_uses_workspace_slug(
            self, cache_set, cache_get, passport_headers):
        client = ManagerAPI()
        get_workspace_status = getattr(client, 'get_workspace_status', None)
        self.assertIsNotNone(get_workspace_status)

        with requests_mock.Mocker() as mock_requests:
            mock_requests.get(
                'https://manager.example.test/v1/clusters/c1/'
                'workspaces/myworkspace/status/',
                json={'is_active': False, 'message': 'Workspace inactive'},
            )
            result = get_workspace_status('myworkspace')

        self.assertEqual(result, (False, 'Workspace inactive'))
        self.assertEqual(len(mock_requests.request_history), 1)
        self.assertEqual(
            mock_requests.request_history[0].url,
            'https://manager.example.test/v1/clusters/c1/'
            'workspaces/myworkspace/status/',
        )

    @override_settings(WORKFLOW_MANAGER_URL='')
    @mock.patch(
        'api.clients.PassportAPI.headers',
        new_callable=mock.PropertyMock,
        return_value={},
    )
    @mock.patch('api.clients.cache.get', return_value=None)
    def test_workspace_status_empty_url_is_disabled(
            self, cache_get, passport_headers):
        client = ManagerAPI()

        self.assertFalse(client.enabled)
        self.assertEqual(client.get_workspace_status('myworkspace'), (True, None))
        passport_headers.assert_not_called()
        cache_get.assert_not_called()


STATUS_URL = 'https://manager.example.test/v1/clusters/c1/workspaces/ws1/status/'


class ManagerAPIStatusPolicyTest(SimpleTestCase):
    """get_status fails open only for transient errors and caches valid 200 responses."""

    @override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    @mock.patch(
        'api.clients.PassportAPI.headers',
        new_callable=mock.PropertyMock,
        return_value={},
    )
    @mock.patch('api.clients.cache.get', return_value=None)
    @mock.patch('api.clients.cache.set')
    def test_transient_failures_fail_open_without_caching(
            self, cache_set, cache_get, passport_headers):
        client = ManagerAPI()
        cases = [
            ('timeout', dict(exc=requests.exceptions.Timeout)),
            ('connection error', dict(exc=requests.exceptions.ConnectionError)),
            ('http 500', dict(status_code=500, json={'is_active': False})),
            ('http 503 html', dict(status_code=503, text='<html>oops</html>')),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with requests_mock.Mocker() as mock_requests:
                    mock_requests.get(STATUS_URL, **kwargs)
                    result = client.get_workspace_status('ws1')
                self.assertEqual(result, (True, None))
        cache_set.assert_not_called()

    @override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    @mock.patch(
        'api.clients.PassportAPI.headers',
        new_callable=mock.PropertyMock,
        return_value={},
    )
    @mock.patch('api.clients.cache.get', return_value=None)
    @mock.patch('api.clients.cache.set')
    def test_definitive_failures_raise_service_unavailable(
            self, cache_set, cache_get, passport_headers):
        client = ManagerAPI()
        cases = [
            ('http 401', dict(status_code=401, json={})),
            ('http 404', dict(status_code=404, json={'detail': 'not found'})),
            ('http 201', dict(status_code=201, json={'is_active': True})),
            ('invalid json', dict(status_code=200, text='not-json{')),
            ('json list', dict(status_code=200, json=[1, 2])),
            ('missing is_active', dict(status_code=200, json={})),
            ('non-bool is_active', dict(status_code=200, json={'is_active': 'false'})),
            ('non-str message', dict(
                status_code=200, json={'is_active': True, 'message': 42})),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with requests_mock.Mocker() as mock_requests:
                    mock_requests.get(STATUS_URL, **kwargs)
                    with self.assertRaises(ServiceUnavailable):
                        client.get_workspace_status('ws1')
        cache_set.assert_not_called()

    @override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    @mock.patch(
        'api.clients.PassportAPI.headers',
        new_callable=mock.PropertyMock,
        return_value={},
    )
    @mock.patch('api.clients.cache.get', return_value=None)
    @mock.patch('api.clients.cache.set')
    def test_valid_response_is_cached(self, cache_set, cache_get, passport_headers):
        client = ManagerAPI()
        with requests_mock.Mocker() as mock_requests:
            mock_requests.get(
                STATUS_URL, json={'is_active': False, 'message': 'Workspace inactive'})
            result = client.get_workspace_status('ws1')

        self.assertEqual(result, (False, 'Workspace inactive'))
        cache_set.assert_called_once_with(
            'workspace:status:ws1',
            {'is_active': False, 'message': 'Workspace inactive'},
            timeout=settings.DRYCC_CACHE_USER_TIME)

    @override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    @mock.patch(
        'api.clients.PassportAPI.headers',
        new_callable=mock.PropertyMock,
        return_value={},
    )
    @mock.patch(
        'api.clients.cache.get',
        return_value={'is_active': False, 'message': 'Workspace inactive'},
    )
    @mock.patch('api.clients.cache.set')
    def test_cache_hit_skips_http(self, cache_set, cache_get, passport_headers):
        client = ManagerAPI()
        with requests_mock.Mocker() as mock_requests:
            result = client.get_workspace_status('ws1')

        self.assertEqual(result, (False, 'Workspace inactive'))
        self.assertEqual(len(mock_requests.request_history), 0)
        cache_set.assert_not_called()

    @override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    @mock.patch(
        'api.clients.PassportAPI.headers',
        new_callable=mock.PropertyMock,
    )
    @mock.patch('api.clients.cache.get', return_value=None)
    @mock.patch('api.clients.cache.set')
    def test_status_check_uses_refreshed_passport_token_after_expiry(
            self, cache_set, cache_get, passport_headers):
        """Long-lived clients must not pin a Passport token captured at init."""
        passport_headers.side_effect = [
            {'Authorization': 'Bearer stale-token'},   # ManagerAPI() warmup
            {'Authorization': 'Bearer stale-token'},   # first call, token expired
            {'Authorization': 'Bearer fresh-token'},   # next call after refresh
        ]
        client = ManagerAPI()
        with requests_mock.Mocker() as mock_requests:
            mock_requests.get(
                STATUS_URL,
                [
                    {'status_code': 401, 'json': {}},
                    {'status_code': 200, 'json': {'is_active': True}},
                ],
            )
            with self.assertRaises(ServiceUnavailable):
                client.get_workspace_status('ws1')
            result = client.get_workspace_status('ws1')

        self.assertEqual(result, (True, None))
        self.assertEqual(
            [r.headers['Authorization'] for r in mock_requests.request_history],
            ['Bearer stale-token', 'Bearer fresh-token'])


@override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
@mock.patch(
    'api.clients.PassportAPI.headers',
    new_callable=mock.PropertyMock,
    return_value={'Authorization': 'Bearer shared-token'},
)
class ManagerAPISendUsageTest(SimpleTestCase):
    usage_url = 'https://manager.example.test/v1/clusters/c1/usage/'

    def test_send_usage_returns_decoded_202_response(self, passport_headers):
        usage = [{'identifier': 'event-1', 'usage': '10'}]
        response_body = {'results': [{'identifier': 'event-1', 'status': 'accepted'}]}
        client = ManagerAPI()

        with requests_mock.Mocker() as mock_requests:
            mock_requests.post(self.usage_url, status_code=202, json=response_body)
            result = client.send_usage(usage)

        self.assertEqual(result, response_body)
        self.assertEqual(mock_requests.request_history[0].json(), usage)
        self.assertEqual(
            mock_requests.request_history[0].headers['Authorization'], 'Bearer shared-token')

    def test_send_usage_rejects_non_202_responses(self, passport_headers):
        client = ManagerAPI()

        for status_code in (200, 204, 400, 500):
            with self.subTest(status_code=status_code):
                with requests_mock.Mocker() as mock_requests:
                    mock_requests.post(self.usage_url, status_code=status_code)
                    with self.assertRaises(requests.exceptions.HTTPError):
                        client.send_usage([])

    def test_send_usage_does_not_follow_redirects(self, passport_headers):
        redirect_url = 'https://other.example.test/usage/'
        client = ManagerAPI()

        with requests_mock.Mocker() as mock_requests:
            mock_requests.post(
                self.usage_url, status_code=302, headers={'Location': redirect_url})
            mock_requests.get(redirect_url, status_code=202, json={'results': []})
            with self.assertRaises(requests.exceptions.HTTPError):
                client.send_usage([])

        self.assertEqual(len(mock_requests.request_history), 1)
        self.assertEqual(mock_requests.request_history[0].url, self.usage_url)

    def test_send_usage_retains_timeout(self, passport_headers):
        client = ManagerAPI(timeout=7)

        with mock.patch('api.clients.requests.post', wraps=requests.post) as post:
            with requests_mock.Mocker() as mock_requests:
                mock_requests.post(self.usage_url, exc=requests.exceptions.Timeout)
                with self.assertRaises(requests.exceptions.Timeout):
                    client.send_usage([])

        self.assertEqual(post.call_args.kwargs['timeout'], 7)

    def test_send_usage_is_disabled_for_blank_manager_url(self, passport_headers):
        for manager_url in (None, '', '   '):
            with self.subTest(manager_url=manager_url):
                with override_settings(WORKFLOW_MANAGER_URL=manager_url):
                    client = ManagerAPI()

                    self.assertFalse(client.enabled)
                    self.assertIsNone(client.base_url)
                    self.assertIsNone(client.headers)
                    with requests_mock.Mocker() as mock_requests:
                        self.assertIsNone(client.send_usage([]))
                        self.assertEqual(client.get_status('workspace', 'autotest'), (True, None))

                    self.assertEqual(len(mock_requests.request_history), 0)
        passport_headers.assert_not_called()
