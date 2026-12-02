from unittest import mock

import requests
import requests_mock
from django.test import SimpleTestCase, override_settings

from api.clients import ManagerAPI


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
