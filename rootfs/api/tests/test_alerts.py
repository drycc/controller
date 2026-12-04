"""
Unit tests for the alerts hook (POST /v2/alerts).

Run the tests with "./manage.py test api"
"""
from unittest import mock

import requests
import requests_mock
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import SimpleTestCase

from api.exceptions import ServiceUnavailable
from api.models.workspace import Workspace, WorkspaceMember
from api.tasks import dispatch_alert_message
from api.tests import DryccTestCase

User = get_user_model()


@requests_mock.Mocker(real_http=True, adapter=requests_mock.Adapter())
class AlertsHookTest(DryccTestCase):
    """Tests POST /v2/alerts ingestion and Celery dispatch."""

    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Bearer mock_oauth_token')

        self.delay_patcher = mock.patch('api.tasks.dispatch_alert_message.delay')
        self.mock_delay = self.delay_patcher.start()

    def tearDown(self):
        self.delay_patcher.stop()
        cache.clear()

    @staticmethod
    def _payload(workspace, alerts=None):
        return {"workspace": workspace, "alerts": alerts or []}

    def _post_alerts(self, data):
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post('/v2/alerts', data=data, format='json')

    @staticmethod
    def _make_workspace(id, members):
        ws, _ = Workspace.objects.get_or_create(
            id=id, defaults={'email': f'{id}@example.com'},
        )
        for user, alerts in members:
            WorkspaceMember.objects.update_or_create(
                workspace=ws, user=user,
                defaults={'role': 'member', 'alerts': alerts},
            )
        return ws

    # ── validation ──────────────────────────────────────────────────────

    def test_missing_workspace_returns_400(self, mock_requests):
        response = self._post_alerts(
            data={"alerts": []}
        )
        self.assertEqual(response.status_code, 400, response.data)

    def test_empty_alerts_returns_no_content(self, mock_requests):
        opted_in = User.objects.get(username='autotest2')
        self._make_workspace('emptyws', [(opted_in, True)])

        response = self._post_alerts(
            data=self._payload('emptyws')
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.mock_delay.assert_not_called()

    def test_unknown_workspace_returns_no_content(self, mock_requests):
        response = self._post_alerts(
            data=self._payload('nosuch', alerts=[{"title": "x"}]),
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.mock_delay.assert_not_called()

    # ── workspace branch ──────────────────────────────────────────────

    def test_workspace_alerts_filters_opted_out_members(self, mock_requests):
        opted_in = User.objects.get(username='autotest2')
        opted_out = User.objects.get(username='autotest3')
        self._make_workspace('teamone', [(opted_in, True), (opted_out, False)])

        response = self._post_alerts(
            data=self._payload('teamone', alerts=[{"title": "x"}]),
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.mock_delay.assert_called_once_with('autotest2', {"title": "x"})

    def test_workspace_alerts_fan_out_per_recipient_after_commit(self, mock_requests):
        first = User.objects.get(username='autotest2')
        second = User.objects.get(username='autotest3')
        self._make_workspace('fanout', [(first, True), (second, True)])
        alert = {"title": "fanout", "content": "description"}

        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            response = self.client.post(
                '/v2/alerts', data=self._payload('fanout', alerts=[alert]), format='json')
            self.mock_delay.assert_not_called()

        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.assertEqual(len(callbacks), 2)
        self.assertEqual(self.mock_delay.call_count, 2)
        self.mock_delay.assert_has_calls([
            mock.call('autotest2', alert),
            mock.call('autotest3', alert),
        ], any_order=True)

    def test_workspace_with_no_opted_in_members_skips_dispatch(self, mock_requests):
        opted_out = User.objects.get(username='autotest3')
        self._make_workspace('teamtwo', [(opted_out, False)])

        response = self._post_alerts(
            data=self._payload('teamtwo', alerts=[{"title": "x"}]),
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.mock_delay.assert_not_called()

    def test_multiple_alerts_queue_per_alert(self, mock_requests):
        opted_in = User.objects.get(username='autotest2')
        self._make_workspace('teamthree', [(opted_in, True)])

        alerts = [
            {"title": "a", "content": "desc a", "severity": "warning"},
            {"title": "b", "content": "desc b", "severity": "success"},
        ]
        response = self._post_alerts(
            data=self._payload('teamthree', alerts=alerts),
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.assertEqual(self.mock_delay.call_count, 2)

    # ── drycc branch ──────────────────────────────────────────────────

    def test_drycc_workspace_resolves_to_staff_and_superuser(self, mock_requests):
        # Fixture: autotest is staff+superuser; autotest2/3/4 are neither.
        response = self._post_alerts(
            data=self._payload('drycc', alerts=[{"title": "x"}]),
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.mock_delay.assert_called_once_with('autotest', {"title": "x"})

    # ── message passthrough ─────────────────────────────────────────────

    def test_alert_message_passed_through_untouched(self, mock_requests):
        opted_in = User.objects.get(username='autotest2')
        self._make_workspace('passthrough', [(opted_in, True)])

        alert = {
            "title": "the title",
            "content": "the content",
            "severity": "error",
            "action_link": "http://example.com",
            "action_text": "Click me",
        }
        response = self._post_alerts(
            data=self._payload('passthrough', alerts=[alert]),
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.mock_delay.assert_called_once()
        username, message = self.mock_delay.call_args.args
        self.assertEqual(username, 'autotest2')
        self.assertEqual(message['title'], 'the title')
        self.assertEqual(message['content'], 'the content')
        self.assertEqual(message['severity'], 'error')
        self.assertEqual(message['action_link'], 'http://example.com')
        self.assertEqual(message['action_text'], 'Click me')

    def test_alert_message_without_optional_fields(self, mock_requests):
        opted_in = User.objects.get(username='autotest2')
        self._make_workspace('minimal', [(opted_in, True)])

        alert = {"title": "minimal", "content": "x", "severity": "info"}
        response = self._post_alerts(
            data=self._payload('minimal', alerts=[alert]),
        )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', None))
        self.mock_delay.assert_called_once()
        username, message = self.mock_delay.call_args.args
        self.assertEqual(username, 'autotest2')
        self.assertEqual(message['title'], 'minimal')
        self.assertNotIn('action_link', message)
        self.assertNotIn('action_text', message)


class AlertMessageTaskTest(SimpleTestCase):
    """Tests per-recipient Passport delivery and Celery retries."""

    @staticmethod
    def _http_error(status_code):
        response = requests.Response()
        response.status_code = status_code
        response.url = 'https://passport.example/messages/'
        return requests.exceptions.HTTPError(f'{status_code} error', response=response)

    def test_failed_recipient_retry_does_not_resend_to_others(self):
        message = {'title': 'alert', 'content': 'description'}

        def send_message(username, _message):
            if username == 'broken':
                raise ServiceUnavailable('Passport unavailable')

        with mock.patch(
                'api.clients.PassportAPI.send_message', side_effect=send_message) as send:
            failed = dispatch_alert_message.apply(args=('broken', message))
            succeeded = dispatch_alert_message.apply(args=('healthy', message))

        self.assertIsInstance(failed.result, ServiceUnavailable)
        self.assertTrue(succeeded.successful(), succeeded.result)
        self.assertEqual(send.call_args_list, [
            mock.call('broken', message),
            mock.call('broken', message),
            mock.call('broken', message),
            mock.call('broken', message),
            mock.call('healthy', message),
        ])

    def test_only_transient_passport_errors_are_retried(self):
        message = {'title': 'alert'}
        cases = [
            ('network', requests.exceptions.ConnectionError('connection reset'),
             ServiceUnavailable, 4),
            ('throttled', self._http_error(429), ServiceUnavailable, 4),
            ('server', self._http_error(500), ServiceUnavailable, 4),
            ('bad request', self._http_error(400), requests.exceptions.HTTPError, 1),
            ('http timeout', self._http_error(408), requests.exceptions.HTTPError, 1),
        ]
        for name, error, exception_type, call_count in cases:
            with self.subTest(name=name):
                with mock.patch(
                        'api.clients.PassportAPI.send_message', side_effect=error) as send:
                    result = dispatch_alert_message.apply(args=('autotest', message))

                self.assertIsInstance(result.result, exception_type)
                self.assertEqual(send.call_count, call_count)
