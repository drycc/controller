import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import requests_mock
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management.base import CommandError
from django.db import OperationalError, connections, transaction
from django.test.utils import CaptureQueriesContext

from api.management.commands.cleanup_app_namespaces import Command
from api.models.app import App
from api.tests import adapter, DryccTransactionTestCase
from scheduler import KubeException
from scheduler.mock import MockSchedulerClient
from scheduler.resources.namespace import Namespace

User = get_user_model()


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppNamespaceCleanupTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.workspace_id = self._ensure_workspace_admin(self._default_workspace_id())
        self.scheduler = MockSchedulerClient(settings.SCHEDULER_URL)
        self.managed_scheduler = MockSchedulerClient(
            settings.SCHEDULER_URL,
            metadata={'annotations': {'app.kubernetes.io/managed-by': 'drycc'}},
        )

    def tearDown(self):
        cache.clear()
        connections.close_all()

    def create_namespace(self, name, app_id=None, managed=True):
        labels = {'heritage': 'drycc'} if app_id is not None else {}
        if app_id is not None:
            labels[App.APP_LABEL] = app_id
        scheduler = self.managed_scheduler if managed else self.scheduler
        scheduler.ns.create(name, labels=labels)

    def assert_namespace(self, name, exists=True):
        response = self.scheduler.ns.get(name, ignore_exception=True)
        self.assertEqual(response.status_code, 200 if exists else 404, response.text)

    def test_deletes_labeled_orphan_without_database_writes(self, mock_requests):
        self.create_namespace('orphan-cleanup', app_id='orphan-cleanup')

        with CaptureQueriesContext(connections['default']) as queries:
            result = Command().cleanup()

        self.assertEqual(result, (1, 1, 0, 0))
        self.assert_namespace('orphan-cleanup', exists=False)
        writes = [
            query['sql'] for query in queries
            if query['sql'].split(None, 1)[0].upper() in {'INSERT', 'UPDATE', 'DELETE'}
        ]
        self.assertEqual(writes, [])

    def test_active_app_namespace_is_retained(self, mock_requests):
        app_id = self.create_app('active-cleanup')
        command = Command()

        self.assertEqual(command.cleanup(), (1, 0, 1, 0))
        self.assert_namespace(app_id)

    def test_unmanaged_and_mismatched_namespaces_are_retained(self, mock_requests):
        self.create_namespace('unmanaged-cleanup')
        self.create_namespace('no-managed-by', app_id='no-managed-by', managed=False)
        self.create_namespace('mismatched-cleanup', app_id='another-app')

        with mock.patch(
                'api.management.commands.cleanup_app_namespaces.logger') as logger:
            result = Command().cleanup()

        self.assertEqual(result, (2, 0, 2, 0))
        self.assertEqual(logger.warning.call_count, 2)
        for name in ('unmanaged-cleanup', 'no-managed-by', 'mismatched-cleanup'):
            self.assert_namespace(name)

    def test_creation_lock_skips_candidate(self, mock_requests):
        name = 'locked-cleanup'
        self.create_namespace(name, app_id=name)
        locked = threading.Event()
        release = threading.Event()

        def hold_lock():
            try:
                with transaction.atomic():
                    if not App.creation_lock(name).acquire():
                        raise RuntimeError('could not acquire test lock')
                    locked.set()
                    if not release.wait(timeout=10):
                        raise RuntimeError('test lock was not released')
            finally:
                connections['default'].close()

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(hold_lock)
            self.assertTrue(locked.wait(timeout=10))
            try:
                self.assertEqual(Command().cleanup(), (1, 0, 1, 0))
                self.assert_namespace(name)
            finally:
                release.set()
            future.result(timeout=10)

    def test_app_existence_uses_primary(self, mock_requests):
        command = Command()
        with mock.patch.object(App, 'objects') as manager:
            manager.using.return_value.filter.return_value.exists.return_value = False
            self.assertFalse(command._app_exists('primary-check'))

        manager.using.assert_called_once_with('default')
        manager.using.return_value.filter.assert_called_once_with(id='primary-check')

    def test_lock_acquire_failure_is_isolated(self, mock_requests):
        self.create_namespace('lock-error', app_id='lock-error')
        self.create_namespace('after-lock-error', app_id='after-lock-error')
        original_lock = App.creation_lock

        def lock_for(name):
            if name == 'lock-error':
                lock = mock.Mock()
                lock.acquire.side_effect = OperationalError('lock backend unavailable')
                return lock
            return original_lock(name)

        with mock.patch.object(App, 'creation_lock', side_effect=lock_for):
            self.assertEqual(Command().cleanup(), (2, 1, 0, 1))

        self.assert_namespace('lock-error')
        self.assert_namespace('after-lock-error', exists=False)

    def test_item_failure_is_isolated_and_reported(self, mock_requests):
        self.create_namespace('failed-cleanup', app_id='failed-cleanup')
        self.create_namespace('second-cleanup', app_id='second-cleanup')
        original_delete = Namespace.delete

        def fail_first(resource, name, **kwargs):
            if name == 'failed-cleanup':
                raise KubeException('injected delete failure')
            return original_delete(resource, name, **kwargs)

        command = Command()
        with mock.patch.object(Namespace, 'delete', autospec=True, side_effect=fail_first):
            self.assertEqual(command.cleanup(), (2, 1, 0, 1))
            with self.assertRaises(CommandError):
                command.handle()

        self.assert_namespace('failed-cleanup')
        self.assert_namespace('second-cleanup', exists=False)
