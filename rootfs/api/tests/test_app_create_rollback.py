import json
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import requests
import requests_mock
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connections, transaction
from django.utils import timezone

from api.exceptions import AlreadyExists, ServiceUnavailable
from api.management.commands.cleanup_app_namespaces import Command as CleanupCommand
from api.models.app import App
from api.models.appsettings import AppSettings
from api.models.config import Config
from api.models.limit import LimitPlan
from api.models.release import Release
from api.models.tls import TLS
from api.models.usage import UsageOutbox
from api.models.workspace import Workspace
from api.tests import adapter, DryccTransactionTestCase
from api.utils import get_scheduler
from scheduler import KubeException, KubeHTTPException
from scheduler.resources.namespace import Namespace

User = get_user_model()


def scheduler_response(status_code, payload=None, reason=''):
    response = requests.Response()
    response.status_code = status_code
    response.reason = reason
    response._content = json.dumps(payload or {}).encode('utf-8')
    return response


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppCreateRollbackTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.workspace_id = self._ensure_workspace_admin(self._default_workspace_id())
        self.workspace = Workspace.objects.get(id=self.workspace_id)
        self.scheduler = get_scheduler()

    def tearDown(self):
        cache.clear()
        connections.close_all()

    def post_app(self, app_id):
        return self.client.post(
            '/v2/apps', {'id': app_id, 'workspace': self.workspace_id})

    def assert_graph_absent(self, app_id):
        self.assertFalse(App.objects.filter(id=app_id).exists())
        for model in (Config, Release, AppSettings, TLS):
            self.assertFalse(model.objects.filter(app__id=app_id).exists())

    def assert_namespace(self, app_id, exists=True):
        response = self.scheduler.ns.get(app_id, ignore_exception=True)
        self.assertEqual(response.status_code, 200 if exists else 404, response.text)

    def test_preexisting_namespace_conflict_does_not_delete(self, mock_requests):
        with mock.patch.object(Namespace, 'delete', autospec=True) as delete:
            with self.assertRaises(AlreadyExists):
                App.objects.create(id='duplicate', workspace=self.workspace)

        delete.assert_not_called()
        self.assertFalse(App.objects.filter(id='duplicate').exists())
        self.assert_namespace('duplicate')

    def test_duplicate_app_model_create_does_not_delete(self, mock_requests):
        app_id = self.create_app('duplicate-app')

        with mock.patch.object(Namespace, 'delete', autospec=True) as delete:
            with self.assertRaises(AlreadyExists):
                App.objects.create(id=app_id, workspace=self.workspace)

        delete.assert_not_called()
        self.assertTrue(App.objects.filter(id=app_id).exists())
        self.assert_namespace(app_id)

    def test_concurrent_same_name_creation_has_one_owner(self, mock_requests):
        app_id = 'concurrent-create'
        start = threading.Barrier(2)

        def create():
            start.wait(timeout=10)
            try:
                App.objects.create(id=app_id, workspace=self.workspace)
                return 'created'
            except AlreadyExists:
                return 'conflict'
            except Exception as error:
                return type(error).__name__
            finally:
                connections['default'].close()

        with mock.patch.object(Namespace, 'delete', autospec=True) as delete:
            with ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(lambda _: create(), range(2)))

        self.assertEqual(sorted(results), ['conflict', 'created'], results)
        delete.assert_not_called()
        self.assertEqual(App.objects.filter(id=app_id).count(), 1)
        self.assert_namespace(app_id)

    def test_expired_creation_lock_cannot_clean_inflight_namespace(self, mock_requests):
        app_id = 'slow-create'
        namespace_created = threading.Event()
        finish_creation = threading.Event()

        def pause_after_namespace(app):
            namespace_created.set()
            if not finish_creation.wait(timeout=10):
                raise RuntimeError('creation was not released')

        def create():
            try:
                with transaction.atomic():
                    App.objects.create(id=app_id, workspace=self.workspace)
            except Exception as error:
                return error
            finally:
                connections['default'].close()
            return None

        with mock.patch.object(
                App, '_create_resource_quota', autospec=True,
                side_effect=pause_after_namespace):
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(create)
                self.assertTrue(namespace_created.wait(timeout=10))
                try:
                    # Simulate expiry of the old cache-backed creation lease.
                    cache.delete(f'app:create:{app_id}')
                    self.assertEqual(CleanupCommand().cleanup(), (1, 0, 1, 0))
                    self.assert_namespace(app_id)
                finally:
                    finish_creation.set()
                error = future.result(timeout=10)

        self.assertIsNone(error)
        self.assertTrue(App.objects.filter(id=app_id).exists())
        self.assert_namespace(app_id)

    def test_default_config_failure_rolls_back_app_without_namespace(self, mock_requests):
        with mock.patch.object(LimitPlan, 'get_default', return_value=None):
            response = self.post_app('missing-plan')

        self.assertEqual(response.status_code, 500, response.data)
        self.assert_graph_absent('missing-plan')
        self.assert_namespace('missing-plan', exists=False)

    def test_post_namespace_failure_rolls_back_graph_and_namespace(self, mock_requests):
        app_ids = []

        def fail_quota(app):
            app_ids.append(str(app.uuid))
            UsageOutbox.objects.create(
                identifier='post-namespace-failure',
                available_at=timezone.now(),
                payload={'app_id': str(app.uuid)},
            )
            raise ServiceUnavailable('injected quota failure')

        with mock.patch.object(
                App, '_create_resource_quota', autospec=True, side_effect=fail_quota):
            response = self.post_app('failed-quota-create')

        self.assertEqual(response.status_code, 503, response.data)
        self.assertEqual(response.data['error']['message'], 'injected quota failure')
        self.assert_graph_absent('failed-quota-create')
        self.assertFalse(UsageOutbox.objects.filter(payload__app_id=app_ids[0]).exists())
        self.assert_namespace('failed-quota-create', exists=False)

    def test_namespace_create_conflict_is_not_compensated(self, mock_requests):
        conflict = KubeHTTPException(
            scheduler_response(409, reason='Conflict'), 'create Namespace')
        with mock.patch.object(
                Namespace, 'create', autospec=True, side_effect=conflict), \
                mock.patch.object(Namespace, 'delete', autospec=True) as delete:
            with self.assertRaises(AlreadyExists):
                App.objects.create(id='namespace-race', workspace=self.workspace)

        delete.assert_not_called()
        self.assert_graph_absent('namespace-race')

    def test_tls_post_commit_failure_compensates_committed_graph(self, mock_requests):
        app_ids = []

        def fail_refresh(app, **kwargs):
            app_ids.append(str(app.uuid))
            UsageOutbox.objects.create(
                identifier='tls-post-commit-failure',
                available_at=timezone.now(),
                payload={'app_id': str(app.uuid)},
            )
            raise ServiceUnavailable('injected TLS refresh failure')

        with mock.patch.object(
                App, 'refresh_networking', autospec=True, side_effect=fail_refresh):
            response = self.post_app('failed-tls-create')

        self.assertEqual(response.status_code, 503, response.data)
        self.assertEqual(response.data['error']['message'], 'injected TLS refresh failure')
        self.assert_graph_absent('failed-tls-create')
        self.assertFalse(UsageOutbox.objects.filter(payload__app_id=app_ids[0]).exists())
        self.assert_namespace('failed-tls-create', exists=False)

    def test_nested_atomic_tls_failure_compensates_after_outer_commit(self, mock_requests):
        with mock.patch.object(
                App, 'refresh_networking',
                side_effect=ServiceUnavailable('injected TLS refresh failure')):
            with self.assertRaises(ServiceUnavailable):
                with transaction.atomic():
                    App.objects.create(id='nested-create', workspace=self.workspace)

        self.assert_graph_absent('nested-create')
        self.assert_namespace('nested-create', exists=False)

    def test_existing_app_save_failure_never_deletes(self, mock_requests):
        app_id = self.create_app('existing-app-save')
        app = App.objects.get(id=app_id)

        with mock.patch.object(
                App, '_create_resource_quota',
                side_effect=ServiceUnavailable('injected quota failure')), \
                mock.patch.object(Namespace, 'delete', autospec=True) as delete:
            with self.assertRaises(ServiceUnavailable):
                app.save()

        delete.assert_not_called()
        self.assertTrue(App.objects.filter(id=app_id).exists())
        self.assert_namespace(app_id)

    def test_namespace_identity_mismatch_skips_compensation_delete(self, mock_requests):
        app_id = 'mismatched-namespace'
        original_get = Namespace.get
        calls = []

        def get_with_mismatch(resource, name=None, **kwargs):
            if name == app_id:
                calls.append(name)
            response = original_get(resource, name=name, **kwargs)
            if name == app_id and len(calls) == 3:
                data = response.json()
                data['metadata']['annotations']['app.kubernetes.io/managed-by'] = 'other'
                return scheduler_response(200, data)
            return response

        with mock.patch.object(
                App, '_create_resource_quota',
                side_effect=ServiceUnavailable('injected quota failure')), \
                mock.patch.object(
                    Namespace, 'get', autospec=True, side_effect=get_with_mismatch), \
                mock.patch.object(Namespace, 'delete', autospec=True) as delete, \
                mock.patch('api.models.app.logger') as logger:
            response = self.post_app(app_id)

        self.assertEqual(response.status_code, 503, response.data)
        self.assertEqual(len(calls), 3, calls)
        delete.assert_not_called()
        logger.error.assert_called_once_with(
            'Namespace cleanup skipped for %s: identity metadata mismatch', app_id)
        self.assert_graph_absent(app_id)
        self.assert_namespace(app_id)

    def test_malformed_namespace_cleanup_response_preserves_original_error(self, mock_requests):
        app_id = 'malformed-cleanup'
        original_get = Namespace.get
        calls = []

        def get_with_malformed_response(resource, name=None, **kwargs):
            if name == app_id:
                calls.append(name)
            response = original_get(resource, name=name, **kwargs)
            if name == app_id and len(calls) == 3:
                response._content = b'not-json'
            return response

        with mock.patch.object(
                App, '_create_resource_quota',
                side_effect=ServiceUnavailable('injected quota failure')), \
                mock.patch.object(
                    Namespace, 'get', autospec=True, side_effect=get_with_malformed_response), \
                mock.patch('api.models.app.logger') as logger:
            response = self.post_app(app_id)

        self.assertEqual(response.status_code, 503, response.data)
        self.assertEqual(response.data['error']['message'], 'injected quota failure')
        logger.exception.assert_called_once_with('Namespace cleanup failed for %s', app_id)
        self.assert_graph_absent(app_id)
        self.assert_namespace(app_id)

    def test_namespace_cleanup_failure_preserves_original_error(self, mock_requests):
        with mock.patch.object(
                App, '_create_resource_quota',
                side_effect=ServiceUnavailable('injected quota failure')), \
                mock.patch.object(
                    Namespace, 'delete', autospec=True,
                    side_effect=KubeException('injected delete failure')), \
                mock.patch('api.models.app.logger') as logger:
            response = self.post_app('cleanup-failure')

        self.assertEqual(response.status_code, 503, response.data)
        self.assertEqual(response.data['error']['message'], 'injected quota failure')
        logger.exception.assert_called_once_with(
            'Namespace cleanup failed for %s', 'cleanup-failure')
        self.assert_graph_absent('cleanup-failure')
        self.assert_namespace('cleanup-failure')

    def test_app_namespace_uses_existing_identity_metadata(self, mock_requests):
        app_id = self.create_app('namespace-metadata')

        data = self.scheduler.ns.get(app_id).json()
        metadata = data['metadata']
        self.assertEqual(metadata['labels']['heritage'], 'drycc')
        self.assertEqual(metadata['labels']['drycc.dev/app'], app_id)
        self.assertEqual(metadata['labels']['drycc.dev/workspace'], self.workspace_id)
        self.assertEqual(
            metadata['annotations']['app.kubernetes.io/managed-by'], 'drycc')
        self.assertTrue(App.is_controller_app_namespace(data))
