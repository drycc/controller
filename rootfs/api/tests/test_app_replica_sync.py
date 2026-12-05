from unittest import mock

import requests_mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext

from api.exceptions import DryccException
from api.management.commands.sync_app_replicas import Command
from api.management.commands.upload_app_usage import Command as UploadAppUsageCommand
from api.models.app import App
from api.tests import adapter, DryccTestCase
from scheduler import KubeException


User = get_user_model()


def deployment(ptype, replicas):
    return {
        'metadata': {'labels': {'type': ptype, 'heritage': 'drycc'}},
        'spec': {'replicas': replicas},
    }


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppReplicaSyncTest(DryccTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.app_ids = [self.create_app('replica-one'), self.create_app('replica-two')]

    def tearDown(self):
        cache.clear()

    def structure(self, app_id, value):
        App.objects.filter(id=app_id).update(structure=value)
        return App.objects.get(id=app_id)

    def run_sync(self, deployments, batch_size=500):
        def items(app):
            return deployments.get(app.id, [])

        with mock.patch.object(Command, '_deployment_items', autospec=True, side_effect=items):
            return call_command('sync_app_replicas', batch_size=batch_size)

    def test_writes_drift_for_multiple_apps_in_one_batch(self, mock_requests):
        first, second = self.app_ids
        self.structure(first, {'web': 2, 'worker': 1})
        self.structure(second, {'web': 0})

        with CaptureQueriesContext(connection) as queries:
            self.run_sync({
                first: [deployment('web', 4), deployment('worker', 3)],
                second: [deployment('web', 1)],
            }, batch_size=500)

        updates = [query['sql'] for query in queries
                   if query['sql'].lstrip().startswith('UPDATE')]
        self.assertEqual(len(updates), 1)
        self.assertEqual(App.objects.get(id=first).structure, {'web': 4, 'worker': 3})
        self.assertEqual(App.objects.get(id=second).structure, {'web': 1})

    def test_no_drift_does_not_write_or_change_updated(self, mock_requests):
        app_id = self.app_ids[0]
        app = self.structure(app_id, {'web': 2, 'worker': 1})
        updated = app.updated

        with CaptureQueriesContext(connection) as queries:
            self.run_sync({app_id: [deployment('web', 2), deployment('worker', 1)]})

        self.assertEqual([
            query['sql'] for query in queries
            if query['sql'].lstrip().startswith('UPDATE')
        ], [])
        app.refresh_from_db()
        self.assertEqual(app.structure, {'web': 2, 'worker': 1})
        self.assertEqual(app.updated, updated)

    def test_missing_deployment_does_not_write_zero(self, mock_requests):
        app_id = self.app_ids[0]
        self.structure(app_id, {'web': 2})

        self.run_sync({})

        self.assertEqual(App.objects.get(id=app_id).structure, {'web': 2})

    def test_invalid_replicas_fail_without_writing(self, mock_requests):
        app_id = self.app_ids[0]
        self.structure(app_id, {'web': 2})

        for replicas in (None, -1, 'invalid', True):
            with self.subTest(replicas=replicas), self.assertRaises(CommandError):
                self.run_sync({app_id: [deployment('web', replicas)]})
            self.assertEqual(App.objects.get(id=app_id).structure, {'web': 2})

    def test_concurrent_update_is_not_overwritten(self, mock_requests):
        app_id = self.app_ids[0]
        self.structure(app_id, {'web': 2})

        def change_after_read(app):
            App.objects.filter(pk=app.pk).update(structure={'web': 5})
            return [deployment('web', 3)]

        with mock.patch.object(
                Command, '_deployment_items', autospec=True,
                side_effect=change_after_read):
            call_command('sync_app_replicas')

        self.assertEqual(App.objects.get(id=app_id).structure, {'web': 5})

    def test_archived_app_and_orphan_ptype_are_ignored(self, mock_requests):
        first, second = self.app_ids
        self.structure(first, {'web': 2})
        App.objects.filter(id=first).update(archived=True)
        self.structure(second, {'web': 1})

        self.run_sync({
            first: [deployment('web', 0)],
            second: [deployment('web', 3), deployment('orphan', 9)],
        })

        self.assertEqual(App.objects.get(id=first).structure, {'web': 2})
        self.assertEqual(App.objects.get(id=second).structure, {'web': 3})

    def test_unknown_ptype_is_not_added_and_other_keys_are_preserved(self, mock_requests):
        app_id = self.app_ids[0]
        self.structure(app_id, {'web': 2, 'worker': 1})

        self.run_sync({
            app_id: [deployment('web', 4), deployment('orphan', 9)],
        })

        self.assertEqual(
            App.objects.get(id=app_id).structure, {'web': 4, 'worker': 1})

    @override_settings(DRYCC_APP_REPLICA_SYNC_BATCH_SIZE=200)
    def test_default_batch_size_comes_from_environment(self, mock_requests):
        with mock.patch.object(
                Command, 'sync_app_replicas',
                return_value=(0, 0, 0)) as sync_app_replicas:
            call_command('sync_app_replicas')

        sync_app_replicas.assert_called_once_with(200)

    def test_batch_size_one_writes_one_app_per_statement(self, mock_requests):
        first, second = self.app_ids
        self.structure(first, {'web': 2})
        self.structure(second, {'web': 2})
        deployments = {
            first: [deployment('web', 3)],
            second: [deployment('web', 4)],
        }

        with CaptureQueriesContext(connection) as queries:
            self.run_sync(deployments, batch_size=1)

        updates = [query['sql'] for query in queries
                   if query['sql'].lstrip().startswith('UPDATE')]
        self.assertEqual(len(updates), 2)
        self.assertEqual(App.objects.get(id=first).structure, {'web': 3})
        self.assertEqual(App.objects.get(id=second).structure, {'web': 4})

    def test_non_200_deployment_listing_fails_without_writing(self, mock_requests):
        app_id = self.app_ids[0]
        self.structure(app_id, {'web': 2})

        with mock.patch.object(
                Command, '_deployment_items', side_effect=DryccException('cluster unavailable')), \
                self.assertRaises(CommandError):
            call_command('sync_app_replicas')

        self.assertEqual(App.objects.get(id=app_id).structure, {'web': 2})

    def test_kubernetes_error_is_isolated_per_app(self, mock_requests):
        first, second = self.app_ids
        self.structure(first, {'web': 2})
        self.structure(second, {'web': 2})

        def items(app):
            if app.id == first:
                raise KubeException('forbidden')
            return [deployment('web', 3)]

        with mock.patch.object(
                Command, '_deployment_items', autospec=True, side_effect=items), \
                self.assertRaises(CommandError):
            call_command('sync_app_replicas')

        self.assertEqual(App.objects.get(id=first).structure, {'web': 2})
        self.assertEqual(App.objects.get(id=second).structure, {'web': 3})

    def test_drift_is_logged_with_old_and_new_values(self, mock_requests):
        app_id = self.app_ids[0]
        self.structure(app_id, {'web': 2})

        with mock.patch('api.management.commands.sync_app_replicas.logger.info') as log:
            self.run_sync({app_id: [deployment('web', 4)]})

        messages = [call.args[0] for call in log.call_args_list]
        self.assertIn(
            'app replica sync app=%s ptype=%s old=%s new=%s', messages)

    def test_batches_namespaces_at_one_thousand(self, mock_requests):
        chunks = list(UploadAppUsageCommand._chunks(range(1001), 1000))

        self.assertEqual([len(chunk) for chunk in chunks], [1000, 1])

    def test_deployment_items_rejects_non_200_response(self, mock_requests):
        app = App.objects.get(id=self.app_ids[0])
        response = mock.Mock(status_code=500)
        response.json.return_value = {'message': 'cluster unavailable'}
        scheduler = mock.Mock()
        scheduler.deployment.get.return_value = response

        with mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler), \
                self.assertRaises(DryccException):
            Command()._deployment_items(app)
