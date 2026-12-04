import logging
import uuid
from unittest import mock

import requests_mock
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import transaction
from django.test import SimpleTestCase

from api.exceptions import DryccException, ServiceUnavailable
from api.models.app import App
from api.models.build import Build
from api.models.release import Release
from api.models.volume import Volume
from api.settings.celery import app as celery_app
from api.tasks import (
    delete_pod, dispatch_alert_message, mount_app, restart_app, run_pipeline, scale_app,
    send_usage,
)
from api.tests import adapter, DryccTransactionTestCase
from api.locks import DeployLock
from scheduler import KubeException, KubeHTTPException

User = get_user_model()


class CeleryConfigTest(SimpleTestCase):

    def test_json_serialization_only(self):
        self.assertEqual(celery_app.conf.task_serializer, 'json')
        self.assertEqual(celery_app.conf.accept_content, {'json'})
        self.assertEqual(celery_app.conf.result_accept_content, {'json'})
        self.assertEqual(celery_app.conf.result_serializer, 'json')

    def test_transient_task_retry_backoff(self):
        tasks = (scale_app, restart_app, delete_pod, mount_app, dispatch_alert_message)
        for task in tasks:
            with self.subTest(task=task.name):
                self.assertEqual(getattr(task, 'retry_backoff', None), 2)
                self.assertEqual(getattr(task, 'retry_backoff_max', None), 60)
                self.assertIs(getattr(task, 'retry_jitter', None), True)

    def test_delete_pod_uses_high_priority_queue(self):
        self.assertEqual(celery_app.conf.task_routes.get('api.tasks.delete_pod'), {
            'queue': 'controller.high',
            'exchange': 'controller.priority',
            'routing_key': 'controller.priority.high',
        })

    def test_send_usage_triggers_one_outbox_delivery_without_payload(self):
        with mock.patch('api.usage.deliver_pending_usage') as deliver:
            result = send_usage.apply(args=())

        self.assertTrue(result.successful(), result.result)
        deliver.assert_called_once_with()

    def test_send_usage_keeps_stable_name_and_low_priority_route(self):
        self.assertEqual(send_usage.name, 'api.tasks.send_usage')
        self.assertEqual(celery_app.conf.task_routes.get('api.tasks.send_usage'), {
            'queue': 'controller.low',
            'exchange': 'controller.priority',
            'routing_key': 'controller.priority.low',
        })

    def test_run_pipeline_time_limits_cover_pipeline_budget(self):
        soft_limit = run_pipeline.soft_time_limit
        hard_limit = run_pipeline.time_limit

        self.assertEqual(celery_app.conf.task_time_limit, 1800)
        self.assertEqual(soft_limit, 16200)
        self.assertEqual(hard_limit, 16500)
        self.assertLess(soft_limit, hard_limit)
        self.assertGreater(
            hard_limit, 4 * settings.DRYCC_PILELINE_RUN_TIMEOUT + 30 * 60)


@requests_mock.Mocker(real_http=True, adapter=adapter)
class TaskTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.app_id = self.create_app()
        self.app = App.objects.get(id=self.app_id)

    def tearDown(self):
        cache.clear()

    def assert_task_succeeded(self, result):
        self.assertTrue(result.successful(), result.result)

    def create_deployable_release(self):
        build = Build.objects.create(
            app=self.app, image='autotest/example', stack='heroku-18', sha='a' * 40,
            procfile={'web': 'node server.js'})
        return Release.objects.create(
            version=self.app.release_set.latest().version + 1,
            app=self.app, config=self.app.config_set.latest(), build=build)

    def _kube_http_error(self, status_code):
        response = mock.Mock(status_code=status_code, reason='failure')
        response.json.return_value = {}
        return KubeHTTPException(response, 'Kubernetes operation')

    def test_scale_app_reloads_current_models(self, mock_requests):
        App.objects.filter(id=self.app_id).update(structure={'web': 4})
        with mock.patch.object(App, 'scale', autospec=True) as scale:
            result = scale_app.apply(args=(self.app_id, self.user.id, {'web': 2}))

        self.assert_task_succeeded(result)
        app, user, structure = scale.call_args.args
        self.assertIsNot(app, self.app)
        self.assertEqual(app.id, self.app_id)
        self.assertEqual(app.structure, {'web': 4})
        self.assertIsNot(user, self.user)
        self.assertEqual(user.pk, self.user.pk)
        self.assertEqual(structure, {'web': 2})

    def test_run_pipeline_reloads_current_release(self, mock_requests):
        release = self.app.release_set.latest()
        Release.objects.filter(pk=release.pk).update(summary='current summary')
        with mock.patch.object(App, 'pipeline', autospec=True) as pipeline:
            result = run_pipeline.apply(args=(str(release.pk), ['web'], True))

        self.assert_task_succeeded(result)
        app, loaded_release, ptypes, force_deploy = pipeline.call_args.args
        self.assertEqual(app.id, self.app_id)
        self.assertIsNot(loaded_release, release)
        self.assertEqual(loaded_release.pk, release.pk)
        self.assertEqual(loaded_release.summary, 'current summary')
        self.assertEqual(ptypes, ['web'])
        self.assertIs(force_deploy, True)
        self.assertEqual(pipeline.call_args.kwargs, {'lock_token': None})

    def test_restart_app_reloads_current_app(self, mock_requests):
        App.objects.filter(id=self.app_id).update(structure={'web': 2})
        with mock.patch.object(App, 'restart', autospec=True) as restart:
            result = restart_app.apply(args=(self.app_id, 'web'))

        self.assert_task_succeeded(result)
        app = restart.call_args.args[0]
        self.assertIsNot(app, self.app)
        self.assertEqual(app.structure, {'web': 2})
        self.assertEqual(restart.call_args.kwargs, {'type': 'web'})

    def test_delete_pod_uses_ids(self, mock_requests):
        with mock.patch.object(App, 'delete_pod', autospec=True) as delete:
            result = delete_pod.apply(args=(self.app_id, 'web-pod'))

        self.assert_task_succeeded(result)
        app = delete.call_args.args[0]
        self.assertEqual(app.id, self.app_id)
        self.assertEqual(delete.call_args.kwargs, {'pod_name': 'web-pod'})

    def test_mount_app_reloads_models_and_forwards_path(self, mock_requests):
        App.objects.filter(id=self.app_id).update(structure={'web': 2, 'worker': 1})
        volume = Volume.objects.create(app=self.app, name='myvolume', size='500G')
        with mock.patch.object(App, 'mount', autospec=True) as mount:
            result = mount_app.apply(args=(
                self.app_id, self.user.id, str(volume.pk), {'web': '/data'}))

        self.assert_task_succeeded(result)
        volume.refresh_from_db()
        self.assertEqual(volume.path, {})
        app, user, mounted_volume, path = mount.call_args.args
        self.assertEqual(app.structure, {'web': 2, 'worker': 1})
        self.assertEqual(user.pk, self.user.pk)
        self.assertEqual(mounted_volume.pk, volume.pk)
        self.assertEqual(path, {'web': '/data'})

    def test_restart_app_retries_transient_scheduler_failures(self, mock_requests):
        App.objects.filter(id=self.app_id).update(structure={'web': 1})
        error = KubeException('connection reset')
        with mock.patch(
                'scheduler.resources.deployment.Deployment.restart',
                side_effect=error) as restart, mock.patch.object(App, 'log', autospec=True) as log:
            result = restart_app.apply(args=(self.app_id, 'web'))

        self.assertIsInstance(result.result, ServiceUnavailable)
        self.assertIs(result.result.__cause__, error)
        self.assertEqual(restart.call_count, 4)
        self.assertEqual(log.call_count, 4)
        self.assertEqual(log.call_args.args[2], logging.WARNING)

    def test_delete_pod_retries_only_transient_kubernetes_failures(self, mock_requests):
        cases = [
            ('network', KubeException('connection reset'), ServiceUnavailable, 4),
            ('server', self._kube_http_error(500), ServiceUnavailable, 4),
            ('throttled', self._kube_http_error(429), ServiceUnavailable, 4),
            ('timeout', self._kube_http_error(408), ServiceUnavailable, 4),
            ('forbidden', self._kube_http_error(403), KubeException, 1),
        ]
        for name, error, exception_type, call_count in cases:
            with self.subTest(name=name):
                with mock.patch('scheduler.resources.pod.Pod.get', side_effect=error) as get:
                    result = delete_pod.apply(args=(self.app_id, 'web-pod'))

                self.assertIsInstance(result.result, exception_type)
                self.assertEqual(get.call_count, call_count)

    def test_delete_pod_ignores_not_found(self, mock_requests):
        pod = mock.Mock()
        pod.json.return_value = {'metadata': {'labels': {'heritage': 'drycc'}}}
        for operation in ('get', 'delete'):
            with self.subTest(operation=operation):
                error = self._kube_http_error(404)
                with mock.patch('scheduler.resources.pod.Pod.get', return_value=pod) as get, \
                        mock.patch('scheduler.resources.pod.Pod.delete') as delete:
                    if operation == 'get':
                        get.side_effect = error
                    else:
                        delete.side_effect = error
                    result = delete_pod.apply(args=(self.app_id, 'web-pod'))

                self.assert_task_succeeded(result)
                self.assertEqual(get.call_count, 1)
                self.assertEqual(delete.call_count, 1 if operation == 'delete' else 0)

    def test_mount_app_retries_service_unavailable(self, mock_requests):
        volume = Volume.objects.create(app=self.app, name='myvolume', size='500G')
        with mock.patch.object(
                App, 'mount', autospec=True,
                side_effect=ServiceUnavailable('scheduler unavailable')) as mount:
            result = mount_app.apply(args=(
                self.app_id, self.user.id, str(volume.pk), {'web': '/data'}))

        self.assertIsInstance(result.result, ServiceUnavailable)
        self.assertEqual(mount.call_count, 4)

    def test_mount_app_does_not_retry_permanent_failures(self, mock_requests):
        volume = Volume.objects.create(app=self.app, name='myvolume', size='500G')
        with mock.patch.object(
                App, 'mount', autospec=True,
                side_effect=DryccException('invalid mount')) as mount:
            result = mount_app.apply(args=(
                self.app_id, self.user.id, str(volume.pk), {'web': '/data'}))

        self.assertIsInstance(result.result, DryccException)
        self.assertEqual(mount.call_count, 1)

    def test_run_pipeline_does_not_autoretry_exceptions(self, mock_requests):
        release = self.app.release_set.latest()
        with mock.patch.object(
                App, 'pipeline', autospec=True,
                side_effect=ServiceUnavailable('scheduler unavailable')) as pipeline:
            result = run_pipeline.apply(args=(str(release.pk), ['web'], False))

        self.assertIsInstance(result.result, ServiceUnavailable)
        self.assertEqual(pipeline.call_count, 1)

    def test_run_pipeline_failure_is_terminal(self, mock_requests):
        build = Build.objects.create(
            app=self.app,
            image='autotest/example',
            stack='heroku-18',
            sha='a' * 40,
            procfile={'web': 'node server.js'},
        )
        release = Release.objects.create(
            version=2, app=self.app, config=self.app.config_set.latest(), build=build)
        lock = DeployLock(self.app.pk)
        self.assertTrue(lock.acquire(['web']))
        with mock.patch.object(
                App, 'deploy', autospec=True,
                side_effect=ServiceUnavailable('scheduler unavailable')) as deploy, \
                mock.patch.object(App, 'log'):
            result = run_pipeline.apply(args=(str(release.pk), ['web'], False, lock.owner))

        self.assert_task_succeeded(result)
        self.assertEqual(deploy.call_count, 1)
        release.refresh_from_db()
        self.assertEqual(release.state, 'crashed')
        self.assertTrue(release.failed)
        self.assertEqual(DeployLock(self.app.pk).locked(['web']), [])

    def test_missing_release_releases_owned_ptypes(self, mock_requests):
        lock = DeployLock(self.app.pk)
        self.assertTrue(lock.acquire(['web', 'worker']))

        result = run_pipeline.apply(args=(
            str(uuid.uuid4()), ['web'], False, lock.owner, str(self.app.pk)))

        self.assert_task_succeeded(result)
        self.assertEqual(lock.locked(['web', 'worker']), ['worker'])
        self.assertTrue(DeployLock(self.app.pk).acquire(['web']))
        lock.release(['worker'])

    def test_missing_release_releases_tokenless_legacy_ptypes(self, mock_requests):
        lock = DeployLock(self.app.pk, owner=None)
        cache.set(lock.ptypes_key, ['web'], timeout=60)

        result = run_pipeline.apply(args=(
            str(uuid.uuid4()), ['web'], False, None, str(self.app.pk)))

        self.assert_task_succeeded(result)
        self.assertEqual(lock.locked(['web']), [])

    def test_missing_objects_are_terminal(self, mock_requests):
        missing_id = str(uuid.uuid4())
        cases = [
            ('scale app', scale_app, (missing_id, self.user.id, {})),
            ('scale user', scale_app, (self.app_id, 999999, {})),
            ('pipeline release', run_pipeline, (missing_id, None, False)),
            ('restart app', restart_app, (missing_id, 'web')),
            ('delete app', delete_pod, (missing_id, 'web-pod')),
            ('mount app', mount_app, (missing_id, self.user.id, missing_id, {})),
            ('mount user', mount_app, (self.app_id, 999999, missing_id, {})),
            ('mount volume', mount_app, (self.app_id, self.user.id, missing_id, {})),
        ]
        for name, task, args in cases:
            with self.subTest(name=name):
                with mock.patch('api.tasks.logger.warning') as warning:
                    result = task.apply(args=args)
                self.assert_task_succeeded(result)
                warning.assert_called_once()

    def test_mount_app_rejects_volume_from_another_app(self, mock_requests):
        other_app = App.objects.get(id=self.create_app())
        volume = Volume.objects.create(app=other_app, name='myvolume', size='500G')
        with mock.patch.object(App, 'mount', autospec=True) as mount:
            with mock.patch('api.tasks.logger.warning') as warning:
                result = mount_app.apply(args=(
                    self.app_id, self.user.id, str(volume.pk), {'web': '/data'}))

        self.assert_task_succeeded(result)
        warning.assert_called_once()
        mount.assert_not_called()
        volume.refresh_from_db()
        self.assertEqual(volume.path, {})

    def test_pod_views_schedule_ids_after_commit(self, mock_requests):
        App.objects.filter(id=self.app_id).update(structure={'web': 1})
        with mock.patch('api.views.pods.scale_app.delay') as scale_delay, \
                mock.patch('api.views.pods.restart_app.delay') as restart_delay, \
                mock.patch('api.views.pods.delete_pod.delay') as delete_delay:
            with transaction.atomic():
                response = self.client.post(
                    f'/v2/apps/{self.app_id}/ptypes/scale', {'web': 2}, format='json')
                self.assertEqual(response.status_code, 204, response.data)
                scale_delay.assert_not_called()
            scale_delay.assert_called_once_with(self.app_id, self.user.id, {'web': 2})

            with transaction.atomic():
                response = self.client.post(
                    f'/v2/apps/{self.app_id}/ptypes/restart', {'ptypes': 'web'}, format='json')
                self.assertEqual(response.status_code, 204, response.data)
                restart_delay.assert_not_called()
            restart_delay.assert_called_once_with(self.app_id, 'web')

            with transaction.atomic():
                response = self.client.delete(
                    f'/v2/apps/{self.app_id}/pods/', {'pod_ids': 'web-pod'}, format='json')
                self.assertEqual(response.status_code, 200, response.data)
                delete_delay.assert_not_called()
            delete_delay.assert_called_once_with(self.app_id, 'web-pod')

    def test_volume_view_schedules_ids_after_commit(self, mock_requests):
        App.objects.filter(id=self.app_id).update(structure={'web': 1})
        volume = Volume.objects.create(app=self.app, name='myvolume', size='500G')
        with mock.patch('api.views.volume.mount_app.delay') as mount_delay:
            with transaction.atomic():
                response = self.client.patch(
                    f'/v2/apps/{self.app_id}/volumes/myvolume/path',
                    {'path': {'web': '/data'}}, format='json')
                self.assertEqual(response.status_code, 200, response.data)
                mount_delay.assert_not_called()
            mount_delay.assert_called_once_with(
                self.app_id, self.user.id, str(volume.pk), {'web': '/data'})

    def test_release_deploy_schedules_json_arguments_after_commit(self, mock_requests):
        build = Build.objects.create(
            app=self.app,
            image='autotest/example',
            stack='heroku-18',
            sha='a' * 40,
            procfile={'web': 'node server.js', 'worker': 'node worker.js'},
        )
        release = Release.objects.create(
            version=2, app=self.app, config=self.app.config_set.latest(), build=build)
        with mock.patch('api.models.release.run_pipeline.delay') as pipeline_delay:
            with transaction.atomic():
                release.deploy(ptypes={'web', 'worker'}, force_deploy=True)
                pipeline_delay.assert_not_called()

        pipeline_delay.assert_called_once()
        release_id, ptypes, force_deploy, lock_token, app_id = pipeline_delay.call_args.args
        self.assertEqual(release_id, str(release.pk))
        self.assertEqual(app_id, str(self.app.pk))
        self.assertIsInstance(ptypes, list)
        self.assertEqual(set(ptypes), {'web', 'worker'})
        self.assertIs(force_deploy, True)
        self.assertIsInstance(lock_token, str)
        self.assertEqual(
            set(DeployLock(self.app.pk).locked(['web', 'worker'])), {'web', 'worker'})

    def test_release_deploy_transaction_error_does_not_leave_deploy_lock(self, mock_requests):
        release = self.create_deployable_release()
        with mock.patch('api.models.release.run_pipeline.delay') as pipeline_delay:
            with mock.patch('api.models.release.transaction.on_commit',
                            side_effect=RuntimeError('roll back deploy')):
                with self.assertRaisesRegex(RuntimeError, 'roll back deploy'):
                    release.deploy(ptypes={'web'}, force_deploy=True)

        pipeline_delay.assert_not_called()
        self.assertEqual(DeployLock(self.app.pk).locked(['web']), [])

    def test_release_deploy_outer_rollback_releases_deploy_lock(self, mock_requests):
        release = self.create_deployable_release()
        with mock.patch('api.models.release.run_pipeline.delay') as pipeline_delay:
            with self.assertRaisesRegex(RuntimeError, 'roll back deploy'):
                with release.pipeline_lock({'web'}, True) as pipeline_lock:
                    with transaction.atomic():
                        release.deploy(
                            ptypes={'web'}, force_deploy=True, pipeline_lock=pipeline_lock)
                        raise RuntimeError('roll back deploy')

        pipeline_delay.assert_not_called()
        self.assertEqual(DeployLock(self.app.pk).locked(['web']), [])

    def test_release_deploy_scheduling_failure_releases_deploy_lock(self, mock_requests):
        release = self.create_deployable_release()
        with mock.patch('api.models.release.run_pipeline.delay',
                        side_effect=RuntimeError('broker unavailable')):
            with self.assertRaisesRegex(RuntimeError, 'broker unavailable'):
                release.deploy(ptypes={'web'}, force_deploy=True)

        self.assertEqual(DeployLock(self.app.pk).locked(['web']), [])
