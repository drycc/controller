import json
import queue
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import requests_mock
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection

from api.exceptions import ServiceUnavailable
from api.locks import SessionAdvisoryLock
from api.models.app import App
from api.models.build import Build
from api.models.release import Release
from api.tests import adapter, DryccTransactionTestCase

User = get_user_model()


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppArchiveReconcileRaceTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.workspace_id = self._ensure_workspace_admin(self._default_workspace_id())

    def tearDown(self):
        cache.clear()
        connection.close()

    def _create_web_recovery_release(self, name):
        app = App.objects.get(id=self.create_app(name, workspace=self.workspace_id))
        App.objects.filter(pk=app.pk).update(structure={'web': 1})
        app.structure = {'web': 1}
        build = Build.objects.create(
            app=app, image='autotest/example', stack='heroku-18', sha='a' * 40,
            procfile={'web': 'node server.js'})
        Release.objects.create(
            version=2, app=app, config=app.config_set.latest(), build=build)
        return app

    def _run_archive_contender(self, app, before_create, archive_attempt_finished):
        original_acquire = SessionAdvisoryLock.acquire

        def bounded_archive_acquire(lock, blocking=True, timeout=120):
            if threading.current_thread().name == 'archive-contender':
                timeout = min(timeout, 0.05)
            return original_acquire(lock, blocking=blocking, timeout=timeout)

        def reconcile():
            try:
                App.objects.get(pk=app.pk).reconcile_to_k8s()
            finally:
                connection.close()

        def archive():
            threading.current_thread().name = 'archive-contender'
            try:
                App.objects.get(pk=app.pk).archive()
                error = None
            except Exception as exc:
                error = exc
            finally:
                connection.close()
                archive_attempt_finished.put(True)
            return error

        with (
            mock.patch.object(
                SessionAdvisoryLock, 'acquire', new=bounded_archive_acquire),
            mock.patch.object(App, '_ensure_infrastructure_to_k8s', autospec=True),
            mock.patch.object(App, 'refresh_networking', autospec=True),
            ThreadPoolExecutor(max_workers=2) as executor,
        ):
            reconcile_future = executor.submit(reconcile)
            self.assertTrue(before_create.wait(timeout=10))
            archive_future = executor.submit(archive)
            reconcile_future.result(timeout=30)
            archive_error = archive_future.result(timeout=10)

        self.assertTrue(
            archive_error is None or isinstance(archive_error, ServiceUnavailable),
            archive_error)
        app = App.objects.get(pk=app.pk)
        if not app.archived:
            # A contender rejected while reconcile holds the lock retries afterwards.
            app.archive()
        app.refresh_from_db()
        self.assertTrue(app.archived)
        return app

    def test_archive_cannot_race_missing_deployment_repair(self, mock_requests):
        app = self._create_web_recovery_release('archive-reconcile-deployment')
        scheduler = app.scheduler
        original_deploy = scheduler.deploy
        before_create = threading.Event()
        archive_attempt_finished = queue.Queue()

        def deploy_after_archive_attempt(*args, **kwargs):
            before_create.set()
            self.assertTrue(archive_attempt_finished.get(timeout=10))
            return original_deploy(*args, **kwargs)

        with (
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(
                scheduler, 'deploy', side_effect=deploy_after_archive_attempt),
        ):
            app = self._run_archive_contender(
                app, before_create, archive_attempt_finished)

        deployment = scheduler.deployment.get(app.id, f'{app.id}-web').json()
        self.assertEqual(deployment['spec']['replicas'], 0)
        restore = json.loads(deployment['metadata']['annotations']['drycc.dev/archive'])
        self.assertEqual(restore, {'spec': {'replicas': 1}})

    def test_archive_cannot_race_missing_hpa_repair(self, mock_requests):
        app = App.objects.get(id=self.create_app(
            'archive-reconcile-hpa', workspace=self.workspace_id))
        app.appsettings_set.update(autoscale={
            'web': {'min': 1, 'max': 3, 'cpu_percent': 50},
        })
        scheduler = app.scheduler
        original_create = scheduler.hpa.create
        before_create = threading.Event()
        archive_attempt_finished = queue.Queue()

        def create_after_archive_attempt(*args, **kwargs):
            before_create.set()
            self.assertTrue(archive_attempt_finished.get(timeout=10))
            return original_create(*args, **kwargs)

        with (
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(
                scheduler.hpa, 'create', side_effect=create_after_archive_attempt),
        ):
            app = self._run_archive_contender(
                app, before_create, archive_attempt_finished)

        hpa = scheduler.hpa.get(
            app.id, f'{app.id}-web', api_version='autoscaling/v2').json()
        self.assertEqual(hpa['spec']['minReplicas'], 1)
        self.assertEqual(hpa['spec']['maxReplicas'], 3)
        self.assertEqual(
            hpa['spec'].get('behavior', {}).get('scaleUp', {}).get('selectPolicy'),
            'Disabled')
        restore = json.loads(hpa['metadata']['annotations']['drycc.dev/archive'])
        self.assertEqual(restore, {'spec': {'behavior': {'scaleUp': None}}})
