import requests_mock
from unittest import mock

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.core.management.base import CommandError
from django.contrib.auth import get_user_model
from django.test import override_settings
from rest_framework.exceptions import PermissionDenied

from api.exceptions import AlreadyExists, Conflict, DryccException, ServiceUnavailable
from api.management.commands.load_db_state_to_k8s import Command
from api.models.app import App
from api.models.build import Build
from api.models.certificate import Certificate
from api.models.config import Config
from api.models.domain import Domain
from api.models.gateway import Gateway, Route
from api.models.release import Release
from api.models.service import Service
from api.models.volume import Volume
from api.models.workspace import Workspace, WorkspaceMember
from api.permissions import HasAppAccess
from api.tests import adapter, DryccTestCase, TEST_ROOT
from api.views.app import AppViewSet
from scheduler import KubeException

User = get_user_model()


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppArchiveTest(DryccTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.workspace_id = self._ensure_workspace_admin(self._default_workspace_id())

    def tearDown(self):
        cache.clear()

    def _create_web_recovery_release(self, name):
        app = App.objects.get(id=self.create_app(name))
        App.objects.filter(pk=app.pk).update(structure={'web': 1})
        app.structure = {'web': 1}
        build = Build.objects.create(
            app=app, image='autotest/example', stack='heroku-18', sha='a' * 40,
            procfile={'web': 'node server.js'})
        release = Release.objects.create(
            version=2, app=app, config=app.config_set.latest(), build=build)
        return app, release

    def _missing_deployment_scheduler(self):
        response = mock.Mock(status_code=404)
        response.json.return_value = {'message': 'not found'}
        scheduler = mock.Mock()
        scheduler.deployment.get.return_value = response
        scheduler.deployment.in_progress.return_value = (False, False)
        return scheduler

    def test_archive_and_unarchive_app(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        archive_url = f'/v2/apps/{app_id}/archive'
        unarchive_url = f'/v2/apps/{app_id}/unarchive'

        response = self.client.post(archive_url)
        self.assertEqual(response.status_code, 204)
        app = App.objects.get(id=app_id)
        self.assertTrue(app.archived)

        response = self.client.post(archive_url)
        self.assertEqual(response.status_code, 409, response.data)

        response = self.client.post(unarchive_url)
        self.assertEqual(response.status_code, 204, response.data)
        app.refresh_from_db()
        self.assertFalse(app.archived)
        response = self.client.get(f'/v2/apps/{app_id}')
        self.assertFalse(response.data['archived'])

        response = self.client.post(unarchive_url)
        self.assertEqual(response.status_code, 409, response.data)

    def test_archived_app_rejects_regular_requests(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        app_url = f'/v2/apps/{app_id}'
        self.client.post(f'{app_url}/archive')

        response = self.client.get(app_url)
        self.assertEqual(response.status_code, 409, response.data)

        response = self.client.patch(app_url, {'workspace': self.workspace_id})
        self.assertEqual(response.status_code, 409, response.data)

    def test_archive_requires_workspace_admin(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        WorkspaceMember.objects.filter(
            workspace__id=self.workspace_id, user=self.user).update(role='member')

        response = self.client.post(f'/v2/apps/{app_id}/archive')

        self.assertEqual(response.status_code, 403, response.data)
        self.assertFalse(App.objects.get(id=app_id).archived)

    def test_archived_app_preserves_permission_responses(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        self.client.post(f'/v2/apps/{app_id}/archive')
        viewer = User.objects.get(username='autotest2')
        WorkspaceMember.objects.create(
            workspace=App.objects.get(id=app_id).workspace,
            user=viewer,
            role='viewer',
        )
        viewer_token = self.get_or_create_token(viewer)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + viewer_token)
        response = self.client.patch(f'/v2/apps/{app_id}', {'workspace': self.workspace_id})
        self.assertEqual(response.status_code, 403, response.data)

        other_user = User.objects.get(username='autotest3')
        other_token = self.get_or_create_token(other_user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + other_token)
        response = self.client.patch(f'/v2/apps/{app_id}', {'workspace': self.workspace_id})
        self.assertEqual(response.status_code, 404, response.data)

    def test_has_app_access_preserves_archived_error(self, mock_requests):
        try:
            from api.permissions import HasAppAccess
        except ImportError as error:
            self.fail(f'HasAppAccess is not implemented: {error}')
        app_id = self.create_app(workspace=self.workspace_id)
        app = App.objects.get(id=app_id)
        App.objects.filter(id=app_id).update(archived=True)
        app.refresh_from_db()
        viewset = AppViewSet()
        viewset.action = 'retrieve'
        request = mock.Mock(method='GET', user=self.user)

        with self.assertRaises(Conflict):
            HasAppAccess().has_object_permission(request, viewset, app)

    def test_has_app_access_checks_manager_workspace_status(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        app = App.objects.get(id=app_id)
        viewset = AppViewSet()
        viewset.action = 'retrieve'
        request = mock.Mock(method='GET', user=self.user)

        with mock.patch(
            'api.clients.ManagerAPI.get_workspace_status',
            return_value=(False, 'workspace inactive'),
        ) as get_workspace_status:
            with self.assertRaises(PermissionDenied) as error:
                HasAppAccess().has_object_permission(request, viewset, app)

        self.assertEqual(str(error.exception.detail), 'workspace inactive')
        get_workspace_status.assert_called_once_with(self.workspace_id)

    def test_workspace_object_checks_manager_workspace_status(self, mock_requests):
        workspace = Workspace.objects.get(id=self.workspace_id)
        viewset = AppViewSet()
        viewset.action = 'create'
        request = mock.Mock(method='POST', user=self.user)

        with mock.patch(
            'api.clients.ManagerAPI.get_workspace_status',
            return_value=(False, 'workspace inactive'),
        ) as get_workspace_status:
            with self.assertRaises(PermissionDenied) as error:
                HasAppAccess().has_object_permission(request, viewset, workspace)

        self.assertEqual(str(error.exception.detail), 'workspace inactive')
        get_workspace_status.assert_called_once_with(self.workspace_id)

        with mock.patch(
            'api.clients.ManagerAPI.get_workspace_status',
            return_value=(True, None),
        ):
            self.assertTrue(
                HasAppAccess().has_object_permission(request, viewset, workspace))

    def test_non_app_object_is_configuration_error(self, mock_requests):
        viewset = AppViewSet()
        viewset.action = 'retrieve'
        request = mock.Mock(method='GET', user=self.user)

        with self.assertRaises(ImproperlyConfigured):
            viewset.check_object_permissions(request, object())

    def test_archive_lifecycle_lock_failure_is_service_unavailable(self, mock_requests):
        app = App.objects.get(id=self.create_app('archive-lock-failure'))
        lifecycle_lock = mock.Mock()
        lifecycle_lock.acquire.return_value = False

        with (
            mock.patch.object(
                App, 'lifecycle_lock', autospec=True,
                return_value=lifecycle_lock),
            mock.patch('api.models.app.NamespaceArchiver') as archiver,
            self.assertRaises(ServiceUnavailable),
        ):
            app.archive()

        app.refresh_from_db()
        self.assertFalse(app.archived)
        archiver.assert_not_called()
        lifecycle_lock.release.assert_not_called()

    def test_unarchive_lifecycle_lock_failure_is_service_unavailable(self, mock_requests):
        app = App.objects.get(id=self.create_app('unarchive-lock-failure'))
        App.objects.filter(pk=app.pk).update(archived=True)
        app.archived = True
        lifecycle_lock = mock.Mock()
        lifecycle_lock.acquire.return_value = False

        with (
            mock.patch.object(
                App, 'lifecycle_lock', autospec=True,
                return_value=lifecycle_lock),
            mock.patch('api.models.app.NamespaceArchiver') as archiver,
            self.assertRaises(ServiceUnavailable),
        ):
            app.unarchive()

        app.refresh_from_db()
        self.assertTrue(app.archived)
        archiver.assert_not_called()
        lifecycle_lock.release.assert_not_called()

    def test_reconcile_lifecycle_lock_failure_is_not_a_skip(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-lock-failure'))
        lifecycle_lock = mock.Mock()
        lifecycle_lock.acquire.return_value = False

        with (
            mock.patch.object(
                App, 'lifecycle_lock', autospec=True,
                return_value=lifecycle_lock),
            mock.patch.object(
                App, '_ensure_infrastructure_to_k8s', autospec=True) as infrastructure,
            self.assertRaises(ServiceUnavailable),
        ):
            app.reconcile_to_k8s()

        infrastructure.assert_not_called()
        lifecycle_lock.release.assert_not_called()

    def test_archive_failures_keep_archived_state(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        app = App.objects.get(id=app_id)

        with mock.patch('api.models.app.NamespaceArchiver') as archiver_class:
            archiver = archiver_class.return_value
            archiver.archive.side_effect = KubeException('archive failed')
            response = self.client.post(f'/v2/apps/{app_id}/archive')
            self.assertEqual(response.status_code, 503, response.data)
            app.refresh_from_db()
            self.assertTrue(app.archived)

            archiver.unarchive.side_effect = KubeException('unarchive failed')
            response = self.client.post(f'/v2/apps/{app_id}/unarchive')
            self.assertEqual(response.status_code, 503, response.data)
            app.refresh_from_db()
            self.assertTrue(app.archived)

            archiver.unarchive.side_effect = None
            response = self.client.post(f'/v2/apps/{app_id}/unarchive')
            self.assertEqual(response.status_code, 204, response.data)
            app.refresh_from_db()
            self.assertFalse(app.archived)

    def test_archived_app_rejects_build_and_config_hooks(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        App.objects.filter(id=app_id).update(archived=True)
        data = {'receive_repo': app_id, 'receive_user': self.user.username}
        self.client.credentials(HTTP_AUTHORIZATION='Bearer test-token')

        response = self.client.post('/v2/hooks/build', data)
        self.assertEqual(response.status_code, 409, response.data)

        response = self.client.post('/v2/hooks/config', data)
        self.assertEqual(response.status_code, 409, response.data)

    def test_hooks_check_manager_workspace_status(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        data = {'receive_repo': app_id, 'receive_user': self.user.username}
        self.client.credentials(HTTP_AUTHORIZATION='Bearer test-token')

        with mock.patch(
            'api.clients.ManagerAPI.get_workspace_status',
            return_value=(False, 'workspace inactive'),
        ):
            response = self.client.post('/v2/hooks/build', data)
            self.assertEqual(response.status_code, 403, response.data)

            response = self.client.post('/v2/hooks/config', data)
            self.assertEqual(response.status_code, 403, response.data)

            response = self.client.get(f'/v2/hooks/keys/{app_id}/{self.user.username}/')
            self.assertEqual(response.status_code, 403, response.data)

    def test_archived_app_skips_state_sync_with_stale_model(self, mock_requests):
        app_id = self.create_app(workspace=self.workspace_id)
        App.objects.filter(id=app_id).update(archived=True)
        app = App.objects.get(id=app_id)
        app.archived = False

        with mock.patch('api.models.app.Release.latest') as latest:
            app.state_to_k8s()

        latest.assert_not_called()

    def test_reconcile_orchestrates_owned_resources_in_order(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-ordered'))
        Volume.objects.create(app=app, name='data', size='1G', path={'web': '/data'})
        Service.objects.create(
            app=app,
            name='ordered-service',
            ptype='web',
            ports=[{
                'name': 'http-80', 'port': 80, 'protocol': 'TCP', 'targetPort': 5000,
            }],
        )
        with open(f'{TEST_ROOT}/certs/autotest.example.com.cert') as cert_file:
            certificate_pem = cert_file.read()
        with open(f'{TEST_ROOT}/certs/autotest.example.com.key') as key_file:
            key_pem = key_file.read()
        certificate = Certificate.objects.create(
            app=app, name='ordered-cert', certificate=certificate_pem, key=key_pem)
        Domain.objects.create(
            app=app, domain='ordered.example.com', ptype='web', certificate=certificate)
        stages = []

        with (
            mock.patch.object(
                App, '_ensure_infrastructure_to_k8s', autospec=True,
                side_effect=lambda instance: stages.append('infrastructure')),
            mock.patch.object(
                Volume, 'reconcile_to_k8s', autospec=True,
                side_effect=lambda instance: stages.append('volume')),
            mock.patch.object(
                Service, 'reconcile_to_k8s', autospec=True,
                side_effect=lambda instance: stages.append('service')),
            mock.patch.object(
                App, 'refresh_networking', autospec=True,
                side_effect=lambda instance, **kwargs: stages.append('networking'),
            ) as refresh_networking,
            mock.patch.object(
                Certificate, 'reconcile_to_k8s', autospec=True,
                side_effect=lambda instance: stages.append('certificate')),
            mock.patch.object(
                App, 'state_to_k8s', autospec=True,
                side_effect=lambda instance: stages.append('deployment')),
            mock.patch.object(
                App, 'sync_autoscale', autospec=True,
                side_effect=lambda instance: stages.append('autoscale')),
        ):
            self.assertIsNone(app.reconcile_to_k8s())

        self.assertEqual(stages, [
            'infrastructure', 'volume', 'service', 'networking',
            'certificate', 'deployment', 'autoscale',
        ])
        refresh_networking.assert_called_once_with(
            app, issuer=True, certificate=True, gateways=True, routes=True,
            prune_routes=True)

    def test_reconcile_continues_stages_and_raises_first_failure(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-failures'))
        Volume.objects.create(app=app, name='data', size='1G', path={'web': '/data'})
        Service.objects.create(app=app, name='failure-service', ptype='web', ports=[])

        with (
            mock.patch.object(
                App, '_ensure_infrastructure_to_k8s', autospec=True,
                side_effect=ServiceUnavailable('infrastructure failed')),
            mock.patch.object(
                Volume, 'reconcile_to_k8s', autospec=True,
                side_effect=RuntimeError('volume failed')),
            mock.patch.object(Service, 'reconcile_to_k8s', autospec=True) as service,
            mock.patch.object(
                App, 'refresh_networking', autospec=True,
                side_effect=ServiceUnavailable('networking failed')),
            mock.patch.object(
                App, 'state_to_k8s', autospec=True,
                side_effect=ServiceUnavailable('deployment failed')) as deployment,
            mock.patch.object(
                App, 'sync_autoscale', autospec=True,
                side_effect=ServiceUnavailable('HPA failed')) as autoscale,
            mock.patch('api.models.app.logger.exception') as log_exception,
            self.assertRaises(ServiceUnavailable) as raised,
        ):
            app.reconcile_to_k8s()

        self.assertEqual(str(raised.exception), 'infrastructure failed')
        service.assert_called_once()
        deployment.assert_called_once()
        autoscale.assert_called_once()
        self.assertGreaterEqual(log_exception.call_count, 4)

    def test_reconcile_deployment_in_progress_is_not_a_failure(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-in-progress'))

        with (
            mock.patch.object(App, '_ensure_infrastructure_to_k8s', autospec=True),
            mock.patch.object(App, 'refresh_networking', autospec=True),
            mock.patch.object(
                App, 'state_to_k8s', autospec=True,
                side_effect=AlreadyExists('deployment in progress')),
            mock.patch.object(App, 'sync_autoscale', autospec=True) as autoscale,
        ):
            self.assertIsNone(app.reconcile_to_k8s())

        autoscale.assert_called_once()

    def test_reconcile_skips_stale_archived_app(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-archived'))
        App.objects.filter(pk=app.pk).update(archived=True)
        app.archived = False

        with (
            mock.patch.object(
                App, '_ensure_infrastructure_to_k8s', autospec=True) as infrastructure,
            mock.patch.object(App, 'refresh_networking', autospec=True) as networking,
            mock.patch.object(App, 'state_to_k8s', autospec=True) as deployment,
            mock.patch.object(App, 'sync_autoscale', autospec=True) as autoscale,
        ):
            self.assertIsNone(app.reconcile_to_k8s())

        self.assertTrue(app.archived)
        infrastructure.assert_not_called()
        networking.assert_not_called()
        deployment.assert_not_called()
        autoscale.assert_not_called()

    def test_state_to_k8s_rejects_deployment_get_failure(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-get-failure'))
        App.objects.filter(pk=app.pk).update(structure={'web': 1})
        app.structure = {'web': 1}
        response = mock.Mock(status_code=500)
        response.json.return_value = {'message': 'cluster unavailable'}
        scheduler = mock.Mock()
        scheduler.deployment.get.return_value = response

        with (
            mock.patch.object(Release, 'latest', return_value=mock.Mock(build=object())),
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(App, 'deploy', autospec=True) as deploy,
            self.assertRaises(ServiceUnavailable),
        ):
            app.state_to_k8s()

        deploy.assert_not_called()

    def test_state_to_k8s_allows_missing_zero_replica_deployment(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-zero-replicas'))
        App.objects.filter(pk=app.pk).update(structure={'web': 0})
        app.structure = {'web': 0}
        response = mock.Mock(status_code=404)
        response.json.return_value = {'message': 'not found'}
        scheduler = mock.Mock()
        scheduler.deployment.get.return_value = response

        with (
            mock.patch.object(Release, 'latest', return_value=mock.Mock(build=object())),
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(App, 'deploy', autospec=True) as deploy,
        ):
            self.assertIsNone(app.state_to_k8s())

        deploy.assert_not_called()

    def test_reconcile_missing_deployment_preserves_structure(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-preserve-structure'))
        structure = {'web': 1, 'worker': 0}
        App.objects.filter(pk=app.pk).update(structure=structure)
        app.structure = dict(structure)
        app.appsettings_set.update(autodeploy=True)
        build = Build.objects.create(
            app=app, image='autotest/example', stack='heroku-18', sha='a' * 40,
            procfile={'web': 'node server.js'})
        release = Release.objects.create(
            version=2, app=app, config=app.config_set.latest(), build=build)
        self.assertNotEqual(set(release.ptypes), set(app.structure))
        response = mock.Mock(status_code=404)
        response.json.return_value = {'message': 'not found'}
        scheduler = mock.Mock()
        scheduler.deployment.get.return_value = response
        lifecycle_lock = mock.Mock()
        lifecycle_lock.acquire.return_value = True

        with (
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(App, '_ensure_infrastructure_to_k8s', autospec=True),
            mock.patch.object(App, 'refresh_networking', autospec=True),
            mock.patch.object(App, 'sync_autoscale', autospec=True),
            mock.patch.object(
                App, 'lifecycle_lock', autospec=True,
                return_value=lifecycle_lock) as lifecycle,
            mock.patch.object(
                App, 'create', autospec=True,
                side_effect=AssertionError('reconciliation initialized App')),
            mock.patch.object(App, '_deploy', autospec=True) as deploy,
            mock.patch.object(
                App, 'deploy', autospec=True,
                side_effect=AssertionError('reconciliation called normal deploy')),
            mock.patch.object(
                Release, 'deploy', autospec=True,
                side_effect=AssertionError('reconciliation called Release.deploy')),
            mock.patch.object(
                App, '_merge_structure', autospec=True,
                side_effect=AssertionError('reconciliation merged App.structure')),
        ):
            app.reconcile_to_k8s()

        lifecycle.assert_called_once_with(app)
        lifecycle_lock.acquire.assert_called_once_with()
        lifecycle_lock.release.assert_called_once_with()
        deploy.assert_called_once()
        self.assertEqual(app.structure, structure)
        self.assertEqual(App.objects.get(pk=app.pk).structure, structure)

    def test_reconcile_missing_deployment_rejects_missing_limit_without_writes(
            self, mock_requests):
        app, release = self._create_web_recovery_release('reconcile-missing-limit')
        config = release.config
        limits = {ptype: plan for ptype, plan in config.limits.items() if ptype != 'web'}
        Config.objects.filter(pk=config.pk).update(limits=limits)
        config.refresh_from_db()
        before = (dict(config.limits), config.updated)
        scheduler = self._missing_deployment_scheduler()

        with (
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(App, '_ensure_infrastructure_to_k8s', autospec=True),
            mock.patch.object(App, 'refresh_networking', autospec=True),
            mock.patch.object(App, 'sync_autoscale', autospec=True) as autoscale,
            mock.patch.object(App, 'verify_http_health', autospec=True),
            mock.patch.object(Service, 'reconcile_to_k8s', autospec=True),
            mock.patch.object(Gateway, 'refresh_to_k8s', autospec=True),
            mock.patch.object(Route, 'refresh_to_k8s', autospec=True),
            self.assertRaises(DryccException) as raised,
        ):
            app.reconcile_to_k8s()

        self.assertIn('web', str(raised.exception))
        autoscale.assert_called_once()
        scheduler.deploy.assert_not_called()
        config.refresh_from_db()
        self.assertEqual((config.limits, config.updated), before)

    def test_reconcile_missing_web_deployment_does_not_create_default_networking(
            self, mock_requests):
        app, _ = self._create_web_recovery_release('reconcile-no-default-networking')
        scheduler = self._missing_deployment_scheduler()

        with (
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(App, 'verify_http_health', autospec=True),
            mock.patch.object(Service, 'reconcile_to_k8s', autospec=True),
            mock.patch.object(Gateway, 'refresh_to_k8s', autospec=True),
            mock.patch.object(Route, 'refresh_to_k8s', autospec=True),
        ):
            self.assertIsNone(app.state_to_k8s())

        scheduler.deploy.assert_called_once()
        self.assertEqual(
            (
                Service.objects.filter(app=app, name=app.id).count(),
                Gateway.objects.filter(app=app, name=app.id).count(),
                Route.objects.filter(app=app, name=app.id).count(),
            ),
            (0, 0, 0),
        )

    def test_reconcile_missing_web_deployment_does_not_save_drifted_default_networking(
            self, mock_requests):
        app, _ = self._create_web_recovery_release('reconcile-drifted-networking')
        service = Service.objects.create(
            app=app,
            name=app.id,
            ptype='web',
            ports=[{
                'name': 'tcp-80', 'port': 80, 'protocol': 'TCP', 'targetPort': 5001,
            }],
        )
        gateway = Gateway.objects.create(
            app=app, name=app.id, ports=[{'port': 80, 'protocol': 'HTTP'}])
        route = Route.objects.create(
            app=app,
            kind='HTTPRoute',
            name=app.id,
            parent_refs=[{'name': app.id, 'port': 80}],
            rules=[{'backendRefs': [{
                'kind': 'Service', 'name': app.id, 'port': 80, 'weight': 100,
            }]}],
        )
        Gateway.objects.filter(pk=gateway.pk).update(ports=[
            {'port': 80, 'protocol': 'HTTP'},
            {'port': 443, 'protocol': 'HTTPS'},
        ])
        Route.objects.filter(pk=route.pk).update(parent_refs=[
            {'name': app.id, 'port': 80},
            {'name': app.id, 'port': 443},
        ])
        for instance in (service, gateway, route):
            instance.refresh_from_db()
        before = (
            service.updated, service.ports,
            gateway.updated, gateway.ports,
            route.updated, route.parent_refs,
        )
        scheduler = self._missing_deployment_scheduler()

        with (
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(App, 'verify_http_health', autospec=True),
            mock.patch.object(Service, 'reconcile_to_k8s', autospec=True),
            mock.patch.object(Gateway, 'refresh_to_k8s', autospec=True),
            mock.patch.object(Route, 'refresh_to_k8s', autospec=True),
        ):
            self.assertIsNone(app.state_to_k8s())

        scheduler.deploy.assert_called_once()
        for instance in (service, gateway, route):
            instance.refresh_from_db()
        after = (
            service.updated, service.ports,
            gateway.updated, gateway.ports,
            route.updated, route.parent_refs,
        )
        self.assertEqual(after, before)

    def test_reconcile_does_not_reset_existing_deployment_replicas(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-existing'))
        App.objects.filter(pk=app.pk).update(structure={'web': 2})
        app.structure = {'web': 2}
        response = mock.Mock(status_code=200)
        response.json.return_value = {'spec': {'replicas': 7}}
        scheduler = mock.Mock()
        scheduler.deployment.get.return_value = response

        with (
            mock.patch.object(Release, 'latest', return_value=mock.Mock(build=object())),
            mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock, return_value=scheduler),
            mock.patch.object(App, '_ensure_infrastructure_to_k8s', autospec=True),
            mock.patch.object(App, 'refresh_networking', autospec=True),
            mock.patch.object(App, 'sync_autoscale', autospec=True),
            mock.patch.object(App, 'deploy', autospec=True) as deploy,
        ):
            app.reconcile_to_k8s()

        deploy.assert_not_called()
        scheduler.deployment.patch.assert_not_called()
        scheduler.deployment.scale.assert_not_called()

    def test_load_db_state_reconciles_only_active_apps(self, mock_requests):
        active_id = self.create_app(workspace=self.workspace_id)
        archived_id = self.create_app(workspace=self.workspace_id)
        App.objects.filter(id=archived_id).update(archived=True)
        reconciled_ids = []

        def reconcile(app):
            reconciled_ids.append(app.id)

        with mock.patch.object(App, 'reconcile_to_k8s', create=True, new=reconcile):
            Command().handle()

        self.assertIn(active_id, reconciled_ids)
        self.assertNotIn(archived_id, reconciled_ids)

    def test_load_db_state_does_not_save_or_change_app(self, mock_requests):
        app = App.objects.get(id=self.create_app(workspace=self.workspace_id))
        before = (app.updated, dict(app.structure), app.archived, app.workspace_id)

        with mock.patch.object(
                App, 'save', autospec=True,
                side_effect=AssertionError('daily reconciliation saved App')):
            Command().handle()

        app.refresh_from_db()
        self.assertEqual(
            (app.updated, app.structure, app.archived, app.workspace_id), before)

    def test_load_db_state_reads_apps_from_default(self, mock_requests):
        self.create_app(workspace=self.workspace_id)
        router = mock.Mock()
        router.db_for_read.return_value = 'default'
        router.db_for_write.return_value = 'default'

        with (
            override_settings(DATABASE_ROUTERS=[router]),
            mock.patch.object(App.objects, 'using', wraps=App.objects.using) as using,
            mock.patch.object(App, 'reconcile_to_k8s', create=True, new=lambda app: None),
        ):
            Command().handle()

        using.assert_called_once_with('default')
        router.db_for_read.assert_not_called()

    def test_load_db_state_isolates_unknown_failures(self, mock_requests):
        first = self.create_app('reconcile-a', workspace=self.workspace_id)
        second = self.create_app('reconcile-b', workspace=self.workspace_id)
        calls = []

        def reconcile(app):
            calls.append(app.id)
            if app.id == first:
                raise RuntimeError('unexpected reconciliation failure')

        with (
            mock.patch.object(App, 'reconcile_to_k8s', create=True, new=reconcile),
            self.assertRaises(CommandError),
        ):
            Command().handle()

        self.assertEqual(calls, [first, second])

    def test_load_db_state_missing_default_release_is_not_recreated(self, mock_requests):
        app = App.objects.get(id=self.create_app('reconcile-no-release'))
        Release.objects.filter(app=app).delete()

        with self.assertRaises(CommandError):
            Command().handle()

        self.assertFalse(Release.objects.filter(app=app).exists())

    def test_load_db_state_reports_reconcile_failure(self, mock_requests):
        self.create_app(workspace=self.workspace_id)

        with (
            mock.patch.object(
                App, 'reconcile_to_k8s', create=True,
                side_effect=ServiceUnavailable('HPA unavailable')),
            self.assertRaises(CommandError),
        ):
            Command().handle()
