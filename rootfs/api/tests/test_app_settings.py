from unittest import mock

import requests_mock

from django.core.cache import cache
from django.contrib.auth import get_user_model
from django.db import transaction

from api.exceptions import ServiceUnavailable
from api.models.app import App
from api.tests import adapter, DryccTransactionTestCase
from scheduler import KubeException, KubeHTTPException

User = get_user_model()


@requests_mock.Mocker(real_http=True, adapter=adapter)
class TestAppSettings(DryccTransactionTestCase):
    """Tests setting and updating config values"""

    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)

    def tearDown(self):
        # make sure every test has a clean slate for k8s mocking
        cache.clear()

    def test_settings_bool(self, mock_requests):
        """
        Create an application with the routable flag turned on or off
        """
        # create app, expecting routable to be true
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        self.assertTrue(app.appsettings_set.latest().routable)
        self.assertTrue(app.appsettings_set.latest().autodeploy)
        self.assertTrue(app.appsettings_set.latest().autorollback)
        # Set routable to false
        response = self.client.post(
            f'/v2/apps/{app.id}/settings',
            {'routable': False}
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertFalse(app.appsettings_set.latest().routable)
        self.assertTrue(app.appsettings_set.latest().autodeploy)
        self.assertTrue(app.appsettings_set.latest().autorollback)

        # Set autodeploy to false
        response = self.client.post(
            f'/v2/apps/{app.id}/settings',
            {'autodeploy': False}
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertFalse(app.appsettings_set.latest().routable)
        self.assertFalse(app.appsettings_set.latest().autodeploy)
        self.assertTrue(app.appsettings_set.latest().autorollback)

        # Set autorollback to false
        response = self.client.post(
            f'/v2/apps/{app.id}/settings',
            {'autorollback': False}
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertFalse(app.appsettings_set.latest().routable)
        self.assertFalse(app.appsettings_set.latest().autodeploy)
        self.assertFalse(app.appsettings_set.latest().autorollback)

        # Set autorollback to true
        response = self.client.post(
            f'/v2/apps/{app.id}/settings',
            {'autorollback': True}
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertFalse(app.appsettings_set.latest().routable)
        self.assertFalse(app.appsettings_set.latest().autodeploy)
        self.assertTrue(app.appsettings_set.latest().autorollback)

        # Set autodeploy to true
        response = self.client.post(
            f'/v2/apps/{app.id}/settings',
            {'autodeploy': True}
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertFalse(app.appsettings_set.latest().routable)
        self.assertTrue(app.appsettings_set.latest().autodeploy)
        self.assertTrue(app.appsettings_set.latest().autorollback)

        # Set routable to false
        response = self.client.post(
            f'/v2/apps/{app.id}/settings',
            {'routable': True}
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertTrue(app.appsettings_set.latest().routable)
        self.assertTrue(app.appsettings_set.latest().autodeploy)
        self.assertTrue(app.appsettings_set.latest().autorollback)

    def test_autoscale(self, mock_requests):
        """
        Test that autoscale can be applied
        """
        app_id = self.create_app()

        # create an autoscaling rule
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}}
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            scale
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertIn('cmd', response.data['autoscale'])
        self.assertEqual(response.data['autoscale'], scale['autoscale'])
        app = App.objects.get(id=app_id)
        self.assertEqual(app.scheduler.hpa.get(app_id, f'{app_id}-cmd').status_code, 200)

        # update
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 8, 'cpu_percent': 45}}}
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            scale
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertIn('cmd', response.data['autoscale'])
        self.assertEqual(response.data['autoscale'], scale['autoscale'])

        # create
        scale = {'autoscale': {'worker': {'min': 2, 'max': 5, 'cpu_percent': 45}}}
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            scale
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertIn('worker', response.data['autoscale'])
        self.assertEqual(response.data['autoscale']['worker'], scale['autoscale']['worker'])

        # check that the cmd proc type is still there
        self.assertIn('cmd', response.data['autoscale'])

        # check that config fails if trying to unset non-existing proc type
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            {'autoscale': {'invalid-proctype': None}})
        self.assertEqual(response.status_code, 422, response.data)
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            {'autoscale': {'invalid_proctype': None}})
        self.assertEqual(response.status_code, 400, response.data)

        # remove a proc type
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            {'autoscale': {'worker': None}})
        self.assertEqual(response.status_code, 201, response.data)
        self.assertNotIn('worker', response.data['autoscale'])
        self.assertIn('cmd', response.data['autoscale'])

        # remove another proc type
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            {'autoscale': {'cmd': None}})
        self.assertEqual(response.status_code, 201, response.data)
        self.assertNotIn('cmd', response.data['autoscale'])

    def test_sync_autoscale_recreates_missing_hpa(self, mock_requests):
        app_id = self.create_app()
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}}
        response = self.client.post(f'/v2/apps/{app_id}/settings', scale)
        self.assertEqual(response.status_code, 201, response.data)
        app = App.objects.get(id=app_id)
        name = f'{app_id}-cmd'
        app.scheduler.hpa.delete(app_id, name)

        app.sync_autoscale()

        hpa = app.scheduler.hpa.get(app_id, name).json()
        self.assertEqual(hpa['spec']['minReplicas'], 2)
        self.assertEqual(hpa['spec']['maxReplicas'], 5)
        self.assertEqual(hpa['spec']['targetCPUUtilizationPercentage'], 45)

    def test_sync_autoscale_restores_drifted_hpa(self, mock_requests):
        app_id = self.create_app()
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}}
        response = self.client.post(f'/v2/apps/{app_id}/settings', scale)
        self.assertEqual(response.status_code, 201, response.data)
        app = App.objects.get(id=app_id)
        name = f'{app_id}-cmd'
        target = {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                  'metadata': {'name': name}}
        app.scheduler.hpa.update(
            app_id, name, app_type='cmd', target=target,
            min=4, max=9, cpu_percent=80)

        app.sync_autoscale()

        hpa = app.scheduler.hpa.get(app_id, name).json()
        self.assertEqual(hpa['spec']['minReplicas'], 2)
        self.assertEqual(hpa['spec']['maxReplicas'], 5)
        self.assertEqual(hpa['spec']['targetCPUUtilizationPercentage'], 45)

    def test_sync_autoscale_preserves_unmanaged_hpa_fields(self, mock_requests):
        app_id = self.create_app()
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}}
        response = self.client.post(f'/v2/apps/{app_id}/settings', scale)
        self.assertEqual(response.status_code, 201, response.data)
        app = App.objects.get(id=app_id)
        name = f'{app_id}-cmd'
        behavior = {'scaleUp': {'selectPolicy': 'Disabled'}}
        metrics = [{
            'type': 'Resource',
            'resource': {
                'name': 'cpu',
                'target': {'type': 'Utilization', 'averageUtilization': 65},
            },
        }]
        status = {'conditions': [], 'currentReplicas': 2, 'desiredReplicas': 3}
        archive = '{"spec":{"behavior":{"scaleUp":null}}}'
        app.scheduler.hpa.patch(
            app_id,
            name,
            api_version='autoscaling/v2',
            manifest={
                'metadata': {
                    'labels': {'example.com/owner': 'platform'},
                    'annotations': {
                        'drycc.dev/archive': archive,
                        'example.com/owner': 'platform',
                    },
                },
                'spec': {'behavior': behavior, 'metrics': metrics},
                'status': status,
            },
        )
        before = app.scheduler.hpa.get(app_id, name).json()
        self.assertEqual(
            before['metadata']['annotations'].get('drycc.dev/archive'), archive)

        app.sync_autoscale()

        hpa = app.scheduler.hpa.get(app_id, name).json()
        self.assertEqual(hpa['spec']['minReplicas'], 2)
        self.assertEqual(hpa['spec']['maxReplicas'], 5)
        self.assertEqual(hpa['spec']['targetCPUUtilizationPercentage'], 45)
        self.assertEqual(hpa['spec'].get('behavior'), behavior)
        self.assertEqual(hpa['spec'].get('metrics'), metrics)
        self.assertEqual(hpa.get('status'), status)
        self.assertEqual(
            hpa['metadata']['labels'].get('example.com/owner'), 'platform')
        self.assertEqual(
            hpa['metadata']['annotations'].get('drycc.dev/archive'), archive, hpa)
        self.assertEqual(
            hpa['metadata']['annotations'].get('example.com/owner'), 'platform')

    def test_sync_autoscale_skips_stale_archived_app(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        App.objects.filter(id=app_id).update(archived=True)
        app.archived = False
        response = mock.Mock(status_code=200)
        response.json.return_value = {'items': []}
        scheduler = mock.Mock()
        scheduler.hpa.get.return_value = response

        with mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock,
                return_value=scheduler):
            app.sync_autoscale()

        scheduler.hpa.get.assert_not_called()
        scheduler.hpa.create.assert_not_called()
        scheduler.hpa.patch.assert_not_called()
        scheduler.hpa.delete.assert_not_called()

    def test_sync_autoscale_removes_unconfigured_hpa(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        name = f'{app_id}-worker'
        target = {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                  'metadata': {'name': name}}
        app.scheduler.hpa.create(
            app_id, name, app_type='worker', target=target,
            min=2, max=5, cpu_percent=45)

        app.sync_autoscale()

        response = app.scheduler.hpa.get(app_id, name, ignore_exception=True)
        self.assertEqual(response.status_code, 404)

    def test_sync_autoscale_translates_kubernetes_failure(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        scheduler = mock.Mock()
        scheduler.hpa.get.side_effect = KubeException('connection failed')

        with mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock,
                return_value=scheduler), \
                self.assertRaises(ServiceUnavailable):
            app.sync_autoscale()

    def test_sync_autoscale_propagates_create_failure(self, mock_requests):
        app_id = self.create_app()
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}}
        response = self.client.post(f'/v2/apps/{app_id}/settings', scale)
        self.assertEqual(response.status_code, 201, response.data)
        app = App.objects.get(id=app_id)
        scheduler = app.scheduler
        scheduler.hpa.delete(app_id, f'{app_id}-cmd')

        with mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock,
                return_value=scheduler), \
                mock.patch.object(
                    scheduler.hpa, 'create',
                    side_effect=KubeException('create failed')), \
                self.assertRaises(ServiceUnavailable) as raised:
            app.sync_autoscale()

        self.assertIn('create failed', str(raised.exception))

    def test_sync_autoscale_propagates_patch_failure(self, mock_requests):
        app_id = self.create_app()
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}}
        response = self.client.post(f'/v2/apps/{app_id}/settings', scale)
        self.assertEqual(response.status_code, 201, response.data)
        app = App.objects.get(id=app_id)
        scheduler = app.scheduler

        with mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock,
                return_value=scheduler), \
                mock.patch.object(
                    scheduler.hpa, 'patch',
                    side_effect=KubeException('patch failed')), \
                self.assertRaises(ServiceUnavailable) as raised:
            app.sync_autoscale()

        self.assertIn('patch failed', str(raised.exception))

    def test_sync_autoscale_propagates_stale_delete_failure(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        name = f'{app_id}-worker'
        target = {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                  'metadata': {'name': name}}
        scheduler = app.scheduler
        scheduler.hpa.create(
            app_id, name, app_type='worker', target=target,
            min=2, max=5, cpu_percent=45)

        with mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock,
                return_value=scheduler), \
                mock.patch.object(
                    scheduler.hpa, 'delete',
                    side_effect=KubeException('delete failed')), \
                self.assertRaises(ServiceUnavailable) as raised:
            app.sync_autoscale()

        self.assertIn('delete failed', str(raised.exception))

    def test_sync_autoscale_accepts_already_absent_hpa(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        name = f'{app_id}-worker'
        target = {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                  'metadata': {'name': name}}
        scheduler = app.scheduler
        scheduler.hpa.create(
            app_id, name, app_type='worker', target=target,
            min=2, max=5, cpu_percent=45)
        get = scheduler.hpa.get
        delete = scheduler.hpa.delete

        def get_then_delete(namespace, hpa_name=None, **kwargs):
            response = get(namespace, hpa_name, **kwargs)
            if hpa_name is None:
                delete(namespace, name)
            return response

        with mock.patch.object(
                App, 'scheduler', new_callable=mock.PropertyMock,
                return_value=scheduler), \
                mock.patch.object(scheduler.hpa, 'get', side_effect=get_then_delete):
            app.sync_autoscale()

        response = scheduler.hpa.get(app_id, name, ignore_exception=True)
        self.assertEqual(response.status_code, 404)
        self.assertFalse(app.appsettings_set.latest().autoscale)

    def test_failed_autoscale_can_be_retried(self, mock_requests):
        app_id = self.create_app()
        settings_url = f'/v2/apps/{app_id}/settings'
        scale = {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}}

        with mock.patch.object(
                App, 'autoscale', side_effect=ServiceUnavailable('HPA unavailable')):
            response = self.client.post(settings_url, scale)

        self.assertEqual(response.status_code, 503, response.data)
        app = App.objects.get(id=app_id)
        self.assertEqual(app.appsettings_set.latest().autoscale, {})

        response = self.client.post(settings_url, scale)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(
            app.scheduler.hpa.get(app_id, f'{app_id}-cmd').status_code, 200)

    def test_routable_and_autoscale_failures_compensate_independently(self, mock_requests):
        scale = {'min': 2, 'max': 5, 'cpu_percent': 45}
        for network_fails, autoscale_fails in ((True, False), (False, True), (True, True)):
            with self.subTest(network_fails=network_fails, autoscale_fails=autoscale_fails):
                app_id = self.create_app()
                url = f'/v2/apps/{app_id}/settings'
                data = {'routable': False, 'autoscale': {'cmd': scale}}
                network_error = ServiceUnavailable('network refresh unavailable')
                autoscale_error = ServiceUnavailable('HPA unavailable')
                with mock.patch.object(
                        App, 'refresh_networking',
                        side_effect=network_error if network_fails else None) as refresh, \
                        mock.patch.object(
                            App, 'autoscale',
                            side_effect=autoscale_error if autoscale_fails else None) as autoscale:
                    response = self.client.post(url, data)

                self.assertEqual(response.status_code, 503, response.data)
                refresh.assert_called_once()
                autoscale.assert_called_once()
                settings = App.objects.get(id=app_id).appsettings_set.latest()
                self.assertIs(settings.routable, network_fails)
                self.assertEqual(settings.autoscale, {} if autoscale_fails else {'cmd': scale})

                response = self.client.post(url, data)

                self.assertEqual(response.status_code, 201, response.data)
                settings = App.objects.get(id=app_id).appsettings_set.latest()
                self.assertFalse(settings.routable)
                self.assertEqual(settings.autoscale, {'cmd': scale})

    def test_autoscale_waits_for_remaining_settings_validation(self, mock_requests):
        app_id = self.create_app()
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            {
                'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}},
                'label': {'missing': None},
            },
        )

        self.assertEqual(response.status_code, 422, response.data)
        app = App.objects.get(id=app_id)
        with self.assertRaises(KubeHTTPException) as missing:
            app.scheduler.hpa.get(app_id, f'{app_id}-cmd')
        self.assertEqual(missing.exception.response.status_code, 404)

    def test_autoscale_rollback_does_not_change_kubernetes(self, mock_requests):
        app_id = self.create_app()
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                response = self.client.post(
                    f'/v2/apps/{app_id}/settings',
                    {'autoscale': {'cmd': {'min': 2, 'max': 5, 'cpu_percent': 45}}},
                )
                self.assertEqual(response.status_code, 201, response.data)
                raise RuntimeError('force rollback')

        app = App.objects.get(id=app_id)
        with self.assertRaises(KubeHTTPException) as missing:
            app.scheduler.hpa.get(app_id, f'{app_id}-cmd')
        self.assertEqual(missing.exception.response.status_code, 404)
        self.assertNotIn('cmd', app.appsettings_set.latest().autoscale)

    def test_invalid_autoscale_rules_are_not_persisted(self, mock_requests):
        rules = [
            {'run': {'min': 2, 'max': 5, 'cpu_percent': 45}},
            {'cmd': {'min': 0, 'max': 5, 'cpu_percent': 45}},
            {'cmd': {'min': 6, 'max': 5, 'cpu_percent': 45}},
        ]
        for autoscale in rules:
            with self.subTest(autoscale=autoscale):
                app_id = self.create_app()
                response = self.client.post(
                    f'/v2/apps/{app_id}/settings', {'autoscale': autoscale})

                self.assertEqual(response.status_code, 400, response.data)
                app = App.objects.get(id=app_id)
                self.assertEqual(app.appsettings_set.latest().autoscale, {})

    def test_autoscale_validations(self, mock_requests):
        """
        Test that autoscale validations work
        """
        app_id = self.create_app()

        # Set one of the values that require a numeric value to a string
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            {'autoscale': {'cmd': {'min': 4, 'max': 5, 'cpu_percent': "t"}}}
        )
        self.assertEqual(response.status_code, 400, response.data)

        # Don't set one of the mandatory value
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            {'autoscale': {'cmd': {'min': 4, 'cpu_percent': 45}}}
        )
        self.assertEqual(response.status_code, 400, response.data)

    def test_settings_labels(self, mock_requests):
        """
        Test that labels can be applied
        """
        app_id = self.create_app()

        # create
        base_labels = {
            'label':
                {
                    'git_repo': 'https://github.com/drycc/controller',
                    'team': 'frontend',
                    'empty': ''
                }
        }
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            base_labels
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['label'], base_labels['label'])

        # update
        labels = {'label': {'team': 'backend'}}
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            labels
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['label']['team'], labels['label']['team'])
        self.assertEqual(response.data['label']['git_repo'], base_labels['label']['git_repo'])
        self.assertEqual(response.data['label']['empty'], base_labels['label']['empty'])

        # remove
        labels = {'label': {'git_repo': None}}
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            labels
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['label']['team'], 'backend')
        self.assertFalse('git_repo' in response.data['label'])
        self.assertEqual(response.data['label']['empty'], base_labels['label']['empty'])

        # error on remove non-exist label
        labels = {'label': {'git_repo': None}}
        response = self.client.post(
            f'/v2/apps/{app_id}/settings',
            labels
        )
        self.assertEqual(response.status_code, 422, response.data)
