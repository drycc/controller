# -*- coding: utf-8 -*-
"""
Unit tests for the Drycc api app.

Run the tests with "./manage.py test api"
"""
from unittest import mock

import requests_mock
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.db import IntegrityError, transaction

from api.exceptions import DryccException, ServiceUnavailable
from api.models.app import App
from api.models.volume import Volume
from api.models.usage import UsageOutbox
from api.tests import adapter, DryccTransactionTestCase
from scheduler import KubeException, KubeHTTPException

User = get_user_model()


@requests_mock.Mocker(real_http=True, adapter=adapter)
class VolumeTest(DryccTransactionTestCase):
    """Tests setting and updating config values"""

    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.app_id = self.create_app()

    def tearDown(self):
        # make sure every test has a clean slate for k8s mocking
        cache.clear()

    def test_volume_serializer_preserves_snake_case_parameters(self, mock_requests):
        from api import serializers
        serializer = serializers.VolumeSerializer(data={
            'name': 'oss-vol', 'type': 'oss', 'size': '1G',
            'parameters': {'oss': {
                'bucket': 'b', 'server': 'http://s3',
                'access_key': 'AK', 'secret_key': 'SK',
            }},
        })
        self.assertTrue(serializer.is_valid(), serializer.errors)
        self.assertEqual(
            serializer.validated_data['parameters']['oss']['access_key'], 'AK')

    def test_volumecreate(self, mock_requests):
        """Test that the serialized response contains only relevant data."""
        app_id = self.create_app()
        # parameters is required
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(app_id),
            data={
                'name': 'myvolume', 'size': '500G', 'type': 'nfs'
            }
        )
        self.assertEqual(response.status_code, 400, response.data)

        # parameters format error
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(app_id),
            data={
                'name': 'myvolume',
                'type': 'nfs',
                'parameters': {'nfs': {'path': '/'}}
            }
        )
        self.assertEqual(response.status_code, 400, response.data)

        # name regex error
        name1 = 'myvolume_'
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(app_id),
            data={
                'name': name1,
                'type': 'nfs',
                'parameters': {'nfs': {'path': '/'}}
            }
        )
        self.assertEqual(response.status_code, 400, response.data)
        name2 = '-myvolume'
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(app_id),
            data={
                'name': name2,
                'type': 'nfs',
                'parameters': {'nfs': {'path': '/'}}
            }
        )
        self.assertEqual(response.status_code, 400, response.data)
        name3 = 'my.volume'
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(app_id),
            data={
                'name': name3,
                'type': 'nfs',
                'parameters': {'nfs': {'path': '/'}}
            }
        )
        self.assertEqual(response.status_code, 400, response.data)

        response = self.client.post(
            '/v2/apps/{}/volumes'.format(app_id),
            data={
                'name': 'myvolume', 'size': '500G'
            }
        )
        self.assertEqual(response.status_code, 201, response.data)

        for key in response.data:
            self.assertIn(key,
                          ['uuid', 'created', 'updated', 'app', 'name',
                           'size', 'path', 'type', 'parameters'])

        expected = {
            'app': app_id,
            'name': 'myvolume',
            'size': '500G'
        }
        self.assertEqual(response.data, expected | response.data)

    def test_k8s_upsert_does_not_create_after_get_failure(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        volume = Volume(app=app, name='myvolume', size='500G')
        operations = [('pv', volume._save_pv), ('pvc', volume._save_pvc)]
        for resource_name, refresh in operations:
            for status_code in (403, 500, None):
                with self.subTest(resource=resource_name, status_code=status_code):
                    if status_code is None:
                        error = KubeException('network failure')
                    else:
                        response = mock.Mock(status_code=status_code, reason='failure')
                        response.json.return_value = {}
                        error = KubeHTTPException(response, 'get resource')
                    with mock.patch.object(
                            Volume, 'scheduler', new_callable=mock.PropertyMock) as scheduler:
                        resource = getattr(scheduler.return_value, resource_name)
                        resource.get.side_effect = error
                        with self.settings(DRYCC_VOLUME_TEMPLATE='{"spec": {}}'):
                            with self.assertRaises(ServiceUnavailable) as raised:
                                refresh()
                        self.assertIs(raised.exception.__cause__, error)
                        resource.create.assert_not_called()

    def test_k8s_upsert_creates_after_not_found(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        volume = Volume(app=app, name='myvolume', size='500G')
        operations = [('pv', volume._save_pv), ('pvc', volume._save_pvc)]
        for resource_name, refresh in operations:
            with self.subTest(resource=resource_name):
                response = mock.Mock(status_code=404, reason='Not Found')
                response.json.return_value = {}
                with mock.patch.object(
                        Volume, 'scheduler', new_callable=mock.PropertyMock) as scheduler:
                    resource = getattr(scheduler.return_value, resource_name)
                    resource.get.side_effect = KubeHTTPException(response, 'get resource')
                    with self.settings(DRYCC_VOLUME_TEMPLATE='{"spec": {}}'):
                        refresh()
                    resource.create.assert_called_once()

    def test_conflicting_path_does_not_write_kubernetes(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        with (
            self.settings(DRYCC_VOLUME_TEMPLATE='{"spec": {"csi": {}}}'),
            mock.patch('scheduler.resources.pv.PersistentVolume.create') as pv_create,
            mock.patch('scheduler.resources.pv.PersistentVolume.patch') as pv_patch,
            mock.patch('scheduler.resources.pvc.PersistentVolumeClaim.create') as pvc_create,
            mock.patch('scheduler.resources.pvc.PersistentVolumeClaim.patch') as pvc_patch,
        ):
            Volume.objects.create(
                app=app, name='myvolume', size='500G', path={'web': '/data'})
            volume = Volume(
                app=app, name='conflicting', size='500G', path={'web': '/data'})
            for write in (pv_create, pv_patch, pvc_create, pvc_patch):
                write.reset_mock()

            with self.assertRaises(DryccException):
                volume.save()

            for write in (pv_create, pv_patch, pvc_create, pvc_patch):
                write.assert_not_called()
        self.assertFalse(Volume.objects.filter(app=app, name=volume.name).exists())

    def test_reconcile_to_k8s_provisions_without_model_save_or_create_usage(
            self, mock_requests):
        app = App.objects.get(id=self.app_id)
        volume = Volume.objects.create(app=app, name='myvolume', size='500G')

        with (
            self.settings(DRYCC_VOLUME_TEMPLATE={'csi': ''}),
            mock.patch.object(Volume, 'save', autospec=True) as save,
            mock.patch.object(Volume, '_emit_create_usage', autospec=True) as emit_usage,
            mock.patch.object(Volume, '_save_pv', autospec=True) as save_pv,
            mock.patch.object(Volume, '_save_pvc', autospec=True) as save_pvc,
        ):
            self.assertIsNone(volume.reconcile_to_k8s())

        save.assert_not_called()
        emit_usage.assert_not_called()
        save_pv.assert_called_once_with(volume)
        save_pvc.assert_called_once_with(volume)

    def test_volume_create_uses_reconcile_contract(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        with mock.patch.object(Volume, 'reconcile_to_k8s', autospec=True) as reconcile:
            volume = Volume.objects.create(app=app, name='myvolume', size='500G')

        reconcile.assert_called_once_with(volume)

    def test_broker_failure_does_not_block_volume_provisioning(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch('api.tasks.send_usage.delay',
                       side_effect=RuntimeError('broker unavailable')),
            mock.patch.object(Volume, 'reconcile_to_k8s', autospec=True) as provision,
        ):
            Volume.objects.create(app=app, name='myvolume', size='500G')

        provision.assert_called_once()

    def test_usage_enrollment_failure_is_logged_and_periodically_reconciled(
            self, mock_requests):
        app = App.objects.get(id=self.app_id)
        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch('api.models.volume.enqueue_usage',
                       side_effect=IntegrityError('usage database unavailable')) as enroll,
            mock.patch('api.models.volume.logger.exception') as log_error,
        ):
            volume = Volume.objects.create(app=app, name='data', size='1G')

        enroll.assert_called_once()
        log_error.assert_called_once()
        self.assertIn('Usage enrollment failed for Volume', log_error.call_args.args[0])
        self.assertTrue(Volume.objects.filter(pk=volume.pk).exists())
        self.assertEqual(UsageOutbox.objects.count(), 0)

        item = {
            'metric': {
                'namespace': self.app_id,
                'persistentvolumeclaim': 'data',
                'storageclass': 'csi',
            },
            'value': [1700000000, '1073741824'],
        }
        module = 'api.management.commands.upload_volume_usage'
        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch.object(App.objects, 'all', return_value=[app]),
            mock.patch(f'{module}.monitor.query_volume_usage',
                       new=mock.AsyncMock(return_value=[item])),
            mock.patch('api.tasks.send_usage.delay'),
        ):
            call_command('upload_volume_usage')

        row = UsageOutbox.objects.get()
        self.assertEqual(row.payload['type'], 'volume')
        self.assertEqual(row.payload['usage'], 1073741824.0)
        self.assertEqual(row.payload['kwargs'], {'persistentvolumeclaim': 'data'})

    def test_failed_manager_enabled_create_deletes_row_and_defers_usage(self, mock_requests):
        url = f'/v2/apps/{self.app_id}/volumes'
        data = {'name': 'retry-volume', 'size': '500G'}
        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch('api.clients.ManagerAPI.get_workspace_status',
                       return_value=(True, None)),
            mock.patch('api.clients.ManagerAPI.get_user_status', return_value=(True, None)),
            mock.patch('api.tasks.send_usage.delay') as send_usage,
            mock.patch.object(
                Volume, 'reconcile_to_k8s', autospec=True,
                side_effect=ServiceUnavailable('volume provisioning unavailable')),
        ):
            response = self.client.post(url, data)

        self.assertEqual(response.status_code, 503, response.data)
        self.assertFalse(Volume.objects.filter(name=data['name']).exists())
        self.assertEqual(UsageOutbox.objects.count(), 0)
        send_usage.assert_not_called()

        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch('api.clients.ManagerAPI.get_workspace_status',
                       return_value=(True, None)),
            mock.patch('api.clients.ManagerAPI.get_user_status', return_value=(True, None)),
            mock.patch('api.tasks.send_usage.delay') as send_usage,
        ):
            response = self.client.post(url, data)

        self.assertEqual(response.status_code, 201, response.data)
        self.assertTrue(Volume.objects.filter(name=data['name']).exists())
        self.assertEqual(UsageOutbox.objects.count(), 1)
        send_usage.assert_called_once_with()

    def test_deleted_volume_is_not_provisioned_after_commit(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        with (
            mock.patch.object(Volume, 'reconcile_to_k8s', autospec=True) as provision,
            mock.patch.object(Volume, 'delete_from_k8s'),
        ):
            with transaction.atomic():
                volume = Volume.objects.create(app=app, name='myvolume', size='500G')
                volume.delete()

        self.assertFalse(Volume.objects.filter(app=app, name='myvolume').exists())
        provision.assert_not_called()

    def test_volume_expand_archived_app(self, mock_requests):
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(self.app_id),
            data={'name': 'myvolume', 'size': '500G'},
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.client.post('/v2/apps/{}/archive'.format(self.app_id))

        response = self.client.patch(
            '/v2/apps/{}/volumes/myvolume/'.format(self.app_id),
            {'size': '1024G'},
        )

        self.assertEqual(response.status_code, 409, response.data)

    def test_volume_list_unmount(self, mock_requests):
        """
        Test that volume is auto-created for a new app and that
        volume can be updated using a PATCH
        """
        # create
        app_id = self.create_app()
        data = [
            {'name': 'myvolume1', 'size': '500G'},
            {'name': 'myvolume2', 'size': '500G'}
        ]
        for _ in data:
            self.client.post('/v2/apps/{}/volumes'.format(app_id), data=_)
        # Fetch
        url = '/v2/apps/{app_id}/volumes'.format(app_id=app_id)
        response = self.client.get(url)
        expected = [res['name'] for res in response.data['results']]
        self.assertEqual(sorted([_['name'] for _ in data]), sorted(expected))

    def test_volume_expand_size_validation(self, mock_requests):
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(self.app_id),
            data={'name': 'myvolume', 'size': '500G'},
        )
        self.assertEqual(response.status_code, 201, response.data)
        url = '/v2/apps/{}/volumes/myvolume'.format(self.app_id)

        for size in ('16385G', 'invalid', 1024, None):
            data = {} if size is None else {'size': size}
            with self.subTest(size=size):
                response = self.client.patch(url, data)
                self.assertEqual(response.status_code, 400, response.data)
                response = self.client.get(url)
                self.assertEqual(response.data['size'], '500G')

    def test_failed_expand_restores_size_for_retry(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        volume = Volume.objects.create(app=app, name='myvolume', size='500G')

        with mock.patch(
                'scheduler.resources.pvc.PersistentVolumeClaim.patch',
                side_effect=KubeException('resize denied')):
            with self.assertRaises(ServiceUnavailable):
                with transaction.atomic():
                    volume.expand('1000G')

        volume.refresh_from_db()
        self.assertEqual(volume.size, '500G')

        volume.expand('800G')
        volume.refresh_from_db()
        self.assertEqual(volume.size, '800G')

    def test_volume_expand(self, mock_requests):
        """
        Test that volume is delete for a new app and that
        volume can be updated using a PATCH
        """
        # create
        app_id = self.create_app()
        data = {'name': 'myvolume1', 'size': '500G'}
        response = self.client.post('/v2/apps/{}/volumes'.format(app_id), data=data)
        # Patch
        url = '/v2/apps/{app_id}/volumes/{volume}'.format(app_id=app_id,
                                                          volume='myvolume1')
        response = self.client.patch(url, {'name': 'myvolume1', 'size': '100G'})
        self.assertEqual(response.status_code, 400)

        response = self.client.patch(url, {'name': 'myvolume1', 'size': '1024G'})
        self.assertEqual(response.status_code, 200)
        # Fetch
        url = '/v2/apps/{app_id}/volumes'.format(app_id=app_id)
        response = self.client.get(url)
        expected = {
            'app': app_id,
            'name': 'myvolume1',
            'size': '1024G'
        }
        assert len(response.data["results"]) == 1
        self.assertEqual(response.data["results"][0], expected | response.data["results"][0])
        # nfs expand
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(app_id),
            data={
                'name': 'myvolume2',
                'type': 'nfs',
                'parameters': {
                    'nfs': {
                        'server': 'test.drycc.dev',
                        'path': '/',
                    }
                }
            }
        )
        self.assertEqual(response.status_code, 201, response.data)
        url = '/v2/apps/{app_id}/volumes/{volume}'.format(app_id=app_id,
                                                          volume='myvolume2')
        response = self.client.patch(url, {'name': 'myvolume2', 'size': '1024G'})
        self.assertEqual(response.status_code, 400, response.data)

    def test_volume_delete(self, mock_requests):
        """
        Test that volume is delete for a new app and that
        volume can be updated using a PATCH
        """
        # create
        app_id = self.create_app()
        data = [
            {'name': 'myvolume1', 'size': '500G'},
            {'name': 'myvolume2', 'size': '500G'}
        ]
        for _ in data:
            self.client.post('/v2/apps/{}/volumes'.format(app_id), data=_)

        # Delete
        url = '/v2/apps/{app_id}/volumes/{volume}'.format(app_id=app_id,
                                                          volume='myvolume1')
        response = self.client.delete(url)
        self.assertEqual(response.status_code, 204)

        # Fetch
        url = '/v2/apps/{app_id}/volumes'.format(app_id=app_id)
        response = self.client.get(url)
        expected = [res['name'] for res in response.data['results']]
        self.assertEqual(
            sorted([_['name'] for _ in data if _['name'] != 'myvolume1']),
            sorted(expected))  # noqa

    def test_mount_model_merges_path_and_patches_target_ptype(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        volume = Volume.objects.create(app=app, name='myvolume', size='500G')
        self.build_deploy(self.app_id)
        app.refresh_from_db()
        worker_name = app.get_deploy_name('worker')
        worker = app.scheduler.deployment.get(self.app_id, worker_name).json()
        worker_version = worker['metadata']['resourceVersion']

        app.mount(self.user, volume, {'web': '/data/web1'})

        volume.refresh_from_db()
        self.assertEqual(volume.path, {'web': '/data/web1'})
        web = app.scheduler.deployment.get(
            self.app_id, app.get_deploy_name('web')).json()
        pod_spec = web['spec']['template']['spec']
        self.assertIn(
            {'name': 'myvolume', 'mountPath': '/data/web1'},
            pod_spec['containers'][0]['volumeMounts'])
        worker = app.scheduler.deployment.get(self.app_id, worker_name).json()
        self.assertEqual(worker['metadata']['resourceVersion'], worker_version)

        app.mount(self.user, volume, {'web': None})

        volume.refresh_from_db()
        self.assertEqual(volume.path, {})
        web = app.scheduler.deployment.get(
            self.app_id, app.get_deploy_name('web')).json()
        pod_spec = web['spec']['template']['spec']
        self.assertNotIn(
            'myvolume', [mount['name'] for mount in pod_spec['containers'][0]['volumeMounts']])
        self.assertNotIn('myvolume', [item['name'] for item in pod_spec['volumes']])
        worker = app.scheduler.deployment.get(self.app_id, worker_name).json()
        self.assertEqual(worker['metadata']['resourceVersion'], worker_version)

    def test_mount_model_persists_path_before_release_validation(self, mock_requests):
        app = App.objects.get(id=self.app_id)
        volume = Volume.objects.create(app=app, name='myvolume', size='500G')

        with self.assertRaises(DryccException):
            app.mount(self.user, volume, {'web': '/data/web1'})

        volume.refresh_from_db()
        self.assertEqual(volume.path, {'web': '/data/web1'})

    def test_volume_mount(self, mock_requests):
        # create
        app_id = self.create_app()
        data = [
            {'name': 'myvolume1', 'size': '500G'}
        ]
        for _ in data:
            response = self.client.post('/v2/apps/{}/volumes'.format(app_id), data=_)
            self.assertEqual(response.status_code, 201, response.data)

        self.build_deploy(app_id)
        # mount
        url = '/v2/apps/{app_id}/volumes/myvolume1/path'.format(app_id=app_id)
        mount_path = {"path": {"web": "/data/web1"}}
        response = self.client.patch(url, data=mount_path)
        expected = response.data['path']  # old data
        self.assertEqual({}, expected)
        url = '/v2/apps/{app_id}/volumes/myvolume1'.format(app_id=app_id)
        response = self.client.get(url)
        self.assertEqual(response.data["path"], mount_path["path"])

    def test_volume_unmount(self, mock_requests):
        # create
        app_id = self.create_app()
        data = [
            {'name': 'myvolume1', 'size': '500G'}
        ]
        for _ in data:
            self.client.post('/v2/apps/{}/volumes'.format(app_id), data=_)

        # Fetch
        url = '/v2/apps/{app_id}/volumes'.format(app_id=app_id)
        response = self.client.get(url)
        expected = [res['path'] for res in response.data['results']]
        self.assertEqual({}, expected[0])

        self.build_deploy(app_id)
        # mount
        url = '/v2/apps/{app_id}/volumes/myvolume1/path'.format(app_id=app_id)
        mount_path = {"path": {"web": "/data/web1"}}
        response = self.client.patch(url, data=mount_path)
        expected = response.data['path']
        self.assertEqual({}, expected)
        # check mount
        url = '/v2/apps/{app_id}/volumes/myvolume1'.format(app_id=app_id)
        response = self.client.get(url)
        self.assertEqual(response.data["path"], mount_path["path"])

        # unmount
        url = '/v2/apps/{app_id}/volumes/myvolume1/path'.format(app_id=app_id)
        mount_path = {"path": {"web": None}}
        response = self.client.patch(url, data=mount_path)
        expected = response.data['path']
        self.assertEqual(mount_path["path"], {'web': None})
        # check mount
        url = '/v2/apps/{app_id}/volumes/myvolume1'.format(app_id=app_id)
        response = self.client.get(url)
        self.assertEqual(response.data["path"], {})

    def build_deploy(self, app_id):
        # post a new build with procfile
        url = "/v2/apps/{app_id}/build".format(app_id=app_id)
        body = {
            'image': 'autotest/example',
            'sha': 'a'*40,
            'stack': 'heroku-18',
            'procfile': {
                'web': 'node server.js',
                'worker': 'node worker.js'
            }
        }
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)

    def call_command(self, *args, **kwargs):
        from io import StringIO
        from django.core.management import call_command
        out = StringIO()
        call_command(
            "upload_volume_usage",
            *args,
            stdout=out,
            stderr=StringIO(),
            **kwargs,
        )
        return out.getvalue()

    def test_upload_volume_usage(self, *args, **kwargs):
        # create
        app_id = self.create_app()
        data = [
            {'name': 'myvolume1', 'size': '500G'},
            {'name': 'myvolume2', 'size': '500G'}
        ]
        for _ in data:
            self.client.post('/v2/apps/{}/volumes'.format(app_id), data=_)
        out = self.call_command()
        self.assertIn(out, "done\n")

    def test_oss_volume_provisioning(self, mock_requests):
        """OSS volume: the PV uses the in-house driver + secretRef, with
        credentials stored in a Secret rather than mountOptions."""
        app = App.objects.get(id=self.app_id)
        with (
            mock.patch('scheduler.resources.pv.PersistentVolume.create') as pv_create,
            mock.patch('scheduler.resources.pv.PersistentVolume.get') as pv_get,
            mock.patch('scheduler.resources.pvc.PersistentVolumeClaim.create'),
            mock.patch('scheduler.resources.secret.Secret.create') as secret_create,
            mock.patch('scheduler.resources.secret.Secret.get') as secret_get,
        ):
            not_found = mock.Mock(status_code=404, reason='Not Found')
            not_found.json.return_value = {}
            pv_get.side_effect = KubeHTTPException(not_found, 'get pv')
            secret_get.side_effect = KubeHTTPException(not_found, 'get secret')
            Volume.objects.create(
                app=app, name='oss-vol', size='500G', type='oss',
                parameters={'oss': {
                    'server': 'https://play.min.io', 'bucket': 'builds',
                    'access_key': 'AK', 'secret_key': 'SK', 'backend': 'geesefs',
                }})

        pv_create.assert_called_once()
        spec = pv_create.call_args.kwargs['spec']
        csi = spec['csi']
        self.assertEqual(csi['driver'], 's3.csi.drycc.dev')
        self.assertEqual(csi['volumeHandle'], 'builds')
        self.assertNotIn('volumeAttributes', csi)
        for ref in ('nodeStageSecretRef', 'nodePublishSecretRef'):
            self.assertEqual(csi[ref]['name'], 'oss-vol-oss-creds')
            self.assertEqual(csi[ref]['namespace'], app.id)
        mount_options = spec['mountOptions']
        self.assertIn('backend geesefs', mount_options)
        self.assertIn('endpoint-url https://play.min.io', mount_options)
        for option in mount_options:
            self.assertNotIn('aws-', option)
            self.assertNotIn('AK', option)
            self.assertNotIn('SK', option)

        secret_create.assert_any_call(
            app.id, 'oss-vol-oss-creds',
            data={'accessKeyID': 'AK', 'secretAccessKey': 'SK'})

    def test_oss_volume_default_backend(self, mock_requests):
        """When backend is not provided, mountOptions contains no backend
        entry (the driver's default mountpoint)."""
        app = App.objects.get(id=self.app_id)
        with (
            mock.patch('scheduler.resources.pv.PersistentVolume.create') as pv_create,
            mock.patch('scheduler.resources.pv.PersistentVolume.get') as pv_get,
            mock.patch('scheduler.resources.pvc.PersistentVolumeClaim.create'),
            mock.patch('scheduler.resources.secret.Secret.create'),
            mock.patch('scheduler.resources.secret.Secret.get') as secret_get,
        ):
            not_found = mock.Mock(status_code=404, reason='Not Found')
            not_found.json.return_value = {}
            pv_get.side_effect = KubeHTTPException(not_found, 'get pv')
            secret_get.side_effect = KubeHTTPException(not_found, 'get secret')
            Volume.objects.create(
                app=app, name='oss-vol', size='500G', type='oss',
                parameters={'oss': {
                    'server': 'https://play.min.io', 'bucket': 'builds',
                    'access_key': 'AK', 'secret_key': 'SK',
                }})

        mount_options = pv_create.call_args.kwargs['spec']['mountOptions']
        self.assertFalse(any(opt.startswith('backend ') for opt in mount_options))

    def test_oss_volume_invalid_backend(self, mock_requests):
        """An invalid backend is rejected by the schema."""
        response = self.client.post(
            '/v2/apps/{}/volumes'.format(self.app_id),
            data={
                'name': 'oss-vol', 'size': '500G', 'type': 'oss',
                'parameters': {'oss': {
                    'server': 'https://play.min.io', 'bucket': 'builds',
                    'access_key': 'AK', 'secret_key': 'SK', 'backend': 's3fs',
                }},
            })
        self.assertEqual(response.status_code, 400, response.data)

    def test_oss_volume_delete_cleans_secret(self, mock_requests):
        """Deleting an OSS volume also cleans up the PV/PVC and the credentials Secret."""
        app = App.objects.get(id=self.app_id)
        with (
            mock.patch('scheduler.resources.pv.PersistentVolume.create'),
            mock.patch('scheduler.resources.pv.PersistentVolume.get') as pv_get,
            mock.patch('scheduler.resources.pvc.PersistentVolumeClaim.create'),
            mock.patch('scheduler.resources.secret.Secret.create'),
            mock.patch('scheduler.resources.secret.Secret.get') as secret_get,
        ):
            not_found = mock.Mock(status_code=404, reason='Not Found')
            not_found.json.return_value = {}
            pv_get.side_effect = KubeHTTPException(not_found, 'get pv')
            secret_get.side_effect = KubeHTTPException(not_found, 'get secret')
            volume = Volume.objects.create(
                app=app, name='oss-vol', size='500G', type='oss',
                parameters={'oss': {
                    'server': 'https://play.min.io', 'bucket': 'builds',
                    'access_key': 'AK', 'secret_key': 'SK',
                }})

        with (
            mock.patch('scheduler.resources.secret.Secret.delete') as secret_delete,
            mock.patch('scheduler.resources.secret.Secret.get'),
        ):
            volume.delete()
        secret_delete.assert_called_once_with(app.id, 'oss-vol-oss-creds')
