from unittest import mock

from django.test import tag
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied
from rest_framework.test import APIRequestFactory, force_authenticate

from api.exceptions import Conflict
from api.tests import DryccTestCase
from api.models.addon import AddonInstance
from api.models.app import App
from api.models.build import Build
from api.models.certificate import Certificate
from api.models.domain import Domain
from api.models.gateway import Gateway, Route
from api.models.release import Release
from api.models.service import Service
from api.models.volume import Volume
from api.models.workspace import WorkspaceMember
from api.views.addon import AddonConnectionViewSet, AddonInstanceViewSet
from api.views.app import AppFilterViewSet, BuildViewSet, ConfigViewSet, ReleaseViewSet
from api.views.gateway import GatewayViewSet, RouteViewSet
from api.views.settings import (
    AppSettingsViewSet, CertificateViewSet, DomainViewSet, ServiceViewSet,
)
from api.views.volume import AppVolumesViewSet


User = get_user_model()


class TestWorkspacePerm(DryccTestCase):

    fixtures = ['tests.json']

    @tag('auth')
    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)

        self.user2 = User.objects.get(username='autotest2')
        self.token2 = self.get_or_create_token(self.user2)

    @tag('auth')
    def _create_workspace_and_app(self, ws_name='testws01', app_id='testapp01'):
        response = self.client.post('/v2/workspaces', {
            'id': ws_name,
            'email': 'ws@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': app_id,
            'workspace': ws_name,
        })
        self.assertEqual(response.status_code, 201, response.data)
        return ws_name, app_id

    @tag('auth')
    def test_workspace_member_can_access_app(self):
        ws_name, app_id = self._create_workspace_and_app()

        # non-member cannot access app
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token2)
        response = self.client.get(f'/v2/apps/{app_id}')
        self.assertEqual(response.status_code, 404, response.data)

        # add user2 into workspace, then user2 can access app
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        workspace = WorkspaceMember.objects.get(user=self.user, workspace__id=ws_name).workspace
        WorkspaceMember.objects.get_or_create(
            user=self.user2,
            workspace=workspace,
            defaults={'role': 'member'},
        )

        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token2)
        response = self.client.get(f'/v2/apps/{app_id}')
        self.assertEqual(response.status_code, 200, response.data)

    @tag('auth')
    def test_non_admin_cannot_manage_workspace_members(self):
        ws_name, _ = self._create_workspace_and_app(ws_name='testws02', app_id='testapp02')

        workspace = WorkspaceMember.objects.get(user=self.user, workspace__id=ws_name).workspace
        WorkspaceMember.objects.get_or_create(
            user=self.user2,
            workspace=workspace,
            defaults={'role': 'member'},
        )

        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token2)
        response = self.client.patch(
            f'/v2/workspaces/{ws_name}/members/{self.user.username}',
            {'role': 'viewer'},
        )
        self.assertEqual(response.status_code, 403, response.data)

    @tag('auth')
    def test_admin_can_manage_workspace_members(self):
        ws_name, _ = self._create_workspace_and_app(ws_name='testws03', app_id='testapp03')

        workspace = WorkspaceMember.objects.get(user=self.user, workspace__id=ws_name).workspace
        WorkspaceMember.objects.get_or_create(
            user=self.user2,
            workspace=workspace,
            defaults={'role': 'member'},
        )

        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        response = self.client.patch(
            f'/v2/workspaces/{ws_name}/members/{self.user2.username}',
            {'role': 'viewer'},
        )
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data['role'], 'viewer')

    @tag('auth')
    def test_non_member_cannot_run_app(self):
        _, app_id = self._create_workspace_and_app(ws_name='testws04', app_id='testapp04')

        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token2)
        response = self.client.post(
            f'/v2/apps/{app_id}/run',
            {'command': 'echo hello'},
        )
        self.assertEqual(response.status_code, 404, response.data)

    @tag('auth')
    def test_workspace_member_can_run_but_without_build_gets_business_error(self):
        ws_name, app_id = self._create_workspace_and_app(ws_name='testws05', app_id='testapp05')
        workspace = WorkspaceMember.objects.get(user=self.user, workspace__id=ws_name).workspace
        WorkspaceMember.objects.get_or_create(
            user=self.user2,
            workspace=workspace,
            defaults={'role': 'member'},
        )

        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token2)
        response = self.client.post(
            f'/v2/apps/{app_id}/run',
            {'command': 'echo hello'},
        )
        self.assertEqual(response.status_code, 400, response.data)
        self.assertEqual(
            str(response.data['error']['message']),
            'no build available, please deploy a release',
        )

    @tag('auth')
    def test_non_admin_cannot_update_workspace(self):
        ws_name, _ = self._create_workspace_and_app(ws_name='testws06', app_id='testapp06')
        workspace = WorkspaceMember.objects.get(user=self.user, workspace__id=ws_name).workspace
        WorkspaceMember.objects.get_or_create(
            user=self.user2,
            workspace=workspace,
            defaults={'role': 'member'},
        )

        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token2)
        response = self.client.patch(
            f'/v2/workspaces/{ws_name}',
            {'email': 'new@example.com'},
        )
        self.assertEqual(response.status_code, 403, response.data)

    @tag('auth')
    def test_non_admin_cannot_transfer_app(self):
        ws_name, app_id = self._create_workspace_and_app(ws_name='testws07', app_id='testapp07')
        response = self.client.post('/v2/workspaces', {
            'id': 'testws08',
            'email': 'ws2@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        workspace = WorkspaceMember.objects.get(user=self.user, workspace__id=ws_name).workspace
        WorkspaceMember.objects.get_or_create(
            user=self.user2,
            workspace=workspace,
            defaults={'role': 'member'},
        )

        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token2)
        response = self.client.patch(
            f'/v2/apps/{app_id}',
            {'workspace': 'testws08'},
        )
        self.assertEqual(response.status_code, 403, response.data)
        self.assertEqual(
            str(response.data['error']['message']),
            'you must be an admin of the current workspace',
        )

    @tag('auth')
    def test_admin_can_transfer_app(self):
        _, app_id = self._create_workspace_and_app(ws_name='testws09', app_id='testapp09')
        response = self.client.post('/v2/workspaces', {
            'id': 'testws10',
            'email': 'ws10@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.patch(
            f'/v2/apps/{app_id}',
            {'workspace': 'testws10'},
        )
        self.assertEqual(response.status_code, 204, response.data)

        app = App.objects.get(id=app_id)
        self.assertEqual(app.workspace.id, 'testws10')


class TestAppScopedObjectPermissions(DryccTestCase):
    """Every custom get_object() must authorize the resolved child object.

    New app-scoped viewsets with a custom get_object() must register a case
    in object_cases so this suite enforces their permission contract.
    """

    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.app = App.objects.get(id=self.create_app())
        self.viewer = User.objects.get(username='autotest2')
        self.non_member = User.objects.get(username='autotest3')
        WorkspaceMember.objects.create(
            workspace=self.app.workspace, user=self.viewer, role='viewer')

        build = Build.objects.create(
            app=self.app, image='autotest/example', stack='container')
        Release.objects.create(
            version=2, app=self.app, config=self.app.config_set.latest(), build=build,
            summary='permission test release')
        Domain.objects.bulk_create([
            Domain(app=self.app, domain='example.com', ptype='web'),
        ])
        Service.objects.bulk_create([
            Service(app=self.app, name='test-service', ptype='web'),
        ])
        Gateway.objects.bulk_create([Gateway(app=self.app, name='test-gateway')])
        Route.objects.bulk_create([
            Route(app=self.app, name='test-route', kind='HTTPRoute'),
        ])
        AddonInstance.objects.bulk_create([
            AddonInstance(app=self.app, name='test-addon', kind='Valkey', plan='micro'),
        ])
        Volume.objects.create(
            app=self.app, name='test-volume', size='1G')
        now = timezone.now()
        Certificate.objects.bulk_create([
            Certificate(
                app=self.app, name='test-cert', certificate='certificate', key='key',
                fingerprint='fingerprint', expires=now, starts=now,
                issuer='issuer', subject='subject'),
        ])
        self.object_cases = [
            ('settings', AppSettingsViewSet, {}),
            ('build', BuildViewSet, {}),
            ('config', ConfigViewSet, {}),
            ('release', ReleaseViewSet, {'version': 2}),
            ('domain', DomainViewSet, {'domain': 'example.com'}),
            ('service', ServiceViewSet, {'name': 'test-service'}),
            ('certificate', CertificateViewSet, {'name': 'test-cert'}),
            ('gateway', GatewayViewSet, {'name': 'test-gateway'}),
            ('route', RouteViewSet, {'name': 'test-route'}),
            ('addon instance', AddonInstanceViewSet, {'name': 'test-addon'}),
            ('addon connection', AddonConnectionViewSet, {'name': 'test-addon'}),
            ('volume', AppVolumesViewSet, {'name': 'test-volume'}),
        ]

    def _get_viewset(self, viewset_class, user, method='GET', **kwargs):
        request = getattr(APIRequestFactory(), method.lower())('/')
        force_authenticate(request, user=user)
        viewset = viewset_class()
        viewset.action_map = {'get': 'retrieve', 'post': 'retrieve'}
        viewset.request = viewset.initialize_request(request)
        viewset.action = 'retrieve'
        viewset.kwargs = {'id': self.app.id, **kwargs}
        return viewset

    def _assert_get_object_denied(self, user, exception, method='GET'):
        for name, viewset_class, kwargs in self.object_cases:
            with self.subTest(resource=name):
                viewset = self._get_viewset(viewset_class, user, method, **kwargs)
                # Isolate the child-object check from AppFilterViewSet.get_app().
                with mock.patch.object(AppFilterViewSet, 'get_app', return_value=self.app):
                    with self.assertRaises(exception):
                        viewset.get_object()

    def test_get_object_denies_non_members(self):
        self._assert_get_object_denied(self.non_member, PermissionDenied)

    def test_get_object_denies_viewer_writes(self):
        self._assert_get_object_denied(self.viewer, PermissionDenied, method='POST')

    def test_get_object_rejects_archived_apps(self):
        App.objects.filter(id=self.app.id).update(archived=True)
        self.app.refresh_from_db()
        self._assert_get_object_denied(self.user, Conflict)

    def test_get_object_allows_viewer_reads(self):
        for name, viewset_class, kwargs in self.object_cases:
            with self.subTest(resource=name):
                viewset = self._get_viewset(viewset_class, self.viewer, **kwargs)
                with mock.patch.object(AppFilterViewSet, 'get_app', return_value=self.app):
                    self.assertIsNotNone(viewset.get_object())
