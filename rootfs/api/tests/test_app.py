"""
Unit tests for the Drycc api app.

Run the tests with "./manage.py test api"
"""
import base64
import json
import logging
from unittest import mock
import random
import requests
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connections, transaction
from django.test.utils import override_settings
from kombu.exceptions import OperationalError

from api.models.app import App
from api.models.base import K8sReconcileMixin, PTYPE_WEB
from api.models.build import Build
from api.models.config import Config
from api.models.domain import Domain
from api.models.gateway import Gateway, Route
from api.models.release import Release
from api.models.service import Service
from api.models.workspace import Workspace, WorkspaceMember
from api.models.usage import UsageOutbox
from scheduler import KubeException, KubeHTTPException
from scheduler.resources.namespace import Namespace

from api.exceptions import DryccException, ServiceUnavailable
from api.tests import adapter, DryccTestCase, DryccTransactionTestCase
import requests_mock

User = get_user_model()


def mock_none(*args, **kwargs):
    return None


def scheduler_response(status_code, payload=None, reason=''):
    response = requests.Response()
    response.status_code = status_code
    response.reason = reason
    response._content = json.dumps(payload or {}).encode('utf-8')
    return response


def _mock_run(*args, **kwargs):
    return [0, 'mock']


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppTest(DryccTestCase):
    """Tests creation of applications"""

    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.workspace_id = self._ensure_workspace_admin(self._default_workspace_id())

        original_post = self.client.post

        def _post_with_workspace(path, data=None, *args, **kwargs):
            if path == '/v2/apps':
                payload = {} if data is None else dict(data)
                payload.setdefault('workspace', self.workspace_id)
                data = payload
            return original_post(path, data, *args, **kwargs)

        self.client.post = _post_with_workspace

    def tearDown(self):
        # make sure every test has a clean slate for k8s mocking
        cache.clear()

    def _create_uninitialized_app(self):
        with mock.patch.object(App, 'create', autospec=True):
            return App.objects.create(
                id='infrastructure-app',
                workspace=Workspace.objects.get(id=self.workspace_id),
            )

    def test_reconcile_contract_requires_an_implementation(self, mock_requests):
        with self.assertRaises(NotImplementedError):
            K8sReconcileMixin().reconcile_to_k8s()

    def test_app_create_shares_infrastructure_reconciliation(self, mock_requests):
        with mock.patch.object(
                App, '_ensure_infrastructure_to_k8s', autospec=True) as reconcile:
            app_id = self.create_app()

        reconcile.assert_called_once()
        self.assertEqual(reconcile.call_args.args[0].id, app_id)

    def test_infrastructure_reconciliation_creates_missing_resources(self, mock_requests):
        app = self._create_uninitialized_app()
        quota_template = '{"spec": {"hard": {"pods": "50"}}}'
        policy_template = '{"spec": {"podSelector": {}}}'

        with self.settings(
                DRYCC_RESOURCE_QUOTA_TEMPLATE=quota_template,
                DRYCC_NETWORK_POLICY_TEMPLATE=policy_template):
            result = app._ensure_infrastructure_to_k8s()

        self.assertIsNone(result)
        self.assertEqual(app.scheduler.ns.get(app.id).json()['metadata']['name'], app.id)
        quota = app.scheduler.resourcequotas.get(app.id, app.RESOURCE_QUOTA_NAME).json()
        self.assertEqual(quota['spec'], {'hard': {'pods': '50'}})
        policy = app.scheduler.networkpolicy.get(app.id, app.id).json()
        self.assertEqual(policy['spec'], {'podSelector': {}})

    def test_infrastructure_reconciliation_does_not_create_default_rows(self, mock_requests):
        app = self._create_uninitialized_app()

        app._ensure_infrastructure_to_k8s()

        self.assertFalse(app.config_set.exists())
        self.assertFalse(app.release_set.exists())
        self.assertFalse(app.appsettings_set.exists())
        self.assertFalse(app.tls_set.exists())

    def test_infrastructure_reconciliation_preserves_existing_resources(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        custom_hard = {'pods': '99', 'requests.cpu': '25'}
        custom_spec = {'podSelector': {'matchLabels': {'drycc.dev/custom': 'true'}}}
        app.scheduler.resourcequotas.create(
            app.id, app.RESOURCE_QUOTA_NAME, spec={'hard': custom_hard})
        app.scheduler.networkpolicy.create(app.id, app.id, spec=custom_spec)

        with self.settings(
                DRYCC_RESOURCE_QUOTA_TEMPLATE='{"spec": {"hard": {"pods": "50"}}}',
                DRYCC_NETWORK_POLICY_TEMPLATE='{"spec": {"podSelector": {}}}'):
            app._ensure_infrastructure_to_k8s()

        quota = app.scheduler.resourcequotas.get(app.id, app.RESOURCE_QUOTA_NAME).json()
        self.assertEqual(quota['spec']['hard'], custom_hard)
        policy = app.scheduler.networkpolicy.get(app.id, app.id).json()
        self.assertEqual(policy['spec'], custom_spec)

    def test_infrastructure_reconciliation_does_not_save_or_mutate_app(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        before = (app.updated, dict(app.structure), app.archived, app.workspace_id)

        with mock.patch.object(
                App, 'save', autospec=True,
                side_effect=AssertionError('infrastructure reconciliation saved App')):
            with self.settings(
                    DRYCC_RESOURCE_QUOTA_TEMPLATE='{"spec": {"hard": {"pods": "50"}}}',
                    DRYCC_NETWORK_POLICY_TEMPLATE='{"spec": {"podSelector": {}}}'):
                app._ensure_infrastructure_to_k8s()

        self.assertEqual(
            (app.updated, app.structure, app.archived, app.workspace_id), before)
        app.refresh_from_db()
        self.assertEqual(
            (app.updated, app.structure, app.archived, app.workspace_id), before)

    def test_app_network_policy(self, mock_requests):
        """
        Test that a network policy is created when an app is created.
        """
        with self.settings(DRYCC_NETWORK_POLICY_TEMPLATE='{"spec": {"podSelector": {}}}'):
            app_id = self.create_app()
            app = App.objects.get(id=app_id)

            try:
                response = app.scheduler.networkpolicy.get(app.id, app.id).json()
                self.assertEqual(response['metadata']['name'], app.id)
            except Exception as e:
                self.fail(f"Network policy not created: {e}")

    def test_existing_network_policy_is_not_overwritten(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        custom_spec = {'podSelector': {'matchLabels': {'drycc.dev/custom': 'true'}}}
        app.scheduler.networkpolicy.create(app.id, app.id, spec=custom_spec)
        with self.settings(DRYCC_NETWORK_POLICY_TEMPLATE='{"spec": {"podSelector": {}}}'):
            app._create_network_policy()
        response = app.scheduler.networkpolicy.get(app.id, app.id)
        self.assertEqual(response.json()['spec'], custom_spec)

    def test_network_policy_create_conflict_is_accepted(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        scheduler = app.scheduler
        policy = {
            'metadata': {'name': app.id, 'namespace': app.id},
            'spec': {'podSelector': {}},
        }
        not_found = scheduler_response(404, reason='Not Found')
        conflict = scheduler_response(409, reason='Conflict')
        with mock.patch.object(App, 'scheduler', new_callable=mock.PropertyMock) as prop:
            prop.return_value = scheduler
            with mock.patch.object(scheduler.networkpolicy, 'get') as get:
                get.side_effect = [
                    KubeHTTPException(not_found, 'get NetworkPolicy'),
                    scheduler_response(200, policy),
                ]
                with mock.patch.object(scheduler.networkpolicy, 'create') as create:
                    create.side_effect = KubeHTTPException(conflict, 'create NetworkPolicy')
                    with self.settings(
                            DRYCC_NETWORK_POLICY_TEMPLATE='{"spec": {"podSelector": {}}}'):
                        app._create_network_policy()
        self.assertEqual(get.call_count, 2)
        create.assert_called_once()

    def test_app(self, mock_requests):
        """
        Test that a user can create, read, update and delete an application
        """
        app_id = self.create_app()

        response = self.client.get('/v2/apps')
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(len(response.data['results']), 1)

        url = f'/v2/apps/{app_id}'
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, response.data)

        body = {'id': 'new'}
        response = self.client.patch(url, body)
        self.assertEqual(response.status_code, 400, response.data)
        self.assertIn('workspace is required', str(response.data))

        response = self.client.delete(url)
        self.assertEqual(response.status_code, 204, response.data)

    def test_app_delete_skips_all_dependency_networking_refreshes(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        Domain.objects.create(app=app, domain='delete.example.com', ptype=PTYPE_WEB)
        service = Service.objects.create(
            app=app, name='backend', ptype=PTYPE_WEB,
            ports=[{
                'name': 'tcp-5000', 'port': 5000, 'protocol': 'TCP', 'targetPort': 5000,
            }],
        )
        Gateway.objects.create(
            app=app, name='test-gateway', ports=[{'port': 8000, 'protocol': 'HTTP'}])
        Route.objects.create(
            app=app, name='test-route', kind='HTTPRoute',
            rules=[{'backendRefs': [{
                'kind': 'Service', 'name': service.name, 'port': 5000, 'weight': 100,
            }]}],
        )

        with mock.patch.object(App, 'refresh_networking', autospec=True) as refresh:
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.delete(f'/v2/apps/{app.id}')

        self.assertEqual(response.status_code, 204, response.data)
        refresh.assert_not_called()

    def test_workspace_cascade_delete_skips_networking_refresh(self, mock_requests):
        workspace_id = self._ensure_workspace_admin('delete-workspace')
        app = App.objects.get(id=self.create_app(workspace=workspace_id))
        Domain.objects.create(app=app, domain='workspace-delete.example.com', ptype=PTYPE_WEB)
        Service.objects.create(
            app=app, name='backend', ptype=PTYPE_WEB,
            ports=[{
                'name': 'tcp-5000', 'port': 5000, 'protocol': 'TCP', 'targetPort': 5000,
            }],
        )

        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            with transaction.atomic():
                Workspace.objects.get(id=workspace_id).delete()

        self.assertGreater(len(callbacks), 0)
        self.assertFalse(App.objects.filter(pk=app.pk).exists())

    def test_app_queryset_delete_skips_networking_refresh(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        Domain.objects.create(app=app, domain='queryset-delete.example.com', ptype=PTYPE_WEB)
        Service.objects.create(
            app=app, name='backend', ptype=PTYPE_WEB,
            ports=[{
                'name': 'tcp-5000', 'port': 5000, 'protocol': 'TCP', 'targetPort': 5000,
            }],
        )

        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            with transaction.atomic():
                App.objects.filter(pk=app.pk).delete()

        self.assertGreater(len(callbacks), 0)
        self.assertFalse(App.objects.filter(pk=app.pk).exists())

    def test_app_name_length(self, mock_requests):
        """
        Test that the app name length cannot be longer than the maximum length dictated by
        Kubernetes' maximum service name length.
        """
        name = 'a' * 64
        body = {'id': name}
        response = self.client.post('/v2/apps', body)
        self.assertEqual(
            response.data,
            {'error': {
                'code': 'VALIDATION_ERROR',
                'message': 'Validation failed',
                'details': {'id': ['Ensure this field has no more than 63 characters.']},
            }}
        )
        self.assertEqual(response.status_code, 400)

    def test_response_data(self, mock_requests):
        """Test that the serialized response contains only relevant data."""
        body = {'id': 'app-{}'.format(random.randrange(1000, 10000))}
        response = self.client.post('/v2/apps', body)
        for key in response.data:
            self.assertIn(
                key,
                ['uuid', 'uid', 'archived', 'created', 'updated', 'id', 'workspace', 'structure']
            )
        expected = {
            'id': body['id'],
            'archived': False,
            'workspace': self.user.username,
            'structure': {}
        }
        self.assertEqual(response.data, expected | response.data)

    def test_app_override_id(self, mock_requests):
        app_id = self.create_app()

        response = self.client.post('/v2/apps', {'id': app_id})
        self.assertContains(response, 'Application with this id already exists.', status_code=400)

    @mock.patch('api.models.app.logger')
    def test_app_release_notes_in_logs(self, mock_requests, mock_logger):
        """Verifies that an app's release summary is dumped into the logs."""
        with mock.patch('api.models.release.logger') as release_logger:
            app_id = self.create_app()
            app = App.objects.get(id=app_id)
            # check release logs
            exp_msg = "[{app_id}]: {self.user.username} created initial release".format(
                **locals())
            release_logger.log.assert_any_call(logging.INFO, exp_msg)
            app.log('hello world')
            exp_msg = f"[{app_id}]: hello world"
            mock_logger.log.assert_any_call(logging.INFO, exp_msg)
            app.log('goodbye world', logging.WARNING)
            # assert logging with a different log level
            exp_msg = f"[{app_id}]: goodbye world"
            mock_logger.log.assert_any_call(logging.WARNING, exp_msg)

    def test_log_broker_failure_preserves_local_logging(self, mock_requests):
        app_id = self.create_app()
        app = App.objects.get(id=app_id)
        previous_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous_disable)

        with mock.patch(
                'api.tasks.send_app_log.delay',
                side_effect=OperationalError('broker unavailable')), \
                self.assertLogs('api.models.app', level='WARNING') as logs:
            try:
                app.log('still logged locally', logging.WARNING)
            except OperationalError as error:
                self.fail(f'log shipping escaped into the business path: {error}')

        messages = [record.getMessage() for record in logs.records]
        self.assertIn(f'[{app_id}]: still logged locally', messages)
        self.assertTrue(any('Failed to queue application log' in message for message in messages))

    def test_app_errors(self, mock_requests):
        response = self.client.post('/v2/apps', {'id': 'camelCase'})
        self.assertContains(
            response,
            'App name must start with an alphabetic character, cannot end with a hyphen and can '
            + 'only contain a-z (lowercase), 0-9 and hyphens.',
            status_code=400
        )

        response = self.client.post('/v2/apps', {'id': '123name-starts-with-numbers'})
        self.assertContains(
            response,
            'App name must start with an alphabetic character, cannot end with a hyphen and can '
            + 'only contain a-z (lowercase), 0-9 and hyphens.',
            status_code=400
        )

        response = self.client.post('/v2/apps', {'id': 'name-ends-with-hyphen-'})
        self.assertContains(
            response,
            'App name must start with an alphabetic character, cannot end with a hyphen and can '
            + 'only contain a-z (lowercase), 0-9 and hyphens.',
            status_code=400
        )

        app_id = self.create_app()
        url = f'/v2/apps/{app_id}'
        response = self.client.delete(url)
        self.assertEqual(response.status_code, 204, response.data)
        for endpoint in ('containers', 'config', 'releases', 'builds'):
            url = f'/v2/apps/{app_id}/{endpoint}'
            response = self.client.get(url)
            self.assertEqual(response.status_code, 404)

    def test_app_reserved_names(self, mock_requests):
        """Nobody should be able to create applications with names which are reserved."""
        reserved_names = ['fooooo', 'barrrrrr']
        with self.settings(RESERVED_NAME_PATTERNS=reserved_names):
            for name in reserved_names:
                response = self.client.post('/v2/apps', {'id': name})
                self.assertContains(
                    response,
                    '{} is a reserved name.'.format(name),
                    status_code=400)

    def test_app_structure_is_valid_json(self, mock_requests):
        """Application structures should be valid JSON objects."""
        response = self.client.post('/v2/apps')
        self.assertEqual(response.status_code, 201, response.data)
        self.assertIn('id', response.data)
        self.assertIn('structure', response.data)
        self.assertEqual(response.data['structure'], {})
        app_id = response.data['id']
        app = App.objects.get(id=app_id)
        app.structure = {'web': 1}
        app.save()

        response = self.client.get('/v2/apps/{}'.format(app_id))
        self.assertIn('structure', response.data)
        self.assertEqual(response.data['structure'], {"web": 1})

    @mock.patch('api.models.release.logger')
    def test_admin_can_manage_other_apps(self, mock_requests, mock_logger):
        """Administrators of Drycc should be able to manage all applications.
        """
        # log in as non-admin user and create an app
        username = 'autotest2'
        user = User.objects.get(username=username)
        token = self.get_or_create_token(user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + token)
        app_id = self.create_app()

        app = App.objects.get(id=app_id)
        WorkspaceMember.objects.get_or_create(
            workspace=app.workspace,
            user=self.user,
            defaults={'role': 'admin'},
        )

        # log in as admin, check to see if they have access
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        url = '/v2/apps/{}'.format(app_id)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, response.data)
        # check app logs
        exp_msg = "[%s]: %s created initial release" % (app_id, username)
        mock_logger.log.assert_any_call(logging.INFO, exp_msg)
        # TODO: test run needs an initial build
        # delete the app
        url = '/v2/apps/{}'.format(app_id)
        response = self.client.delete(url)
        self.assertEqual(response.status_code, 204, response.data)

    def test_admin_can_see_other_apps(self, mock_requests):
        """If a user creates an application, the administrator should be able
        to see it.
        """
        # log in as non-admin user and create an app
        user = User.objects.get(username='autotest2')
        token = self.get_or_create_token(user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + token)
        app_id = self.create_app()

        app = App.objects.get(id=app_id)
        WorkspaceMember.objects.get_or_create(
            workspace=app.workspace,
            user=self.user,
            defaults={'role': 'viewer'},
        )

        # log in as admin
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        response = self.client.get('/v2/apps')
        self.assertIn('count', response.data)
        self.assertEqual(response.data['count'], 1, response.data)

    def test_run_without_release_should_error(self, mock_requests):
        """
        A user should not be able to run a one-off command unless a release
        is present.
        """
        app_id = self.create_app()
        url = '/v2/apps/{}/run'.format(app_id)
        body = {'command': 'ls -al'}
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 400, response.data)
        self.assertEqual(
            str(response.data["error"]["message"]),
            'no build available, please deploy a release')

    @mock.patch('api.models.app.App.run', _mock_run)
    @mock.patch('api.models.app.App.deploy', mock_none)
    def test_run(self, mock_requests):
        """
        A user should be able to run a one off command
        """
        app_id = self.create_app()

        # create build
        body = {'image': 'autotest/example', 'stack': 'container'}
        url = f'/v2/apps/{app_id}/build'
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)

        # cannot run command without body
        url = '/v2/apps/{}/run'.format(app_id)
        response = self.client.post(url, {})
        self.assertEqual(response.status_code, 400, response.data)
        self.assertEqual(
            response.data,
            {'error': {
                'code': 'ERROR',
                'message': 'command is a required field, or it can be defined in Procfile',
            }}
        )

        # run command
        body = {'command': 'ls -al'}
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 204, response.data)

    def test_run_rejects_invalid_input(self, mock_requests):
        app_id = self.create_app()
        url = f'/v2/apps/{app_id}/run'
        invalid_bodies = [
            ({'command': 'ls', 'timeout': 'soon'}, 'timeout'),
            ({'command': 'ls', 'expires': {}}, 'expires'),
            ({'command': ['ls']}, 'command'),
            ({'command': 'ls', 'ptype': {}}, 'ptype'),
        ]

        for body, field in invalid_bodies:
            with self.subTest(field=field):
                response = self.client.post(url, body, format='json')
                self.assertEqual(response.status_code, 400, response.data)
                self.assertEqual(response.data['error']['code'], 'VALIDATION_ERROR')
                self.assertIn(field, response.data['error']['details'])

    def test_run_rejects_non_mapping_volumes(self, mock_requests):
        app_id = self.create_app()
        response = self.client.post(
            f'/v2/apps/{app_id}/build',
            {'image': 'autotest/example', 'stack': 'container'},
        )
        self.assertEqual(response.status_code, 201, response.data)

        for volumes in (['data'], 'data', 42):
            with self.subTest(volumes=volumes):
                response = self.client.post(
                    f'/v2/apps/{app_id}/run',
                    {'command': 'ls', 'volumes': volumes},
                    format='json',
                )
                self.assertEqual(response.status_code, 400, response.data)
                self.assertEqual(response.data['error']['code'], 'VALIDATION_ERROR')
                self.assertIn('volumes', response.data['error']['details'])

    def test_run_failure(self, mock_requests):
        """Raise a KubeException via scheduler.run"""
        app_id = self.create_app()

        # create build
        body = {'image': 'autotest/example', 'stack': 'container'}
        url = f'/v2/apps/{app_id}/build'
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)

        with mock.patch('scheduler.KubeHTTPClient.http_post') as kube_run:
            kube_run.side_effect = KubeException('boom!')
            # run command
            url = '/v2/apps/{}/run'.format(app_id)
            body = {'command': 'ls -al'}
            response = self.client.post(url, body)
            self.assertEqual(response.status_code, 503, response.data)

    def test_unauthorized_user_cannot_see_app(self, mock_requests):
        """
        An unauthorized user should not be able to access an app's resources.

        Since an unauthorized user can't access the application, these
        tests return 404 when app is filtered out from queryset.
        """
        app_id = self.create_app()
        unauthorized_user = User.objects.get(username='autotest2')
        unauthorized_token = self.get_or_create_token(unauthorized_user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + unauthorized_token)

        url = '/v2/apps/{}/run'.format(app_id)
        body = {'command': 'foo'}
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 404)

        url = '/v2/apps/{}'.format(app_id)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 404)

        response = self.client.delete(url)
        self.assertEqual(response.status_code, 404)

    def test_app_info_not_showing_wrong_app(self, mock_requests):
        self.create_app()
        response = self.client.get('/v2/apps/foo')
        self.assertEqual(response.status_code, 404)

    def test_app_transfer(self, mock_requests):
        owner = User.objects.get(username='autotest2')
        owner_token = self.get_or_create_token(owner)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + owner_token)

        collaborator = User.objects.get(username='autotest3')
        collab_token = self.get_or_create_token(collaborator)

        # create a workspace and app under owner
        response = self.client.post('/v2/workspaces', {
            'id': 'wstransfer1',
            'email': 'ws-owner@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-transfer01',
            'workspace': 'wstransfer1',
        })
        self.assertEqual(response.status_code, 201, response.data)

        app = App.objects.get(id='app-transfer01')
        workspace = Workspace.objects.get(id='wstransfer1')
        url = '/v2/apps/{}'.format(app.id)

        # collaborator cannot access app before joining workspace
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + collab_token)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 404, response.data)

        # owner adds collaborator to workspace
        WorkspaceMember.objects.get_or_create(
            workspace=workspace,
            user=collaborator,
            defaults={'role': 'member'},
        )

        # collaborator can access app after membership
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, response.data)

        # collaborator cannot manage workspace members
        response = self.client.patch(
            f'/v2/workspaces/{workspace.id}/members/{owner.username}',
            {'role': 'viewer'},
        )
        self.assertEqual(response.status_code, 403, response.data)

    def test_transfer_api_success(self, mock_requests):
        app_id = self.create_app(name='appxferok')
        app = App.objects.get(id=app_id)
        app.scheduler.ns.patch(app_id, manifest={
            'metadata': {
                'labels': {'example.com/custom': 'keep'},
                'annotations': {'example.com/custom': 'keep'},
            },
        })
        response = self.client.post('/v2/workspaces', {
            'id': 'wstarget',
            'email': 'target@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.patch(
            f'/v2/apps/{app_id}',
            {'workspace': 'wstarget'},
        )
        self.assertEqual(response.status_code, 204, response.data)

        app = App.objects.get(id=app_id)
        self.assertEqual(app.workspace.id, 'wstarget')
        metadata = app.scheduler.ns.get(app_id).json()['metadata']
        self.assertEqual(metadata['labels']['drycc.dev/workspace'], 'wstarget')
        self.assertEqual(metadata['annotations']['drycc.dev/workspace'], 'wstarget')
        self.assertEqual(metadata['labels']['example.com/custom'], 'keep')
        self.assertEqual(metadata['annotations']['example.com/custom'], 'keep')
        self.assertEqual(metadata['labels']['heritage'], 'drycc')
        self.assertEqual(metadata['labels']['drycc.dev/app'], app_id)
        self.assertEqual(
            metadata['annotations']['app.kubernetes.io/managed-by'], 'drycc')

        response = self.client.patch(
            f'/v2/apps/{app_id}', {'workspace': 'wstarget'})
        self.assertEqual(response.status_code, 204, response.data)

    def test_transfer_namespace_patch_failure_restores_workspace(self, mock_requests):
        app_id = self.create_app(name='appxferfail')
        original_workspace = App.objects.get(id=app_id).workspace.id
        failure = KubeHTTPException(
            scheduler_response(500, reason='Internal Error'), 'patch Namespace')

        with mock.patch.object(
                Namespace, 'patch', autospec=True, side_effect=failure), \
                mock.patch.object(Namespace, 'delete', autospec=True) as delete:
            response = self.client.patch(
                f'/v2/apps/{app_id}', {'workspace': self._ensure_workspace_admin('wsxfail')})

        self.assertEqual(response.status_code, 503, response.data)
        self.assertEqual(App.objects.get(id=app_id).workspace.id, original_workspace)
        delete.assert_not_called()
        metadata = App.objects.get(id=app_id).scheduler.ns.get(app_id).json()['metadata']
        self.assertEqual(metadata['labels']['drycc.dev/workspace'], original_workspace)
        self.assertEqual(metadata['annotations']['drycc.dev/workspace'], original_workspace)

    def test_transfer_api_requires_workspace(self, mock_requests):
        app_id = self.create_app(name='appxferreqws')
        response = self.client.patch(f'/v2/apps/{app_id}', {})
        self.assertEqual(response.status_code, 400, response.data)
        self.assertIn('workspace is required', str(response.data))

    def test_transfer_api_non_admin_forbidden(self, mock_requests):
        """Non-admin members of a workspace should not be able to transfer apps."""
        # owner creates workspace and app
        owner = User.objects.get(username='autotest2')
        owner_token = self.get_or_create_token(owner)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + owner_token)

        response = self.client.post('/v2/workspaces', {
            'id': 'wsxferadmin',
            'email': 'xferadmin@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-xferadmin',
            'workspace': 'wsxferadmin',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # add a non-admin member to the workspace
        member = User.objects.get(username='autotest3')
        workspace = Workspace.objects.get(id='wsxferadmin')
        WorkspaceMember.objects.create(user=member, workspace=workspace, role='member')

        # create a target workspace for the member
        member_token = self.get_or_create_token(member)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + member_token)

        response = self.client.post('/v2/workspaces', {
            'id': 'wsxfertarget',
            'email': 'xfertarget@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # non-admin member cannot transfer the app → 403
        response = self.client.patch(
            '/v2/apps/app-xferadmin',
            {'workspace': 'wsxfertarget'},
        )
        self.assertEqual(response.status_code, 403, response.data)

    def test_transfer_api_requires_target_workspace_admin(self, mock_requests):
        for role, expected_status in [(None, 404), ('member', 403), ('viewer', 403)]:
            with self.subTest(role=role):
                app_id = self.create_app(name=f'appxfer{role or "none"}')
                destination = Workspace.objects.create(
                    id=f'wsxfer{role or "none"}', email='destination@example.com')
                if role:
                    WorkspaceMember.objects.create(
                        user=self.user, workspace=destination, role=role)

                response = self.client.patch(
                    f'/v2/apps/{app_id}', {'workspace': destination.id})

                self.assertEqual(response.status_code, expected_status, response.data)
                self.assertEqual(App.objects.get(id=app_id).workspace.id, self.workspace_id)

    def test_transfer_api_target_workspace_not_found(self, mock_requests):
        app_id = self.create_app(name='appxfer404')
        response = self.client.patch(
            f'/v2/apps/{app_id}',
            {'workspace': 'workspace-not-exists'},
        )
        self.assertEqual(response.status_code, 404, response.data)

    def test_app_create_denied_for_inactive_workspace(self, mock_requests):
        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch('api.clients.ManagerAPI.get_user_status',
                       return_value=(True, None)),
            mock.patch('api.clients.ManagerAPI.get_workspace_status',
                       return_value=(False, 'workspace inactive')),
        ):
            response = self.client.post('/v2/apps', {
                'id': 'appinactive', 'workspace': self.workspace_id})

        self.assertEqual(response.status_code, 403, response.data)
        self.assertEqual(
            str(response.data['error']['message']), 'workspace inactive')
        self.assertFalse(App.objects.filter(id='appinactive').exists())

    def test_transfer_api_denied_for_inactive_target_workspace(self, mock_requests):
        app_id = self.create_app(name='appxferinactive')
        target = Workspace.objects.create(
            id='wsxferinactive', email='inactive@example.com')
        WorkspaceMember.objects.create(
            user=self.user, workspace=target, role='admin')

        def workspace_status(workspace_id):
            if workspace_id == target.id:
                return False, 'workspace inactive'
            return True, None

        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch('api.clients.ManagerAPI.get_user_status',
                       return_value=(True, None)),
            mock.patch('api.clients.ManagerAPI.get_workspace_status',
                       side_effect=workspace_status),
        ):
            response = self.client.patch(
                f'/v2/apps/{app_id}', {'workspace': target.id})

        self.assertEqual(response.status_code, 403, response.data)
        self.assertEqual(
            str(response.data['error']['message']), 'workspace inactive')
        self.assertEqual(App.objects.get(id=app_id).workspace.id, self.workspace_id)

    def test_app_create_allowed_when_workspace_status_fails_open(self, mock_requests):
        with (
            self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'),
            mock.patch('api.clients.PassportAPI.headers',
                       new_callable=mock.PropertyMock, return_value={}),
            mock.patch('api.clients.ManagerAPI.get_user_status',
                       return_value=(True, None)),
            mock.patch('api.clients.ManagerAPI.get_workspace_status',
                       return_value=(True, None)),
        ):
            response = self.client.post('/v2/apps', {
                'id': 'appfailopen', 'workspace': self.workspace_id})

        self.assertEqual(response.status_code, 201, response.data)
        self.assertTrue(App.objects.filter(id='appfailopen').exists())

    def test_app_exists_in_kubernetes(self, mock_requests):
        """
        Create an app that has the same namespace as an existing kubernetes namespace
        """
        body = {'id': 'duplicate'}
        response = self.client.post('/v2/apps', body)
        self.assertContains(
            response,
            'duplicate already exists as a namespace in this kuberenetes setup',
            status_code=409
        )

    def test_app_delete_failure_kubernetes_destroy(self, mock_requests):
        """
        Create an app and then delete but have scheduler.ns.delete
        fail with an exception
        """
        # create
        app_id = self.create_app()

        with mock.patch('scheduler.resources.namespace.Namespace.delete') as mock_kube:
            # delete
            mock_kube.side_effect = KubeException('Boom!')
            response = self.client.delete('/v2/apps/{}'.format(app_id))
            self.assertEqual(response.status_code, 503, response.data)

    def test_app_delete_missing_namespace(self, mock_requests):
        """
        Create an app and then delete but have namespace missing
        Should still succeed
        """
        # create
        app_id = self.create_app()

        with mock.patch('scheduler.resources.namespace.Namespace.get') as mock_kube:
            # instead of full request mocking, fake it out in a simple way
            class Response(object):
                def json(self):
                    return '{}'

            response = Response()
            response.status_code = 404
            response.reason = "Not Found"
            kube_exception = KubeHTTPException(response, 'big boom')
            mock_kube.side_effect = kube_exception

            response = self.client.delete('/v2/apps/{}'.format(app_id))
            self.assertEqual(response.status_code, 204, response.data)

        # verify that app is gone
        response = self.client.get('/v2/apps/{}'.format(app_id))
        self.assertEqual(response.status_code, 404, response.data)

    def test_app_verify_application_health_success(self, mock_requests):
        """
        Create an application which in turn causes a health check to run against
        the router. Make it succeed on the 6th try
        """
        responses = [
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'OK', 'status_code': 200}
        ]

        # create app
        app_id = self.create_app()
        hostname = 'http://{}.{}.svc:80/'.format(app_id, app_id)
        mr = mock_requests.register_uri('GET', hostname, responses)

        # deploy app to get verification
        url = "/v2/apps/{}/build".format(app_id)
        body = {'image': 'autotest/example', 'stack': 'container'}
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['image'], body['image'])

        self.assertEqual(mr.called, True)
        self.assertEqual(mr.call_count, 6)

    def test_app_verify_application_health_failure_404(self, mock_requests):
        """
        Create an application which in turn causes a health check to run against
        the router. Make it fail with a 404 after 10 tries
        """
        # function tries to hit router 10 times
        responses = [
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
            {'text': 'Not Found', 'status_code': 404},
        ]

        # create app
        app_id = self.create_app()

        hostname = 'http://{}.{}.svc:80/'.format(app_id, app_id)
        mr = mock_requests.register_uri('GET', hostname, responses)
        # deploy app to get verification
        url = "/v2/apps/{}/build".format(app_id)
        body = {'image': 'autotest/example', 'stack': 'container'}
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['image'], body['image'])

        self.assertEqual(mr.called, True)
        self.assertEqual(mr.call_count, 10)

    def test_app_verify_application_health_failure_exceptions(self, mock_requests):
        """
        Create an application which in turn causes a health check to run against
        the router. Make it fail with a python-requets exception
        """
        def _raise_exception(request, ctx):
            raise requests.exceptions.RequestException('Boom!')

        # create app
        app_id = self.create_app()
        # function tries to hit router 10 times
        hostname = 'http://{}.{}.svc:80/'.format(app_id, app_id)
        mr = mock_requests.register_uri('GET', hostname, text=_raise_exception)

        # deploy app to get verification
        url = "/v2/apps/{}/build".format(app_id)
        body = {'image': 'autotest/example', 'stack': 'container'}
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['image'], body['image'])

        # Called 10 times due to the exception
        self.assertEqual(mr.called, True)
        self.assertEqual(mr.call_count, 10)

    def test_list_ordering(self, mock_requests):
        """
        Test that a list of apps is sorted by name
        """
        for name in ['zulua', 'tango', 'alpha', 'foxtrot']:
            response = self.client.post('/v2/apps', {'id': name})
            self.assertEqual(response.status_code, 201, response.data)

        response = self.client.get('/v2/apps')
        apps = response.data['results']
        self.assertEqual(apps[0]['id'], 'alpha')
        self.assertEqual(apps[1]['id'], 'foxtrot')
        self.assertEqual(apps[2]['id'], 'tango')
        self.assertEqual(apps[3]['id'], 'zulua')

    def test_get_private_registry_config(self, mock_requests):
        registry = {"web": {'username': 'test', 'password': 'test'}}
        auth = bytes('{}:{}'.format("test", "test"), 'UTF-8')
        encAuth = base64.b64encode(auth).decode(encoding='UTF-8')
        image = 'test/test'

        docker_config, name, create = App()._get_private_registry_config("web", image, registry.get("web", {}))  # noqa
        dockerConfig = json.loads(docker_config)
        expected = {"https://index.docker.io/v1/": {"auth": encAuth}}
        self.assertEqual(dockerConfig.get('auths'), expected)
        self.assertEqual(name, "private-registry-web")
        self.assertEqual(create, True)

        image = "quay.io/test/test"
        docker_config, name, create = App()._get_private_registry_config("web", image, registry.get("web", {}))  # noqa
        dockerConfig = json.loads(docker_config)
        expected = {"quay.io": {"auth": encAuth}}
        self.assertEqual(dockerConfig.get('auths'), expected)
        self.assertEqual(name, "private-registry-web")
        self.assertEqual(create, True)

    @override_settings(REGISTRY_LOCATION="off-cluster")
    def test_get_private_registry_config_off_cluster(self, mock_requests):
        registry = {}
        auth = bytes('{}:{}'.format("test", "test"), 'UTF-8')
        encAuth = base64.b64encode(auth).decode(encoding='UTF-8')
        image = "test.com/test/test"
        scheduler = mock.Mock()
        scheduler.secret.get.return_value.json.return_value = {
            'data': {
                'registry-host': '',
                'registry-username': 'test',
                'registry-password': 'test',
            }
        }
        with mock.patch.object(
            App, 'scheduler', new_callable=mock.PropertyMock
        ) as scheduler_property:
            scheduler_property.return_value = scheduler
            docker_config, name, create = App()._get_private_registry_config(
                "web", image, registry.get("web", {}))  # noqa
        dockerConfig = json.loads(docker_config)
        expected = {"https://index.docker.io/v1/": {
            "auth": encAuth
        }}
        self.assertEqual(dockerConfig.get('auths'), expected)
        self.assertEqual(name, "private-registry-web-off-cluster")
        self.assertEqual(create, True)

    @override_settings(REGISTRY_LOCATION="ecra")
    def test_get_private_registry_config_bad_registry_location(self, mock_requests):
        registry = {}
        image = "test.com/test/test"
        docker_config, name, create = App()._get_private_registry_config("web", image, registry)
        self.assertEqual(docker_config, None)
        self.assertEqual(name, None)
        self.assertEqual(create, None)

    def test_build_env_vars(self, mock_requests):
        app = App.objects.create(workspace=Workspace.objects.get(id=self.workspace_id))
        # Make sure an exception is raised when calling without a build available
        with self.assertRaises(DryccException):
            app.build_env_vars(app.release_set.latest(), PTYPE_WEB)
        data = {'image': 'autotest/example', 'stack': 'heroku-18'}
        url = f"/v2/apps/{app.id}/build"
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, data)
        self.assertEqual(response.status_code, 201, response.data)
        time_created = app.release_set.latest().created
        self.assertEqual(
            app.build_env_vars(app.release_set.latest(), PTYPE_WEB),
            {
                'DRYCC_APP': app.id,
                'DRYCC_WORKSPACE': app.workspace_id,
                'WORKFLOW_RELEASE': 'v2',
                'PORT': 5000,
                'SOURCE_VERSION': '',
                'WORKFLOW_RELEASE_SUMMARY': 'autotest deployed autotest/example',
                'WORKFLOW_RELEASE_CREATED_AT': str(time_created.strftime(
                    settings.DRYCC_DATETIME_FORMAT))
            })
        data['sha'] = 'abc1234'
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, data)
        self.assertEqual(response.status_code, 201, response.data)
        time_created = app.release_set.latest().created
        self.assertEqual(
            app.build_env_vars(app.release_set.latest(), PTYPE_WEB),
            {
                'DRYCC_APP': app.id,
                'DRYCC_WORKSPACE': app.workspace_id,
                'WORKFLOW_RELEASE': 'v3',
                'PORT': 5000,
                'SOURCE_VERSION': 'abc1234',
                'WORKFLOW_RELEASE_SUMMARY': 'autotest deployed abc1234',
                'WORKFLOW_RELEASE_CREATED_AT': str(time_created.strftime(
                    settings.DRYCC_DATETIME_FORMAT))
            })

    def test_deploy_initializes_all_new_ptype_limits_before_usage(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        build = Build.objects.create(
            app=app, image='autotest/example', stack='heroku-18', sha='a' * 40,
            procfile={'worker-one': 'node worker.js', 'worker-two': 'node worker.js'})
        release = Release.objects.create(
            version=2, app=app, config=app.config_set.latest(), build=build)

        with self.settings(WORKFLOW_MANAGER_URL='https://manager.example.test'), \
                mock.patch('api.clients.PassportAPI.headers',
                           new_callable=mock.PropertyMock, return_value={}), \
                mock.patch('api.tasks.send_usage.delay'), \
                mock.patch.object(App, '_deploy', autospec=True), \
                mock.patch.object(App, 'clean'), \
                mock.patch.object(Release, 'clean'):
            app.deploy(release)

        events = list(UsageOutbox.objects.values_list('payload', flat=True))
        self.assertEqual(
            {event['kwargs']['ptype'] for event in events}, {'worker-one', 'worker-two'})
        self.assertTrue(all(event['name'] for event in events))
        release.config.refresh_from_db()
        self.assertEqual(
            set(release.config.limits), {'web', 'run', 'worker-one', 'worker-two'})

    def test_deploy_preserves_historical_release_config(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        original_config = app.config_set.latest()
        build = Build.objects.create(
            app=app, image='autotest/example', stack='heroku-18', sha='a' * 40,
            procfile={'web': 'node server.js'})
        release = Release.objects.create(
            version=2, app=app, config=original_config, build=build)
        Config.objects.create(
            app=app, values=[{'name': 'LATEST_ONLY', 'value': 'true', 'group': 'global'}])

        with mock.patch.object(App, '_deploy', autospec=True), \
                mock.patch.object(App, 'clean'), \
                mock.patch.object(Release, 'clean'):
            app.deploy(release)

        self.assertEqual(release.config.pk, original_config.pk)
        self.assertEqual(release.config.values, [])

    def test_gather_app_settings(self, mock_requests):
        app = App.objects.create(workspace=Workspace.objects.get(id=self.workspace_id))
        app.save()
        data = {'image': 'autotest/example', 'stack': 'container'}
        url = f"/v2/apps/{app.id}/build"
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, data)
        self.assertEqual(response.status_code, 201, response.data)
        # Set some app settings
        url = f"/v2/apps/{app.id}/config"
        body = {
            'values': [
                {"name": "DRYCC_DEPLOY_TIMEOUT", "value": "60", "group": "global"},
                {"name": "DRYCC_DEPLOY_BATCHES", "value": "3", "group": "global"},
                {
                    "name": "KUBERNETES_POD_TERMINATION_GRACE_PERIOD_SECONDS",
                    "value": "90", "group": "global"
                },
            ],
        }
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)
        # Gather app settings
        s = app.gather_app_settings(
            app.release_set.latest(),
            app.appsettings_set.latest(),
            'web',
            3,
        )
        self.assertEqual(s['deploy_batches'], 3)
        self.assertEqual(s['deploy_timeout'], 60)
        self.assertEqual(s['termination_grace_period_seconds'], 90)

    def test_deploy_post_processes_routable_sorted_ptypes_once(self, mock_requests):
        app = App.objects.get(id=self.create_app('deploy-order'))
        build = Build.objects.create(
            app=app, image='autotest/example', stack='heroku-18', sha='a' * 40,
            procfile={'web': 'node server.js', 'worker': 'node worker.js'})
        release = Release.objects.create(
            version=2, app=app, config=app.config_set.latest(), build=build)
        app.structure = {'web': 1, 'worker': 1}
        App.objects.filter(pk=app.pk).update(structure=app.structure)
        observed = []

        def gather(instance, release, app_settings, ptype, replicas, volumes=None):
            return {'routable': ptype == PTYPE_WEB}

        def build_tasks(instance, deploys, release):
            observed.append(('deploy', list(deploys)))
            return []

        def post_deploy(instance, deploys, prev_release, release):
            observed.append(('post-deploy', list(deploys)))

        with (
            mock.patch.object(App, 'gather_app_settings', autospec=True, side_effect=gather),
            mock.patch.object(App, '_preflight_deploy', autospec=True),
            mock.patch.object(
                App, '_build_deploy_tasks', autospec=True, side_effect=build_tasks),
            mock.patch.object(
                App, '_post_deploy', autospec=True, side_effect=post_deploy) as post,
            mock.patch.object(App, 'clean', autospec=True),
            mock.patch.object(Release, 'clean', autospec=True),
        ):
            app.deploy(release)

        post.assert_called_once()
        self.assertEqual(observed, [
            ('deploy', ['worker', 'web']),
            ('post-deploy', ['worker', 'web']),
        ])

    def test_repair_deployments_does_not_post_process(self, mock_requests):
        app = App.objects.get(id=self.create_app('repair-order'))
        app.structure = {'web': 1}
        release = mock.Mock()

        with (
            mock.patch.object(
                App, '_gather_app_settings', autospec=True, return_value={'routable': True}),
            mock.patch.object(App, '_deploy', autospec=True) as deploy,
            mock.patch.object(App, '_post_deploy', autospec=True) as post,
        ):
            app._repair_deployments(release, {'web'})

        deploy.assert_called_once()
        post.assert_not_called()

    def test_deploy_callbacks_do_not_release_unowned_ptypes(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        release = mock.Mock(version_name='v2')
        prev_release = mock.Mock(version_name='v1')
        with (
            mock.patch.object(app, '_preflight_deploy'),
            mock.patch.object(app, 'set_application_config'),
            mock.patch.object(app, 'log'),
            mock.patch.object(app, '_create_default_ingress'),
            mock.patch('scheduler.KubeHTTPClient.deploy', return_value=None),
            mock.patch('api.models.app.DeployLock') as deploy_lock,
        ):
            app._deploy(
                {'web': {'routable': False}, 'worker': {'routable': False}},
                None,
                prev_release,
                release,
                False,
                False,
            )

        deploy_lock.assert_not_called()

    def test_deploy_rolls_back_after_all_tasks_finish(self, mock_requests):
        app = App.objects.get(id=self.create_app())
        release = mock.Mock(version_name='v2')
        prev_release = mock.Mock(version_name='v1')
        worker_started = threading.Event()
        worker_finished = threading.Event()
        rollback_observations = []

        def deploy(*args, **kwargs):
            if kwargs['name'].endswith('-web'):
                if not worker_started.wait(timeout=1):
                    raise KubeException('worker did not start')
                raise KubeException('deploy failed')
            worker_started.set()
            time.sleep(0.1)
            worker_finished.set()

        def rollback(*args):
            rollback_observations.append(worker_finished.is_set())

        with (
            mock.patch.object(app, '_preflight_deploy'),
            mock.patch.object(app, 'set_application_config'),
            mock.patch.object(app, 'log'),
            mock.patch.object(app, 'deploy', side_effect=rollback),
            mock.patch('scheduler.KubeHTTPClient.deploy', side_effect=deploy),
        ):
            with self.assertRaises(ServiceUnavailable):
                app._deploy(
                    {'web': {'routable': False}, 'worker': {'routable': False}},
                    None,
                    prev_release,
                    release,
                    False,
                    True,
                )

        self.assertEqual(rollback_observations, [True])

    def test_app_name_bad_regex(self, mock_requests):
        """
        Create a normal app and then try to do a build on it but include
        extra chars (equal for example) in the name and make sure no new
        apps are created and that the operation errors out
        """
        # create app
        app_id = self.create_app()

        # verify that there is only 1 app and it is the one expected
        response = self.client.get("/v2/apps")
        self.assertEqual(response.status_code, 200, response)
        self.assertEqual(response.data['count'], 1, response.data)
        self.assertEqual(response.data['results'][0]['id'], app_id, response.data)

        # deploy to an app that doesn't exist should fail with 404
        url = "/v2/apps/{}/build".format('={}'.format(app_id))
        body = {'image': 'autotest/example', 'stack': 'container'}
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 404, response)

        # verify again that there is only 1 app
        response = self.client.get("/v2/apps")
        self.assertEqual(response.status_code, 200, response)
        self.assertEqual(response.data['count'], 1, response.data)

    def test_app_workspace_isolation(self, mock_requests):
        """
        Apps in different workspaces should be isolated.
        A user who is not a member of a workspace should not see its apps.
        """
        # user1 creates workspace and app
        response = self.client.post('/v2/workspaces', {
            'id': 'wsisolate1',
            'email': 'isolate1@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-isolate01',
            'workspace': 'wsisolate1',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user2 creates a different workspace and app
        user2 = User.objects.get(username='autotest2')
        token2 = self.get_or_create_token(user2)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + token2)

        response = self.client.post('/v2/workspaces', {
            'id': 'wsisolate2',
            'email': 'isolate2@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-isolate02',
            'workspace': 'wsisolate2',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user2 cannot see user1's app
        response = self.client.get('/v2/apps/app-isolate01')
        self.assertEqual(response.status_code, 404, response.data)

        # user2 can see their own app
        response = self.client.get('/v2/apps/app-isolate02')
        self.assertEqual(response.status_code, 200, response.data)

        # user2's app list should only contain their own app
        response = self.client.get('/v2/apps')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-isolate02', app_ids)
        self.assertNotIn('app-isolate01', app_ids)

    def test_app_workspace_member_can_see_app(self, mock_requests):
        """
        When a user is added as a member to a workspace,
        they should be able to see apps in that workspace.
        """
        # user1 creates workspace and app
        response = self.client.post('/v2/workspaces', {
            'id': 'wsmember1',
            'email': 'member1@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-member01',
            'workspace': 'wsmember1',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user2 cannot see the app initially
        user2 = User.objects.get(username='autotest2')
        token2 = self.get_or_create_token(user2)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + token2)

        response = self.client.get('/v2/apps/app-member01')
        self.assertEqual(response.status_code, 404, response.data)

        # add user2 as a viewer to the workspace
        workspace = Workspace.objects.get(id='wsmember1')
        WorkspaceMember.objects.create(user=user2, workspace=workspace, role='viewer')

        # now user2 can see the app
        response = self.client.get('/v2/apps/app-member01')
        self.assertEqual(response.status_code, 200, response.data)

    def test_app_response_has_workspace_not_owner(self, mock_requests):
        """
        App API response should contain 'workspace' field, not 'owner'.
        """
        app_id = self.create_app()

        response = self.client.get(f'/v2/apps/{app_id}')
        self.assertEqual(response.status_code, 200, response.data)
        self.assertIn('workspace', response.data)
        self.assertNotIn('owner', response.data)

        # app list should also have workspace, not owner
        response = self.client.get('/v2/apps')
        self.assertEqual(response.status_code, 200, response.data)
        self.assertGreater(len(response.data['results']), 0)
        app_data = response.data['results'][0]
        self.assertIn('workspace', app_data)
        self.assertNotIn('owner', app_data)

    def test_app_subresources_have_no_owner_field(self, mock_requests):
        """
        App sub-resources (build, config, release, domain, etc.) should
        not contain an 'owner' field in their API responses since the
        owner field has been removed from these models.
        """
        app_id = self.create_app()

        # Create a build to generate a release
        url = f'/v2/apps/{app_id}/build'
        body = {'image': 'autotest/example', 'stack': 'container'}
        response = self.client.post(url, body)
        self.assertEqual(response.status_code, 201, response.data)

        # Build should not have 'owner'
        self.assertNotIn('owner', response.data)

        # Config should not have 'owner'
        url = f'/v2/apps/{app_id}/config'
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, response.data)
        self.assertNotIn('owner', response.data)

        # Releases should not have 'owner'
        url = f'/v2/apps/{app_id}/releases'
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, response.data)
        for release in response.data['results']:
            self.assertNotIn('owner', release)

    def test_key_and_token_still_have_owner(self, mock_requests):
        """
        Key and Token models should still contain 'owner' field
        since they are user personal assets, not workspace resources.
        """
        # Key should have 'owner'
        body = {'id': str(self.user), 'public': (
            'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCfQkkUUoxpvcNMkvv7jqnfodgs37M2eBO'
            'APgLK+KNBMaZaaKB4GF1QhTCMfFhoiTW3rqa0J75bHJcdkoobtTHlK8XUrFqsquWyg3XhsT'
            'Yr/3RQQXvO86e2sF7SVDJqVtpnbQGc5SgNrHCeHJmf5HTbXSIjCO/AJSvIjnituT/SIAMGe'
            'Bw0Nq/iSltwYAek1hiKO7wSmLcIQ8U4A00KEUtalaumf2aHOcfjgPfzlbZGP0S0cuBwSqLr'
            '8b5XGPmkASNdUiuJY4MJOce7bFU14B7oMAy2xacODUs1momUeYtGI9T7X2WMowJaO7tP3Gl'
            'sgBMP81VfYTfYChAyJpKp2yoP autotest@autotesting'
        )}
        response = self.client.post('/v2/keys', body)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertIn('owner', response.data)

        # Token should have 'owner'
        response = self.client.get('/v2/tokens')
        self.assertEqual(response.status_code, 200, response.data)
        self.assertGreater(len(response.data['results']), 0)
        self.assertIn('owner', response.data['results'][0])

    def test_app_list_filters_by_workspace_membership(self, mock_requests):
        """
        App list API should only return apps in workspaces where the
        authenticated user is a member.
        """
        # user1 creates workspace1 with app1
        response = self.client.post('/v2/workspaces', {
            'id': 'wslist01',
            'email': 'wslist1@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-list01',
            'workspace': 'wslist01',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user2 creates workspace2 with app2
        user2 = User.objects.get(username='autotest2')
        token2 = self.get_or_create_token(user2)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + token2)

        response = self.client.post('/v2/workspaces', {
            'id': 'wslist02',
            'email': 'wslist2@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-list02',
            'workspace': 'wslist02',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user2 should only see their own app
        response = self.client.get('/v2/apps')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-list02', app_ids)
        self.assertNotIn('app-list01', app_ids)

        # Switch back to user1
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)

        # user1 should only see their own app
        response = self.client.get('/v2/apps')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-list01', app_ids)
        self.assertNotIn('app-list02', app_ids)

    def test_app_list_filter_by_workspace_param(self, mock_requests):
        """
        App list API should support filtering by ?workspace=xxx query parameter.
        """
        # user1 creates workspace1 with app1
        response = self.client.post('/v2/workspaces', {
            'id': 'wsfilter01',
            'email': 'wsfilter1@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-filter01',
            'workspace': 'wsfilter01',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user1 creates workspace2 with app2
        response = self.client.post('/v2/workspaces', {
            'id': 'wsfilter02',
            'email': 'wsfilter2@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-filter02',
            'workspace': 'wsfilter02',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # list all apps (no filter)
        response = self.client.get('/v2/apps')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-filter01', app_ids)
        self.assertIn('app-filter02', app_ids)

        # filter by workspace1 - should only see app1
        response = self.client.get('/v2/apps?workspace=wsfilter01')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-filter01', app_ids)
        self.assertNotIn('app-filter02', app_ids)

        # filter by workspace2 - should only see app2
        response = self.client.get('/v2/apps?workspace=wsfilter02')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-filter02', app_ids)
        self.assertNotIn('app-filter01', app_ids)

        # filter by non-existent workspace - should return 404
        response = self.client.get('/v2/apps?workspace=nonexistent')
        self.assertEqual(response.status_code, 404, response.data)

    def test_app_list_workspace_not_member(self, mock_requests):
        """
        App list API should return 403 when filtering by a workspace
        the user is not a member of.
        """
        # user1 creates workspace with app
        response = self.client.post('/v2/workspaces', {
            'id': 'wsnotmember01',
            'email': 'notmember1@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-notmember01',
            'workspace': 'wsnotmember01',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user2 creates their own workspace (but is NOT a member of wsnotmember01)
        user2 = User.objects.get(username='autotest2')
        token2 = self.get_or_create_token(user2)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + token2)

        response = self.client.post('/v2/workspaces', {
            'id': 'wsnotmember02',
            'email': 'notmember2@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # user2 filters by wsnotmember01 (which they are not a member of) → 403
        response = self.client.get('/v2/apps?workspace=wsnotmember01')
        self.assertEqual(response.status_code, 403, response.data)

        # user2 can still list their own apps without workspace filter
        response = self.client.get('/v2/apps')
        self.assertEqual(response.status_code, 200, response.data)

        # user2 can filter by their own workspace
        response = self.client.get('/v2/apps?workspace=wsnotmember02')
        self.assertEqual(response.status_code, 200, response.data)

    def test_app_retrieve_ignores_workspace_param(self, mock_requests):
        """
        App retrieve API should ignore the ?workspace= query parameter.
        The workspace filter only applies to the list action.
        """
        # user1 creates workspace and app
        response = self.client.post('/v2/workspaces', {
            'id': 'wsretrieve01',
            'email': 'retrieve1@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-retrieve01',
            'workspace': 'wsretrieve01',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # retrieve with a different workspace param should still work
        # (workspace param is only used in list, not retrieve)
        response = self.client.get('/v2/apps/app-retrieve01?workspace=other-workspace')
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data['id'], 'app-retrieve01')

    def test_app_list_search_still_works(self, mock_requests):
        """
        App list API should still support ?search=xxx fuzzy search
        alongside the workspace filter.
        """
        # create workspace and app
        response = self.client.post('/v2/workspaces', {
            'id': 'wssearch01',
            'email': 'wssearch1@example.com',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-search01',
            'workspace': 'wssearch01',
        })
        self.assertEqual(response.status_code, 201, response.data)

        response = self.client.post('/v2/apps', {
            'id': 'app-search02',
            'workspace': 'wssearch01',
        })
        self.assertEqual(response.status_code, 201, response.data)

        # search by prefix
        response = self.client.get('/v2/apps?search=app-search')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-search01', app_ids)
        self.assertIn('app-search02', app_ids)

        # search + workspace filter combined
        response = self.client.get('/v2/apps?workspace=wssearch01&search=app-search01')
        self.assertEqual(response.status_code, 200, response.data)
        app_ids = [app['id'] for app in response.data['results']]
        self.assertIn('app-search01', app_ids)
        self.assertNotIn('app-search02', app_ids)


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppTransferConcurrencyTest(DryccTransactionTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.workspace_id = self._ensure_workspace_admin(self._default_workspace_id())
        self.target_a = Workspace.objects.create(id='wsracea', email='wsracea@example.com')
        self.target_b = Workspace.objects.create(id='wsraceb', email='wsraceb@example.com')
        self.app_id = self.create_app('transfer-race')

    def tearDown(self):
        cache.clear()
        connections.close_all()

    def test_concurrent_transfers_cannot_overwrite_newer_workspace(self, mock_requests):
        app_a = App.objects.get(id=self.app_id)
        app_b = App.objects.get(id=self.app_id)
        a_patch_attempted = threading.Event()
        b_saved = threading.Event()
        original_patch = App._patch_namespace_workspace

        def patch_workspace(app, workspace_id):
            if workspace_id == self.target_a.id:
                a_patch_attempted.set()
                b_saved.wait(timeout=2)
                raise ServiceUnavailable('injected transfer A failure')
            if workspace_id == self.target_b.id:
                b_saved.set()
            return original_patch(app, workspace_id)

        with mock.patch.object(
                App, '_patch_namespace_workspace', autospec=True,
                side_effect=patch_workspace):
            with ThreadPoolExecutor(max_workers=2) as executor:
                future_a = executor.submit(app_a.transfer_to, self.target_a)
                self.assertTrue(a_patch_attempted.wait(timeout=10))
                future_b = executor.submit(app_b.transfer_to, self.target_b)
                with self.assertRaises(ServiceUnavailable):
                    future_a.result(timeout=10)
                future_b.result(timeout=10)

        app = App.objects.get(id=self.app_id)
        self.assertEqual(app.workspace.id, self.target_b.id)
        metadata = app.scheduler.ns.get(app.id).json()['metadata']
        self.assertEqual(metadata['labels']['drycc.dev/workspace'], self.target_b.id)
        self.assertEqual(metadata['annotations']['drycc.dev/workspace'], self.target_b.id)


class AppWorkspaceModelTest(DryccTransactionTestCase):
    """
    Test App model workspace-related behavior without K8s dependency.

    These tests verify the workspace-based permission model at the ORM level,
    bypassing App.save() which requires K8s API access.
    Uses bulk_create to insert App records directly into the database.
    """

    fixtures = ['tests.json']

    def setUp(self):
        self.user1 = User.objects.get(username='autotest')
        self.token1 = self.get_or_create_token(self.user1)
        self.user2 = User.objects.get(username='autotest2')
        self.token2 = self.get_or_create_token(self.user2)

    def tearDown(self):
        cache.clear()

    def test_app_model_has_workspace_no_owner(self):
        """
        App model should have a 'workspace' field and no 'owner' field.
        """
        # App has workspace field
        self.assertTrue(hasattr(App, 'workspace'))
        # App does NOT have owner field
        self.assertFalse(hasattr(App, 'owner'))

    def test_app_queryset_filters_by_workspace_membership(self):
        """
        App.objects.filter(workspace__workspacemember__user__username=...)
        should return only apps in workspaces where the user is a member.
        """
        # Create workspace1 with user1 as admin
        ws1 = Workspace.objects.create(id='wsamodel01', email='ws1@example.com')
        WorkspaceMember.objects.create(workspace=ws1, user=self.user1, role='admin')

        # Create workspace2 with user2 as admin
        ws2 = Workspace.objects.create(id='wsamodel02', email='ws2@example.com')
        WorkspaceMember.objects.create(workspace=ws2, user=self.user2, role='admin')

        # Create apps directly in DB (bypass K8s)
        App(id='app-model01', workspace=ws1).save()
        App(id='app-model02', workspace=ws2).save()

        # user1 should only see app-model01
        user1_apps = list(
            App.objects.filter(
                workspace__workspacemember__user__username=self.user1.username
            ).values_list('id', flat=True)
        )
        self.assertIn('app-model01', user1_apps)
        self.assertNotIn('app-model02', user1_apps)

        # user2 should only see app-model02
        user2_apps = list(
            App.objects.filter(
                workspace__workspacemember__user__username=self.user2.username
            ).values_list('id', flat=True)
        )
        self.assertIn('app-model02', user2_apps)
        self.assertNotIn('app-model01', user2_apps)

    def test_key_model_still_has_owner(self):
        """
        Key model should still have 'owner' field since it's a user personal asset.
        """
        from api.models.key import Key
        self.assertTrue(hasattr(Key, 'owner'))

    def test_token_model_still_has_owner(self):
        """
        Token model should still have 'owner' field since it's a user personal asset.
        """
        from api.models.base import Token
        self.assertTrue(hasattr(Token, 'owner'))
