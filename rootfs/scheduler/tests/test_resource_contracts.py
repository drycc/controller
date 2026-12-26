import inspect
from unittest import mock, TestCase

from requests import Response

from scheduler.exceptions import KubeHTTPException
from scheduler.resources import Resource
from scheduler.resources.events import Events
from scheduler.resources.pod import Pod
from scheduler.resources.pvc import PersistentVolumeClaim


CLUSTER_RESOURCES = {'AddonClass', 'Namespace', 'Node', 'PersistentVolume'}
CRUD_METHODS = {'get', 'create', 'put', 'patch', 'delete'}
TRUE_IGNORE_EXCEPTION_DEFAULTS = {
    'AddonClass': {'get'},
    'AddonResource': {'get', 'create', 'put', 'delete'},
    'Certificate': {'get'},
    'CertificateRequest': {'get'},
    'Gateway': {'delete'},
    'GRPCRoute': {'delete'},
    'HTTPRoute': {'delete'},
    'Issuer': {'get', 'create', 'put'},
    'ListenerSet': {'delete'},
    'Route': {'delete'},
    'TCPRoute': {'delete'},
    'TLSRoute': {'delete'},
    'UDPRoute': {'delete'},
}


def error_response_client():
    response = Response()
    response.status_code = 500
    response.reason = 'Internal Server Error'
    response._content = b'{}'
    client = mock.Mock()
    client.metadata = {}
    client.http_get.return_value = response
    client.http_post.return_value = response
    client.http_put.return_value = response
    client.http_patch.return_value = response
    client.http_delete.return_value = response
    client.query_params.side_effect = lambda **kwargs: {}
    client.unhealthy.side_effect = lambda status: not 200 <= status <= 299
    client.pod = Pod(client)
    return client, response


def operation_kwargs(class_name, method_name):
    kwargs = {}
    if class_name in {'Deployment', 'Job', 'Pod', 'ReplicationController'}:
        kwargs.update(app_type='web', image='example')
    kwargs.update({
        'AddonResource': {'kind': 'Addon', 'plural': 'addons', 'manifest': {}},
        'Certificate': {'hosts': ['example.com'], 'version': '1'},
        'Daemonset': {'manifest': {}},
        'Deployment': {'deploy_batches': 1, 'manifest': {}},
        'Events': {'message': 'test'} if method_name == 'create' else {},
        'HorizontalPodAutoscaler': {
            'manifest': {}, 'min': 1, 'max': 2,
            'target': {
                'apiVersion': 'apps/v1', 'kind': 'Deployment',
                'metadata': {'name': 'example'},
            },
        },
        'Issuer': {'server': 'https://acme.example.com', 'parent_refs': []},
        'ListenerSet': {'parent_ref': {}},
        'Secret': {'data': {}},
        'Statefulset': {'manifest': {}},
        'GRPCRoute': {'parent_refs': [], 'rules': []},
        'HTTPRoute': {'parent_refs': [], 'rules': []},
        'Route': {'parent_refs': [], 'rules': []},
        'TCPRoute': {'parent_refs': [], 'rules': []},
        'TLSRoute': {'parent_refs': [], 'rules': []},
        'UDPRoute': {'parent_refs': [], 'rules': []},
    }.get(class_name, {}))
    return kwargs


def resource_class(class_name):
    return next(cls for cls in Resource if cls.__name__ == class_name)


class ResourceContractTest(TestCase):
    def test_crud_signatures_and_legacy_defaults(self):
        for resource_class in Resource:
            class_name = resource_class.__name__
            for method_name in CRUD_METHODS:
                if not hasattr(resource_class, method_name):
                    continue
                with self.subTest(resource=class_name, method=method_name):
                    parameters = list(inspect.signature(
                        getattr(resource_class, method_name)).parameters.values())
                    self.assertEqual(parameters[0].name, 'self')
                    parameters = parameters[1:]
                    expected_names = ['name', 'ignore_exception', 'kwargs']
                    if class_name not in CLUSTER_RESOURCES:
                        expected_names.insert(0, 'namespace')
                    self.assertEqual([parameter.name for parameter in parameters],
                                     expected_names)
                    self.assertEqual(parameters[-1].kind, inspect.Parameter.VAR_KEYWORD)
                    ignore_exception = parameters[-2]
                    self.assertIsInstance(ignore_exception.default, bool)
                    expected_default = method_name in TRUE_IGNORE_EXCEPTION_DEFAULTS.get(
                        class_name, set())
                    self.assertIs(ignore_exception.default, expected_default)
                    name = parameters[-3]
                    if method_name == 'get':
                        self.assertIsNone(name.default)
                    else:
                        self.assertIs(name.default, inspect.Parameter.empty)

    def test_crud_status_contract(self):
        for cls in Resource:
            class_name = cls.__name__
            for method_name in CRUD_METHODS:
                if not hasattr(cls, method_name):
                    continue
                with self.subTest(resource=class_name, method=method_name):
                    client, response = error_response_client()
                    resource = cls(client)
                    if class_name == 'Pod':
                        client.pod = resource
                    args = (
                        ('example',) if class_name in CLUSTER_RESOURCES
                        else ('drycc', 'example')
                    )
                    method = getattr(resource, method_name)
                    try:
                        actual = method(
                            *args, ignore_exception=True,
                            **operation_kwargs(class_name, method_name))
                    except Exception as error:
                        self.fail(f'ignore_exception=True raised {error!r}')
                    self.assertIs(actual, response)
                    try:
                        method(
                            *args, ignore_exception=False,
                            **operation_kwargs(class_name, method_name))
                    except KubeHTTPException:
                        pass
                    except Exception as error:
                        self.fail(f'ignore_exception=False raised {error!r}')
                    else:
                        self.fail('ignore_exception=False did not raise KubeHTTPException')

    def test_cluster_delete_urls(self):
        expected_urls = {
            'AddonClass': '/apis/addons.drycc.dev/v1/addonclasses/example',
            'Namespace': '/api/v1/namespaces/example',
            'Node': '/api/v1/nodes/example',
            'PersistentVolume': '/api/v1/persistentvolumes/example',
        }
        for class_name, expected_url in expected_urls.items():
            with self.subTest(resource=class_name):
                client, response = error_response_client()
                response.status_code = 200
                resource = resource_class(class_name)(client)
                actual = resource.delete('example', ignore_exception=False)
                self.assertIs(actual, response)
                client.http_delete.assert_called_once_with(expected_url)

    def test_strict_create_requires_201(self):
        for class_name in {'Certificate', 'Events', 'Namespace'}:
            for status_code in (200, 201):
                with self.subTest(resource=class_name, status=status_code):
                    client, response = error_response_client()
                    response.status_code = status_code
                    resource = resource_class(class_name)(client)
                    args = ('example',) if class_name == 'Namespace' else ('drycc', 'example')
                    actual = resource.create(
                        *args, ignore_exception=True, **operation_kwargs(class_name, 'create'))
                    self.assertIs(actual, response)
                    if status_code == 200:
                        with self.assertRaises(KubeHTTPException):
                            resource.create(
                                *args, ignore_exception=False,
                                **operation_kwargs(class_name, 'create'))
                    else:
                        actual = resource.create(
                            *args, ignore_exception=False,
                            **operation_kwargs(class_name, 'create'))
                        self.assertIs(actual, response)

    def test_regular_create_accepts_healthy_non_201_status(self):
        client, response = error_response_client()
        response.status_code = 200
        service = resource_class('Service')(client)
        actual = service.create('drycc', 'example', ignore_exception=False)
        self.assertIs(actual, response)

    def test_pvc_create_error_identifies_resource_name(self):
        client, _ = error_response_client()
        pvc = PersistentVolumeClaim(client)
        with self.assertRaises(KubeHTTPException) as context:
            pvc.create('drycc', 'claim-1', ignore_exception=False)
        self.assertIn('persistentvolumeclaim "claim-1"', str(context.exception))

    def test_base_resource_helpers(self):
        client, response = error_response_client()
        resource = Resource(client)
        for method_name in (
                '_resource_url', '_get_response', '_merge_patch', '_delete_response'):
            self.assertTrue(hasattr(resource, method_name), method_name)

        self.assertEqual(
            resource._resource_url('drycc', 'pods', 'pod-1'),
            '/api/v1/namespaces/drycc/pods/pod-1')
        self.assertEqual(
            resource._resource_url(None, 'nodes', 'node-1'),
            '/api/v1/nodes/node-1')
        resource.api_prefix = 'apis'
        self.assertEqual(
            resource._resource_url('drycc', 'horizontalpodautoscalers', 'hpa-1',
                                   api_version='autoscaling/v2'),
            '/apis/autoscaling/v2/namespaces/drycc/horizontalpodautoscalers/hpa-1')

        manifest = {'spec': {'replicas': 0}}
        actual = resource._merge_patch(
            '/api/v1/namespaces/drycc/pods/pod-1', manifest, True,
            'patch Pod "{}"', 'pod-1')
        self.assertIs(actual, response)
        client.http_patch.assert_called_once_with(
            '/api/v1/namespaces/drycc/pods/pod-1', json=manifest,
            headers={'Content-Type': 'application/merge-patch+json'})
        with self.assertRaises(KubeHTTPException):
            resource._delete_response(
                '/api/v1/namespaces/drycc/pods/pod-1', False,
                'delete Pod "{}" in Namespace "{}"', 'pod-1', 'drycc')

    def test_events_get_supports_a_single_name(self):
        client, response = error_response_client()
        response.status_code = 200
        events = Events(client)
        try:
            actual = events.get('drycc', 'event-1', ignore_exception=False)
        except TypeError as error:
            self.fail(str(error))
        self.assertIs(actual, response)
        client.http_get.assert_called_once_with(
            '/apis/events.k8s.io/v1/namespaces/drycc/events/event-1', params={})
