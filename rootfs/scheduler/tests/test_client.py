from unittest import mock

from django.conf import settings
from django.core.cache import cache
from django.test import TestCase

from scheduler import KubeHTTPClient
from scheduler.mock import MockSchedulerClient


class ClientResourceIsolationTest(TestCase):
    def assert_resource_instances_are_isolated(self, client_class):
        first_metadata = {
            'labels': {'drycc.dev/app': 'first', 'drycc.dev/workspace': 'first-workspace'}
        }
        second_metadata = {
            'labels': {'drycc.dev/app': 'second', 'drycc.dev/workspace': 'second-workspace'}
        }
        first = client_class(settings.SCHEDULER_URL, metadata=first_metadata)
        second = client_class(settings.SCHEDULER_URL, metadata=second_metadata)

        for client, metadata in (
                (first, first_metadata), (second, second_metadata),
                (first, first_metadata), (second, second_metadata)):
            for resource_name in ('deployment', 'pod', 'service'):
                app = metadata['labels']['drycc.dev/app']
                with self.subTest(app=app, resource=resource_name):
                    resource = getattr(client, resource_name)
                    self.assertIs(resource.client, client)
                    self.assertIs(resource.metadata, metadata)

    def test_kube_http_client_resources_are_isolated(self):
        self.assert_resource_instances_are_isolated(KubeHTTPClient)

    def test_mock_scheduler_client_resources_are_isolated(self):
        self.addCleanup(cache.clear)
        self.assert_resource_instances_are_isolated(MockSchedulerClient)

    def test_mock_scheduler_client_seeds_resources_once(self):
        self.addCleanup(cache.clear)
        cache.clear()
        with mock.patch.object(
                MockSchedulerClient, '_setup_node', autospec=True) as setup_node:
            MockSchedulerClient(settings.SCHEDULER_URL)

        setup_node.assert_called_once()
