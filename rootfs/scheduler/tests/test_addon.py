"""
Unit tests for the Drycc scheduler addon resource.

Run the tests with './manage.py test scheduler'
"""
from unittest import mock, TestCase

from scheduler import KubeException
from scheduler.resources.addon import AddonClass, AddonResource


class AddonClassResourceTest(TestCase):
    """Tests scheduler addon class resource URL construction."""

    def test_get_list_url(self):
        """Ensure listing AddonClasses uses the correct API path."""
        client = mock.Mock()
        resource = AddonClass(client)
        resource.get()
        client.http_get.assert_called_once_with(
            '/apis/addons.drycc.dev/v1/addonclasses', params=None)

    def test_get_item_url(self):
        """Ensure fetching a single AddonClass uses the correct API path."""
        client = mock.Mock()
        resource = AddonClass(client)
        resource.get('valkey')
        client.http_get.assert_called_once_with(
            '/apis/addons.drycc.dev/v1/addonclasses/valkey', params=None)


class AddonResourceTest(TestCase):
    """Tests explicit composite resource identity and URL construction."""

    def setUp(self):
        self.client = mock.Mock()
        self.client.query_params.return_value = {}
        self.client.unhealthy.return_value = False
        self.resource = AddonResource(self.client)
        self.manifest = {'apiVersion': 'addons.drycc.dev/v1', 'kind': 'Generic'}

    def test_addon_resource_uses_explicit_plural(self):
        self.resource.get(
            'example-app', 'generic-one', kind='Generic', plural='generics')
        self.client.http_get.assert_called_once_with(
            '/apis/addons.drycc.dev/v1/namespaces/example-app/generics/generic-one',
            params={})

        self.resource.create(
            'example-app', 'generic-one', kind='Generic', plural='generics',
            manifest=self.manifest)
        self.client.http_post.assert_called_once_with(
            '/apis/addons.drycc.dev/v1/namespaces/example-app/generics',
            json=self.manifest)

        self.resource.put(
            'example-app', 'generic-one', kind='Generic', plural='generics',
            manifest=self.manifest)
        self.client.http_put.assert_called_once_with(
            '/apis/addons.drycc.dev/v1/namespaces/example-app/generics/generic-one',
            json=self.manifest)

        self.resource.delete(
            'example-app', 'generic-one', kind='Generic', plural='generics')
        self.client.http_delete.assert_called_once_with(
            '/apis/addons.drycc.dev/v1/namespaces/example-app/generics/generic-one')

    def test_addon_resource_requires_explicit_plural(self):
        calls = (
            lambda kwargs: self.resource.get('example-app', 'generic-one', **kwargs),
            lambda kwargs: self.resource.create(
                'example-app', 'generic-one', manifest=self.manifest, **kwargs),
            lambda kwargs: self.resource.put(
                'example-app', 'generic-one', manifest=self.manifest, **kwargs),
            lambda kwargs: self.resource.delete('example-app', 'generic-one', **kwargs),
        )
        for call in calls:
            for kwargs in ({'kind': 'Generic'}, {'plural': 'generics'}):
                with self.subTest(call=call, kwargs=kwargs):
                    with self.assertRaises(KubeException):
                        call(kwargs)
        self.client.http_get.assert_not_called()
        self.client.http_post.assert_not_called()
        self.client.http_put.assert_not_called()
        self.client.http_delete.assert_not_called()
