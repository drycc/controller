from unittest import mock

from asgiref.sync import async_to_sync
from django.test import SimpleTestCase, override_settings

from api import monitor


REPLICA_TEMPLATE = (
    'max by (namespace, deployment) ('
    'max_over_time(kube_deployment_spec_replicas'
    '{namespace=~"{{namespaces}}"}[{{duration}}]))'
)


class AppReplicaUsageQueryTest(SimpleTestCase):

    @override_settings(
        DRYCC_VICTORIAMETRICS_URL='http://victoriametrics.example.test',
        DRYCC_APP_REPLICA_USAGE_TEMPLATE=REPLICA_TEMPLATE,
    )
    def test_query_app_replica_usage_renders_complete_hour_query(self):
        with mock.patch(
                'api.monitor.query_prom', new_callable=mock.AsyncMock,
                return_value=[]) as query_prom:
            result = async_to_sync(monitor.query_app_replica_usage)(
                ['app-one'], 100, 3700)

        self.assertEqual(result, [])
        query_prom.assert_awaited_once()
        url, params = query_prom.await_args.args
        self.assertEqual(url, 'http://victoriametrics.example.test/api/v1/query')
        self.assertIn('namespace=~"app-one"', params['query'])
        self.assertIn('[3600s]', params['query'])
        self.assertIn('kube_deployment_spec_replicas', params['query'])
        self.assertEqual(params['time'], 3700)
        self.assertNotIn('start', params)
        self.assertNotIn('end', params)

    @override_settings(
        DRYCC_VICTORIAMETRICS_URL='http://victoriametrics.example.test',
        DRYCC_APP_REPLICA_USAGE_TEMPLATE='',
    )
    def test_blank_template_skips_query(self):
        with mock.patch(
                'api.monitor.query_prom', new_callable=mock.AsyncMock) as query_prom:
            result = async_to_sync(monitor.query_app_replica_usage)(
                ['app-one'], 100, 3700)

        self.assertEqual(result, [])
        query_prom.assert_not_awaited()
