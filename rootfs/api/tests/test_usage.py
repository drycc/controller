import importlib
import logging
import math
import uuid
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests
from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.utils import timezone as django_timezone

from api.models.app import App
from api.models.config import Config
from api.models.gateway import Gateway
from api.models.usage import UsageOutbox
from api.models.volume import Volume
from api.usage import build_usage_event, deliver_pending_usage


class UsageOutboxModelTest(TestCase):

    def create_outbox(self, identifier='a' * 64):
        return UsageOutbox.objects.create(
            identifier=identifier,
            payload={'identifier': identifier, 'usage': 1},
            available_at=datetime.fromtimestamp(1700000000, tz=timezone.utc),
        )

    def test_fields_and_defaults(self):
        outbox = UsageOutbox(
            identifier='a' * 64,
            payload={'identifier': 'a' * 64, 'usage': 1},
            available_at=datetime.fromtimestamp(1700000000, tz=timezone.utc),
        )

        self.assertEqual(outbox.status, 'pending')
        self.assertEqual(outbox.attempts, 0)
        self.assertIsNone(outbox.delivered_at)
        self.assertEqual(outbox.last_error, '')
        self.assertEqual(UsageOutbox._meta.get_field('identifier').max_length, 64)
        self.assertTrue(UsageOutbox._meta.get_field('identifier').unique)
        self.assertEqual(UsageOutbox._meta.get_field('payload').get_internal_type(), 'JSONField')
        self.assertEqual(
            UsageOutbox._meta.get_field('attempts').get_internal_type(),
            'PositiveIntegerField')
        self.assertTrue(UsageOutbox._meta.get_field('available_at').db_index)
        self.assertTrue(UsageOutbox._meta.get_field('delivered_at').null)
        self.assertTrue(UsageOutbox._meta.get_field('delivered_at').db_index)
        self.assertTrue(UsageOutbox._meta.get_field('last_error').blank)
        self.assertEqual(
            UsageOutbox._meta.get_field('last_error').get_internal_type(), 'TextField')
        self.assertEqual(
            {choice[0] for choice in UsageOutbox._meta.get_field('status').choices},
            {'pending', 'delivered', 'failed'})

    def test_identifier_is_unique(self):
        self.create_outbox()

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.create_outbox()

    def test_status_and_available_at_are_indexed_together(self):
        indexes = [tuple(index.fields) for index in UsageOutbox._meta.indexes]

        self.assertIn(('status', 'available_at'), indexes)

    def test_migration_matches_model_fields_and_indexes(self):
        migration = importlib.import_module('api.migrations.0036_usageoutbox')
        operation = migration.Migration.operations[0]

        self.assertEqual(migration.Migration.dependencies, [('api', '0035_app_archived')])
        for name, migration_field in operation.fields:
            with self.subTest(field=name):
                model_field = UsageOutbox._meta.get_field(name)
                self.assertEqual(
                    migration_field.deconstruct()[1:], model_field.deconstruct()[1:])
        self.assertEqual(
            [index.deconstruct() for index in operation.options['indexes']],
            [index.deconstruct() for index in UsageOutbox._meta.indexes])


class UsageEventTest(SimpleTestCase):

    def setUp(self):
        self.event_data = {
            'app_id': '12345678-1234-5678-1234-567812345678',
            'workspace': '87654321-4321-8765-4321-876543218765',
            'name': 'web',
            'type': 'limits',
            'unit': 'number',
            'usage': 12.5,
            'kwargs': {'note': '雪', 'ptype': 'web'},
            'timestamp': 1700000000,
        }

    def build_event(self, **overrides):
        data = self.event_data.copy()
        data.update(overrides)
        return build_usage_event(**data)

    def test_exact_wire_shape_and_fixed_canonical_identifier(self):
        event = self.build_event()

        self.assertEqual(event, {
            'app_id': '12345678-1234-5678-1234-567812345678',
            'workspace': '87654321-4321-8765-4321-876543218765',
            'name': 'web',
            'type': 'limits',
            'unit': 'number',
            'usage': 12.5,
            'kwargs': {'note': '雪', 'ptype': 'web'},
            'timestamp': 1700000000,
            'identifier': 'deb588aa5e532822a1336a420416cfdfc956e63f9664c40193d1f4cc940794d8',
        })

    def test_normalizes_uuids_numeric_strings_and_subsecond_timestamps(self):
        event = self.build_event(
            app_id=uuid.UUID('12345678-1234-5678-1234-567812345678'),
            workspace='87654321432187654321876543218765'.upper(),
            usage='12.500',
            timestamp=1700000000.999,
        )

        self.assertEqual(event['app_id'], '12345678-1234-5678-1234-567812345678')
        self.assertEqual(event['workspace'], '87654321-4321-8765-4321-876543218765')
        self.assertEqual(event['usage'], 12.5)
        self.assertIsInstance(event['usage'], float)
        self.assertEqual(event['timestamp'], 1700000000)
        self.assertEqual(event['identifier'], self.build_event()['identifier'])

    def test_identifier_excludes_the_measured_usage(self):
        first = self.build_event(usage=1)
        second = self.build_event(usage=999)

        self.assertEqual(first['identifier'], second['identifier'])
        self.assertEqual(first['usage'], 1)
        self.assertEqual(second['usage'], 999)

    def test_periodic_events_are_deterministic(self):
        self.assertEqual(self.build_event(), self.build_event(event_key=None))

    def test_event_keys_separate_real_time_events(self):
        first = self.build_event(event_key=uuid.UUID(int=1).hex)
        second = self.build_event(event_key=uuid.UUID(int=2).hex)

        self.assertNotEqual(first['identifier'], second['identifier'])
        self.assertNotEqual(first['identifier'], self.build_event()['identifier'])
        self.assertEqual(first, self.build_event(event_key=uuid.UUID(int=1).hex))

    def test_distinct_ptypes_and_periods_have_distinct_identifiers(self):
        web = self.build_event(kwargs={'ptype': 'web'})
        worker = self.build_event(kwargs={'ptype': 'worker'})
        next_period = self.build_event(
            kwargs={'ptype': 'web'}, timestamp=self.event_data['timestamp'] + 3600)

        self.assertEqual(len({
            web['identifier'], worker['identifier'], next_period['identifier'],
        }), 3)

    def test_rejects_invalid_usage(self):
        invalid_values = [
            True, False, None, [], {}, '', 'not-a-number', '-1', -1, -0.01,
            math.nan, math.inf, -math.inf, 'NaN', 'Infinity', '-Infinity',
        ]
        for value in invalid_values:
            with self.subTest(usage=value):
                with self.assertRaises((TypeError, ValueError)):
                    self.build_event(usage=value)

    def test_rejects_malformed_uuids(self):
        for field in ('app_id', 'workspace'):
            for value in ('', 'not-a-uuid', None, 123):
                with self.subTest(field=field, value=value):
                    with self.assertRaises((TypeError, ValueError)):
                        self.build_event(**{field: value})

    def test_rejects_empty_or_non_string_names(self):
        for value in ('', None, 7, b'web'):
            with self.subTest(name=value):
                with self.assertRaises((TypeError, ValueError)):
                    self.build_event(name=value)

    def test_rejects_invalid_types_and_units(self):
        for field, values in {
            'type': ('', 'cpu', 'LIMITS', None),
            'unit': ('', 'count', 'NUMBER', None),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaises((TypeError, ValueError)):
                        self.build_event(**{field: value})

    def test_rejects_non_object_kwargs(self):
        for value in (None, [], (), 'ptype=web', 1):
            with self.subTest(kwargs=value):
                with self.assertRaises((TypeError, ValueError)):
                    self.build_event(kwargs=value)

    def test_rejects_invalid_timestamps(self):
        for value in (-1, -0.01, math.nan, math.inf, -math.inf, None, True, '1700000000'):
            with self.subTest(timestamp=value):
                with self.assertRaises((TypeError, ValueError)):
                    self.build_event(timestamp=value)

    def test_rejects_unknown_top_level_fields(self):
        with self.assertRaises(TypeError):
            self.build_event(unexpected='value')

    def test_distinct_metric_resources_and_directions_have_distinct_identifiers(self):
        network = self.build_event(
            type='network', unit='bytes', name='ingress', kwargs={'pod': 'web-1'})
        other_pod = self.build_event(
            type='network', unit='bytes', name='ingress', kwargs={'pod': 'web-2'})
        egress = self.build_event(
            type='network', unit='bytes', name='egress', kwargs={'pod': 'web-1'})
        volume = self.build_event(
            type='volume', unit='bytes', name='csi', kwargs={'persistentvolumeclaim': 'pvc-1'})
        other_pvc = self.build_event(
            type='volume', unit='bytes', name='csi', kwargs={'persistentvolumeclaim': 'pvc-2'})

        self.assertEqual(len({
            network['identifier'], other_pod['identifier'], egress['identifier'],
            volume['identifier'], other_pvc['identifier'],
        }), 5)


@override_settings(DRYCC_APP_GATEWAY_CLASS='drycc-gateway')
class UsageProducerTest(SimpleTestCase):

    def setUp(self):
        self.app = App(
            uuid=uuid.UUID('12345678-1234-5678-1234-567812345678'),
            workspace_id=uuid.UUID('87654321-4321-8765-4321-876543218765'),
            structure={'web': 2, 'worker': 3},
        )
        self.timestamp = 1700001234.75
        self.hour = 1699999200

    def app_usage(self, app=None, timestamp=None, event_key=None):
        app = app or self.app
        timestamp = self.timestamp if timestamp is None else timestamp
        with mock.patch.object(App, 'config_set') as config_set:
            config_set.latest.return_value = Config(limits={
                'web': 'standard-web', 'worker': 'standard-worker',
            })
            kwargs = {} if event_key is None else {'event_key': event_key}
            return app.to_usage(timestamp, **kwargs)

    def test_app_usage_has_exact_canonical_events_per_ptype(self):
        self.assertEqual(self.app_usage(), [
            {
                'app_id': '12345678-1234-5678-1234-567812345678',
                'workspace': '87654321-4321-8765-4321-876543218765',
                'name': 'standard-web',
                'type': 'limits',
                'unit': 'number',
                'usage': 2,
                'kwargs': {'ptype': 'web'},
                'timestamp': 1700001234,
                'identifier': 'e1dcfcdd0f1f8b579bb407379d0a19782df5ba9899d73ca65459ce358683b926',
            },
            {
                'app_id': '12345678-1234-5678-1234-567812345678',
                'workspace': '87654321-4321-8765-4321-876543218765',
                'name': 'standard-worker',
                'type': 'limits',
                'unit': 'number',
                'usage': 3,
                'kwargs': {'ptype': 'worker'},
                'timestamp': 1700001234,
                'identifier': '1b1c9037d0cc5b61d7c93baf97e835d94c1d3c13850251f40f14354240759d75',
            },
        ])

    def test_app_usage_separates_apps_periods_and_real_time_events(self):
        other_app = App(
            uuid=uuid.UUID('12345678-1234-5678-1234-567812345679'),
            workspace_id=self.app.workspace_id,
            structure=self.app.structure,
        )
        original = self.app_usage()[0]
        other = self.app_usage(app=other_app)[0]
        next_period = self.app_usage(timestamp=self.timestamp + 3600)[0]
        first_signal = self.app_usage(event_key=uuid.UUID(int=1).hex)[0]
        second_signal = self.app_usage(event_key=uuid.UUID(int=2).hex)[0]

        self.assertEqual(len({
            original['identifier'], other['identifier'], next_period['identifier'],
            first_signal['identifier'], second_signal['identifier'],
        }), 5)
        self.assertEqual(first_signal['timestamp'], 1700001234)
        self.assertEqual(second_signal['timestamp'], 1700001234)

    def test_volume_usage_has_complete_canonical_identity(self):
        volume = Volume(app=self.app, name='data', type='csi', size='1G')
        other_volume = Volume(app=self.app, name='backup', type='csi', size='1G')

        event = volume.to_usage(self.timestamp)[0]
        other = other_volume.to_usage(self.timestamp)[0]
        keyed = volume.to_usage(self.timestamp, event_key=uuid.UUID(int=1).hex)[0]

        self.assertEqual(event, {
            'app_id': '12345678-1234-5678-1234-567812345678',
            'workspace': '87654321-4321-8765-4321-876543218765',
            'name': 'csi',
            'type': 'volume',
            'unit': 'bytes',
            'usage': 1073741824,
            'kwargs': {'name': 'data'},
            'timestamp': 1700001234,
            'identifier': '93337a4ae11e867e64d8613ac9a3b0335180af974bf720bcd7323cbd0c08cf34',
        })
        self.assertNotEqual(event['identifier'], other['identifier'])
        self.assertNotEqual(event['identifier'], keyed['identifier'])
        self.assertEqual(keyed['timestamp'], 1700001234)

    def test_gateway_usage_has_canonical_identity_per_name(self):
        gateway = Gateway(app=self.app, name='public')
        other_gateway = Gateway(app=self.app, name='private')

        event = gateway.to_usage(self.timestamp)[0]
        other = other_gateway.to_usage(self.timestamp)[0]
        keyed = gateway.to_usage(self.timestamp, event_key=uuid.UUID(int=1).hex)[0]

        self.assertEqual(event, {
            'app_id': '12345678-1234-5678-1234-567812345678',
            'workspace': '87654321-4321-8765-4321-876543218765',
            'name': 'drycc-gateway',
            'type': 'gateway',
            'unit': 'number',
            'usage': 1,
            'kwargs': {'name': 'public'},
            'timestamp': 1700001234,
            'identifier': 'ffdcdf10594006c2cabc1e2bd1a2a2a9a9bf84027471082bd8adb9349a5ca620',
        })
        self.assertNotEqual(event['identifier'], other['identifier'])
        self.assertNotEqual(event['identifier'], keyed['identifier'])
        self.assertEqual(keyed['timestamp'], 1700001234)

    def test_app_periodic_command_uses_current_hour_boundary(self):
        module = 'api.management.commands.upload_app_usage'
        now = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        with mock.patch.object(App, 'config_set') as config_set, \
                mock.patch.object(App.objects, 'all', return_value=[self.app]), \
                mock.patch(f'{module}.ManagerAPI') as manager, \
                mock.patch(f'{module}.timezone.now', return_value=now), \
                mock.patch(f'{module}.send_usage.apply_async') as send:
            config_set.latest.return_value = Config(limits={
                'web': 'standard-web', 'worker': 'standard-worker',
            })
            manager.return_value.enabled = True
            call_command('upload_app_usage')

        events = send.call_args.kwargs['args'][0]
        self.assertEqual([event['timestamp'] for event in events], [self.hour, self.hour])
        self.assertEqual([event['identifier'] for event in events], [
            'cd73a51e9ba5c7c4410b9861a78fb3ffc85f550380b08bc1154d6995d2f6ebfd',
            '9218cf57dc18179887ac32c5a9b85621effde0938e85afc35d18bc66c12b612f',
        ])

    def test_gateway_periodic_command_uses_current_hour_boundary(self):
        module = 'api.management.commands.upload_gateway_usage'
        gateway = Gateway(app=self.app, name='public')
        now = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        with mock.patch.object(Gateway.objects, 'all', return_value=[gateway]), \
                mock.patch(f'{module}.ManagerAPI') as manager, \
                mock.patch(f'{module}.timezone.now', return_value=now), \
                mock.patch(f'{module}.send_usage.apply_async') as send:
            manager.return_value.enabled = True
            call_command('upload_gateway_usage')

        event = send.call_args.kwargs['args'][0][0]
        self.assertEqual(event['timestamp'], self.hour)
        self.assertEqual(
            event['identifier'],
            'b05b6be5748030076ebb6cc4971999ba13bc6c1c15bd3e93332cfe154ac48eff',
        )


class UsageDeliveryTest(TransactionTestCase):

    def create_outbox(self, number=1, **overrides):
        identifier = f'{number:064x}'
        values = {
            'identifier': identifier,
            'payload': {'identifier': identifier, 'usage': number},
            'available_at': django_timezone.now() - timedelta(minutes=1),
        }
        values.update(overrides)
        return UsageOutbox.objects.create(**values)

    @staticmethod
    def response_for(payloads, status='accepted'):
        return {
            'results': [
                {'identifier': event['identifier'], 'status': status}
                for event in payloads
            ],
        }

    def deliver(self, response=None, side_effect=None, limit=1000):
        with mock.patch('api.usage.ManagerAPI') as manager:
            if side_effect is not None:
                manager.return_value.send_usage.side_effect = side_effect
            else:
                manager.return_value.send_usage.return_value = response
            delivered = deliver_pending_usage(limit=limit)
        return delivered, manager.return_value.send_usage

    def test_maps_all_event_statuses_and_counts_only_delivered(self):
        rows = [self.create_outbox(number) for number in range(1, 5)]
        response = {'results': [
            {'identifier': rows[0].identifier, 'status': 'accepted'},
            {'identifier': rows[1].identifier, 'status': 'pending'},
            {'identifier': rows[2].identifier, 'status': 'duplicate'},
            {'identifier': rows[3].identifier, 'status': 'rejected'},
        ]}

        delivered, send = self.deliver(response=response)

        self.assertEqual(delivered, 3)
        self.assertEqual(
            send.call_args.args[0], [row.payload for row in rows])
        for row in rows:
            row.refresh_from_db()
        self.assertEqual(
            [row.status for row in rows],
            ['delivered', 'delivered', 'delivered', 'failed'])
        for row in rows[:3]:
            self.assertIsNotNone(row.delivered_at)
            self.assertEqual(row.last_error, '')
        self.assertIsNone(rows[3].delivered_at)
        self.assertEqual(rows[3].last_error, 'Dashboard rejected event')
        self.assertTrue(all(row.attempts == 1 for row in rows))

    def test_limit_claims_only_the_oldest_due_rows(self):
        now = django_timezone.now()
        rows = [
            self.create_outbox(
                number, available_at=now - timedelta(minutes=4 - number))
            for number in range(1, 4)
        ]

        delivered, send = self.deliver(
            side_effect=lambda payloads: self.response_for(payloads), limit=2)

        self.assertEqual(delivered, 2)
        self.assertEqual(
            send.call_args.args[0], [rows[0].payload, rows[1].payload])
        for row in rows:
            row.refresh_from_db()
        self.assertEqual([row.status for row in rows], ['delivered', 'delivered', 'pending'])
        self.assertEqual([row.attempts for row in rows], [1, 1, 0])
        self.assertLess(rows[2].available_at, now)

    def test_acknowledgement_loss_retries_identical_payload_until_duplicate(self):
        row = self.create_outbox()
        original_payload = row.payload.copy()
        sent = []

        def respond(payloads):
            sent.append([event.copy() for event in payloads])
            if len(sent) == 1:
                raise requests.exceptions.Timeout('response lost')
            return self.response_for(payloads, status='duplicate')

        with mock.patch('api.usage.ManagerAPI') as manager:
            manager.return_value.send_usage.side_effect = respond
            self.assertEqual(deliver_pending_usage(), 0)
            row.refresh_from_db()
            self.assertEqual(row.status, 'pending')
            self.assertEqual(row.attempts, 1)
            self.assertEqual(row.payload, original_payload)
            self.assertGreater(row.available_at, django_timezone.now())

            UsageOutbox.objects.filter(pk=row.pk).update(
                available_at=django_timezone.now() - timedelta(seconds=1))
            self.assertEqual(deliver_pending_usage(), 1)

        row.refresh_from_db()
        self.assertEqual(row.status, 'delivered')
        self.assertEqual(row.attempts, 2)
        self.assertEqual(row.payload, original_payload)
        self.assertEqual(sent, [[original_payload], [original_payload]])

    @staticmethod
    def http_error(status_code):
        response = requests.Response()
        response.status_code = status_code
        response.url = 'https://manager.example.test/usage/'
        return requests.exceptions.HTTPError(response=response)

    def assert_retryable(self, row, delivered):
        self.assertEqual(delivered, 0)
        row.refresh_from_db()
        self.assertEqual(row.status, 'pending')
        self.assertEqual(row.attempts, 1)
        self.assertIsNone(row.delivered_at)
        self.assertGreater(row.available_at, django_timezone.now())
        self.assertTrue(row.last_error)

    def test_invalid_result_coverage_leaves_the_entire_batch_retryable(self):
        cases = (
            'missing', 'unknown', 'duplicate', 'invalid_status', 'invalid_status_type',
            'invalid_entry',
        )
        for index, case in enumerate(cases):
            with self.subTest(case=case):
                first = self.create_outbox(10 + index * 2)
                second = self.create_outbox(11 + index * 2)
                valid_first = {'identifier': first.identifier, 'status': 'accepted'}
                valid_second = {'identifier': second.identifier, 'status': 'accepted'}
                responses = {
                    'missing': {'results': [valid_first]},
                    'unknown': {'results': [
                        valid_first, valid_second,
                        {'identifier': 'f' * 64, 'status': 'accepted'},
                    ]},
                    'duplicate': {'results': [valid_first, valid_first]},
                    'invalid_status': {'results': [
                        valid_first, {'identifier': second.identifier, 'status': 'unknown'},
                    ]},
                    'invalid_status_type': {'results': [
                        valid_first, {'identifier': second.identifier, 'status': []},
                    ]},
                    'invalid_entry': {'results': [valid_first, 'not-an-object']},
                }

                delivered, _ = self.deliver(response=responses[case])

                self.assert_retryable(first, delivered)
                self.assert_retryable(second, 0)
                UsageOutbox.objects.filter(pk__in=[first.pk, second.pk]).delete()

    def test_malformed_success_bodies_and_json_are_retryable(self):
        cases = [
            None,
            [],
            {},
            {'results': None},
            {'results': [{'identifier': None, 'status': 'accepted'}]},
            {'results': [{'identifier': '1' * 64}]},
        ]
        for number, response in enumerate(cases, start=20):
            with self.subTest(response=response):
                row = self.create_outbox(number)

                delivered, _ = self.deliver(response=response)

                self.assert_retryable(row, delivered)
                row.delete()

        row = self.create_outbox(30)
        delivered, _ = self.deliver(side_effect=ValueError('malformed JSON'))
        self.assert_retryable(row, delivered)

    def test_retryable_http_and_network_failures_back_off(self):
        cases = [
            self.http_error(401), self.http_error(403), self.http_error(429),
            self.http_error(500), self.http_error(503), self.http_error(200),
            requests.exceptions.ConnectionError('connection failed'),
        ]
        for number, error in enumerate(cases, start=40):
            with self.subTest(error=error):
                row = self.create_outbox(number)

                delivered, _ = self.deliver(side_effect=error)

                self.assert_retryable(row, delivered)
                self.assertLessEqual(len(row.last_error), 2048)
                row.delete()

    def test_permanent_http_errors_and_redirects_fail_the_batch(self):
        for number, status_code in enumerate((400, 409, 422, 418, 302), start=50):
            with self.subTest(status_code=status_code):
                row = self.create_outbox(number)

                delivered, _ = self.deliver(side_effect=self.http_error(status_code))

                self.assertEqual(delivered, 0)
                row.refresh_from_db()
                self.assertEqual(row.status, 'failed')
                self.assertEqual(row.attempts, 1)
                self.assertIsNone(row.delivered_at)
                self.assertEqual(row.last_error, f'Manager returned HTTP {status_code}')
                row.delete()

    def test_http_runs_outside_the_claim_transaction_and_lease_excludes_overlap(self):
        row = self.create_outbox(60)
        before_http = django_timezone.now()
        nested_results = []

        def respond(payloads):
            self.assertFalse(transaction.get_connection().in_atomic_block)
            row.refresh_from_db()
            self.assertEqual(row.attempts, 1)
            self.assertGreaterEqual(
                row.available_at, before_http + timedelta(minutes=9, seconds=59))
            self.assertLessEqual(
                row.available_at, before_http + timedelta(minutes=10, seconds=1))
            nested_results.append(deliver_pending_usage())
            return self.response_for(payloads)

        delivered, _ = self.deliver(side_effect=respond)

        self.assertEqual(delivered, 1)
        self.assertEqual(nested_results, [0])
        row.refresh_from_db()
        self.assertEqual(row.status, 'delivered')

    def test_crashed_worker_lease_expires_and_a_new_process_can_claim(self):
        row = self.create_outbox(61)
        original_payload = row.payload.copy()
        with mock.patch('api.usage.ManagerAPI') as manager:
            manager.return_value.send_usage.side_effect = RuntimeError('process died')
            with self.assertRaisesRegex(RuntimeError, 'process died'):
                deliver_pending_usage()

            row.refresh_from_db()
            self.assertEqual(row.status, 'pending')
            self.assertEqual(row.attempts, 1)
            self.assertGreater(
                row.available_at, django_timezone.now() + timedelta(minutes=9))
            self.assertEqual(deliver_pending_usage(), 0)

            UsageOutbox.objects.filter(pk=row.pk).update(
                available_at=django_timezone.now() - timedelta(seconds=1))
            manager.return_value.send_usage.side_effect = None
            manager.return_value.send_usage.return_value = self.response_for(
                [original_payload])
            self.assertEqual(deliver_pending_usage(), 1)

        row.refresh_from_db()
        self.assertEqual(row.status, 'delivered')
        self.assertEqual(row.attempts, 2)
        self.assertEqual(row.payload, original_payload)

    def test_retry_backoff_is_exponential_jittered_capped_and_unbounded(self):
        fixed_now = datetime(2026, 12, 2, tzinfo=timezone.utc)
        cases = [(0, 90), (1, 150), (5, 1950), (6, 3600), (100, 3600)]
        for index, (attempts, delay) in enumerate(cases, start=70):
            with self.subTest(attempts=attempts):
                row = self.create_outbox(
                    index, attempts=attempts,
                    available_at=fixed_now - timedelta(seconds=1))
                with mock.patch('api.usage.timezone.now', return_value=fixed_now), \
                        mock.patch('api.usage.random.uniform', return_value=30):
                    delivered, _ = self.deliver(
                        side_effect=requests.exceptions.Timeout('timeout'))

                self.assertEqual(delivered, 0)
                row.refresh_from_db()
                self.assertEqual(row.status, 'pending')
                self.assertEqual(row.attempts, attempts + 1)
                self.assertEqual(row.available_at, fixed_now + timedelta(seconds=delay))

    def test_late_worker_completion_cannot_regress_delivered_rows(self):
        for number, outcome in ((80, 'rejected'), (81, 'timeout')):
            with self.subTest(outcome=outcome):
                row = self.create_outbox(number)
                acknowledged_at = django_timezone.now()

                def complete_elsewhere(payloads):
                    UsageOutbox.objects.filter(identifier=payloads[0]['identifier']).update(
                        status='delivered', delivered_at=acknowledged_at)
                    if outcome == 'timeout':
                        raise requests.exceptions.Timeout('late timeout')
                    return {
                        'results': [{
                            'identifier': payloads[0]['identifier'], 'status': 'rejected',
                        }],
                    }

                delivered, _ = self.deliver(side_effect=complete_elsewhere)

                self.assertEqual(delivered, 0)
                row.refresh_from_db()
                self.assertEqual(row.status, 'delivered')
                self.assertEqual(row.delivered_at, acknowledged_at)

    def test_stale_retry_cannot_overwrite_a_newer_claim_lease(self):
        row = self.create_outbox(82)
        newer_lease = django_timezone.now() + timedelta(minutes=20)

        def complete_elsewhere(payloads):
            UsageOutbox.objects.filter(identifier=payloads[0]['identifier']).update(
                attempts=2, available_at=newer_lease)
            raise requests.exceptions.Timeout('old worker timeout')

        delivered, _ = self.deliver(side_effect=complete_elsewhere)

        self.assertEqual(delivered, 0)
        row.refresh_from_db()
        self.assertEqual(row.status, 'pending')
        self.assertEqual(row.attempts, 2)
        self.assertEqual(row.available_at, newer_lease)

    def test_logs_and_stored_errors_redact_credentials_and_response_bodies(self):
        row = self.create_outbox(90)
        secret = 'Bearer oauth-access-token-passport-secret'
        error = requests.exceptions.Timeout(f'Authorization: {secret}')

        previous_log_level = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        try:
            with self.assertLogs('api.usage', level='INFO') as logs:
                delivered, _ = self.deliver(side_effect=error)
        finally:
            logging.disable(previous_log_level)

        self.assertEqual(delivered, 0)
        row.refresh_from_db()
        output = '\n'.join(logs.output)
        self.assertNotIn(secret, output)
        self.assertNotIn(secret, row.last_error)
        self.assertNotIn('Authorization', output)
        self.assertNotIn('Authorization', row.last_error)
        self.assertIn(row.identifier, output)
        self.assertIn('attempts=[1]', output)

        UsageOutbox.objects.filter(pk=row.pk).update(
            status='pending', attempts=0,
            available_at=django_timezone.now() - timedelta(seconds=1))
        response_error = self.http_error(400)
        response_error.response._content = secret.encode()
        logging.disable(logging.NOTSET)
        try:
            with self.assertLogs('api.usage', level='INFO') as logs:
                delivered, _ = self.deliver(side_effect=response_error)
        finally:
            logging.disable(previous_log_level)
        row.refresh_from_db()
        output = '\n'.join(logs.output)
        self.assertEqual(delivered, 0)
        self.assertEqual(row.status, 'failed')
        self.assertNotIn(secret, output)
        self.assertNotIn(secret, row.last_error)
        self.assertIn('HTTP 400', output)
