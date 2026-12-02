import importlib
import math
import uuid
from datetime import datetime, timezone
from unittest import mock

from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase, override_settings

from api.models.app import App
from api.models.config import Config
from api.models.gateway import Gateway
from api.models.usage import UsageOutbox
from api.models.volume import Volume
from api.usage import build_usage_event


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
