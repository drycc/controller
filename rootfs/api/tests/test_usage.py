import importlib
import logging
import math
import uuid
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests
import requests_mock
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.utils import timezone as django_timezone

from api import signals
from api.exceptions import DryccException
from api.management.commands.load_db_state_to_k8s import Command as LoadDbStateCommand
from api.management.commands.upload_app_usage import Command as UploadAppUsageCommand
from api.models.app import App
from api.models.config import Config
from api.models.gateway import Gateway
from api.models.release import Release
from api.models.usage import UsageOutbox
from api.models.volume import Volume
from api.tests import adapter, DryccTestCase
from api.usage import build_usage_event, deliver_pending_usage, enqueue_usage


User = get_user_model()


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


@override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
class UsageEnrollmentTest(TestCase):

    def event(self, number=1, **overrides):
        data = {
            'app_id': '12345678-1234-5678-1234-567812345678',
            'workspace': '87654321-4321-8765-4321-876543218765',
            'name': 'standard-web',
            'type': 'limits',
            'unit': 'number',
            'usage': number,
            'kwargs': {'ptype': f'web-{number}'},
            'timestamp': 1700000000 + number,
        }
        data.update(overrides)
        return build_usage_event(**data)

    def test_persists_before_scheduling_and_executes_delivery_only_after_commit(self):
        event = self.event()
        available_at = django_timezone.now() + timedelta(minutes=5)

        with mock.patch('api.tasks.send_usage.delay') as delay:
            with self.captureOnCommitCallbacks(execute=True) as callbacks:
                with transaction.atomic():
                    rows = enqueue_usage([event], available_at=available_at)
                    self.assertEqual(UsageOutbox.objects.count(), 1)
                    delay.assert_not_called()

        self.assertEqual(len(callbacks), 1)
        delay.assert_called_once_with()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].identifier, event['identifier'])
        self.assertEqual(rows[0].payload, event)
        self.assertEqual(rows[0].available_at, available_at)

    def test_keyed_event_preserves_identifier_and_normalizes_payload(self):
        event = self.event(
            app_id='12345678123456781234567812345678',
            usage='12.500', timestamp=1700000001.999, event_key='one-off')

        with mock.patch('api.tasks.send_usage.delay'):
            row = enqueue_usage([event])[0]

        self.assertEqual(row.identifier, event['identifier'])
        self.assertEqual(row.payload['app_id'], '12345678-1234-5678-1234-567812345678')
        self.assertEqual(row.payload['usage'], 12.5)
        self.assertEqual(row.payload['timestamp'], 1700000001)
        self.assertNotIn('event_key', row.payload)

    def test_rejects_malformed_identifiers(self):
        for identifier in ('', 'A' * 64, 'g' * 64, 'a' * 63, 7, None):
            with self.subTest(identifier=identifier):
                event = self.event()
                event['identifier'] = identifier
                with self.assertRaises(ValueError):
                    enqueue_usage([event])
        self.assertEqual(UsageOutbox.objects.count(), 0)

    def test_business_rollback_discards_rows_and_commit_callbacks(self):
        with mock.patch('api.tasks.send_usage.delay') as delay:
            with self.captureOnCommitCallbacks(execute=True) as callbacks:
                with self.assertRaisesRegex(RuntimeError, 'roll back business change'):
                    with transaction.atomic():
                        enqueue_usage([self.event()])
                        raise RuntimeError('roll back business change')

        self.assertEqual(UsageOutbox.objects.count(), 0)
        self.assertEqual(callbacks, [])
        delay.assert_not_called()

    def test_identical_duplicate_returns_existing_row_without_rescheduling_or_backoff_reset(self):
        event = self.event()
        with mock.patch('api.tasks.send_usage.delay') as delay:
            with self.captureOnCommitCallbacks(execute=True):
                original = enqueue_usage([event])[0]
            original.available_at = django_timezone.now() + timedelta(minutes=30)
            original.attempts = 4
            original.last_error = 'temporary failure'
            original.save()
            delay.reset_mock()

            with self.captureOnCommitCallbacks(execute=True) as callbacks:
                duplicate = enqueue_usage(
                    [dict(reversed(list(event.items())))],
                    available_at=django_timezone.now() + timedelta(hours=2),
                )

        self.assertEqual([row.pk for row in duplicate], [original.pk])
        self.assertEqual(UsageOutbox.objects.count(), 1)
        original.refresh_from_db()
        self.assertEqual(original.attempts, 4)
        self.assertEqual(original.last_error, 'temporary failure')
        self.assertGreater(original.available_at, django_timezone.now() + timedelta(minutes=20))
        self.assertEqual(callbacks, [])
        delay.assert_not_called()

    def test_changed_usage_conflicts_and_rolls_back_the_whole_batch(self):
        original_event = self.event(1)
        original = UsageOutbox.objects.create(
            identifier=original_event['identifier'], payload=original_event,
            available_at=django_timezone.now())
        changed = dict(original_event, usage=999)
        new_event = self.event(2)

        with mock.patch('api.tasks.send_usage.delay') as delay:
            with self.captureOnCommitCallbacks(execute=True) as callbacks:
                with self.assertRaisesRegex(DryccException, original.identifier):
                    enqueue_usage([new_event, changed])

        self.assertEqual(UsageOutbox.objects.count(), 1)
        original.refresh_from_db()
        self.assertEqual(original.payload, original_event)
        self.assertFalse(
            UsageOutbox.objects.filter(identifier=new_event['identifier']).exists())
        self.assertEqual(callbacks, [])
        delay.assert_not_called()

    def test_canonical_json_distinguishes_integer_and_float_measurements(self):
        original_event = self.event(1, usage=1)
        UsageOutbox.objects.create(
            identifier=original_event['identifier'], payload=original_event,
            available_at=django_timezone.now())
        changed = dict(original_event, usage=1.0)
        self.assertEqual(original_event, changed)

        with self.assertRaises(DryccException):
            enqueue_usage([changed])

        self.assertEqual(UsageOutbox.objects.get().payload['usage'], 1)
        self.assertIsInstance(UsageOutbox.objects.get().payload['usage'], int)

    def test_validates_the_entire_batch_before_writing(self):
        valid = self.event(1)
        invalid = self.event(2)
        invalid['usage'] = -1

        with mock.patch('api.tasks.send_usage.delay') as delay:
            with self.assertRaises(ValueError):
                enqueue_usage([valid, invalid])

        self.assertEqual(UsageOutbox.objects.count(), 0)
        delay.assert_not_called()

    def test_rejects_empty_and_oversized_batches_without_side_effects(self):
        with mock.patch('api.tasks.send_usage.delay') as delay:
            with self.assertNumQueries(0):
                self.assertEqual(enqueue_usage([]), [])
            with self.assertRaises(DryccException):
                enqueue_usage([self.event()] * 1001)

        self.assertEqual(UsageOutbox.objects.count(), 0)
        delay.assert_not_called()

    def test_missing_or_blank_manager_url_has_no_side_effects(self):
        for manager_url in (None, '', '   '):
            with self.subTest(manager_url=manager_url):
                with override_settings(WORKFLOW_MANAGER_URL=manager_url):
                    with mock.patch('api.tasks.send_usage.delay') as delay:
                        with self.assertNumQueries(0):
                            self.assertEqual(enqueue_usage([{'invalid': 'event'}]), [])
                    delay.assert_not_called()
        self.assertEqual(UsageOutbox.objects.count(), 0)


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

    def test_app_usage_accepts_historical_config_and_replica_override(self):
        config = Config(limits={'web': 'historical-web', 'worker': 'historical-worker'})

        events = self.app.to_usage(
            self.timestamp,
            config=config,
            replicas={'web': 8, 'worker': 3},
            ptypes={'web'},
        )

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['name'], 'historical-web')
        self.assertEqual(events[0]['usage'], 8)
        self.assertEqual(events[0]['kwargs'], {'ptype': 'web'})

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

    @override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    def test_gateway_periodic_command_enqueues_current_hour_events(self):
        module = 'api.management.commands.upload_gateway_usage'
        gateway = Gateway(app=self.app, name='public')
        now = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        with mock.patch.object(Gateway.objects, 'all', return_value=[gateway]), \
                mock.patch(f'{module}.timezone.now', return_value=now), \
                mock.patch(f'{module}.random.randint', return_value=120), \
                mock.patch(f'{module}.enqueue_usage') as enqueue:
            call_command('upload_gateway_usage')

        enqueue.assert_called_once()
        event = enqueue.call_args.args[0][0]
        self.assertEqual(enqueue.call_args.kwargs, {
            'available_at': now + timedelta(seconds=120),
        })
        self.assertEqual(event['timestamp'], self.hour)
        self.assertEqual(
            event['identifier'],
            'b05b6be5748030076ebb6cc4971999ba13bc6c1c15bd3e93332cfe154ac48eff',
        )

    @override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    def test_periodic_commands_split_batches_at_one_thousand_events(self):
        now = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        event = {'identifier': 'a' * 64}
        cases = (
            ('upload_gateway_usage', Gateway.objects),
        )
        for command, manager in cases:
            with self.subTest(command=command):
                module = f'api.management.commands.{command}'
                producer = mock.Mock()
                producer.to_usage.return_value = [event] * 1001
                with mock.patch.object(manager, 'all', return_value=[producer]), \
                        mock.patch(f'{module}.timezone.now', return_value=now), \
                        mock.patch(f'{module}.random.randint', side_effect=[1, 2]), \
                        mock.patch(f'{module}.enqueue_usage') as enqueue:
                    call_command(command)

                self.assertEqual([len(call.args[0]) for call in enqueue.call_args_list], [1000, 1])
                self.assertEqual(
                    [call.kwargs['available_at'] for call in enqueue.call_args_list],
                    [now + timedelta(seconds=1), now + timedelta(seconds=2)])


@requests_mock.Mocker(real_http=True, adapter=adapter)
class AppReplicaUsageCommandTest(DryccTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        self.app_id = self.create_app('replica-usage')
        self.app = App.objects.get(id=self.app_id)
        self.now = datetime(2026, 12, 5, 1, 10, tzinfo=timezone.utc)
        self.hour_start = datetime(2026, 12, 5, 0, 0, tzinfo=timezone.utc)
        self.hour_end = datetime(2026, 12, 5, 1, 0, tzinfo=timezone.utc)

    def tearDown(self):
        cache.clear()

    def prepare_app(self, structure, limits, updated=None):
        App.objects.filter(pk=self.app.pk).update(
            structure=structure,
            updated=updated or self.hour_start + timedelta(minutes=30),
        )
        Config.objects.filter(app=self.app).delete()
        config = Config.objects.create(app=self.app, limits=limits)
        Config.objects.filter(pk=config.pk).update(created=self.hour_start)
        self.app.refresh_from_db()
        return config

    def metric(self, ptype, replicas):
        return {
            'metric': {
                'namespace': self.app_id,
                'deployment': f'{self.app_id}-{ptype}',
            },
            'value': [int(self.hour_start.timestamp()), str(replicas)],
        }

    def call_upload(self, items):
        module = 'api.management.commands.upload_app_usage'
        with self.settings(
                WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1'), \
                mock.patch(
                    'api.clients.PassportAPI.headers', new_callable=mock.PropertyMock,
                    return_value={}), \
                mock.patch('api.tasks.send_usage.delay'), \
                mock.patch(f'{module}.timezone.now', return_value=self.now), \
                mock.patch(f'{module}.monitor.query_app_replica_usage',
                           new=mock.AsyncMock(return_value=items)) as query:
            call_command('upload_app_usage', lookback_hours=1)
        return query

    def test_uses_hourly_maximum_and_historical_plan(self, mock_requests):
        self.prepare_app(
            {'web': 2},
            {'web': 'historical-web'},
        )
        Config.objects.create(
            app=self.app, limits={'web': 'latest-web'})

        self.call_upload([
            self.metric('web', 2),
            self.metric('web', 8),
            self.metric('web', 3),
        ])

        row = UsageOutbox.objects.get()
        self.assertEqual(row.payload['usage'], 8)
        self.assertEqual(row.payload['name'], 'historical-web')
        self.assertEqual(row.payload['timestamp'], int(self.hour_start.timestamp()))
        self.assertEqual(row.payload['kwargs'], {'ptype': 'web'})

    def test_historical_ptypes_come_from_config_not_current_structure(self, mock_requests):
        self.prepare_app(
            {'web': 2},
            {'web': 'standard-web', 'worker': 'standard-worker'},
        )

        self.call_upload([
            self.metric('web', 2),
            self.metric('worker', 5),
        ])

        rows = {
            row.payload['kwargs']['ptype']: row.payload['usage']
            for row in UsageOutbox.objects.all()
        }
        self.assertEqual(rows, {'web': 2, 'worker': 5})

    def test_latest_hour_changed_maximum_is_reported_as_conflict(self, mock_requests):
        self.prepare_app({'web': 1}, {'web': 'standard-web'})
        existing = build_usage_event(
            app_id=self.app.uuid,
            workspace=self.app.workspace_id,
            name='standard-web',
            type='limits',
            unit='number',
            usage=3,
            kwargs={'ptype': 'web'},
            timestamp=self.hour_start.timestamp(),
        )
        UsageOutbox.objects.create(
            identifier=existing['identifier'],
            payload=existing,
            available_at=django_timezone.now(),
        )
        module = 'api.management.commands.upload_app_usage'

        with mock.patch(f'{module}.logger.error') as log_error, \
                self.assertRaises(CommandError):
            self.call_upload([self.metric('web', 8)])

        log_error.assert_called()
        self.assertIn('conflict', log_error.call_args.args[0].lower())

    def test_daily_reconcile_does_not_block_previous_hour(self, mock_requests):
        config = self.prepare_app({'web': 1}, {'web': 'standard-web'})
        Release.objects.create(app=self.app, config=config, build=None, version=1)
        app = App.objects.get(pk=self.app.pk)
        updated = app.updated

        with mock.patch.object(
                App, 'save', autospec=True,
                side_effect=AssertionError('daily reconciliation saved App')):
            LoadDbStateCommand().handle()

        app.refresh_from_db()
        self.assertEqual(app.updated, updated)
        self.call_upload([self.metric('web', 2)])

        self.assertEqual(UsageOutbox.objects.get().payload['usage'], 2)

    def test_app_before_first_config_is_skipped(self, mock_requests):
        App.objects.filter(pk=self.app.pk).update(
            structure={'web': 1},
            updated=self.hour_start + timedelta(minutes=30),
        )
        Config.objects.filter(app=self.app).delete()

        query = self.call_upload([])

        query.assert_not_awaited()
        self.assertEqual(UsageOutbox.objects.count(), 0)

    def test_zero_observation_is_reported(self, mock_requests):
        self.prepare_app({'web': 1}, {'web': 'standard-web'})

        self.call_upload([self.metric('web', 0)])

        self.assertEqual(UsageOutbox.objects.get().payload['usage'], 0)

    def test_missing_observation_is_not_zero(self, mock_requests):
        self.prepare_app({'web': 1}, {'web': 'standard-web'})

        with self.assertRaises(CommandError):
            self.call_upload([])

        self.assertEqual(UsageOutbox.objects.count(), 0)

    def test_run_keeps_current_hour_database_behavior(self, mock_requests):
        self.prepare_app({'run': 1}, {'run': 'standard-run'})

        query = self.call_upload([])

        query.assert_not_awaited()
        row = UsageOutbox.objects.get()
        self.assertEqual(row.payload['usage'], 1)
        self.assertEqual(row.payload['kwargs'], {'ptype': 'run'})
        self.assertEqual(
            row.payload['timestamp'], int(self.now.timestamp()) // 3600 * 3600)

    def test_app_changed_after_hour_is_not_backfilled(self, mock_requests):
        self.prepare_app(
            {'web': 1}, {'web': 'standard-web'},
            updated=self.hour_end + timedelta(seconds=1),
        )

        query = self.call_upload([self.metric('web', 3)])

        query.assert_not_awaited()
        self.assertEqual(UsageOutbox.objects.count(), 0)

    @override_settings(
        WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    def test_conflict_does_not_block_other_events(self, mock_requests):
        first = build_usage_event(
            app_id=self.app.uuid,
            workspace=self.app.workspace_id,
            name='standard-web',
            type='limits',
            unit='number',
            usage=3,
            kwargs={'ptype': 'web'},
            timestamp=self.hour_start.timestamp(),
        )
        UsageOutbox.objects.create(
            identifier=first['identifier'],
            payload=first,
            available_at=django_timezone.now(),
        )
        second = build_usage_event(
            app_id=self.app.uuid,
            workspace=self.app.workspace_id,
            name='standard-worker',
            type='limits',
            unit='number',
            usage=1,
            kwargs={'ptype': 'worker'},
            timestamp=self.hour_start.timestamp(),
        )

        with mock.patch('api.tasks.send_usage.delay'), \
                mock.patch(
                    'api.management.commands.upload_app_usage.logger.error') as log_error:
            failed = UploadAppUsageCommand()._enqueue_events([
                dict(first, usage=9), second])

        self.assertTrue(failed)
        log_error.assert_called_once()
        self.assertTrue(UsageOutbox.objects.filter(
            identifier=second['identifier']).exists())

    @override_settings(
        WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
    def test_enqueue_splits_at_one_thousand_events(self, mock_requests):
        event = build_usage_event(
            app_id=self.app.uuid,
            workspace=self.app.workspace_id,
            name='standard-web',
            type='limits',
            unit='number',
            usage=1,
            kwargs={'ptype': 'web'},
            timestamp=self.hour_start.timestamp(),
        )

        with mock.patch(
                'api.management.commands.upload_app_usage.enqueue_usage') as enqueue:
            UploadAppUsageCommand()._enqueue_events([event] * 1001)

        self.assertEqual([len(call.args[0]) for call in enqueue.call_args_list], [1000, 1])


@requests_mock.Mocker(real_http=True, adapter=adapter)
class RealTimeUsageSignalIntegrationTest(DryccTestCase):
    fixtures = ['tests.json']

    def setUp(self):
        self.user = User.objects.get(username='autotest')
        self.token = self.get_or_create_token(self.user)
        self.client.credentials(HTTP_AUTHORIZATION='Token ' + self.token)
        with self.settings(WORKFLOW_MANAGER_URL=''):
            self.app = App.objects.get(id=self.create_app())

    def assert_enrolled_events(self, count):
        rows = list(UsageOutbox.objects.order_by('created'))
        self.assertEqual(len(rows), count)
        for row in rows:
            self.assertEqual(row.payload['identifier'], row.identifier)
            self.assertRegex(row.identifier, r'^[0-9a-f]{64}$')
            self.assertEqual(set(row.payload), {
                'app_id', 'workspace', 'name', 'type', 'unit', 'usage', 'kwargs',
                'timestamp', 'identifier',
            })
            self.assertNotIn('event_key', row.payload)
        return rows

    def run_enabled(self, operation):
        with self.settings(
                WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1'), \
                mock.patch(
                    'api.clients.PassportAPI.headers', new_callable=mock.PropertyMock,
                    return_value={}), \
                mock.patch('api.tasks.send_usage.delay') as delay:
            with self.captureOnCommitCallbacks(execute=True):
                operation()
        delay.assert_called_with()

    def test_app_structure_signal_enqueues_keyed_event(self, mock_requests):
        Config.objects.create(app=self.app, limits={'web': 'standard-web'})
        self.app.structure = {'web': 2}

        self.run_enabled(lambda: self.app.save(update_fields=['structure']))

        row, = self.assert_enrolled_events(1)
        self.assertEqual(row.payload['usage'], 2)
        self.assertEqual(row.payload['name'], 'standard-web')
        self.assertEqual(row.payload['kwargs'], {'ptype': 'web'})

    def test_config_create_signal_enqueues_keyed_event(self, mock_requests):
        App.objects.filter(pk=self.app.pk).update(structure={'web': 3})
        self.app.refresh_from_db()

        self.run_enabled(lambda: Config.objects.create(
            app=self.app, limits={'web': 'standard-web'}))

        row, = self.assert_enrolled_events(1)
        self.assertEqual(row.payload['usage'], 3)
        self.assertEqual(row.payload['name'], 'standard-web')

    def test_volume_create_enqueues_keyed_event_after_provisioning(self, mock_requests):
        self.run_enabled(lambda: Volume.objects.create(
            app=self.app, name='data', size='1G'))

        row, = self.assert_enrolled_events(1)
        self.assertEqual(row.payload['type'], 'volume')
        self.assertEqual(row.payload['usage'], 1073741824)
        self.assertEqual(row.payload['kwargs'], {'name': 'data'})


class UsageSignalTest(SimpleTestCase):

    def setUp(self):
        self.event = {'identifier': 'a' * 64, 'usage': 1}
        self.app = mock.Mock()
        self.app.to_usage.return_value = [self.event]
        self.config = mock.Mock()
        self.config.app = self.app

    def test_enabled_signals_enqueue_fresh_real_time_events(self):
        event_key = uuid.UUID(int=1)
        cases = (
            ('app structure', signals.app_changed_handle, self.app, self.app.to_usage, {
                'created': False, 'update_fields': {'structure'},
            }),
            ('config created', signals.config_changed_handle, self.config, self.app.to_usage, {
                'created': True, 'update_fields': None,
            }),
            ('config limits', signals.config_changed_handle, self.config, self.app.to_usage, {
                'created': False, 'update_fields': {'limits'},
            }),
        )
        for name, handler, instance, producer, signal_kwargs in cases:
            with self.subTest(signal=name):
                producer.reset_mock()
                with mock.patch('api.clients.ManagerAPI') as manager, \
                        mock.patch('api.signals.enqueue_usage') as enqueue, \
                        mock.patch('api.signals.time.time', return_value=1700000000.75), \
                        mock.patch('api.signals.uuid.uuid4', return_value=event_key):
                    manager.return_value.enabled = True
                    handler(sender=type(instance), instance=instance, **signal_kwargs)

                producer.assert_called_once_with(1700000000.75, event_key=event_key.hex)
                enqueue.assert_called_once_with([self.event])

    def test_signals_ignore_non_usage_changes(self):
        cases = (
            ('app created', signals.app_changed_handle, self.app, self.app.to_usage, {
                'created': True, 'update_fields': None,
            }),
            ('app full update', signals.app_changed_handle, self.app, self.app.to_usage, {
                'created': False, 'update_fields': None,
            }),
            ('app other field', signals.app_changed_handle, self.app, self.app.to_usage, {
                'created': False, 'update_fields': {'name'},
            }),
            ('config full update', signals.config_changed_handle, self.config, self.app.to_usage, {
                'created': False, 'update_fields': None,
            }),
            ('config other field', signals.config_changed_handle, self.config, self.app.to_usage, {
                'created': False, 'update_fields': {'values'},
            }),
        )
        for name, handler, instance, producer, signal_kwargs in cases:
            with self.subTest(signal=name):
                producer.reset_mock()
                with mock.patch('api.clients.ManagerAPI') as manager, \
                        mock.patch('api.signals.enqueue_usage') as enqueue:
                    manager.return_value.enabled = True
                    handler(sender=type(instance), instance=instance, **signal_kwargs)

                producer.assert_not_called()
                enqueue.assert_not_called()

    def test_disabled_manager_short_circuits_before_building_any_event(self):
        cases = (
            (signals.app_changed_handle, self.app, self.app.to_usage, {
                'created': False, 'update_fields': {'structure'},
            }),
            (signals.config_changed_handle, self.config, self.app.to_usage, {
                'created': True, 'update_fields': None,
            }),
        )
        for handler, instance, producer, signal_kwargs in cases:
            with self.subTest(handler=handler.__name__):
                producer.reset_mock()
                with mock.patch('api.clients.ManagerAPI') as manager, \
                        mock.patch('api.signals.enqueue_usage') as enqueue, \
                        mock.patch('api.signals.uuid.uuid4') as event_key:
                    manager.return_value.enabled = False
                    handler(sender=type(instance), instance=instance, **signal_kwargs)

                producer.assert_not_called()
                enqueue.assert_not_called()
                event_key.assert_not_called()

    def test_blank_manager_url_has_no_passport_or_producer_side_effects(self):
        cases = (
            (signals.app_changed_handle, self.app, {
                'created': False, 'update_fields': {'structure'},
            }),
            (signals.config_changed_handle, self.config, {
                'created': True, 'update_fields': None,
            }),
        )
        with mock.patch(
                'api.clients.PassportAPI.headers', new_callable=mock.PropertyMock) as headers, \
                mock.patch('api.signals.enqueue_usage') as enqueue, \
                mock.patch('api.signals.uuid.uuid4') as event_key:
            for manager_url in (None, '', '   '):
                for handler, instance, signal_kwargs in cases:
                    with self.subTest(manager_url=manager_url, handler=handler.__name__), \
                            override_settings(WORKFLOW_MANAGER_URL=manager_url):
                        handler(sender=type(instance), instance=instance, **signal_kwargs)

        headers.assert_not_called()
        enqueue.assert_not_called()
        event_key.assert_not_called()
        self.app.to_usage.assert_not_called()

    def test_each_real_time_emission_uses_a_new_event_key(self):
        keys = [uuid.UUID(int=1), uuid.UUID(int=2)]
        with mock.patch('api.clients.ManagerAPI') as manager, \
                mock.patch('api.signals.enqueue_usage'), \
                mock.patch('api.signals.uuid.uuid4', side_effect=keys):
            manager.return_value.enabled = True
            for _ in range(2):
                signals.app_changed_handle(
                    sender=App, instance=self.app, created=False,
                    update_fields={'structure'})

        self.assertEqual(
            [call.kwargs['event_key'] for call in self.app.to_usage.call_args_list],
            [key.hex for key in keys])
        self.assertNotEqual(keys[0].hex, keys[1].hex)


@override_settings(WORKFLOW_MANAGER_URL='https://manager.example.test/v1/clusters/c1')
class UsageCommandTest(SimpleTestCase):

    def setUp(self):
        self.app = App(
            id='usage-app',
            uuid=uuid.UUID('12345678-1234-5678-1234-567812345678'),
            workspace_id=uuid.UUID('87654321-4321-8765-4321-876543218765'),
        )
        self.now = datetime.fromtimestamp(1700001234.75, tz=timezone.utc)
        self.network_item = {
            'metric': {
                'namespace': 'usage-app', 'pod': 'web-1', 'direction': 'ingress',
            },
            'value': [1700000000, '12.5'],
        }
        self.volume_item = {
            'metric': {
                'namespace': 'usage-app', 'persistentvolumeclaim': 'data',
                'storageclass': 'csi',
            },
            'value': [1700000000, '1073741824'],
        }

    def test_network_command_enqueues_exact_canonical_payload(self):
        module = 'api.management.commands.upload_network_usage'
        with mock.patch.object(App.objects, 'all', return_value=[self.app]), \
                mock.patch(f'{module}.monitor.query_network_usage',
                           new=mock.AsyncMock(return_value=[self.network_item])), \
                mock.patch(f'{module}.timezone.now', return_value=self.now), \
                mock.patch(f'{module}.random.randint', return_value=60), \
                mock.patch(f'{module}.enqueue_usage') as enqueue:
            call_command('upload_network_usage')

        enqueue.assert_called_once_with([{
            'app_id': '12345678-1234-5678-1234-567812345678',
            'workspace': '87654321-4321-8765-4321-876543218765',
            'type': 'network',
            'unit': 'bytes',
            'name': 'ingress',
            'usage': 12.5,
            'kwargs': {'pod': 'web-1'},
            'timestamp': 1699995600,
            'identifier': '9d2f1e2fcf41f9d584296962887f7e143117990b988b7464f488e2cb99a7868e',
        }], available_at=self.now + timedelta(seconds=60))

    def test_volume_command_enqueues_exact_canonical_payload(self):
        module = 'api.management.commands.upload_volume_usage'
        with mock.patch.object(App.objects, 'all', return_value=[self.app]), \
                mock.patch(f'{module}.monitor.query_volume_usage',
                           new=mock.AsyncMock(return_value=[self.volume_item])), \
                mock.patch(f'{module}.timezone.now', return_value=self.now), \
                mock.patch(f'{module}.random.randint', return_value=60), \
                mock.patch(f'{module}.enqueue_usage') as enqueue:
            call_command('upload_volume_usage')

        enqueue.assert_called_once_with([{
            'app_id': '12345678-1234-5678-1234-567812345678',
            'workspace': '87654321-4321-8765-4321-876543218765',
            'type': 'volume',
            'unit': 'bytes',
            'name': 'csi',
            'usage': 1073741824.0,
            'kwargs': {'persistentvolumeclaim': 'data'},
            'timestamp': 1699995600,
            'identifier': '03cb890e27006176cce84a81c3c61f02bd763ed9f62b421d626c0ccdd3d8d06a',
        }], available_at=self.now + timedelta(seconds=60))

    def test_metric_commands_split_batches_at_one_thousand_events(self):
        cases = (
            ('upload_network_usage', 'query_network_usage', self.network_item),
            ('upload_volume_usage', 'query_volume_usage', self.volume_item),
        )
        for command, query, item in cases:
            with self.subTest(command=command):
                module = f'api.management.commands.{command}'
                with mock.patch.object(App.objects, 'all', return_value=[self.app]), \
                        mock.patch(f'{module}.monitor.{query}',
                                   new=mock.AsyncMock(return_value=[item] * 1001)), \
                        mock.patch(f'{module}.timezone.now', return_value=self.now), \
                        mock.patch(f'{module}.random.randint', side_effect=[1, 2]), \
                        mock.patch(f'{module}.enqueue_usage') as enqueue:
                    call_command(command)

                self.assertEqual([len(call.args[0]) for call in enqueue.call_args_list], [1000, 1])
                self.assertEqual(
                    [call.kwargs['available_at'] for call in enqueue.call_args_list],
                    [self.now + timedelta(seconds=1), self.now + timedelta(seconds=2)])

    def test_empty_commands_do_not_enqueue_empty_batches(self):
        modules = {
            name: f'api.management.commands.upload_{name}_usage'
            for name in ('gateway', 'volume', 'network')
        }
        with mock.patch.object(App.objects, 'all', return_value=[]), \
                mock.patch.object(Gateway.objects, 'all', return_value=[]), \
                mock.patch(f"{modules['gateway']}.enqueue_usage") as gateway_enqueue, \
                mock.patch(f"{modules['volume']}.enqueue_usage") as volume_enqueue, \
                mock.patch(f"{modules['network']}.enqueue_usage") as network_enqueue:
            for command in ('gateway', 'volume', 'network'):
                with self.subTest(command=command):
                    call_command(f'upload_{command}_usage')

        for enqueue in (gateway_enqueue, volume_enqueue, network_enqueue):
            enqueue.assert_not_called()

    def test_commands_use_lightweight_disabled_guard(self):
        for manager_url in (None, '', '   '):
            with self.subTest(manager_url=manager_url), \
                    override_settings(WORKFLOW_MANAGER_URL=manager_url), \
                    mock.patch('api.clients.ManagerAPI') as manager, \
                    mock.patch.object(App.objects, 'all') as apps, \
                    mock.patch.object(Gateway.objects, 'all') as gateways:
                for resource in ('app', 'gateway', 'volume', 'network'):
                    call_command(f'upload_{resource}_usage')

                manager.assert_not_called()
                apps.assert_not_called()
                gateways.assert_not_called()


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


class UsageRecoveryCommandTest(TransactionTestCase):

    module = 'api.management.commands.upload_pending_usage'

    def create_outbox(self, number=1, **overrides):
        identifier = f'{number:064x}'
        values = {
            'identifier': identifier,
            'payload': {'identifier': identifier, 'usage': number},
            'available_at': django_timezone.now() - timedelta(minutes=1),
        }
        values.update(overrides)
        return UsageOutbox.objects.create(**values)

    def test_drains_past_zero_delivery_batches_until_no_due_rows_remain(self):
        now = django_timezone.now() - timedelta(minutes=1)
        UsageOutbox.objects.bulk_create([
            UsageOutbox(
                identifier=f'{number:064x}',
                payload={'identifier': f'{number:064x}', 'usage': number},
                available_at=now,
            ) for number in range(1, 1002)
        ])
        response = requests.Response()
        response.status_code = 400
        last_identifier = f'{1001:064x}'
        with mock.patch('api.usage.ManagerAPI') as manager, \
                mock.patch(f'{self.module}.deliver_pending_usage',
                           wraps=deliver_pending_usage) as deliver:
            manager.return_value.send_usage.side_effect = [
                requests.exceptions.HTTPError(response=response),
                {'results': [{'identifier': last_identifier, 'status': 'accepted'}]},
            ]
            call_command('upload_pending_usage')

        self.assertEqual(deliver.call_args_list, [
            mock.call(limit=1000), mock.call(limit=1000),
        ])
        self.assertEqual(UsageOutbox.objects.filter(status='failed').count(), 1000)
        self.assertEqual(
            UsageOutbox.objects.get(identifier=last_identifier).status, 'delivered')

    def test_backoff_rows_stop_drain_after_finite_calls(self):
        row = self.create_outbox()
        with mock.patch('api.usage.ManagerAPI') as manager, \
                mock.patch(f'{self.module}.deliver_pending_usage',
                           wraps=deliver_pending_usage) as deliver:
            manager.return_value.send_usage.side_effect = requests.exceptions.Timeout(
                'manager unavailable')
            call_command('upload_pending_usage')

        self.assertEqual(deliver.call_count, 1)
        row.refresh_from_db()
        self.assertEqual(row.status, 'pending')
        self.assertGreater(row.available_at, django_timezone.now())

    def test_purges_only_delivered_rows_older_than_default_retention(self):
        now = django_timezone.now()
        expired = self.create_outbox(
            1, status='delivered', delivered_at=now - timedelta(days=8))
        recent = self.create_outbox(
            2, status='delivered', delivered_at=now - timedelta(days=6))
        pending = self.create_outbox(
            3, status='pending', available_at=now + timedelta(days=1),
            delivered_at=now - timedelta(days=30))
        failed = self.create_outbox(
            4, status='failed', delivered_at=now - timedelta(days=30))

        with mock.patch(f'{self.module}.deliver_pending_usage', return_value=0):
            call_command('upload_pending_usage')

        self.assertFalse(UsageOutbox.objects.filter(pk=expired.pk).exists())
        self.assertEqual(
            set(UsageOutbox.objects.values_list('pk', flat=True)),
            {recent.pk, pending.pk, failed.pk})
        failed.refresh_from_db()
        self.assertEqual(failed.status, 'failed')

    def test_retry_failed_preserves_event_and_makes_it_immediately_due(self):
        row = self.create_outbox(
            status='failed', attempts=3,
            available_at=django_timezone.now() + timedelta(hours=1),
            delivered_at=django_timezone.now() - timedelta(hours=1),
            last_error='permanent rejection')
        original_identifier = row.identifier
        original_payload = row.payload.copy()
        observed = {}

        def deliver(limit):
            row.refresh_from_db()
            observed.update(
                status=row.status, available_at=row.available_at,
                delivered_at=row.delivered_at)
            return deliver_pending_usage(limit=limit)

        with mock.patch('api.usage.ManagerAPI') as manager, \
                mock.patch(f'{self.module}.deliver_pending_usage', side_effect=deliver):
            manager.return_value.send_usage.return_value = {'results': [{
                'identifier': original_identifier, 'status': 'accepted',
            }]}
            call_command('upload_pending_usage', '--retry-failed')

        self.assertEqual(observed['status'], 'pending')
        self.assertLessEqual(observed['available_at'], django_timezone.now())
        self.assertIsNone(observed['delivered_at'])
        row.refresh_from_db()
        self.assertEqual(row.status, 'delivered')
        self.assertEqual(row.identifier, original_identifier)
        self.assertEqual(row.payload, original_payload)
