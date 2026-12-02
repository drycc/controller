import math
import uuid

from django.test import SimpleTestCase

from api.usage import build_usage_event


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
