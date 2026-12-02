import logging
import threading
import unittest
from unittest import mock
from django.test import override_settings
from api import utils


class TestUtils(unittest.TestCase):
    """Test utils functions"""
    def test_dict_merge_not_dict(self):
        """
        second item is not a dict, which dict_merge will just return
        """
        a = {'key': 'value'}
        b = 'somethig'
        c = utils.dict_merge(a, b)
        self.assertEqual(c, b)

    def test_dict_merge_simple(self):
        a = {'key': 'value'}
        b = {'key': 'value'}

        c = utils.dict_merge(a, b)
        self.assertEqual(c, {'key': 'value'})

        a = {'key': 'value'}
        b = {'key2': 'value'}

        c = utils.dict_merge(a, b)
        self.assertEqual(c, {'key': 'value', 'key2': 'value'})

    def test_dict_merge_deeper(self):
        a = {'key': 'value', 'here': {'without': 'you'}}
        b = {'this': 'that', 'here': {'with': 'me'}, 'other': {'magic', 'unicorn'}}

        c = utils.dict_merge(a, b)
        self.assertEqual(c, {
            'key': 'value',
            'this': 'that',
            'here': {
                'with': 'me',
                'without': 'you'
            },
            'other': {'magic', 'unicorn'}
        })

    def test_dict_merge_even_deeper(self):
        a = {
            'key': 'value',
            'here': {'without': 'you'},
            'other': {'scrubs': {'char3': 'Cox'}}

        }

        b = {
            'this': 'that',
            'here': {'with': 'me'},
            'other': {'magic': 'unicorn', 'scrubs': {'char1': 'JD', 'char2': 'Turk'}}
        }

        c = utils.dict_merge(a, b)
        self.assertEqual(c, {
            'key': 'value',
            'this': 'that',
            'here': {'with': 'me', 'without': 'you'},
            'other': {
                'magic': 'unicorn',
                'scrubs': {
                    'char1': 'JD',
                    'char2': 'Turk',
                    'char3': 'Cox'
                }
            }
        })

    def test_dict_merge_with_list(self):
        a = {'key': 'value', 'names': ['bob', 'kyle', 'kenny', 'jimbo']}
        b = {'key': 'value', 'names': ['kenny', 'cartman', 'stan']}

        c = utils.dict_merge(a, b)
        self.assertEqual(c, {'key': 'value', 'names': ['bob', 'kyle', 'kenny',
                                                       'jimbo', 'cartman', 'stan']})

        a = {'key': 'value', 'names': ['bob', 'kyle', 'kenny', 'jimbo']}
        b = {'key': 'value', 'last_names': ['kenny', 'cartman', 'stan']}

        c = utils.dict_merge(a, b)
        self.assertEqual(c, {'key': 'value',
                             'names': ['bob', 'kyle', 'kenny', 'jimbo'],
                             'last_names': ['kenny', 'cartman', 'stan']})

    def test_dict_merge_bad_merge(self):
        """Returns b because it isn't a dict"""
        a = {'key': 'value'}
        b = 'duh'

        c = utils.dict_merge(a, b)
        self.assertEqual(c, b)

    @override_settings(QUICKWIT_INDEXER_URL='http://quickwit')
    @mock.patch.object(utils, 'get_httpclient')
    def test_send_app_log_logs_failed_ingest(self, get_httpclient):
        session = get_httpclient.return_value.__enter__.return_value
        response = session.post.return_value
        response.ok = False
        previous_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous_disable)

        for status_code in (400, 500):
            with self.subTest(status_code=status_code):
                response.status_code = status_code
                with self.assertLogs(utils.logger, level='WARNING') as logs:
                    utils.send_app_log('myapp', 'message')

                self.assertIn(str(status_code), logs.output[0])
                self.assertIn('myapp', logs.output[0])

    def test_apply_tasks_waits_for_tasks_and_callbacks(self):
        finish_slow = threading.Event()
        slow_started = threading.Event()
        failed = threading.Event()
        returned = threading.Event()
        callbacks = []
        errors = []

        def fail():
            if not slow_started.wait(timeout=1):
                raise RuntimeError('slow task did not start')
            failed.set()
            raise RuntimeError('deploy failed')

        def slow():
            slow_started.set()
            if not finish_slow.wait(timeout=1):
                raise RuntimeError('slow task was not released')

        def run_tasks():
            try:
                utils.apply_tasks([
                    (fail, lambda future: callbacks.append('fail')),
                    (slow, lambda future: callbacks.append('slow')),
                ])
            except Exception as error:
                errors.append(error)
            finally:
                returned.set()

        thread = threading.Thread(target=run_tasks)
        thread.start()
        try:
            self.assertTrue(failed.wait(timeout=1))
            self.assertFalse(returned.wait(timeout=0.05), 'apply_tasks returned early')
        finally:
            finish_slow.set()
            thread.join(timeout=1)

        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertEqual(str(errors[0]), 'deploy failed')
        self.assertCountEqual(callbacks, ['fail', 'slow'])

    def test_apply_tasks_raises_callback_errors(self):
        def callback(future):
            raise ValueError('cleanup failed')

        with mock.patch.object(utils.logger, 'exception') as log_exception:
            with self.assertRaisesRegex(ValueError, 'cleanup failed'):
                utils.apply_tasks([(lambda: None, callback)])
        log_exception.assert_called_once_with('task callback failed')
