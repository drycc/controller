import concurrent.futures
import os
import threading
import time
import uuid
from unittest.mock import patch

from django.core.cache import cache, caches
from django.db import connection
from django.test import override_settings

from api.locks import CacheLock, DeployLock, SessionAdvisoryLock
from api.tasks import run_pipeline
from api.tests import DryccTestCase, DryccTransactionTestCase


REDIS_CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.redis.RedisCache',
        'LOCATION': os.environ.get('DRYCC_VALKEY_URL', 'redis://:@127.0.0.1:6379'),
        'KEY_PREFIX': f'test-lock-{uuid.uuid4().hex}',
    }
}


def legacy_acquire(key, ptypes):
    value = cache.get(key, [])
    if any(ptype in value for ptype in ptypes):
        return False
    value.extend(ptypes)
    cache.set(key, list(set(value)), timeout=3600)
    return True


def legacy_release(key, ptypes):
    value = cache.get(key, [])
    for ptype in ptypes:
        if ptype in value:
            value.remove(ptype)
    cache.set(key, value)


class TestSessionAdvisoryLock(DryccTransactionTestCase):

    def setUp(self):
        self.assertEqual(connection.vendor, 'postgresql')
        self.lock_class = SessionAdvisoryLock

    def tearDown(self):
        connection.close()

    @staticmethod
    def acquire_in_session(lock, blocking=True, timeout=1):
        try:
            acquired = lock.acquire(blocking=blocking, timeout=timeout)
            if acquired:
                lock.release()
            return acquired
        finally:
            connection.close()

    def test_contender_is_excluded_until_holder_releases(self):
        key = f'test-session-lock-{uuid.uuid4().hex}'
        holder = self.lock_class(key)
        contender = self.lock_class(key)
        self.assertTrue(holder.acquire(blocking=False))
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                nonblocking = executor.submit(
                    self.acquire_in_session, contender, False, 0)
                self.assertFalse(nonblocking.result(timeout=5))
                blocked = executor.submit(self.acquire_in_session, contender, True, 0.05)
                self.assertFalse(blocked.result(timeout=5))
                # The contender's wait bound must not expire the holder's lock.
                still_locked = executor.submit(
                    self.acquire_in_session, contender, False, 0)
                self.assertFalse(still_locked.result(timeout=5))
        finally:
            holder.release()

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            acquired = executor.submit(self.acquire_in_session, contender, False, 0)
            self.assertTrue(acquired.result(timeout=5))


class TestLock(DryccTestCase):

    def test_cache_lock(self):
        key = f"test_key_1_{int(time.time())}"
        lock1 = CacheLock(key)
        lock2 = CacheLock(key)
        timeout = 5
        self.assertEqual(lock1.acquire(True, timeout), True)
        self.assertEqual(lock2.acquire(False, timeout), False)
        time.sleep(5)
        start_time = time.time()
        self.assertEqual(lock2.acquire(False, timeout), True)
        self.assertEqual(lock1.acquire(True, timeout + 1), True)
        self.assertTrue(time.time()-start_time > 5)
        self.assertEqual(lock2.acquire(False, timeout), False)
        lock1.release()
        self.assertEqual(lock2.acquire(False, timeout), True)

    def test_deploy_lock(self):
        app_id = f"test_key_1_{int(time.time())}"
        lock1 = DeployLock(app_id)
        lock2 = DeployLock(app_id)
        self.assertEqual(lock2.acquire(["web", "task"]), True)
        self.assertEqual(lock1.acquire(["web"]), False)
        self.assertEqual(lock1.acquire(["bing"]), True)
        lock2.release(["web", "task"])
        self.assertEqual(lock1.acquire(["web"]), True)
        self.assertEqual(lock1.acquire(["task"]), True)
        self.assertEqual(lock2.acquire(["web", "task"]), False)
        lock2.release(["web", "task", "bing"])
        self.assertEqual(lock1.acquire(["web", "task"]), False)
        lock1.release(["web", "task", "bing"])
        self.assertEqual(lock2.acquire(["web", "task"]), True)
        self.assertEqual(lock1.acquire(["web", "task"]), False)
        self.assertEqual(lock1.acquire(["web", "bing"], True), True)
        self.assertEqual(lock2.acquire(["web", "bing", "task"]), False)
        self.assertEqual(lock2.acquire(["web", "bing", "task"], True), True)
        lock1.release(["web", "bing", "task"])
        self.assertEqual(lock2.acquire(["web"], True), True)
        lock2.release(["web", "bing", "task"])

    def test_stale_deploy_lock_release_preserves_new_owner(self):
        app_id = f"test_stale_deploy_{uuid.uuid4().hex}"
        old_lock = DeployLock(app_id)
        new_lock = DeployLock(app_id)
        self.assertTrue(old_lock.acquire(["web"], ttl=1))
        time.sleep(1.1)
        self.assertTrue(new_lock.acquire(["web"], ttl=60))

        old_lock.release(["web"])

        self.assertEqual(new_lock.locked(["web"]), ["web"])
        new_lock.release(["web"])
        self.assertEqual(new_lock.locked(["web"]), [])

    def test_deploy_lock_release_requires_inner_lock(self):
        app_id = f"test_release_busy_{uuid.uuid4().hex}"
        lock = DeployLock(app_id)
        cache.set(lock.ptypes_key, ["web", "worker"], timeout=3600)
        with patch.object(CacheLock, "acquire", return_value=False):
            lock.release(["web", "worker"])
        remaining = cache.get(lock.ptypes_key, [])
        self.assertEqual(set(remaining), {"web", "worker"})

    def test_tokenless_release_only_releases_legacy_ptypes(self):
        app_id = f"test_tokenless_release_{uuid.uuid4().hex}"
        legacy_lock = DeployLock(app_id, owner=None)
        cache.set(legacy_lock.ptypes_key, ["web"], timeout=60)

        legacy_lock.release(["web"])
        self.assertEqual(legacy_lock.locked(["web"]), [])

        cache.set(legacy_lock.ptypes_key, ["web"], timeout=1)
        time.sleep(1.1)
        new_lock = DeployLock(app_id)
        self.assertTrue(new_lock.acquire(["web"], ttl=60))

        legacy_lock.release(["web"])

        self.assertEqual(new_lock.locked(["web"]), ["web"])
        new_lock.release(["web"])
        self.assertEqual(new_lock.locked(["web"]), [])

    def test_force_deploy_owners_release_cleanly(self):
        app_id = f"test_force_release_{uuid.uuid4().hex}"
        first_lock = DeployLock(app_id)
        second_lock = DeployLock(app_id)
        self.assertTrue(first_lock.acquire(["web"]))
        self.assertTrue(second_lock.acquire(["web"], force=True))

        first_lock.release(["web"])
        self.assertEqual(first_lock.locked(["web"]), ["web"])
        second_lock.release(["web"])

        self.assertEqual(second_lock.locked(["web"]), [])

    def test_non_owner_release_preserves_ptype_expiry(self):
        app_id = f"test_non_owner_expiry_{uuid.uuid4().hex}"
        owner = DeployLock(app_id)
        stranger = DeployLock(app_id)
        self.assertTrue(owner.acquire(["web"], ttl=1))

        stranger.release(["web"])

        self.assertEqual(stranger.locked(["web"]), ["web"])
        time.sleep(1.1)
        successor = DeployLock(app_id)
        self.assertTrue(successor.acquire(["web"], ttl=60))
        successor.release(["web"])

    def test_partial_force_release_preserves_remaining_expiry(self):
        app_id = f"test_partial_force_expiry_{uuid.uuid4().hex}"
        first_lock = DeployLock(app_id)
        second_lock = DeployLock(app_id)
        self.assertTrue(first_lock.acquire(["web"], ttl=1))
        self.assertTrue(second_lock.acquire(["web"], force=True, ttl=1))

        first_lock.release(["web"])

        self.assertEqual(second_lock.locked(["web"]), ["web"])
        time.sleep(1.1)
        successor = DeployLock(app_id)
        self.assertTrue(successor.acquire(["web"], ttl=60))
        successor.release(["web"])


@override_settings(CACHES=REDIS_CACHES)
class TestRedisLock(DryccTestCase):

    def tearDown(self):
        cache.clear()

    def test_cache_lock_release_does_not_delete_new_owner(self):
        key = f"test_stale_release_{uuid.uuid4().hex}"
        old_lock = CacheLock(key)
        new_lock = CacheLock(key)
        self.assertTrue(old_lock.acquire(False, timeout=1))
        time.sleep(1.1)
        self.assertTrue(new_lock.acquire(False, timeout=5))

        # Model the stale read in the old get -> compare -> delete sequence.
        with patch.object(cache, 'get', return_value=old_lock.value):
            old_lock.release()

        self.assertEqual(cache.get(key), new_lock.value)

    def test_deploy_lock_ttl_covers_pipeline_time_limit(self):
        app_id = f"test_pipeline_ttl_{uuid.uuid4().hex}"
        lock = DeployLock(app_id)

        self.assertTrue(lock.acquire(["web"], ttl=run_pipeline.time_limit))

        redis_cache = caches['default']
        key = redis_cache.make_key(lock.native_ptypes_key)
        ttl = redis_cache._cache.get_client(key).ttl(key)
        self.assertGreater(ttl, 3600)
        self.assertLessEqual(ttl, run_pipeline.time_limit)
        lock.release(["web"])

    def test_stale_deploy_lock_release_preserves_new_owner(self):
        app_id = f"test_stale_deploy_redis_{uuid.uuid4().hex}"
        old_lock = DeployLock(app_id)
        new_lock = DeployLock(app_id)
        self.assertTrue(old_lock.acquire(["web"], ttl=1))
        time.sleep(1.1)
        self.assertTrue(new_lock.acquire(["web"], ttl=60))

        old_lock.release(["web"])

        self.assertEqual(new_lock.locked(["web"]), ["web"])
        new_lock.release(["web"])
        self.assertEqual(new_lock.locked(["web"]), [])

    def test_tokenless_release_only_releases_legacy_ptypes(self):
        app_id = f"test_tokenless_release_redis_{uuid.uuid4().hex}"
        legacy_lock = DeployLock(app_id, owner=None)
        cache.set(legacy_lock.ptypes_key, ["web"], timeout=60)

        legacy_lock.release(["web"])
        self.assertEqual(legacy_lock.locked(["web"]), [])

        cache.set(legacy_lock.ptypes_key, ["web"], timeout=1)
        time.sleep(1.1)
        new_lock = DeployLock(app_id)
        self.assertTrue(new_lock.acquire(["web"], ttl=60))

        legacy_lock.release(["web"])

        self.assertEqual(new_lock.locked(["web"]), ["web"])
        new_lock.release(["web"])
        self.assertEqual(new_lock.locked(["web"]), [])

    def test_force_deploy_owners_release_cleanly(self):
        app_id = f"test_force_release_redis_{uuid.uuid4().hex}"
        first_lock = DeployLock(app_id)
        second_lock = DeployLock(app_id)
        self.assertTrue(first_lock.acquire(["web"]))
        self.assertTrue(second_lock.acquire(["web"], force=True))

        first_lock.release(["web"])
        self.assertEqual(first_lock.locked(["web"]), ["web"])
        second_lock.release(["web"])

        self.assertEqual(second_lock.locked(["web"]), [])

    def test_legacy_ptypes_conflict_with_new_acquire(self):
        app_id = f"test_legacy_conflict_{uuid.uuid4().hex}"
        legacy_key = f"app:deploy:procfile:types:{app_id}"
        cache.set(legacy_key, ["web"], timeout=3600)
        lock = DeployLock(app_id)

        self.assertEqual(lock.locked(["web", "worker"]), ["web"])
        self.assertFalse(lock.acquire(["web"]))
        self.assertEqual(cache.get(legacy_key), ["web"])

    def test_new_acquire_writes_legacy_key_and_blocks_legacy_acquire(self):
        app_id = f"test_new_to_legacy_{uuid.uuid4().hex}"
        legacy_key = f"app:deploy:procfile:types:{app_id}"
        lock = DeployLock(app_id)

        self.assertTrue(lock.acquire(["web"]))
        self.assertEqual(cache.get(legacy_key), ["web"])
        self.assertFalse(legacy_acquire(legacy_key, ["web"]))
        self.assertTrue(legacy_acquire(legacy_key, ["worker"]))
        self.assertEqual(set(lock.locked(["web", "worker"])), {"web", "worker"})

    def test_legacy_and_new_releases_preserve_each_others_ptypes(self):
        app_id = f"test_mixed_release_{uuid.uuid4().hex}"
        legacy_key = f"app:deploy:procfile:types:{app_id}"
        cache.set(legacy_key, ["web"], timeout=3600)
        lock = DeployLock(app_id)

        self.assertTrue(lock.acquire(["worker"]))
        self.assertEqual(set(cache.get(legacy_key)), {"web", "worker"})
        lock.release(["worker"])
        self.assertEqual(cache.get(legacy_key), ["web"])
        self.assertEqual(lock.locked(["web", "worker"]), ["web"])

        self.assertTrue(lock.acquire(["worker"]))
        legacy_release(legacy_key, ["web"])
        self.assertEqual(cache.get(legacy_key), ["worker"])
        self.assertEqual(lock.locked(["web", "worker"]), ["worker"])
        lock.release(["worker"])
        self.assertEqual(cache.get(legacy_key), [])
        self.assertEqual(lock.locked(["web", "worker"]), [])

    def test_concurrent_release_and_acquire_do_not_lose_ptypes(self):
        app_id = f"test_concurrent_updates_{uuid.uuid4().hex}"
        lock = DeployLock(app_id)
        release_lock = DeployLock(app_id, owner=lock.owner)
        acquire_lock = DeployLock(app_id)
        self.assertTrue(lock.acquire(["web"]))

        release_read = threading.Event()
        acquire_written = threading.Event()
        original_get = cache.get
        original_set = cache.set

        def get_and_interleave(key, *args, **kwargs):
            if key == lock.ptypes_key:
                thread_name = threading.current_thread().name
                if thread_name == 'acquire':
                    self.assertTrue(release_read.wait(timeout=5))
                value = original_get(key, *args, **kwargs)
                if thread_name == 'release':
                    release_read.set()
                    self.assertTrue(acquire_written.wait(timeout=5))
                return value
            return original_get(key, *args, **kwargs)

        def set_and_notify(key, value, *args, **kwargs):
            result = original_set(key, value, *args, **kwargs)
            if (key == lock.ptypes_key and
                    threading.current_thread().name == 'acquire'):
                acquire_written.set()
            return result

        def release():
            threading.current_thread().name = 'release'
            release_lock.release(["web"])

        def acquire():
            threading.current_thread().name = 'acquire'
            return acquire_lock.acquire(["worker"], force=True)

        with (patch.object(CacheLock, 'acquire', return_value=True),
              patch.object(CacheLock, 'release'),
              patch('api.locks.cache') as cache_mock):
            cache_mock.get.side_effect = get_and_interleave
            cache_mock.set.side_effect = set_and_notify
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                release_future = executor.submit(release)
                acquire_future = executor.submit(acquire)
                release_future.result(timeout=10)
                self.assertTrue(acquire_future.result(timeout=10))

        self.assertEqual(set(lock.locked(["web", "worker"])), {"worker"})

    def test_concurrent_acquires_enforce_ptype_exclusion(self):
        app_id = f"test_concurrent_acquire_{uuid.uuid4().hex}"
        locks = [DeployLock(app_id) for _ in range(3)]
        barrier = threading.Barrier(len(locks))

        def acquire(lock, ptypes):
            barrier.wait(timeout=5)
            return lock.acquire(ptypes)

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
            futures = [
                executor.submit(acquire, locks[0], ["web"]),
                executor.submit(acquire, locks[1], ["web"]),
                executor.submit(acquire, locks[2], ["worker"]),
            ]
            results = [future.result(timeout=10) for future in futures]

        self.assertEqual(sum(results[:2]), 1)
        self.assertTrue(results[2])
        self.assertEqual(set(locks[0].locked(["web", "worker"])), {"web", "worker"})
