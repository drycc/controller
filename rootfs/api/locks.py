"""Cache-backed locks used by application and deployment operations."""
import time
import uuid

from django.core.cache import cache, caches
from django.core.cache.backends.redis import RedisCache


def _get_redis_cache():
    backend = caches['default']
    return backend if isinstance(backend, RedisCache) else None


class CacheLock(object):

    def __init__(self, key):
        self.key = key
        self.value = uuid.uuid4().hex

    def acquire(self, blocking=True, timeout=120):
        value = None
        for _ in range(timeout):
            value = cache.get_or_set(self.key, self.value, timeout)
            if not blocking or value == self.value:
                break
            time.sleep(1)
        return value == self.value

    def release(self):
        redis_cache = _get_redis_cache()
        if redis_cache is not None:
            key = redis_cache.make_key(self.key)
            value = redis_cache._cache._serializer.dumps(self.value)
            redis_cache._cache.get_client(key, write=True).eval(
                "if redis.call('get', KEYS[1]) == ARGV[1] then "
                "return redis.call('del', KEYS[1]) else return 0 end",
                1, key, value)
            return
        value = cache.get(self.key, None)
        if value != self.value:
            return
        cache.delete(self.key)


class DeployLock(CacheLock):

    def __init__(self, app_id):
        self.ptypes_key = f"app:deploy:procfile:types:{app_id}"
        self.native_ptypes_key = f"{self.ptypes_key}:native"
        super(DeployLock, self).__init__(f"app:deploy:lock:{app_id}")

    def locked(self, ptypes):
        redis_cache = _get_redis_cache()
        if redis_cache is not None:
            key = redis_cache.make_key(self.native_ptypes_key)
            client = redis_cache._cache.get_client(key)
            value = set(cache.get(self.ptypes_key, []))
            value.update(ptype.decode() for ptype in client.smembers(key))
        else:
            value = cache.get(self.ptypes_key, [])
        locked_ptypes = []
        for ptype in ptypes:
            if ptype in value:
                locked_ptypes.append(ptype)
        return locked_ptypes

    def acquire(self, ptypes, force=False):
        acquired = super(DeployLock, self).acquire()
        if not acquired:
            return False
        try:
            redis_cache = _get_redis_cache()
            if redis_cache is not None:
                key = redis_cache.make_key(self.native_ptypes_key)
                client = redis_cache._cache.get_client(key, write=True)
                value = set(cache.get(self.ptypes_key, []))
                value.update(ptype.decode() for ptype in client.smembers(key))
                if not force and any(ptype in value for ptype in ptypes):
                    return False
                native_acquired = bool(client.eval(
                    "if ARGV[1] == '0' then "
                    "for i = 2, #ARGV do "
                    "if redis.call('sismember', KEYS[1], ARGV[i]) == 1 then "
                    "return 0 end end end "
                    "for i = 2, #ARGV do "
                    "redis.call('sadd', KEYS[1], ARGV[i]) end "
                    "redis.call('expire', KEYS[1], 3600) return 1",
                    1, key, str(int(force)), *set(ptypes)))
                if native_acquired:
                    value.update(ptypes)
                    cache.set(self.ptypes_key, list(value), timeout=3600)
                return native_acquired
            value = cache.get(self.ptypes_key, [])
            if not force and len(self.locked(ptypes)) > 0:
                return False
            value.extend(ptypes)
            value = list(set(value))
            cache.set(self.ptypes_key, value, timeout=3600)
            return True
        finally:
            super(DeployLock, self).release()

    def release(self, ptypes):
        acquired = super(DeployLock, self).acquire()
        if not acquired:
            return
        try:
            redis_cache = _get_redis_cache()
            if redis_cache is not None:
                key = redis_cache.make_key(self.native_ptypes_key)
                client = redis_cache._cache.get_client(key, write=True)
                if ptypes:
                    client.srem(key, *ptypes)
            value = cache.get(self.ptypes_key, [])
            if value:
                for ptype in ptypes:
                    if ptype in value:
                        value.remove(ptype)
                cache.set(self.ptypes_key, value)
        finally:
            super(DeployLock, self).release()
