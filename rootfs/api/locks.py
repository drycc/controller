"""Cache and PostgreSQL locks used by application and deployment operations."""
import time
import uuid

from django.core.cache import cache, caches
from django.core.cache.backends.redis import RedisCache
from django.db import connection


def _get_redis_cache():
    backend = caches['default']
    return backend if isinstance(backend, RedisCache) else None


class AdvisoryLock:
    """A name-keyed PostgreSQL lock released with the outermost transaction."""

    def __init__(self, key):
        self.key = key

    def acquire(self, blocking=True):
        if not connection.in_atomic_block:
            raise RuntimeError('AdvisoryLock requires an active transaction')
        function = 'pg_advisory_xact_lock' if blocking else 'pg_try_advisory_xact_lock'
        with connection.cursor() as cursor:
            cursor.execute(f'SELECT {function}(hashtext(%s))', [self.key])
            if blocking:
                return True
            return cursor.fetchone()[0]


class SessionAdvisoryLock:
    """A name-keyed PostgreSQL lock held until release or session termination."""

    def __init__(self, key):
        self.key = key

    def acquire(self, blocking=True, timeout=120):
        deadline = time.monotonic() + timeout
        while True:
            with connection.cursor() as cursor:
                cursor.execute('SELECT pg_try_advisory_lock(hashtext(%s))', [self.key])
                acquired = cursor.fetchone()[0]
            if acquired or not blocking:
                return acquired
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.1, remaining))

    def release(self):
        with connection.cursor() as cursor:
            cursor.execute('SELECT pg_advisory_unlock(hashtext(%s))', [self.key])
            return cursor.fetchone()[0]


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


_DEFAULT_OWNER = object()


class DeployLock(CacheLock):

    def __init__(self, app_id, owner=_DEFAULT_OWNER):
        self.ptypes_key = f"app:deploy:procfile:types:{app_id}"
        self.native_ptypes_key = f"{self.ptypes_key}:native"
        self.owners_key = f"{self.ptypes_key}:owners"
        super(DeployLock, self).__init__(f"app:deploy:lock:{app_id}")
        self.owner = self.value if owner is _DEFAULT_OWNER else owner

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

    def acquire(self, ptypes, force=False, ttl=3600):
        acquired = super(DeployLock, self).acquire()
        if not acquired:
            return False
        ptypes = list(set(ptypes))
        try:
            redis_cache = _get_redis_cache()
            if redis_cache is not None:
                key = redis_cache.make_key(self.native_ptypes_key)
                client = redis_cache._cache.get_client(key, write=True)
                value = set(cache.get(self.ptypes_key, []))
                value.update(ptype.decode() for ptype in client.smembers(key))
                if not force and any(ptype in value for ptype in ptypes):
                    return False
                owner_keys = [
                    redis_cache.make_key(f"{self.native_ptypes_key}:owners:{ptype}")
                    for ptype in ptypes
                ]
                native_acquired = bool(client.eval(
                    "if ARGV[1] == '0' then "
                    "for i = 4, #ARGV do "
                    "if redis.call('sismember', KEYS[1], ARGV[i]) == 1 then "
                    "return 0 end end end "
                    "for i = 4, #ARGV do "
                    "redis.call('sadd', KEYS[1], ARGV[i]) "
                    "redis.call('sadd', KEYS[i - 2], ARGV[3]) "
                    "redis.call('expire', KEYS[i - 2], ARGV[2]) end "
                    "redis.call('expire', KEYS[1], ARGV[2]) return 1",
                    len(ptypes) + 1, key, *owner_keys,
                    str(int(force)), str(ttl), self.owner, *ptypes))
                if native_acquired:
                    value.update(ptypes)
                    cache.set(self.ptypes_key, list(value), timeout=ttl)
                return native_acquired
            value = cache.get(self.ptypes_key, [])
            if not force and len(self.locked(ptypes)) > 0:
                return False
            owners = cache.get(self.owners_key, {})
            for ptype in ptypes:
                ptype_owners = set(owners.get(ptype, []))
                ptype_owners.add(self.owner)
                owners[ptype] = ptype_owners
            value.extend(ptypes)
            value = list(set(value))
            cache.set(self.owners_key, owners, timeout=ttl)
            cache.set(self.ptypes_key, value, timeout=ttl)
            return True
        finally:
            super(DeployLock, self).release()

    def _release_redis_ptypes(self, redis_cache, ptypes):
        key = redis_cache.make_key(self.native_ptypes_key)
        client = redis_cache._cache.get_client(key, write=True)
        released = []
        for ptype in ptypes:
            owner_key = redis_cache.make_key(f"{self.native_ptypes_key}:owners:{ptype}")
            if self.owner is None:
                if client.eval(
                        "if redis.call('exists', KEYS[2]) == 1 then return 0 end "
                        "redis.call('srem', KEYS[1], ARGV[1]) return 1",
                        2, key, owner_key, ptype):
                    released.append(ptype)
                continue
            if client.eval(
                    "if redis.call('srem', KEYS[2], ARGV[1]) == 0 then return 0 end "
                    "if redis.call('scard', KEYS[2]) == 0 then "
                    "redis.call('srem', KEYS[1], ARGV[2]) "
                    "redis.call('del', KEYS[2]) return 1 end return 0",
                    2, key, owner_key, self.owner, ptype):
                released.append(ptype)
        return released

    @staticmethod
    def _local_timeout(key):
        expires = cache._expire_info.get(cache.make_key(key))
        if expires is None:
            return None
        return max(0, expires - time.time())

    def _release_local_ptypes(self, ptypes):
        owners = cache.get(self.owners_key, {})
        released = []
        changed = False
        for ptype in ptypes:
            ptype_owners = set(owners.get(ptype, []))
            if self.owner is None:
                if any(owner is not None for owner in ptype_owners):
                    continue
                changed |= owners.pop(ptype, None) is not None
                released.append(ptype)
                continue
            if self.owner not in ptype_owners:
                continue
            changed = True
            ptype_owners.remove(self.owner)
            if ptype_owners:
                owners[ptype] = ptype_owners
            else:
                owners.pop(ptype, None)
                released.append(ptype)
        if changed:
            cache.set(self.owners_key, owners, timeout=self._local_timeout(self.owners_key))
        return released

    def release(self, ptypes):
        acquired = super(DeployLock, self).acquire()
        if not acquired:
            return
        ptypes = list(ptypes or [])
        try:
            redis_cache = _get_redis_cache()
            if redis_cache is not None:
                released = self._release_redis_ptypes(redis_cache, ptypes)
            else:
                released = self._release_local_ptypes(ptypes)
            value = cache.get(self.ptypes_key, [])
            if value and any(ptype in value for ptype in released):
                value = [ptype for ptype in value if ptype not in released]
                if redis_cache is not None:
                    cache.set(self.ptypes_key, value)
                else:
                    cache.set(
                        self.ptypes_key, value, timeout=self._local_timeout(self.ptypes_key))
        finally:
            super(DeployLock, self).release()
