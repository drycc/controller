"""
Helper functions used by the Drycc server.
"""
import os
import re
import uuid
import time
import base64
import string
import concurrent
import hashlib
import logging
import random
import math
import pkgutil
import inspect
import requests
import importlib
import jsonschema
from copy import deepcopy
from urllib.parse import urljoin
from django.db import models
from django.conf import settings
from django.core.cache import cache, caches
from django.core.cache.backends.redis import RedisCache
from django.utils import timezone
from asgiref.sync import sync_to_async
from requests_toolbelt import user_agent
from api import __version__ as drycc_version
from rest_framework.exceptions import ValidationError


logger = logging.getLogger(__name__)


def jsonpath(data, path, default=None, action='get', value=None):
    """Dot-separated jsonpath supporting get/set/del.

    action=get (default): return the value at ``path`` or ``default`` if absent.
    action=set:            set ``value`` at ``path``, creating intermediate dicts.
    action=del:            remove the key at ``path``; return ``default`` if absent.
    """
    keys = path.split('.')
    if action == 'set':
        for key in keys[:-1]:
            if not isinstance(data.get(key), dict):
                data[key] = {}
            data = data[key]
        data[keys[-1]] = value
        return value
    if action == 'del':
        for key in keys[:-1]:
            if not isinstance(data, dict) or key not in data:
                return default
            data = data[key]
        if isinstance(data, dict) and keys[-1] in data:
            del data[keys[-1]]
        return default
    for key in keys:
        if not isinstance(data, dict) or key not in data:
            return default
        data = data[key]
    return data


def get_httpclient():
    session = requests.Session()
    session.headers = {
        # https://toolbelt.readthedocs.org/en/latest/user-agent.html#user-agent-constructor
        'User-Agent': user_agent('Drycc Controller', drycc_version),
    }
    # `mount` a custom adapter that retries failed connections for HTTP and HTTPS requests.
    # http://docs.python-requests.org/en/latest/api/#requests.adapters.HTTPAdapter
    session.mount('http://', requests.adapters.HTTPAdapter(max_retries=10))
    session.mount('https://', requests.adapters.HTTPAdapter(max_retries=10))
    return session


def get_scheduler(metadata=None):
    mod = importlib.import_module(settings.SCHEDULER_MODULE)
    metadata = metadata if metadata is not None else {}
    metadata = dict_merge(metadata, {"annotations": {"app.kubernetes.io/managed-by": "drycc"}})
    return mod.SchedulerClient(settings.SCHEDULER_URL, settings.K8S_API_VERIFY_TLS, metadata)


def import_all_models():
    for _, modname, ispkg in pkgutil.iter_modules([
        os.path.join(os.path.dirname(__file__), "models")
    ]):
        if not ispkg:
            mod = __import__(f"api.models.{modname}")
            for subname in dir(mod):
                attr = getattr(mod, subname)
                if inspect.isclass(attr) and issubclass(attr, models.Model):
                    globals()[subname] = attr


def validate_label(value):
    """
    Check that the value follows the kubernetes name constraints
    http://kubernetes.io/v1.1/docs/design/identifiers.html
    """
    match = re.match(r'^[a-z0-9-]+$', value)
    if not match:
        raise ValidationError("Can only contain a-z (lowercase), 0-9 and hyphens")
    validate_reserved_names(value)


def validate_reserved_names(value):
    """A value cannot use some reserved names."""
    for reserved_name_pattern in settings.RESERVED_NAME_PATTERNS:
        if re.match(reserved_name_pattern, value):
            raise ValidationError('{} is a reserved name.'.format(value))


def random_string(num):
    return ''.join(
        [random.choice(string.ascii_lowercase) for i in range(num)])


def generate_app_name():
    """Return a randomly-generated memorable name."""
    return "{}-{}".format(random_string(6), random_string(8))


def log_app_message(local_logger, app_id, msg, level=logging.INFO):
    local_logger.log(level, "[{}]: {}".format(app_id, msg))
    try:
        from api.tasks import send_app_log
        send_app_log.delay(app_id, msg, level)
    except Exception:
        local_logger.exception("Failed to queue application log for %s", app_id)


def send_app_log(app_id, msg, level=logging.INFO):
    if not settings.QUICKWIT_INDEXER_URL:
        return
    pod_ip = os.environ.get("POD_IP", "unknown")
    pod_name = os.environ.get("POD_NAME", "unknown")
    namespace = os.environ.get("WORKFLOW_NAMESPACE", "unknown")
    docker_id = hashlib.sha256(f"{namespace}:{pod_name}:{pod_ip}".encode("utf-8")).hexdigest()
    data = {
        "kubernetes": {
            "container_name": "drycc-controller",
            "docker_id": docker_id,
            "namespace_name": app_id,
            "pod_name": pod_name,
        },
        "log": f"{logging.getLevelName(level)}\t{app_id}\t{msg}",
        "offset": int(time.time()),
        "stream": "stdout",
        "timestamp": timezone.now().isoformat(),
    }
    index = f"{settings.QUICKWIT_LOG_INDEX_PREFIX}{app_id}"
    with get_httpclient() as session:
        response = session.post(
            urljoin(settings.QUICKWIT_INDEXER_URL, f"/api/v1/{index}/ingest"), json=data)
    if not response.ok:
        logger.warning(
            "Quickwit log ingest for application %s returned HTTP %s",
            app_id, response.status_code)


def dict_diff(dict1, dict2):
    """
    Returns the added, changed, and deleted items in dict1 compared with dict2.

    :param dict1: a python dict
    :param dict2: an earlier version of the same python dict
    :return: a new dict, with 'added', 'changed', and 'removed' items if
             any were found.

    >>> d1 = {1: 'a'}
    >>> dict_diff(d1, d1)
    {}
    >>> d2 = {1: 'a', 2: 'b'}
    >>> dict_diff(d2, d1)
    {'added': {2: 'b'}}
    >>> d3 = {2: 'B', 3: 'c'}
    >>> expected = {'added': {3: 'c'}, 'changed': {2: 'B'}, 'deleted': {1: 'a'}}
    >>> dict_diff(d3, d2) == expected
    True
    """
    diff = {}
    set1, set2 = set(dict1), set(dict2)
    # Find items that were added to dict2
    diff['added'] = {k: dict1[k] for k in (set1 - set2)}
    # Find common items whose values differ between dict1 and dict2
    diff['changed'] = {
        k: dict1[k] for k in (set1 & set2) if dict1[k] != dict2[k]
    }
    # Find items that were deleted from dict2
    diff['deleted'] = {k: dict2[k] for k in (set2 - set1)}
    return {k: diff[k] for k in diff if diff[k]}


def fingerprint(key):
    """
    Return the fingerprint for an SSH Public Key
    """
    key = base64.b64decode(key.strip().split()[1].encode('ascii'))
    fp_plain = hashlib.md5(key).hexdigest()
    return ':'.join(a + b for a, b in zip(fp_plain[::2], fp_plain[1::2]))


def dict_merge(origin, merge):
    """
    Recursively merges dict's. not just simple a["key"] = b["key"], if
    both a and b have a key who's value is a dict then dict_merge is called
    on both values and the result stored in the returned dictionary.
    Also handles merging lists if they occur within the dict
    """
    if not isinstance(merge, dict):
        return merge

    result = deepcopy(origin)
    for key, value in merge.items():
        if key in result and isinstance(result[key], dict):
            result[key] = dict_merge(result[key], value)
        else:
            if isinstance(value, list):
                if key not in result:
                    result[key] = value
                else:
                    # merge lists without leaving potential duplicates
                    # result[key] = list(set(result[key] + value))  # changes the order as well
                    for item in value:
                        if item in result[key]:
                            continue

                        result[key].append(item)
            else:
                result[key] = deepcopy(value)
    return result


def apply_tasks(tasks):
    """
    run a group of tasks async
    Requires the tasks arg to be a list of functools.partial()
    """
    if not tasks:
        return

    callback_errors = []

    def run_callback(future, callback):
        try:
            callback(future)
        except Exception as error:
            logger.exception("task callback failed")
            callback_errors.append(error)

    with concurrent.futures.ThreadPoolExecutor(settings.DRYCC_APPLY_TASKS) as executor:
        futures = []
        for task, callback in tasks:
            future = executor.submit(task)
            future.add_done_callback(
                lambda future, callback=callback: run_callback(future, callback))
            futures.append(future)
        concurrent.futures.wait(futures)

    errors = [future.exception() for future in futures if future.exception() is not None]
    errors.extend(callback_errors)
    if errors:
        raise errors[0]


def get_next_uid(model, uid_field='uid'):
    cache_key = f"model:uid:{model.__name__}:{uid_field}"
    try:
        return cache.incr(cache_key)
    except ValueError:
        lock_key = f"{cache_key}:lock"
        lock = CacheLock(lock_key)
        try:
            if not lock.acquire():
                raise RuntimeError(f"Failed to acquire uid lock for {model.__name__}")
            try:
                return cache.incr(cache_key)
            except ValueError:
                last = model.objects.order_by(f'-{uid_field}').first()
                next_uid = (getattr(last, uid_field) + 1) if last else 1
                cache.set(cache_key, next_uid, timeout=None)
                return next_uid
        finally:
            lock.release()


def unit_to_bytes(size):
    """
    size: str
    where unit in K, M, G, T convert to B
    """
    if size[-2:-1].isalpha() and size[-1].isalpha():
        size = size[:-1]
    if size[-1].isalpha():
        size = size.upper()
    _ = float(size[:-1])
    if size[-1] == 'K':
        _ *= math.pow(1024, 1)
    elif size[-1] == 'M':
        _ *= math.pow(1024, 2)
    elif size[-1] == 'G':
        _ *= math.pow(1024, 3)
    elif size[-1] == 'G':
        _ *= math.pow(1024, 3)
    elif size[-1] == 'T':
        _ *= math.pow(1024, 4)
    elif size[-1] == 'P':
        _ *= math.pow(1024, 5)
    return round(_)


def validate_json(value, schema, raise_exception=jsonschema.ValidationError):
    if value is not None:
        try:
            jsonschema.validate(value, schema)
        except jsonschema.ValidationError as e:
            raise raise_exception("could not validate {}: {}".format(value, e.message))
    return value


def get_local_host(request):
    uri = request.build_absolute_uri()
    return uri[0:uri.find(request.path)]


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


class SyncIterToAsyncIter(object):

    def __init__(self, iter_content):
        self.iter_content = iter_content

    def __aiter__(self):
        return self

    async def __anext__(self):
        @sync_to_async
        def async_next():
            try:
                return next(self.iter_content)
            except StopIteration:
                raise StopAsyncIteration
        return await async_next()


iter_to_aiter = SyncIterToAsyncIter


if __name__ == "__main__":
    import doctest
    doctest.testmod()
