"""
Helper functions used by the Drycc server.
"""
import os
import time
import string
import concurrent
import hashlib
import logging
import random
import pkgutil
import inspect
import requests
import importlib
from urllib.parse import urljoin
from django.db import models
from django.conf import settings
from django.core.cache import cache
from django.utils import timezone
from requests_toolbelt import user_agent
from api import __version__ as drycc_version
from api.locks import CacheLock
from scheduler.datautils import dict_merge


logger = logging.getLogger(__name__)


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
    return mod.SchedulerClient(
        settings.SCHEDULER_URL,
        settings.K8S_API_VERIFY_TLS,
        metadata,
        app_log_handler=send_app_log,
    )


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


def random_string(num):
    return ''.join(
        [random.choice(string.ascii_lowercase) for i in range(num)])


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


def get_local_host(request):
    uri = request.build_absolute_uri()
    return uri[0:uri.find(request.path)]
