# Create your tasks here
import uuid
import logging
from typing import List, Dict
import requests
from django.contrib.auth import get_user_model
from django.core import signals
from celery import shared_task

from api import utils, clients
from api.exceptions import ServiceUnavailable
User = get_user_model()
logger = logging.getLogger(__name__)


@shared_task(
    autoretry_for=(Exception, ),
    retry_backoff=8,
    retry_jitter=True,
    retry_backoff_max=3600,
    retry_kwargs={'max_retries': 32}
)
def send_usage(usage: List[Dict[str, str]]):
    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        clients.ManagerAPI().send_usage(usage)
    except Exception as e:
        signals.got_request_exception.send(sender=task_id)
        raise e
    else:
        signals.request_finished.send(sender=task_id)


@shared_task
def send_app_log(app_id, msg, level=logging.INFO):
    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        utils.send_app_log(app_id, msg, level)
    except Exception as e:
        signals.got_request_exception.send(sender=task_id)
        raise e
    else:
        signals.request_finished.send(sender=task_id)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def scale_app(app_id: str, user_id: int, structure: dict):
    from api.models.app import App

    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        app = App.objects.get(id=app_id)
        user = User.objects.get(pk=user_id)
        app.scale(user, structure)
    except (App.DoesNotExist, User.DoesNotExist) as e:
        logger.warning("scale_app: %s", e)
    except Exception as e:
        signals.got_request_exception.send(sender=task_id)
        raise e
    else:
        signals.request_finished.send(sender=task_id)


@shared_task
def run_pipeline(release_id: str, ptypes: list | None, force_deploy: bool = False):
    from api.models.release import Release

    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        release = Release.objects.get(pk=release_id)
        release.app.pipeline(release, ptypes, force_deploy)
    except Release.DoesNotExist as e:
        logger.warning("run_pipeline: %s", e)
    except Exception as e:
        signals.got_request_exception.send(sender=task_id)
        raise e
    else:
        signals.request_finished.send(sender=task_id)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def restart_app(app_id: str, ptype: str):
    from api.models.app import App

    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        app = App.objects.get(id=app_id)
        app.restart(type=ptype)
    except App.DoesNotExist as e:
        logger.warning("restart_app: %s", e)
    except Exception as e:
        signals.got_request_exception.send(sender=task_id)
        raise e
    else:
        signals.request_finished.send(sender=task_id)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def delete_pod(app_id: str, pod_name: str):
    from api.models.app import App

    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        app = App.objects.get(id=app_id)
        app.delete_pod(pod_name=pod_name)
    except App.DoesNotExist as e:
        logger.warning("delete_pod: %s", e)
    except Exception as e:
        signals.got_request_exception.send(sender=task_id)
        raise e
    else:
        signals.request_finished.send(sender=task_id)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def mount_app(app_id: str, user_id: int, volume_id: str, path: dict):
    from api.models.app import App
    from api.models.volume import Volume

    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        app = App.objects.get(id=app_id)
        user = User.objects.get(pk=user_id)
        volume = Volume.objects.get(pk=volume_id, app=app)
        # merge mount volume path and remove keys if a null value is provided
        for key, value in path.items():
            if value is None:
                if key not in volume.path:
                    continue
                volume.path.pop(key)
            else:
                volume.path[key] = value
        volume.save()
        structure = {}
        for scale_type, replicas in app.structure.items():
            if scale_type in path:
                structure[scale_type] = replicas
        app.mount(user, volume, structure)
    except (App.DoesNotExist, User.DoesNotExist, Volume.DoesNotExist) as e:
        logger.warning("mount_app: %s", e)
    except Exception:
        signals.got_request_exception.send(sender=task_id)
        raise
    else:
        signals.request_finished.send(sender=task_id)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def dispatch_alert_message(username: str, message: dict):
    task_id = uuid.uuid4().hex
    signals.request_started.send(sender=task_id)
    try:
        clients.PassportAPI().send_message(username, message)
    except requests.exceptions.RequestException as e:
        signals.got_request_exception.send(sender=task_id)
        if isinstance(e, requests.exceptions.HTTPError) and (
                e.response.status_code != 429 and e.response.status_code < 500):
            raise
        raise ServiceUnavailable(str(e)) from e
    except Exception:
        signals.got_request_exception.send(sender=task_id)
        raise
    else:
        signals.request_finished.send(sender=task_id)
