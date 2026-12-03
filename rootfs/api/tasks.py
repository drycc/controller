"""Celery entry points for controller work.

Task payloads contain only JSON-compatible identifiers and scalars. Usage tasks
are trigger-only: PostgreSQL remains the source of truth and lease recovery
handles unexpected worker failures without a bounded Celery retry policy.
"""
import logging
import requests
from django.contrib.auth import get_user_model
from celery import shared_task

from api import utils, clients
from api.exceptions import ServiceUnavailable
from api.locks import DeployLock
User = get_user_model()
logger = logging.getLogger(__name__)


@shared_task
def send_usage():
    """Trigger one durable Usage outbox delivery batch."""
    from api.usage import deliver_pending_usage

    deliver_pending_usage()


@shared_task
def send_app_log(app_id, msg, level=logging.INFO):
    utils.send_app_log(app_id, msg, level)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def scale_app(app_id: str, user_id: int, structure: dict):
    from api.models.app import App

    try:
        app = App.objects.get(id=app_id)
        user = User.objects.get(pk=user_id)
        app.scale(user, structure)
    except (App.DoesNotExist, User.DoesNotExist) as e:
        logger.warning("scale_app: %s", e)


@shared_task
def run_pipeline(
        release_id: str, ptypes: list | None, force_deploy: bool = False,
        lock_token: str | None = None, app_id: str | None = None):
    from api.models.release import Release

    try:
        release = Release.objects.get(pk=release_id)
        release.app.pipeline(release, ptypes, force_deploy, lock_token=lock_token)
    except Release.DoesNotExist as e:
        # Old in-flight messages have no App id; their locks retain the normal TTL.
        if app_id is not None:
            DeployLock(app_id, owner=lock_token).release(ptypes)
        logger.warning("run_pipeline: %s", e)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def restart_app(app_id: str, ptype: str):
    from api.models.app import App

    try:
        app = App.objects.get(id=app_id)
        app.restart(type=ptype)
    except App.DoesNotExist as e:
        logger.warning("restart_app: %s", e)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def delete_pod(app_id: str, pod_name: str):
    from api.models.app import App

    try:
        app = App.objects.get(id=app_id)
        app.delete_pod(pod_name=pod_name)
    except App.DoesNotExist as e:
        logger.warning("delete_pod: %s", e)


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

    try:
        app = App.objects.get(id=app_id)
        user = User.objects.get(pk=user_id)
        volume = Volume.objects.get(pk=volume_id, app=app)
        app.mount(user, volume, path)
    except (App.DoesNotExist, User.DoesNotExist, Volume.DoesNotExist) as e:
        logger.warning("mount_app: %s", e)


@shared_task(
    autoretry_for=(ServiceUnavailable, ),
    retry_backoff=2,
    retry_jitter=True,
    retry_backoff_max=60,
    retry_kwargs={'max_retries': 3}
)
def dispatch_alert_message(username: str, message: dict):
    try:
        clients.PassportAPI().send_message(username, message)
    except requests.exceptions.RequestException as e:
        if isinstance(e, requests.exceptions.HTTPError) and (
                e.response.status_code != 429 and e.response.status_code < 500):
            raise
        raise ServiceUnavailable(str(e)) from e
