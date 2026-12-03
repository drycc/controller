import logging
import random
import uuid
from datetime import timedelta

from asgiref.sync import async_to_sync
from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from api import monitor
from api.models.app import App
from api.usage import build_usage_event, enqueue_usage

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Enroll the previous complete hour of Volume metrics in the outbox."""

    def _upload_volume_usage(self, start_time, app_map, timestamp):
        stop = timestamp - (timestamp % 3600)
        start = stop - 3600
        batch = []
        for item in async_to_sync(monitor.query_volume_usage)(app_map.keys(), start, stop):
            metric = item["metric"]
            _, value = item["value"]
            batch.append(build_usage_event(
                app_id=app_map[metric['namespace']].uuid,
                workspace=app_map[metric['namespace']].workspace_id,
                type='volume',
                unit='bytes',
                name=metric['storageclass'],
                usage=value,
                kwargs={'persistentvolumeclaim': metric['persistentvolumeclaim']},
                timestamp=start,
            ))
            if len(batch) >= 1000:
                logger.info(f"bulk enrolled: {len(batch)}")
                enqueue_usage(
                    batch,
                    available_at=start_time + timedelta(
                        seconds=random.randint(1, 3600)),
                )
                batch = []
        if batch:
            logger.info(f"bulk enrolled: {len(batch)}")
            enqueue_usage(
                batch,
                available_at=start_time + timedelta(seconds=random.randint(1, 3600)),
            )

    def handle(self, *args, **options):
        manager_url = settings.WORKFLOW_MANAGER_URL
        if not manager_url or not manager_url.strip():
            return

        now = timezone.now()
        start_time, timestamp, task_id = now, int(now.timestamp()), uuid.uuid4().hex
        logger.info(f"pushing {task_id} volumes to workflow_manager when {now}")
        app_map = {}
        for app in App.objects.all():
            app_map[app.id] = app
            if len(app_map) % 1000 == 0:
                self._upload_volume_usage(start_time, app_map, timestamp)
                app_map = {}
        if app_map:
            self._upload_volume_usage(start_time, app_map, timestamp)
        logger.info(f"pushed {task_id} volumes to workflow_manager when {timezone.now()}")
        self.stdout.write("done")
