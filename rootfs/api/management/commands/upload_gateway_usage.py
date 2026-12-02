import logging
import random
import uuid
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from api.models.gateway import Gateway
from api.usage import enqueue_usage

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Enroll hourly Gateway Usage in the durable outbox."""

    def handle(self, *args, **options):
        manager_url = settings.WORKFLOW_MANAGER_URL
        if not manager_url or not manager_url.strip():
            return

        now = timezone.now()
        start_time, timestamp, task_id = now, int(now.timestamp()), uuid.uuid4().hex
        timestamp -= timestamp % 3600
        logger.info(f"pushing {task_id} gateways to workflow_manager when {now}")
        batch = []
        for gateway in Gateway.objects.all():
            for event in gateway.to_usage(timestamp):
                batch.append(event)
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
        logger.info(f"pushed {task_id} gateways to workflow_manager when {timezone.now()}")
        self.stdout.write("done")
