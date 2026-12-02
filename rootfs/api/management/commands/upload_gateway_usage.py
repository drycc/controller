import uuid
import logging
import random
from datetime import timedelta
from django.utils import timezone
from django.core.management.base import BaseCommand
from api.models.gateway import Gateway
from api.tasks import send_usage
from api.clients import ManagerAPI

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Management command for push data to manager"""

    def handle(self, *args, **options):
        if ManagerAPI().enabled:
            now = timezone.now()
            start_time, timestamp, task_id = now, int(now.timestamp()), uuid.uuid4().hex
            timestamp -= timestamp % 3600
            logger.info(f"pushing {task_id} gateways to workflow_manager when {now}")
            gateway_list = []
            for gateway in Gateway.objects.all():
                gateway_list.extend(gateway.to_usage(timestamp))
                if len(gateway_list) % 1000 == 0:
                    logger.info(f"bulk sent: {len(gateway_list)}")
                    send_usage.apply_async(
                        args=(gateway_list,),
                        eta=start_time + timedelta(seconds=random.randint(1, 3600))
                    )
                    gateway_list = []
            if len(gateway_list) > 0:
                logger.info(f"bulk sent: {len(gateway_list)}")
                send_usage.apply_async(
                    args=(gateway_list,),
                    eta=start_time + timedelta(seconds=random.randint(1, 3600))
                )
            logger.info(f"pushed {task_id} gateways to workflow_manager when {timezone.now()}")
            self.stdout.write("done")
