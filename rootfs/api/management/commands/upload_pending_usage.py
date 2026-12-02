from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from api.models.usage import UsageOutbox
from api.usage import deliver_pending_usage


class Command(BaseCommand):
    """Recover pending Usage and purge expired delivered rows.

    ``--retry-failed`` is for explicit operator recovery. Automated CronJobs
    must not use it because permanently rejected events require intervention.
    """

    help = (
        'Deliver due Usage events and purge expired delivered rows. '
        'Automated CronJobs must not use --retry-failed.'
    )

    def add_arguments(self, parser):
        parser.add_argument(
            '--retry-failed', action='store_true',
            help=(
                'Reset failed events to pending for immediate delivery. '
                'Automated CronJobs must not use this option.'
            ),
        )

    def handle(self, *args, **options):
        if options['retry_failed']:
            UsageOutbox.objects.filter(status='failed').update(
                status='pending', available_at=timezone.now(), delivered_at=None)

        while UsageOutbox.objects.filter(
                status='pending', available_at__lte=timezone.now()).exists():
            deliver_pending_usage(limit=1000)

        retention_cutoff = timezone.now() - timedelta(
            seconds=settings.DRYCC_USAGE_OUTBOX_RETENTION_SECONDS)
        UsageOutbox.objects.filter(
            status='delivered', delivered_at__lt=retention_cutoff).delete()
