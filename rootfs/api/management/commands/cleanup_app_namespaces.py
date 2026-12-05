import logging

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from api.models.app import App
from api.utils import get_scheduler

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Delete Controller-created App Namespaces whose App no longer exists."""

    @staticmethod
    def _app_exists(app_id):
        return App.objects.using('default').filter(id=app_id).exists()

    def handle(self, *args, **options):
        scanned, deleted, skipped, failed = self.cleanup()
        self.stdout.write(
            'app namespace cleanup: scanned={} deleted={} skipped={} failed={}'.format(
                scanned, deleted, skipped, failed))
        if failed:
            raise CommandError('App Namespace cleanup completed with errors')

    def cleanup(self):
        scanned = deleted = skipped = failed = 0
        try:
            scheduler = get_scheduler()
            response = scheduler.ns.get(labels={
                'heritage': 'drycc', App.APP_LABEL: None,
            })
            items = response.json()['items']
        except Exception:
            logger.exception('Could not list App Namespaces for cleanup')
            return 0, 0, 0, 1

        for item in items:
            scanned += 1
            name = item.get('metadata', {}).get('name')
            if not name:
                logger.error('App Namespace cleanup candidate has no metadata.name')
                failed += 1
                continue
            try:
                with transaction.atomic():
                    lock = App.creation_lock(name)
                    if not lock.acquire(blocking=False):
                        logger.info(
                            'Namespace cleanup skipped for %s: creation lock is held', name)
                        skipped += 1
                        continue
                    manifest = scheduler.ns.get(name).json()
                    if not App.is_controller_app_namespace(manifest):
                        logger.warning(
                            'Namespace cleanup skipped for %s: identity metadata mismatch', name)
                        skipped += 1
                        continue
                    if self._app_exists(name):
                        skipped += 1
                        continue
                    scheduler.ns.delete(name)
                    deleted += 1
            except Exception:
                logger.exception('Namespace cleanup failed for %s', name)
                failed += 1
        return scanned, deleted, skipped, failed
