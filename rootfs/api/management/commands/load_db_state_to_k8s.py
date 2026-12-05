import logging

from django.core.management.base import BaseCommand, CommandError

from api.models.app import App


logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Publish Drycc platform state from the primary database to Kubernetes."""

    def handle(self, *args, **options):
        """Publish each active App through its explicit reconciliation contract."""
        print("Publishing DB state to kubernetes...")
        failed = False
        for app in App.objects.using('default').filter(archived=False):
            try:
                app.reconcile_to_k8s()
            except Exception as error:
                failed = True
                logger.exception('App reconciliation failed for %s', app.id)
                print('ERROR: There was a problem reconciling {} due to {}'.format(
                    app, error))
        print("Done Publishing DB state to kubernetes.")
        if failed:
            raise CommandError('Publishing DB state completed with errors')
