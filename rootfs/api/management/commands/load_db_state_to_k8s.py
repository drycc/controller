import logging
from django.core.management.base import BaseCommand, CommandError
from django.shortcuts import get_object_or_404

from api.models.key import Key
from api.models.app import App
from api.models.domain import Domain
from api.models.certificate import Certificate
from api.models.service import Service
from api.models.volume import Volume
from api.models.gateway import Route, Gateway
from api.exceptions import DryccException, AlreadyExists, ServiceUnavailable


logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Management command for publishing Drycc platform state from the database
    to k8s.
    """

    @staticmethod
    def _save_app(app):
        updated = app.updated
        app.save()
        if app.updated != updated:
            App.objects.filter(pk=app.pk).update(updated=updated)
            app.updated = updated

    def _deploy(self, app):
        try:
            app.state_to_k8s()
        except AlreadyExists as error:
            logger.debug(error)
            print('WARNING: {} has a deployment in progress. '
                  'Skipping deployment...'.format(app))
        except DryccException as error:
            self.failed = True
            logger.exception(error)
            print('ERROR: There was a problem deploying {} '
                  'due to {}'.format(app, str(error)))

    def _sync_autoscale(self, app):
        try:
            app.sync_autoscale()
        except (DryccException, ServiceUnavailable) as error:
            self.failed = True
            logger.exception(error)
            print('ERROR: There was a problem syncing autoscale for {} '
                  'due to {}'.format(app, str(error)))

    def handle(self, *args, **options):
        """Publishes Drycc platform state from the database to kubernetes."""
        print("Publishing DB state to kubernetes...")
        self.failed = False

        self.save_apps()

        # certificates have to be attached to domains to create k8s secrets
        for cert in Certificate.objects.filter(app__archived=False):
            for domain in cert.domains:
                domain = get_object_or_404(Domain, domain=domain)
                cert.attach_in_kubernetes(domain)

        # deploy apps
        print("Deploying available applications.")
        for app in App.objects.filter(archived=False):
            self._deploy(app)
            self._sync_autoscale(app)
        print("Done Publishing DB state to kubernetes.")
        if self.failed:
            raise CommandError('Publishing DB state completed with errors')

    def save_apps(self):
        """Saves important Django data models to the database."""
        for app in App.objects.filter(archived=False):
            try:
                self._save_app(app)
                app.config_set.latest().save()
                tls = app.tls_set.latest()
                tls.refresh_issuer_to_k8s()
                tls.refresh_certificate_to_k8s()
            except DryccException as error:
                print('ERROR: Problem saving to model {} for {}'
                      'due to {}'.format(str(App.__name__), str(app), str(error)))
        for model in (Volume, Route, Gateway, Key, Domain, Certificate, Service):
            queryset = model.objects.all()
            if hasattr(model, 'app'):
                queryset = queryset.filter(app__archived=False)
            for obj in queryset:
                try:
                    obj.save()
                except DryccException as error:
                    print('ERROR: Problem saving to model {} for {}'
                          'due to {}'.format(str(model.__name__), str(obj), str(error)))
