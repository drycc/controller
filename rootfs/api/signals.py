# -*- coding: utf-8 -*-

"""Model signal handlers for lifecycle logging, hooks, and Usage enrollment."""
import hashlib
import hmac
import logging
import time
import urllib.parse
import uuid
from functools import partial

import requests
from django.conf import settings
from django.db import transaction
from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver
from django.contrib.auth import get_user_model
from api.utils import get_httpclient
from api.usage import enqueue_usage
from api.models.app import App
from api.models.service import Service
from api.models.gateway import Gateway
from api.models.appsettings import AppSettings
from api.models.build import Build
from api.models.certificate import Certificate
from api.models.config import Config
from api.models.domain import Domain
from api.models.release import Release
from api.models.tls import TLS
from api.models.volume import Volume
from api.models.workspace import WorkspaceInvitation


User = get_user_model()
logger = logging.getLogger(__name__)


def _refresh_networking_on_commit(
        app, compensate=None, reconcile=False, **changes):
    app_pk = app.pk

    def refresh():
        current_app = App.objects.select_related('workspace').filter(pk=app_pk).first()
        if current_app is None:
            return
        try:
            current_app.refresh_networking(**changes)
        except Exception:
            if compensate is not None:
                try:
                    compensate()
                except Exception:
                    logger.exception(
                        'Networking compensation failed for app %s', app_pk)
            if reconcile:
                logger.exception(
                    'Networking refresh failed for app %s; load_db_state_to_k8s will reconcile it',
                    app_pk)
            raise

    transaction.on_commit(refresh)


def _log_instance_created(**kwargs):
    if kwargs.get('created'):
        instance = kwargs['instance']
        message = '{} {} created'.format(instance.__class__.__name__.lower(), instance)
        if hasattr(instance, 'log'):
            instance.log(message)
        elif hasattr(instance, 'app'):
            instance.app.log(message)
        else:
            logger.info(message)


def _log_instance_added(**kwargs):
    if kwargs.get('created'):
        instance = kwargs['instance']
        message = '{} {} added'.format(instance.__class__.__name__.lower(), instance)
        if hasattr(instance, 'log'):
            instance.log(message)
        elif hasattr(instance, 'app'):
            instance.app.log(message)
        else:
            logger.info(message)


def _log_instance_updated(**kwargs):
    instance = kwargs['instance']
    message = '{} {} updated'.format(instance.__class__.__name__.lower(), instance)
    if hasattr(instance, 'log'):
        instance.log(message)
    elif hasattr(instance, 'app'):
        instance.app.log(message)
    else:
        logger.info(message)


def _log_instance_removed(**kwargs):
    instance = kwargs['instance']
    message = '{} {} removed'.format(instance.__class__.__name__.lower(), instance)
    if hasattr(instance, 'log'):
        instance.log(message)
    elif hasattr(instance, 'app'):
        instance.app.log(message)
    else:
        logger.info(message)


# special case: log the release summary and send release info to each deploy hook
def _hook_release_created(**kwargs):
    if kwargs.get('created'):
        release = kwargs['instance']
        # append release lifecycle logs to the app
        release.log(release.summary)

        for deploy_hook in settings.DRYCC_DEPLOY_HOOK_URLS:
            url = deploy_hook
            params = {
                'app': release.app,
                'release': release.version_name,
                'release_summary': release.summary,
                'sha': '',
                'user': release.app.workspace.id,
            }
            if release.build is not None:
                params['sha'] = release.build.sha

            # order of the query arguments is important when computing the HMAC auth secret
            params = sorted(params.items())
            url += '?{}'.format(urllib.parse.urlencode(params))

            headers = {}
            if settings.DRYCC_DEPLOY_HOOK_SECRET_KEY is not None:
                headers['Authorization'] = hmac.new(
                    settings.DRYCC_DEPLOY_HOOK_SECRET_KEY.encode('utf-8'),
                    url.encode('utf-8'),
                    hashlib.sha1
                ).hexdigest()

            try:
                with get_httpclient() as session:
                    session.post(url, headers=headers)
                # just notify with the base URL, disregard the added URL query
                release.log('Sent deploy hook to {}'.format(deploy_hook))
            except requests.RequestException as e:
                release.log('An error occurred while sending the deploy hook to {}: {}'.format(
                    deploy_hook, e), logging.ERROR)


# Log significant app-related events
post_save.connect(_hook_release_created, sender=Release, dispatch_uid='api.models.log')

post_save.connect(_log_instance_created, sender=Build, dispatch_uid='api.models.log')
post_save.connect(_log_instance_added, sender=Certificate, dispatch_uid='api.models.log')
post_save.connect(_log_instance_added, sender=Domain, dispatch_uid='api.models.log')

post_save.connect(_log_instance_updated, sender=AppSettings, dispatch_uid='api.models.log')
post_save.connect(_log_instance_updated, sender=Config, dispatch_uid='api.models.log')

post_delete.connect(_log_instance_removed, sender=Certificate, dispatch_uid='api.models.log')
post_delete.connect(_log_instance_removed, sender=Domain, dispatch_uid='api.models.log')
post_delete.connect(_log_instance_removed, sender=TLS, dispatch_uid='api.models.log')
post_delete.connect(_log_instance_removed, sender=Volume, dispatch_uid='api.models.log')


@receiver(post_save, sender=App)
def app_changed_handle(sender, instance: App, created=False, update_fields=None, **kwargs):
    # measure limits to workflow manager
    from api.clients import ManagerAPI
    if ManagerAPI().enabled and (
            update_fields is not None and "structure" in update_fields):
        enqueue_usage(instance.to_usage(
            time.time(), event_key=uuid.uuid4().hex))


@receiver(post_save, sender=TLS)
def tls_changed_handle(sender, instance: TLS, created=False, update_fields=None, **kwargs):
    if not getattr(instance, '_refresh_networking', True):
        return
    issuer = created or bool(update_fields and "issuer" in update_fields)
    https_enforced = created or bool(update_fields and "https_enforced" in update_fields)
    certificates = created or bool(update_fields and "certs_auto_enabled" in update_fields)
    if issuer or https_enforced or certificates:
        previous = getattr(instance, '_previous_tls_settings', None)
        compensate = None
        if previous is not None:
            values = {
                'issuer': previous.issuer,
                'https_enforced': previous.https_enforced,
                'certs_auto_enabled': previous.certs_auto_enabled,
            }
            compensate = partial(TLS.objects.filter(pk=instance.pk).update, **values)
        _refresh_networking_on_commit(
            instance.app,
            compensate=compensate,
            issuer=issuer,
            certificate=certificates,
            gateways=certificates,
            routes=https_enforced or certificates,
        )


@receiver(post_save, sender=User)
def user_changed_handle(sender, instance: User, created=False, update_fields=None, **kwargs):
    if created or (update_fields is not None and "email" in update_fields):
        for invitation in WorkspaceInvitation.objects.filter(email=instance.email, accepted=True):
            invitation.accept()


@receiver(post_save, sender=Gateway)
def gateway_changed_handle(
        sender, instance: Gateway, created=False, update_fields=None, **kwargs):
    if created or (not created and update_fields is None):  # create or full update
        _refresh_networking_on_commit(instance.app, certificate=True, routes=True)


@receiver(post_delete, sender=Gateway)
def gateway_deleted_handle(sender, instance: Gateway, **kwargs):
    if isinstance(kwargs.get('origin'), App):
        return
    _refresh_networking_on_commit(instance.app, reconcile=True, issuer=True, routes=True)


@receiver(signal=[post_save, post_delete], sender=Service)
def service_changed_handle(
        sender, instance: Service, created=False, update_fields=None, **kwargs):
    if kwargs['signal'] == post_delete:
        if isinstance(kwargs.get('origin'), App):
            return
        _refresh_networking_on_commit(instance.app, routes=True, prune_routes=True)


@receiver(signal=[post_save, post_delete], sender=Domain)
def domain_changed_handle(
        sender, instance: Domain, created=False, update_fields=None, **kwargs):
    deleted = kwargs['signal'] == post_delete
    if deleted and isinstance(kwargs.get('origin'), App):
        return
    compensate = None
    if created:
        compensate = partial(Domain.objects.filter(pk=instance.pk).delete)

    _refresh_networking_on_commit(
        instance.app,
        compensate=compensate,
        reconcile=deleted,
        certificate=True,
        gateways=True,
        routes=True,
    )


@receiver(post_save, sender=Config)
def config_changed_handle(sender, instance: Config, created=False, update_fields=None, **kwargs):
    # measure limits to workflow manager
    from api.clients import ManagerAPI
    if ManagerAPI().enabled and (
            created or (update_fields is not None and "limits" in update_fields)):
        enqueue_usage(instance.app.to_usage(
            time.time(), event_key=uuid.uuid4().hex))
