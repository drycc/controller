import copy
import logging
from django.conf import settings
from django.db import models
from django.db import transaction
from django.contrib.auth import get_user_model
from api.utils import log_app_message
from api.exceptions import AlreadyExists
from api.exceptions import ServiceUnavailable
from scheduler import KubeException, KubeHTTPException
from .base import UuidAuditedModel, handle_k8s_upsert_error


User = get_user_model()
logger = logging.getLogger(__name__)


def default_issuer():
    return {
        "email": "anonymous@cert-manager.io",
        "server": "https://acme-v02.api.letsencrypt.org/directory",
        "key_id": "",
        "key_secret": "",
    }


class TLS(UuidAuditedModel):
    app = models.ForeignKey('App', on_delete=models.CASCADE)
    issuer = models.JSONField(default=default_issuer)
    https_enforced = models.BooleanField(null=True)
    certs_auto_enabled = models.BooleanField(null=True)

    def log(self, message, level=logging.INFO):
        """Logs a message in the context of this application.

        This prefixes log messages with an application "tag" that the customized
        drycc-logspout will be on the lookout for.  When it's seen, the message-- usually
        an application event of some sort like releasing or scaling, will be considered
        as "belonging" to the application instead of the controller and will be handled
        accordingly.
        """
        log_app_message(logger, self.app.id, message, level)

    @property
    def events(self):
        def to_result(name, kind, condition):
            return {
                "name": name,
                "kind": kind,
                "time": condition["lastTransitionTime"],
                "type": condition["type"],
                "status": condition["status"],
                "message": condition["message"],
            }

        results = []
        name = namespace = self.app.id
        response = self.scheduler.issuer.get(namespace, name, ignore_exception=True)
        if response.status_code == 200:
            for condition in response.json()["status"]["conditions"]:
                results.append(to_result(name, "Issuer", condition))
        name = f"{self.app.id}-auto-tls"
        response = self.scheduler.certificate.get(namespace, name, ignore_exception=True)
        if response.status_code == 200:
            for condition in response.json()["status"]["conditions"]:
                results.append(to_result(name, "Certificate", condition))
        response = self.scheduler.certificaterequest.get(namespace, ignore_exception=True)
        if response.status_code == 200:
            for item in response.json()["items"]:
                for condition in item["status"]["conditions"]:
                    results.append(to_result(
                        item["metadata"]["name"], "CertificateRequest", condition))
        return results

    def refresh_issuer_to_k8s(self):
        name = namespace = self.app.id
        if settings.DRYCC_CERTIFICATE_ISSUER == 'external':
            # Operator-provided certificates are attached by Domain.certificate;
            # no cert-manager Issuer is created in external mode.
            return
        try:
            if settings.DRYCC_CERTIFICATE_ISSUER == 'selfSigned':
                # Private/IP-based domains cannot satisfy a public ACME
                # challenge, so the per-app Issuer is self-signed.
                data = {'selfSigned': {}}
            else:
                if self.issuer["key_id"] and self.issuer["key_secret"]:
                    self._refresh_secret_to_k8s()
                data = copy.deepcopy(self.issuer)
                data["parent_refs"] = [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": gateway.name,
                    }
                    for gateway in self.app.networking_gateways
                ]
            try:
                version = self.scheduler.issuer.get(
                    namespace, name, ignore_exception=False).json()["metadata"]["resourceVersion"]
                data.update({"version": version})
                self.scheduler.issuer.put(namespace, name, **data)
            except KubeException as e:
                handle_k8s_upsert_error(e)
                self.scheduler.issuer.create(namespace, name, **data)
        except KubeException as e:
            raise ServiceUnavailable('Kubernetes issuer could not be created') from e

    def refresh_certificate_to_k8s(self):
        if settings.DRYCC_CERTIFICATE_ISSUER == 'external':
            # No automatic certificate is created in external mode; the
            # operator attaches an existing Secret per domain instead.
            return
        namespace, name = self.app.id, f"{self.app.id}-auto-tls"
        if self.certs_auto_enabled:
            hosts = [domain.domain for domain in self.app.networking_domains]
            if len(hosts) > 0:
                response = self.scheduler.certificate.get(namespace, name)
                if response.status_code == 200:
                    data = response.json()
                    version = data["metadata"]["resourceVersion"]
                    self.scheduler.certificate.put(
                        namespace, name, hosts=hosts, version=version)
                elif response.status_code == 404:
                    self.log(
                        "certificate {} does not exist".format(namespace), level=logging.INFO)
                    self.scheduler.certificate.create(namespace, name, hosts=hosts)
                else:
                    raise KubeHTTPException(
                        response, 'get Certificate "{}" in Namespace "{}"', name, namespace)
            else:
                self.log("skip creating certificate, no domain name set", logging.WARNING)
        else:
            self.scheduler.certificate.delete(namespace, name, ignore_exception=True)

    @transaction.atomic
    def save(self, *args, refresh=True, **kwargs):
        self._refresh_networking = refresh
        self._check_previous_tls_settings()
        super(TLS, self).save(*args, **kwargs)

    def __str__(self):
        return "{}-{}".format(self.app.id, str(self.uuid)[:7])

    def _check_previous_tls_settings(self):
        """
        Only one value can be set at a time
        If the other value is None, using the previous setting.
        """
        try:
            previous_tls_settings = self.app.tls_set.latest()
            if self.https_enforced is not None:
                if previous_tls_settings.https_enforced == self.https_enforced:
                    raise AlreadyExists(
                        "{} changed nothing".format(self.app.workspace.id))
                self.certs_auto_enabled = previous_tls_settings.certs_auto_enabled
            elif self.certs_auto_enabled is not None:
                if previous_tls_settings.certs_auto_enabled == self.certs_auto_enabled:
                    raise AlreadyExists(
                        "{} changed nothing".format(self.app.workspace.id))
                self.https_enforced = previous_tls_settings.https_enforced
            self._previous_tls_settings = previous_tls_settings
            previous_tls_settings.delete()
        except TLS.DoesNotExist:
            pass

    def _refresh_secret_to_k8s(self):
        secret_name = f"{self.app.id}-acme-external-account-binding-secret"
        try:
            try:
                data = self.scheduler.secret.get(self.app.id, secret_name).json()
                self.scheduler.secret.patch(self.app.id, secret_name, data={
                    "secret": self.issuer["key_secret"],
                    "version": data["metadata"]["resourceVersion"],
                })
            except KubeException as e:
                handle_k8s_upsert_error(e)
                self.scheduler.secret.create(self.app.id, secret_name, data={
                    "secret": self.issuer["key_secret"],
                })
        except KubeException as e:
            raise ServiceUnavailable('Kubernetes secret could not be created') from e

    class Meta:
        get_latest_by = 'created'
        unique_together = (('app', 'uuid'))
        ordering = ['-created']
