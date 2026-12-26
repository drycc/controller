import uuid
import time
import string
import random
from datetime import timedelta
from functools import partial
from django.db import models, transaction
from django.utils import timezone
from django.contrib.auth.models import AbstractUser
from django.utils.translation import gettext_lazy as _


from api.utils import get_httpclient, get_scheduler
from api.validators import validate_json
from scheduler import KubeHTTPException


def handle_k8s_upsert_error(error):
    if not isinstance(error, KubeHTTPException) or error.response.status_code != 404:
        raise error


token_manager_oauth_schema = {
    "$schema": "http://json-schema.org/schema#",
    "type": "object",
    "properties": {
        "access_token": {"type": "string"},
        "expires_in": {"type": "integer"},
        "token_type": {"type": "string"},
        "scope": {"type": "string"},
        "refresh_token": {"type": "string"},
    },
    "required": [
        "access_token", "expires_in", "token_type", "scope", "refresh_token"
    ],
}
PTYPE_WEB = "web"
PTYPE_RUN = "run"
DEFAULT_HTTP_PORT = 80
DEFAULT_HTTPS_PORT = 443
PTYPE_MIN_LENGTH = 3
PTYPE_MAX_LENGTH = 63


class K8sReconcileMixin:
    """Reconcile persisted model state to owned Kubernetes resources."""

    def reconcile_to_k8s(self) -> None:
        raise NotImplementedError()


class AuditedModel(models.Model):
    """Add created and updated fields to a model."""

    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        """Mark :class:`AuditedModel` as abstract."""
        abstract = True

    def app_log(self, app_id, msg):
        with get_httpclient() as session:
            session.post(
                "",
                json={
                    "timestamp": int(time.time()),
                    "log": msg,
                    "kubernetes": {
                        "namespace": app_id,
                        "container_name": "drycc-controller",
                    }
                }
            )

    @property
    def scheduler(self):
        from api.models.workspace import Workspace
        from api.models.app import App
        labels = {}
        if hasattr(self, 'app') or isinstance(self, App):
            app = getattr(self, 'app', self)
            labels["drycc.dev/app"] = app.id
            labels["drycc.dev/workspace"] = app.workspace.id
        elif hasattr(self, 'workspace') or isinstance(self, Workspace):
            workspace = getattr(self, 'workspace', self)
            labels["drycc.dev/workspace"] = workspace.id
        return get_scheduler(metadata={"labels": labels, "annotations": dict(labels)})


class UuidAuditedModel(AuditedModel):
    """Add a UUID primary key to an :class:`AuditedModel`."""

    uuid = models.UUIDField('UUID',
                            default=uuid.uuid4,
                            primary_key=True,
                            editable=False,
                            auto_created=True,
                            unique=True)

    class Meta:
        """Mark :class:`UuidAuditedModel` as abstract."""
        abstract = True


class User(AbstractUser):
    id = models.BigIntegerField(_('id'), primary_key=True)
    email = models.EmailField(_('email address'), unique=True)


class Token(UuidAuditedModel):
    key = models.CharField(_("Key"), max_length=128, unique=True)
    owner = models.ForeignKey(User, on_delete=models.PROTECT)
    alias = models.CharField(_("Alias"), max_length=32, blank=True, default="")
    oauth = models.JSONField(
        validators=[partial(validate_json, schema=token_manager_oauth_schema)])

    @property
    def fuzzy_key(self):
        return f'{self.key[:14]}...{self.key[-14:]}'

    def save(self, *args, **kwargs):
        if not self.key:
            self.key = self.generate_key()
        return super().save(*args, **kwargs)

    def expires(self):
        if self.updated + timedelta(seconds=self.oauth['expires_in']) < timezone.now():
            return True
        return False

    @classmethod
    def generate_key(cls):
        return ''.join(
            [i if random.randint(0, 9) % 2 == 0 else i.upper() for i in uuid.uuid4().hex]
        ) + ''.join(random.choices(string.ascii_letters, k=96))

    def refresh_token(self):
        from api.apps_extra.social_core.backends import DryccOIDC
        with transaction.atomic(using='default'):
            token = Token.objects.using('default').select_for_update().get(pk=self.pk)
            self.oauth = token.oauth
            self.updated = token.updated
            if not token.expires():
                return
            drycc_open_connect = DryccOIDC()
            token.oauth = drycc_open_connect.refresh_token(token.oauth['refresh_token'])
            token.save(update_fields=['oauth', 'updated'])
            self.oauth = token.oauth
            self.updated = token.updated
