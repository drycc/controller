import logging
import copy
import json
import math
import time
import uuid
import hashlib
from functools import partial
from django.db import models, transaction
from django.conf import settings
from django.template import Template, Context
from django.contrib.auth import get_user_model
from api.clients import ManagerAPI
from api.utils import log_app_message
from api.validators import validate_label
from api.exceptions import DryccException, ServiceUnavailable
from api.usage import build_usage_event, enqueue_usage
from scheduler import KubeException
from .base import K8sReconcileMixin, UuidAuditedModel, handle_k8s_upsert_error

User = get_user_model()
logger = logging.getLogger(__name__)


def unit_to_bytes(size):
    """
    size: str
    where unit in K, M, G, T convert to B
    """
    if size[-2:-1].isalpha() and size[-1].isalpha():
        size = size[:-1]
    if size[-1].isalpha():
        size = size.upper()
    _ = float(size[:-1])
    if size[-1] == 'K':
        _ *= math.pow(1024, 1)
    elif size[-1] == 'M':
        _ *= math.pow(1024, 2)
    elif size[-1] == 'G':
        _ *= math.pow(1024, 3)
    elif size[-1] == 'G':
        _ *= math.pow(1024, 3)
    elif size[-1] == 'T':
        _ *= math.pow(1024, 4)
    elif size[-1] == 'P':
        _ *= math.pow(1024, 5)
    return round(_)


class Volume(K8sReconcileMixin, UuidAuditedModel):
    TYPE_CHOICES = (
        ("csi", "container storage interface"),
        ("nfs", "network file system"),
        ("oss", "object storage service file"),
    )
    app = models.ForeignKey('App', on_delete=models.CASCADE)
    name = models.CharField(max_length=63, validators=[validate_label])
    size = models.CharField(default='0G', max_length=128)
    path = models.JSONField(default=dict)
    type = models.CharField(default=TYPE_CHOICES[0][0], choices=TYPE_CHOICES)
    parameters = models.JSONField(default=dict)

    @property
    def pv_name(self):
        md5 = hashlib.md5()
        md5.update(f"{self.app.id}-{self.type}-{self.name}".encode("utf-8"))
        hexdigest = md5.hexdigest()
        return "pvc-{}".format("-".join([
            hexdigest[:8],
            hexdigest[8:12],
            hexdigest[12:16],
            hexdigest[16:20],
            hexdigest[20:]
        ]))

    @property
    def oss_secret_name(self):
        """Name of the Secret holding the OSS volume credentials (matches the PV's secretRef)."""
        return "{}-oss-creds".format(self.name)

    @transaction.atomic
    def save(self, *args, **kwargs):
        self.check_path()
        created = self._state.adding
        previous_size = None
        if not created:
            previous_size = Volume.objects.filter(pk=self.pk).values_list(
                'size', flat=True).first()
        result = super(Volume, self).save(*args, **kwargs)
        transaction.on_commit(partial(
            self._provision_after_commit, self.pk, previous_size, created))
        return result

    @transaction.atomic
    def delete(self, *args, **kwargs):
        # Deatch volume, updates k8s
        self.delete_from_k8s()
        # Delete from DB
        return super(Volume, self).delete(*args, **kwargs)

    def expand(self, size):
        if self.type != "csi":
            raise DryccException(f'{self.type} volume is not support expand.')
        if unit_to_bytes(size) < unit_to_bytes(self.size):
            raise DryccException('Shrink volume is not supported.')
        self.size = size
        self.save()

    def log(self, message, level=logging.INFO):
        """Logs a message in the context of this service.

        This prefixes log messages with an application "tag" that the customized
        drycc-logspout will be on the lookout for.  When it's seen, the message-- usually
        an application event of some sort like releasing or scaling, will be considered
        as "belonging" to the application instead of the controller and will be handled
        accordingly.
        """
        log_app_message(logger, self.app.id, message, level)

    def _emit_create_usage(self):
        if ManagerAPI().enabled:
            enqueue_usage(self.to_usage(time.time(), event_key=uuid.uuid4().hex))

    def to_usage(self, timestamp: float, event_key: str | None = None):
        return [build_usage_event(
            app_id=str(self.app_id),
            workspace=self.app.workspace_id,
            name=self.type,
            type="volume",
            unit="bytes",
            usage=unit_to_bytes(self.size),
            kwargs={
                "name": self.name,
            },
            timestamp=timestamp,
            event_key=event_key,
        )]

    def __str__(self):
        return self.name

    def check_path(self, path=None):
        other_volumes = self.app.volume_set.exclude(name=self.name)
        type_paths = {}  # {'type1':[path1,path2], tyep2:[path3,path4]}
        for _ in other_volumes:
            for k, v in _.path.items():
                if k not in type_paths:
                    type_paths[k] = [v]
                else:
                    type_paths[k].append(v)
        items = path.items() if path else self.path.items()
        repeat_path = [v for k, v in items if v in type_paths.get(k, [])]
        if repeat_path:
            msg = "path {} is used by another volume".format(','.join(repeat_path))
            self.log(msg, logging.ERROR)
            raise DryccException(msg)

    @staticmethod
    def _provision_after_commit(volume_pk, previous_size, created):
        volume = Volume.objects.filter(pk=volume_pk).first()
        if volume is None:
            return
        try:
            volume.reconcile_to_k8s()
        except Exception:
            try:
                if created:
                    Volume.objects.filter(pk=volume_pk).delete()
                else:
                    Volume.objects.filter(pk=volume_pk).update(size=previous_size)
            except Exception:
                logger.exception('Volume compensation failed for %s', volume_pk)
            raise
        if created:
            try:
                volume._emit_create_usage()
            except Exception:
                logger.exception('Usage enrollment failed for Volume %s', volume_pk)

    def reconcile_to_k8s(self) -> None:
        if self.type in settings.DRYCC_VOLUME_TEMPLATE:
            self._save_pv()
        self._save_pvc()

    def delete_from_k8s(self):
        if self.type in settings.DRYCC_VOLUME_TEMPLATE:
            self._delete_pv()
            if self.type == 'oss':
                self._delete_oss_secret()
        self._delete_pvc()

    @staticmethod
    def _format_size(size):
        """ Format volume limit value """
        if size[-2:-1].isalpha() and size[-1].isalpha():
            size = size[:-1]

        if size[-1].isalpha():
            size = size.upper() + "i"
        return size

    def _save_pv(self):
        kwds = copy.deepcopy(self.parameters.get(self.type, {}))
        kwds.update({
            "type": self.type,
            "volume_claim_name": self.name,
            "namespace": self.app.id,
            "secret_name": self.oss_secret_name,
        })
        if self.type == 'oss':
            self._save_oss_secret()
        json_str = Template(settings.DRYCC_VOLUME_TEMPLATE).render(Context(kwds)).strip()
        if not json_str:
            return
        kwargs = json.loads(json_str)
        try:
            try:
                self.scheduler.pv.get(self.pv_name)
                msg = "Volume {} already exists".format(self.pv_name)
                self.log(msg, logging.INFO)
                if "csi" in kwargs["spec"]:
                    del kwargs["spec"]["csi"]  # Fix: 422 unprocessable Entity
                self.scheduler.pv.patch(self.pv_name, **kwargs)
            except KubeException as e:
                handle_k8s_upsert_error(e)
                self.scheduler.pv.create(self.pv_name, **kwargs)
        except KubeException as e:
            msg = 'There was a problem creating the volume ' \
                  '{} for {}'.format(self.pv_name, self.app_id)
            raise ServiceUnavailable(msg) from e

    def _save_oss_secret(self):
        """Write OSS credentials into a Secret referenced by the PV via
        nodeStageSecretRef/nodePublishSecretRef."""
        params = self.parameters.get(self.type, {})
        data = {
            'accessKeyID': params['access_key'],
            'secretAccessKey': params['secret_key'],
        }
        try:
            try:
                self.scheduler.secret.get(self.app.id, self.oss_secret_name)
                self.scheduler.secret.patch(self.app.id, self.oss_secret_name, data=data)
            except KubeException as e:
                handle_k8s_upsert_error(e)
                self.scheduler.secret.create(self.app.id, self.oss_secret_name, data=data)
        except KubeException as e:
            msg = 'There was a problem creating the oss secret ' \
                  '{} for {}'.format(self.oss_secret_name, self.app_id)
            raise ServiceUnavailable(msg) from e

    def _delete_oss_secret(self):
        try:
            self.scheduler.secret.get(self.app.id, self.oss_secret_name)
            self.scheduler.secret.delete(self.app.id, self.oss_secret_name)
        except KubeException as e:
            logger.exception(e)

    def _delete_pv(self):
        try:
            # We raise an exception when a volume doesn't exist
            self.scheduler.pv.get(self.pv_name)
            self.scheduler.pv.delete(self.pv_name)
        except KubeException as e:
            logger.exception(e)

    def _save_pvc(self):
        kwds = copy.deepcopy(self.parameters.get(self.type, {}))
        kwds.update({
            "type": self.type,
            "size": self._format_size(self.size),
            "volume_name": self.pv_name,
            "storage_class": settings.DRYCC_APP_STORAGE_CLASS,
        })
        json_str = Template(settings.DRYCC_VOLUME_CLAIM_TEMPLATE).render(Context(kwds)).strip()
        if not json_str:
            raise DryccException('Volume claim template render error, context: {}'.format(kwds))
        kwargs = json.loads(json_str)
        try:
            try:
                self.scheduler.pvc.get(self.app.id, self.name)
                msg = "Volume claim {} already exists in this namespace".format(self.name)
                self.log(msg, logging.INFO)
                self.scheduler.pvc.patch(self.app.id, self.name, **kwargs)
            except KubeException as e:
                handle_k8s_upsert_error(e)
                self.scheduler.pvc.create(self.app.id, self.name, **kwargs)
        except KubeException as e:
            msg = 'There was a problem creating the volume claim ' \
                  '{} for {}'.format(self.name, self.app_id)
            raise ServiceUnavailable(msg) from e

    def _delete_pvc(self):
        try:
            # We raise an exception when a volume doesn't exist
            self.scheduler.pvc.get(self.app.id, self.name)
            self.scheduler.pvc.delete(self.app.id, self.name)
        except KubeException as e:
            logger.exception(e)

    class Meta:
        get_latest_by = 'created'
        unique_together = (('app', 'name'),)
        ordering = ['-created']
