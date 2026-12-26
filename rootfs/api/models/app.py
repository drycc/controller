"""
App model with Mixin pattern for better organization.

All code remains in a single file, but functionality is organized into logical mixin classes:
- LifecycleMixin: create, delete, restart, save
- DeployMixin: deploy, scale, mount, pipeline, clean
- KubernetesMixin: pod/deployment/event operations
- HealthMixin: HTTP/TCP health verification
- NetworkingMixin: TLS, domain, gateway, and route synchronization
- ConfigMixin: configuration and environment management
- AutoscaleMixin: HPA autoscaling
- UsageMixin: usage reporting
- StateMixin: state synchronization
"""

import base64
import functools
import json
import logging
import random
import re
import requests
import string
import socket
import time
from collections import namedtuple, OrderedDict
from contextlib import closing
from urllib.parse import urljoin
from datetime import datetime, timezone

from docker import auth as docker_auth
from django.conf import settings
from django.db import models, transaction
from django.template import Template, Context
from django.db.models import F, Func, Value, JSONField
from django.contrib.auth import get_user_model
from rest_framework.exceptions import ValidationError

from api.locks import AdvisoryLock, CacheLock, DeployLock, SessionAdvisoryLock
from api.utils import (
    apply_tasks,
    get_httpclient,
    get_next_uid,
    log_app_message,
    random_string,
)
from api.validators import validate_reserved_names
from api.exceptions import AlreadyExists, Conflict, DryccException, ServiceUnavailable
from api.usage import build_usage_event
from scheduler.datautils import dict_diff
from scheduler import KubeHTTPException, KubeException
from scheduler.drycc.archiver import NamespaceArchiver
from .gateway import Gateway, Route
from .limit import LimitPlan
from .config import Config
from .service import Service
from .release import Release
from .tls import TLS
from .appsettings import AppSettings
from .volume import Volume
from .base import (
    DEFAULT_HTTP_PORT, K8sReconcileMixin, PTYPE_RUN, PTYPE_WEB, UuidAuditedModel,
)

User = get_user_model()
logger = logging.getLogger(__name__)


def generate_app_name():
    """Return a randomly-generated memorable name."""
    return "{}-{}".format(random_string(6), random_string(8))


# http://kubernetes.io/v1.1/docs/design/identifiers.html
def validate_app_id(value):
    """Check that the value follows the kubernetes name constraints."""
    match = re.match(r"^[a-z]([a-z0-9-]{3,}[a-z0-9])$", value)
    if not match:
        raise ValidationError(
            "App name must start with an alphabetic character, "
            "cannot end with a hyphen and can only contain "
            "a-z (lowercase), 0-9 and hyphens."
        )
    validate_reserved_names(value)


def validate_app_structure(value):
    """Error if the dict values aren't ints >= 0."""
    try:
        for k, v in value.items():
            if int(v) < 0:
                raise ValueError("Must be greater than or equal to zero")
            validate_reserved_names(k)
    except ValueError as err:
        raise ValidationError(str(err))


class AppBaseMixin:
    """Base mixin providing common utilities for all App mixins.

    All other App mixins should inherit from this class to access:
    - lock: distributed app lock
    - log: application logging
    - ptypes: process type property
    - check_ptypes: validate process types
    - get_deploy_name: K8s deployment name generation
    - get_system_actor: system user for automated operations
    """

    @property
    def ptypes(self):
        """List of process types from app structure."""
        return list(self.structure.keys())

    def log(self, message, level=logging.INFO):
        """Log a message in the context of this application."""
        log_app_message(logger, self.id, message, level)

    def lock(self):
        """Acquire distributed lock for this app."""
        return CacheLock(f"app:lock:{self.id}")

    def lifecycle_lock(self):
        """Serialize archive, unarchive and reconciliation for this app."""
        return SessionAdvisoryLock(f'app:lifecycle:{self.id}')

    def check_ptypes(self, ptypes: set):
        """Check available procfile types."""
        if not ptypes:
            ptypes = self.ptypes
        else:
            invalid_ptypes = ptypes.difference(self.ptypes)
            if len(invalid_ptypes) != 0:
                raise DryccException(
                    "process type {} is not included in procfile".format(",".join(invalid_ptypes))
                )
        return ptypes

    def get_deploy_name(self, ptype):
        """Get Kubernetes deployment name for a process type."""
        return f"{self.id}-{ptype}"

    def get_system_actor(self):
        """Get system actor for automated operations (not a real user)."""
        return namedtuple("SystemActor", ["username"])("system")


class LifecycleMixin(AppBaseMixin):
    """Mixin for App lifecycle operations: create, restart."""

    def _namespace_exists(self):
        try:
            response = self.scheduler.ns.get(self.id)
        except KubeHTTPException as e:
            if e.response.status_code == 404:
                return False
            raise ServiceUnavailable("Could not get the Namespace in Kubernetes") from e
        except KubeException as e:
            raise ServiceUnavailable("Could not get the Namespace in Kubernetes") from e
        if response.status_code == 404:
            return False
        if response.status_code != 200:
            raise ServiceUnavailable("Could not get the Namespace in Kubernetes")
        return True

    def _raise_namespace_conflict(self):
        err = "{} already exists as a namespace in this kuberenetes setup".format(self.id)
        self.log(err, logging.INFO)
        raise AlreadyExists(err)

    def _ensure_namespace(self, creating):
        self.log(f"creating Namespace {self.id} and services", level=logging.DEBUG)
        if self._namespace_exists():
            if creating:
                self._raise_namespace_conflict()
            return
        try:
            self.scheduler.ns.create(self.id)
        except KubeHTTPException as e:
            if e.response.status_code == 409:
                self._raise_namespace_conflict()
            raise ServiceUnavailable("Could not create the Namespace in Kubernetes") from e
        except KubeException as e:
            raise ServiceUnavailable("Could not create the Namespace in Kubernetes") from e
        self._namespace_created = creating

    def create(self, *args, creating=False, **kwargs):
        """
        Create application with initial config, settings, release, domain and k8s resources.
        """
        cfg = self._set_default_config()
        try:
            self.release_set.latest()
        except Release.DoesNotExist:
            Release.objects.create(version=1, app=self, config=cfg, build=None)

        self._ensure_infrastructure_to_k8s(creating=creating)
        try:
            self.appsettings_set.latest()
        except AppSettings.DoesNotExist:
            AppSettings.objects.create(app=self, routable=True, autodeploy=True, autorollback=True)
        try:
            self.tls_set.latest()
        except TLS.DoesNotExist:
            tls = TLS(app=self)
            tls.save(refresh=False)
            self.refresh_networking(issuer=True, certificate=True, gateways=True, routes=True)

    def _ensure_infrastructure_to_k8s(self, creating=False) -> None:
        """Ensure the Namespace and its managed infrastructure resources exist."""
        self._ensure_namespace(creating)
        self._create_resource_quota()
        self._create_network_policy()

    def _patch_namespace_workspace(self, workspace_id):
        metadata = {'drycc.dev/workspace': workspace_id}
        try:
            self.scheduler.ns.patch(self.id, manifest={
                'metadata': {'labels': metadata, 'annotations': metadata},
            })
        except KubeException as e:
            raise ServiceUnavailable("Could not patch the Namespace in Kubernetes") from e

    def transfer_to(self, workspace):
        """Move the app to another workspace and reprovision its managed resources."""
        with transaction.atomic():
            previous_workspace = App.objects.select_for_update().get(pk=self.pk).workspace
            self.workspace = workspace
            try:
                self.save()
                self._patch_namespace_workspace(workspace.id)
            except Exception:
                self.workspace = previous_workspace
                try:
                    self._patch_namespace_workspace(previous_workspace.id)
                except Exception:
                    logger.exception('Workspace transfer compensation failed for %s', self.id)
                raise

    def restart(self, **kwargs):
        """Restart deployments with the kubectl rollout api."""
        deployments = []
        if self.structure[kwargs["type"]] > 0:
            deployments.append(self.get_deploy_name(kwargs["type"]))
        try:
            tasks = [
                (
                    functools.partial(self.scheduler.deployment.restart, self.id, deployment),
                    lambda future: self.log(
                        f'restart {kwargs["type"]} callback: {future.result()}'
                    ),
                )
                for deployment in deployments
            ]
            apply_tasks(tasks)
        except KubeException as e:
            err = "warning, some pods failed to restart:\n{}".format(str(e))
            self.log(err, logging.WARNING)
            if isinstance(e, KubeHTTPException) and (
                    e.response.status_code not in (408, 429)
                    and e.response.status_code < 500):
                raise
            raise ServiceUnavailable(err) from e

    def archive(self):
        """Archive all supported workloads in the app namespace."""
        lock = self.lifecycle_lock()
        if not lock.acquire():
            raise ServiceUnavailable(f"could not acquire app lock for {self.id}")
        try:
            self.refresh_from_db(fields=['archived'])
            if self.archived:
                raise Conflict(f"App '{self.id}' is already archived")
            App.objects.filter(pk=self.pk).update(archived=True)
            self.archived = True
            try:
                NamespaceArchiver(self.scheduler).archive(self.id)
            except KubeException as error:
                raise ServiceUnavailable(str(error)) from error
        finally:
            lock.release()

    def unarchive(self):
        """Restore workloads archived in the app namespace."""
        lock = self.lifecycle_lock()
        if not lock.acquire():
            raise ServiceUnavailable(f"could not acquire app lock for {self.id}")
        try:
            self.refresh_from_db(fields=['archived'])
            if not self.archived:
                raise Conflict(f"App '{self.id}' is not archived")
            try:
                NamespaceArchiver(self.scheduler).unarchive(self.id)
            except KubeException as error:
                raise ServiceUnavailable(str(error)) from error
            App.objects.filter(pk=self.pk).update(archived=False)
            self.archived = False
        finally:
            lock.release()

    @property
    def quota(self):
        """Return the managed ResourceQuota, or None when it is absent."""
        try:
            response = self.scheduler.resourcequotas.get(
                self.id, self.RESOURCE_QUOTA_NAME, ignore_exception=True)
        except KubeException as e:
            raise ServiceUnavailable(
                f'Could not get ResourceQuota for App {self.id}') from e
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise ServiceUnavailable(f'Could not get ResourceQuota for App {self.id}')
        return response.json()

    def _create_resource_quota(self):
        """Create the default ResourceQuota without replacing an existing one."""
        if not settings.DRYCC_RESOURCE_QUOTA_TEMPLATE:
            return
        name = self.RESOURCE_QUOTA_NAME
        namespace = self.id
        json_str = (
            Template(settings.DRYCC_RESOURCE_QUOTA_TEMPLATE)
            .render(Context({"workspace": str(self.workspace.id)}))
            .strip()
        )
        kwargs = json.loads(json_str) if json_str else {}
        if not kwargs:
            return
        try:
            self.scheduler.resourcequotas.get(namespace, name)
            return
        except KubeHTTPException as e:
            if e.response.status_code != 404:
                raise ServiceUnavailable(f'Could not get ResourceQuota for App {self.id}') from e
        except KubeException as e:
            raise ServiceUnavailable(f'Could not get ResourceQuota for App {self.id}') from e
        try:
            self.scheduler.resourcequotas.create(namespace, name, **kwargs)
        except KubeHTTPException as e:
            if e.response.status_code == 409 and self.quota is not None:
                return
            raise ServiceUnavailable(f'Could not create ResourceQuota for App {self.id}') from e
        except KubeException as e:
            raise ServiceUnavailable(f'Could not create ResourceQuota for App {self.id}') from e

    def _create_network_policy(self):
        """Create network policy for the app namespace."""
        if not settings.DRYCC_NETWORK_POLICY_TEMPLATE:
            return
        name = namespace = self.id
        json_str = (
            Template(settings.DRYCC_NETWORK_POLICY_TEMPLATE)
            .render(Context({"workspace": str(self.workspace.id)}))
            .strip()
        )
        kwargs = json.loads(json_str) if json_str else {}
        try:
            self.scheduler.networkpolicy.get(namespace, name)
            return
        except KubeHTTPException as e:
            if e.response.status_code != 404:
                raise ServiceUnavailable("Could not get the NetworkPolicy in Kubernetes") from e
        except KubeException as e:
            raise ServiceUnavailable("Could not get the NetworkPolicy in Kubernetes") from e
        try:
            self.scheduler.networkpolicy.create(namespace, name, **kwargs)
        except KubeHTTPException as e:
            if e.response.status_code == 409:
                response = self.scheduler.networkpolicy.get(
                    namespace, name, ignore_exception=True)
                if response.status_code == 200:
                    return
            raise ServiceUnavailable("Could not create the NetworkPolicy in Kubernetes") from e
        except KubeException as e:
            raise ServiceUnavailable("Could not create the NetworkPolicy in Kubernetes") from e

    def _set_default_config(self, config=None):
        """Set default configuration for the app."""
        plan = LimitPlan.get_default()
        limits = {PTYPE_WEB: plan.id, PTYPE_RUN: plan.id}
        if config is None:
            try:
                config = self.config_set.latest()
            except Config.DoesNotExist:
                config = Config.objects.create(app=self, limits=limits)
        limits[PTYPE_WEB] = config.limits.get(PTYPE_WEB, plan.id)
        limits[PTYPE_RUN] = config.limits.get(PTYPE_RUN, plan.id)
        for ptype in self.ptypes:
            limits[ptype] = config.limits.get(ptype, plan.id)
        if limits != config.limits:
            config.limits = limits
            config.save(update_fields=["limits"])
        return config


class DeployMixin(AppBaseMixin):
    """Mixin for deploy operations: deploy, scale, mount, pipeline, clean."""

    def deploy(self, release, ptypes=None, force_deploy=False, rollback_on_failure=True):
        """Deploy a new release to this application."""
        if release is None or release.build is None:
            raise DryccException("No build associated with this release")
        self.create()
        prev_release = release.previous()
        self._merge_structure(release, prev_release)
        app_settings = self._deploy_structure(
            release, ptypes, prev_release, force_deploy, rollback_on_failure)
        if app_settings.autodeploy:
            self.clean(release=release)
        release.clean(ptypes)

    def _repair_deployments(self, release, ptypes):
        """Repair missing Deployments without persisting application defaults."""
        app_settings = self.appsettings_set.latest()
        volumes = self.volume_set.all()
        deploys = {}
        for scale_type, replicas in self.structure.items():
            if ptypes is not None and scale_type not in ptypes:
                continue
            scale_type_volumes = [_ for _ in volumes if scale_type in _.path.keys()]
            deploys[scale_type] = self._gather_app_settings(
                release, app_settings, scale_type, replicas, volumes=scale_type_volumes
            )
        self._deploy(deploys, ptypes, release.previous(), release, False, False)

    def _deploy_structure(self, release, ptypes, prev_release, force_deploy, rollback_on_failure):
        """Render and execute a deploy from the current in-memory structure."""
        self._set_default_config(release.config)
        app_settings = self.appsettings_set.latest()
        volumes = self.volume_set.all()
        deploys = {}
        for scale_type, replicas in self.structure.items():
            if ptypes is not None and scale_type not in ptypes:
                continue
            scale_type_volumes = [_ for _ in volumes if scale_type in _.path.keys()]
            deploys[scale_type] = self.gather_app_settings(
                release, app_settings, scale_type, replicas, volumes=scale_type_volumes
            )
        deploys = self._deploy(
            deploys, ptypes, prev_release, release, force_deploy, rollback_on_failure)
        self._post_deploy(deploys, prev_release, release)
        return app_settings

    def scale(self, user, structure):
        """Scale containers up or down."""
        err_msg = None
        release = Release.latest(self)
        if PTYPE_RUN in structure or release is None or release.build is None:
            if PTYPE_RUN in structure:
                err_msg = "Cannot set scale for reserved types, procfile type is: run"
            else:
                err_msg = "No build associated with this release"
            self.log(err_msg, logging.WARNING)
            raise DryccException(err_msg)
        app_settings = self.appsettings_set.latest()
        self._scale(user, structure, release, app_settings)

    def mount(self, user, volume, path):
        """Mount volumes to app.

        Trusted internal interface: path must be validated by the view, including its format,
        ptypes, and volume ownership. A None value unmounts the volume from that ptype.
        """
        # merge mount volume path and remove keys if a null value is provided
        for ptype, mount_path in path.items():
            if mount_path is None:
                volume.path.pop(ptype, None)
            else:
                volume.path[ptype] = mount_path
        volume.save()
        structure = {
            ptype: replicas for ptype, replicas in self.structure.items() if ptype in path
        }
        release = Release.latest(self)
        if release is None or release.build is None:
            raise DryccException("No build associated with this release")
        app_settings = self.appsettings_set.latest()
        self._mount(user, volume, app_settings, structure=structure)

    def pipeline(self, release, ptypes, force_deploy=False, lock_token=None):
        """Execute pipeline for a release."""
        prefix = f"[pipeline] release {release.version_name}"
        try:
            self._run_pipeline_jobs(release, ptypes, force_deploy, prefix)
            release.state, release.failed = "succeed", False
            ptypes = list(ptypes) if ptypes is not None else ptypes
            self._record_pipeline_result(release, ptypes)
        except Exception as e:
            release.failed, release.state, msg = True, "crashed", f"{type(e).__name__}: {e}"
            ptypes = list(ptypes) if ptypes is not None else ptypes
            self._record_pipeline_result(release, ptypes, msg)
            self.log(f"{prefix} pipeline runtime error, {msg}", logging.ERROR)
        finally:
            DeployLock(self.pk, owner=lock_token).release(ptypes)
            release.save(update_fields=["state", "failed"])
        self.log(f"{prefix} run completed...")

    def _run_pipeline_jobs(self, release, ptypes, force_deploy, prefix):
        if release is None or release.build is None:
            return
        if release.build.dryccfile:
            for run in release.get_runners(ptypes):
                self.log(f"{prefix} starts running pipeline.run {run['image']}")
                job_name = self.run(
                    self.get_system_actor(),
                    run["image"],
                    command=run["command"],
                    args=run["args"],
                    timeout=run["timeout"],
                    expires=run["timeout"],
                    envs=self.build_env_vars(release, run["ptype"]),
                )
                self._wait_for_pipeline_job(job_name, prefix)
        self.log(f"{prefix} starts running...")
        rollback_on_failure = self.appsettings_set.latest().autorollback
        if not rollback_on_failure:
            self.log(f"{prefix} deploy do not rollback on failure")
        self.deploy(release, ptypes, force_deploy, rollback_on_failure)

    def _wait_for_pipeline_job(self, job_name, prefix):
        state, labels = "initializing", {"job-name": job_name}
        for count, state in enumerate(
            self.scheduler.pod.watch(
                self.id, labels, settings.DRYCC_PILELINE_RUN_TIMEOUT
            )
        ):
            self.log(f"{prefix} waiting for pipeline.run: {state} * {count}")
        if state != "down":
            raise DryccException(f"pipeline run state error: {state}")

    @staticmethod
    def _record_pipeline_result(release, ptypes, exception=None):
        if exception is None:
            release.add_condition(state="succeed", action="pipeline", ptypes=ptypes)
        else:
            release.add_condition(
                state="crashed", action="pipeline", ptypes=ptypes, exception=exception)

    def clean_ptypes(self, ptypes):
        """Clean Kubernetes resources for process types with no active replicas."""
        latest_ptypes = [k for k, v in self.structure.items() if v != 0]
        not_allow = [ptype for ptype in ptypes if ptype in latest_ptypes]
        if not_allow:
            raise DryccException(f'ptype {",".join(not_allow)} should not garbage.')
        return self.clean(ptypes=ptypes)

    def clean(self, release=None, ptypes=None):
        """Clean old k8s resources."""
        release = release if release else self.release_set.latest()
        pre_release = release.previous(None)
        if pre_release is not None:
            removed = {}
            for ptype in pre_release.ptypes:
                if ptype not in release.ptypes and self.structure.get(ptype, 0) > 0:
                    if ptypes is None or ptype in ptypes:
                        removed[ptype] = 0
            self.scale(self.get_system_actor(), removed)
        self._merge_structure(release, pre_release)
        labels = {"heritage": "drycc"}
        if ptypes:
            labels["type__in"] = ptypes
        resource_apis = [self.scheduler.deployments, self.scheduler.secret]
        for api in resource_apis:
            resources = api.get(self.id, labels=labels).json()["items"]
            if resources is not None:
                for resource in resources:
                    name = resource["metadata"]["name"]
                    ptype = resource["metadata"].get("labels", {}).get("type")
                    if ptype and ptype not in self.structure:
                        api.delete(self.id, name, ignore_exception=True)
        self.log(f"cleanup old kubernetes resources for {self.id}")

    def _preflight_deploy(self, deploys, force_deploy):
        if PTYPE_WEB in deploys:
            self._check_default_service_conflict()
        self._check_deployment_in_progress(deploys, force_deploy)

    def _deploy(self, deploys, ptypes, prev_release, release, force_deploy, rollback_on_failure):
        """Internal deploy implementation."""
        deploys = OrderedDict(sorted(deploys.items(), key=lambda d: d[1].get("routable")))
        self._preflight_deploy(deploys, force_deploy)
        try:
            tasks = self._build_deploy_tasks(deploys, release)
            self._run_deploy_tasks(tasks, ptypes, prev_release, release, rollback_on_failure)
        except Exception as e:
            err = "(app::deploy): {}".format(e)
            self.log(err, logging.ERROR)
            raise ServiceUnavailable(err) from e
        return deploys

    def _build_deploy_tasks(self, deploys, release):
        tasks = []
        for scale_type, kwargs in deploys.items():
            self.set_application_config(release, scale_type)
            tasks.append(
                (
                    functools.partial(
                        self.scheduler.deploy,
                        namespace=self.id,
                        name=self.get_deploy_name(scale_type),
                        image=release.get_deploy_image(scale_type),
                        command=release.get_deploy_command(scale_type),
                        args=release.get_deploy_args(scale_type),
                        **kwargs,
                    ),
                    lambda future: self.log(f"deploy callback: {future.result()}"),
                )
            )
        return tasks

    def _run_deploy_tasks(self, tasks, ptypes, prev_release, release, rollback_on_failure):
        try:
            apply_tasks(tasks)
        except KubeException as e:
            self._rollback_deploy(e, ptypes, prev_release, release, rollback_on_failure)
            raise

    def _rollback_deploy(self, error, ptypes, prev_release, release, rollback_on_failure):
        if not (
            rollback_on_failure
            and prev_release is not None
            and prev_release.build is not None
        ):
            return
        err = "There was a problem deploying {}. Rolling back to release {}.".format(
            release.version_name, prev_release.version_name
        )
        self.log(err, logging.ERROR)
        self.deploy(prev_release, ptypes, True, False)
        raise DryccException("{}\n{}".format(err, str(error))) from error

    def _post_deploy(self, deploys, prev_release, release):
        for ptype in deploys.keys():
            if ptype == PTYPE_WEB:
                target_port = release.get_port(ptype)
                self._create_default_ingress(target_port)
            if prev_release and prev_release.build:
                continue
            for service in self.service_set.filter(ptype=ptype):
                if ptype == PTYPE_WEB:
                    self.verify_http_health(service, **deploys[ptype])
                else:
                    self.verify_tcp_health(service, **deploys[ptype])

    def _scale(self, user, structure, release, app_settings):
        """Internal scale implementation."""
        self.create()
        try:
            for target, count in structure.copy().items():
                structure[target] = int(count)
            validate_app_structure(structure)
        except (TypeError, ValueError, ValidationError) as e:
            err_msg = "Invalid scaling format: {}".format(e)
            self.log(err_msg)
            raise DryccException(err_msg)

        new_scale = dict_diff(structure, self.structure).get("changed", {})
        old_scale = dict_diff(self.structure, structure).get("changed", {})

        if new_scale:
            try:
                self._scale_pods(new_scale, release, app_settings)
            except ServiceUnavailable:
                self._scale_pods(old_scale, release, app_settings)
                raise
            App.objects.filter(id=self.id).update(
                structure=Func(
                    F("structure"), Value(new_scale, JSONField()), function="jsonb_concat"
                )
            )
            msg = "{} scaled pods ".format(user.username) + " ".join(
                "{}={}".format(k, v) for k, v in list(structure.items())
            )
            self.log(msg)
            return True
        return False

    def _scale_pods(self, scale_types, release, app_settings):
        """Scale pods for given process types."""
        volumes = Volume.objects.filter(app=self).exclude(path={})
        tasks = []
        for scale_type, replicas in scale_types.items():
            scale_type_volumes = [volume for volume in volumes if scale_type in volume.path.keys()]
            data = self.gather_app_settings(
                release, app_settings, scale_type, replicas, volumes=scale_type_volumes
            )
            self.set_application_config(release, scale_type)
            tasks.append(
                (
                    functools.partial(
                        self.scheduler.scale,
                        namespace=self.id,
                        name=self.get_deploy_name(scale_type),
                        image=release.get_deploy_image(scale_type),
                        command=release.get_deploy_command(scale_type),
                        args=release.get_deploy_args(scale_type),
                        **data,
                    ),
                    lambda future: self.log(f"scale {scale_type} callback: {future.result()}"),
                )
            )
        try:
            apply_tasks(tasks)
        except Exception as e:
            err = "(scale): {}".format(e)
            self.log(err, logging.ERROR)
            raise ServiceUnavailable(err) from e

    def _mount(self, user, volume, app_settings, structure=None):
        """Internal mount implementation."""
        volumes = Volume.objects.filter(app=self)
        tasks = []
        for scale_type, replicas in structure.items() if structure else self.structure.items():
            if scale_type != PTYPE_RUN:
                release = self.release_set.filter(
                    deployed_ptypes__contains=scale_type, failed=False
                ).latest()
                replicas = self.structure.get(scale_type, 0)
                scale_type_volumes = [
                    volume for volume in volumes if scale_type in volume.path.keys()
                ]
            data = self.gather_app_settings(
                release, app_settings, scale_type, replicas, volumes=scale_type_volumes
            )
            deployment = self.scheduler.deployment.get(
                self.id, self.get_deploy_name(scale_type)
            ).json()
            spec_annotations = deployment["spec"]["template"]["metadata"].get(
                "annotations", {}
            )
            self.set_application_config(release, scale_type)
            tasks.append(
                    (
                        functools.partial(
                            self.scheduler.deployment.patch,
                            namespace=self.id,
                            name=self.get_deploy_name(scale_type),
                            image=release.get_deploy_image(scale_type),
                            command=release.get_deploy_command(scale_type),
                            args=release.get_deploy_args(scale_type),
                            spec_annotations=spec_annotations,
                            resource_version=deployment["metadata"]["resourceVersion"],
                            **data,
                        ),
                        lambda future: self.log(
                            f"mount {volume} for {scale_type} callback: {future.result()}"
                        ),
                    )
                )
        try:
            apply_tasks(tasks)
        except Exception as e:
            err = f"(changed volume mount for {volume}: {e}"
            self.log(err, logging.ERROR)
            raise ServiceUnavailable(err) from e
        self.log(f"{user.username} changed volume mount for {volume}")

    def _merge_structure(self, release, prev_release):
        """Scale to default structure based on release type."""
        lock = self.lock()
        if not lock.acquire():
            raise ServiceUnavailable(f"could not acquire app lock for {self.id}")
        try:
            self.refresh_from_db()
            default_structure = {}
            for ptype in release.ptypes:
                default_structure[ptype] = 1 if ptype == PTYPE_WEB else 0
            if (self.structure != default_structure) or (
                prev_release
                and prev_release.build
                and prev_release.build.type != release.build.type
            ):
                for ptype, scale in self.structure.items():
                    if ptype not in release.ptypes and scale == 0:
                        continue
                    default_structure[ptype] = scale
                self.structure = default_structure
                # Use QuerySet.update() instead of self.save() to avoid triggering
                # App.save() side effects (self.create() which provisions k8s resources).
                # We only need to persist the structure field to the database here.
                App.objects.filter(id=self.id).update(structure=default_structure)
        finally:
            lock.release()
        return self.structure

    def _check_deployment_in_progress(self, deploys, force_deploy=False):
        """Check if any deployment is in progress."""
        if force_deploy:
            return
        for scale_type, kwargs in deploys.items():
            name = self.get_deploy_name(scale_type)
            in_progress, deploy_okay = self.scheduler.deployment.in_progress(
                self.id,
                name,
                kwargs.get("deploy_timeout"),
                kwargs.get("deploy_batches"),
                kwargs.get("replicas"),
                kwargs.get("tags"),
            )
            if in_progress and not deploy_okay:
                raise AlreadyExists("Deployment for {} is already in progress".format(name))

    def _check_default_service_conflict(self):
        service = self.service_set.filter(name=self.id).first()
        if service is not None and service.ptype != PTYPE_WEB:
            raise DryccException(
                f"default service {self.id} is already bound to ptype {service.ptype}")

    def _get_or_create_default_service(self, target_port):
        try:
            service = self.service_set.filter(name=self.id).latest()
        except Service.DoesNotExist:
            service = Service(app=self, name=self.id, ptype=PTYPE_WEB)
            service.add_port(DEFAULT_HTTP_PORT, "TCP", target_port)
            service.save()
        else:
            if service.ptype != PTYPE_WEB:
                raise DryccException(
                    f"default service {self.id} is already bound to ptype {service.ptype}")
            if service.update_port(DEFAULT_HTTP_PORT, "TCP", target_port):
                service.save()
        return service

    def _create_default_ingress(self, target_port):
        """Create default ingress resources (service, gateway, route)."""
        service = self._get_or_create_default_service(target_port)
        try:
            gateway = self.gateway_set.filter(name=self.id).latest()
            if gateway.change_default_tls():
                gateway.save()
        except Gateway.DoesNotExist:
            gateway = Gateway(app=self, name=self.id)
            added, msg = gateway.add(DEFAULT_HTTP_PORT, "HTTP")
            if not added:
                raise DryccException(msg)
            gateway.save()
        try:
            route = self.route_set.filter(name=self.id).latest()
            if route.change_default_tls():
                route.save()
        except Route.DoesNotExist:
            route = Route(
                app=self,
                kind="HTTPRoute",
                name=self.id,
                rules=[
                    {
                        "backendRefs": [
                            {
                                "kind": "Service",
                                "name": service.name,
                                "port": DEFAULT_HTTP_PORT,
                                "weight": 100,
                            }
                        ]
                    }
                ],
            )
            attached, msg = route.attach(gateway.name, DEFAULT_HTTP_PORT)
            if not attached:
                raise DryccException(msg)
            route.save()


class RunMixin(AppBaseMixin):
    """Mixin for one-off command execution."""

    def run(
        self,
        user,
        image=None,
        command=None,
        args=None,
        volumes=None,
        timeout=3600,
        expires=3600,
        **kwargs,
    ):
        """Run a one-off command in an ephemeral app container."""

        def pod_name(size=5, chars=string.ascii_lowercase + string.digits):
            return "".join(random.choice(chars) for _ in range(size))

        release = Release.latest(self)
        if release is None or release.build is None:
            raise DryccException("No build associated with this release to run this command")

        app_settings = self.appsettings_set.latest()
        volume_list = self._resolve_run_volumes(volumes)
        data = self._build_run_spec(release, app_settings, volume_list, timeout, expires)
        name = self.get_deploy_name(PTYPE_RUN) + "-" + pod_name()
        self.log("{} on {} runs '{}'".format(user.username, name, command))
        kwargs.update(data)
        try:
            self.set_application_config(release, PTYPE_RUN)
            self.scheduler.job.create(
                self.id, name, image=image, command=command, args=args, **kwargs
            )
        except Exception as e:
            err = "{} ({}): {}".format(name, PTYPE_RUN, e)
            raise ServiceUnavailable(err) from e
        return name

    def _resolve_run_volumes(self, volumes):
        volume_list = []
        if volumes:
            for volume in Volume.objects.filter(app=self, name__in=volumes.keys()):
                volume.path[PTYPE_RUN] = volumes.get(volume.name, None)
                volume_list.append(volume)
        else:
            for volume in Volume.objects.filter(app=self):
                if PTYPE_RUN in volume.path.keys():
                    volume_list.append(volume)
        return volume_list

    def _build_run_spec(self, release, app_settings, volumes, timeout, expires):
        data = self.gather_app_settings(
            release, app_settings, ptype=PTYPE_RUN, replicas=1, volumes=volumes
        )
        data["restart_policy"] = "Never"
        data["active_deadline_seconds"] = timeout
        data["ttl_seconds_after_finished"] = expires
        return data


class KubernetesMixin(AppBaseMixin):
    """Mixin for K8s resource operations: pods, deployments, events."""

    def describe_pod(self, pod_name):
        """Describe pod details."""

        def get_command_and_args(pod, container_name):
            command, args = [], []
            for container in pod["spec"]["containers"]:
                if container["name"] == container_name:
                    args = container.get("args", [])
                    command = container.get("command", [])
                    break
            return command, args

        result = []
        try:
            pod = self.scheduler.pod.get(self.id, pod_name).json()
            if pod["status"]["phase"] == "Pending":
                statuses = pod["spec"]["containers"]
            else:
                statuses = pod["status"]["containerStatuses"]
            for status in statuses:
                command, args = get_command_and_args(pod, status["name"])
                result.append(
                    {
                        "container": status["name"],
                        "image": status["image"],
                        "command": command,
                        "args": args,
                        "state": status.get("state", {}),
                        "last_state": status.get("lastState", {}),
                        "ready": status.get("ready", False),
                        "restart_count": status.get("restartCount", 0),
                        "status": pod["status"].get("phase", ""),
                        "reason": pod["status"].get("reason", ""),
                        "message": pod["status"].get("message", ""),
                    }
                )
        except KubeHTTPException as e:
            if e.response.status_code != 404:
                raise e
        return result

    def list_pods(self, *args, **kwargs):
        """List pods for this app."""
        try:
            labels = self._scheduler_filter(**kwargs)
            if "name" in kwargs:
                pods = [self.scheduler.pod.get(self.id, kwargs["name"]).json()]
            else:
                pods = self.scheduler.pod.get(self.id, labels=labels).json()["items"] or []
            data = []
            for p in pods:
                labels = p["metadata"]["labels"]
                if "startTime" in p["status"]:
                    started = p["status"]["startTime"]
                else:
                    started = str(
                        datetime.now(timezone.utc).strftime(settings.DRYCC_DATETIME_FORMAT)
                    )
                state = str(self.scheduler.pod.state(p))
                if p["status"]["phase"] != "Pending":
                    ready = len([1 for s in p["status"]["containerStatuses"] if s["ready"]])
                    restarts = sum([s["restartCount"] for s in p["status"]["containerStatuses"]])
                else:
                    restarts, ready = 0, 0
                item = {
                    "name": p["metadata"]["name"],
                    "state": state,
                    "release": labels["version"],
                    "type": labels["type"],
                    "started": started,
                    "ready": "%s/%s" % (ready, len(p["spec"]["containers"])),
                    "restarts": restarts,
                }
                data.append(item)
            data.sort(key=lambda x: x["started"], reverse=True)
            return data
        except KubeHTTPException:
            pass
        except Exception as e:
            err = "(list pods): {}".format(e)
            self.log(err, logging.ERROR)
            raise ServiceUnavailable(err) from e

    def delete_pod(self, **kwargs):
        """Delete a specific pod."""
        pod_name = kwargs.get("pod_name")
        try:
            pod = self.scheduler.pod.get(self.id, pod_name).json()
            if pod["metadata"]["labels"].get("heritage") == "drycc":
                self.scheduler.pod.delete(self.id, pod_name)
        except KubeHTTPException as e:
            if e.response.status_code == 404:
                return
            if (e.response.status_code not in (408, 429)
                    and e.response.status_code < 500):
                raise
            raise ServiceUnavailable(str(e)) from e
        except KubeException as e:
            raise ServiceUnavailable(str(e)) from e

    def describe_deployment(self, deployment_name):
        """Describe deployment details."""
        result = []
        try:
            deployment = self.scheduler.deployment.get(self.id, deployment_name).json()
            for container in deployment["spec"]["template"]["spec"]["containers"]:
                limits = container.get("resources", {}).get("limits", {})
                result.append(
                    {
                        "container": container["name"],
                        "image": container["image"],
                        "command": container.get("command", []),
                        "args": container.get("args", []),
                        "liveness_probe": container.get("livenessProbe", {}),
                        "readiness_probe": container.get("readinessProbe", {}),
                        "limits": limits,
                        "volume_mounts": container.get("volumeMounts", []),
                        "node_selector": deployment["spec"]["template"]["spec"].get(
                            "nodeSelector", {}
                        ),
                    }
                )
        except KubeHTTPException as e:
            if e.response.status_code != 404:
                raise e
        return result

    def list_deployments(self, *args, **kwargs):
        """List deployments for this app."""
        ptypes = self.release_set.latest().ptypes
        try:
            labels = self._scheduler_filter(**kwargs)
            if "name" in kwargs:
                deployments = [self.scheduler.deployment.get(self.id, kwargs["name"]).json()]
            else:
                deployments = (
                    self.scheduler.deployment.get(self.id, labels=labels).json()["items"] or []
                )
            data = []
            for p in deployments:
                labels = p["spec"]["template"]["metadata"]["labels"]
                if p["metadata"]["creationTimestamp"]:
                    started = p["metadata"]["creationTimestamp"]
                else:
                    started = str(
                        datetime.now(timezone.utc).strftime(settings.DRYCC_DATETIME_FORMAT)
                    )
                item = {
                    "name": labels["type"],
                    "release": labels["version"],
                    "ready": "%s/%s"
                    % (p["status"].get("readyReplicas", 0), p["spec"].get("replicas", 0)),
                    "garbage": False if labels["type"] in ptypes else True,
                    "up_to_date": p["status"].get("updatedReplicas", 0),
                    "available_replicas": p["status"].get("availableReplicas", 0),
                    "started": started,
                }
                data.append(item)
            data.sort(key=lambda x: x["started"], reverse=True)
            return data
        except KubeHTTPException:
            pass
        except Exception as e:
            err = "(list deployments): {}".format(e)
            self.log(err, logging.ERROR)
            raise ServiceUnavailable(err) from e

    def list_events(self, ref_kind, ref_name, *args, **kwargs):
        """List events for this app."""
        try:
            fields = {"regarding.kind": ref_kind, "regarding.name": ref_name}
            kwargs["fields"] = fields
            events = self.scheduler.events.get(self.id, **kwargs).json()["items"]
            data = []
            for e in events:
                item = {
                    "reason": e["reason"],
                    "message": e["note"],
                    "created": e["metadata"]["creationTimestamp"],
                }
                data.append(item)
            data.sort(key=lambda x: x["created"], reverse=False)
            return data
        except KubeHTTPException:
            pass
        except Exception as e:
            err = "(list event): {}".format(e)
            self.log(err, logging.ERROR)
            raise ServiceUnavailable(err) from e

    def _scheduler_filter(self, **kwargs):
        """Build scheduler labels filter."""
        labels = {"app": self.id, "heritage": "drycc"}
        if "type" in kwargs:
            labels.update({"type": kwargs["type"]})
        if "version" in kwargs:
            if isinstance(kwargs["version"], int):
                version = "v{}".format(kwargs["version"])
            else:
                version = kwargs["version"]
            labels.update({"version": version})
        return labels


class HealthMixin(AppBaseMixin):
    """Mixin for health check operations."""

    def verify_http_health(self, service, **kwargs):
        """Verify HTTP service health."""
        app_type = kwargs.get("app_type")
        self.log(
            "Waiting for service to be ready to serve traffic to process type {}".format(app_type),
            level=logging.DEBUG,
        )
        url = "http://{}:{}".format(service.domain, service.ports[0]["port"])
        if (
            "livenessProbe" in kwargs.get("healthcheck", {})
            and "httpGet" in kwargs["healthcheck"]["livenessProbe"]
        ):
            allowed = [200]
            handler = kwargs["healthcheck"]["livenessProbe"]["httpGet"]
            url = urljoin(url, handler.get("path", "/"))
            req_timeout = handler.get("timeoutSeconds", 1)
        else:
            allowed = set(range(200, 599))
            allowed.remove(404)
            req_timeout = 3
        start = time.time()
        failed = False
        response = None
        for _ in range(10):
            try:
                with get_httpclient() as session:
                    response = session.get(url, timeout=req_timeout)
                    failed = False
            except requests.exceptions.RequestException:
                failed = True
                time.sleep(1)
                continue
            if (time.time() - start) > (req_timeout * 10):
                break
            if response.status_code in allowed:
                break
            time.sleep(1)
        if (response and response.status_code == 404) or failed:
            delta = round(time.time() - start)
            self.log(
                "Router was not ready to serve traffic "
                "to process type {} in time, waited {} seconds".format(
                    app_type, delta
                ),
                level=logging.WARNING,
            )
            return
        self.log(
            "Router is ready to serve traffic to process type {}".format(app_type),
            level=logging.DEBUG,
        )

    def verify_tcp_health(self, service, **kwargs):
        """Verify TCP service health."""
        for _ in range(10):
            with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
                sock.settimeout(3)
                if sock.connect_ex((service.domain, service.ports[0]["port"])) == 0:
                    break
                else:
                    time.sleep(3)


class NetworkingMixin(AppBaseMixin):
    """Mixin for syncing the app networking graph from one prefetched snapshot."""

    @property
    def networking_tls(self):
        cache = getattr(self, '_networking_cache', None)
        if cache is not None:
            return cache['tls']
        return self.tls_set.latest()

    @property
    def networking_domains(self):
        cache = getattr(self, '_networking_cache', None)
        if cache is not None:
            return cache['domains']
        return list(self.domain_set.select_related('certificate').all())

    @property
    def networking_services(self):
        cache = getattr(self, '_networking_cache', None)
        if cache is not None:
            return cache['services']
        return list(self.service_set.all())

    @property
    def networking_gateways(self):
        cache = getattr(self, '_networking_cache', None)
        if cache is not None:
            return cache['gateways']
        return list(self.gateway_set.all())

    @property
    def networking_routes(self):
        cache = getattr(self, '_networking_cache', None)
        if cache is not None:
            return cache['routes']
        return list(self.route_set.all())

    @property
    def networking_tls_enabled(self):
        domains = self.networking_domains
        return ((self.networking_tls.certs_auto_enabled and bool(domains)) or
                any(domain.certificate_id is not None for domain in domains))

    def _queue_gateway_refreshes(self, operations):
        for gateway in self.networking_gateways:
            if gateway.change_default_tls():
                Gateway.objects.filter(pk=gateway.pk).update(ports=gateway.ports)
            operations[('gateway', gateway.pk)] = gateway.refresh_to_k8s

    def _queue_route_refreshes(self, operations, prune_routes, routable):
        for route in self.networking_routes:
            if routable is not None and route.routable == routable:
                continue
            updates = {}
            if prune_routes:
                route.rules = route.cleaned_rules
                if not route.rules:
                    operations[('route', route.pk)] = route.delete
                    continue
                updates['rules'] = route.rules
            if route.change_default_tls():
                updates['parent_refs'] = route.parent_refs
            if routable is not None:
                route.routable = routable
                updates['routable'] = routable
            if updates:
                Route.objects.filter(pk=route.pk).update(**updates)
            operations[('route', route.pk)] = route.refresh_to_k8s

    def refresh_networking(self, *, issuer=False, certificate=False, gateways=False,
                           routes=False, prune_routes=False, routable=None):
        """Refresh each requested networking resource once from consistent related state."""
        self._networking_cache = {
            'tls': self.tls_set.latest(),
            'domains': list(self.domain_set.select_related('certificate').all()),
            'services': list(self.service_set.all()),
            'gateways': list(self.gateway_set.all()),
            'routes': list(self.route_set.all()),
        }
        operations = {}
        try:
            tls = self.networking_tls
            if issuer:
                operations[('issuer', tls.pk)] = tls.refresh_issuer_to_k8s
            if certificate:
                operations[('certificate', tls.pk)] = tls.refresh_certificate_to_k8s
            if gateways:
                self._queue_gateway_refreshes(operations)
            if routes:
                self._queue_route_refreshes(operations, prune_routes, routable)
            for operation in operations.values():
                operation()
        finally:
            del self._networking_cache


class ConfigMixin(AppBaseMixin):
    """Mixin for configuration and environment management."""

    def set_application_config(self, release, ptype):
        """Create/update application config as a Kubernetes secret."""
        labels = {"version": release.version_name, "type": ptype, "class": "env"}
        secrets_env = {}
        for key, value in self.build_env_vars(release, ptype).items():
            secrets_env[key.lower().replace("_", "-")] = str(value)
        secrets_env = OrderedDict(sorted(secrets_env.items(), key=lambda t: t[0]))
        secret_name = "{}-{}-{}-env".format(self.id, ptype, release.version_name)
        try:
            self.scheduler.secret.get(self.id, secret_name)
        except KubeHTTPException:
            self.scheduler.secret.create(
                self.id, secret_name, data=secrets_env, labels=labels)
        else:
            self.scheduler.secret.update(self.id, secret_name, secrets_env, labels=labels)

    def image_pull_secret(self, namespace, ptype, registry, image):
        """Set imagePullSecret for registry."""
        docker_config, name, create = self._get_private_registry_config(ptype, image, registry)
        if create is None:
            return
        elif create:
            data = {".dockerconfigjson": docker_config}
            try:
                self.scheduler.secret.get(namespace, name)
            except KubeHTTPException:
                self.scheduler.secret.create(
                    namespace, name, data=data, secret_type="kubernetes.io/dockerconfigjson"
                )
            else:
                self.scheduler.secret.update(
                    namespace, name, data, secret_type="kubernetes.io/dockerconfigjson"
                )
        return name

    def build_env_vars(self, release, ptype):
        """Build environment variables dict."""
        if release is None or release.build is None:
            raise DryccException("No build associated with this release to run this command")
        default_env = {
            "DRYCC_APP": self.id,
            "DRYCC_WORKSPACE": self.workspace_id,
            "WORKFLOW_RELEASE": release.version_name,
            "WORKFLOW_RELEASE_SUMMARY": release.summary,
            "WORKFLOW_RELEASE_CREATED_AT": str(
                release.created.strftime(settings.DRYCC_DATETIME_FORMAT)
            ),
            "SOURCE_VERSION": release.build.sha,
        }
        default_env.update(release.config.envs(ptype))
        port = release.get_port(ptype)
        if port:
            default_env["PORT"] = port
        return default_env

    def _get_private_registry_config(self, ptype, image, registry=None):
        """Get private registry configuration."""
        name = settings.REGISTRY_SECRET_PREFIX + "-" + ptype
        if registry:
            hostname = registry.get("hostname", None)
            if not hostname:
                hostname, _ = docker_auth.split_repo_name(image)
            if hostname == docker_auth.INDEX_NAME:
                hostname = docker_auth.INDEX_URL
            username = registry.get("username")
            password = registry.get("password")
        elif settings.REGISTRY_LOCATION == "off-cluster":
            secret = self.scheduler.secret.get(
                settings.WORKFLOW_NAMESPACE, "controller-creds"
            ).json()
            hostname = secret["data"]["registry-host"]
            if hostname == "":
                hostname = docker_auth.INDEX_URL
            username = secret["data"]["registry-username"]
            password = secret["data"]["registry-password"]
            name = name + "-" + settings.REGISTRY_LOCATION
        else:
            return None, None, None
        auth = bytes("{}:{}".format(username, password), "UTF-8")
        docker_config = json.dumps(
            {"auths": {hostname: {"auth": base64.b64encode(auth).decode(encoding="UTF-8")}}}
        )
        return docker_config, name, True

    def _set_default_limit(self, config, ptype):
        """Set default limit for a process type."""
        if ptype not in config.limits:
            plan = LimitPlan.get_default()
            config.limits[ptype] = plan.id
            config.save(update_fields=["limits"])
        return config

    def _get_volumes_and_mounts(self, ptype, volumes):
        """Get Kubernetes volume configurations."""
        k8s_volumes, k8s_volume_mounts = [], []
        if volumes:
            for volume in volumes:
                k8s_volumes.append(
                    {"name": volume.name, "persistentVolumeClaim": {"claimName": volume.name}}
                )
                k8s_volume_mounts.append(
                    {"name": volume.name, "mountPath": volume.path.get(ptype)}
                )
        return k8s_volumes, k8s_volume_mounts

    def gather_app_settings(self, release, app_settings, ptype, replicas, volumes=None):
        """Gather deployment information, initializing a missing process limit."""
        self._set_default_limit(release.config, ptype)
        return self._gather_app_settings(release, app_settings, ptype, replicas, volumes)

    def _gather_app_settings(self, release, app_settings, ptype, replicas, volumes=None):
        """Gather deployment information without changing persisted configuration."""
        envs = self.build_env_vars(release, ptype)
        config = release.config
        if ptype not in config.limits:
            raise DryccException(
                f'Config for App {self.id} is missing a limit for ptype {ptype}')
        limit_plan = LimitPlan.objects.get(id=config.limits[ptype])
        batches = int(envs.get("DRYCC_DEPLOY_BATCHES", settings.DRYCC_DEPLOY_BATCHES))
        deploy_timeout = int(envs.get("DRYCC_DEPLOY_TIMEOUT", settings.DRYCC_DEPLOY_TIMEOUT))
        deployment_history = envs.get(
            "KUBERNETES_DEPLOYMENTS_REVISION_HISTORY_LIMIT",
            settings.KUBERNETES_DEPLOYMENTS_REVISION_HISTORY_LIMIT,
        )
        termination_grace_period_seconds = int(
            config.termination_grace_period.get(
                ptype,
                envs.get(
                    "KUBERNETES_POD_TERMINATION_GRACE_PERIOD_SECONDS",
                    settings.KUBERNETES_POD_TERMINATION_GRACE_PERIOD_SECONDS,
                ),
            )
        )
        image_pull_policy = envs.get("IMAGE_PULL_POLICY", settings.IMAGE_PULL_POLICY)
        registry = config.registry.get(ptype, {})
        image_pull_secret_name = self.image_pull_secret(
            self.id, ptype, registry, release.get_deploy_image(ptype)
        )
        routable = True if (ptype == PTYPE_WEB and app_settings.routable) else False
        volumes, volume_mounts = self._get_volumes_and_mounts(ptype, volumes)
        volumes.extend(limit_plan.pod_volumes)
        volume_mounts.extend(limit_plan.container_volume_mounts)
        return {
            "tags": config.tags.get(ptype, {}),
            "envs": envs,
            "registry": registry,
            "replicas": replicas,
            "version": release.version_name,
            "app_type": ptype,
            "resources": {"limits": limit_plan.limits, "requests": limit_plan.requests},
            "build_type": release.build.type,
            "annotations": limit_plan.annotations,
            "lifecycle": config.lifecycle.get(ptype, {}),
            "healthcheck": config.healthcheck.get(ptype, {}),
            "runtime_class_name": limit_plan.runtime_class_name,
            "dns_policy": settings.DRYCC_APP_DNS_POLICY,
            "routable": routable,
            "deploy_batches": batches,
            "restart_policy": "Always",
            "deploy_timeout": deploy_timeout,
            "deployment_revision_history_limit": deployment_history,
            "release_summary": release.summary,
            "termination_grace_period_seconds": termination_grace_period_seconds,
            "image_pull_secret_name": image_pull_secret_name,
            "image_pull_policy": image_pull_policy,
            "volumes": volumes,
            "volume_mounts": volume_mounts,
            "node_selector": limit_plan.node_selector,
            "pod_security_context": limit_plan.pod_security_context,
            "container_security_context": limit_plan.container_security_context,
        }


class AutoscaleMixin(AppBaseMixin):
    """Mixin for autoscaling operations."""

    def validate_autoscale(self, proc_type, autoscale):
        """Validate autoscale rules without changing Kubernetes."""
        if proc_type == PTYPE_RUN:
            raise DryccException("Cannot set autoscale for reserved types, procfile type is: run")
        if autoscale is not None:
            name = "{}-{}".format(self.id, proc_type)
            target = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name}}
            self.scheduler.hpa.manifest(
                self.id, name, app_type=proc_type, target=target, **autoscale)

    def autoscale(self, proc_type, autoscale):
        """Set autoscale rules for the application."""
        self.validate_autoscale(proc_type, autoscale)
        name = "{}-{}".format(self.id, proc_type)
        target = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name}}
        try:
            self.scheduler.hpa.get(self.id, name)
            if autoscale is None:
                self.scheduler.hpa.delete(self.id, name)
            else:
                manifest = self.scheduler.hpa.manifest(
                    self.id, name, app_type=proc_type, target=target, **autoscale
                )
                self.scheduler.hpa.patch(self.id, name, manifest=manifest)
        except KubeException as e:
            if isinstance(e, KubeHTTPException) and e.response.status_code == 404:
                try:
                    self.scheduler.hpa.create(
                        self.id, name, app_type=proc_type, target=target, **autoscale
                    )
                except KubeException as create_error:
                    raise ServiceUnavailable(str(create_error)) from create_error
            else:
                raise ServiceUnavailable(str(e)) from e

    def sync_autoscale(self):
        """Repair configured HPAs and remove managed HPAs no longer configured."""
        self.refresh_from_db(fields=['archived'])
        if self.archived:
            return
        desired = self.appsettings_set.latest().autoscale
        managed = self._managed_hpas()
        self._sync_desired_hpas(desired)
        self._remove_stale_hpas(desired, managed)

    def _managed_hpas(self):
        try:
            response = self.scheduler.hpa.get(self.id, labels={'heritage': 'drycc'})
        except KubeException as e:
            raise ServiceUnavailable(
                f'Could not get HPAs for App {self.id}: {e}') from e
        if response.status_code != 200:
            raise ServiceUnavailable(
                f'Could not get HPAs for App {self.id}')
        managed = {}
        for hpa in response.json().get('items', []):
            ptype = hpa.get('metadata', {}).get('labels', {}).get('type')
            if ptype:
                managed[ptype] = hpa['metadata']['name']
        return managed

    def _sync_desired_hpas(self, desired):
        for ptype, scale in desired.items():
            try:
                self.autoscale(ptype, scale)
            except Exception:
                logger.exception(
                    'Failed to sync autoscale for app %s ptype %s', self.id, ptype)
                raise

    def _remove_stale_hpas(self, desired, managed):
        for ptype, name in managed.items():
            if ptype in desired:
                continue
            try:
                self.scheduler.hpa.delete(self.id, name)
            except KubeException as e:
                if isinstance(e, KubeHTTPException) and e.response.status_code == 404:
                    continue
                raise ServiceUnavailable(str(e)) from e


class UsageMixin(AppBaseMixin):
    """Mixin for usage reporting."""

    def to_usage(
        self, timestamp: float, event_key: str | None = None, *,
        config=None, replicas=None, ptypes=None,
    ):
        """Generate usage data for billing."""
        usage = []
        config = config or self.config_set.latest()
        replicas = self.structure if replicas is None else replicas
        for ptype, scale in replicas.items():
            if ptypes is not None and ptype not in ptypes:
                continue
            plan = config.limits.get(ptype)
            usage.append(build_usage_event(
                app_id=str(self.uuid),
                workspace=self.workspace_id,
                name=plan,
                type="limits",
                unit="number",
                usage=scale,
                kwargs={"ptype": ptype},
                timestamp=timestamp,
                event_key=event_key,
            ))
        return usage


class StateMixin(AppBaseMixin):
    """Mixin for state synchronization operations."""

    def reconcile_to_k8s(self) -> None:
        """Reconcile owned Kubernetes state without maintenance model saves."""
        lock = self.lifecycle_lock()
        if not lock.acquire():
            raise ServiceUnavailable(f"could not acquire app lock for {self.id}")
        try:
            self.refresh_from_db(fields=['archived'])
            if self.archived:
                return

            # Missing initialization rows are invariant failures, not recovery work.
            self.config_set.latest()
            self.release_set.latest()
            self.appsettings_set.latest()
            self.tls_set.latest()

            operations = [('infrastructure', self._ensure_infrastructure_to_k8s)]
            operations.extend(
                ('volume', volume.reconcile_to_k8s) for volume in self.volume_set.all())
            operations.extend(
                ('service', service.reconcile_to_k8s) for service in self.service_set.all())
            operations.append(('networking', functools.partial(
                self.refresh_networking,
                issuer=True,
                certificate=True,
                gateways=True,
                routes=True,
                prune_routes=True,
            )))
            operations.extend(
                ('certificate', certificate.reconcile_to_k8s)
                for certificate in self.certificate_set.all())
            operations.extend([
                ('deployment', self.state_to_k8s),
                ('autoscale', self.sync_autoscale),
            ])

            error = None
            for stage, operation in operations:
                try:
                    operation()
                except Exception as exc:
                    if stage == 'deployment' and isinstance(exc, AlreadyExists):
                        logger.debug(
                            'App %s has a Deployment in progress; skipping repair', self.id)
                        continue
                    logger.exception(
                        'App reconciliation failed app=%s stage=%s', self.id, stage)
                    if error is None:
                        error = exc
            if error is not None:
                raise error
        finally:
            lock.release()

    def state_to_k8s(self):
        """Sync app state to Kubernetes."""
        self.refresh_from_db(fields=['archived'])
        if self.archived:
            return
        release = Release.latest(self)
        if release is None or release.build is None:
            self.log("the last release does not have a build, skipping deployment...")
            return
        ptypes = set()
        for ptype, scale in self.structure.items():
            response = self.scheduler.deployment.get(
                self.id, self.get_deploy_name(ptype), ignore_exception=True
            )
            if response.status_code == 404:
                if scale > 0:
                    ptypes.add(ptype)
            elif response.status_code != 200:
                data = response.json()
                message = "get Deployment {} for App {} returned {}: {}".format(
                    self.get_deploy_name(ptype),
                    self.id,
                    response.status_code,
                    data.get("message", ""),
                )
                self.log(message, logging.ERROR)
                raise ServiceUnavailable(message)
        if len(ptypes) == 0:
            self.log("the cluster status is the latest, skipping deployment...")
            return
        self._repair_deployments(release, ptypes)


class App(
    LifecycleMixin,
    DeployMixin,
    RunMixin,
    KubernetesMixin,
    HealthMixin,
    NetworkingMixin,
    ConfigMixin,
    AutoscaleMixin,
    UsageMixin,
    StateMixin,
    K8sReconcileMixin,
    UuidAuditedModel,
):
    """
    Application used to service requests on behalf of end-users.

    Mixin organization:
    - LifecycleMixin: create, restart
    - DeployMixin: deploy, scale, mount, pipeline, clean
    - RunMixin: one-off command execution
    - KubernetesMixin: pod/deployment/event operations
    - HealthMixin: HTTP/TCP health verification
    - NetworkingMixin: TLS, domain, gateway, and route synchronization
    - ConfigMixin: configuration and environment management
    - AutoscaleMixin: HPA autoscaling
    - UsageMixin: usage reporting
    - StateMixin: state synchronization
    """

    RESOURCE_QUOTA_NAME = 'drycc-app'
    APP_LABEL = 'drycc.dev/app'

    id = models.SlugField(max_length=63, unique=True, null=True, validators=[validate_app_id])
    uid = models.PositiveIntegerField(unique=True, editable=False)
    archived = models.BooleanField(default=False, editable=False)
    workspace = models.ForeignKey("Workspace", on_delete=models.CASCADE)
    structure = models.JSONField(default=dict, blank=True, validators=[validate_app_structure])

    class Meta:
        verbose_name = "Application"
        ordering = ["id"]

    @staticmethod
    def creation_lock(app_id):
        return AdvisoryLock(f'app:create:{app_id}')

    @staticmethod
    def is_controller_app_namespace(manifest):
        metadata = manifest.get('metadata', {})
        labels = metadata.get('labels', {})
        annotations = metadata.get('annotations', {})
        return bool(metadata.get('name')) and (
            labels.get('heritage') == 'drycc'
            and labels.get(App.APP_LABEL) == metadata['name']
            and annotations.get('app.kubernetes.io/managed-by') == 'drycc'
        )

    def _enforce_workspace_app_quota(self):
        max_apps = settings.DRYCC_WORKSPACE_MAX_APPS
        if max_apps == 0:
            return
        if not self._state.adding:
            previous_workspace_id = App.objects.filter(pk=self.pk).values_list(
                'workspace_id', flat=True).first()
            if previous_workspace_id == self.workspace_id:
                return
        lock = AdvisoryLock(f'workspace:app-quota:{self.workspace_id}')
        if not lock.acquire():
            raise ServiceUnavailable(
                f'Could not acquire App quota lock for Workspace {self.workspace_id}')
        if App.objects.filter(workspace_id=self.workspace_id).count() >= max_apps:
            raise Conflict(
                f'Workspace {self.workspace_id} cannot contain more than {max_apps} apps')

    def _rollback_create(self):
        if not self._app_created:
            return
        from api.models.usage import UsageOutbox
        try:
            with transaction.atomic():
                UsageOutbox.objects.filter(payload__app_id=str(self.pk)).delete()
                App.objects.filter(pk=self.pk).delete()
        except Exception:
            logger.exception('App creation database compensation failed for %s', self.id)
            return
        if self._namespace_created:
            self._cleanup_created_namespace()

    def _cleanup_created_namespace(self):
        try:
            response = self.scheduler.ns.get(self.id)
        except KubeHTTPException as e:
            if e.response.status_code == 404:
                return
            logger.exception('Namespace cleanup failed for %s', self.id)
            return
        except Exception:
            logger.exception('Namespace cleanup failed for %s', self.id)
            return
        try:
            if not self.is_controller_app_namespace(response.json()):
                logger.error(
                    'Namespace cleanup skipped for %s: identity metadata mismatch', self.id)
                return
            self.scheduler.ns.delete(self.id)
        except Exception:
            logger.exception('Namespace cleanup failed for %s', self.id)

    def _save_and_create(self, creating, *args, **kwargs):
        with transaction.atomic():
            if creating:
                if not self.creation_lock(self.id).acquire():
                    raise ServiceUnavailable(f'Could not acquire creation lock for App {self.id}')
                if App.objects.filter(id=self.id).exists():
                    raise AlreadyExists(f'Application {self.id} already exists')
                if self._namespace_exists():
                    self._raise_namespace_conflict()
            if not self.uid:
                self.uid = get_next_uid(App)
            self._enforce_workspace_app_quota()
            application = super().save(**kwargs)
            self._app_created = creating
            self.create(*args, creating=creating, **kwargs)
        return application

    def save(self, *args, **kwargs):
        creating = self._state.adding
        if not self.id:
            self.id = generate_app_name()
            while App.objects.filter(id=self.id).exists():
                self.id = generate_app_name()
        self._app_created = False
        self._namespace_created = False
        try:
            return self._save_and_create(creating, *args, **kwargs)
        except Exception:
            if creating:
                self._rollback_create()
            raise

    def delete(self, *args, **kwargs):
        from api.models.addon import AddonInstance
        if AddonInstance.objects.filter(app=self).exists():
            raise DryccException(
                f"App '{self.id}' has addons attached; remove them before deleting the app")
        self.log("deleting environment")
        self._delete_namespace()
        return super().delete(*args, **kwargs)

    def _delete_namespace(self):
        try:
            self.scheduler.ns.get(self.id)
        except KubeHTTPException:
            return
        try:
            self.scheduler.ns.delete(self.id)
            self._wait_namespace_deleted()
        except KubeException as e:
            raise ServiceUnavailable(
                "Could not delete Kubernetes Namespace {} " "within 30 seconds".format(self.id)
            ) from e

    def _wait_namespace_deleted(self):
        for _ in range(30):
            try:
                self.scheduler.ns.get(self.id)
            except KubeHTTPException as e:
                if e.response.status_code == 404:
                    break

    def __str__(self):
        return self.id
