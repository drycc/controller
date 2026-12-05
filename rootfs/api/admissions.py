import logging

from django.db import DatabaseError
from django.db.models import F, Func, Value, JSONField
from rest_framework.request import Request

from api import models


logger = logging.getLogger(__name__)


def _set_structure(request, app_id, ptype, replicas):
    """Best-effort replica mirror; admission must not depend on PostgreSQL."""
    if request.get('dryRun'):
        return True
    try:
        models.app.App.objects.filter(id=app_id).update(
            structure=Func(
                F("structure"),
                Value([ptype]),
                Value(replicas, JSONField()),
                function="jsonb_set",
            )
        )
    except DatabaseError:
        logger.exception(
            'Admission replica mirror failed for app %s ptype %s', app_id, ptype)
    return True


class BaseHandler(object):

    def detect(self, request: Request) -> bool:
        raise NotImplementedError()

    def handle(self, request: Request) -> bool:
        raise NotImplementedError()


class JobsStatusHandler(BaseHandler):

    def detect(self, request: Request) -> bool:
        group = request.get("resource", {}).get("group", None)
        resource = "/".join([
            request.get("resource", {}).get("resource", None),
            request.get("subResource", ""),
        ])
        if (group, resource) == ("batch", "jobs/status"):
            return True
        return False

    def handle(self, request: Request) -> bool:
        app_id = request["object"]["metadata"]["namespace"]
        ptype = request["object"]["metadata"].get("labels", {}).get("type", "")
        if not ptype:
            return True
        status = request["object"]["status"]
        replicas = request["object"]["spec"].get("replicas", 0)
        if "active" in status:
            replicas += 1
        elif "succeeded" in status or "failed" in status:
            replicas -= 1
        replicas = 0 if replicas < 0 else replicas
        return _set_structure(request, app_id, ptype, replicas)


class DeploymentsScaleHandler(BaseHandler):

    def detect(self, request: Request) -> bool:
        group = request.get("resource", {}).get("group", None)
        resource = "/".join([
            request.get("resource", {}).get("resource", None),
            request.get("subResource", ""),
        ])
        if (group, resource) == ("apps", "deployments/scale"):
            return True
        return False

    def handle(self, request: Request) -> bool:
        app_id = request["object"]["metadata"]["namespace"]
        status = request["object"].get("status") or {}
        selector = status.get("selector")
        if not selector:
            old_status = request.get("oldObject", {}).get("status") or {}
            selector = old_status.get("selector")
        if not selector:
            return True
        ptype = None
        for item in selector.split(","):
            key, value = item.split("=")
            if key == "type":
                ptype = value
        if not ptype:
            return True
        replicas = request["object"]["spec"].get("replicas", 0)
        return _set_structure(request, app_id, ptype, replicas)
