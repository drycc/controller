"""
App and release views.
"""
import re
from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.http import Http404
from rest_framework import filters, status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response
from django.shortcuts import get_object_or_404

from api import models, serializers
from api.exceptions import DryccException
from api.viewsets import BaseAppViewSet


class AppFilterViewSet(BaseAppViewSet):
    """A viewset for objects which are attached to an application."""

    def get_app(self):
        app = get_object_or_404(models.app.App, id=self.kwargs['id'])
        self.check_object_permissions(self.request, app)
        return app

    def get_queryset(self, app=None, **kwargs):
        app = app or self.get_app()
        return self.model.objects.filter(app=app)

    def get_object(self, **kwargs):
        app = get_object_or_404(models.app.App, id=self.kwargs['id'])
        obj = self.get_queryset(app=app, **kwargs).latest('created')
        obj.app = app
        self.check_object_permissions(self.request, obj)
        return obj

    def create(self, request, **kwargs):
        # resolve app and check permissions before request validation
        self.app = self.get_app()
        return super().create(request, **kwargs)

    def perform_create(self, serializer):
        serializer.save(app=self.app)


class ReleasableViewSet(AppFilterViewSet):
    """A viewset for application resources which affect the release cycle."""

    def get_object(self):
        """Retrieve the object based on the latest release's value"""
        app = get_object_or_404(models.app.App, id=self.kwargs['id'])
        version = self.request.query_params.get('version', '').lower().strip('v')
        if re.search("^[0-9]+$", version):
            release = get_object_or_404(
                models.release.Release, app=app, version=int(version))
        else:
            release = models.release.Release.latest(app)
        obj = getattr(release, self.model.__name__.lower())
        permission_obj = obj if obj is not None else release
        permission_obj.app = app
        self.check_object_permissions(self.request, permission_obj)
        return obj


class AppViewSet(BaseAppViewSet):
    """A viewset for interacting with App objects."""
    model = models.app.App
    lookup_value_regex = settings.APP_URL_REGEX
    filter_backends = [filters.SearchFilter]
    search_fields = ['^id', ]
    serializer_class = serializers.AppSerializer

    def list(self, request, *args, **kwargs):
        queryset = self.filter_queryset(self.get_queryset())
        workspace = request.query_params.get('workspace')
        if workspace:
            workspace_obj = get_object_or_404(models.workspace.Workspace, id=workspace)
            if not workspace_obj.has_member(request.user):
                raise PermissionDenied(f"You are not a member of workspace '{workspace_obj.id}'")
            queryset = queryset.filter(workspace=workspace_obj)
        page = self.paginate_queryset(queryset)
        if page is not None:
            serializer = self.get_serializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        serializer = self.get_serializer(queryset, many=True)
        return Response(serializer.data)

    @action(detail=True, methods=['get'])
    def quota(self, request, **kwargs):
        app = self.get_object()
        quota = app.quota
        if quota is None:
            raise Http404(f'ResourceQuota {app.RESOURCE_QUOTA_NAME} does not exist')
        serializer = serializers.AppQuotaSerializer({
            'name': quota['metadata']['name'],
            'hard': quota.get('spec', {}).get('hard', {}),
            'used': quota.get('status', {}).get('used', {}),
        })
        return Response(serializer.data)

    @action(detail=True, methods=['post'])
    def run(self, request, **kwargs):
        app = self.get_object()
        input_serializer = serializers.AppRunSerializer(data=request.data)
        input_serializer.is_valid(raise_exception=True)
        data = input_serializer.validated_data
        ptype = data['ptype']
        command = data['command'].split()
        timeout = data['timeout']
        expires = data['expires']
        if expires == 0 or expires > settings.KUBERNETES_JOB_MAX_TTL_SECONDS_AFTER_FINISHED:
            expires = settings.KUBERNETES_JOB_MAX_TTL_SECONDS_AFTER_FINISHED
        if not command:
            raise DryccException('command is a required field, or it can be defined in Procfile')
        release = models.release.Release.latest(app)
        if release is None or release.build is None:
            raise DryccException('no build available, please deploy a release')
        volumes = data.get('volumes')
        if volumes:
            volumes = serializers.VolumeSerializer().validate_path(volumes)
        app.run(self.request.user, release.get_deploy_image(ptype),
                command=release.get_deploy_command(ptype), args=command, volumes=volumes,
                timeout=timeout, expires=expires)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @action(detail=True, methods=['post'])
    def archive(self, request, **kwargs):
        app = self.get_object()
        if not app.workspace.has_member(request.user, role='admin'):
            raise PermissionDenied("you must be an admin of the current workspace")
        app.archive()
        return Response(status=status.HTTP_204_NO_CONTENT)

    @action(detail=True, methods=['post'])
    def unarchive(self, request, **kwargs):
        app = self.get_object()
        if not app.workspace.has_member(request.user, role='admin'):
            raise PermissionDenied("you must be an admin of the current workspace")
        app.unarchive()
        return Response(status=status.HTTP_204_NO_CONTENT)

    def perform_create(self, serializer):
        workspace = serializer.validated_data['workspace']
        self.check_object_permissions(self.request, workspace)
        serializer.save()

    def update(self, request, *args, **kwargs):
        app = self.get_object()
        if not app.workspace.has_member(request.user, role='admin'):
            raise PermissionDenied("you must be an admin of the current workspace")
        workspace = request.data.get('workspace', '')
        if not workspace:
            raise ValidationError("workspace is required")
        workspace = get_object_or_404(
            models.workspace.Workspace.objects.filter(workspacemember__user=request.user),
            id=workspace,
        )
        if not workspace.has_member(request.user, role='admin'):
            raise PermissionDenied("you must be an admin of the target workspace")
        self.check_object_permissions(self.request, workspace)
        app.transfer_to(workspace)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @transaction.atomic
    def destroy(self, request, *args, **kwargs):
        return super().destroy(request, *args, **kwargs)


class BuildViewSet(ReleasableViewSet):
    """A viewset for interacting with Build objects."""
    model = models.build.Build
    serializer_class = serializers.BuildSerializer

    def perform_create(self, serializer):
        image = serializer.validated_data['image']
        if re.match(r'^(localhost|127\.0\.0\.1)(:\d+)?/', image):
            raise DryccException('image must not use the loopback address')
        build = serializer.save(app=self.app)
        build.create_release(self.request.user)


class ConfigViewSet(ReleasableViewSet):
    """A viewset for interacting with Config objects."""
    model = models.config.Config
    serializer_class = serializers.ConfigSerializer

    def create(self, request, **kwargs):
        if self.request.query_params.get('merge', 'true').lower() == 'true':
            return super().create(request, **kwargs)
        values = self.get_serializer().validate_values(request.data.get('values'))
        config = self.model.replace_values(self.get_app(), values, self.request.user)
        data = self.get_serializer(config).data
        headers = self.get_success_headers(data)
        return Response(data, status=status.HTTP_201_CREATED, headers=headers)

    def perform_create(self, serializer):
        config = self.model(app=self.app, **serializer.validated_data)
        config.publish(self.request.user)
        serializer.instance = config

    def destroy(self, request, **kwargs):
        values_refs = self.get_serializer().validate_values_refs(
            request.data.get('values_refs', {}))
        if not values_refs or not values_refs.values():
            raise DryccException("ptype or groups is required")

        self.model.remove_values_refs(self.get_app(), values_refs, self.request.user)
        return Response(status=status.HTTP_200_OK)


class ReleaseViewSet(AppFilterViewSet):
    """A viewset for interacting with Release objects."""
    model = models.release.Release
    serializer_class = serializers.ReleaseSerializer

    def get_object(self, **kwargs):
        """Get release by version always"""
        app = get_object_or_404(models.app.App, id=self.kwargs['id'])
        qs = self.get_queryset(app=app, **kwargs)
        release = get_object_or_404(qs, version=self.kwargs['version'])
        release.app = app
        self.check_object_permissions(self.request, release)
        return release

    def get_queryset(self, **kwargs):
        ptypes = self.request.query_params.get('ptypes', '').strip()
        queryset = super().get_queryset(**kwargs)
        if ptypes:
            queryset = queryset.filter(Q(
                deployed_ptypes__contains=[
                    ptype.lower() for ptype in re.split(r"\W+", ptypes)]))
        return queryset

    def deploy(self, request, **kwargs):
        """Deploy the latest release"""
        latest_release = self.get_app().release_set.latest()

        force_deploy = request.data.get("force", False)
        ptypes = set(
            [ptype for ptype in request.data.get("ptypes", "").split(",") if ptype])
        latest_release.deploy_selected(ptypes, force_deploy)
        return Response(status=status.HTTP_204_NO_CONTENT)

    def rollback(self, request, **kwargs):
        """
        Create a new release as a copy of the state of the compiled slug and config vars of a
        previous release.
        """
        latest_release = models.release.Release.latest(self.get_app())
        ptypes = set(
            [ptype for ptype in request.data.get("ptypes", "").split(",") if ptype])
        ptypes = latest_release.app.check_ptypes(ptypes)
        new_release = latest_release.rollback(
            request.user, ptypes, request.data.get('version', None))
        response = {'version': new_release.version}
        return Response(response, status=status.HTTP_201_CREATED)
