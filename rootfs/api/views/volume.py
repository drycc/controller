"""
Volume views.
"""
from django.db import transaction
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.response import Response

from api import models, serializers
from api.exceptions import DryccException
from api.views.app import AppFilterViewSet
from api.tasks import mount_app


class AppVolumesViewSet(AppFilterViewSet):
    """RESTful views for volumes apps with collaborators."""
    model = models.volume.Volume
    serializer_class = serializers.VolumeSerializer

    def get_object(self):
        volume = get_object_or_404(models.volume.Volume,
                                   app__id=self.kwargs['id'],
                                   name=self.kwargs['name'])
        self.check_object_permissions(self.request, volume)
        return volume

    def expand(self, request, **kwargs):
        volume = self.get_object()
        if 'size' not in request.data:
            raise DryccException("size is a required field")
        serializer = self.get_serializer(volume, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        volume.expand(serializer.validated_data['size'])
        serializer = self.get_serializer(volume, many=False)
        return Response(serializer.data)

    def destroy(self, request, **kwargs):
        volume = self.get_object()
        app = self.get_app()
        is_subset = set(volume.path.keys()).issubset(set(app.ptypes))
        if volume.path != {} and is_subset:
            raise DryccException("this volume is mounting")
        volume.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    def path(self, request, *args, **kwargs):
        path = request.data.get('path')
        if path is None:
            raise DryccException("path is a required field")
        else:
            path = serializers.VolumeSerializer().validate_path(path)
        volume = self.get_object()
        ptypes = [_ for _ in path.keys() if _ not in volume.app.ptypes]
        if ptypes:
            raise DryccException("process type {} is not included in procfile".
                                 format(','.join(ptypes)))
        if set(path.items()).issubset(set(volume.path.items())):
            raise DryccException("mount path not changed")
        volume.check_path(path)

        app = self.get_app()
        transaction.on_commit(lambda: mount_app.delay(
            app.id, self.request.user.id, str(volume.pk), path))
        serializer = self.get_serializer(volume, many=False)
        return Response(serializer.data)
