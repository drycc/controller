"""
Gateway and route views.
"""
from django.db import transaction
from django.shortcuts import get_object_or_404
from rest_framework import filters, status
from rest_framework.response import Response

from api import models, serializers
from api.views.app import AppFilterViewSet


class GatewayViewSet(AppFilterViewSet):
    """A viewset for interacting with Gateway objects."""
    model = models.gateway.Gateway
    filter_backends = [filters.SearchFilter]
    search_fields = ['^id', ]
    serializer_class = serializers.GatewaySerializer

    def get_object(self):
        app = get_object_or_404(models.app.App, id=self.kwargs['id'])
        gateway = get_object_or_404(app.gateway_set, name=self.kwargs["name"])
        gateway.app = app
        self.check_object_permissions(self.request, gateway)
        return gateway

    def upsert(self, request, **kwargs):
        name = kwargs["name"]
        gateway = self.get_app().gateway_set.filter(name=name).first()
        created = gateway is None
        serializer = self.get_serializer(instance=gateway, data=request.data)
        serializer.is_valid(raise_exception=True)
        if not serializer.validated_data["ports"]:
            if gateway is not None:
                gateway.delete()
            return Response(status=status.HTTP_204_NO_CONTENT)

        gateway = serializer.save(app=self.get_app(), name=name)
        http_status = (
            status.HTTP_201_CREATED if created else status.HTTP_200_OK)
        return Response(self.get_serializer(gateway).data, status=http_status)


class RouteViewSet(AppFilterViewSet):
    """A viewset for interacting with Route objects."""
    model = models.gateway.Route
    filter_backends = [filters.SearchFilter]
    search_fields = ['^id', ]
    serializer_class = serializers.RouteSerializer

    def get_object(self):
        app = get_object_or_404(models.app.App, id=self.kwargs['id'])
        route = get_object_or_404(app.route_set, name=self.kwargs["name"])
        route.app = app
        self.check_object_permissions(self.request, route)
        return route

    @transaction.atomic
    def upsert(self, request, **kwargs):
        name = kwargs["name"]
        route = self.get_app().route_set.filter(name=name).first()
        created = route is None
        serializer = self.get_serializer(instance=route, data=request.data)
        serializer.is_valid(raise_exception=True)
        route = serializer.save(app=self.get_app(), name=name)
        http_status = (
            status.HTTP_201_CREATED if created else status.HTTP_200_OK)
        return Response(self.get_serializer(route).data, status=http_status)
