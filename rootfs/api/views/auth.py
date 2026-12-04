"""
Authentication views.
"""
import json
import uuid
from django.contrib.auth import REDIRECT_FIELD_NAME
from django.http import HttpResponse
from django.shortcuts import redirect
from django.views.decorators.csrf import csrf_exempt
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import AllowAny
from rest_framework.viewsets import GenericViewSet

from api import models, serializers
from api.apps_extra.social_core.backends import OauthCacheManager
from social_django.utils import psa
from social_django.views import _do_login


oauth_cache_manager = OauthCacheManager()
NAMESPACE = 'social'


@csrf_exempt
@psa('{0}:complete'.format(NAMESPACE))
def auth(request, backend):
    from api.apps_extra.social_core.actions import do_auth
    return do_auth(request.backend, redirect_name=REDIRECT_FIELD_NAME)


@csrf_exempt
@psa('{0}:complete'.format(NAMESPACE))
def complete(request, backend, *args, **kwargs):
    """Authentication complete view"""
    from api.apps_extra.social_core.actions import do_complete
    return do_complete(request.backend, _do_login, user=None,
                       redirect_name=REDIRECT_FIELD_NAME, request=request,
                       *args, **kwargs)


class AuthLoginView(GenericViewSet):
    permission_classes = (AllowAny, )

    def login(self, request, *args, **kwargs):
        key = uuid.uuid4().hex
        return self._create_browser_response(key)

    def _create_browser_response(self, key):
        uri = self.request.build_absolute_uri()
        return redirect(f"{uri[0:uri.find(self.request.path)]}/v2/login/drycc/?key={key}")


class AuthTokenView(GenericViewSet):
    """Exchange OAuth code for Drycc API token."""
    permission_classes = (AllowAny, )
    serializer_class = serializers.AuthTokenSerializer

    def token(self, request, *args, **kwargs):
        if 'key' in self.kwargs:
            oauth = oauth_cache_manager.get_token(self.kwargs['key'])
        else:
            try:
                oauth = json.loads(request.body.decode("utf8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValidationError('Invalid JSON body') from exc
            input_serializer = self.get_serializer(data=oauth)
            input_serializer.is_valid(raise_exception=True)
        if oauth and 'access_token' in oauth:
            user = oauth_cache_manager.get_user(oauth['access_token'])
            alias = request.query_params.get('alias', '')
            token = models.base.Token(owner=user, alias=alias, oauth=oauth)
            token.save()
            return HttpResponse(json.dumps(
                {"uuid": str(token.uuid), "token": token.key, "username": user.username}))
        return HttpResponse(status=404)
