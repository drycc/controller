"""
Classes to serialize the RESTful representation of Drycc API models.
"""
import time
import json
import logging
import re
import idna

from django.conf import settings
from django.contrib.auth import get_user_model
from django.utils import timezone
from django.utils.translation import gettext_lazy
from rest_framework import serializers


from api import models
from api.validators import validate_json, validate_reserved_names
from api.models.volume import Volume
from api.models.base import PTYPE_MIN_LENGTH, PTYPE_MAX_LENGTH
from .schemas import rules
from .schemas.config import SCHEMA as CONFIG_SCHEMA
from .schemas.volumes import SCHEMA as VOLUMES_SCHEMA
from .schemas.autoscale import SCHEMA as AUTOSCALE_SCHEMA
from .schemas.healthcheck import SCHEMA as HEALTHCHECK_SCHEMA
from .schemas.dryccfile import (SCHEMA as DRYCCFILE_SCHEMA, PROCTYPE_REGEX, CONFIGKEY_REGEX)
from .schemas.gateway import PORT_SCHEMA as GATEWAY_PORT_SCHEMA
from .schemas.route import PARENT_REF_SCHEMA as ROUTE_PARENT_REF_SCHEMA
from .schemas.service import SCHEMA as SERVICE_PORTS_SCHEMA


User = get_user_model()
logger = logging.getLogger(__name__)
GATEWAY_PROTOCOL_MATCH = re.compile(r'^(HTTP|HTTPS|TCP|TLS|UDP)$')
GATEWAY_PROTOCOL_MISMATCH_MSG = (
    "the gateway protocol only supports: %s" % GATEWAY_PROTOCOL_MATCH.pattern)
ROUTE_PROTOCOL_MATCH = re.compile(r'^(HTTPRoute|TCPRoute|UDPRoute|GRPCRoute|TLSRoute)$')
ROUTE_PROTOCOL_MISMATCH_MSG = (
    "the route kind only supports: %s" % ROUTE_PROTOCOL_MATCH.pattern)
PROCTYPE_MATCH = re.compile(PROCTYPE_REGEX)
PROCTYPE_MISMATCH_MSG = "Process types can only supports: %s" % PROCTYPE_MATCH.pattern

TAGVAL_MATCH = re.compile(r'^(?:[a-zA-Z\d][-\.\w]{0,61})?[a-zA-Z\d]$')
CONFIGKEY_MATCH = re.compile(CONFIGKEY_REGEX, re.IGNORECASE)
CONFIGKEY_MISMATCH_MSG = ("Config key can only supports: %s" % CONFIGKEY_MATCH.pattern)
CONFIG_LIMITS_MISMATCH_MSG = "The limit plan {} does not exist"

TERMINATION_GRACE_PERIOD_MATCH = re.compile(r'^[0-9]*$')
TERMINATION_GRACE_PERIOD_MISMATCH_MSG = (
    "Termination Grace Period format: %s" % TERMINATION_GRACE_PERIOD_MATCH.pattern)
VOLUME_TYPE_MATCH = re.compile(r'^(%s)$' % "|".join([v[0] for v in Volume.TYPE_CHOICES]))
VOLUME_TYPE_MISMATCH_MSG = "Volume type pattern: %s" % VOLUME_TYPE_MATCH.pattern
VOLUME_SIZE_MATCH = re.compile(r'^(?P<volume>([1-9][0-9]*[gG]))$', re.IGNORECASE)
VOLUME_SIZE_MISMATCH_MSG = (
    "Volume size limit format: <number><unit> or <number><unit>/<number><unit>, "
    "where unit = G, range: %sG~%sG"
) % (settings.KUBERNETES_LIMITS_MAX_VOLUME, settings.KUBERNETES_LIMITS_MIN_VOLUME)
VOLUME_PATH_MATCH = re.compile(r'^\/([\w]+[\w-]*\/?)+$', re.IGNORECASE)
METRIC_EVERY_MATCH = re.compile(r'^[1-9][0-9]*m$')
HEALTHCHECK_MATCH = re.compile(r'^(livenessProbe|readinessProbe|startupProbe)$')
HEALTHCHECK_MISMATCH_MSG = "Healthcheck pattern: %s" % HEALTHCHECK_MATCH.pattern


def validate_port(value):
    if not str(value).isnumeric():
        raise serializers.ValidationError('port can only be a numeric value')
    elif int(value) not in range(1, 65536):
        raise serializers.ValidationError('port needs to be between 1 and 65535')
    return value


def validate_ptype(value):
    if not re.match(PROCTYPE_MATCH, value):
        raise serializers.ValidationError(PROCTYPE_MISMATCH_MSG)
    if len(value) < PTYPE_MIN_LENGTH or len(value) > PTYPE_MAX_LENGTH:
        raise serializers.ValidationError(
            "The length of ptype must be between {} and {}".format(
                PTYPE_MIN_LENGTH, PTYPE_MAX_LENGTH))
    validate_reserved_names(value)
    return value


def validate_name(value):
    NAME_REGEX = r'^(?P<name>{})$'.format(settings.NAME_REGEX)
    NAME_MATCH = re.compile(NAME_REGEX)
    NAME_MISMATCH_MSG = "name can only supports: %s" % NAME_MATCH.pattern
    if not re.match(NAME_REGEX, value):
        raise serializers.ValidationError(NAME_MISMATCH_MSG)
    if len(value) < PTYPE_MIN_LENGTH or len(value) > PTYPE_MAX_LENGTH:
        raise serializers.ValidationError(
            "The length of name must be between {} and {}".format(
                PTYPE_MIN_LENGTH, PTYPE_MAX_LENGTH))
    validate_reserved_names(value)
    return value


class JSONFieldSerializer(serializers.JSONField):
    def __init__(self, *args, **kwargs):
        self.convert_to_str = kwargs.pop('convert_to_str', True)
        super(JSONFieldSerializer, self).__init__(*args, **kwargs)

    def to_internal_value(self, data):
        """Deserialize the field's JSON data, for write operations."""
        try:
            val = json.loads(data)
        except TypeError:
            val = data
        return val

    def to_representation(self, obj):
        """Serialize the field's JSON data, for read operations."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                if v is None:  # NoneType is used to unset a value
                    continue

                try:
                    if isinstance(v, (dict, list)):
                        self.to_representation(v)
                    elif self.convert_to_str:
                        obj[k] = str(v)
                except ValueError:
                    obj[k] = v
                    # Do nothing, the validator will catch this later
        elif isinstance(obj, list):
            for i in range(len(obj)):
                obj[i] = self.to_representation(obj[i])
        return obj


class CamelCaseJSONField(JSONFieldSerializer):
    """JSONField that stores camelCase data and accepts snake_case input.

    - Input  (API -> DB):  snake_case keys -> camelCase (before validation)
    - Output (DB -> API):  camelCase keys -> snake_case
    - Storage: camelCase (Python code & K8s API unchanged)
    """

    @staticmethod
    def camel_to_snake(s):
        """camelCase -> snake_case"""
        s1 = re.sub(r'(.)([A-Z][a-z]+)', r'\1_\2', s)
        return re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', s1).lower()

    @staticmethod
    def snake_to_camel(s):
        """snake_case -> camelCase"""
        parts = s.split('_')
        return parts[0] + ''.join(x.title() for x in parts[1:])

    @classmethod
    def underscoreize(cls, data):
        """Recursively convert dict keys: camelCase -> snake_case"""
        if isinstance(data, dict):
            return {cls.camel_to_snake(k): cls.underscoreize(v) for k, v in data.items()}
        if isinstance(data, list):
            return [cls.underscoreize(i) for i in data]
        return data

    @classmethod
    def camelize(cls, data):
        """Recursively convert dict keys: snake_case -> camelCase"""
        if isinstance(data, dict):
            return {cls.snake_to_camel(k): cls.camelize(v) for k, v in data.items()}
        if isinstance(data, list):
            return [cls.camelize(i) for i in data]
        return data

    def to_internal_value(self, data):
        val = super().to_internal_value(data)
        return self.camelize(val)

    def to_representation(self, obj):
        val = super().to_representation(obj)
        return self.underscoreize(val)


class AuthSerializer(serializers.Serializer):
    username = serializers.CharField(
        label=gettext_lazy("Username"),
        required=False,
        write_only=True
    )
    password = serializers.CharField(
        label=gettext_lazy("Password"),
        style={'input_type': 'password'},
        required=False,
        trim_whitespace=False,
        write_only=True,
    )


class AuthTokenSerializer(serializers.Serializer):
    access_token = serializers.CharField()


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'email', 'username', 'password', 'first_name', 'last_name',
                  'is_superuser', 'is_staff', 'groups', 'user_permissions', 'last_login',
                  'date_joined', 'is_active']
        read_only_fields = ['id', 'is_superuser', 'is_staff', 'groups',
                            'user_permissions', 'last_login', 'date_joined', 'is_active']
        extra_kwargs = {'password': {'write_only': True}}

    @staticmethod
    def update_or_create(data):
        now = timezone.now()
        user, created = User.objects.update_or_create(
            id=data['id'],
            defaults={
                "email": data['email'],
                "username": data['username'],
                "first_name": data['first_name'],
                "last_name": data['last_name'],
                "is_staff": data['is_staff'],
                "is_active": data['is_active'],
                "is_superuser": data['is_superuser'],
                'last_login': now
            }
        )
        if created:
            user.date_joined = now
            user.set_unusable_password()
        user.save()
        return user, created


class TokenSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.base.Token` model."""

    owner = serializers.ReadOnlyField(source='owner.username')

    class Meta:
        model = models.base.Token
        fields = ['uuid', 'owner', 'alias', 'fuzzy_key', 'created', 'updated']
        read_only_fields = fields


class AdminUserSerializer(serializers.ModelSerializer):
    """Serialize admin status for a User model."""

    class Meta:
        model = User
        fields = ['username', 'is_superuser']
        read_only_fields = ['username']


class AppSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.app.App` model."""

    workspace = serializers.SlugRelatedField(
        slug_field='id',
        queryset=models.workspace.Workspace.objects.all(),
    )
    structure = serializers.JSONField(required=False)

    class Meta:
        """Metadata options for a :class:`AppSerializer`."""
        model = models.app.App
        fields = ['uuid', 'id', 'uid', 'archived', 'workspace', 'structure', 'created', 'updated']
        read_only_fields = ['uuid', 'uid', 'archived', 'created', 'updated']


class AppQuotaSerializer(serializers.Serializer):
    """Serialize the managed Kubernetes ResourceQuota for an App."""

    name = serializers.CharField()
    hard = serializers.JSONField()
    used = serializers.JSONField(default=dict)


class AppRunSerializer(serializers.Serializer):
    ptype = serializers.CharField(default='run')
    command = serializers.CharField(default='', allow_blank=True, trim_whitespace=False)
    timeout = serializers.IntegerField(default=3600)
    expires = serializers.IntegerField(default=3600)
    volumes = serializers.JSONField(required=False)


class BuildSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.build.Build` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    procfile = serializers.JSONField(required=False)
    dryccfile = serializers.JSONField(required=False)

    class Meta:
        """Metadata options for a :class:`BuildSerializer`."""
        model = models.build.Build
        fields = ['app', 'image', 'stack', 'sha', 'procfile', 'dryccfile',
                  'dockerfile', 'created', 'updated', 'uuid']

    @staticmethod
    def validate_procfile(data):
        for key, value in data.items():
            if value is None or value == "":
                raise serializers.ValidationError("Command can't be empty for process type")
            validate_ptype(key)
        return data

    @staticmethod
    def validate_dryccfile(data):
        ptypes = set()
        if data:
            validate_json(data, DRYCCFILE_SCHEMA, serializers.ValidationError)
            for pipeline in data['pipeline'].values():
                if pipeline['ptype'] in ptypes:
                    raise serializers.ValidationError("Pipeline's ptype must be unique")
                else:
                    validate_ptype(pipeline['ptype'])
                    ptypes.add(pipeline['ptype'])
        return data


class LimitSpecSerializer(serializers.ModelSerializer):
    id = serializers.CharField(required=True)
    cpu = serializers.JSONField(required=True)
    memory = serializers.JSONField(required=True)
    features = serializers.JSONField(required=True)
    disabled = serializers.BooleanField(required=True)

    class Meta:
        """Metadata options for a :class:`LimitSpecSerializer`."""
        model = models.limit.LimitSpec
        fields = ['id', 'cpu', 'memory', 'features', 'disabled']


class LimitPlanSerializer(serializers.ModelSerializer):
    id = serializers.CharField(required=True)
    spec = LimitSpecSerializer(required=True)
    cpu = serializers.IntegerField(required=True)
    memory = serializers.IntegerField(required=True)
    features = serializers.JSONField(required=True)
    disabled = serializers.BooleanField(required=True)

    class Meta:
        """Metadata options for a :class:`LimitPlanSerializer`."""
        model = models.limit.LimitSpec
        fields = ['id', 'spec', 'cpu', 'memory', 'features', 'disabled']


class HookReceiveSerializer(serializers.Serializer):
    receive_repo = serializers.CharField()
    receive_user = serializers.CharField()


class ConfigSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.config.Config` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    values = JSONFieldSerializer(required=False, binary=True)
    limits = JSONFieldSerializer(required=False, binary=True)
    lifecycle = CamelCaseJSONField(convert_to_str=False, required=False, binary=True)
    tags = JSONFieldSerializer(required=False, binary=True)
    registry = JSONFieldSerializer(required=False, binary=True)
    healthcheck = CamelCaseJSONField(convert_to_str=False, required=False, binary=True)
    routable = serializers.BooleanField(required=False)
    termination_grace_period = JSONFieldSerializer(required=False, binary=True)

    class Meta:
        """Metadata options for a :class:`ConfigSerializer`."""
        model = models.config.Config
        fields = '__all__'

    @staticmethod
    def validate_values(data):
        validate_json(data, CONFIG_SCHEMA, serializers.ValidationError)
        for item in data:
            if (
                not re.match(CONFIGKEY_MATCH, item['name']) or
                (item.get('group') and not re.match(CONFIGKEY_MATCH, item['group']))
            ):
                raise serializers.ValidationError(CONFIGKEY_MISMATCH_MSG)
            if item['value'] is None:  # use NoneType to unset an item
                continue
            # Validate PORT
            if item['name'] == 'PORT':
                if not str(item['value']).isnumeric():
                    raise serializers.ValidationError('PORT can only be a numeric value')
                elif int(item['value']) not in range(1, 65536):
                    # check if hte port is between 1 and 65535. One extra added for range()
                    # http://kubernetes.io/docs/api-reference/v1/definitions/#_v1_serviceport
                    raise serializers.ValidationError('PORT needs to be between 1 and 65535')
        return data

    @staticmethod
    def validate_limits(data):
        req_plan_ids = []
        for ptype, plan_id in data.items():
            validate_ptype(ptype)
            if plan_id is not None:
                req_plan_ids.append(plan_id)
        plan_ids = [plan.id for plan in models.limit.LimitPlan.objects.filter(
            disabled=False, id__in=req_plan_ids)]
        for req_plan_id in req_plan_ids:
            if req_plan_id not in plan_ids:
                raise serializers.ValidationError(CONFIG_LIMITS_MISMATCH_MSG.format(req_plan_id))
        return data

    @staticmethod
    def validate_termination_grace_period(data):
        for ptype, value in data.items():
            validate_ptype(ptype)
            if value is None:  # use NoneType to unset an item
                continue
            timeout = re.match(TERMINATION_GRACE_PERIOD_MATCH, str(value))
            if not timeout:
                raise serializers.ValidationError(
                    "Termination Grace Period format: <value>, where value must be a numeric")

        return data

    @staticmethod
    def validate_tags(data):
        for ptype, values in data.items():
            validate_ptype(ptype)
            for key, value in values.items():
                if value is None:  # use NoneType to unset an item
                    continue

                # split key into a prefix and name
                if '/' in key:
                    prefix, name = key.split('/')
                else:
                    prefix, name = None, key

                # validate optional prefix
                if prefix:
                    if len(prefix) > 253:
                        raise serializers.ValidationError(
                            "Tag key prefixes must 253 characters or less.")

                    for part in prefix.split('/'):
                        if not re.match(TAGVAL_MATCH, part):
                            raise serializers.ValidationError(
                                "Tag key prefixes must be DNS subdomains.")

                # validate required name
                if not re.match(TAGVAL_MATCH, name):
                    raise serializers.ValidationError(
                        "Tag keys must be alphanumeric or \"-_.\", and 1-63 characters.")

                # validate value if it isn't empty
                if value and not re.match(TAGVAL_MATCH, str(value)):
                    raise serializers.ValidationError(
                        "Tag values must be alphanumeric or \"-_.\", and 1-63 characters.")
        return data

    @staticmethod
    def validate_values_refs(data):
        for ptype, values in data.items():
            validate_ptype(ptype)
            for value in values:
                if value is None:
                    continue
                if not re.match(CONFIGKEY_MATCH, value):
                    raise serializers.ValidationError(CONFIGKEY_MISMATCH_MSG)
        return data

    @staticmethod
    def validate_registry(data):
        for ptype, values in data.items():
            validate_ptype(ptype)
            if not values:
                continue
            for key, value in values.items():
                if value is None:
                    continue
                if not re.match(CONFIGKEY_MATCH, key):
                    raise serializers.ValidationError(CONFIGKEY_MISMATCH_MSG)
        return data

    @staticmethod
    def validate_healthcheck(data):
        for ptype, healthcheck in data.items():
            validate_ptype(ptype)
            if healthcheck is None:
                continue
            for key, value in healthcheck.items():
                if value is None:
                    continue
                if not re.match(HEALTHCHECK_MATCH, key):
                    raise serializers.ValidationError(HEALTHCHECK_MISMATCH_MSG)
                validate_json(value, HEALTHCHECK_SCHEMA, serializers.ValidationError)
        return data


class ReleaseSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.release.Release` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)

    class Meta:
        """Metadata options for a :class:`ReleaseSerializer`."""
        model = models.release.Release
        fields = '__all__'


class KeySerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.key.Key` model."""

    owner = serializers.ReadOnlyField(source='owner.username')

    class Meta:
        """Metadata options for a KeySerializer."""
        model = models.key.Key
        fields = '__all__'


class DomainSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.domain.Domain` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)

    class Meta:
        """Metadata options for a :class:`DomainSerializer`."""
        model = models.domain.Domain
        fields = ['created', 'updated', 'app', 'domain', 'ptype']
        read_only_fields = ['uuid']

    @staticmethod
    def validate_domain(value):
        """
        Check that the hostname is valid
        """
        if value[-1:] == ".":
            value = value[:-1]  # strip exactly one dot from the right, if present

        if value == "*":
            raise serializers.ValidationError("Hostname can't only be a wildcard")

        labels = value.split('.')

        # Let wildcards through by not trying to validate it
        wildcard = True if labels[0] == '*' else False
        if wildcard:
            labels.pop(0)

        try:
            # IDN domain labels to ACE (IDNA2008)
            def ToACE(x): return idna.alabel(x).decode("utf-8", "strict")
            labels = list(map(ToACE, labels))
        except idna.IDNAError as e:
            raise serializers.ValidationError(
               "Hostname does not look valid, could not convert to ACE {}: {}"
               .format(value, e))

        # TLD must not only contain digits according to RFC 3696
        if labels[-1].isdigit():
            raise serializers.ValidationError('Hostname does not look valid.')

        # prepend wildcard 'label' again if removed before
        if wildcard:
            labels.insert(0, '*')

        # recreate value using ACE'd labels
        aceValue = '.'.join(labels)

        if len(aceValue) > 253:
            raise serializers.ValidationError('Hostname must be 253 characters or less.')

        if models.domain.Domain.objects.filter(domain=aceValue).exists():
            raise serializers.ValidationError(
               "The domain {} is already in use by another app".format(value))

        return aceValue

    validate_ptype = staticmethod(validate_ptype)


class ServiceSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.service.Service` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    name = serializers.CharField(max_length=63, required=True)
    ptype = serializers.CharField(required=True)
    domain = serializers.ReadOnlyField()
    ports = CamelCaseJSONField(convert_to_str=False, required=True, allow_null=False)

    class Meta:
        """Metadata options for a :class:`ServiceSerializer`."""
        model = models.service.Service
        fields = ['created', 'updated', 'app', 'name', 'ptype', 'domain', 'ports']
        read_only_fields = ['created', 'updated', 'domain']

    @staticmethod
    def validate_ports(value):
        return validate_json(value, SERVICE_PORTS_SCHEMA, serializers.ValidationError)

    def validate(self, attrs):
        attrs = super().validate(attrs)
        service = self.instance or models.service.Service(**attrs)
        new_ports = []
        for item in attrs.get("ports", service.ports):
            port, protocol = item["port"], item["protocol"]
            service.ports = new_ports
            if service.get_port(port, protocol) is not None:
                raise serializers.ValidationError({"detail": "port is occupied"})
            new_ports.append({
                "name": service.port_name(port, protocol),
                "port": port,
                "protocol": protocol,
                "targetPort": item["targetPort"],
            })
        attrs["ports"] = new_ports
        return attrs

    validate_name = staticmethod(validate_name)
    validate_ptype = staticmethod(validate_ptype)


class CertificateSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.certificate.Certificate` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    domains = serializers.ReadOnlyField()
    san = serializers.ListField(
        child=serializers.CharField(allow_blank=True, allow_null=True, required=False),
        required=False
    )

    class Meta:
        """Metadata options for CertificateSerializer."""
        model = models.certificate.Certificate
        extra_kwargs = {
            'certificate': {'write_only': True},
            'key': {'write_only': True}
        }
        read_only_fields = ['common_name', 'fingerprint', 'san', 'domains', 'subject', 'issuer']
        fields = '__all__'


class PodDeleteSerializer(serializers.Serializer):
    pod_ids = serializers.CharField()


class PodSerializer(serializers.BaseSerializer):
    name = serializers.CharField(required=False)
    state = serializers.CharField()
    type = serializers.CharField()
    release = serializers.CharField(required=False)
    started = serializers.DateTimeField(required=False)
    ready = serializers.CharField()
    restarts = serializers.IntegerField()

    def to_representation(self, obj):
        return obj


class PodDetailSerializer(serializers.Serializer):
    """Serialize pod detail data from Kubernetes API."""
    container = serializers.CharField()
    image = serializers.CharField()
    command = serializers.JSONField()
    args = serializers.JSONField()
    state = CamelCaseJSONField()
    last_state = CamelCaseJSONField()
    ready = serializers.BooleanField()
    restart_count = serializers.IntegerField()
    status = serializers.CharField()
    reason = serializers.CharField()
    message = serializers.CharField()


class DeploymentDetailSerializer(serializers.Serializer):
    """Serialize deployment detail data from Kubernetes API."""
    container = serializers.CharField()
    image = serializers.CharField()
    command = serializers.JSONField()
    args = serializers.JSONField()
    liveness_probe = CamelCaseJSONField()
    readiness_probe = CamelCaseJSONField()
    limits = serializers.JSONField()
    volume_mounts = CamelCaseJSONField()
    node_selector = serializers.JSONField()


class EventSerializer(serializers.BaseSerializer):
    reason = serializers.CharField()
    message = serializers.CharField()
    created = serializers.DateTimeField(required=False)

    def to_representation(self, obj):
        return obj


class PtypeSerializer(serializers.BaseSerializer):
    name = serializers.CharField(required=False)
    release = serializers.CharField()
    ready = serializers.CharField()
    up_to_date = serializers.CharField()
    available_replicas = serializers.CharField(required=False)
    started = serializers.DateTimeField(required=False)

    def to_representation(self, obj):
        return obj


class AppSettingsSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.appsettings.AppSettings` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    autoscale = JSONFieldSerializer(convert_to_str=False, required=False, binary=True)
    label = JSONFieldSerializer(convert_to_str=False, required=False, binary=True)

    class Meta:
        """Metadata options for a :class:`AppSettingsSerializer`."""
        model = models.appsettings.AppSettings
        fields = '__all__'

    @staticmethod
    def validate_autoscale(data):
        for ptype, autoscale in data.items():
            validate_ptype(ptype)
            if autoscale is None:
                continue
            validate_json(autoscale, AUTOSCALE_SCHEMA, serializers.ValidationError)
        return data


class TLSSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.tls.TLS` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    events = serializers.ReadOnlyField()

    class Meta:
        """Metadata options for a :class:`AppTLSSerializer`."""
        model = models.tls.TLS
        fields = '__all__'


class VolumeSerializer(serializers.ModelSerializer):
    """Serialize a :class:`~api.models.volume.Volume` model."""

    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    path = JSONFieldSerializer(required=False, binary=True)
    parameters = CamelCaseJSONField(required=False)

    class Meta:
        """Metadata options for a :class:`AppVolumeSerializer`."""
        model = models.volume.Volume
        fields = '__all__'

    def validate_size(self, data):
        # check size format
        if not re.match(VOLUME_SIZE_MATCH, data):
            raise serializers.ValidationError(VOLUME_SIZE_MISMATCH_MSG)
        # check volume size
        volume_size = int(data[:-1])
        max_volume = settings.KUBERNETES_LIMITS_MAX_VOLUME
        # The minimum limit memory is equal to the memory allocated by default
        min_volume = settings.KUBERNETES_LIMITS_MIN_VOLUME
        if volume_size < min_volume or volume_size > max_volume:
            raise serializers.ValidationError(VOLUME_SIZE_MISMATCH_MSG)
        return data.upper()

    validate_name = staticmethod(validate_name)

    @staticmethod
    def validate_path(data):
        logger.debug(f"mount validate_path data: {data}")
        new_data = {}
        for key, value in data.items():
            validate_ptype(key)
            if value is None:  # use NoneType to unset an item
                new_data[key] = value
                continue

            if not re.match(VOLUME_PATH_MATCH, str(value)):
                raise serializers.ValidationError(
                    "Volume path format: /path")
            if value.endswith("/"):
                value = value.rstrip("/")
            new_data[key] = value
        logger.debug(f"mount validate_path new_data: {new_data}")
        return new_data

    def validate_type(self, data):
        if not re.match(VOLUME_TYPE_MATCH, data):
            raise serializers.ValidationError(VOLUME_TYPE_MISMATCH_MSG)
        elif data != "csi" and not self.initial_data.get("parameters", None):
            raise serializers.ValidationError(
                "parameters cannot be empty when the type is not csi.")
        return data

    @staticmethod
    def validate_parameters(data):
        return validate_json(data, VOLUMES_SCHEMA, serializers.ValidationError)


class QuickwitMSearchSerializer(serializers.Serializer):
    index = serializers.ListField(child=serializers.CharField())


class MetricSerializer(serializers.Serializer):
    start = serializers.IntegerField(
        min_value=946656000, max_value=lambda: time.time(),
        required=False, default=lambda: int(time.time() - 3600))
    stop = serializers.IntegerField(
        min_value=946656000, max_value=4102416000,
        required=False, default=lambda: int(time.time()))
    step = serializers.IntegerField(
        min_value=1, max_value=30, required=False, default=14)
    every = serializers.CharField(max_length=50, required=False, default='5m')

    def validate(self, attrs):
        if not re.match(METRIC_EVERY_MATCH, attrs["every"]):
            raise serializers.ValidationError(
                "The format of every is:%s" % METRIC_EVERY_MATCH.pattern
            )
        interval = attrs.get("stop") - attrs.get("start")
        if interval < 0 or interval > 3600 * 24:
            raise serializers.ValidationError(
                'The start and stop intervals must be within 24 hour.'
            )
        quantity = interval / (int(attrs["every"][:-1]) * 60)
        if quantity > 100:
            raise serializers.ValidationError(
                'The amount of data requested is too large.'
            )
        return attrs


class GatewaySerializer(serializers.ModelSerializer):
    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    name = serializers.CharField(max_length=63, required=True)
    ports = serializers.JSONField(required=True)
    addresses = serializers.JSONField(read_only=True)

    class Meta:
        model = models.gateway.Gateway
        fields = ['app', 'name', 'ports', 'addresses', 'created', 'updated']

    validate_name = staticmethod(validate_name)

    @staticmethod
    def validate_protocol(value):
        if not re.match(GATEWAY_PROTOCOL_MATCH, value):
            raise serializers.ValidationError(GATEWAY_PROTOCOL_MISMATCH_MSG)
        return value

    validate_port = staticmethod(validate_port)
    validate_ptype = staticmethod(validate_ptype)

    @staticmethod
    def validate_ports(value):
        if not isinstance(value, list):
            raise serializers.ValidationError("ports must be a list")
        for item in value:
            validate_json(item, GATEWAY_PORT_SCHEMA, serializers.ValidationError)
        return value

    def validate(self, attrs):
        attrs = super().validate(attrs)
        gateway = self.instance or models.gateway.Gateway(**attrs)
        new_ports = []
        for item in attrs.get("ports", gateway.ports):
            port, protocol = item["port"], item["protocol"]
            gateway.ports = new_ports
            if not gateway._check_port(port, protocol):
                raise serializers.ValidationError({"detail": "port is occupied"})
            new_ports.append({"port": port, "protocol": protocol})
        attrs["ports"] = new_ports
        return attrs


class RouteSerializer(serializers.ModelSerializer):
    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    kind = serializers.CharField(max_length=15, required=True)
    name = serializers.CharField(max_length=63, required=True)
    rules = CamelCaseJSONField(convert_to_str=False, required=True)
    routable = serializers.BooleanField(read_only=True)
    parent_refs = serializers.JSONField(required=True)

    class Meta:
        """Metadata options for a :class:`RouteSerializer`."""
        model = models.gateway.Route
        fields = ['app', 'kind', 'name', 'rules', 'routable', 'parent_refs', 'created', 'updated']

    validate_name = staticmethod(validate_name)

    @staticmethod
    def validate_kind(value):
        if not re.match(ROUTE_PROTOCOL_MATCH, value):
            raise serializers.ValidationError(ROUTE_PROTOCOL_MISMATCH_MSG)
        return value

    def validate_rules(self, value, kind=None):
        if kind is None:
            kind = getattr(self, "initial_data", {}).get("kind", None)
        if kind:
            schema = getattr(rules, f"{kind.replace('Route', '')}_RULES_SCHEMA", rules.SCHEMA)
        else:
            schema = rules.SCHEMA
        return validate_json(value, schema, serializers.ValidationError)

    @staticmethod
    def validate_parent_refs(value):
        if not isinstance(value, list):
            raise serializers.ValidationError("parent_refs must be a list")
        for item in value:
            validate_json(item, ROUTE_PARENT_REF_SCHEMA, serializers.ValidationError)
        return value

    def validate(self, attrs):
        attrs = super().validate(attrs)
        self.validate_rules(attrs.get("rules"), kind=attrs.get("kind"))
        route = self.instance or models.gateway.Route(**attrs)
        if self.instance and self.instance.kind != attrs.get("kind"):
            raise serializers.ValidationError({"detail": "route kind cannot be changed"})
        for parent_ref in attrs.get("parent_refs", route.parent_refs):
            ok, msg = route._check_parent(parent_ref["name"], parent_ref["port"])
            if not ok:
                raise serializers.ValidationError(msg)
        return attrs


class WorkspaceSerializer(serializers.ModelSerializer):
    """Serialize Workspace model."""

    class Meta:
        model = models.workspace.Workspace
        fields = '__all__'
        read_only_fields = ['uuid', 'uid', 'created', 'updated']
        extra_kwargs = {
            'id': {'validators': [models.workspace.validate_workspace_id]},
        }

    def update(self, instance, validated_data):
        # Workspace id cannot be modified; the id field is read-only after creation.
        validated_data.pop('id', None)
        return super().update(instance, validated_data)


class WorkspaceMemberSerializer(serializers.ModelSerializer):
    """Serialize WorkspaceMember model."""
    user = serializers.ReadOnlyField(source='user.username')
    email = serializers.ReadOnlyField(source='user.email')
    workspace = serializers.ReadOnlyField(source='workspace.id')

    class Meta:
        model = models.workspace.WorkspaceMember
        fields = '__all__'
        read_only_fields = ['id', 'created', 'updated']


class WorkspaceInvitationSerializer(serializers.ModelSerializer):
    """Serialize WorkspaceInvitation model."""
    inviter = serializers.ReadOnlyField(source='inviter.username')
    workspace = serializers.ReadOnlyField(source='workspace.id')

    class Meta:
        model = models.workspace.WorkspaceInvitation
        fields = '__all__'
        read_only_fields = ['id', 'token', 'created']


class AddonClassSerializer(serializers.Serializer):
    """Serialize AddonClass data from Kubernetes CRD."""
    name = serializers.CharField(source='metadata.name', required=False)
    description = serializers.CharField(source='spec.description', required=False)
    kind = serializers.CharField(source='spec.targetResource.kind', required=False)
    storage_model = serializers.CharField(source='spec.storageModel', required=False)
    plans = CamelCaseJSONField(source='spec.plans', required=False)


class AddonInstanceSerializer(serializers.ModelSerializer):
    """Serialize AddonInstance model."""
    app = serializers.SlugRelatedField(slug_field='id', read_only=True)
    name = serializers.CharField(max_length=63, required=False)
    kind = serializers.CharField(max_length=63, required=False)
    parameters = CamelCaseJSONField(convert_to_str=False, default=dict, required=False)

    class Meta:
        model = models.addon.AddonInstance
        fields = ['name', 'app', 'plan', 'kind',
                  'multiplier', 'parameters', 'created', 'updated']
        read_only_fields = ['multiplier', 'created', 'updated']
