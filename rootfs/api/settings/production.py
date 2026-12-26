"""
Django settings for the Drycc project.
"""
import sys
import uuid
import json
import random
import string
import os.path
import dj_database_url


def randstr(k):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=k))


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE_DIR, 'apps_extra'))

# drycc controller app version.
VERSION = os.environ.get('VERSION', uuid.uuid1().hex[:8])

# A boolean that turns on/off debug mode.
# https://docs.djangoproject.com/en/1.11/ref/settings/#debug
DEBUG = os.environ.get('DRYCC_DEBUG', 'false').lower() == "true"

# If set to True, Django's normal exception handling of view functions
# will be suppressed, and exceptions will propagate upwards
# https://docs.djangoproject.com/en/1.11/ref/settings/#debug-propagate-exceptions
DEBUG_PROPAGATE_EXCEPTIONS = False

# Silence two security messages around SSL as router takes care of them
# https://docs.djangoproject.com/en/1.11/ref/checks/#security
SILENCED_SYSTEM_CHECKS = [
    'security.W004',
    'security.W008',
    'security.W012',
    'security.W016',
]

CONN_MAX_AGE = 60 * 3

# SECURITY: change this to allowed fqdn's to prevent host poisioning attacks
# https://docs.djangoproject.com/en/1.11/ref/settings/#allowed-hosts
ALLOWED_HOSTS = ['*']

# Local time zone for this installation. Choices can be found here:
# http://en.wikipedia.org/wiki/List_of_tz_zones_by_name
# although not all choices may be available on all operating systems.
# In a Windows environment this must be set to your system time zone.
TIME_ZONE = os.environ.get('TZ', 'UTC')

# Language code for this installation. All choices can be found here:
# http://www.i18nguy.com/unicode/language-identifiers.html
LANGUAGE_CODE = 'en-us'

# If you set this to False, Django will make some optimizations so as not
# to load the internationalization machinery.
# https://docs.djangoproject.com/en/1.11/ref/settings/#use-i18n
USE_I18N = False

# If you set this to False, Django will not format dates, numbers and
# calendars according to the current locale.
USE_L10N = True

# If you set this to False, Django will not use timezone-aware datetimes.
USE_TZ = True

# Manage templates
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [
            # insert your TEMPLATE_DIRS here
            os.path.join(BASE_DIR, "templates"),
        ],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                "django.contrib.auth.context_processors.auth",
                "django.template.context_processors.debug",
                "django.template.context_processors.i18n",
                "django.template.context_processors.media",
                "django.template.context_processors.request",
                "django.template.context_processors.tz",
                "django.contrib.messages.context_processors.messages"
            ],
        },
    },
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'api.middleware.DjangoAPIVersionMiddleware',
]

ROOT_URLCONF = 'drycc.urls'

# Python dotted path to the WSGI application used by Django's runserver.
WSGI_APPLICATION = 'api.wsgi.application'

INSTALLED_APPS = (
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.humanize',
    'django.contrib.messages',
    'django.contrib.sessions',
    # Third-party apps
    'corsheaders',
    'gunicorn',
    'rest_framework',
    'social_django',
    # Drycc apps
    'api'
)

AUTH_USER_MODEL = "api.User"
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

AUTHENTICATION_BACKENDS = (
    "django.contrib.auth.backends.ModelBackend",
    "api.apps_extra.social_core.backends.DryccOIDC",
)
LOGIN_URL = '/v2/auth/login/'

# Security settings
CORS_ORIGIN_ALLOW_ALL = True
CORS_ALLOW_HEADERS = (
    'content-type',
    'accept',
    'origin',
    'Authorization',
    'Host',
)

CORS_EXPOSE_HEADERS = (
    'DRYCC_API_VERSION',
    'DRYCC_PLATFORM_VERSION',
)

X_FRAME_OPTIONS = 'DENY'
CSRF_COOKIE_HTTPONLY = False
CSRF_COOKIE_SAMESITE = None
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_BROWSER_XSS_FILTER = True
SESSION_COOKIE_SECURE = os.environ.get('SESSION_COOKIE_SECURE', 'false').lower() == "true"
CSRF_COOKIE_SECURE = os.environ.get('CSRF_COOKIE_SECURE', 'false').lower() == "true"


# Honor HTTPS from a trusted proxy
# see https://docs.djangoproject.com/en/1.11/ref/settings/#secure-proxy-ssl-header
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')

# standard datetime format used for logging, model timestamps, etc.
DRYCC_DATETIME_FORMAT = '%Y-%m-%dT%H:%M:%SZ'

REST_FRAMEWORK = {
    'DATETIME_FORMAT': DRYCC_DATETIME_FORMAT,
    'DEFAULT_MODEL_SERIALIZER_CLASS': 'rest_framework.serializers.ModelSerializer',
    'DEFAULT_PERMISSION_CLASSES': (
        'rest_framework.permissions.IsAuthenticated',
    ),
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'api.authentication.DryccAuthentication',
    ),
    'DEFAULT_RENDERER_CLASSES': (
        'rest_framework.renderers.JSONRenderer',
    ),
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.LimitOffsetPagination',
    'PAGE_SIZE': 100,
    'TEST_REQUEST_DEFAULT_FORMAT': 'json',
    'EXCEPTION_HANDLER': 'api.exceptions.custom_exception_handler',
    'DEFAULT_THROTTLE_CLASSES': [
        'rest_framework.throttling.AnonRateThrottle',
        'rest_framework.throttling.UserRateThrottle'
    ],
    'DEFAULT_THROTTLE_RATES': {
        'anon': os.environ.get('DRYCC_CONTROLLER_THROTTLE_RATES_ANON', '30/min'),
        'user': os.environ.get('DRYCC_CONTROLLER_THROTTLE_RATES_USER', '60/min'),
    }
}

# URLs that end with slashes are ugly
APPEND_SLASH = False

# See http://docs.djangoproject.com/en/dev/topics/logging for
# more details on how to customize your logging configuration.
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'root': {'level': 'DEBUG' if DEBUG else 'WARN'},
    'formatters': {
        'verbose': {
            'format': '%(levelname)s %(asctime)s %(module)s %(process)d %(thread)d %(message)s'
        },
        'simple': {
            'format': '%(levelname)s %(message)s'
        },
    },
    'filters': {
        'require_debug_false': {
            '()': 'django.utils.log.RequireDebugFalse'
        },
        'require_debug_true': {
            '()': 'django.utils.log.RequireDebugTrue'
        }
    },
    'handlers': {
        'null': {
            'level': 'DEBUG',
            'class': 'logging.NullHandler',
        },
        'console': {
            'level': 'DEBUG',
            'class': 'logging.StreamHandler',
            'formatter': 'simple'
        }
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'filters': ['require_debug_true'],
            'propagate': True,
        },
        'django.db.backends': {
            'handlers': ['console'],
            'level': 'DEBUG',
            'filters': ['require_debug_true'],
            'propagate': False,
        },
        'django.request': {
            'handlers': ['console'],
            'level': 'WARNING',
            'filters': ['require_debug_true'],
            'propagate': True,
        },
        'api': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': True,
        },
        'scheduler': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': True,
        },
    }
}
TEST_RUNNER = 'api.tests.SilentDjangoTestSuiteRunner'

# drycc controller runner(api, metric, mutate)
RUNNER = os.environ.get('DRYCC_CONTROLLER_RUNNER', 'api')

# names which apps cannot reserve for routing
RESERVED_NAME_PATTERNS_PATH = os.environ.get(
    'RESERVED_NAME_PATTERNS_PATH', '/etc/controller/reserved-name-patterns.txt')
if os.path.exists(RESERVED_NAME_PATTERNS_PATH):
    with open(RESERVED_NAME_PATTERNS_PATH) as f:
        RESERVED_NAME_PATTERNS = [line.strip() for line in f if line.strip()]
else:
    RESERVED_NAME_PATTERNS = [r"^drycc(?:-[\w-]+)?$", r"^kube(?:-[\w-]+)?$", r"^default$"]

# the k8s namespace in which the controller and workflow were installed.
WORKFLOW_NAMESPACE = os.environ.get('WORKFLOW_NAMESPACE', 'drycc')

WORKSPACE_NAMESPACE_PREFIX = os.environ.get('WORKSPACE_NAMESPACE_PREFIX', 'drycc-workspace-')

# default scheduler settings
SCHEDULER_MODULE = 'scheduler'
SCHEDULER_URL = "https://{}:{}".format(
    os.environ.get('KUBERNETES_SERVICE_HOST', 'kubernetes.default'),
    os.environ.get('KUBERNETES_SERVICE_PORT', '443'),
)

K8S_API_VERIFY_TLS = os.environ.get('K8S_API_VERIFY_TLS', 'true').lower() == "true"

# drycc victoriametrics url
DRYCC_VICTORIAMETRICS_URL = os.environ.get('DRYCC_VICTORIAMETRICS_URL', '')

# drycc metrics config file
DRYCC_METRICS_CONFIG = {}
DRYCC_METRICS_CONFIG_PATH = os.environ.get(
    'DRYCC_METRICS_CONFIG_PATH', '/etc/controller/metrics.json')
if os.path.exists(DRYCC_METRICS_CONFIG_PATH):
    with open(DRYCC_METRICS_CONFIG_PATH) as fd:
        DRYCC_METRICS_CONFIG = json.load(fd)
DRYCC_METRICS_EXPIRY = int(os.environ.get('DRYCC_METRICS_EXPIRY', '20'))
DRYCC_METRICS_INTERVAL = os.environ.get('DRYCC_METRICS_INTERVAL', '5m')

# drycc volume template
DRYCC_VOLUME_TEMPLATE = {}
DRYCC_VOLUME_TEMPLATE_PATH = os.environ.get(
    'DRYCC_VOLUME_TEMPLATE_PATH', '/etc/controller/volume-template.json')
if os.path.exists(DRYCC_VOLUME_TEMPLATE_PATH):
    with open(DRYCC_VOLUME_TEMPLATE_PATH) as fd:
        DRYCC_VOLUME_TEMPLATE = fd.read()

# drycc volume claim template
DRYCC_VOLUME_CLAIM_TEMPLATE = {}
DRYCC_VOLUME_CLAIM_TEMPLATE_PATH = os.environ.get(
    'DRYCC_VOLUME_CLAIM_TEMPLATE_PATH', '/etc/controller/volume-claim-template.json')
if os.path.exists(DRYCC_VOLUME_CLAIM_TEMPLATE_PATH):
    with open(DRYCC_VOLUME_CLAIM_TEMPLATE_PATH) as fd:
        DRYCC_VOLUME_CLAIM_TEMPLATE = fd.read()

# drycc network policy template
DRYCC_NETWORK_POLICY_TEMPLATE = {}
DRYCC_NETWORK_POLICY_TEMPLATE_PATH = os.environ.get(
    'DRYCC_NETWORK_POLICY_TEMPLATE_PATH', '/etc/controller/network-policy-template.json')
if os.path.exists(DRYCC_NETWORK_POLICY_TEMPLATE_PATH):
    with open(DRYCC_NETWORK_POLICY_TEMPLATE_PATH) as fd:
        DRYCC_NETWORK_POLICY_TEMPLATE = fd.read()

# drycc resource quota template
DRYCC_RESOURCE_QUOTA_TEMPLATE = {}
DRYCC_RESOURCE_QUOTA_TEMPLATE_PATH = os.environ.get(
    'DRYCC_RESOURCE_QUOTA_TEMPLATE_PATH', '/etc/controller/resource-quota-template.json')
if os.path.exists(DRYCC_RESOURCE_QUOTA_TEMPLATE_PATH):
    with open(DRYCC_RESOURCE_QUOTA_TEMPLATE_PATH) as fd:
        DRYCC_RESOURCE_QUOTA_TEMPLATE = fd.read()

# drycc volume usage template
DRYCC_VOLUME_USAGE_TEMPLATE = ""
DRYCC_VOLUME_USAGE_TEMPLATE_PATH = os.environ.get(
    'DRYCC_VOLUME_USAGE_TEMPLATE_PATH', '/etc/controller/volume-usage-template.promql')
if os.path.exists(DRYCC_VOLUME_USAGE_TEMPLATE_PATH):
    with open(DRYCC_VOLUME_USAGE_TEMPLATE_PATH) as fd:
        DRYCC_VOLUME_USAGE_TEMPLATE = fd.read()

# drycc network usage template
DRYCC_NETWORK_USAGE_TEMPLATE = ""
DRYCC_NETWORK_USAGE_TEMPLATE_PATH = os.environ.get(
    'DRYCC_NETWORK_USAGE_TEMPLATE_PATH', '/etc/controller/network-usage-template.promql')
if os.path.exists(DRYCC_NETWORK_USAGE_TEMPLATE_PATH):
    with open(DRYCC_NETWORK_USAGE_TEMPLATE_PATH) as fd:
        DRYCC_NETWORK_USAGE_TEMPLATE = fd.read()

# drycc app replica usage template
DRYCC_APP_REPLICA_USAGE_TEMPLATE = ""
DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH = os.environ.get(
    'DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH',
    '/etc/controller/app-replica-usage-template.promql')
if os.path.exists(DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH):
    with open(DRYCC_APP_REPLICA_USAGE_TEMPLATE_PATH) as fd:
        DRYCC_APP_REPLICA_USAGE_TEMPLATE = fd.read()

# Django secret key
SECRET_KEY = os.environ.get('DRYCC_SECRET_KEY', randstr(64))

# Drycc cert key
CERT_KEY_PATH = os.environ.get('DRYCC_CERT_KEY_PATH', '/etc/controller/cert/key')
if os.path.exists(CERT_KEY_PATH):
    with open(CERT_KEY_PATH) as f:
        CERT_KEY = f.read()
else:
    CERT_KEY = None

IMAGE_PULL_POLICY = os.environ.get('IMAGE_PULL_POLICY', "IfNotPresent")

# apply task size
DRYCC_APPLY_TASKS = int(os.environ.get('DRYCC_APPLY_TASKS', '20'))

# Drycc filer image
# Provide get and put operations for `drycc volumes:client`
DRYCC_FILER_IMAGE = os.environ.get('DRYCC_FILER_IMAGE', 'registry.drycc.dev/drycc/filer:canary')
DRYCC_FILER_IMAGE_PULL_POLICY = os.environ.get('DRYCC_FILER_IMAGE_PULL_POLICY', 'IfNotPresent')
DRYCC_FILER_DURATION = int(os.environ.get('DRYCC_FILER_DURATION', '3600'))

# Define a global default on how many pods to bring up and then
# take down sequentially during a deploy
# Defaults to None, the default is to deploy to as many nodes as
# the application has been instructed to run on
# Can also be overwritten on per app basis if desired
DRYCC_DEPLOY_BATCHES = int(os.environ.get('DRYCC_DEPLOY_BATCHES', 0))

# For old style deploys (RCs) defines how long each batch
# (as defined by DRYCC_DEPLOY_BATCHES) can take before giving up
# For Kubernetes Deployments it is part of the global timeout
# where it roughly goes BATCHES * TIMEOUT = global timeout
DRYCC_DEPLOY_TIMEOUT = int(os.environ.get('DRYCC_DEPLOY_TIMEOUT', 120))

# the timeout of the pipeline run phase
DRYCC_PILELINE_RUN_TIMEOUT = int(os.environ.get('DRYCC_PILELINE_RUN_TIMEOUT', 3600))

try:
    DRYCC_DEPLOY_HOOK_URLS = os.environ['DRYCC_DEPLOY_HOOK_URLS'].split(',')
except KeyError:
    DRYCC_DEPLOY_HOOK_URLS = []

DRYCC_DEPLOY_HOOK_SECRET_KEY = os.environ.get('DRYCC_DEPLOY_HOOK_SECRET_KEY', None)

DRYCC_APP_GATEWAY_CLASS = os.environ.get('DRYCC_APP_GATEWAY_CLASS', "")

DRYCC_APP_STORAGE_CLASS = os.environ.get('DRYCC_APP_STORAGE_CLASS', "")

DRYCC_APP_DNS_POLICY = os.environ.get('DRYCC_APP_DNS_POLICY', "")

DRYCC_WORKSPACE_MAX_APPS = int(os.environ.get('DRYCC_WORKSPACE_MAX_APPS', '10'))
if DRYCC_WORKSPACE_MAX_APPS < 0:
    raise ValueError('DRYCC_WORKSPACE_MAX_APPS must be greater than or equal to zero')

DRYCC_APP_POD_EXEC_TIMEOUT = int(os.environ.get('DRYCC_APP_POD_EXEC_TIMEOUT', "3600"))

KUBERNETES_DEPLOYMENTS_REVISION_HISTORY_LIMIT = os.environ.get(
    'KUBERNETES_DEPLOYMENTS_REVISION_HISTORY_LIMIT', None)

# How long k8s waits for a pod to finish work after a SIGTERM before sending SIGKILL
KUBERNETES_POD_TERMINATION_GRACE_PERIOD_SECONDS = int(os.environ.get(
    'KUBERNETES_POD_TERMINATION_GRACE_PERIOD_SECONDS', 30))
# Minimum Stroage Volume limit, units are represented in Gigabytes(G)
KUBERNETES_LIMITS_MIN_VOLUME = int(os.environ.get('KUBERNETES_LIMITS_MIN_VOLUME', 1))
# Max Stroage Volume limit, units are represented in Gigabytes(G)
KUBERNETES_LIMITS_MAX_VOLUME = int(os.environ.get('KUBERNETES_LIMITS_MAX_VOLUME', 1024 * 16))

KUBERNETES_JOB_MAX_TTL_SECONDS_AFTER_FINISHED = int(os.environ.get(
    'KUBERNETES_JOB_MAX_TTL_SECONDS_AFTER_FINISHED', '7200'
))

# registry settings
REGISTRY_LOCATION = os.environ.get('DRYCC_REGISTRY_LOCATION', 'on-cluster')
REGISTRY_SECRET_PREFIX = os.environ.get('DRYCC_REGISTRY_SECRET_PREFIX', 'private-registry')

DRYCC_DATABASE_URL = os.environ.get('DRYCC_DATABASE_URL', 'postgres://postgres:@:5432/drycc')
DATABASES = {
    'default': dj_database_url.config(default=DRYCC_DATABASE_URL)
}

# database replica setting
DRYCC_DATABASE_REPLICA_URL = os.environ.get('DRYCC_DATABASE_REPLICA_URL', None)
if DRYCC_DATABASE_REPLICA_URL is not None:
    DATABASES["replica"] = dj_database_url.config(default=DRYCC_DATABASE_REPLICA_URL)

# database routers
# Implements: 'api.routers.DefaultReplicaRouter'
DATABASE_ROUTERS = [r for r in os.environ.get('DRYCC_DATABASE_ROUTERS', '').split(',') if r]

# regex for validating app names, domain names, and other names that are used in routing and dns.
APP_URL_REGEX = '[a-z0-9-]+'
DOMAIN_URL_REGEX = r'\**\.?[-\._\w]+'
NAME_REGEX = r'[a-z0-9]+(\-[a-z0-9]+)*'

# email settings
EMAIL_HOST = os.environ.get('EMAIL_HOST', '')
EMAIL_PORT = os.environ.get('EMAIL_PORT', '')
DEFAULT_FROM_EMAIL = os.environ.get('DEFAULT_FROM_EMAIL', '')
EMAIL_HOST_USER = os.environ.get('EMAIL_HOST_USER', '')
EMAIL_HOST_PASSWORD = os.environ.get('EMAIL_HOST_PASSWORD', '')
EMAIL_USE_TLS = os.environ.get('EMAIL_USE_TLS', 'false').lower() == "true"
EMAIL_USE_SSL = os.environ.get('EMAIL_USE_SSL', 'false').lower() == "true"

# Certificate issuer mode for per-app TLS. One of selfSigned, acme, external.
# external disables automatic issuance and expects operator-provided Secrets.
DRYCC_CERTIFICATE_ISSUER = os.environ.get('DRYCC_CERTIFICATE_ISSUER', 'acme')

# Oauth settings
DRYCC_PASSPORT_URL = os.environ.get('DRYCC_PASSPORT_URL', 'https://127.0.0.1:8000')
DRYCC_REGISTER_URL = os.environ.get(
    'DRYCC_REGISTER_URL',
    f'{DRYCC_PASSPORT_URL}/user/registration'
)

LOGIN_REDIRECT_URL = os.environ.get(
    'LOGIN_REDIRECT_URL',
    f'{DRYCC_PASSPORT_URL}/user/login/done/',
)

# social auth settings
SOCIAL_AUTH_DRYCC_KEY = os.environ.get(
    "DRYCC_PASSPORT_KEY",
    os.environ.get("SOCIAL_AUTH_DRYCC_KEY", ""),
)
SOCIAL_AUTH_DRYCC_SECRET = os.environ.get(
    'DRYCC_PASSPORT_SECRET',
    os.environ.get("SOCIAL_AUTH_DRYCC_SECRET", ""),
)
SOCIAL_AUTH_DRYCC_OIDC_ENDPOINT = os.environ.get(
    'SOCIAL_AUTH_DRYCC_OIDC_ENDPOINT',
    f'{DRYCC_PASSPORT_URL}/oauth'
)
SOCIAL_AUTH_DRYCC_USE_PKCE = True
SOCIAL_AUTH_DRYCC_REQUESTS_TIMEOUT = 30
SOCIAL_AUTH_JSONFIELD_ENABLED = True
SOCIAL_AUTH_PIPELINE = (
    'social_core.pipeline.social_auth.social_details',
    'social_core.pipeline.social_auth.social_uid',
    'social_core.pipeline.social_auth.social_user',
    'social_core.pipeline.user.get_username',
    'social_core.pipeline.social_auth.associate_by_email',
    'api.apps_extra.social_core.pipelines.update_or_create',
    'social_core.pipeline.social_auth.associate_user',
    'social_core.pipeline.social_auth.load_extra_data',
    'social_core.pipeline.user.user_details',
)
DRYCC_CACHE_USER_TIME = int(os.environ.get('DRYCC_CACHE_USER_TIME', 30 * 60))

# OIDC scopes to request from the provider.
# The provider must be configured to allow these scopes for the Grafana client.
DRYCC_PASSPORT_SCOPES = os.environ.get('DRYCC_PASSPORT_SCOPES', '')

# Rate limit for invitation emails: max LIMIT emails per WINDOW seconds per recipient address
DRYCC_INVITATION_EMAIL_LIMIT = int(os.environ.get('DRYCC_INVITATION_EMAIL_LIMIT', 5))
DRYCC_INVITATION_EMAIL_TIMEOUT = int(os.environ.get('DRYCC_INVITATION_EMAIL_TIMEOUT', 3600))

# Cache Valkey Configuration
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": os.environ.get('DRYCC_VALKEY_URL', 'redis://:@127.0.0.1:6379'),
    }
}

# Quickwit Configuration
QUICKWIT_INDEXER_URL = os.environ.get('QUICKWIT_INDEXER_URL', None)
QUICKWIT_SEARCHER_URL = os.environ.get('QUICKWIT_SEARCHER_URL', None)
QUICKWIT_LOG_INDEX_PREFIX = os.environ.get('QUICKWIT_LOG_INDEX_PREFIX', None)

# Workflow-manager Configuration Options
# for example https://manager.drycc.dev/v1/clusters/{cluster_id}
WORKFLOW_MANAGER_URL = os.environ.get('WORKFLOW_MANAGER_URL', None)
DRYCC_USAGE_OUTBOX_RETENTION_SECONDS = int(os.environ.get(
    'DRYCC_USAGE_OUTBOX_RETENTION_SECONDS', 604800))
DRYCC_APP_USAGE_LOOKBACK_HOURS = int(os.environ.get(
    'DRYCC_APP_USAGE_LOOKBACK_HOURS', '24'))
DRYCC_APP_REPLICA_SYNC_BATCH_SIZE = int(os.environ.get(
    'DRYCC_APP_REPLICA_SYNC_BATCH_SIZE', '200'))
