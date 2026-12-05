import random
import time
from collections import namedtuple
from typing import Iterator, AsyncGenerator

import aiohttp
from django.conf import settings
from django.template import Template, Context

from api.models.app import App


query_last_metrics_promql_tpl = Template("""
last_over_time({__name__=~"{{metrics}}",namespace="{{namespace}}"}[{{duration}}])
""")


async def query_prom(url, params) -> list[tuple[dict[str, str], int]]:
    async with aiohttp.ClientSession() as session:
        async with session.get(url, params=params) as response:
            if response.status != 200:
                return []
            response_json = await response.json()
            if response_json['status'] != 'success':
                return []
            return response_json['data']['result']


VMTenant = namedtuple('VMTenant', ['account_id', 'project_id'])
DEFAULT_CACHE_VALUE = (None, -1)


async def build_metric_sample(name, labels_str, value, cache, cache_lock):
    if not labels_str or name not in settings.DRYCC_METRICS_CONFIG:
        return None
    fields = set(settings.DRYCC_METRICS_CONFIG[name])
    labels = {}
    for pair in labels_str.strip(" {}").split(','):
        if '=' not in pair:
            continue
        key, label_value = pair.split('=', 1)
        if key in fields:
            labels[key] = label_value.strip(' "')
    app_id = labels.get("namespace", labels.get(settings.DRYCC_METRICS_CONFIG[name][0]))
    if not app_id:
        return None
    async with cache_lock:
        tenant, timeout = cache.get(app_id, DEFAULT_CACHE_VALUE)
        if tenant is None or time.time() > timeout:
            app = await App.objects.select_related('workspace').filter(id=app_id).afirst()
            tenant = VMTenant(app.workspace.uid, app.uid) if app else None
            cache[app_id] = (tenant, time.time() + random.randint(600, 1200))
    if tenant is None:
        return None
    labels.update({'vm_account_id': tenant.account_id, 'vm_project_id': tenant.project_id})
    return "%s{%s} %s\n" % (
        name, ",".join([f'{key}="{label_value}"' for key, label_value in labels.items()]), value)


async def last_metrics(namespace) -> AsyncGenerator[Iterator, str]:
    if not settings.DRYCC_METRICS_CONFIG:
        return
    url = f"{settings.DRYCC_VICTORIAMETRICS_URL}/api/v1/query"
    promql = query_last_metrics_promql_tpl.render(Context({
        "metrics": '|'.join(settings.DRYCC_METRICS_CONFIG.keys()),
        "namespace": namespace,
        "duration": settings.DRYCC_METRICS_INTERVAL
    }))
    for item in await query_prom(url, {"query": promql, "start": int(time.time() - 60)}):
        yield '%s{%s} %s\n' % (
            item['metric']['__name__'],
            ','.join([
                f'{key}="{value}"' for key, value in item['metric'].items()
                if key in settings.DRYCC_METRICS_CONFIG[item['metric']['__name__']]
            ]),
            item['value'][1]
        )


async def query_volume_usage(namespaces: Iterator[str], start: int, stop: int
                             ) -> list[tuple[dict[str, str], int]]:
    if not settings.DRYCC_VICTORIAMETRICS_URL:
        return []
    url = f"{settings.DRYCC_VICTORIAMETRICS_URL}/api/v1/query"
    promql = Template(settings.DRYCC_VOLUME_USAGE_TEMPLATE).render(Context({
        "namespaces": "|".join(namespaces)
    }))
    return await query_prom(url, {"query": promql, "start": start, "end": stop})


async def query_network_usage(namespaces: Iterator[str], start: int, stop: int
                              ) -> list[tuple[dict[str, str], int]]:
    url = f"{settings.DRYCC_VICTORIAMETRICS_URL}/api/v1/query"
    promql = Template(settings.DRYCC_NETWORK_USAGE_TEMPLATE).render(Context({
        "namespaces": "|".join(namespaces),
        "duration": f"{stop-start}s"
    }))
    return await query_prom(url, {"query": promql, "start": start, "end": stop})


async def query_app_replica_usage(namespaces: Iterator[str], start: int, stop: int
                                  ) -> list[tuple[dict[str, str], int]]:
    if not settings.DRYCC_VICTORIAMETRICS_URL or not settings.DRYCC_APP_REPLICA_USAGE_TEMPLATE:
        return []
    url = f"{settings.DRYCC_VICTORIAMETRICS_URL}/api/v1/query"
    promql = Template(settings.DRYCC_APP_REPLICA_USAGE_TEMPLATE).render(Context({
        "namespaces": "|".join(namespaces),
        "duration": f"{stop-start}s"
    }))
    return await query_prom(url, {"query": promql, "start": start, "end": stop})
