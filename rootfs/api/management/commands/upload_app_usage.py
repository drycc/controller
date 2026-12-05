import logging
import math
import random
from datetime import datetime, timedelta, timezone as dt_timezone

from asgiref.sync import async_to_sync
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from api import monitor
from api.exceptions import DryccException
from api.models.app import App
from api.models.base import PTYPE_RUN
from api.models.config import Config
from api.models.usage import UsageOutbox
from api.usage import enqueue_usage

logger = logging.getLogger(__name__)

HOUR = 3600


class Command(BaseCommand):
    """Enroll hourly App limits Usage in the durable outbox."""

    def add_arguments(self, parser):
        parser.add_argument(
            '--lookback-hours', type=int,
            help='Number of complete hours to scan for missing replica Usage.')
        parser.add_argument(
            '--start', type=int,
            help='First complete-hour Unix timestamp to backfill.')
        parser.add_argument(
            '--end', type=int,
            help='Exclusive complete-hour Unix timestamp to backfill.')

    def handle(self, *args, **options):
        manager_url = settings.WORKFLOW_MANAGER_URL
        if not manager_url or not manager_url.strip():
            return

        hours, current_hour = self._hour_range(options)
        failed = self._process_replica_hours(hours)
        if self._enqueue_run_usage(current_hour):
            failed = True

        if failed:
            raise CommandError('App Usage enrollment completed with errors')
        self.stdout.write('done')

    def _hour_range(self, options):
        now = timezone.now()
        current_hour = int(now.timestamp()) // HOUR * HOUR
        start, end = options.get('start'), options.get('end')
        if (start is None) != (end is None):
            raise CommandError('--start and --end must be supplied together')
        if start is not None:
            if start % HOUR or end % HOUR:
                raise CommandError('--start and --end must be whole UTC hours')
            if start >= end or end > current_hour:
                raise CommandError('--start/--end must describe complete hours')
            return range(start, end, HOUR), current_hour

        lookback = options.get('lookback_hours')
        if lookback is None:
            lookback = settings.DRYCC_APP_USAGE_LOOKBACK_HOURS
        if lookback < 1:
            raise CommandError('--lookback-hours must be at least 1')
        return range(current_hour - lookback * HOUR, current_hour, HOUR), current_hour

    def _process_replica_hours(self, hours):
        hours = list(hours)
        apps = list(App.objects.using('default').all())
        if not apps:
            return False

        latest = max(hours, default=None)
        failed = False
        for hour in hours:
            try:
                if self._process_replica_hour(hour, apps, hour == latest):
                    failed = True
            except Exception:
                logger.exception('App replica Usage failed for hour %s', hour)
                failed = True
        return failed

    def _process_replica_hour(self, hour, apps, reconcile_existing=False):
        hour_end = datetime.fromtimestamp(hour + HOUR, tz=dt_timezone.utc)
        candidates, failed = self._replica_candidates(hour, hour_end, apps)
        if not candidates:
            return failed

        if reconcile_existing:
            to_observe = self._group_candidates(candidates)
        else:
            to_observe = self._missing_candidates(candidates)
        if not to_observe:
            return failed

        events = []
        events_failed = False
        for batch in self._chunks(to_observe.items(), 1000):
            apps_by_namespace = {
                app.id: (app, config, ptypes)
                for _, (app, config, ptypes) in batch
            }
            try:
                items = async_to_sync(monitor.query_app_replica_usage)(
                    list(apps_by_namespace), hour, hour + HOUR)
            except Exception:
                logger.exception('App replica metrics unavailable for hour %s', hour)
                events_failed = True
                continue
            batch_events, batch_failed = self._replica_events(
                hour, apps_by_namespace, items)
            events.extend(batch_events)
            events_failed = events_failed or batch_failed
        if self._enqueue_events(events):
            events_failed = True
        return failed or events_failed

    def _replica_candidates(self, hour, hour_end, apps):
        configs = {}
        for config in Config.objects.using('default').filter(
                app__in=apps, created__lte=hour_end).order_by(
                    'app_id', '-created'):
            configs.setdefault(config.app_id, config)
        candidates = {}
        failed = False
        for app in apps:
            if app.updated > hour_end:
                logger.warning(
                    'Skipping app %s replica Usage for hour %s: app attribution changed',
                    app.id, hour)
                continue
            config = configs.get(app.pk)
            if config is None:
                continue
            ptypes = [ptype for ptype in config.limits if ptype != PTYPE_RUN]
            if not ptypes:
                continue
            try:
                placeholder = app.to_usage(
                    hour, config=config,
                    replicas={ptype: 0 for ptype in ptypes},
                    ptypes=set(ptypes),
                )
            except (DryccException, ValueError):
                logger.exception(
                    'Cannot build app %s replica Usage for hour %s', app.id, hour)
                failed = True
                continue
            for event in placeholder:
                candidates[event['identifier']] = (
                    app, config, event['kwargs']['ptype'])
        return candidates, failed

    @staticmethod
    def _group_candidates(candidates):
        grouped = {}
        for app, config, ptype in candidates.values():
            grouped.setdefault(app.pk, (app, config, set()))[2].add(ptype)
        return grouped

    @staticmethod
    def _missing_candidates(candidates):
        existing = set(UsageOutbox.objects.using('default').filter(
            identifier__in=candidates).values_list('identifier', flat=True))
        missing = {}
        for identifier, (app, config, ptype) in candidates.items():
            if identifier not in existing:
                missing.setdefault(app.pk, (app, config, set()))[2].add(ptype)
        return missing

    def _replica_events(self, hour, apps_by_namespace, items):
        observed = self._observed_replicas(items, hour)
        events = []
        failed = False
        for namespace, (app, config, ptypes) in apps_by_namespace.items():
            for ptype in ptypes:
                deployment = app.get_deploy_name(ptype)
                replicas = observed.get((namespace, deployment))
                if replicas is None:
                    logger.error(
                        'App replica metric missing for %s/%s in hour %s',
                        namespace, deployment, hour)
                    failed = True
                    continue
                events.extend(app.to_usage(
                    hour, config=config,
                    replicas={ptype: replicas}, ptypes={ptype},
                ))
        return events, failed

    @staticmethod
    def _observed_replicas(items, hour):
        observed = {}
        for item in items:
            try:
                namespace = item['metric']['namespace']
                deployment = item['metric']['deployment']
                timestamp = int(float(item['value'][0]))
                value = float(item['value'][1])
                if not math.isfinite(value) or not value.is_integer() or value < 0:
                    raise ValueError('replica count must be a non-negative integer')
                if timestamp < hour or timestamp > hour + HOUR:
                    raise ValueError('metric timestamp is outside the target hour')
                replicas = int(value)
            except (KeyError, IndexError, TypeError, ValueError):
                logger.exception('Invalid app replica metric: %r', item)
                continue
            key = (namespace, deployment)
            observed[key] = max(replicas, observed.get(key, replicas))
        return observed

    def _enqueue_run_usage(self, current_hour):
        events = []
        for app in App.objects.using('default').all():
            if PTYPE_RUN in app.structure:
                config = Config.objects.using('default').filter(app=app).latest()
                events.extend(app.to_usage(
                    current_hour, config=config, ptypes={PTYPE_RUN}))
        return self._enqueue_events(events)

    @staticmethod
    def _chunks(values, size):
        values = list(values)
        return (values[index:index + size] for index in range(0, len(values), size))

    def _enqueue_events(self, events):
        failed = False
        for start in range(0, len(events), 1000):
            if self._enqueue_chunk(events[start:start + 1000]):
                failed = True
        return failed

    def _enqueue_chunk(self, events):
        if not events:
            return False
        try:
            enqueue_usage(
                events,
                available_at=timezone.now() + timedelta(
                    seconds=random.randint(1, HOUR)),
            )
            return False
        except DryccException as error:
            if len(events) == 1:
                logger.error(
                    'App Usage enrollment conflict for %s: %s',
                    events[0].get('identifier'), error)
                return True
            middle = len(events) // 2
            first = self._enqueue_chunk(events[:middle])
            second = self._enqueue_chunk(events[middle:])
            return first or second
