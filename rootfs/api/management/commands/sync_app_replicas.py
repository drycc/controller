import json
import logging

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection

from api.exceptions import DryccException
from api.models.app import App
from scheduler import KubeException

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Synchronize managed Kubernetes replicas into App.structure."""

    def add_arguments(self, parser):
        parser.add_argument(
            '--batch-size', type=int,
            help='Number of App updates per SQL statement; defaults to the '
                 'DRYCC_APP_REPLICA_SYNC_BATCH_SIZE setting.')

    def handle(self, *args, **options):
        batch_size = options['batch_size']
        if batch_size is None:
            batch_size = settings.DRYCC_APP_REPLICA_SYNC_BATCH_SIZE
        if batch_size < 1:
            raise CommandError('--batch-size must be at least 1')
        scanned, changed, failed = self.sync_app_replicas(batch_size)
        unchanged = scanned - changed - failed
        self.stdout.write(
            'app replica sync: scanned={} changed={} unchanged={} failed={}'.format(
                scanned, changed, unchanged, failed))
        if failed:
            raise CommandError('App replica sync completed with errors')

    def sync_app_replicas(self, batch_size):
        scanned = changed = failed = 0
        updates = []
        apps = App.objects.using('default').filter(
            archived=False).select_related('workspace').only(
                'uuid', 'id', 'structure', 'archived', 'workspace__id').order_by('pk')
        for app in apps.iterator(chunk_size=batch_size):
            scanned += 1
            try:
                changes = self._collect_changes(
                    app.structure, self._deployment_items(app))
            except (DryccException, KubeException, KeyError, TypeError, ValueError):
                logger.exception('App replica read failed for %s', app.id)
                failed += 1
                continue
            if changes:
                for ptype, (old, new) in changes.items():
                    logger.info(
                        'app replica sync app=%s ptype=%s old=%s new=%s',
                        app.id, ptype, old, new)
                updates.append(self._update_row(app, changes))
            if len(updates) >= batch_size:
                changed += self._flush_updates(updates)
                updates = []
        if updates:
            changed += self._flush_updates(updates)
        return scanned, changed, failed

    @staticmethod
    def _deployment_items(app):
        try:
            response = app.scheduler.deployment.get(
                app.id, labels={'heritage': 'drycc'}, ignore_exception=True)
        except KubeException as error:
            raise DryccException(
                'get Deployments for {} failed: {}'.format(app.id, error)) from error
        if response.status_code != 200:
            data = response.json()
            raise DryccException(
                'get Deployments for {} returned {}: {}'.format(
                    app.id, response.status_code, data.get('message', '')))
        items = response.json().get('items', [])
        if not isinstance(items, list):
            raise DryccException(
                'get Deployments for {} returned invalid items'.format(app.id))
        return items

    @staticmethod
    def _collect_changes(structure, items):
        changes = {}
        for item in items:
            ptype = item.get('metadata', {}).get('labels', {}).get('type')
            if ptype not in structure:
                continue
            replicas = item.get('spec', {}).get('replicas')
            if isinstance(replicas, bool) or not isinstance(replicas, int) or replicas < 0:
                raise ValueError(
                    'Deployment {} has invalid replicas: {!r}'.format(ptype, replicas))
            if structure[ptype] != replicas:
                changes[ptype] = (structure[ptype], replicas)
        return changes

    @staticmethod
    def _update_row(app, changes):
        patch = {ptype: new for ptype, (_, new) in changes.items()}
        expected = {ptype: old for ptype, (old, _) in changes.items()}
        return str(app.uuid), patch, expected, []

    @staticmethod
    def _flush_updates(updates):
        placeholders = []
        parameters = []
        for app_uuid, patch, expected, missing in updates:
            placeholders.append('(%s::uuid, %s::jsonb, %s::jsonb, %s::text[])')
            parameters.extend((
                app_uuid,
                json.dumps(patch),
                json.dumps(expected),
                missing,
            ))
        table = connection.ops.quote_name(App._meta.db_table)
        sql = """
            UPDATE {table} AS app
            SET structure = app.structure || patch.patch
            FROM (VALUES {values}) AS patch(uuid, patch, expected, missing_keys)
            WHERE app.uuid = patch.uuid
              AND app.archived = FALSE
              AND app.structure @> patch.expected
              AND NOT app.structure ?| patch.missing_keys
              AND app.structure IS DISTINCT FROM (app.structure || patch.patch)
        """.format(table=table, values=', '.join(placeholders))
        with connection.cursor() as cursor:
            cursor.execute(sql, parameters)
            return cursor.rowcount
