"""Canonical Usage events, transactional outbox enrollment, and delivery.

The pure factory is the shared call surface for App, Volume, Gateway, network,
and metric producers. Every result has exactly the nine Usage wire fields and a
stable SHA-256 identifier over canonical identity material. Producers enroll
those events in PostgreSQL before a commit hook triggers Celery delivery.

The measured ``usage`` is deliberately excluded from the identifier. Outbox
enrollment therefore rejects reuse of an identifier with a different canonical
payload rather than overwriting the original event.
"""

import hashlib
import json
import logging
import math
import random
import re
import uuid
from datetime import datetime, timedelta

import requests
from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from api.clients import ManagerAPI
from api.exceptions import DryccException
from api.models.usage import UsageOutbox
from api.tasks import send_usage


logger = logging.getLogger(__name__)

_USAGE_TYPES = frozenset({'limits', 'network', 'volume', 'gateway'})
_USAGE_UNITS = frozenset({'number', 'bytes'})
_USAGE_RESULT_STATUSES = frozenset({'accepted', 'pending', 'duplicate', 'rejected'})
_RETRYABLE_HTTP_STATUSES = frozenset({401, 403, 408, 425, 429})


class _InvalidUsageResponse(Exception):
    """A successful Manager response does not cover the request exactly once."""


def _normalize_uuid(value, field):
    try:
        return str(uuid.UUID(str(value)))
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError(f'{field} must be a valid UUID') from error


def _normalize_usage(value):
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError as error:
            raise ValueError('usage must be a finite, non-negative number') from error
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError('usage must be a finite, non-negative number')
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError('usage must be a finite, non-negative number')
    if value < 0:
        raise ValueError('usage must be a finite, non-negative number')
    return value


def _normalize_timestamp(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError('timestamp must be a finite, non-negative number')
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError('timestamp must be a finite, non-negative number')
    if value < 0:
        raise ValueError('timestamp must be a finite, non-negative number')
    return int(value)


def _validate_name(value):
    if not isinstance(value, str) or not value:
        raise ValueError('name must be a non-empty string')
    return value


def _validate_choice(value, field, choices):
    if not isinstance(value, str) or value not in choices:
        raise ValueError(f'{field} must be one of: {", ".join(sorted(choices))}')
    return value


def _build_usage_payload(
    *, app_id, workspace, name, type, unit, usage, kwargs, timestamp,
):
    if not isinstance(kwargs, dict):
        raise ValueError('kwargs must be an object')
    return {
        'app_id': _normalize_uuid(app_id, 'app_id'),
        'workspace': _normalize_uuid(workspace, 'workspace'),
        'name': _validate_name(name),
        'type': _validate_choice(type, 'type', _USAGE_TYPES),
        'unit': _validate_choice(unit, 'unit', _USAGE_UNITS),
        'usage': _normalize_usage(usage),
        'kwargs': kwargs,
        'timestamp': _normalize_timestamp(timestamp),
    }


def build_usage_event(
    *,
    app_id: str,
    workspace: str,
    name: str,
    type: str,
    unit: str,
    usage: float | int | str,
    kwargs: dict,
    timestamp: float | int,
    event_key: str | None = None,
) -> dict:
    """Validate, normalize, and identify one canonical Usage event."""
    event = _build_usage_payload(
        app_id=app_id, workspace=workspace, name=name, type=type, unit=unit,
        usage=usage, kwargs=kwargs, timestamp=timestamp,
    )
    material = {key: value for key, value in event.items() if key != 'usage'}
    if event_key is not None:
        material['event_key'] = event_key
    canonical = json.dumps(
        material, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    event['identifier'] = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    return event


def _canonical_usage_payload(payload):
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def _validate_enrollment_event(event):
    fields = {
        'app_id', 'workspace', 'name', 'type', 'unit', 'usage', 'kwargs',
        'timestamp', 'identifier',
    }
    if not isinstance(event, dict) or set(event) != fields:
        raise ValueError(f'Usage event must contain exactly: {", ".join(sorted(fields))}')
    payload = _build_usage_payload(**{
        key: value for key, value in event.items() if key != 'identifier'
    })
    identifier = event['identifier']
    if not isinstance(identifier, str) or re.fullmatch(r'[0-9a-f]{64}', identifier) is None:
        raise ValueError('Usage event identifier must be a lowercase SHA-256 hex digest')
    payload['identifier'] = identifier
    return payload


def _assert_matching_payload(row, payload):
    if _canonical_usage_payload(row.payload) != _canonical_usage_payload(payload):
        raise DryccException(
            f'Usage identifier {row.identifier} already exists with a different payload')


def enqueue_usage(
    events: list[dict], *, available_at: datetime | None = None,
) -> list[UsageOutbox]:
    """Persist one canonical batch and trigger delivery only after commit."""
    manager_url = settings.WORKFLOW_MANAGER_URL
    if not manager_url or not manager_url.strip():
        return []
    if not events:
        return []
    if len(events) > 1000:
        raise DryccException('Usage batches cannot contain more than 1000 events')

    payloads = [_validate_enrollment_event(event) for event in events]
    unique_payloads = {}
    for payload in payloads:
        existing = unique_payloads.get(payload['identifier'])
        if existing is not None:
            if _canonical_usage_payload(existing) != _canonical_usage_payload(payload):
                raise DryccException(
                    f"Usage identifier {payload['identifier']} has conflicting payloads")
            continue
        unique_payloads[payload['identifier']] = payload

    with transaction.atomic():
        rows = {
            row.identifier: row
            for row in UsageOutbox.objects.select_for_update().filter(
                identifier__in=unique_payloads)
        }
        for identifier, row in rows.items():
            _assert_matching_payload(row, unique_payloads[identifier])

        new_payloads = [
            payload for identifier, payload in unique_payloads.items()
            if identifier not in rows
        ]
        if new_payloads:
            due_at = available_at if available_at is not None else timezone.now()
            UsageOutbox.objects.bulk_create(
                [UsageOutbox(identifier=payload['identifier'], payload=payload,
                             available_at=due_at) for payload in new_payloads],
                ignore_conflicts=True,
            )
            rows = {
                row.identifier: row
                for row in UsageOutbox.objects.select_for_update().filter(
                    identifier__in=unique_payloads)
            }
            for identifier, row in rows.items():
                _assert_matching_payload(row, unique_payloads[identifier])

    if new_payloads:
        transaction.on_commit(lambda: send_usage.delay(), robust=True)
    return [rows[payload['identifier']] for payload in payloads]


def _claim_pending_usage(limit):
    if limit <= 0:
        return []
    now = timezone.now()
    with transaction.atomic():
        claimed = list(
            UsageOutbox.objects.select_for_update(skip_locked=True).filter(
                status='pending', available_at__lte=now,
            ).order_by('available_at', 'created')[:min(limit, 1000)]
        )
        UsageOutbox.objects.filter(pk__in=[row.pk for row in claimed]).update(
            attempts=F('attempts') + 1,
            available_at=now + timedelta(minutes=10),
        )
    for row in claimed:
        row.attempts += 1
    return claimed


def _apply_usage_results(claimed, results):
    delivered = 0
    now = timezone.now()
    with transaction.atomic():
        for row in claimed:
            result = results[row.identifier]
            if result == 'rejected':
                UsageOutbox.objects.filter(
                    pk=row.pk, status='pending', attempts=row.attempts,
                ).update(status='failed', last_error='Dashboard rejected event')
            else:
                delivered += UsageOutbox.objects.filter(
                    pk=row.pk, status='pending', attempts=row.attempts,
                ).update(
                    status='delivered', delivered_at=now, last_error='',
                )
    logger.info(
        'Usage results applied: identifiers=%s statuses=%s count=%d attempts=%s',
        [row.identifier for row in claimed],
        [results[row.identifier] for row in claimed],
        delivered,
        [row.attempts for row in claimed],
    )
    return delivered


def _retry_at(attempts):
    base = min(3600, 60 * 2 ** min(max(attempts - 1, 0), 6))
    return timezone.now() + timedelta(seconds=min(3600, base + random.uniform(0, 60)))


def _retry_claimed_usage(claimed, error_summary):
    with transaction.atomic():
        for row in claimed:
            UsageOutbox.objects.filter(
                pk=row.pk, status='pending', attempts=row.attempts,
            ).update(available_at=_retry_at(row.attempts), last_error=error_summary[:2048])
    logger.warning(
        'Usage delivery retry: identifiers=%s count=%d attempts=%s error=%s',
        [row.identifier for row in claimed], len(claimed),
        [row.attempts for row in claimed], error_summary[:2048],
    )


def _fail_claimed_usage(claimed, error_summary):
    with transaction.atomic():
        for row in claimed:
            UsageOutbox.objects.filter(
                pk=row.pk, status='pending', attempts=row.attempts,
            ).update(status='failed', last_error=error_summary[:2048])
    logger.error(
        'Usage delivery failed: identifiers=%s count=%d attempts=%s error=%s',
        [row.identifier for row in claimed], len(claimed),
        [row.attempts for row in claimed], error_summary[:2048],
    )


def _validate_usage_results(claimed, body):
    if not isinstance(body, dict) or not isinstance(body.get('results'), list):
        raise _InvalidUsageResponse('response must contain a results array')
    expected = {row.identifier for row in claimed}
    results = {}
    for result in body['results']:
        if not isinstance(result, dict):
            raise _InvalidUsageResponse('every result must be an object')
        identifier = result.get('identifier')
        status = result.get('status')
        if not isinstance(identifier, str) or identifier not in expected:
            raise _InvalidUsageResponse('response contains an unknown identifier')
        if identifier in results:
            raise _InvalidUsageResponse('response contains a duplicate identifier')
        if not isinstance(status, str) or status not in _USAGE_RESULT_STATUSES:
            raise _InvalidUsageResponse('response contains an invalid status')
        results[identifier] = status
    if results.keys() != expected:
        raise _InvalidUsageResponse('response is missing request identifiers')
    return results


def _request_error_summary(error):
    response = getattr(error, 'response', None)
    status_code = getattr(response, 'status_code', None)
    if status_code is not None:
        return f'Manager returned HTTP {status_code}'
    return f'Manager request failed: {type(error).__name__}'


def deliver_pending_usage(limit: int = 1000) -> int:
    """Claim one due outbox batch and deliver it outside database transactions."""
    claimed = _claim_pending_usage(limit)
    if not claimed:
        return 0
    try:
        body = ManagerAPI().send_usage([row.payload for row in claimed])
        results = _validate_usage_results(claimed, body)
    except requests.exceptions.RequestException as error:
        summary = _request_error_summary(error)
        response = getattr(error, 'response', None)
        status_code = getattr(response, 'status_code', None)
        permanent = status_code is not None and (
            300 <= status_code < 400 or
            400 <= status_code < 500 and status_code not in _RETRYABLE_HTTP_STATUSES
        )
        if permanent:
            _fail_claimed_usage(claimed, summary)
        else:
            _retry_claimed_usage(claimed, summary)
        return 0
    except (_InvalidUsageResponse, ValueError) as error:
        if isinstance(error, _InvalidUsageResponse):
            summary = f'Invalid Manager response: {error}'
        else:
            summary = 'Manager returned malformed JSON'
        _retry_claimed_usage(claimed, summary)
        return 0
    return _apply_usage_results(claimed, results)
