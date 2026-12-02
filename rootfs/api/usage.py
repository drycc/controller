"""Canonical Usage event construction for model producers and metric commands.

The pure factory is the shared call surface for App, Volume, Gateway, network,
and metric producers. Every result has exactly the nine Usage wire fields and a
stable SHA-256 identifier over canonical identity material.

The measured ``usage`` is deliberately excluded from the identifier. Outbox
enrollment must therefore reject reuse of an identifier with a different
measurement as a conflict, rather than overwriting the original event.
"""

import hashlib
import json
import math
import uuid


_USAGE_TYPES = frozenset({'limits', 'network', 'volume', 'gateway'})
_USAGE_UNITS = frozenset({'number', 'bytes'})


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
    if not isinstance(kwargs, dict):
        raise ValueError('kwargs must be an object')

    event = {
        'app_id': _normalize_uuid(app_id, 'app_id'),
        'workspace': _normalize_uuid(workspace, 'workspace'),
        'name': _validate_name(name),
        'type': _validate_choice(type, 'type', _USAGE_TYPES),
        'unit': _validate_choice(unit, 'unit', _USAGE_UNITS),
        'usage': _normalize_usage(usage),
        'kwargs': kwargs,
        'timestamp': _normalize_timestamp(timestamp),
    }
    material = {key: value for key, value in event.items() if key != 'usage'}
    if event_key is not None:
        material['event_key'] = event_key
    canonical = json.dumps(
        material, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    event['identifier'] = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    return event
