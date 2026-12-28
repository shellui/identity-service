"""In-code catalog of domain events (stable ids, labels, payload documentation)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EventFieldDoc:
    name: str
    description: str
    example: Any = None


@dataclass(frozen=True)
class DomainEventType:
    id: str
    label: str
    description: str
    payload_fields: tuple[EventFieldDoc, ...] = ()
    emit_by_default: bool = True
    # False: recorded in the event log only, never offered as a webhook rule trigger.
    webhook: bool = True
    # Payload keys that must never leave the process or be stored (live credentials).
    # They are dropped before the event log row, the webhook envelope (``ActionOutbox``)
    # and the email-service event body are built.
    sensitive_fields: tuple[str, ...] = ()
    # Platform event (no company): visible to Django staff only, never listed for company
    # owners and never offered to webhook or email rules. Implies ``webhook=False``.
    staff_only: bool = False


def strip_sensitive_fields(event: DomainEventType, payload: dict[str, Any]) -> dict[str, Any]:
    """Copy of ``payload`` without the event type's ``sensitive_fields``."""
    if not event.sensitive_fields:
        return dict(payload)
    return {k: v for k, v in payload.items() if k not in event.sensitive_fields}


_REGISTRY: dict[str, DomainEventType] = {}


def register_event(event: DomainEventType) -> DomainEventType:
    if event.id in _REGISTRY:
        raise ValueError(f'Duplicate event type registration: {event.id!r}')
    if event.staff_only and event.webhook:
        raise ValueError(f'Staff-only event type cannot be a webhook event: {event.id!r}')
    _REGISTRY[event.id] = event
    return event


def get_event_type(event_id: str) -> DomainEventType:
    try:
        return _REGISTRY[event_id]
    except KeyError as exc:
        raise ValueError(f'Unknown event type: {event_id!r}') from exc


def is_registered_event(event_id: str) -> bool:
    return event_id in _REGISTRY


def is_webhook_event(event_id: str) -> bool:
    event = _REGISTRY.get(event_id)
    return (
        event is not None
        and event.webhook
        and not event.staff_only
        and _listed_for_this_instance(event)
    )


def all_event_types() -> list[DomainEventType]:
    return sorted(_REGISTRY.values(), key=lambda e: e.id)


def _listed_for_this_instance(event: DomainEventType) -> bool:
    """Provider-only events stay out of the catalog on every other deployment."""
    if not event.id.startswith('identity.federation.'):
        return True
    from django.conf import settings

    return getattr(settings, 'SHELLUI_INSTANCE_ROLE', '') == 'global'


def webhook_event_types() -> list[DomainEventType]:
    return [
        e
        for e in all_event_types()
        if e.webhook and not e.staff_only and _listed_for_this_instance(e)
    ]


def company_event_types() -> list[DomainEventType]:
    """Event types a company owner can see in the event log (no platform events)."""
    return [e for e in all_event_types() if not e.staff_only and _listed_for_this_instance(e)]


def staff_only_event_types() -> list[DomainEventType]:
    return [e for e in all_event_types() if e.staff_only]


def event_field_doc_dict(event_field: EventFieldDoc) -> dict:
    return {
        'name': event_field.name,
        'description': event_field.description,
        'example': event_field.example,
    }


def event_choices() -> list[tuple[str, str]]:
    return [
        (
            e.id,
            f'{e.label} ({e.id})'
            + (' — not emitted yet' if not e.emit_by_default else ''),
        )
        for e in webhook_event_types()
    ]
