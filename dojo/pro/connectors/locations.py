"""
Connector Location Inventory (P8 8.5): a record's cloud resources, reconciled after each of its syncs.

A sync hands over the record's resources as ``DiscoveredLocation`` items. Each one is upserted onto the record
(Active, its last-seen time and metadata refreshed); when the sync read everything the record has (``complete``), the
record's other Active locations become Mitigated. Nothing is deleted: a location returns to Active when the vendor
reports it again, and only the record's own deletion removes its rows. A record never touches another record's
locations, so the same resource reported by two connectors (or two records) keeps two independent references.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.pro.connectors.constants import LocationStatus
from dojo.pro.connectors.fetchers import base
from dojo.pro.connectors.models import ConnectorLocation

if TYPE_CHECKING:
    from collections.abc import Sequence

    from dojo.pro.connectors.fetchers.base import DiscoveredLocation
    from dojo.pro.connectors.models import UpstreamRecord

# Metadata a sync refreshes, with the model's lengths.
FIELDS = {"name": 500, "resource_type": 200, "provider": 100, "region": 200, "account": 500}


class LocationLimitExceeded(Exception):  # noqa: N818

    """The record reported more locations than the ceiling: none of its locations changed."""


def _fields(item: DiscoveredLocation) -> dict:
    return {field: (getattr(item, field) or "")[:length] for field, length in FIELDS.items()}


def reconcile(record: UpstreamRecord, items: Sequence[DiscoveredLocation], *, complete: bool, now=None) -> dict:
    """
    Upsert ``items`` onto the record and, when ``complete``, mitigate its Active locations not among them.

    Returns the counts ``added``, ``seen`` (already recorded, reactivated included), ``mitigated`` and
    ``reactivated``. Raises LocationLimitExceeded, changing nothing, past ``MAX_LOCATIONS_PER_RECORD``. A fixed number
    of queries plus one per 1,000 new and per 500 changed rows, all in one transaction.
    """
    limit = base.MAX_LOCATIONS_PER_RECORD
    wanted = {ConnectorLocation.hash_value(item.value): item for item in items}
    if len(wanted) > limit:
        msg = _("reported more than %(max)s cloud resources; its locations were left unchanged.") % {"max": limit}
        raise LocationLimitExceeded(msg)
    now = now or timezone.now()
    with transaction.atomic():
        found = {row.value_hash: row for row in ConnectorLocation.objects.filter(
            record=record, value_hash__in=list(wanted)).only("id", "value_hash", "status", *FIELDS)}
        ConnectorLocation.objects.bulk_create(
            [ConnectorLocation(record=record, value=item.value, value_hash=key, status=LocationStatus.ACTIVE,
                               first_seen=now, last_seen=now, **_fields(item))
             for key, item in wanted.items() if key not in found],
            batch_size=1000, ignore_conflicts=True)
        changed, reactivated = [], 0
        for key, row in found.items():
            reactivated += row.status != LocationStatus.ACTIVE
            fields = _fields(wanted[key])
            if any(getattr(row, field) != value for field, value in fields.items()):
                for field, value in fields.items():
                    setattr(row, field, value)
                changed.append(row)
        if changed:
            ConnectorLocation.objects.bulk_update(changed, list(FIELDS), batch_size=500)
        if found:
            ConnectorLocation.objects.filter(record=record, value_hash__in=list(found)).update(
                status=LocationStatus.ACTIVE, last_seen=now, mitigated_at=None)
        mitigated = 0
        if complete:
            mitigated = (ConnectorLocation.objects.filter(record=record, status=LocationStatus.ACTIVE)
                         .exclude(value_hash__in=list(wanted))
                         .update(status=LocationStatus.MITIGATED, mitigated_at=now))
    return {"added": len(wanted) - len(found), "seen": len(found), "mitigated": mitigated,
            "reactivated": reactivated}
