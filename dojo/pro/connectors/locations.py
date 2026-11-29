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

from dojo.pro.connectors.constants import LOCATION_METADATA_MAX, LocationStatus
from dojo.pro.connectors.fetchers import base
from dojo.pro.connectors.models import ConnectorLocation, UpstreamRecord

if TYPE_CHECKING:
    from collections.abc import Sequence

    from dojo.pro.connectors.fetchers.base import DiscoveredLocation

# Metadata a sync refreshes, with the model's lengths.
FIELDS = LOCATION_METADATA_MAX
COUNTS = ("added", "seen", "mitigated", "reactivated", "skipped")


class LocationLimitExceeded(Exception):  # noqa: N818

    """The record reported more locations than the ceiling: none of its locations changed."""


def _fields(item: DiscoveredLocation) -> dict:
    return {field: base.location_text(getattr(item, field, ""), length) for field, length in FIELDS.items()}


def reconcile(record: UpstreamRecord, items: Sequence[DiscoveredLocation], *, complete: bool, now=None) -> dict:
    """
    Upsert ``items`` onto the record and, when ``complete``, mitigate its Active locations not among them.

    Returns the counts ``added``, ``seen`` (already recorded, reactivated included), ``mitigated``, ``reactivated``
    and ``skipped`` (values that cannot be a location: a NUL byte or longer than LOCATION_VALUE_MAX, here or already
    refused by the fetcher's inventory). Vendor strings are cleaned again here, whoever built the items. Raises
    LocationLimitExceeded, changing nothing, past ``MAX_LOCATIONS_PER_RECORD``.

    The transaction first locks the record's row (SELECT ... FOR UPDATE), so two reconciles of one record run one
    after the other and never lose a reactivation; a record deleted meanwhile records nothing (all counts 0). A fixed
    number of queries plus one per 1,000 new and per 500 changed rows.
    """
    limit = base.MAX_LOCATIONS_PER_RECORD
    skipped = getattr(items, "skipped", 0)
    wanted = {}
    for item in items:
        value = base.location_value(item.value)
        if value is None:
            skipped += 1
        elif value:
            wanted.setdefault(ConnectorLocation.hash_value(value), (value, _fields(item)))
    if len(wanted) > limit:
        msg = _("reported more than %(max)s cloud resources; its locations were left unchanged.") % {"max": limit}
        raise LocationLimitExceeded(msg)
    now = now or timezone.now()
    with transaction.atomic():
        if not UpstreamRecord.objects.select_for_update().filter(pk=record.pk).exists():
            return dict.fromkeys(COUNTS, 0)
        found = {row.value_hash: row for row in ConnectorLocation.objects.filter(
            record=record, value_hash__in=list(wanted)).only("id", "value_hash", "status", *FIELDS)}
        ConnectorLocation.objects.bulk_create(
            [ConnectorLocation(record=record, value=value, value_hash=key, status=LocationStatus.ACTIVE,
                               first_seen=now, last_seen=now, **fields)
             for key, (value, fields) in wanted.items() if key not in found],
            batch_size=1000, ignore_conflicts=True)
        changed, reactivated = [], 0
        for key, row in found.items():
            reactivated += row.status != LocationStatus.ACTIVE
            fields = wanted[key][1]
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
            "reactivated": reactivated, "skipped": skipped}
