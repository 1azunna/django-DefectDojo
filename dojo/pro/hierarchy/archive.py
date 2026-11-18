"""
Archive and restore (P3 3.7, owner answer Q8): Pro's Archive, writing upstream's ``archived_at`` / ``archive_batch``.

* **What is archived.** An Organization, Asset, Engagement or Test is archived with everything under it, as Pro does:
  Organization -> Assets -> Engagements -> Tests -> Findings. A set of Findings (the bulk action) makes one archive.
  The rows attached to them that carry the columns (``ATTACHED``: endpoint and location statuses, vulnerability IDs,
  finding groups, test imports, endpoints and asset locations) are stamped with them. Rows already archived keep their
  own archive: restoring the parent does not restore them, as on Pro.
* **One batch per action.** Every row an action stamps carries its ``ArchiveRecord.batch``, and a restore clears
  exactly the rows holding that batch.
* **Permissions.** The caller must be able to edit every row the action touches (OSS ``get_authorized_*`` with the
  model's edit permission); otherwise the whole action is refused with one message that names nothing. An object the
  caller cannot view, or one already hidden by an archive, is "not found".
* **Bounded.** Rows are stamped and cleared ``CHUNK`` at a time by primary key. An action touching at most
  ``SYNC_LIMIT`` rows runs inside the request; a larger one stamps the object itself at once (it disappears, and
  ``dojo.pro.archived.live_q`` hides everything under it) and queues one background run (``run``), which claims the
  record so that only one run works on it.
* **Audit.** Every write runs under ``pghistory.context(source=..., reason=..., archive_batch=...)``, so the OSS
  models' update events carry the reason, and ``ArchiveRecord`` is tracked itself (insert, state changes, delete).
* **Never deletes.** Nothing is purged: an archive stays until it is restored.
"""
import logging
from dataclasses import dataclass
from datetime import timedelta

import pghistory
from crum import impersonate
from django.db import transaction
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.endpoint.models import Endpoint, Endpoint_Status
from dojo.engagement.queries import get_authorized_engagements
from dojo.finding.queries import get_authorized_findings
from dojo.location.models import LocationFindingReference, LocationProductReference
from dojo.models import Engagement, Finding, Finding_Group, Product, Product_Type, Test, Test_Import, Vulnerability_Id
from dojo.pro.archived import live
from dojo.pro.hierarchy.models import ArchiveModel, ArchiveRecord, ArchiveSource, ArchiveState
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types
from dojo.test.queries import get_authorized_tests
from dojo.vulnerability.models import FindingVulnerabilityReference

logger = logging.getLogger(__name__)

CHUNK = 1000
SYNC_LIMIT = 2000
BULK_LIMIT = 1000
REASON_MAX = 1000
# A background run that has held an archive this long without finishing is taken over by the next run (``resume``).
STALL_MINUTES = 30


@dataclass(frozen=True)
class Level:
    key: str
    model: type
    up: str  # the foreign key to the level above ("" at the top)
    permission: int  # edit: needed on every row an archive or a restore touches
    view: int
    label: object
    plural: object


LEVELS = (
    Level(ArchiveModel.ORGANIZATION, Product_Type, "", Permissions.Product_Type_Edit, Permissions.Product_Type_View,
          _("Organization"), _("Organizations")),
    Level(ArchiveModel.ASSET, Product, "prod_type", Permissions.Product_Edit, Permissions.Product_View, _("Asset"),
          _("Assets")),
    Level(ArchiveModel.ENGAGEMENT, Engagement, "product", Permissions.Engagement_Edit, Permissions.Engagement_View,
          _("Engagement"), _("Engagements")),
    Level(ArchiveModel.TEST, Test, "engagement", Permissions.Test_Edit, Permissions.Test_View, _("Test"), _("Tests")),
    Level(ArchiveModel.FINDING, Finding, "test", Permissions.Finding_Edit, Permissions.Finding_View, _("Finding"),
          _("Findings")),
)
LEVEL = {level.key: level for level in LEVELS}

# Rows attached to an archived row, stamped with it: (model, foreign key to the level's model).
ATTACHED = {
    ArchiveModel.ASSET: ((Endpoint, "product"), (LocationProductReference, "product")),
    ArchiveModel.TEST: ((Test_Import, "test"), (Finding_Group, "test")),
    ArchiveModel.FINDING: ((Endpoint_Status, "finding"), (Vulnerability_Id, "finding"),
                           (FindingVulnerabilityReference, "finding"), (LocationFindingReference, "finding")),
}


class ArchiveError(Exception):

    """A refused archive or restore; ``code`` is Pro's API error code, ``status`` the HTTP status."""

    status = 400

    def __init__(self, message, code="invalid"):
        super().__init__(message)
        self.message = message
        self.code = code


class ArchiveNotFoundError(ArchiveError):
    status = 404

    def __init__(self):
        super().__init__(_("Not found."), "not_found")


class ArchivePermissionError(ArchiveError):
    status = 403

    def __init__(self, *, restore=False):
        super().__init__(_("You do not have permission to restore everything in this archive.") if restore else
                         _("You do not have permission to change everything this would archive."), "permission_denied")


def _authorized(level, user, permission=None):
    """OSS ``get_authorized_*`` for ``level`` (edit unless ``permission`` says otherwise), for ``user``."""
    permission = permission or level.permission
    with impersonate(user):
        if level.key == ArchiveModel.ORGANIZATION:
            return get_authorized_product_types(permission)
        if level.key == ArchiveModel.ASSET:
            return get_authorized_products(permission, user)
        if level.key == ArchiveModel.ENGAGEMENT:
            return get_authorized_engagements(permission)
        if level.key == ArchiveModel.TEST:
            return get_authorized_tests(permission)
        return get_authorized_findings(permission, user=user)


def _path(level, root):
    """The lookup from ``level``'s rows to the primary key of their ``root``-level row."""
    steps = [lv.up for lv in LEVELS[LEVELS.index(LEVEL[root]) + 1:LEVELS.index(level) + 1]]
    return "__".join([*reversed(steps), "id"]) if steps else "id"


def _under(level, root, ids):
    """The not yet archived rows of ``level`` under the ``root``-level rows ``ids`` (those rows themselves included)."""
    return level.model.objects.filter(**{f"{_path(level, root)}__in": ids}, archived_at__isnull=True)


def _levels_from(root):
    return LEVELS[LEVELS.index(LEVEL[root]):]


def _check_editable(querysets, user, *, restore=False):
    """Refuse (one message, nothing named) unless ``user`` may edit every row of every queryset."""
    for level, queryset in querysets:
        if queryset.exclude(pk__in=_authorized(level, user).values("pk")).exists():
            raise ArchivePermissionError(restore=restore)


def _visible_roots(user, root, ids):
    """The live ``root``-level rows ``ids`` the user may view; ArchiveNotFoundError unless every one is."""
    level = LEVEL[root]
    found = list(live(_authorized(level, user, level.view)).filter(pk__in=ids).order_by().values_list("pk", flat=True))
    if len(found) != len(ids):
        raise ArchiveNotFoundError
    return found


def _clean_ids(ids):
    try:
        cleaned = sorted({int(value) for value in ids})
    except (TypeError, ValueError):
        raise ArchiveNotFoundError from None
    if not cleaned or any(value <= 0 for value in cleaned):
        raise ArchiveNotFoundError
    return cleaned


def _clean_reason(reason):
    reason = (reason or "").strip()
    if not reason:
        raise ArchiveError(_("Enter a reason. It is shown on the Archived page and in the audit log."), "reason")
    if len(reason) > REASON_MAX:
        raise ArchiveError(_("The reason can be at most %(max)s characters.") % {"max": REASON_MAX}, "reason")
    return reason


def preview(user, root, ids):
    """
    What archiving ``root``-level rows ``ids`` would hide: ``{level key: count}`` from the root down, only after the
    same view and edit checks as ``archive`` (so a preview never counts rows the caller may not change).
    """
    if root not in LEVEL:
        raise ArchiveNotFoundError
    ids = _visible_roots(user, root, _clean_ids(ids))
    querysets = [(level, _under(level, root, ids)) for level in _levels_from(root)]
    _check_editable(querysets, user)
    return {level.key: queryset.count() for level, queryset in querysets}


def contents_text(contents):
    parts = []
    for level in LEVELS:
        count = (contents or {}).get(level.key)
        if count:
            parts.append(f"{count:,} {level.label if count == 1 else level.plural}")
    return ", ".join(parts)


def archive(user, root, ids, reason, *, source=ArchiveSource.UI):
    """
    Archive the ``root``-level rows ``ids`` and everything under them as one batch. Returns the ``ArchiveRecord``
    (state ``archived``, or ``archiving`` while a background run stamps the rows under the object).
    """
    if root not in LEVEL:
        raise ArchiveNotFoundError
    reason = _clean_reason(reason)
    ids = _clean_ids(ids)
    if root != ArchiveModel.FINDING and len(ids) != 1:
        raise ArchiveError(_("Archive one object at a time."))
    if len(ids) > BULK_LIMIT:
        raise ArchiveError(_("Archive at most %(max)s findings at a time.") % {"max": BULK_LIMIT})
    level = LEVEL[root]
    record = ArchiveRecord(model=root, object_id=ids[0] if root != ArchiveModel.FINDING or len(ids) == 1 else None,
                           reason=reason, source=source, created_by=user)
    with transaction.atomic(), pghistory.context(source="pro_archive", reason=reason, archive_batch=str(record.batch)):
        # Lock the objects first: a second archive of the same object waits, then finds it archived (not found).
        list(level.model.objects.select_for_update().filter(pk__in=ids).values_list("pk", flat=True))
        ids = _visible_roots(user, root, ids)
        querysets = [(lv, _under(lv, root, ids)) for lv in _levels_from(root)]
        _check_editable(querysets, user)
        record.contents = {lv.key: queryset.count() for lv, queryset in querysets}
        if record.object_id is not None:
            record.label = str(level.model.objects.filter(pk=record.object_id).first() or "")[:255]
        total = sum(record.contents.values())
        record.state = ArchiveState.ARCHIVED if total <= SYNC_LIMIT else ArchiveState.ARCHIVING
        record.save()
        now = timezone.now()
        stamped = level.model.objects.filter(pk__in=ids, archived_at__isnull=True).update(
            archived_at=now, archive_batch=record.batch)
        if stamped != len(ids):  # changed since the lock: never half archive
            raise ArchiveNotFoundError
        if record.state == ArchiveState.ARCHIVED:
            _cascade(record)
        else:
            record_id = record.id
            transaction.on_commit(lambda: _dispatch(record_id), robust=True)
    return record


def _cascade(record):
    """Stamp, CHUNK rows at a time, every not yet archived row under the record's objects, then the attached rows."""
    roots = list(LEVEL[record.model].model.objects.filter(archive_batch=record.batch).values_list("pk", flat=True))
    for level in _levels_from(record.model):
        if roots:
            _stamp(_under(level, record.model, roots), record.batch)
        for model, fk in ATTACHED.get(level.key, ()):
            _stamp(model.objects.filter(**{f"{fk}__archive_batch": record.batch}, archived_at__isnull=True),
                   record.batch)


def _stamp(queryset, batch):
    model = queryset.model
    while True:
        with transaction.atomic():
            ids = list(queryset.order_by("pk").values_list("pk", flat=True)[:CHUNK])
            if not ids:
                return
            model.objects.filter(pk__in=ids, archived_at__isnull=True).update(archived_at=timezone.now(),
                                                                              archive_batch=batch)


def _clear(record):
    """Clear the record's batch, CHUNK rows at a time, attached rows and the bottom of the hierarchy first."""
    for level in reversed(_levels_from(record.model)):
        for model, _fk in ATTACHED.get(level.key, ()):
            _clear_model(model, record.batch)
        _clear_model(level.model, record.batch)


def _clear_model(model, batch):
    while True:
        with transaction.atomic():
            ids = list(model.objects.filter(archive_batch=batch).order_by("pk").values_list("pk", flat=True)[:CHUNK])
            if not ids:
                return
            model.objects.filter(pk__in=ids, archive_batch=batch).update(archived_at=None, archive_batch=None)


def _batch_rows(record):
    """Every row holding the record's batch, per level (the attached rows follow their level's permission)."""
    return [(level, level.model.objects.filter(archive_batch=record.batch)) for level in _levels_from(record.model)]


def _parent_archived(record):
    """Whether a row above the archive's objects is archived (restoring would bring them back under a hidden row)."""
    level = LEVEL[record.model]
    if not level.up:
        return False
    rows = level.model.objects.filter(archive_batch=record.batch)
    return rows.exclude(**{f"{level.up}__in": live(LEVELS[LEVELS.index(level) - 1].model.objects.all())}).exists()


def visible_records(user):
    """
    The archives ``user`` may restore: those all of whose rows the user may edit (a superuser sees every one). An
    archive holding a single row the user may not edit is left out entirely, so nothing about it is shown.
    """
    records = ArchiveRecord.objects.select_related("created_by")
    if user is None or not user.is_authenticated:
        return records.none()
    if user.is_superuser:
        return records
    for level in LEVELS:
        hidden = level.model.objects.filter(archive_batch=OuterRef("batch")).exclude(
            pk__in=_authorized(level, user).values("pk"))
        records = records.exclude(Exists(hidden))
    return records


def get_visible(user, record_id):
    record = visible_records(user).filter(pk=record_id).first()
    if record is None:
        raise ArchiveNotFoundError
    return record


def unarchive(user, record_id):
    """
    Restore an archive: every row holding its batch. Refused while it is still archiving or restoring, and while a
    row above its objects is archived. Returns the record (state ``restoring`` while a background run clears the
    rows), or None once it is restored (the record is deleted).
    """
    with transaction.atomic():
        record = get_visible(user, record_id)
        record = ArchiveRecord.objects.select_for_update().filter(pk=record.pk).first()
        if record is None:
            raise ArchiveNotFoundError
        if record.state != ArchiveState.ARCHIVED:
            raise ArchiveError(_("This archive is still being archived or restored. Try again when it has finished."),
                               "archive_busy")
        if _parent_archived(record):
            raise ArchiveError(_("Something above this archive is archived too. Restore that archive first."),
                               "parent_archived")
        _check_editable(_batch_rows(record), user, restore=True)
        background = sum((record.contents or {}).values()) > SYNC_LIMIT
        record.state = ArchiveState.RESTORING
        # Restored here: held, so the beat (``resume``) leaves it alone unless this request dies part way.
        record.claimed_at = None if background else timezone.now()
        record.save(update_fields=["state", "claimed_at", "updated_at"])
        if background:
            record_id = record.id
            transaction.on_commit(lambda: _dispatch(record_id), robust=True)
            return record
    product_ids = _batch_products(record)
    with pghistory.context(source="pro_unarchive", reason=record.reason, archive_batch=str(record.batch)):
        _clear(record)
        ArchiveRecord.objects.filter(pk=record.pk).delete()
    _dispatch_catch_up(product_ids)
    return None


def _dispatch(record_id):
    from dojo.pro.hierarchy.tasks import run_archive  # noqa: PLC0415 -- celery app import order

    try:
        dojo_dispatch_task(run_archive, record_id)
    except Exception:
        # The record stays archiving / restoring; the beat (``resume``) queues it again.
        logger.exception("Archive %s: the background run could not be queued", record_id)


def _batch_products(record):
    """The assets whose rows the record holds (one distinct query per level): what a restore has to catch up."""
    batch = record.batch
    ids = set(Product.objects.filter(archive_batch=batch).values_list("id", flat=True))
    ids |= set(Engagement.objects.filter(archive_batch=batch).values_list("product_id", flat=True).distinct())
    ids |= set(Test.objects.filter(archive_batch=batch).values_list("engagement__product_id", flat=True).distinct())
    ids |= set(Finding.objects.filter(archive_batch=batch)
               .values_list("test__engagement__product_id", flat=True).distinct())
    return sorted(ids)


def _dispatch_catch_up(product_ids):
    from dojo.pro.hierarchy.tasks import catch_up_restored  # noqa: PLC0415 -- celery app import order

    if not product_ids:
        return
    try:
        dojo_dispatch_task(catch_up_restored, product_ids)
    except Exception:
        # The nightly runs (priority recalculation, regroup, hierarchy checks) catch up instead.
        logger.exception("Restore catch-up for assets %s could not be queued", product_ids)


def catch_up(product_ids):
    """
    After a restore: bring the Pro state that work skipped while the rows were archived up to date for these assets.
    Rescore their findings, re-apply risk-based SLA deadlines (a configuration may have changed meanwhile), regroup
    their remediation actions and regenerate their Organizations' edge suggestions. Each step is isolated: one that
    fails is logged and the nightly run covers it.
    """
    from dojo.pro.attack_surface.services import refresh_edge_suggestions  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization import services as prioritization  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization import sla  # noqa: PLC0415 -- app registry
    from dojo.pro.remediation import services as remediation  # noqa: PLC0415 -- app registry

    products = list(live(Product.objects.filter(id__in=list(product_ids))).values_list("id", "prod_type_id"))
    for product_id, _organization in products:
        try:
            prioritization.recalculate_product(product_id)
            findings = live(Finding.objects.filter(test__engagement__product_id=product_id)).order_by("id")
            last = 0
            while ids := list(findings.filter(id__gt=last).values_list("id", flat=True)[:CHUNK]):
                sla.rewrite_findings_safely(ids, reason="restored")
                last = ids[-1]
        except Exception:
            logger.exception("Restore catch-up: rescoring asset %s failed", product_id)
    try:
        remediation.regroup([product_id for product_id, _organization in products])
    except Exception:
        logger.exception("Restore catch-up: regrouping assets %s failed", product_ids)
    for organization_id in sorted({organization for _product, organization in products}):
        refresh_edge_suggestions(organization_id)  # never raises
    return len(products)


def _claim(record_id, now):
    stale = now - timedelta(minutes=STALL_MINUTES)
    return ArchiveRecord.objects.filter(
        Q(claimed_at__isnull=True) | Q(claimed_at__lt=stale), pk=record_id,
        state__in=(ArchiveState.ARCHIVING, ArchiveState.RESTORING),
    ).update(claimed_at=now) == 1


def run(record_id):
    """
    The background half of an archive or a restore: claim the record (another run holding it makes this one a
    no-op), stamp or clear its rows CHUNK at a time, then mark it archived or delete it. Returns the final state, or
    None when there was nothing to do.
    """
    if not _claim(record_id, timezone.now()):
        return None
    record = ArchiveRecord.objects.get(pk=record_id)
    if record.state == ArchiveState.ARCHIVING:
        with pghistory.context(source="pro_archive", reason=record.reason, archive_batch=str(record.batch),
                               user=record.created_by_id):
            _cascade(record)
            ArchiveRecord.objects.filter(pk=record.pk, state=ArchiveState.ARCHIVING).update(
                state=ArchiveState.ARCHIVED, claimed_at=None, updated_at=timezone.now())
        return ArchiveState.ARCHIVED
    product_ids = _batch_products(record)
    with pghistory.context(source="pro_unarchive", reason=record.reason, archive_batch=str(record.batch)):
        _clear(record)
        ArchiveRecord.objects.filter(pk=record.pk, state=ArchiveState.RESTORING).delete()
    _dispatch_catch_up(product_ids)
    return "restored"


def resume(now=None):
    """Beat: queue again every archive still archiving or restoring whose run is not held (or has stalled)."""
    stale = (now or timezone.now()) - timedelta(minutes=STALL_MINUTES)
    pending = list(ArchiveRecord.objects.filter(
        Q(claimed_at__isnull=True) | Q(claimed_at__lt=stale),
        state__in=(ArchiveState.ARCHIVING, ArchiveState.RESTORING),
    ).values_list("pk", flat=True))
    for record_id in pending:
        _dispatch(record_id)
    return len(pending)


def summary(records):
    """{record id: "N Assets, M Findings"} for the Archived page."""
    return {record.id: contents_text(record.contents) for record in records}


def message_for(record):
    if record is None:
        return _("The archive was restored.")
    if record.state == ArchiveState.RESTORING:
        return _("Restoring in the background. The archive leaves the Archived page when everything is back.")
    total = sum((record.contents or {}).values())
    if record.state == ArchiveState.ARCHIVING:
        return _("Archived. The %(count)s records under it are being archived in the background.") % {
            "count": f"{total:,}"}
    return ngettext("Archived %(count)s record.", "Archived %(count)s records.", total) % {"count": f"{total:,}"}
