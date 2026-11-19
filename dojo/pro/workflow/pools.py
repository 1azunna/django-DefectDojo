"""
Dedupe Pools: creating pools, membership, placement, previews, Apply Now and Reset External Links.

Configuration is superuser-only (owner decision); the views check it. Nothing here reads a request. Every read a page
shows is limited to what the viewing user may see: members on assets they cannot view are placeholders, and preview
counts cover only findings they may view (``get_authorized_findings``, live rows only).

Membership changes apply to future imports only (``dedupe``). Existing findings change only through two explicit,
previewed, bounded background runs, each needing the signed acknowledgement of its own preview (stale once the pool's
membership or placement changes, or after ``DEDUPE_ACK_MAX_AGE``, and accepted once). One run per pool at a time: a
second submit while a run is queued or running is refused with ``RunQueuedError``.

* **Apply Now** re-runs deduplication over the live, non-duplicate findings of one pool and kind, matching each only
  against older findings on the pool's other assets (OSS's algorithm, age check and ``set_duplicate``). Refused above
  ``DEDUPE_APPLY_CAP`` findings in scope, and while deduplication is disabled in System Settings.
* **Reset External Links** makes findings on assets that left the pool non-duplicates again, where their original is
  on an asset outside their current scope, through OSS's ``reset_finding_duplicate_status_internal``. Nothing is
  deleted.
"""
from __future__ import annotations

import hashlib
import logging
import secrets
from dataclasses import dataclass, field

from django.core import signing
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.models import Count, Exists, OuterRef, Q
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout
from dojo.pro.workflow import dedupe
from dojo.pro.workflow.constants import (
    DEDUPE_ACK_MAX_AGE,
    DEDUPE_ACK_SALT,
    DEDUPE_ACK_USED_KEY,
    DEDUPE_APPLY_CAP,
    DEDUPE_APPLY_CHUNK,
    DEDUPE_RUN_LOCK_KEY,
    DEDUPE_RUN_LOCK_SECONDS,
    POOL_NAME_MAX_LENGTH,
)

logger = logging.getLogger(__name__)

CROSS_TOOL_DISABLED = "Cross-tool matching is not configured on this instance."
APPLY_SOURCE = "pro_dedupe_pool_apply"
RESET_SOURCE = "pro_dedupe_pool_reset"


class AckError(Exception):

    """The acknowledgement is missing, forged, expired, already used or from before a change to the pool."""


class RunQueuedError(Exception):

    """An Apply Now or Reset External Links run for the pool is already queued or running."""


def _models():
    from dojo.pro.workflow import models  # noqa: PLC0415 -- app registry

    return models


def enabled_kinds():
    """The matching kinds a pool can hold members for: Same Tool only until Matching Configuration (3.6)."""
    return (_models().MatchingKind.SAME_TOOL,)


def check_kind(kind):
    if kind not in _models().MatchingKind.values:
        raise ValidationError(_("Unknown matching kind."))
    if kind not in enabled_kinds():
        raise ValidationError(_(CROSS_TOOL_DISABLED))


def deduplication_enabled() -> bool:
    from dojo.models import System_Settings  # noqa: PLC0415 -- app registry

    return bool(System_Settings.objects.get().enable_deduplication)


def visible_findings(user):
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- lazy import, avoids circular dependency

    return live(get_authorized_findings(Permissions.Finding_View, user=user))


def visible_products(user):
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import, avoids circular dependency

    return live(get_authorized_products(Permissions.Product_View, user=user))


def member_ids(pool, kind) -> list[int]:
    return sorted(pool.memberships.filter(kind=kind).values_list("product_id", flat=True))


def signature(pool, kind) -> str:
    """What an acknowledgement is bound to: the pool's members for the kind and its placement."""
    pool = type(pool).objects.get(pk=pool.pk)
    text = f"{pool.pk}|{kind}|{pool.originals_policy}|{pool.designated_product_id}|{member_ids(pool, kind)}"
    return hashlib.sha256(text.encode()).hexdigest()


def make_ack(pool, kind, **extra) -> str:
    return signing.dumps({"pool": pool.pk, "kind": kind, "sig": signature(pool, kind), **extra,
                          "nonce": secrets.token_urlsafe(16)}, salt=DEDUPE_ACK_SALT)


def check_ack(token, pool, kind, **extra) -> tuple[str, str]:
    """The pool signature and the nonce of an acknowledgement, if it is fresh and matches; else AckError."""
    try:
        payload = signing.loads(token or "", salt=DEDUPE_ACK_SALT, max_age=DEDUPE_ACK_MAX_AGE)
    except signing.BadSignature as error:
        raise AckError from error
    if not isinstance(payload, dict):
        raise AckError
    nonce = payload.pop("nonce", None)
    current = signature(pool, kind)
    expected = {"pool": pool.pk, "kind": kind, "sig": current, **extra}
    if not nonce or payload != expected:
        raise AckError
    return current, nonce


def run_lock_key(pool_id) -> str:
    return DEDUPE_RUN_LOCK_KEY.format(pool=pool_id)


def take_run(pool, nonce) -> str:
    """
    Take the pool for one run and spend the acknowledgement: RunQueuedError while another run holds the pool, AckError for
    an acknowledgement already used (a replay after its run finished). Returns the lock value the run gives back.
    """
    if not cache.add(run_lock_key(pool.pk), value=nonce, timeout=DEDUPE_RUN_LOCK_SECONDS):
        raise RunQueuedError
    if not cache.add(DEDUPE_ACK_USED_KEY.format(nonce=nonce), value=True, timeout=DEDUPE_ACK_MAX_AGE):
        release_run(pool.pk, nonce)
        raise AckError
    return nonce


def release_run(pool_id, lock) -> None:
    """Give the pool back, unless the lock lapsed and another run holds it now."""
    if lock and cache.get(run_lock_key(pool_id)) == lock:
        cache.delete(run_lock_key(pool_id))


# --------------------------------------------------------------------------------------------------
# Pools and members
# --------------------------------------------------------------------------------------------------

def create_pool(name, description=""):
    models = _models()
    name = (name or "").strip()
    if not name:
        raise ValidationError(_("A name is required."))
    if len(name) > POOL_NAME_MAX_LENGTH:
        raise ValidationError(_("The name is too long."))
    if models.DedupePool.objects.filter(name__iexact=name).exists():
        raise ValidationError(_("A pool with that name may already exist."))
    try:
        with transaction.atomic():
            return models.DedupePool.objects.create(name=name, description=(description or "").strip())
    except IntegrityError as error:
        raise ValidationError(_("A pool with that name may already exist.")) from error


def delete_pool(pool):
    pool.delete()


@dataclass
class MemberRow:
    product_id: int
    accessible: bool
    name: str = ""
    organization: str = ""
    origin: str = ""
    origin_label: str = ""
    created: object = None


def members(user, pool, kind) -> list[MemberRow]:
    """The members for a kind, by name; assets the user cannot view are placeholders that name nothing."""
    from dojo.models import Product  # noqa: PLC0415 -- app registry

    rows = list(pool.memberships.filter(kind=kind).order_by("product_id"))
    visible = set(visible_products(user).filter(id__in=[r.product_id for r in rows]).values_list("id", flat=True))
    names = dict(Product.objects.filter(id__in=visible).values_list("id", "name"))
    orgs = dict(Product.objects.filter(id__in=visible).values_list("id", "prod_type__name"))
    out = []
    for row in rows:
        if row.product_id in visible:
            out.append(MemberRow(row.product_id, accessible=True, name=names[row.product_id],
                                 organization=orgs[row.product_id], origin=row.origin,
                                 origin_label=row.get_origin_display(), created=row.created))
        else:
            out.append(MemberRow(row.product_id, accessible=False, origin=row.origin,
                                 origin_label=row.get_origin_display(), created=row.created))
    return sorted(out, key=lambda r: (not r.accessible, r.name.lower(), r.product_id))


def add_members(pool, product_ids, kind, user):
    """
    Add assets to a pool for a kind. Refused, naming the blocking pools, when one of them already matches within
    another pool for the kind; assets already in this pool for the kind are left as they are. Returns how many were
    added. Applies to future imports only.
    """
    models = _models()
    check_kind(kind)
    product_ids = sorted({int(p) for p in product_ids})
    if not product_ids:
        raise ValidationError(_("Choose at least one asset."))
    with transaction.atomic():
        models.DedupePool.objects.select_for_update().get(pk=pool.pk)
        taken = (models.DedupePoolMembership.objects.filter(product_id__in=product_ids, kind=kind)
                 .exclude(pool=pool).select_related("pool"))
        blocking = sorted({row.pool.name for row in taken})
        if blocking:
            raise ValidationError(_("Already matches within another pool for this kind: %(pools)s.")
                                  % {"pools": ", ".join(blocking)})
        present = set(pool.memberships.filter(kind=kind).values_list("product_id", flat=True))
        rows = [models.DedupePoolMembership(pool=pool, product_id=p, kind=kind, created_by=user)
                for p in product_ids if p not in present]
        try:
            with transaction.atomic():
                for row in rows:
                    row.save()  # one save each, so pghistory and the publish signal see every row
        except IntegrityError as error:
            raise ValidationError(_("One or more of these assets already matches within another pool for this kind.")) from error
        models.DedupePool.objects.filter(pk=pool.pk).update(updated=timezone.now())
    return len(rows)


def remove_member(pool, product_id, kind) -> bool:
    """
    Remove an asset from a pool for a kind. Existing links stay. Returns True when the asset was the designated one
    and left the pool entirely, so placement went back to Oldest Finding Wins.
    """
    models = _models()
    with transaction.atomic():
        pool = models.DedupePool.objects.select_for_update().get(pk=pool.pk)
        deleted, _rows = pool.memberships.filter(product_id=product_id, kind=kind).delete()
        if not deleted:
            raise ValidationError(_("This membership could not be removed."))
        if pool.designated_product_id == product_id and not pool.memberships.filter(product_id=product_id).exists():
            pool.designated_product = None
            pool.originals_policy = models.OriginalsPolicy.OLDEST
            pool.save(update_fields=["designated_product", "originals_policy", "updated"])
            return True
        pool.save(update_fields=["updated"])
    return False


def set_placement(pool, policy, designated_product_id=None):
    """Original Placement. Designated Asset, Then Oldest needs an asset that is already a member. New matches only."""
    models = _models()
    if policy not in models.OriginalsPolicy.values:
        raise ValidationError(_("Unknown placement."))
    with transaction.atomic():
        pool = models.DedupePool.objects.select_for_update().get(pk=pool.pk)
        if policy == models.OriginalsPolicy.DESIGNATED_THEN_OLDEST:
            try:
                designated_product_id = int(designated_product_id)
            except (TypeError, ValueError):
                raise ValidationError(_("Choose the asset originals should collect on.")) from None
            if not pool.memberships.filter(product_id=designated_product_id).exists():
                raise ValidationError(_("Choose the asset originals should collect on."))
        else:
            designated_product_id = None
        pool.originals_policy = policy
        pool.designated_product_id = designated_product_id
        pool.save(update_fields=["originals_policy", "designated_product", "updated"])
    return pool


# --------------------------------------------------------------------------------------------------
# Preview Impact (compute only)
# --------------------------------------------------------------------------------------------------

@dataclass
class Preview:
    ok: bool = True
    detail: str = ""
    counts: dict = field(default_factory=dict)
    token: str = ""


def _comparable(visible, assets):
    """A visible, live, non-duplicate finding on another of ``assets`` from the same tool (for an Exists)."""
    return (visible.filter(test__engagement__product_id__in=assets, duplicate=False,
                           test__engagement__deduplication_on_engagement=False,
                           test__test_type_id=OuterRef("test__test_type_id"))
            .exclude(test__engagement__product_id=OuterRef("test__engagement__product_id")))


def preview_assign(user, pool, product_ids, kind) -> Preview:
    """Visible findings on the joining assets that would become comparable with the rest of the pool (an upper bound)."""
    check_kind(kind)
    joining = sorted({int(p) for p in product_ids})
    if not joining:
        raise ValidationError(_("Choose at least one asset."))
    assets = sorted(set(member_ids(pool, kind)) | set(joining))
    visible = visible_findings(user)
    other = _comparable(visible, assets)
    examined = (visible.filter(test__engagement__product_id__in=joining, duplicate=False,
                               test__engagement__deduplication_on_engagement=False)
                .annotate(pro_by_hash=Exists(other.filter(hash_code=OuterRef("hash_code"))),
                          pro_by_uid=Exists(other.filter(unique_id_from_tool=OuterRef("unique_id_from_tool")))))
    try:
        with statement_timeout():
            counts = examined.aggregate(
                examined=Count("id"),
                by_hash=Count("id", filter=Q(pro_by_hash=True)),
                by_vendor_id=Count("id", filter=Q(pro_by_uid=True)),
                matching=Count("id", filter=Q(pro_by_hash=True) | Q(pro_by_uid=True)),
            )
    except ReadTimeoutError:
        return Preview(ok=False, detail=_("The impact of this change could not be calculated."))
    detail = _("Applies to future imports only; findings that already exist change only with Apply Now.")
    return Preview(detail=detail, counts={**counts, "scope_change": counts["matching"] > 0})


# --------------------------------------------------------------------------------------------------
# Apply Now
# --------------------------------------------------------------------------------------------------

def _in_scope(pool, kind):
    """Every live, non-duplicate finding on the pool's assets for the kind (not only visible ones: the cap counts all)."""
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    return live(Finding.objects.filter(test__engagement__product_id__in=member_ids(pool, kind), duplicate=False,
                                       test__engagement__deduplication_on_engagement=False))


def preview_apply(user, pool, kind) -> Preview:
    """Visible findings sharing an identity with an older finding on another asset of the pool (an upper bound)."""
    check_kind(kind)
    if not deduplication_enabled():
        return Preview(ok=False, counts={"deduplication_disabled": True}, detail=_(
            "Deduplication is disabled in System Settings, so nothing would be marked. Enable Finding Deduplication "
            "there first."))
    if len(member_ids(pool, kind)) < 2:
        return Preview(ok=False, detail=_("A pool needs at least two assets for this kind before anything can match."))
    visible = visible_findings(user)
    assets = member_ids(pool, kind)
    older = _comparable(visible, assets).filter(id__lt=OuterRef("id"))
    candidates = (visible.filter(test__engagement__product_id__in=assets, duplicate=False,
                                 test__engagement__deduplication_on_engagement=False)
                  .annotate(pro_match=Exists(older.filter(Q(hash_code=OuterRef("hash_code"))
                                                          | Q(unique_id_from_tool=OuterRef("unique_id_from_tool"))))))
    try:
        with statement_timeout():
            in_scope = _in_scope(pool, kind).count()
            would_link = candidates.filter(pro_match=True).count()
    except ReadTimeoutError:
        return Preview(ok=False, detail=_("The impact of re-running deduplication could not be calculated."))
    counts = {"in_scope": in_scope, "would_link_upper_bound": would_link, "cap": DEDUPE_APPLY_CAP}
    if in_scope > DEDUPE_APPLY_CAP:
        return Preview(ok=False, counts=counts, detail=_(
            "%(count)s findings are in scope, more than the %(cap)s Apply Now handles at once. Nothing was queued.")
            % {"count": f"{in_scope:,}", "cap": f"{DEDUPE_APPLY_CAP:,}"})
    return Preview(counts=counts, token=make_ack(pool, kind, action="apply"),
                   detail=_("Only findings that are not duplicates already are compared, each against older findings "
                            "on the pool's other assets. Runs in the background; the result is recorded in "
                            "Diagnostics."))


def apply_now(user, pool, kind, token):
    """Queue the re-run once the acknowledgement of its own preview checks out. Returns the in-scope count."""
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- celery app import order
    from dojo.pro.workflow.tasks import rerun_pool_dedupe  # noqa: PLC0415 -- celery app import order

    check_kind(kind)
    sig, nonce = check_ack(token, pool, kind, action="apply")
    if not deduplication_enabled():
        raise ValidationError(_("Deduplication is disabled in System Settings."))
    in_scope = _in_scope(pool, kind).count()
    if in_scope > DEDUPE_APPLY_CAP:
        raise ValidationError(_("%(count)s findings are in scope, more than the %(cap)s Apply Now handles at once.")
                              % {"count": f"{in_scope:,}", "cap": f"{DEDUPE_APPLY_CAP:,}"})
    lock = take_run(pool, nonce)
    user_id = getattr(user, "pk", None)
    transaction.on_commit(lambda: dojo_dispatch_task(rerun_pool_dedupe, pool.pk, kind, sig, user_id=user_id,
                                                     lock=lock, force_async=True))
    return in_scope


def rerun(pool_id, kind, sig) -> dict:
    """
    The Apply Now run: the live, non-duplicate findings of the pool's assets for the kind, oldest first, in chunks of
    ``DEDUPE_APPLY_CHUNK``, each test's findings matched only against the pool's other assets. Skipped when the pool
    changed since the preview, deduplication was disabled, or the scope grew past the cap.
    """
    from dojo.finding.deduplication import get_finding_models_for_deduplication  # noqa: PLC0415 -- circular import

    models = _models()
    pool = models.DedupePool.objects.filter(pk=pool_id).first()
    if pool is None or signature(pool, kind) != sig:
        return {"skipped": "stale"}
    if not deduplication_enabled():
        return {"skipped": "deduplication_disabled"}
    ids = list(_in_scope(pool, kind).order_by("id").values_list("id", flat=True)[:DEDUPE_APPLY_CAP + 1])
    if len(ids) > DEDUPE_APPLY_CAP:
        return {"skipped": "cap", "in_scope": len(ids)}
    assets = member_ids(pool, kind)
    designated = pool.designated_product_id if (
        pool.originals_policy == models.OriginalsPolicy.DESIGNATED_THEN_OLDEST and pool.designated_product_id in assets) else None
    entry = {"pool": pool.pk, "members": tuple(assets), "designated": designated}
    examined = marked = 0
    for start in range(0, len(ids), DEDUPE_APPLY_CHUNK):
        by_test: dict = {}
        for finding in get_finding_models_for_deduplication(ids[start:start + DEDUPE_APPLY_CHUNK]):
            by_test.setdefault(finding.test_id, []).append(finding)
        for loaded in by_test.values():
            findings = [f for f in loaded if not f.duplicate]
            if not findings:
                continue
            examined += len(findings)
            test = findings[0].test
            scope = dedupe.scope_for(test, entry)
            if scope is None:
                continue
            written = dedupe.run_in_pool(findings, test, scope, include_own=False, source=APPLY_SOURCE)
            if written is dedupe._FAILED:
                return {"failed": True, "examined": examined, "marked": marked}
            group = {f.id for f in findings}
            marked += sum(1 for f in written if f.id in group and f.duplicate)
    return {"examined": examined, "marked": marked, "assets": len(assets)}


# --------------------------------------------------------------------------------------------------
# Reset External Links
# --------------------------------------------------------------------------------------------------

def _scope_of(product_id, kind):
    """The assets a product's findings may point at now: itself and its current pool's members for the kind."""
    models = _models()
    row = models.DedupePoolMembership.objects.filter(product_id=product_id, kind=kind).first()
    if row is None:
        return [product_id]
    return sorted({product_id, *member_ids(row.pool, kind)})


def _left_behind(pool, product_ids, kind):
    """Duplicates on the given assets whose original is on an asset outside their current scope."""
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    condition = Q(pk__in=[])
    for product_id in product_ids:
        condition |= (Q(test__engagement__product_id=product_id)
                      & ~Q(duplicate_finding__test__engagement__product_id__in=_scope_of(product_id, kind)))
    return Finding.objects.filter(condition, duplicate=True, duplicate_finding__isnull=False)


def check_left(pool, product_ids, kind):
    product_ids = sorted({int(p) for p in product_ids})
    if not product_ids:
        raise ValidationError(_("Choose at least one asset."))
    if pool.memberships.filter(kind=kind, product_id__in=product_ids).exists():
        raise ValidationError(_("Remove the asset from the pool first."))
    return product_ids


def preview_reset(user, pool, product_ids, kind) -> Preview:
    check_kind(kind)
    product_ids = check_left(pool, product_ids, kind)
    try:
        with statement_timeout():
            total = _left_behind(pool, product_ids, kind).count()
            visible = _left_behind(pool, product_ids, kind).filter(id__in=visible_findings(user).values("id")).count()
    except ReadTimeoutError:
        return Preview(ok=False, detail=_("The links left behind could not be counted."))
    counts = {"would_reset": visible, "in_scope": total, "cap": DEDUPE_APPLY_CAP}
    if total > DEDUPE_APPLY_CAP:
        return Preview(ok=False, counts=counts, detail=_(
            "%(count)s findings would be reset, more than the %(cap)s handled at once. Nothing was queued.")
            % {"count": f"{total:,}", "cap": f"{DEDUPE_APPLY_CAP:,}"})
    if not total:
        return Preview(counts=counts, detail=_("No finding on these assets points at an original outside their scope, "
                                               "so there is nothing to reset."))
    return Preview(counts=counts, token=make_ack(pool, kind, action="reset", assets=product_ids),
                   detail=_("Resetting makes those findings active again. Nothing is deleted."))


def reset_links(user, pool, product_ids, kind, token):
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- celery app import order
    from dojo.pro.workflow.tasks import reset_external_links  # noqa: PLC0415 -- celery app import order

    check_kind(kind)
    product_ids = check_left(pool, product_ids, kind)
    sig, nonce = check_ack(token, pool, kind, action="reset", assets=product_ids)
    total = _left_behind(pool, product_ids, kind).count()
    if total > DEDUPE_APPLY_CAP:
        raise ValidationError(_("%(count)s findings would be reset, more than the %(cap)s handled at once.")
                              % {"count": f"{total:,}", "cap": f"{DEDUPE_APPLY_CAP:,}"})
    lock = take_run(pool, nonce)
    user_id = getattr(user, "pk", None)
    transaction.on_commit(lambda: dojo_dispatch_task(reset_external_links, pool.pk, kind, product_ids, sig,
                                                     user_id=user_id, lock=lock, force_async=True))
    return total


def run_reset(pool_id, kind, product_ids, sig, user) -> dict:
    """Reset each left-behind duplicate through OSS's own helper (one finding save each, under the audit context)."""
    import pghistory  # noqa: PLC0415 -- only the run needs it

    from dojo.finding.ui.views import reset_finding_duplicate_status_internal  # noqa: PLC0415 -- OSS helper

    models = _models()
    pool = models.DedupePool.objects.filter(pk=pool_id).first()
    if pool is None or signature(pool, kind) != sig:
        return {"skipped": "stale"}
    if pool.memberships.filter(kind=kind, product_id__in=product_ids).exists():
        return {"skipped": "member_again"}
    ids = list(_left_behind(pool, product_ids, kind).order_by("id").values_list("id", flat=True)[:DEDUPE_APPLY_CAP + 1])
    if len(ids) > DEDUPE_APPLY_CAP:
        return {"skipped": "cap", "in_scope": len(ids)}
    reset = 0
    with pghistory.context(source=RESET_SOURCE, dedupe_pool=pool.pk):
        for finding_id in ids:
            if reset_finding_duplicate_status_internal(user, finding_id) is not None:
                reset += 1
    return {"reset": reset, "assets": len(product_ids)}
