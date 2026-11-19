"""
Settings > Finding Workflow > Dedupe Pools (Pro's page: the pool list and New Pool on the left, the selected pool on
the right).

Reading the page needs the configuration permission that stands for Pro's Dedupe Pool View; every change is
superuser-only (owner decision). Previews are compute-only POSTs that render the page with their counts and a signed
acknowledgement; Apply Now and Reset External Links accept only that acknowledgement. CSRF applies to every POST.
"""
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_POST

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.pro.workflow import pools
from dojo.pro.workflow.models import DedupePool, MatchingKind, OriginalsPolicy

PERM_VIEW = "pro_workflow.view_dedupepool"
RUN_QUEUED = _("Run Already Queued: a run is already queued for this pool. Nothing else was queued; the result of the "
               "queued run is recorded in Diagnostics.")
ASSET_OPTIONS_MAX = 2000
KIND_HELP = {
    MatchingKind.SAME_TOOL: _("Findings from the same scanner deduplicate across these assets."),
    MatchingKind.CROSS_TOOL: _("Findings from different scanners deduplicate across these assets."),
}
PLACEMENT_HELP = {
    OriginalsPolicy.OLDEST: _("The default, and what deduplication has always done."),
    OriginalsPolicy.DESIGNATED_THEN_OLDEST: _(
        "Duplicates point at the chosen asset where it has a matching finding old enough to be the original (the "
        "engine's age check still applies), and at the oldest finding otherwise."),
}


def _can_view(user):
    return user_has_configuration_permission(user, PERM_VIEW)


def _require_view(request):
    if not _can_view(request.user):
        raise PermissionDenied


def _require_edit(request):
    if not (request.user.is_authenticated and request.user.is_superuser):
        raise PermissionDenied


def _kind(raw):
    return raw if raw in MatchingKind.values else MatchingKind.SAME_TOOL


def _ids(values):
    out = []
    for value in values:
        try:
            out.append(int(value))
        except (TypeError, ValueError):
            continue
    return out


def _pool_url(pool, kind, **params):
    query = "&".join([f"kind={kind}"] + [f"{key}={value}" for key, values in params.items() for value in values])
    return reverse("pro_dedupe_pool", args=(pool.id,)) + "?" + query


def _error(request, title, error):
    text = " ".join(error.messages) if isinstance(error, ValidationError) else str(error)
    messages.error(request, f"{title}: {text}")


def _render(request, pool=None, kind=MatchingKind.SAME_TOOL, status=200, **extra):
    user = request.user
    pool_rows = DedupePool.objects.annotate(
        same_tool_count=Count("memberships", filter=Q(memberships__kind=MatchingKind.SAME_TOOL)),
        cross_tool_count=Count("memberships", filter=Q(memberships__kind=MatchingKind.CROSS_TOOL)),
    ).order_by("name", "id")
    context = {
        "pools": pool_rows,
        "pool": pool,
        "kind": kind,
        "can_edit": user.is_superuser,
        "kinds": [{"value": value, "label": label, "enabled": value in pools.enabled_kinds(),
                   "help": KIND_HELP[value]} for value, label in MatchingKind.choices],
        "kind_enabled": kind in pools.enabled_kinds(),
        "kind_help": KIND_HELP[kind],
        "cross_tool_reason": _(pools.CROSS_TOOL_DISABLED),
        **extra,
    }
    if pool is not None:
        member_rows = pools.members(user, pool, kind)
        all_member_ids = set(pool.memberships.values_list("product_id", flat=True))
        visible = pools.visible_products(user)
        designated_options = list(visible.filter(id__in=all_member_ids).order_by("name").values("id", "name"))
        designated_hidden = bool(pool.designated_product_id) and pool.designated_product_id not in {
            row["id"] for row in designated_options}
        left = list(visible.filter(id__in=_ids(request.GET.getlist("left")) + extra.get("left_ids", []))
                    .exclude(id__in=[m.product_id for m in member_rows]).order_by("name").values("id", "name"))
        context.update({
            "members": member_rows,
            "asset_options": list(visible.exclude(id__in=[m.product_id for m in member_rows]).order_by("name")
                                  .values("id", "name", "prod_type__name")[:ASSET_OPTIONS_MAX]),
            "chosen": set(extra.get("chosen", [])),
            "placements": [{"value": value, "label": label, "help": PLACEMENT_HELP[value]}
                           for value, label in OriginalsPolicy.choices],
            "placement_help": PLACEMENT_HELP[pool.originals_policy],
            "designated_options": designated_options,
            "designated_hidden": designated_hidden,
            "left": left,
            "left_names": ", ".join(row["name"] for row in left),
        })
    return render(request, "pro/workflow/dedupe_pools.html", context, status=status)


def _pool(request, pool_id):
    return get_object_or_404(DedupePool, id=pool_id)


# --------------------------------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------------------------------

@require_GET
def pool_list(request):
    _require_view(request)
    return _render(request)


@require_GET
def pool_detail(request, pool_id):
    _require_view(request)
    return _render(request, _pool(request, pool_id), _kind(request.GET.get("kind")))


@require_POST
def pool_add(request):
    _require_edit(request)
    try:
        pool = pools.create_pool(request.POST.get("name"), request.POST.get("description"))
    except ValidationError as error:
        _error(request, _("Pool Not Created"), error)
        return redirect("pro_dedupe_pools")
    messages.success(request, _("Pool Created: %(name)s") % {"name": pool.name})
    return redirect("pro_dedupe_pool", pool.id)


@require_POST
def pool_delete(request, pool_id):
    _require_edit(request)
    pool = _pool(request, pool_id)
    name = pool.name
    pools.delete_pool(pool)
    messages.success(request, _("Pool Deleted: %(name)s") % {"name": name})
    return redirect("pro_dedupe_pools")


@require_POST
def members_preview(request, pool_id):
    """Preview Impact: counts only, nothing is written."""
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    chosen = _ids(request.POST.getlist("product_ids"))
    try:
        preview = pools.preview_assign(request.user, pool, chosen, kind)
    except ValidationError as error:
        return _render(request, pool, kind, status=400, chosen=chosen, assign_error=" ".join(error.messages))
    return _render(request, pool, kind, chosen=chosen, assign_preview=preview)


@require_POST
def members_add(request, pool_id):
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    try:
        added = pools.add_members(pool, _ids(request.POST.getlist("product_ids")), kind, request.user)
    except ValidationError as error:
        _error(request, _("Members Not Added"), error)
    else:
        messages.success(request, _("Members Added: %(assigned)s added. This applies to future imports; use Apply Now "
                                    "to re-run it over findings that already exist.") % {"assigned": added})
    return redirect(_pool_url(pool, kind))


@require_POST
def member_remove(request, pool_id, product_id):
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    try:
        designated_cleared = pools.remove_member(pool, product_id, kind)
    except ValidationError as error:
        _error(request, _("Member Not Removed"), error)
        return redirect(_pool_url(pool, kind))
    if designated_cleared:
        messages.warning(request, _("Placement Reset: the designated asset left the pool, so originals now collect on "
                                    "the oldest finding."))
    messages.success(request, _("Removed From Pool. Findings already linked across this pool keep their links; use "
                                "Reset External Links to clear them."))
    return redirect(_pool_url(pool, kind, left=[product_id]))


@require_POST
def placement(request, pool_id):
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    try:
        pools.set_placement(pool, request.POST.get("originals_policy"), request.POST.get("designated_product") or None)
    except ValidationError as error:
        _error(request, _("Placement Not Saved"), error)
    else:
        messages.success(request, _("Placement Saved: new matches will use this placement. Existing duplicates keep "
                                    "their current original until re-pointed."))
    return redirect(_pool_url(pool, kind))


@require_POST
def apply_preview(request, pool_id):
    """Preview Re-run: counts and the acknowledgement Apply Now needs; nothing is written."""
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    try:
        preview = pools.preview_apply(request.user, pool, kind)
    except ValidationError as error:
        return _render(request, pool, kind, status=400, apply_error=" ".join(error.messages))
    return _render(request, pool, kind, apply_preview=preview)


@require_POST
def apply(request, pool_id):
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    try:
        in_scope = pools.apply_now(request.user, pool, kind, request.POST.get("acknowledgement"))
    except pools.RunQueuedError:
        messages.warning(request, RUN_QUEUED)
    except pools.AckError:
        messages.error(request, _("Change Not Applied: this change needs the acknowledgment from its own preview. "
                                  "Preview it again."))
    except ValidationError as error:
        _error(request, _("Change Not Applied"), error)
    else:
        messages.success(request, _("Re-run Queued: deduplication runs in the background over %(count)s findings; the "
                                    "result is recorded in Diagnostics.") % {"count": f"{in_scope:,}"})
    return redirect(_pool_url(pool, kind))


@require_POST
def reset_preview(request, pool_id):
    """Preview Cleanup: counts and the acknowledgement Reset External Links needs; nothing is written."""
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    left = _ids(request.POST.getlist("product_ids"))
    try:
        preview = pools.preview_reset(request.user, pool, left, kind)
    except ValidationError as error:
        return _render(request, pool, kind, status=400, left_ids=left, reset_error=" ".join(error.messages))
    return _render(request, pool, kind, left_ids=left, reset_preview=preview)


@require_POST
def reset(request, pool_id):
    _require_edit(request)
    pool, kind = _pool(request, pool_id), _kind(request.POST.get("kind"))
    left = _ids(request.POST.getlist("product_ids"))
    try:
        total = pools.reset_links(request.user, pool, left, kind, request.POST.get("acknowledgement"))
    except pools.RunQueuedError:
        messages.warning(request, RUN_QUEUED)
        return redirect(_pool_url(pool, kind, left=left))
    except pools.AckError:
        messages.error(request, _("Links Not Reset: this change needs the acknowledgment from its own preview. "
                                  "Preview it again."))
        return redirect(_pool_url(pool, kind, left=left))
    except ValidationError as error:
        _error(request, _("Links Not Reset"), error)
        return redirect(_pool_url(pool, kind, left=left))
    messages.success(request, _("Reset Queued: %(count)s findings will be made active again in the background. "
                                "Nothing is deleted.") % {"count": f"{total:,}"})
    return redirect(_pool_url(pool, kind))
