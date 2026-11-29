"""
Location Map pages (P8 8.3): the asset's map page and its three JSON reads (load, Load more, a node's findings by
severity). GET only, nothing written; 404 while Locations are off or when the user may not view the asset. The reads
run under the hierarchy statement timeout and answer 503 JSON when it runs out.
"""
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET

from dojo.pro.attack_surface import location_map, queries
from dojo.pro.attack_surface.constants import DOCUMENTATION_URL
from dojo.pro.attack_surface.ui.views import TIMEOUT_DETAIL, bounded, locations_feature
from dojo.utils import add_breadcrumb


class BadParameterError(ValueError):
    pass


def json_bounded(view):
    """The read under the statement timeout; 503 JSON when it runs out, 400 JSON for a bad parameter."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            with queries.statement_timeout():
                return view(request, *args, **kwargs)
        except queries.ReadTimeoutError:
            response = JsonResponse({"detail": str(TIMEOUT_DETAIL)}, status=503)
            response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
            return response
        except BadParameterError as error:
            return JsonResponse({"detail": str(error)}, status=400)
    return wrapper


def _region(request):
    region = location_map.REGION_BY_KEY.get(request.GET.get("type", ""))
    if region is None:
        raise BadParameterError(_("Unknown location type."))
    return region


def _text(request, name):
    """An optional text parameter (None when absent), at most a location value long."""
    value = request.GET.get(name)
    if value is not None and len(value) > location_map.VALUE_LENGTH:
        raise BadParameterError(_("%(name)s is too long.") % {"name": name})
    return value


# The largest offset or limit accepted: far past any asset's groups or locations. A larger one is a 400, never a value
# the database cannot hold (a bigint overflow, 500).
MAX_COUNT = 1_000_000


def _count(request, name, default):
    raw = request.GET.get(name)
    if raw in {None, ""}:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise BadParameterError(_("%(name)s must be a whole number.") % {"name": name}) from None
    if value < 0:
        raise BadParameterError(_("%(name)s must not be negative.") % {"name": name})
    if value > MAX_COUNT:
        raise BadParameterError(_("%(name)s must be at most %(max)s.") % {"name": name, "max": MAX_COUNT})
    return value


@login_required
@require_GET
@locations_feature
@bounded
def page(request, product_id):
    product = location_map.asset_or_404(request.user, product_id)
    add_breadcrumb(parent=product, title=_("Locations"), top_level=False, request=request)
    config = {
        "asset": {"id": product.id, "name": product.name},
        "urls": {
            "load": reverse("pro_asset_location_map_load", args=[product.id]),
            "expand": reverse("pro_asset_location_map_expand", args=[product.id]),
            "stats": reverse("pro_asset_location_map_stats", args=[product.id]),
        },
        "types": [{"type": region.key, "label": str(region.label)} for region in location_map.REGIONS],
        "per_level": location_map.MAP_PER_LEVEL,
        "load_amounts": list(location_map.MAP_LOAD_AMOUNTS),
        "i18n": {
            "loadFailed": _("Unable to load the location map."),
            "expandFailed": _("Unable to load more of the map."),
            "load": _("Load"),
            "loadHelp": _("Load more of what sits under this node."),
            "selectNode": _("Select a node on the canvas to act on it."),
            "selectFirst": _("Select a node on the canvas first."),
            "selectLocation": _("Select a single location: a group is drawn from several."),
            "noPage": _("This location has no page of its own."),
            "copied": _("Copied to the clipboard."),
            "location": _("Location"),
            "locations": _("Locations"),
            "group": _("Group"),
            "region": _("Region"),
            "more": _("Not drawn"),
            "findings": _("Findings"),
            "activeFindings": _("Active Findings"),
            "status": _("Status"),
            "children": _("Children"),
            "total": _("Total"),
            "severity": _("Severity"),
            "bySeverity": _("Active Findings by Severity"),
            "statsUnavailable": _("The findings could not be loaded."),
            "loading": _("Loading..."),
            "none": _("None"),
        },
    }
    return render(request, "pro/attack_surface/location_map.html", {
        "product": product,
        "lmap_config": config,
        "can_add": request.user.is_superuser or queries.can_add_locations(request.user),
        "documentation_url": DOCUMENTATION_URL,
    })


@login_required
@require_GET
@locations_feature
@json_bounded
def load(request, product_id):
    product = location_map.asset_or_404(request.user, product_id)
    return JsonResponse(location_map.load_map(request.user, product))


@login_required
@require_GET
@locations_feature
@json_bounded
def expand(request, product_id):
    product = location_map.asset_or_404(request.user, product_id)
    region = _region(request)
    offset = _count(request, "offset", 0)
    limit = max(1, min(_count(request, "limit", location_map.MAP_PER_LEVEL), location_map.MAP_MAX_LIMIT))
    return JsonResponse(location_map.expand(request.user, product, region, _text(request, "group"), offset, limit))


@login_required
@require_GET
@locations_feature
@json_bounded
def stats(request, product_id):
    product = location_map.asset_or_404(request.user, product_id)
    region = _region(request)
    return JsonResponse(location_map.node_stats(request.user, product, region, _text(request, "group"),
                                                _text(request, "value")))
