"""
Attack Surface pages: All Locations, All URLs, the Location detail (with its Referenced By and Affected Open Findings
tables), New URL / Edit URL and All Components.

Views are thin: they parse and bound the request, then call ``queries`` (reads, scoped to what the user may see)
or ``services`` (changes, which check the permission on every object). GET handlers never write and run under the
hierarchy statement timeout (a 503 page when it runs out); changes are POST-only and CSRF-protected. Every page
404s while the Locations feature is off (``dojo.location.feature.locations_enabled``).
"""
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.core.paginator import Paginator
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import ngettext
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.roles_permissions import Permissions
from dojo.labels import get_labels
from dojo.location.feature import locations_enabled
from dojo.location.status import FindingLocationStatus
from dojo.pro.attack_surface import queries, services
from dojo.pro.attack_surface.constants import (
    CLOSED_REFERENCE_STATUSES,
    DOCUMENTATION_URL,
    LOCATION_TYPE_LABELS,
    PAGE_SIZES,
    REFERENCE_STATUSES,
    SEVERITIES,
)
from dojo.pro.attack_surface.ui.filters import (
    asset_columns,
    component_columns,
    finding_columns,
    location_columns,
    url_columns,
)
from dojo.pro.attack_surface.ui.forms import URLForm
from dojo.pro.explorer.filtering import filter_widget_context, parse_columns, query_without
from dojo.url.models import URL
from dojo.utils import add_breadcrumb

# Sort keys Pro sorts ascending on the first click (names and text); every other column sorts descending first.
ASCENDING_FIRST = {"type", "value", "tags", "protocol", "host", "path", "query", "fragment", "user_info", "asset",
                   "relationship", "finding", "product", "component", "version", "sla"}

TIMEOUT_DETAIL = _("The page took too long to load and was stopped. Narrow it with a search or a filter, or sort "
                   "by another column.")


def _int(value, default, allowed=None):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    if allowed is not None and value not in allowed:
        return default
    return value


def _search(request):
    return (request.GET.get("search") or "").strip()[:200]


def _page_size(request):
    return _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)


def _sort_links(columns, order, default):
    """Per column: the ``o`` value its header link sets and its current direction (asc / desc / None)."""
    current = (order or default).lstrip("-")
    descending = (order or default).startswith("-")
    for column in columns:
        if not column.sort:
            continue
        if column.sort == current:
            column.state["sorted"] = "desc" if descending else "asc"
            column.state["next_order"] = column.sort if descending else f"-{column.sort}"
        else:
            column.state["sorted"] = None
            column.state["next_order"] = column.sort if column.sort in ASCENDING_FIRST else f"-{column.sort}"


def _url_of(location):
    """The location's URL subtype, or None for another location type."""
    try:
        return location.url
    except ObjectDoesNotExist:
        return None


def locations_feature(view):
    """404 while the Locations feature is off (the runtime flag; the routes themselves are always mounted)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not locations_enabled():
            raise Http404
        return view(request, *args, **kwargs)
    return wrapper


def bounded(view):
    """The read under ``queries.statement_timeout``: rendered whole inside it, or a 503 page saying it ran out."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            with queries.statement_timeout():
                return view(request, *args, **kwargs)
        except queries.ReadTimeoutError:
            template = ("pro/attack_surface/_timeout_fragment.html" if request.headers.get("HX-Request")
                        else "pro/attack_surface/timeout.html")
            response = render(request, template, {"detail": TIMEOUT_DETAIL, "documentation_url": DOCUMENTATION_URL},
                              status=503)
            response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
            return response
    return wrapper


# --------------------------------------------------------------------------------------------------
# All Locations / All URLs
# --------------------------------------------------------------------------------------------------

def _location_list(request, *, urls_only):
    user = request.user
    columns = url_columns() if urls_only else location_columns()
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    locations, order = queries.location_rows(user, search=search, conditions=conditions,
                                             order=request.GET.get("o"), urls_only=urls_only)
    _sort_links(columns, order, queries.DEFAULT_URL_ORDER if urls_only else queries.DEFAULT_LOCATION_ORDER)
    page = Paginator(locations, page_size).get_page(request.GET.get("page"))
    located = queries.decorate_page(user, page.object_list)
    ids = [location.id for location in located]
    editable = queries.permitted_location_ids(user, Permissions.Location_Edit, ids)
    deletable = queries.permitted_location_ids(user, Permissions.Location_Delete, ids)
    rows = [{
        "location": location,
        "url": _url_of(location),
        "type_label": LOCATION_TYPE_LABELS.get(location.location_type, location.location_type),
        "can_edit": location.id in editable,
        "can_delete": location.id in deletable,
    } for location in located]
    title = _("All URLs") if urls_only else _("All Locations")
    add_breadcrumb(title=title, top_level=True, request=request)
    return render(request, "pro/attack_surface/locations.html", {
        "urls_only": urls_only,
        "title": title,
        "columns": columns,
        "rows": rows,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "can_add": user.is_superuser or queries.can_add_locations(user),
        "closed_statuses": CLOSED_REFERENCE_STATUSES,
        **filter_widget_context(),
    })


@login_required
@require_GET
@locations_feature
@bounded
def locations(request):
    return _location_list(request, urls_only=False)


@login_required
@require_GET
@locations_feature
@bounded
def urls(request):
    return _location_list(request, urls_only=True)


# --------------------------------------------------------------------------------------------------
# Location detail
# --------------------------------------------------------------------------------------------------

@login_required
@require_GET
@locations_feature
@bounded
def location_detail(request, location_id):
    user = request.user
    location = queries.location_or_404(user, location_id)
    first_seen, last_seen = queries.seen_dates(user, location)
    editable = queries.permitted_location_ids(user, Permissions.Location_Edit, [location.id])
    deletable = queries.permitted_location_ids(user, Permissions.Location_Delete, [location.id])
    add_breadcrumb(title=_("All Locations"), url=reverse("pro_locations"), top_level=True, request=request)
    add_breadcrumb(title=location.location_value, top_level=False, request=request)
    return render(request, "pro/attack_surface/location.html", {
        "location": location,
        "url": _url_of(location),
        "type_label": LOCATION_TYPE_LABELS.get(location.location_type, location.location_type),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "can_edit": location.id in editable,
        "can_delete": location.id in deletable,
        "custom_fields": queries.custom_fields(user, location),
        "metrics": {
            "severity": queries.severity_breakdown(user, location),
            "monthly": queries.open_monthly(user, location),
            "severities": SEVERITIES,
        },
    })


@login_required
@require_GET
@locations_feature
@bounded
def location_assets(request, location_id):
    """The Referenced By table (an HTML fragment the detail page loads into its card)."""
    user = request.user
    location = queries.location_or_404(user, location_id)
    columns = asset_columns()
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    references, order = queries.asset_reference_rows(user, location, search=search, conditions=conditions,
                                                     order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_ASSET_ORDER)
    page = Paginator(references, page_size).get_page(request.GET.get("page"))
    return render(request, "pro/attack_surface/_assets_panel.html", {
        "location": location,
        "base": reverse("pro_location_assets", args=[location.id]),
        "columns": columns,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "asset_label": get_labels().ASSET_LABEL,
        **filter_widget_context(),
    })


@login_required
@require_GET
@locations_feature
@bounded
def location_findings(request, location_id):
    """The Affected Open Findings table (an HTML fragment the detail page loads into its card)."""
    user = request.user
    location = queries.location_or_404(user, location_id)
    columns = finding_columns(queries.finding_asset_options(user, location))
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    findings, order = queries.open_finding_rows(user, location, search=search, conditions=conditions,
                                                order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_FINDING_ORDER)
    page = Paginator(findings, page_size).get_page(request.GET.get("page"))
    editable = queries.permitted_finding_ids(user, Permissions.Finding_Edit, [f.id for f in page.object_list])
    return render(request, "pro/attack_surface/_findings_panel.html", {
        "location": location,
        "base": reverse("pro_location_findings", args=[location.id]),
        "columns": columns,
        "rows": [{"finding": finding, "label": queries.finding_label(finding), "can_edit": finding.id in editable}
                 for finding in page.object_list],
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "selectable": bool(editable),
        "reference_statuses": REFERENCE_STATUSES,
        **filter_widget_context(),
    })


@login_required
@require_POST
@locations_feature
def location_reference_status(request, location_id):
    """Pro's "Reference Status" bulk action: one status on this location's references of the selected findings."""
    location = queries.location_or_404(request.user, location_id)
    status = request.POST.get("status") or ""
    finding_ids = [value for value in (_int(raw, None) for raw in request.POST.getlist("finding")) if value]
    target = reverse("pro_location", args=[location.id])
    if status not in FindingLocationStatus.values or not finding_ids:
        messages.error(request, _("Choose a reference status and at least one finding."), extra_tags="alert-danger")
        return redirect(target)
    result = services.set_reference_status(request.user, location, finding_ids, status)
    if result.updated:
        messages.success(request, ngettext("%(count)s location reference updated successfully.",
                                           "%(count)s location references updated successfully.",
                                           result.updated) % {"count": result.updated}, extra_tags="alert-success")
    if result.skipped:
        messages.warning(request, ngettext("%(count)s selected finding was skipped: you cannot edit it here.",
                                           "%(count)s selected findings were skipped: you cannot edit them here.",
                                           result.skipped) % {"count": result.skipped}, extra_tags="alert-warning")
    return redirect(target)


# --------------------------------------------------------------------------------------------------
# New URL / Edit URL
# --------------------------------------------------------------------------------------------------

def _url_form_page(request, form, *, title, heading):
    # Chosen ids come from the request on a postback: only those in the fields' user-scoped querysets are rendered.
    selected_products = [int(v) for v in form["products"].value() or [] if str(v).isdigit()]
    selected_findings = [int(v) for v in form["findings"].value() or [] if str(v).isdigit()]
    product_options, kept_products = queries.product_options(request.user, form.fields["products"].queryset,
                                                             selected_products)
    finding_options, kept_findings = queries.finding_options(request.user, form.fields["findings"].queryset,
                                                             selected_findings)
    return render(request, "pro/attack_surface/url_form.html", {
        "form": form,
        "title": title,
        "heading": heading,
        "product_options": product_options,
        "finding_options": finding_options,
        "selected_products": {str(pid) for pid in kept_products},
        "selected_findings": {str(fid) for fid in kept_findings},
        "tags": form["tags"].value() or [],
    })


@login_required
@require_http_methods(["GET", "POST"])
@locations_feature
def url_new(request):
    user = request.user
    if not (user.is_superuser or queries.can_add_locations(user)):
        raise Http404
    form = URLForm(request.POST or None, user=user)
    if request.method == "POST" and form.is_valid():
        url = services.create_url(user, form.instance, products=form.cleaned_data["products"],
                                  findings=form.cleaned_data["findings"], tags=form.cleaned_data["tags"])
        messages.success(request, _('URL "%(host)s" was added successfully.') % {"host": url.host},
                         extra_tags="alert-success")
        return redirect("pro_urls")
    add_breadcrumb(title=_("All URLs"), url=reverse("pro_urls"), top_level=True, request=request)
    add_breadcrumb(title=_("New URL"), top_level=False, request=request)
    return _url_form_page(request, form, title=_("New URL"), heading=_("New URL"))


@login_required
@require_http_methods(["GET", "POST"])
@locations_feature
def url_edit(request, url_id):
    user = request.user
    url = queries.url_or_404(user, url_id)
    current_products, current_findings = queries.current_associations(user, url.location)
    form = URLForm(request.POST or None, instance=url, user=user, current_products=current_products,
                   current_findings=current_findings)
    if request.method == "POST" and form.is_valid():
        try:
            services.update_url(user, form.instance, renamed=form.renamed, products=form.cleaned_data["products"],
                                findings=form.cleaned_data["findings"], tags=form.cleaned_data["tags"])
        except services.RenameRefusedError:
            form.add_error(None, _("This URL is also recorded by an asset you cannot edit, so its value cannot be "
                                   "changed here."))
        except ValidationError:
            form.add_error(None, _("That URL already exists."))
        else:
            messages.success(request, _('URL "%(host)s" was updated successfully.') % {"host": form.instance.host},
                             extra_tags="alert-success")
            return redirect("pro_urls")
    host = URL.objects.values_list("host", flat=True).get(pk=url.pk)
    add_breadcrumb(title=_("All URLs"), url=reverse("pro_urls"), top_level=True, request=request)
    add_breadcrumb(title=_("Edit %(host)s") % {"host": host}, top_level=False, request=request)
    return _url_form_page(request, form, title=_("Edit %(host)s") % {"host": host},
                          heading=_('Edit URL "%(host)s"') % {"host": host})


# --------------------------------------------------------------------------------------------------
# All Components
# --------------------------------------------------------------------------------------------------

@login_required
@require_GET
@bounded
def components(request):
    columns = component_columns()
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    rows, order = queries.component_rows(request.user, search=search, conditions=conditions,
                                         order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_COMPONENT_ORDER)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    add_breadcrumb(title=_("All Components"), top_level=True, request=request)
    return render(request, "pro/attack_surface/components.html", {
        "columns": columns,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        **filter_widget_context(),
    })
