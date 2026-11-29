"""
Attack Surface pages: All Locations, All URLs, the Location detail (with its Referenced By and Affected Open Findings
tables), New URL / Edit URL, All Dependencies (with New / Edit / Delete Dependency and Set Support Metadata), All
Source Code, All Components, All Images with the Container Image detail (Findings in This Image, Link Repository,
Unlink), All Cloud Resources, the AI Inventory and Asset Discovery's All Domains, All IP Addresses and All Certificates.

Views are thin: they parse and bound the request, then call ``queries`` (reads, scoped to what the user may see)
or ``services`` (changes, which check the permission on every object). GET handlers never write and run under the
hierarchy statement timeout (a 503 page when it runs out); changes are POST-only and CSRF-protected. Every page
404s while the Locations feature is off (``dojo.location.feature.locations_enabled``).
"""
import json
from functools import partial, wraps
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.core.paginator import Paginator
from django.http import Http404, QueryDict
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy as _lazy
from django.utils.translation import ngettext
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.labels import get_labels
from dojo.location.feature import locations_enabled
from dojo.location.status import FindingLocationStatus
from dojo.pro.attack_surface import ai, queries, services
from dojo.pro.attack_surface.constants import (
    CLOSED_REFERENCE_STATUSES,
    DEVICES_DOCUMENTATION_URL,
    DOCUMENTATION_URL,
    LOCATION_TYPE_LABELS,
    MAX_FORM_OPTIONS,
    PAGE_SIZES,
    REFERENCE_STATUSES,
    SEVERITIES,
    SUPPORT_LEVEL_LABELS,
    SUPPORT_LEVEL_TAG,
    SUPPORT_LEVELS,
)
from dojo.pro.attack_surface.models import NAME_LENGTH, PART_LENGTH, VERSION_LENGTH, metadata_sources
from dojo.pro.attack_surface.purl import component_purl
from dojo.pro.attack_surface.ui.filters import (
    ai_columns,
    asset_columns,
    certificate_columns,
    cloud_columns,
    code_columns,
    component_columns,
    dependency_columns,
    finding_columns,
    host_columns,
    image_columns,
    location_columns,
    url_columns,
)
from dojo.pro.attack_surface.ui.forms import DependencyForm, LinkRepositoryForm, SupportMetadataForm, URLForm
from dojo.pro.connectors.constants import VIEW_PERMISSION as CONNECTOR_VIEW_PERMISSION
from dojo.pro.explorer.filtering import filter_widget_context, parse_columns, query_without
from dojo.url.models import URL
from dojo.utils import add_breadcrumb

# Sort keys Pro sorts ascending on the first click (names and text); every other column sorts descending first.
ASCENDING_FIRST = {"type", "value", "tags", "protocol", "host", "path", "query", "fragment", "user_info", "asset",
                   "relationship", "finding", "product", "component", "version", "sla", "dependency", "package_type",
                   "namespace", "name", "supplier", "support_level", "end_of_support", "line", "organization",
                   "registry", "repository", "tag", "digest", "built_from", "assets", "subject", "issuer",
                   "fingerprint", "serial_number", "kind", "category", "provider", "authorization", "versions",
                   "source_ref"}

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


# --------------------------------------------------------------------------------------------------
# All Dependencies, New / Edit / Delete Dependency, Set Support Metadata
# --------------------------------------------------------------------------------------------------

TOKEN_LIMITS = (PART_LENGTH, PART_LENGTH, NAME_LENGTH, VERSION_LENGTH, PART_LENGTH, PART_LENGTH)


def _dependency_key(raw):
    """
    A posted row selection (the JSON list the list renders: Organization id, then the six pURL parts) as a
    ``queries.row_key``, or None when it is not one.
    """
    if not raw or len(raw) > 4096:
        return None
    try:
        token = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(token, list) or len(token) != len(TOKEN_LIMITS) + 1:
        return None
    organization, parts = token[0], token[1:]
    if (isinstance(organization, bool) or not isinstance(organization, int) or organization < 1
            or not all(isinstance(p, str) for p in parts) or not parts[0] or not parts[2]):
        return None
    if any(len(part) > limit or "\x00" in part or queries.KEY_SEPARATOR in part
           for part, limit in zip(parts, TOKEN_LIMITS, strict=True)):
        return None
    return queries.row_key(organization, parts)


def _decorate_dependencies(user, rows):
    """Per row: the row actions the user may take (three queries for the page, whatever its length)."""
    permitted = queries.permitted_dependency_keys(user, Permissions.Location_Edit, rows)
    deletable = queries.deletable_dependency_ids(user, [(row["dependency_id"], row["p_org"]) for row in rows
                                                        if row["dependency_id"]])
    for row in rows:
        row["can_edit"] = bool(row["dependency_id"]) and row["key"] in permitted
        row["can_set_support"] = row["key"] in permitted
        row["can_delete"] = row["dependency_id"] in deletable
        row["support_label"] = SUPPORT_LEVEL_LABELS.get(row["support_level"] or "")
        row["support_tag"] = SUPPORT_LEVEL_TAG.get(row["support_level"] or "", "dd-tag--neutral")
        row["sources"] = metadata_sources(row)
    return rows


@login_required
@require_GET
@locations_feature
@bounded
def dependencies(request):
    user = request.user
    columns = dependency_columns()
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    rows, order = queries.dependency_rows(user, search=search, conditions=conditions, order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_DEPENDENCY_ORDER)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    decorated = _decorate_dependencies(user, list(page.object_list))
    add_breadcrumb(title=_("All Dependencies"), top_level=True, request=request)
    return render(request, "pro/attack_surface/dependencies.html", {
        "columns": columns,
        "rows": decorated,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "can_add": user.is_superuser or queries.can_add_locations(user),
        "selectable": any(row["can_set_support"] for row in decorated),
        "support_form": SupportMetadataForm(),
        "support_levels": SUPPORT_LEVELS,
        **filter_widget_context(),
    })


def _dependency_form_page(request, form, *, title, heading):
    # Chosen ids come from the request on a postback: only those in the fields' user-scoped querysets are rendered.
    selected_products = [int(v) for v in form["products"].value() or [] if str(v).isdigit()]
    selected_findings = [int(v) for v in form["findings"].value() or [] if str(v).isdigit()]
    product_options, kept_products = queries.product_options(request.user, form.fields["products"].queryset,
                                                             selected_products)
    finding_options, kept_findings = queries.finding_options(request.user, form.fields["findings"].queryset,
                                                             selected_findings)
    return render(request, "pro/attack_surface/dependency_form.html", {
        "form": form,
        "title": title,
        "heading": heading,
        "product_options": product_options,
        "finding_options": finding_options,
        "selected_products": {str(pid) for pid in kept_products},
        "selected_findings": {str(fid) for fid in kept_findings},
        "tags": form["tags"].value() or [],
        "organization_options": (list(form.fields["organization"].queryset.values_list("id", "name")[:MAX_FORM_OPTIONS])
                                 if "organization" in form.fields else []),
        "selected_organization": str(form["organization"].value() or "") if "organization" in form.fields else "",
        "organization_label": get_labels().ORG_LABEL,
        "record_organization": form.record.organization.name if form.record is not None else "",
        "support_levels": SUPPORT_LEVELS,
    })


@login_required
@require_http_methods(["GET", "POST"])
@locations_feature
def dependency_new(request):
    user = request.user
    if not (user.is_superuser or queries.can_add_locations(user)):
        raise Http404
    form = DependencyForm(request.POST or None, user=user)
    if request.method == "POST" and form.is_valid():
        try:
            services.create_dependency(user, form.cleaned_data["organization"], form.identity(),
                                       products=form.cleaned_data["products"], findings=form.cleaned_data["findings"],
                                       tags=form.cleaned_data["tags"], support=form.support())
        except services.DependencyExistsError:
            form.add_error(None, _("That dependency already exists."))
        else:
            messages.success(request, _("New Dependency Created"), extra_tags="alert-success")
            return redirect("pro_dependencies")
    add_breadcrumb(title=_("All Dependencies"), url=reverse("pro_dependencies"), top_level=True, request=request)
    add_breadcrumb(title=_("New Dependency"), top_level=False, request=request)
    return _dependency_form_page(request, form, title=_("New Dependency"), heading=_("New Dependency"))


@login_required
@require_http_methods(["GET", "POST"])
@locations_feature
def dependency_edit(request, dependency_id):
    user = request.user
    record = queries.dependency_or_404(user, dependency_id)
    current_products, current_findings = queries.current_dependency_ties(user, record)
    form = DependencyForm(request.POST or None, user=user, record=record, current_products=current_products,
                          current_findings=current_findings)
    if request.method == "POST" and form.is_valid():
        try:
            services.update_dependency(user, record, identity=form.identity(),
                                       products=form.cleaned_data["products"], findings=form.cleaned_data["findings"],
                                       tags=form.cleaned_data["tags"], support=form.support())
        except services.DependencyExistsError:
            form.add_error(None, _("That dependency already exists."))
        else:
            messages.success(request, _("Dependency Updated Successfully"), extra_tags="alert-success")
            return redirect("pro_dependencies")
    add_breadcrumb(title=_("All Dependencies"), url=reverse("pro_dependencies"), top_level=True, request=request)
    add_breadcrumb(title=_("Edit %(name)s") % {"name": record.name}, top_level=False, request=request)
    return _dependency_form_page(request, form, title=_("Edit %(name)s") % {"name": record.name},
                                 heading=_('Edit Dependency "%(name)s"') % {"name": record.name})


@login_required
@require_POST
@locations_feature
def dependency_delete(request, dependency_id):
    user = request.user
    record = queries.dependency_or_404(user, dependency_id, Permissions.Location_Delete)
    if record.pk not in queries.deletable_dependency_ids(user, [(record.pk, record.organization_id)]):
        raise Http404
    services.delete_dependency(user, record)
    messages.success(request, _("The selected dependency was deleted successfully."), extra_tags="alert-success")
    return redirect("pro_dependencies")


def _list_return(request, name):
    """The list page to go back to, with the query string the drawer posted (re-encoded, never a URL)."""
    query = QueryDict(request.POST.get("return_query") or "").urlencode()
    return reverse(name) + (f"?{query}" if query else "")


@login_required
@require_POST
@locations_feature
def dependency_support(request):
    """Pro's "Set Support Metadata" bulk action on the selected rows of the Dependencies list."""
    target = _list_return(request, "pro_dependencies")
    tokens = request.POST.getlist("dependency")
    keys = [key for key in (_dependency_key(raw) for raw in tokens) if key]
    form = SupportMetadataForm(request.POST)
    if not tokens:
        messages.error(request, _("Choose at least one dependency."), extra_tags="alert-danger")
        return redirect(target)
    if not form.is_valid():
        for errors in form.errors.values():
            for error in errors:
                messages.error(request, error, extra_tags="alert-danger")
        return redirect(target)
    result = services.set_support_metadata(request.user, keys, form.support())
    skipped = result.skipped + (len(set(tokens)) - len(set(keys)))
    if result.updated:
        messages.success(request, ngettext("Support metadata set on %(count)s component.",
                                           "Support metadata set on %(count)s components.",
                                           result.updated) % {"count": result.updated}, extra_tags="alert-success")
    if skipped:
        messages.warning(request, ngettext("%(count)s selected dependency was skipped: you cannot change it here.",
                                           "%(count)s selected dependencies were skipped: you cannot change them here.",
                                           skipped) % {"count": skipped}, extra_tags="alert-warning")
    return redirect(target)


# --------------------------------------------------------------------------------------------------
# All Source Code
# --------------------------------------------------------------------------------------------------

@login_required
@require_GET
@locations_feature
@bounded
def code_locations(request):
    columns = code_columns()
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    rows, order = queries.code_rows(request.user, search=search, conditions=conditions, order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_CODE_ORDER)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    add_breadcrumb(title=_("All Source Code"), top_level=True, request=request)
    return render(request, "pro/attack_surface/code_locations.html", {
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


# --------------------------------------------------------------------------------------------------
# All Images, Container Image detail, Link Repository / Unlink
# --------------------------------------------------------------------------------------------------

@login_required
@require_GET
@locations_feature
@bounded
def images(request):
    user = request.user
    columns = image_columns()
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    rows, order = queries.image_rows(user, search=search, conditions=conditions, order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_IMAGE_ORDER)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    add_breadcrumb(title=_("All Images"), top_level=True, request=request)
    return render(request, "pro/attack_surface/images.html", {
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


def _image_page(request, image, form=None):
    user = request.user
    built_from = queries.visible_built_from(user, image)
    # A Built From asset the user cannot view is neither shown nor changeable (the services refuse it as well).
    can_edit = (image.pk in queries.editable_image_ids(user, [image.pk])
                and (image.built_from_id is None or built_from is not None))
    add_breadcrumb(title=_("All Images"), url=reverse("pro_container_images"), top_level=True, request=request)
    add_breadcrumb(title=_("Image"), top_level=False, request=request)
    return render(request, "pro/attack_surface/image.html", {
        "image": image,
        "built_from": built_from,
        "runs_in": queries.image_runs_in(user, image),
        "can_edit": can_edit,
        "repository_options": queries.repository_options(user, image) if can_edit else [],
        "form": form or LinkRepositoryForm(user=user, image=image),
        "severity": queries.image_severity_breakdown(user, image),
        "severities": SEVERITIES,
        "asset_label": get_labels().ASSET_LABEL,
        "documentation_url": DOCUMENTATION_URL,
    }, status=400 if form is not None else 200)


@login_required
@require_GET
@locations_feature
@bounded
def image_detail(request, image_id):
    return _image_page(request, queries.image_or_404(request.user, image_id))


@login_required
@require_GET
@locations_feature
@bounded
def image_findings(request, image_id):
    """Findings in This Image (an HTML fragment the detail page loads into its card)."""
    user = request.user
    image = queries.image_or_404(user, image_id)
    columns = finding_columns(queries.image_finding_asset_options(user, image))
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    findings, order = queries.image_finding_rows(user, image, search=search, conditions=conditions,
                                                 order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_FINDING_ORDER)
    page = Paginator(findings, page_size).get_page(request.GET.get("page"))
    editable = queries.permitted_finding_ids(user, Permissions.Finding_Edit, [f.id for f in page.object_list])
    return render(request, "pro/attack_surface/_image_findings_panel.html", {
        "image": image,
        "base": reverse("pro_container_image_findings", args=[image.id]),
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
        **filter_widget_context(),
    })


def _link_messages(request, result):
    if result.drawn:
        messages.success(request, _("Derived-from links drawn to the repository's asset from: %(names)s.") % {
            "names": ", ".join(result.drawn)}, extra_tags="alert-success")
    for name, reason in result.refused:
        messages.warning(request, _("No derived-from link was drawn from %(name)s: %(reason)s") % {
            "name": name, "reason": reason}, extra_tags="alert-warning")
    if result.removed:
        messages.info(request, ngettext("%(count)s derived-from link to the previous repository was removed.",
                                        "%(count)s derived-from links to the previous repository were removed.",
                                        result.removed) % {"count": result.removed}, extra_tags="alert-info")


@login_required
@require_POST
@locations_feature
def image_link_repository(request, image_id):
    """Pro's Link Repository dialog: the image's Built From asset, set by hand."""
    user = request.user
    image = queries.image_or_404(user, image_id)
    # Refused alike, before the form is read: no permission, or a current Built From asset the user cannot view.
    if image.pk not in queries.editable_image_ids(user, [image.pk]) or queries.built_from_hidden(user, image):
        raise Http404
    form = LinkRepositoryForm(request.POST, user=user, image=image)
    if not form.is_valid():
        return _image_page(request, image, form)
    try:
        result = services.link_repository(user, image, form.cleaned_data["product"], form.cleaned_data["revision"])
    except services.ImagePermissionError:
        raise Http404 from None
    messages.success(request, _("Repository Linked. This image now records the repository that built it."),
                     extra_tags="alert-success")
    _link_messages(request, result)
    return redirect("pro_container_image", image.pk)


@login_required
@require_POST
@locations_feature
def image_unlink_repository(request, image_id):
    """Pro's Unlink: the image records no Built From asset any more."""
    user = request.user
    image = queries.image_or_404(user, image_id)
    try:
        result = services.unlink_repository(user, image)
    except services.ImagePermissionError:
        raise Http404 from None
    messages.success(request, _("Repository Unlinked."), extra_tags="alert-success")
    _link_messages(request, result)
    return redirect("pro_container_image", image.pk)


# --------------------------------------------------------------------------------------------------
# All Cloud Resources, AI Inventory, All Domains / All IP Addresses / All Certificates
# --------------------------------------------------------------------------------------------------

def _list_context(request, columns, rows_query, default_order, title, **options):
    """Parse the list's search, filters, sort and page, run ``rows_query`` and return the template context."""
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _page_size(request)
    rows, order = rows_query(request.user, search=search, conditions=conditions, order=request.GET.get("o"),
                             **options)
    _sort_links(columns, order, default_order)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    add_breadcrumb(title=title, top_level=True, request=request)
    return {
        "title": title,
        "columns": columns,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "documentation_url": DOCUMENTATION_URL,
        **filter_widget_context(),
    }


def _host_list(request, kind):
    if kind == queries.IP:
        title, type_label, icon, placeholder = (_("All IP Addresses"), _("IP Address"), "fa-solid fa-network-wired",
                                                _("Address contains"))
    else:
        title, type_label, icon, placeholder = _("All Domains"), _("Domain"), "fa-solid fa-globe", _("Domain contains")
    context = _list_context(request, host_columns(placeholder), partial(queries.host_rows, kind=kind),
                            queries.DEFAULT_HOST_ORDER, title)
    return render(request, "pro/attack_surface/hosts.html", {
        **context, "kind": kind, "type_label": type_label, "icon": icon,
        "page_key": "attack-surface-ips" if kind == queries.IP else "attack-surface-domains",
    })


@login_required
@require_GET
@locations_feature
@bounded
def domains(request):
    return _host_list(request, queries.DOMAIN)


@login_required
@require_GET
@locations_feature
@bounded
def ip_addresses(request):
    return _host_list(request, queries.IP)


@login_required
@require_GET
@locations_feature
@bounded
def cloud_resources(request):
    context = _list_context(request, cloud_columns(), queries.cloud_rows, queries.DEFAULT_CLOUD_ORDER,
                            _("All Cloud Resources"))
    for row in context["page"].object_list:
        row["source_labels"] = [CLOUD_SOURCE_LABELS.get(key, key) for key in row["sources"].split(",") if key]
    return render(request, "pro/attack_surface/cloud_resources.html", context)


# The connectors' names, as the Upstream page shows them.
CLOUD_SOURCE_LABELS = {"google-cloud": "Google Cloud", "google-scc": "Google Cloud SCC",
                       "gcp-artifact-analysis": "GCP Artifact Analysis", "wiz": "Wiz"}


# Pro's Asset Discovery columns (AllUnmanagedDevices).
DEVICE_COLUMNS = (_lazy("Name"), _lazy("IP Addresses"), _lazy("MAC Addresses"), _lazy("Operating System"),
                  _lazy("Device Type"), _lazy("Manufacturer"), _lazy("Source"), _lazy("How Found"),
                  _lazy("Confidence"), _lazy("Onboarding Status"), _lazy("Last Seen"), _lazy("State"))


@login_required
@require_GET
@locations_feature
@user_is_configuration_authorized(CONNECTOR_VIEW_PERMISSION)
def unmanaged_devices(request):
    """Asset Discovery (P8 8.6): Pro's empty state; no EDR connector reports devices in this edition (Q10)."""
    add_breadcrumb(title=_("Asset Discovery"), top_level=True, request=request)
    return render(request, "pro/attack_surface/unmanaged_devices.html", {
        "columns": DEVICE_COLUMNS, "documentation_url": DEVICES_DOCUMENTATION_URL,
    })


@login_required
@require_GET
@locations_feature
@bounded
def certificates(request):
    context = _list_context(request, certificate_columns(), queries.certificate_rows,
                            queries.DEFAULT_CERTIFICATE_ORDER, _("All Certificates"))
    return render(request, "pro/attack_surface/certificates.html", context)


@login_required
@require_GET
@locations_feature
@bounded
def ai_inventory(request):
    shadow = request.GET.get("shadow") == "true"
    context = _list_context(request, ai_columns(), queries.ai_rows, queries.DEFAULT_AI_ORDER, _("AI Inventory"),
                            shadow=shadow)
    verdicts = queries.ai_verdicts(context["page"].object_list)
    for row in context["page"].object_list:
        verdict = verdicts.get((row["test__engagement__product_id"], row["ai_name"]))
        row["verdict_evaluated"] = verdict is not None
        row["verdict_policy"] = verdict.policy_name if verdict else ""
        row["verdict_justification"] = verdict.policy.justification if verdict and verdict.policy else ""
        row["verdict_versions"] = verdict.versions if verdict else ""
        row["kind_label"] = ai.KIND_LABELS.get(row["kind"], row["kind"])
        row["category_label"] = ai.CATEGORY_LABELS.get(row["category"], row["category"])
        row["authorization_label"] = ai.AUTHORIZATION_LABELS.get(row["authorization"], row["authorization"])
        row["authorization_tag"] = ai.AUTHORIZATION_TAG.get(row["authorization"], "dd-tag--neutral")
        row["purl"] = component_purl(row["name"], "")
    summary = queries.ai_summary(request.user)
    columns = {column.key: column for column in context["columns"]}
    kinds, decisions = columns["kind"].state.get("values", []), columns["authorization"].state.get("values", [])
    tiles = [{"key": key, "label": label, "icon": icon, "active": kinds == [key],
              "value": summary["packages"] if key == ai.AI_PACKAGE else None,
              "href": _toggle(request, "kind", key, kinds == [key])}
             for key, label, icon in ai.KIND_TILES]
    pills = [{"key": key, "label": label, "tag": ai.AUTHORIZATION_TAG[key], "value": summary["authorization"][key],
              "active": decisions == [key], "href": _toggle(request, "authorization", key, decisions == [key])}
             for key, label in ai.AUTHORIZATIONS]
    return render(request, "pro/attack_surface/ai_inventory.html", {
        **context,
        "filtered": context["filtered"] or shadow,
        "shadow": shadow,
        "shadow_href": _toggle(request, "shadow", "true", shadow),
        "tiles": tiles,
        "pills": pills,
        "ai_keys": summary["ai_keys"],
        "ai_secret_tag": ai.AI_SECRET_TAG,
    })


def _toggle(request, key, value, active):
    """The current query with ``key`` cleared (``active``) or set to ``value`` alone, from the first page."""
    pairs = query_without(request.GET, key, f"{key}_mode")
    return "?" + urlencode(pairs if active else [*pairs, (key, value)])
