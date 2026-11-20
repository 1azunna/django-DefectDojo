"""
Explorer pages: Vulnerability Explorer (list + detail), Root Causes, Assets Needs Attention and the Tests and Risk
Acceptances lists. The Risk Acceptances row actions post to the OSS expire / reinstate routes; this module never
changes a finding or a risk acceptance.

Views are thin: they parse and validate GET parameters, call ``dojo.pro.explorer.queries`` /
``rootcauses`` / ``services`` with the requesting user (every query is authorization-scoped there) and render.
GET handlers never write. Mutations are POST-only, CSRF-protected and check the Edit permission per object.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme, urlencode
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_POST

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.explorer import queries, rootcauses, services
from dojo.pro.explorer.constants import (
    PAGE_SIZES,
    PANEL_PAGE_SIZES,
    PRIORITY_FIELD_HELP,
    PRIORITY_FIELD_LABELS,
    PRIORITY_FIELDS,
    REASON_MISSING,
)
from dojo.pro.explorer.filtering import filter_widget_context, parse_columns, query_without
from dojo.pro.explorer.ui.filters import (
    risk_acceptance_columns,
    risk_acceptance_drill_filters,
    root_cause_columns,
    test_columns,
    vulnerability_columns,
)
from dojo.pro.explorer.ui.forms import PriorityDataForm
from dojo.pro.shell.table_views import with_table_views
from dojo.utils import add_breadcrumb

PANELS = ("assets", "parsers", "dependencies", "findings")
MISSING_FIELD_KEYS = tuple(queries.MISSING_Q)


def _int(value, default, allowed=None):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    if allowed is not None and value not in allowed:
        return default
    return value


def _search(request, key="search"):
    return (request.GET.get(key) or "").strip()[:200]


def _safe_next(request, fallback):
    target = request.POST.get("next") or request.GET.get("next")
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return target
    return fallback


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
            # Pro sorts counts and dates descending first, names ascending first.
            column.state["next_order"] = column.sort if column.sort in {"vulnerability_id", "type", "display_name",
                                                                         "cause_type", "fixed_version", "name",
                                                                         "organization", "title", "test_type",
                                                                         "engagement", "asset", "environment",
                                                                         "lead", "recommendation", "decision",
                                                                         "owner", "accepted_by",
                                                                         "expiration"} else f"-{column.sort}"


# --------------------------------------------------------------------------------------------------
# Vulnerability Explorer
# --------------------------------------------------------------------------------------------------

@require_GET
@with_table_views("vulnerability_explorer")
def vulnerability_explorer(request):
    columns = vulnerability_columns(queries.id_type_options(request.user))
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    include_inactive = request.GET.get("include_inactive") == "true"
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    rows, order = queries.vulnerability_rows(request.user, search=search, conditions=conditions,
                                             include_inactive=include_inactive, order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_VULNERABILITY_ORDER)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    page.object_list = [queries.decorate_vulnerability_row(row) for row in page.object_list]
    filtered = bool(search or include_inactive or conditions)

    add_breadcrumb(title=_("Vulnerability Explorer"), top_level=True, request=request)
    return render(request, "pro/explorer/vulnerability_list.html", {
        "columns": columns,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "include_inactive": include_inactive,
        "filtered": filtered,
        "enrichment": services.enrichment_status(),
        "can_sync": request.user.is_superuser,
        "sync_next": request.get_full_path(),
        **filter_widget_context(),
    })


def _vulnerability_or_404(user, vulnerability_id):
    """The registry entity and the user's findings for it; 404 when the user can see none (no existence oracle)."""
    vulnerability = queries.find_vulnerability(vulnerability_id)
    if vulnerability is None:
        raise Http404
    findings = queries.vulnerability_findings(user, vulnerability)
    if not findings.exists():
        raise Http404
    return vulnerability, findings


@require_GET
def vulnerability_detail(request, vulnerability_id):
    vulnerability, findings = _vulnerability_or_404(request.user, vulnerability_id)
    summary = queries.vulnerability_summary(findings)
    representative = queries.representative_finding(findings)

    add_breadcrumb(title=vulnerability.vulnerability_id, top_level=True, request=request)
    return render(request, "pro/explorer/vulnerability_detail.html", {
        "vulnerability": vulnerability,
        "url": queries.advisory_url(vulnerability.vulnerability_id, vulnerability.vulnerability_id_type),
        "summary": summary,
        "worst_cvss": summary["cvssv4_score_max"] if summary["cvssv4_score_max"] is not None
        else summary["cvssv3_score_max"],
        "vectors": queries.cvss_vectors(findings),
        "related": queries.related_identifiers(request.user, vulnerability, findings),
        "representative": representative,
        "panels": [
            ("assets", _("Assets Impacted"), "fa-solid fa-cubes"),
            ("parsers", _("Parser Statistics"), "fa-solid fa-chart-column"),
            ("dependencies", _("Affected Dependencies"), "fa-solid fa-boxes-stacked"),
            ("findings", _("Findings"), "fa-solid fa-flag"),
        ],
    })


@require_GET
def vulnerability_panel(request, vulnerability_id, panel):
    """A lazy panel of the detail page (HTML fragment loaded by htmx when the panel is first expanded)."""
    if panel not in PANELS:
        raise Http404
    vulnerability, findings = _vulnerability_or_404(request.user, vulnerability_id)
    page_size = _int(request.GET.get("page_size"), PANEL_PAGE_SIZES[0], PANEL_PAGE_SIZES)
    base = reverse("pro_vulnerability_panel", args=[vulnerability.vulnerability_id, panel])
    context = {"panel": panel, "vulnerability": vulnerability, "base": base, "page_size": page_size,
               "page_sizes": PANEL_PAGE_SIZES, "pager_id": f"panel-{panel}"}
    if panel == "dependencies":
        rows, truncated = queries.dependencies_breakdown(findings)
        context.update({"rows": rows, "truncated": truncated, "cap": len(rows)})
        return render(request, "pro/explorer/_vulnerability_panel.html", context)
    if panel == "findings":
        show_all = request.GET.get("status") == "all"
        rows = queries.panel_findings(findings, active_only=not show_all)
        context["show_all"] = show_all
    elif panel == "assets":
        rows = queries.products_breakdown(findings)
    else:
        rows = queries.parsers_breakdown(findings)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    context.update({"page": page, "total": page.paginator.count})
    return render(request, "pro/explorer/_vulnerability_panel.html", context)


# --------------------------------------------------------------------------------------------------
# Assets Needs Attention
# --------------------------------------------------------------------------------------------------

def _needs_attention_filters(request, summary):
    missing_field = request.GET.get("missing_field") if request.GET.get("missing_field") in MISSING_FIELD_KEYS else ""
    organizations = {row["id"] for row in summary["by_organization"]}
    organization = _int(request.GET.get("organization"), None)
    organization = organization if organization in organizations else None
    connectors = {row["id"] for row in summary["by_connector"]}
    connector = _int(request.GET.get("connector"), None)
    connector = connector if connector in connectors else None
    order = request.GET.get("o") if (request.GET.get("o") or "").lstrip("-") in {"name", "organization"} else "name"
    return {"missing_field": missing_field, "organization": organization, "connector": connector,
            "search": _search(request), "order": order}


@require_GET
@with_table_views("assets_needing_attention")
def assets_needs_attention(request):
    summary = queries.needs_attention_summary(request.user)
    filters = _needs_attention_filters(request, summary)
    reason = request.GET.get("reason") if request.GET.get("reason") == REASON_MISSING else ""
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    products = queries.assets_needing_attention(request.user, **filters)
    page = Paginator(products, page_size).get_page(request.GET.get("page"))
    ids = [product.id for product in page.object_list]
    connectors = queries.connectors_by_product(ids)
    editable = queries.editable_product_ids(request.user, ids)
    rows = [{
        "product": product,
        "reasons": [REASON_MISSING],
        "missing": [(PRIORITY_FIELD_LABELS[field], PRIORITY_FIELD_HELP[field])
                    for field in queries.missing_fields_of(product)],
        "connectors": connectors.get(product.id, []),
        "can_edit": product.id in editable,
    } for product in page.object_list]
    filtered = any(filters[key] for key in ("missing_field", "organization", "connector", "search")) or bool(reason)

    add_breadcrumb(title=_("Needs Attention"), top_level=True, request=request)
    return render(request, "pro/explorer/needs_attention.html", {
        "summary": summary,
        "filters": filters,
        "reason": reason,
        "rows": rows,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "filtered": filtered,
        "any_editable": bool(editable),
        "field_options": [(field, PRIORITY_FIELD_LABELS[field], summary["by_field"][field])
                          for field in PRIORITY_FIELDS],
        "form": PriorityDataForm(product_ids=ids),
        "search_hidden": query_without(request.GET, "search"),
        "next": request.get_full_path(),
    })


@require_POST
def assets_set_priority_data(request):
    """Bulk "Set priority data" for the selected assets; every asset is checked for Product_Edit."""
    fallback = reverse("pro_assets_needs_attention")
    selected = [_int(value, None) for value in request.POST.getlist("products")]
    selected = [pk for pk in selected if pk is not None][:max(PAGE_SIZES)]
    visible = set(queries.visible_product_ids(request.user, selected))
    form = PriorityDataForm(request.POST, product_ids=sorted(visible))
    if not form.is_valid():
        for errors in form.errors.values():
            for error in errors:
                messages.error(request, error)
        return redirect(_safe_next(request, fallback))
    chosen = set(form.cleaned_data["products"])
    editable = queries.editable_product_ids(request.user, chosen)
    if not editable:
        raise PermissionDenied
    products = list(queries.products_for_update(editable))
    changed = services.set_priority_data(products, form.values())
    skipped = len(chosen - editable)
    messages.success(request, _("Priority data saved for %(n)d of %(total)d selected assets.") % {
        "n": len(changed), "total": len(chosen)})
    if skipped:
        messages.warning(request, _("%(n)d selected assets were skipped: you do not have permission to edit them.")
                         % {"n": skipped})
    return redirect(_safe_next(request, fallback))


# --------------------------------------------------------------------------------------------------
# Root causes
# --------------------------------------------------------------------------------------------------

TRUTHY = {"1", "true", "yes", "on"}
BREAKDOWN_KINDS = ("products", "organizations")
DRAWER_PAGE_SIZES = (10, 25, 50)
FINDINGS_PAGE_SIZES = (10, 20, 50)


@require_GET
@with_table_views("root_causes")
def root_causes_list(request):
    assets, organizations = queries.asset_and_organization_options(request.user)
    columns = root_cause_columns(assets, organizations)
    conditions = parse_columns(columns, request.GET)
    include_subsumed = (request.GET.get("include_subsumed") or "").lower() in TRUTHY
    search = _search(request)
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    rows, order = rootcauses.root_causes(request.user, conditions=conditions, include_subsumed=include_subsumed,
                                         search=search, order=request.GET.get("o"))
    _sort_links(columns, order, rootcauses.DEFAULT_ORDER)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))

    add_breadcrumb(title=_("Root Causes"), top_level=True, request=request)
    return render(request, "pro/explorer/root_causes.html", {
        "columns": columns,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "include_subsumed": include_subsumed,
        "filtered": bool(search or conditions),
        "bands": rootcauses.default_bands(),
        **filter_widget_context(),
    })


def _root_cause_or_404(request, source=None):
    key = ((source or request.GET).get("key") or "")[:800]
    cause = rootcauses.root_cause(request.user, key)
    if cause is None:
        raise Http404
    return key, cause


def _render_root_cause(request, key, cause):
    return render(request, "pro/explorer/_root_cause_drawer.html", {
        "key": key,
        "cause": cause,
        "bands": rootcauses.default_bands(),
        "can_manage": rootcauses.can_manage(request.user, key),
    })


@require_GET
def root_cause_detail(request):
    """The root cause drawer (HTML fragment for DDPro.drawer)."""
    key, cause = _root_cause_or_404(request)
    return _render_root_cause(request, key, cause)


@require_GET
def root_cause_breakdown(request):
    """Assets or organizations affected by a root cause (drawer fragment; search and paging swap only the table)."""
    key, cause = _root_cause_or_404(request)
    kind = request.GET.get("kind") if request.GET.get("kind") in BREAKDOWN_KINDS else "products"
    search = _search(request)
    rows = (rootcauses.product_breakdown(request.user, key, search) if kind == "products"
            else rootcauses.organization_breakdown(request.user, key, search))
    page_size = _int(request.GET.get("page_size"), DRAWER_PAGE_SIZES[0], DRAWER_PAGE_SIZES)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    return render(request, "pro/explorer/_root_cause_breakdown.html", {
        "key": key, "cause": cause, "kind": kind, "search": search, "page": page, "total": page.paginator.count,
        "page_size": page_size, "page_sizes": DRAWER_PAGE_SIZES, "rows_only": request.headers.get("HX-Target") == "pro-rc-breakdown-rows",
        "base": reverse("pro_root_cause_breakdown"), "pager_id": f"rc-{kind}", "bands": rootcauses.default_bands(),
    })


def _findings_context(request, key, product_id, page_number, page_size):
    findings = rootcauses.explained_findings(request.user, key, product_id)
    page = Paginator(findings, page_size).get_page(page_number)
    ids = [finding.id for finding in page.object_list]
    statuses = rootcauses.edge_statuses(key, ids)
    editable = rootcauses.editable_finding_ids(request.user, ids)
    kind, value = rootcauses.parse_key(key)
    rows = [{
        "finding": finding,
        "status": rootcauses.edge_status(statuses, finding.id),
        "can_edit": finding.id in editable,
        "evidence": value if kind == "cve" else rootcauses.purl(finding.component_name, finding.component_version),
    } for finding in page.object_list]
    product = None
    if product_id:
        product = next((f.test.engagement.product for f in page.object_list), None)
    return {"key": key, "rows": rows, "page": page, "total": page.paginator.count, "page_size": page_size,
            "page_sizes": FINDINGS_PAGE_SIZES, "product_id": product_id, "product": product,
            "base": reverse("pro_root_cause_findings"), "pager_id": "rc-findings"}


@require_GET
def root_cause_findings(request):
    """Findings Explained by This Root Cause (drawer fragment), optionally for one asset."""
    key, _cause = _root_cause_or_404(request)
    product_id = _int(request.GET.get("product"), None)
    page_size = _int(request.GET.get("page_size"), FINDINGS_PAGE_SIZES[0], FINDINGS_PAGE_SIZES)
    return render(request, "pro/explorer/_root_cause_findings.html",
                  _findings_context(request, key, product_id, request.GET.get("page"), page_size))


@require_POST
def root_cause_mute(request):
    key, _cause = _root_cause_or_404(request, request.POST)
    if not rootcauses.can_manage(request.user, key):
        raise PermissionDenied
    if request.POST.get("action") == "unmute":
        services.unmute_root_cause(key)
    else:
        services.mute_root_cause(key, request.user, request.POST.get("reason", ""))
    # htmx follows the redirect and swaps the re-rendered drawer (a plain GET: links keep their parameters).
    return redirect(f"{reverse('pro_root_cause_detail')}?{urlencode({'key': key})}")


@require_POST
def root_cause_feedback(request):
    """Confirm or reject one finding's membership (Finding_Edit on that finding's asset)."""
    key, _cause = _root_cause_or_404(request, request.POST)
    status = request.POST.get("status")
    if status not in {"confirmed", "rejected"}:
        raise Http404
    finding_id = _int(request.POST.get("finding"), None)
    finding = rootcauses.member_findings(rootcauses.active_findings(request.user), key).filter(id=finding_id).first()
    if finding is None:
        raise Http404
    if not rootcauses.editable_finding_ids(request.user, [finding.id]):
        raise PermissionDenied
    services.set_edge_feedback(key, finding, status, request.user)
    params = {"key": key}
    for name in ("product", "page", "page_size"):
        value = _int(request.POST.get(name), None)
        if value:
            params[name] = value
    return redirect(f"{reverse('pro_root_cause_findings')}?{urlencode(params)}")


# --------------------------------------------------------------------------------------------------
# Tests list
# --------------------------------------------------------------------------------------------------

@login_required
@require_GET
@with_table_views("explorer_tests")
def tests_list(request):
    columns = test_columns(queries.all_test_filter_options(request.user))
    conditions = parse_columns(columns, request.GET)
    search = _search(request)
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    tests, order = queries.all_test_rows(request.user, search=search, conditions=conditions, order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_TEST_ORDER)
    page = Paginator(tests, page_size).get_page(request.GET.get("page"))
    ids = [test.id for test in page.object_list]
    editable = queries.permitted_test_ids(request.user, Permissions.Test_Edit, ids)
    deletable = queries.permitted_test_ids(request.user, Permissions.Test_Delete, ids)
    rows = [{"test": test, "can_edit": test.id in editable, "can_delete": test.id in deletable}
            for test in page.object_list]

    add_breadcrumb(title=_("All Tests"), top_level=True, request=request)
    return render(request, "pro/explorer/tests_list.html", {
        "columns": columns,
        "rows": rows,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "can_add": queries.can_add_tests(request.user),
        **filter_widget_context(),
    })


@login_required
@require_GET
def tests_engagement_options(request):
    """New Test dialog: the engagements the user may add tests to, each with the OSS add-tests URL."""
    engagements = queries.new_test_engagements(request.user, search=_search(request, "q"))
    return JsonResponse({"results": [
        {"id": engagement.id, "name": engagement.name or "", "asset": engagement.product.name,
         "url": reverse("add_tests", args=[engagement.id])}
        for engagement in engagements
    ]})


# --------------------------------------------------------------------------------------------------
# Risk Acceptances list
# --------------------------------------------------------------------------------------------------

@login_required
@require_GET
@with_table_views("explorer_risk_acceptances")
def risk_acceptances_list(request):
    columns = risk_acceptance_columns(queries.risk_acceptance_owner_options(request.user))
    drills = risk_acceptance_drill_filters()
    conditions = parse_columns(columns, request.GET) + parse_columns(drills, request.GET)
    search = _search(request)
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    records, order = queries.risk_acceptance_rows(request.user, search=search, conditions=conditions,
                                                  order=request.GET.get("o"))
    _sort_links(columns, order, queries.DEFAULT_RISK_ACCEPTANCE_ORDER)
    page = Paginator(records, page_size).get_page(request.GET.get("page"))
    hosts = queries.risk_acceptance_hosts([record.id for record in page.object_list])
    # {engagement id: product.enable_full_risk_acceptance} for the engagements the user may edit.
    editable = queries.risk_acceptance_engagements(request.user, {r.eid for r in page.object_list if r.eid})
    rows = [{
        "ra": record,
        "hosts": hosts.get(record.id, []),
        "can_edit": record.eid in editable,
        "can_reinstate": editable.get(record.eid, False),
    } for record in page.object_list]

    add_breadcrumb(title=_("All Risk Acceptances"), top_level=True, request=request)
    return render(request, "pro/explorer/risk_acceptances_list.html", {
        "columns": columns,
        "drills": [column for column in drills if column.state.get("active")],
        "rows": rows,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "return_url": request.get_full_path(),
        "can_add": queries.can_add_risk_acceptances(request.user),
        **filter_widget_context(),
    })


@login_required
@require_GET
def risk_acceptances_engagement_options(request):
    """New Risk Acceptance dialog: engagements the user may edit on assets with full risk acceptance."""
    engagements = queries.risk_acceptance_add_engagements(request.user, search=_search(request, "q"))
    return JsonResponse({"results": [
        {"id": engagement.id, "name": engagement.name or "", "asset": engagement.product.name,
         "url": reverse("add_risk_acceptance", args=[engagement.id])}
        for engagement in engagements
    ]})
