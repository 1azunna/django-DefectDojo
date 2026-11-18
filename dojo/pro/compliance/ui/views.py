"""
Scan Cadence (Pro's /ui/scan-cadence): one page with the Policies, Asset Status and Download Attestation cards, the
New / Edit Cadence Policy dialog (an htmx fragment; a full page without JavaScript), Delete and the attestation file.

Every signed-in user may open the page: it lists only the policies, statuses and filter choices of the assets they may
view (``queries``). Policy writes are POST-only, CSRF-protected and refused (403) to anyone who is not a maintainer.
GET handlers write nothing (no breadcrumb, no message) and run under the hierarchy statement timeout (a 503 page when
it runs out).
"""
from datetime import timedelta
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.labels import get_labels
from dojo.models import Product
from dojo.pro.compliance import queries, services, signals
from dojo.pro.compliance.constants import (
    ATTESTATION_FORMATS,
    DEFAULT_ATTESTATION_DAYS,
    DOCUMENTATION_URL,
    MAX_FILTER_OPTIONS,
    MAX_FORM_OPTIONS,
    PAGE_SIZES,
    STATUS_TAG,
    CadenceStatus,
    Scope,
)
from dojo.pro.compliance.models import ScanCadencePolicy
from dojo.pro.compliance.ui.forms import AttestationForm, ScanCadencePolicyForm
from dojo.pro.explorer.filtering import Column

TIMEOUT_DETAIL = _("The page took too long to load and was stopped. Narrow the asset statuses with a filter.")
CONTENT_TYPES = {"csv": "text/csv; charset=utf-8",
                 "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
# Sort keys Pro sorts ascending on the first click; the others sort descending first.
ASCENDING_FIRST = {"asset", "policy", "status"}


def bounded(view):
    """The read under the statement timeout: rendered whole inside it, or a 503 page saying it ran out."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            with queries.statement_timeout():
                return view(request, *args, **kwargs)
        except queries.ReadTimeoutError:
            response = render(request, "pro/compliance/timeout.html",
                              {"detail": TIMEOUT_DETAIL, "documentation_url": DOCUMENTATION_URL}, status=503)
            response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
            return response
    return wrapper


def _maintainer_or_403(user):
    if not queries.can_manage(user):
        raise PermissionDenied


def _int(value, default=None, allowed=None):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    if allowed is not None and value not in allowed:
        return default
    return value


def _pager(request, page, *, param, size_param, page_size, total):
    """Links of one table's pager; the page carries two tables, so each keeps its own page parameters."""
    def url(number):
        query = request.GET.copy()
        query[param] = number
        return "?" + query.urlencode()

    paginator = page.paginator
    links = [{"gap": True} if number == paginator.ELLIPSIS else
             {"number": number, "url": url(number), "current": number == page.number}
             for number in paginator.get_elided_page_range(page.number, on_each_side=2, on_ends=1)]
    return {
        "page": page, "total": total, "page_size": page_size, "page_sizes": PAGE_SIZES, "size_param": size_param,
        "links": links, "id": param,
        "previous": url(page.previous_page_number()) if page.has_previous() else "",
        "next": url(page.next_page_number()) if page.has_next() else "",
        "hidden": [(key, value) for key in request.GET for value in request.GET.getlist(key)
                   if key not in {param, size_param}],
    }


def _policy_columns():
    return [
        Column("policy", _("Policy"), css="min-w-[16rem]"),
        Column("scope", _("Scope")),
        Column("interval", _("Interval (Days)")),
        Column("enabled", _("Enabled")),
        Column("grace", _("Grace (Days)"), default_hidden=True),
        Column("test_types", _("Qualifying Test Types"), default_hidden=True),
        Column("critical_functions", _("Only Critical or Important Functions"), default_hidden=True),
        Column("notify", _("Alert When Overdue"), default_hidden=True),
        Column("updated", _("Updated (UTC)"), default_hidden=True),
    ]


def _status_columns(order):
    labels = get_labels()
    columns = [
        Column("asset", labels.ASSET_LABEL, sort="asset", css="min-w-[12rem]"),
        Column("policy", _("Policy"), sort="policy", css="min-w-[12rem]"),
        Column("status", _("Status"), sort="status"),
        Column("last_scan", _("Last Scan (UTC)"), sort="last_scan"),
        Column("evaluated", _("Evaluated (UTC)"), sort="evaluated"),
        Column("organization", labels.ORG_LABEL, default_hidden=True),
        Column("last_test_type", _("Last Test Type"), default_hidden=True),
        Column("interval", _("Interval (Days)"), default_hidden=True),
        Column("grace", _("Grace (Days)"), default_hidden=True),
        Column("overdue_since", _("Overdue Since (UTC)"), default_hidden=True),
    ]
    current, descending = order.lstrip("-"), order.startswith("-")
    for column in columns:
        if not column.sort:
            continue
        if column.sort == current:
            column.state["sorted"] = "desc" if descending else "asc"
            column.state["next_order"] = column.sort if descending else f"-{column.sort}"
        else:
            column.state["sorted"] = None
            column.state["next_order"] = column.sort if column.sort in ASCENDING_FIRST else f"-{column.sort}"
    return columns


def _status_filters(request):
    status = request.GET.get("status") or ""
    return {
        "status": status if status in CadenceStatus.values else "",
        "policy": _int(request.GET.get("policy")),
        "asset": _int(request.GET.get("asset")),
        "organization": _int(request.GET.get("organization")),
        "regulation": _int(request.GET.get("regulation")),
    }


def _page(request, *, attestation_form=None, attestation_error="", status=200):
    user = request.user
    manage = queries.can_manage(user)

    policies = (queries.visible_policies(user).select_related("product_type", "regulation", "product")
                .prefetch_related("required_test_types").order_by("name", "id"))
    policy_size = _int(request.GET.get("ppage_size"), PAGE_SIZES[0], PAGE_SIZES)
    policy_page = Paginator(policies, policy_size).get_page(request.GET.get("ppage"))
    policy_rows = [{"policy": policy, "scope": services.scope_label(policy),
                    "test_types": ", ".join(t.name for t in policy.required_test_types.all())}
                   for policy in policy_page.object_list]

    filters = _status_filters(request)
    statuses = queries.visible_statuses(user)
    options = queries.status_filter_options(user, statuses)
    rows, order = queries.order_statuses(
        queries.filter_statuses(statuses, **filters).select_related("product", "product__prod_type", "policy",
                                                                    "last_test_type"),
        request.GET.get("o"))
    status_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    status_page = Paginator(rows, status_size).get_page(request.GET.get("page"))
    status_rows = [{"row": row, "tag": STATUS_TAG[row.status], "label": CadenceStatus(row.status).label}
                   for row in status_page.object_list]

    today = services.utc_today()
    if attestation_form is None:
        attestation_values = {"policy": "", "start": today - timedelta(days=DEFAULT_ATTESTATION_DAYS - 1),
                              "end": today, "format": ATTESTATION_FORMATS[0]}
    else:
        attestation_values = {name: attestation_form.data.get(name, "") for name in ("policy", "start", "end", "format")}
    return render(request, "pro/compliance/scan_cadence.html", {
        "can_manage": manage,
        "documentation_url": DOCUMENTATION_URL,
        "policy_columns": _policy_columns(),
        "policy_rows": policy_rows,
        "policy_pager": _pager(request, policy_page, param="ppage", size_param="ppage_size", page_size=policy_size,
                               total=policy_page.paginator.count),
        "status_columns": _status_columns(order),
        "status_rows": status_rows,
        "status_pager": _pager(request, status_page, param="page", size_param="page_size", page_size=status_size,
                               total=status_page.paginator.count),
        "filters": {key: "" if value is None else str(value) for key, value in filters.items()},
        "filtered": any(value not in {None, ""} for value in filters.values()),
        "status_choices": [(status, CadenceStatus(status).label) for status in CadenceStatus.values],
        "options": options,
        "keep_status": [(key, value) for key in ("o", "page_size", "ppage", "ppage_size")
                        for value in request.GET.getlist(key)],
        "attestation_policies": list(queries.visible_policies(user).order_by("name", "id")
                                     .values_list("id", "name")[:MAX_FILTER_OPTIONS]),
        "attestation": {key: str(value) for key, value in attestation_values.items()},
        "attestation_formats": ATTESTATION_FORMATS,
        "attestation_error": attestation_error,
        "today": today.isoformat(),
    }, status=status)


@login_required
@require_GET
@bounded
def scan_cadence(request):
    return _page(request)


@login_required
@require_GET
@bounded
def attestation(request):
    """The attestation file of one visible policy; a bad request re-renders the page with the reason (400)."""
    form = AttestationForm(request.GET, user=request.user)
    if not form.is_valid():
        error = next(iter(form.errors.values()))[0]
        return _page(request, attestation_form=form, attestation_error=error, status=400)
    data = form.cleaned_data
    try:
        content = services.build_attestation(request.user, data["policy"], data["start"], data["end"], data["format"])
    except ValidationError as error:
        return _page(request, attestation_form=form, attestation_error=error.messages[0], status=400)
    response = HttpResponse(content, content_type=CONTENT_TYPES[data["format"]])
    filename = services.attestation_filename(data["policy"], data["start"], data["end"], data["format"])
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def _form_page(request, form, *, policy=None, status=200):
    in_dialog = request.headers.get("HX-Request") == "true"
    labels = get_labels()
    selected = {name: str(form[name].value() or "") for name in ("scope_type", "product_type", "regulation",
                                                                  "business_criticality", "product")}
    selected_types = {str(value) for value in form["required_test_types"].value() or []}
    product_ids = [value for value in [selected["product"]] if value.isdigit()]
    # Options come from the form's user-scoped querysets; a posted id outside them is never rendered.
    products = form.fields["product"].queryset.order_by("name")
    product_options = list(products.values_list("id", "name")[:MAX_FORM_OPTIONS])
    if product_ids and int(product_ids[0]) not in {pid for pid, _name in product_options}:
        product_options += list(products.filter(id=int(product_ids[0])).values_list("id", "name"))
    return render(request, "pro/compliance/_policy_form.html" if in_dialog else "pro/compliance/policy_form.html", {
        "form": form,
        "policy": policy,
        "in_dialog": in_dialog,
        "title": _("Edit Cadence Policy") if policy else _("New Cadence Policy"),
        "action": reverse("pro_scan_cadence_policy_edit", args=[policy.id]) if policy else
        reverse("pro_scan_cadence_policy_add"),
        "scope_choices": [(Scope.ALL, Scope.ALL.label), (Scope.ORGANIZATION, labels.ORG_LABEL),
                          (Scope.REGULATION, Scope.REGULATION.label), (Scope.CRITICALITY, Scope.CRITICALITY.label),
                          (Scope.ASSET, labels.ASSET_LABEL)],
        "selected": selected,
        "selected_types": selected_types,
        "organization_options": list(form.fields["product_type"].queryset.order_by("name")
                                     .values_list("id", "name")[:MAX_FORM_OPTIONS]),
        "regulation_options": list(form.fields["regulation"].queryset.values_list("id", "name")),
        "criticality_options": Product.BUSINESS_CRITICALITY_CHOICES,
        "product_options": product_options,
        "test_type_options": list(form.fields["required_test_types"].queryset.values_list("id", "name")),
        "organization_label": labels.ORG_LABEL,
        "asset_label": labels.ASSET_LABEL,
    }, status=200 if in_dialog else status)  # htmx swaps only 2xx: the dialog shows its errors from a 200


def _saved(request, policy, created):
    signals.policy_saved(policy.id)
    messages.success(request, _("Policy “%(name)s” created.") % {"name": policy.name} if created else
                     _("Policy “%(name)s” saved.") % {"name": policy.name})
    if request.headers.get("HX-Request") == "true":
        response = HttpResponse(status=204)
        response["HX-Redirect"] = reverse("pro_scan_cadence")
        return response
    return redirect("pro_scan_cadence")


@login_required
@require_http_methods(["GET", "POST"])
def policy_add(request):
    _maintainer_or_403(request.user)
    if request.method == "POST":
        form = ScanCadencePolicyForm(request.POST, user=request.user)
        if form.is_valid():
            policy = form.save(commit=False)
            policy.created_by = request.user
            policy.save()
            form.save_m2m()
            return _saved(request, policy, created=True)
        return _form_page(request, form, status=400)
    return _form_page(request, ScanCadencePolicyForm(user=request.user))


@login_required
@require_http_methods(["GET", "POST"])
def policy_edit(request, pk):
    _maintainer_or_403(request.user)
    policy = get_object_or_404(ScanCadencePolicy, pk=pk)
    if request.method == "POST":
        form = ScanCadencePolicyForm(request.POST, instance=policy, user=request.user)
        if form.is_valid():
            return _saved(request, form.save(), created=False)
        return _form_page(request, form, policy=policy, status=400)
    return _form_page(request, ScanCadencePolicyForm(instance=policy, user=request.user), policy=policy)


@login_required
@require_POST
def policy_delete(request, pk):
    _maintainer_or_403(request.user)
    policy = get_object_or_404(ScanCadencePolicy, pk=pk)
    name = policy.name
    policy.delete()
    messages.success(request, _("Policy “%(name)s” deleted, with its asset statuses.") % {"name": name})
    return redirect("pro_scan_cadence")
