"""Prioritization Engines, asset engine assignment, priority override and Finding Enrichment settings."""
import json

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.authorization_decorators import user_is_authorized, user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.finding.queries import get_authorized_findings
from dojo.models import Finding, Product
from dojo.pro.archived import live
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.prioritization import enrichment, services, tasks
from dojo.pro.prioritization.constants import (
    ASSET_SCALARS,
    BAND_ORDER,
    FINDING_SCALARS,
    SCALAR_FIELDS,
    SEVERITIES,
)
from dojo.pro.prioritization.models import (
    FindingEnrichmentSettings,
    FindingPriority,
    PrioritizationEngine,
    ProductPrioritization,
)
from dojo.pro.prioritization.ui.forms import (
    THRESHOLD_FIELDS,
    AssetEngineForm,
    FindingEnrichmentSettingsForm,
    PreviewForm,
    PrioritizationEngineForm,
    PriorityOverrideForm,
)
from dojo.product.queries import get_authorized_products
from dojo.utils import add_breadcrumb

PAGE_SIZES = (10, 25, 50, 100)
LIST_ORDERING = {
    "id": "id", "name": "name", "description": "description",
    "low": "low_risk_threshold", "medium": "medium_risk_threshold",
    "needs_action": "needs_action_risk_threshold", "urgent": "urgent_risk_threshold", "assets": "asset_count",
}
RECALC_FIELDS = (*SCALAR_FIELDS, *THRESHOLD_FIELDS, "actively_exploited_risk_floor", "reachable_risk_floor",
                 "unreachable_risk_ceiling")


def _superuser_required(request):
    if not request.user.is_superuser:
        raise PermissionDenied


def _safe_next(request, fallback):
    target = request.POST.get("next") or request.GET.get("next")
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return target
    return fallback


def _asset_counts(engines, user):
    """
    Assets the user may view, per engine; the Default engine also counts every such asset without an
    assignment (2 queries).
    """
    authorized = live(get_authorized_products(Permissions.Product_View, user)).values("id")
    assigned = dict(ProductPrioritization.objects.filter(product_id__in=authorized)
                    .values("engine_id").annotate(n=Count("product_id")).values_list("engine_id", "n"))
    unassigned = Product.objects.filter(id__in=authorized, pro_prioritization__isnull=True).count()
    return {e.id: assigned.get(e.id, 0) + (unassigned if e.is_default else 0) for e in engines}


def _queue_engine_recalculation(engine):
    PrioritizationEngine.objects.filter(id=engine.id).update(async_updating=True)
    dojo_dispatch_task(tasks.recalculate_engine, engine.id, trigger=str(Trigger.UI), force_async=True)


# --------------------------------------------------------------------------------------------------
# Engines
# --------------------------------------------------------------------------------------------------

@require_GET
@user_is_configuration_authorized("pro_prioritization.view_prioritizationengine")
def engine_list(request):
    query = (request.GET.get("q") or "").strip()
    engines = list(PrioritizationEngine.objects.filter(Q(name__icontains=query) | Q(description__icontains=query))
                   if query else PrioritizationEngine.objects.all())
    counts = _asset_counts(engines, request.user)
    for engine in engines:
        engine.asset_count = counts.get(engine.id, 0)
    order = request.GET.get("o") or "id"
    key = LIST_ORDERING.get(order.lstrip("-"), "id")
    engines.sort(key=lambda e: (getattr(e, key) is None, getattr(e, key)), reverse=order.startswith("-"))
    try:
        page_size = int(request.GET.get("page_size", 10))
    except ValueError:
        page_size = 10
    page_size = page_size if page_size in PAGE_SIZES else 10
    page = Paginator(engines, page_size).get_page(request.GET.get("page"))
    add_breadcrumb(title=_("All Prioritization Engines"), top_level=True, request=request)
    return render(request, "pro/prioritization/engine_list.html", {
        "page": page, "query": query, "order": order, "page_size": page_size, "page_sizes": PAGE_SIZES,
        "total": len(engines),
        "columns": [("id", _("ID")), ("name", _("Prioritization Engine")), ("description", _("Description")),
                    ("low", _("Low Risk")), ("medium", _("Medium Risk")), ("needs_action", _("Needs Action Risk")),
                    ("urgent", _("Urgent Risk")), ("assets", _("Assets"))],
    })


def _engine_assets(request, engine, limit=25):
    authorized = live(get_authorized_products(Permissions.Product_View, request.user))
    if engine.is_default:
        assets = authorized.exclude(pro_prioritization__isnull=False, pro_prioritization__engine__is_default=False)
    else:
        assets = authorized.filter(pro_prioritization__engine=engine)
    assets = assets.order_by("name")
    return list(assets.values("id", "name")[:limit]), assets.count()


@require_GET
@user_is_configuration_authorized("pro_prioritization.view_prioritizationengine")
def engine_view(request, engine_id):
    engine = get_object_or_404(PrioritizationEngine, id=engine_id)
    findings = live(get_authorized_findings(Permissions.Finding_View, request.user)).filter(active=True)
    band_counts = dict(FindingPriority.objects.filter(engine=engine, finding__in=findings)
                       .values("risk").annotate(n=Count("finding_id")).values_list("risk", "n"))
    assets, asset_total = _engine_assets(request, engine)
    table = services.normalization_table(engine)
    add_breadcrumb(title=_("All Prioritization Engines"), top_level=True, request=request,
                   url=reverse("pro_prioritization_engines"))
    add_breadcrumb(title=engine.name, top_level=False, request=request)
    return render(request, "pro/prioritization/engine_view.html", {
        "engine": engine,
        "finding_scalars": services.engine_scalar_rows(engine, FINDING_SCALARS),
        "asset_scalars": services.engine_scalar_rows(engine, ASSET_SCALARS),
        "thresholds": [(band, services.band_threshold(engine, band)) for band in BAND_ORDER],
        "band_counts": [(band, band_counts.get(band, 0)) for band in reversed(BAND_ORDER)],
        "scored_total": sum(band_counts.values()),
        "assets": assets, "asset_total": asset_total,
        "table_rows": [(s, table[s.lower()]) for s in SEVERITIES],
        "recommended": table["risk_thresholds"],
        "formula": services.formula_terms(engine),
        "can_change": user_has_configuration_permission(request.user,
                                                        "pro_prioritization.change_prioritizationengine"),
        "can_delete": not engine.is_default and user_has_configuration_permission(
            request.user, "pro_prioritization.delete_prioritizationengine"),
    })


def _engine_form_page(request, form, engine=None):
    return render(request, "pro/prioritization/engine_form.html", {
        "form": form, "engine": engine,
        "finding_scalars": FINDING_SCALARS, "asset_scalars": ASSET_SCALARS,
        "threshold_bound_fields": [form[name] for name in THRESHOLD_FIELDS],
        "scalar_errors": any(form.errors.get(name) for name in SCALAR_FIELDS),
        "severities": SEVERITIES,
    })


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized("pro_prioritization.add_prioritizationengine")
def engine_add(request):
    if request.method == "POST":
        form = PrioritizationEngineForm(request.POST)
        if form.is_valid():
            engine = form.save()
            _queue_engine_recalculation(engine)
            messages.success(request, _("Prioritization engine saved."))
            return redirect("pro_prioritization_engine", engine_id=engine.id)
    else:
        default = PrioritizationEngine(**dict.fromkeys(SCALAR_FIELDS, 1.0))
        form = PrioritizationEngineForm(initial={**dict.fromkeys(SCALAR_FIELDS, 1.0),
                                                 **services.recommended_thresholds(default),
                                                 "actively_exploited_risk_floor": "Needs Action"})
    add_breadcrumb(title=_("All Prioritization Engines"), top_level=True, request=request,
                   url=reverse("pro_prioritization_engines"))
    add_breadcrumb(title=_("New Prioritization Engine"), top_level=False, request=request)
    return _engine_form_page(request, form)


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized("pro_prioritization.change_prioritizationengine")
def engine_edit(request, engine_id):
    engine = get_object_or_404(PrioritizationEngine, id=engine_id)
    if request.method == "POST":
        before = {name: getattr(engine, name) for name in RECALC_FIELDS}
        form = PrioritizationEngineForm(request.POST, instance=engine)
        if form.is_valid():
            engine = form.save()
            changed = any(getattr(engine, name) != value for name, value in before.items())
            if changed:
                _queue_engine_recalculation(engine)
                messages.success(request, _("Prioritization engine saved. Its findings are being recalculated."))
            else:
                messages.success(request, _("Prioritization engine saved."))
            return redirect("pro_prioritization_engine", engine_id=engine.id)
    else:
        form = PrioritizationEngineForm(instance=engine)
    add_breadcrumb(title=_("All Prioritization Engines"), top_level=True, request=request,
                   url=reverse("pro_prioritization_engines"))
    add_breadcrumb(title=_("Edit %(name)s") % {"name": engine.name}, top_level=False, request=request)
    return _engine_form_page(request, form, engine)


@require_POST
@user_is_configuration_authorized("pro_prioritization.change_prioritizationengine")
def engine_preview(request):
    """Compute only: Pro's calculate_normalization_thresholds for the posted multipliers. Writes nothing."""
    try:
        data = json.loads(request.body or b"{}") if request.content_type == "application/json" else request.POST
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JsonResponse({"error": "invalid JSON"}, status=400)
    if not isinstance(data, dict):  # request.POST (a QueryDict) is a dict too
        return JsonResponse({"error": "expected a JSON object of multipliers"}, status=400)
    form = PreviewForm(data)
    if not form.is_valid():
        return JsonResponse({"error": "invalid multipliers", "fields": list(form.errors)}, status=400)
    probe = PrioritizationEngine(**form.cleaned_data)
    return JsonResponse(services.normalization_table(probe))


@require_POST
@user_is_configuration_authorized("pro_prioritization.change_prioritizationengine")
def engine_recalculate(request, engine_id):
    engine = get_object_or_404(PrioritizationEngine, id=engine_id)
    _queue_engine_recalculation(engine)
    messages.success(request, _('Recalculation of the "%(name)s" prioritization engine has been queued.')
                     % {"name": engine.name})
    return redirect(_safe_next(request, reverse("pro_prioritization_engine", args=[engine.id])))


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized("pro_prioritization.delete_prioritizationengine")
def engine_delete(request, engine_id):
    engine = get_object_or_404(PrioritizationEngine, id=engine_id)
    if engine.is_default:
        messages.error(request, _("The Default prioritization engine cannot be deleted."))
        return redirect("pro_prioritization_engine", engine_id=engine.id)
    product_ids = list(ProductPrioritization.objects.filter(engine=engine).values_list("product_id", flat=True))
    # Every affected asset is recalculated; the user is only told about the assets they may view.
    visible_assets = live(get_authorized_products(Permissions.Product_View, request.user)).filter(id__in=product_ids).count()
    if request.method == "POST":
        name = engine.name
        engine.delete()
        if product_ids:
            dojo_dispatch_task(tasks.recalculate_products_task, product_ids, force_async=True)
        messages.success(request, _('Prioritization engine "%(name)s" deleted. %(count)s assets now use the Default '
                                    "engine.") % {"name": name, "count": visible_assets})
        return redirect("pro_prioritization_engines")
    add_breadcrumb(title=_("All Prioritization Engines"), top_level=True, request=request,
                   url=reverse("pro_prioritization_engines"))
    add_breadcrumb(title=_("Delete %(name)s") % {"name": engine.name}, top_level=False, request=request)
    findings = live(get_authorized_findings(Permissions.Finding_View, request.user))
    return render(request, "pro/prioritization/engine_delete.html", {
        "engine": engine,
        "asset_count": visible_assets,
        "scored_count": FindingPriority.objects.filter(engine=engine, finding__in=findings).count(),
    })


# --------------------------------------------------------------------------------------------------
# Asset engine assignment and finding override
# --------------------------------------------------------------------------------------------------

@require_http_methods(["GET", "POST"])
@user_is_authorized(Product, Permissions.Product_Edit, "product_id")
def asset_engine(request, product_id):
    product = get_object_or_404(live(Product.objects.all()), id=product_id)
    current = services.engine_for_product(product)
    form = AssetEngineForm(request.POST or None, initial={"engine": current})
    if request.method == "POST" and form.is_valid():
        engine = form.cleaned_data["engine"]
        if engine.is_default:
            ProductPrioritization.objects.filter(product=product).delete()
        else:
            ProductPrioritization.objects.update_or_create(product=product, defaults={"engine": engine})
        if current is None or engine.id != current.id:
            dojo_dispatch_task(tasks.recalculate_product_task, product.id, force_async=True)
            messages.success(request, _('%(asset)s now uses the "%(engine)s" prioritization engine. Its findings '
                                        "are being recalculated.") % {"asset": product.name, "engine": engine.name})
        return redirect("view_product", product.id)
    add_breadcrumb(parent=product, title=_("Prioritization Engine"), top_level=False, request=request)
    return render(request, "pro/prioritization/asset_engine.html", {"product": product, "form": form,
                                                                     "current": current})


@require_http_methods(["GET", "POST"])
@user_is_authorized(Finding, Permissions.Finding_Edit, "finding_id")
def finding_override(request, finding_id):
    finding = get_object_or_404(live(Finding.objects.select_related("test__engagement__product")), id=finding_id)
    current = FindingPriority.objects.filter(finding=finding).first()
    initial = {"overridden": bool(current and current.overridden),
               "priority": current.priority if current else None,
               "risk": current.risk if current and current.overridden else None}
    form = PriorityOverrideForm(request.POST or None, initial=initial)
    if request.method == "POST" and form.is_valid():
        if form.cleaned_data["overridden"]:
            services.set_override(finding, priority=form.cleaned_data["priority"], risk=form.cleaned_data["risk"],
                                  user=request.user)
            messages.success(request, _("Priority and Risk are now set by hand for this finding."))
        else:
            services.clear_override(finding)
            messages.success(request, _("Priority and Risk are calculated by the prioritization engine again."))
        return redirect("view_finding", finding.id)
    add_breadcrumb(parent=finding, title=_("Risk and Priority Settings"), top_level=False, request=request)
    return render(request, "pro/prioritization/finding_override.html", {"finding": finding, "form": form,
                                                                         "current": current})


# --------------------------------------------------------------------------------------------------
# Finding Enrichment settings (superuser)
# --------------------------------------------------------------------------------------------------

def _source_status(config, key, label, enabled):
    return {
        "key": key, "label": label, "enabled": enabled,
        "attempt": getattr(config, f"{key}_last_attempt_at"), "success": getattr(config, f"{key}_last_success_at"),
        "status": getattr(config, f"{key}_last_status"), "detail": getattr(config, f"{key}_last_detail"),
        "records": getattr(config, f"{key}_last_records"),
    }


def _test_configuration(request, config_values):
    results = []
    for key, label in (("epss", "EPSS"), ("kev", "CISA KEV")):
        url = config_values.get(f"{key}_url")
        if not url:
            continue
        started = timezone.now()
        outcome = enrichment.probe(url)
        record_event(source=Source.SYSTEM, provider=label, operation="test_configuration",
                     status=Status.SUCCESS if outcome["ok"] else Status.FAILED, trigger=Trigger.UI,
                     actor=request.user, started_at=started,
                     summary=(_("%(label)s feed reachable") if outcome["ok"] else _("%(label)s feed unreachable"))
                     % {"label": label},
                     detail_message=outcome["detail"], detail={"url": url, "http_status": outcome["status"],
                                                               "bytes": outcome["bytes"]})
        results.append({"label": label, "url": url, **outcome})
    return results


@require_http_methods(["GET", "POST"])
def finding_enrichment(request):
    _superuser_required(request)
    config = FindingEnrichmentSettings.load()
    test_results = None
    if request.method == "POST":
        form = FindingEnrichmentSettingsForm(request.POST, instance=config)
        if form.is_valid():
            if request.POST.get("action") == "test":
                test_results = _test_configuration(request, form.cleaned_data)
            else:
                form.save()
                messages.success(request, _("Finding Enrichment Settings saved."))
                return redirect("pro_finding_enrichment")
    else:
        form = FindingEnrichmentSettingsForm(instance=config)
    # The bound form wrote unsaved values onto ``config``: show the stored state in the status card.
    config = FindingEnrichmentSettings.load()
    add_breadcrumb(title=_("Finding Enrichment Settings"), top_level=True, request=request)
    return render(request, "pro/prioritization/finding_enrichment.html", {
        "form": form, "config": config, "test_results": test_results,
        "nightly_scheduled": any(entry.get("task") == "dojo.pro.prioritization.tasks.sync_enrichment"
                                 for entry in (getattr(settings, "CELERY_BEAT_SCHEDULE", None) or {}).values()),
        "sources": [_source_status(config, "epss", "EPSS", config.epss_lookup_enabled),
                    _source_status(config, "kev", "CISA KEV", config.kev_lookup_enabled)],
    })


@require_POST
def finding_enrichment_sync(request):
    _superuser_required(request)
    config = FindingEnrichmentSettings.load()
    if config.pk is None or not FindingEnrichmentSettings.objects.filter(pk=1).exists() or not config.any_enabled:
        messages.error(request, _("Enable EPSS or KEV lookups before syncing."))
        return redirect("pro_finding_enrichment")
    FindingEnrichmentSettings.objects.filter(pk=1).update(sync_queued_at=timezone.now())
    dojo_dispatch_task(tasks.sync_enrichment, trigger=str(Trigger.UI), force_async=True)
    messages.success(request, _("Enrichment sync queued. Results appear here and in Diagnostics when it finishes."))
    return redirect(_safe_next(request, reverse("pro_finding_enrichment")))
