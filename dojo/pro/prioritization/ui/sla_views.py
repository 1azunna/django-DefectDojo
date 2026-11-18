"""
Service Level Agreements (Pro: Settings > Finding Workflow > Service Level Agreements, ``/ui/sla/all``).

The configurations are OSS's ``SLA_Configuration`` rows, saved through OSS's ``SLAConfigForm`` so OSS recalculates
deadlines as it does on its own page; Pro's Risk fields live in ``RiskSLAConfiguration``. The Risk-Based SLAs switch
and the Criticality to SLA mappings are superuser-only (owner decision 2026-11-18: no feature flag).
"""
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.forms import SLAConfigForm
from dojo.models import Product, SLA_Configuration
from dojo.pro.prioritization import sla
from dojo.pro.prioritization.constants import BUSINESS_CRITICALITY_CHOICES, SLAConfigurationType
from dojo.pro.prioritization.models import CriticalitySLAMapping, RiskSLASettings
from dojo.pro.prioritization.ui.sla_forms import (
    RISK_ROWS,
    SEVERITY_ROWS,
    CriticalitySLAMappingForm,
    RiskSLAConfigurationForm,
    RiskSLASettingsForm,
)

PAGE_SIZES = (10, 25, 50, 100)
LIST_ORDERING = {"id": "id", "name": "name", "type": "pro_risk_sla__configuration_type", "description": "description",
                 "critical": "critical", "high": "high", "medium": "medium", "low": "low"}
CRITICALITY_LABELS = dict(BUSINESS_CRITICALITY_CHOICES)


def _superuser_required(request):
    if not request.user.is_superuser:
        raise PermissionDenied


def _page_size(request):
    try:
        size = int(request.GET.get("page_size", 10))
    except ValueError:
        return 10
    return size if size in PAGE_SIZES else 10


def _days(days, enforce):
    return days if enforce and days is not None else None


def _row(config):
    risk = getattr(config, "pro_risk_sla", None)  # None when the configuration has no Risk fields (Severity type)
    is_risk = bool(risk and risk.is_risk)
    return {
        "config": config,
        "type": SLAConfigurationType.RISK if is_risk else SLAConfigurationType.SEVERITY,
        "cap": bool(risk and risk.cap_by_kev_due_date),
        "severity": [_days(getattr(config, days), getattr(config, enforce)) for _label, days, enforce in SEVERITY_ROWS],
        "risk": [_days(getattr(risk, days), getattr(risk, enforce)) if is_risk else None
                 for _label, days, enforce in RISK_ROWS],
    }


@require_GET
@user_is_configuration_authorized("dojo.view_sla_configuration")
def sla_list(request):
    query = (request.GET.get("q") or "").strip()
    configs = SLA_Configuration.objects.select_related("pro_risk_sla")
    if query:
        configs = configs.filter(Q(name__icontains=query) | Q(description__icontains=query))
    order = request.GET.get("o") or "id"
    key = LIST_ORDERING.get(order.lstrip("-"), "id")
    configs = configs.order_by(f"-{key}" if order.startswith("-") else key, "id")
    page_size = _page_size(request)
    page = Paginator(configs, page_size).get_page(request.GET.get("page"))
    mappings = list(CriticalitySLAMapping.objects.select_related("sla_configuration").order_by("id"))
    for mapping in mappings:
        mapping.criticality_label = CRITICALITY_LABELS.get(mapping.business_criticality, mapping.business_criticality)
    can = {
        "add": user_has_configuration_permission(request.user, "dojo.add_sla_configuration"),
        "change": user_has_configuration_permission(request.user, "dojo.change_sla_configuration"),
        "delete": user_has_configuration_permission(request.user, "dojo.delete_sla_configuration"),
        "superuser": request.user.is_superuser,
    }
    return render(request, "pro/prioritization/sla_list.html", {
        "page": page, "rows": [_row(config) for config in page], "query": query, "order": order,
        "page_size": page_size, "page_sizes": PAGE_SIZES, "total": page.paginator.count, "can": can,
        "mappings": mappings, "risk_settings": RiskSLASettings.load(),
        "severity_columns": [label for label, *_ in SEVERITY_ROWS], "risk_columns": [label for label, *_ in RISK_ROWS],
        "columns": [("id", _("ID")), ("name", _("Service Level Agreement")), ("type", _("Configuration Type")),
                    ("description", _("Description"))],
        "default_sla_id": sla.default_sla_configuration_id(),
    })


def _sla_form_page(request, config):
    risk_initial = sla.risk_fields_of(config.id) if config else None
    form = SLAConfigForm(request.POST or None, instance=config or SLA_Configuration())
    risk_form = RiskSLAConfigurationForm(request.POST or None, initial=risk_initial, prefix="risk")
    if request.method == "POST" and form.is_valid() and risk_form.is_valid():
        with transaction.atomic():
            saved = form.save()
            sla.save_risk_configuration(saved, risk_form.cleaned_data)
        messages.success(request, _("Service level agreement saved. Finding SLA deadlines it changes are recalculated "
                                    "in the background."))
        return redirect("pro_sla_list")
    selected = (risk_form["configuration_type"].value() or SLAConfigurationType.SEVERITY)
    return render(request, "pro/prioritization/sla_form.html", {
        "form": form, "risk_form": risk_form, "config": config, "selected_type": selected,
        "severity_rows": [(label, form[days], form[enforce]) for label, days, enforce in SEVERITY_ROWS],
        "risk_rows": [(label, risk_form[days], risk_form[enforce]) for label, days, enforce in RISK_ROWS],
        "risk_enabled": RiskSLASettings.load().enabled,
    })


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized("dojo.add_sla_configuration")
def sla_add(request):
    return _sla_form_page(request, None)


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized("dojo.change_sla_configuration")
def sla_edit(request, sla_id):
    return _sla_form_page(request, get_object_or_404(SLA_Configuration, id=sla_id))


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized("dojo.delete_sla_configuration")
def sla_delete(request, sla_id):
    """OSS's rules: the default configuration and configurations assets use cannot be deleted."""
    config = get_object_or_404(SLA_Configuration, id=sla_id)
    blocked = None
    if config.id == sla.default_sla_configuration_id():
        blocked = _("The Default SLA Configuration cannot be deleted.")
    elif Product.objects.filter(sla_configuration=config).exists():
        blocked = _("This SLA configuration is in use by one or more assets, so it cannot be deleted.")
    if request.method == "POST" and not blocked:
        config.delete()
        messages.success(request, _("SLA Configuration Deleted."))
        return redirect("pro_sla_list")
    return render(request, "pro/prioritization/sla_delete.html", {"config": config, "blocked": blocked},
                  status=409 if request.method == "POST" else 200)


@require_POST
def risk_settings(request):
    _superuser_required(request)
    form = RiskSLASettingsForm(request.POST)
    if form.is_valid():
        value = form.cleaned_data["enabled"]
        if sla.set_enabled(request.user, value=value):
            if value:
                messages.success(request, _("Risk-based SLAs are on. Deadlines of findings under Risk-type SLA "
                                            "configurations are recalculated in the background."))
            else:
                messages.success(request, _("Risk-based SLAs are off. Deadlines Pro changed are recalculated with "
                                            "DefectDojo's severity SLAs in the background."))
    return redirect("pro_sla_list")


def _queue_mapping(mapping):
    from dojo.pro.prioritization.tasks import apply_criticality_sla  # noqa: PLC0415 -- celery app import order

    if mapping.enabled:
        mapping_id = mapping.id
        transaction.on_commit(lambda: dojo_dispatch_task(apply_criticality_sla, mapping_ids=[mapping_id], trigger="ui",
                                                         force_async=True))


def _mapping_form_page(request, mapping):
    _superuser_required(request)
    form = CriticalitySLAMappingForm(request.POST or None, instance=mapping)
    if request.method == "POST" and form.is_valid():
        saved = form.save()
        _queue_mapping(saved)
        messages.success(request, _("Mapping saved. Assets in this band that are on the default SLA configuration "
                                    "move to it in the background.") if saved.enabled else _("Mapping saved."))
        return redirect("pro_sla_list")
    waiting = None
    if mapping is not None and mapping.enabled:
        waiting = sla.products_to_move(mapping).count()
    return render(request, "pro/prioritization/sla_mapping_form.html", {"form": form, "mapping": mapping,
                                                                         "waiting": waiting})


@require_http_methods(["GET", "POST"])
def mapping_add(request):
    return _mapping_form_page(request, None)


@require_http_methods(["GET", "POST"])
def mapping_edit(request, mapping_id):
    _superuser_required(request)
    return _mapping_form_page(request, get_object_or_404(CriticalitySLAMapping, id=mapping_id))


@require_http_methods(["GET", "POST"])
def mapping_delete(request, mapping_id):
    _superuser_required(request)
    mapping = get_object_or_404(CriticalitySLAMapping.objects.select_related("sla_configuration"), id=mapping_id)
    if request.method == "POST":
        mapping.delete()
        messages.success(request, _("Mapping deleted. Assets it moved keep their SLA configuration."))
        return redirect("pro_sla_list")
    mapping.criticality_label = CRITICALITY_LABELS.get(mapping.business_criticality, mapping.business_criticality)
    return render(request, "pro/prioritization/sla_mapping_delete.html", {"mapping": mapping})
