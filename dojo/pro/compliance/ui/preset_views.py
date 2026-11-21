"""
Framework Presets pages (Settings, Finding Workflow, Framework Presets). Superusers only (Q18: no feature flag): a
preset changes instance-wide SLA configurations and Scan Cadence policies. GET handlers write nothing; Apply and
Revert are POST-only and CSRF-protected.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_GET, require_POST

from dojo.models import SLA_Configuration
from dojo.pro.compliance import preset_registry, presets
from dojo.pro.compliance.constants import MAX_PRESET_TARGET_OPTIONS, PRESET_HISTORY_ROWS, PresetStatus
from dojo.pro.compliance.models import FrameworkPresetApplication

FIELD_LABELS = {
    "critical": gettext_lazy("Critical days"), "enforce_critical": gettext_lazy("Enforce Critical"),
    "high": gettext_lazy("High days"), "enforce_high": gettext_lazy("Enforce High"),
    "medium": gettext_lazy("Medium days"), "enforce_medium": gettext_lazy("Enforce Medium"),
    "low": gettext_lazy("Low days"), "enforce_low": gettext_lazy("Enforce Low"),
    "name": gettext_lazy("Name"), "description": gettext_lazy("Description"), "scope_type": gettext_lazy("Scope"),
    "interval_days": gettext_lazy("Interval (Days)"), "grace_days": gettext_lazy("Grace (Days)"),
}

# Postgres JSONB returns keys in its own order; rows are shown in this one.
FIELD_ORDER = {name: index for index, name in enumerate(FIELD_LABELS)}


def _superuser_or_403(user):
    if not user.is_superuser:
        raise PermissionDenied


def _preset_or_404(key):
    preset = preset_registry.get(key)
    if preset is None:
        raise Http404
    return preset


def _shown(value):
    if isinstance(value, bool):
        return _("Yes") if value else _("No")
    return value


def _labelled(rows):
    return [{"field": FIELD_LABELS.get(row[0], row[0]), "current": _shown(row[1]), "proposed": _shown(row[2]),
             "changed": row[3]} for row in rows]


def _application_label(application):
    preset = preset_registry.get(application.preset_key)
    variant = preset.variant(application.variant) if preset else None
    name = preset.name if preset else application.preset_key
    return f"{name}: {variant.label}" if variant and variant.label else name


def _targets_from(data, variant):
    return {item.key: data.get(f"target-{item.key}", "") for item in variant.sla}


@login_required
@require_GET
def framework_presets(request):
    _superuser_or_403(request.user)
    applications = list(FrameworkPresetApplication.objects.select_related("applied_by", "reverted_by")
                        .prefetch_related("changes")[:PRESET_HISTORY_ROWS])
    drifted = presets.drift(applications)
    rows = [{"application": application, "label": _application_label(application),
             "drift": drifted.get(application.id, [])} for application in applications]
    return render(request, "pro/compliance/framework_presets.html", {
        "presets": preset_registry.PRESETS, "rows": rows, "total": FrameworkPresetApplication.objects.count(),
        "history_rows": PRESET_HISTORY_ROWS, "not_certification": preset_registry.NOT_CERTIFICATION,
    })


def _preview_context(request, preset, variant_key, targets, *, errors=(), confirmed=False):
    try:
        plan = presets.plan(preset, variant_key, targets)
    except presets.PresetError as error:
        return {"preset": preset, "plan": None, "errors": [*errors, *error.messages]}
    options = list(SLA_Configuration.objects.order_by("name").values("id", "name")[:MAX_PRESET_TARGET_OPTIONS])
    steps = [{"step": step, "rows": _labelled(step.rows), "target": plan.targets[step.item.key]} for step in plan.sla]
    return {
        "preset": preset, "plan": plan, "steps": steps, "options": options, "errors": [*errors, *plan.errors],
        "confirmed": confirmed, "default_sla_id": presets.default_sla_configuration_id(),
        "not_certification": preset_registry.NOT_CERTIFICATION,
    }


@login_required
@require_GET
def framework_preset_preview(request, key):
    _superuser_or_403(request.user)
    preset = _preset_or_404(key)
    variant = preset.variant(request.GET.get("variant")) or preset.variants[0]
    context = _preview_context(request, preset, variant.key, _targets_from(request.GET, variant))
    return render(request, "pro/compliance/framework_preset_preview.html", context)


@login_required
@require_POST
def framework_preset_apply(request, key):
    _superuser_or_403(request.user)
    preset = _preset_or_404(key)
    variant = preset.variant(request.POST.get("variant"))
    if variant is None:
        raise Http404
    targets = _targets_from(request.POST, variant)
    confirmed = request.POST.get("confirm") == "on"
    try:
        application = presets.apply(request.user, preset, variant.key, targets,
                                    fingerprint=request.POST.get("fingerprint", ""), confirmed=confirmed)
    except presets.PresetError as error:
        context = _preview_context(request, preset, variant.key, targets, errors=error.messages, confirmed=confirmed)
        return render(request, "pro/compliance/framework_preset_preview.html", context, status=400)
    messages.success(request, _("Preset applied. Finding SLA deadlines it changes are recalculated in the background; "
                                "assets keep their SLA configuration until you change it."))
    return redirect("pro_framework_preset_application", application.id)


@login_required
@require_GET
def framework_preset_application(request, pk):
    _superuser_or_403(request.user)
    application = get_object_or_404(FrameworkPresetApplication.objects.select_related("applied_by", "reverted_by")
                                     .prefetch_related("changes"), pk=pk)
    drifted = {item.change.id: item for item in presets.drift([application]).get(application.id, [])}
    changes = []
    for change in application.changes.all():
        found = drifted.get(change.id)
        now = {name: current for name, _applied, current in (found.fields if found else ())}
        changes.append({"change": change, "drift": found, "rows": [
            {"field": FIELD_LABELS.get(name, name), "before": _shown((change.before or {}).get(name)),
             "after": _shown(value), "drifted": name in now, "current": _shown(now.get(name))}
            for name, value in sorted(change.after.items(), key=lambda item: FIELD_ORDER.get(item[0], len(FIELD_ORDER)))
        ]})
    return render(request, "pro/compliance/framework_preset_application.html", {
        "application": application, "label": _application_label(application), "changes": changes,
        "preset": preset_registry.get(application.preset_key), "drifted": bool(drifted),
        "revertable": application.status == PresetStatus.APPLIED,
    })


@login_required
@require_POST
def framework_preset_revert(request, pk):
    _superuser_or_403(request.user)
    get_object_or_404(FrameworkPresetApplication, pk=pk)
    try:
        presets.revert(request.user, pk)
    except presets.PresetError as error:
        for message in error.messages:
            messages.error(request, message)
        messages.error(request, _("Nothing was reverted."))
    else:
        messages.success(request, _("Preset reverted. Finding SLA deadlines it changes are recalculated in the "
                                    "background."))
    return redirect("pro_framework_preset_application", pk)
