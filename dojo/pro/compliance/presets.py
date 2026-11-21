"""
Framework Presets (PRO-FEATURE-MAP 6.3): preview, apply, revert and drift of the SLA configurations and Scan Cadence
policies a preset sets (definitions in ``preset_registry``).

* ``plan`` reads only. Each SLA item targets either a new configuration with the preset's name or an existing one the
  user picks (the existing one with the preset's name by default). A target the default configuration or any asset
  uses needs confirmation. ``Plan.fingerprint`` covers every current value the plan read, so Apply refuses a plan that
  changed after it was previewed.
* ``apply`` writes in one transaction: the application, its revert log (``FrameworkPresetChange``: the governed values
  before and after), the cadence policies, then the SLA configurations through ``SLA_Configuration.save()``, the save
  the OSS and Pro SLA pages use, so OSS flags the configuration and its assets as recalculating and dispatches the
  finding SLA recalculation for the changed severities exactly as a manual edit does. No asset is ever moved.
* ``revert`` restores the logged before values (through the same save) and deletes what was created, all or nothing.
  It refuses when anything drifted since the apply, a target is recalculating, or a created configuration is in use.
* ``drift`` compares each applied object with what was applied (one query per kind for any number of applications).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pghistory
from django.db import transaction
from django.db.models import Count
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.models import Product, SLA_Configuration
from dojo.pro.compliance.constants import PresetChangeAction, PresetChangeKind, PresetStatus, Scope
from dojo.pro.compliance.models import FrameworkPresetApplication, FrameworkPresetChange, ScanCadencePolicy
from dojo.pro.compliance.preset_registry import SEVERITIES

if TYPE_CHECKING:
    from dojo.pro.compliance import preset_registry

AUDIT_SOURCE = "pro_framework_preset"
NEW = "new"
INVALID = "invalid"
SLA_VALUE_FIELDS = tuple(name for severity in SEVERITIES for name in (severity, f"enforce_{severity}"))
CADENCE_FIELDS = ("name", "scope_type", "interval_days", "grace_days")


class PresetError(Exception):

    """A refusal to show the user: ``messages`` says what to change."""

    def __init__(self, messages):
        self.messages = list(messages)
        super().__init__("; ".join(str(message) for message in self.messages))


@dataclass
class SlaStep:
    item: preset_registry.SlaItem
    target: SLA_Configuration | None
    action: str
    before: dict | None
    after: dict
    rows: list = field(default_factory=list)  # (field, current, proposed, changed)
    asset_count: int = 0
    is_default: bool = False
    errors: list = field(default_factory=list)

    @property
    def needs_confirm(self) -> bool:
        return self.target is not None and self.changed and (self.is_default or self.asset_count > 0)

    @property
    def changed(self) -> bool:
        return any(row[3] for row in self.rows)


@dataclass
class CadenceStep:
    item: preset_registry.CadenceItem
    action: str  # create, or "skip" when a policy with the name exists
    after: dict


@dataclass
class Plan:
    preset: preset_registry.Preset
    variant: preset_registry.Variant
    sla: list
    cadence: list
    fingerprint: str = ""

    @property
    def errors(self) -> list:
        return [error for step in self.sla for error in step.errors]

    @property
    def needs_confirm(self) -> bool:
        return any(step.needs_confirm for step in self.sla)

    @property
    def targets(self) -> dict:
        return {step.item.key: (step.target.id if step.target else NEW) for step in self.sla}


def default_sla_configuration_id() -> int:
    return Product._meta.get_field("sla_configuration").default


def _values(config, names) -> dict:
    return {name: getattr(config, name) for name in names}


def _new_configuration_values(item, default) -> dict:
    """A new configuration: the governed values, and the default configuration's days, not enforced, for the rest."""
    values = {"name": item.name, "description": item.description}
    for severity in SEVERITIES:
        values[severity] = getattr(default or SLA_Configuration(), severity)
        values[f"enforce_{severity}"] = False
    values.update(item.governed())
    return values


def _parse_target(value):
    if value in {None, "", NEW}:
        return value or None
    try:
        return int(value)
    except (TypeError, ValueError):
        return INVALID


def plan(preset, variant_key=None, targets=None, *, lock=False) -> Plan:
    """
    The changes applying ``preset`` (``variant_key``) would make. ``targets`` maps an SLA item key to ``"new"`` or a
    configuration id; a missing key takes the default target. Reads only (``lock`` adds FOR UPDATE inside ``apply``).
    """
    variant = preset.variant(variant_key)
    if variant is None:
        raise PresetError([_("Choose one of the preset's variants.")])
    targets = targets or {}
    names = [item.name for item in variant.sla]
    requested = {item.key: _parse_target(targets.get(item.key)) for item in variant.sla}
    ids = {value for value in requested.values() if isinstance(value, int)}
    configs = SLA_Configuration.objects.filter(pk__in=ids) | SLA_Configuration.objects.filter(name__in=names)
    if lock:
        configs = configs.select_for_update()
    configs = list(configs.order_by("id"))
    by_id = {config.id: config for config in configs}
    by_name = {config.name: config for config in configs}
    default_id = default_sla_configuration_id()
    default = by_id.get(default_id) or SLA_Configuration.objects.filter(pk=default_id).first()
    # order_by(): Product's default ordering would join the GROUP BY and split the count per asset name.
    counts = dict(Product.objects.filter(sla_configuration_id__in=list(by_id)).order_by()
                  .values_list("sla_configuration_id").annotate(n=Count("id")).values_list("sla_configuration_id", "n"))

    steps = []
    for item in variant.sla:
        wanted = requested[item.key]
        governed = item.governed()
        if wanted == INVALID or (isinstance(wanted, int) and wanted not in by_id):
            step = SlaStep(item, None, PresetChangeAction.CREATE, None, {})
            step.errors.append(_("%(item)s: the chosen SLA configuration does not exist.") % {"item": item.name})
            steps.append(step)
            continue
        target = by_id.get(wanted) if isinstance(wanted, int) else (None if wanted == NEW else by_name.get(item.name))
        if target is None:
            after = _new_configuration_values(item, default)
            step = SlaStep(item, None, PresetChangeAction.CREATE, None, after,
                           rows=[(name, None, after[name], True) for name in SLA_VALUE_FIELDS])
            if item.name in by_name:
                step.errors.append(_('%(item)s: an SLA configuration named "%(name)s" already exists. Choose it as '
                                     "the target instead.") % {"item": item.name, "name": item.name})
        else:
            before = _values(target, governed)
            step = SlaStep(item, target, PresetChangeAction.UPDATE, before, dict(governed),
                           rows=[(name, before[name], governed[name], before[name] != governed[name])
                                 for name in governed],
                           asset_count=counts.get(target.id, 0), is_default=target.id == default_id)
            if target.async_updating:
                step.errors.append(_('"%(name)s" is still recalculating finding SLA dates from an earlier change. Try '
                                     "again when it finishes.") % {"name": target.name})
        steps.append(step)

    taken = set(ScanCadencePolicy.objects.filter(name__in=[item.name for item in variant.cadence])
                .values_list("name", flat=True))
    cadence = [CadenceStep(item, "skip" if item.name in taken else PresetChangeAction.CREATE,
                           {"name": item.name, "scope_type": Scope.ALL, "interval_days": item.interval_days,
                            "grace_days": item.grace_days})
               for item in variant.cadence]
    result = Plan(preset, variant, steps, cadence)
    result.fingerprint = _fingerprint(result)
    return result


def _fingerprint(result: Plan) -> str:
    state = {
        "preset": [result.preset.key, result.preset.version, result.variant.key],
        "sla": [[step.item.key, step.target.id if step.target else None, step.before, step.asset_count]
                for step in result.sla],
        "cadence": [[step.item.key, step.action] for step in result.cadence],
    }
    return hashlib.sha256(json.dumps(state, sort_keys=True, default=str).encode()).hexdigest()[:20]


def apply(user, preset, variant_key, targets, *, fingerprint, confirmed) -> FrameworkPresetApplication:
    """Apply a previewed plan in one transaction. Raises PresetError (and writes nothing) when it cannot."""
    with transaction.atomic(), pghistory.context(source=AUDIT_SOURCE, preset=preset.key):
        current = plan(preset, variant_key, targets, lock=True)
        if current.fingerprint != fingerprint:
            raise PresetError([_("The SLA configurations or cadence policies changed since the preview. Review the "
                                 "new preview before applying.")])
        if current.errors:
            raise PresetError(current.errors)
        if not any(step.action == PresetChangeAction.CREATE for step in current.cadence) and not any(
                step.action == PresetChangeAction.CREATE or step.changed for step in current.sla):
            raise PresetError([_("The SLA configurations already have the preset's values; nothing would change.")])
        if current.needs_confirm and not confirmed:
            raise PresetError([_("Confirm that you want to change an SLA configuration that is the default or that "
                                 "assets use.")])
        application = FrameworkPresetApplication.objects.create(
            preset_key=preset.key, preset_version=preset.version, variant=current.variant.key,
            applied_by=user, applied_at=timezone.now())
        pghistory.context(preset_application=application.id)
        for step in current.cadence:
            if step.action != PresetChangeAction.CREATE:
                continue
            policy = ScanCadencePolicy.objects.create(enabled=False, notify=False, created_by=user, **step.after)
            FrameworkPresetChange.objects.create(
                application=application, item_key=step.item.key, kind=PresetChangeKind.CADENCE_POLICY,
                action=PresetChangeAction.CREATE, object_id=policy.id, object_name=policy.name, after=step.after)
        # The OSS saves go last, right before the commit: an update dispatches OSS's recalculation from inside save().
        for step in current.sla:
            if step.target is None:
                config = SLA_Configuration(**step.after)
                config.save()
            else:
                if not step.changed:
                    continue
                config = step.target
                for name, value in step.after.items():
                    setattr(config, name, value)
                config.save()
            FrameworkPresetChange.objects.create(
                application=application, item_key=step.item.key, kind=PresetChangeKind.SLA_CONFIGURATION,
                action=step.action, object_id=config.id, object_name=config.name, before=step.before, after=step.after)
    return application


@dataclass
class Drift:
    change: FrameworkPresetChange
    missing: bool = False
    fields: list = field(default_factory=list)  # (field, applied, current)


def _current_objects(changes, *, lock=False):
    ids = {kind: [change.object_id for change in changes if change.kind == kind] for kind in PresetChangeKind.values}
    objects = {}
    for kind, model in ((PresetChangeKind.SLA_CONFIGURATION, SLA_Configuration),
                        (PresetChangeKind.CADENCE_POLICY, ScanCadencePolicy)):
        queryset = model.objects.filter(pk__in=ids[kind])
        objects[kind] = {row.id: row for row in (queryset.select_for_update() if lock else queryset)}
    return objects


def _drift_of(change, objects) -> Drift | None:
    current = objects[change.kind].get(change.object_id)
    if current is None:
        return Drift(change, missing=True)
    fields = [(name, value, getattr(current, name)) for name, value in change.after.items()
              if getattr(current, name) != value]
    return Drift(change, fields=fields) if fields else None


def drift(applications) -> dict:
    """{application id: [Drift, ...]} for the applied applications given (changes prefetched or not)."""
    applied = [application for application in applications if application.status == PresetStatus.APPLIED]
    changes = [change for application in applied for change in application.changes.all()]
    objects = _current_objects(changes)
    result = {application.id: [] for application in applied}
    for change in changes:
        found = _drift_of(change, objects)
        if found is not None:
            result[change.application_id].append(found)
    return result


def revert(user, application_id) -> FrameworkPresetApplication:
    """Undo an application, all or nothing. Raises PresetError (and changes nothing) when it cannot."""
    with transaction.atomic(), pghistory.context(source=AUDIT_SOURCE, preset_application=application_id):
        application = FrameworkPresetApplication.objects.select_for_update().get(pk=application_id)
        if application.status != PresetStatus.APPLIED:
            raise PresetError([_("This application was already reverted.")])
        changes = list(application.changes.all())
        sla_ids = [change.object_id for change in changes if change.kind == PresetChangeKind.SLA_CONFIGURATION]
        objects = _current_objects(changes, lock=True)
        in_use = set(Product.objects.filter(sla_configuration_id__in=sla_ids)
                     .values_list("sla_configuration_id", flat=True).distinct())
        problems = []
        for change in changes:
            found = _drift_of(change, objects)
            if found is not None and found.missing:
                if change.action == PresetChangeAction.UPDATE:
                    problems.append(_('"%(name)s" was deleted after the preset was applied.') % {
                        "name": change.object_name})
                continue
            if found is not None:
                problems.append(_('"%(name)s" was changed after the preset was applied (%(fields)s).') % {
                    "name": change.object_name, "fields": ", ".join(name for name, _a, _c in found.fields)})
                continue
            current = objects[change.kind][change.object_id]
            if change.kind == PresetChangeKind.SLA_CONFIGURATION and current.async_updating:
                problems.append(_('"%(name)s" is still recalculating finding SLA dates. Try again when it '
                                  "finishes.") % {"name": change.object_name})
            if (change.kind == PresetChangeKind.SLA_CONFIGURATION and change.action == PresetChangeAction.CREATE
                    and current.id in in_use):
                problems.append(_('"%(name)s" was created by the preset and assets now use it. Point them at another '
                                  "SLA configuration first.") % {"name": change.object_name})
        if problems:
            raise PresetError(problems)
        for change in reversed(changes):
            current = objects[change.kind].get(change.object_id)
            if current is None:
                continue
            if change.action == PresetChangeAction.CREATE:
                current.delete()
            else:
                for name, value in change.before.items():
                    setattr(current, name, value)
                current.save()
        application.status = PresetStatus.REVERTED
        application.reverted_by = user
        application.reverted_at = timezone.now()
        application.save()
    return application
