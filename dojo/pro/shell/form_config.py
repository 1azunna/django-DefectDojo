"""
Form Configuration (P5 5.4): instance-wide layout of the OSS create and edit forms.

A superuser picks, per form of ``FORMS``, where each field goes (Main, or the collapsible Optional Fields section),
whether it is Required, or whether it is Disabled (removed from the form), and may relabel it, give it help text and a
default value, and reorder the fields. ``install`` (from ``ShellConfig.ready``) wraps each listed OSS form class's
``__init__`` so ``apply`` runs after the original; ``dojo/templates/dojo/form_fields.html`` has one ``Pro:`` line that
renders the Optional Fields section.

What a configuration can never do, whatever is stored:

* make a field optional that the form or the model requires (configuration only ever adds ``required``);
* disable or move to Optional Fields a field that is Always Required (computed from the form and model, not stored);
* touch a field outside the explicit allow-list ``FORMS`` (every configurable field is a model field the OSS views
  and ``clean`` methods do not read from the form, so removing it leaves OSS validation intact);
* change the REST API (serializers never use these forms) or any permission check (the views still run them).

A disabled field is removed from the form, so a posted value for it is ignored, an edit keeps the stored value, and a
create stores the configured default (validated by the field's own ``clean``) or the model default. With no row
saved, ``apply`` returns before touching the form: the OSS form is exactly upstream's.
"""
from __future__ import annotations

import copy
import functools
import logging
from dataclasses import dataclass

from django import forms
from django.core.exceptions import FieldDoesNotExist, ValidationError
from django.db import DatabaseError, models, transaction
from django.utils.module_loading import import_string
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.caching import dojo_settings_cache, invalidate_dojo_settings_cache
from dojo.pro.shell.constants import (
    FORM_CONFIG_CACHE_KEY,
    MAX_FORM_DEFAULT_LENGTH,
    MAX_FORM_HELP_LENGTH,
    MAX_FORM_LABEL_LENGTH,
)

logger = logging.getLogger(__name__)

STATE_MAIN = "main"
STATE_OPTIONAL = "optional"
STATE_REQUIRED = "required"
STATE_DISABLED = "disabled"
STATES = (STATE_MAIN, STATE_OPTIONAL, STATE_REQUIRED, STATE_DISABLED)
STATE_LABELS = {
    STATE_MAIN: gettext_lazy("Main"),
    STATE_OPTIONAL: gettext_lazy("Optional"),
    STATE_REQUIRED: gettext_lazy("Required"),
    STATE_DISABLED: gettext_lazy("Disabled"),
}
# The three states of Pro's field list.
KIND_NOT_CONFIGURABLE = "not_configurable"
KIND_ALWAYS_REQUIRED = "always_required"
KIND_CONFIGURABLE = "configurable"

# Form fields a default value may be given for: their value is plain text the field's own clean() parses.
# Model choice fields (users, products, ...) are excluded: their valid values depend on the viewer.
_DEFAULT_FIELD_TYPES = (forms.CharField, forms.ChoiceField, forms.BooleanField, forms.IntegerField,
                        forms.FloatField, forms.DecimalField, forms.DateField)
_NO_DEFAULT_FIELD_TYPES = (forms.ModelChoiceField, forms.MultipleChoiceField, forms.FileField)


@dataclass(frozen=True)
class FormSpec:
    label: str
    classes: tuple[str, ...]
    # Allow-listed fields, in the OSS order: Always Required ones may only be reordered, relabelled and given help.
    fields: tuple[str, ...]


FORMS = {
    "finding": FormSpec(
        gettext_lazy("Finding"),
        ("dojo.finding.ui.forms.AddFindingForm", "dojo.finding.ui.forms.FindingForm"),
        ("title", "date", "severity", "description", "mitigation", "impact", "steps_to_reproduce",
         "severity_justification", "references", "component_name", "component_version", "publish_date",
         "planned_remediation_date", "planned_remediation_version", "effort_for_fixing"),
    ),
    "asset": FormSpec(
        gettext_lazy("Asset"),
        ("dojo.product.ui.forms.ProductForm",),
        ("name", "description", "product_manager", "technical_contact", "team_manager", "prod_type",
         "sla_configuration", "business_criticality", "platform", "lifecycle", "origin", "user_records", "revenue",
         "external_audience", "internet_accessible"),
    ),
    "engagement": FormSpec(
        gettext_lazy("Engagement"),
        ("dojo.engagement.ui.forms.EngForm",),
        ("name", "description", "version", "target_start", "target_end", "lead", "tracker", "test_strategy",
         "source_code_management_uri"),
    ),
    "test": FormSpec(
        gettext_lazy("Test"),
        ("dojo.test.ui.forms.TestForm",),
        ("title", "test_type", "target_start", "target_end", "description", "environment", "percent_complete",
         "lead", "version", "branch_tag", "build_id", "commit_hash"),
    ),
    "organization": FormSpec(
        gettext_lazy("Organization"),
        ("dojo.product_type.ui.forms.Product_TypeForm",),
        ("name", "description", "critical_product", "key_product"),
    ),
    "risk_acceptance": FormSpec(
        gettext_lazy("Risk Acceptance"),
        ("dojo.risk_acceptance.ui.forms.RiskAcceptanceForm",),
        ("name", "accepted_findings", "recommendation", "recommendation_details", "decision", "decision_details",
         "accepted_by", "owner"),
    ),
}

# Shown on the page as unavailable, with the reason (the spec lists them; this fork cannot build them yet).
UNAVAILABLE = (
    (gettext_lazy("Custom fields on these forms"),
     gettext_lazy("Custom fields are edited on the record's Custom Fields card, not on the OSS forms.")),
    (gettext_lazy("Disabled fields on in-place editors"),
     gettext_lazy("Inline Editing on the finding page always offers its five fields; it does not read this "
                  "configuration.")),
    (gettext_lazy("Per-group or per-role configurations"),
     gettext_lazy("One configuration applies to everyone until the Roles and Groups programme lands.")),
)


class FormConfigError(ValueError):

    """A configuration failed validation; ``errors`` maps a field name (or ``"form"``) to its message."""

    def __init__(self, errors):
        super().__init__("; ".join(f"{k}: {v}" for k, v in errors.items()))
        self.errors = errors


# ---------------------------------------------------------------------------
# The allow-list, as rows
# ---------------------------------------------------------------------------

@functools.cache
def _classes(form_key):
    return tuple(import_string(path) for path in FORMS[form_key].classes)


def _model_field(form_class, name):
    meta = getattr(form_class, "_meta", None)
    model = getattr(meta, "model", None)
    if model is None:
        return None
    try:
        return model._meta.get_field(name)
    except FieldDoesNotExist:
        return None


def _model_requires(field) -> bool:
    if field is None or isinstance(field, models.BooleanField) or field.blank:
        return False
    return not field.has_default()


def _base_field(form_key, name):
    for cls in _classes(form_key):
        if name in cls.base_fields:
            return cls.base_fields[name]
    return None


def is_always_required(form_key, name) -> bool:
    """Required by any wrapped form class, or by the model: computed every time, never stored."""
    for cls in _classes(form_key):
        field = cls.base_fields.get(name)
        if field is not None and field.required:
            return True
        if _model_requires(_model_field(cls, name)):
            return True
    return False


def _accepts_default(field) -> bool:
    return isinstance(field, _DEFAULT_FIELD_TYPES) and not isinstance(field, _NO_DEFAULT_FIELD_TYPES)


def _natural_order(cls) -> list[str]:
    """The class's fields in the order the OSS form shows them (its ``field_order`` first, as Django orders them)."""
    names = list(cls.base_fields)
    ordered = [name for name in (getattr(cls, "field_order", None) or ()) if name in cls.base_fields]
    return ordered + [name for name in names if name not in ordered]


def field_rows(form_key) -> list[dict]:
    """Every allow-listed field of the form as ``{name, label, kind, boolean, accepts_default}``, in OSS order."""
    allowed = set(FORMS[form_key].fields)
    natural = [name for name in _natural_order(_classes(form_key)[0]) if name in allowed]
    rows = []
    for name in natural + [name for name in FORMS[form_key].fields if name not in natural]:
        field = _base_field(form_key, name)
        if field is None:
            continue
        rows.append({
            "name": name,
            "label": str(field.label or name.replace("_", " ").capitalize()),
            "kind": KIND_ALWAYS_REQUIRED if is_always_required(form_key, name) else KIND_CONFIGURABLE,
            "boolean": isinstance(field, forms.BooleanField),
            "accepts_default": _accepts_default(field),
        })
    return rows


def not_configurable(form_key) -> list[str]:
    """The form's other fields: shown on the page, never moved, hidden or made optional."""
    allowed = set(FORMS[form_key].fields)
    seen = []
    for cls in _classes(form_key):
        for name, field in cls.base_fields.items():
            if name not in allowed and name not in seen and not field.widget.is_hidden:
                seen.append(name)
    return seen


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def _clean_text(value, limit, label, errors, key):
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        errors[key] = _("%(what)s must be %(limit)s characters or fewer.") % {"what": label, "limit": limit}
    return text


def _clean_default(form_key, name, raw, errors):
    field = _base_field(form_key, name)
    if raw is None or (isinstance(raw, str) and not raw.strip()) or field is None:
        return ""
    if not _accepts_default(field):
        errors[name] = _("This field cannot have a default value.")
        return ""
    if isinstance(field, forms.BooleanField):
        return bool(raw) and str(raw).lower() not in {"false", "0", "off", "no"}
    text = str(raw).strip()
    if len(text) > MAX_FORM_DEFAULT_LENGTH:
        errors[name] = _("The default value must be %(limit)s characters or fewer.") % {"limit": MAX_FORM_DEFAULT_LENGTH}
        return ""
    try:
        copy.deepcopy(field).clean(text)
    except ValidationError as e:
        errors[name] = _("The default value is not valid: %(reason)s") % {"reason": " ".join(e.messages)}
        return ""
    return text


def normalize(form_key, rows, *, strict=False) -> list[dict]:
    """
    The stored or submitted rows of ``form_key`` made safe: allow-listed names only, each once, in the given order,
    then any allow-listed field missing from it in OSS order. With ``strict`` (a save), an unknown or repeated name, an
    unknown state or a state the field may not take raises ``FormConfigError``; otherwise those rows fall back to
    Main, so a stored row can never do more than the current rules allow.
    """
    if form_key not in FORMS:
        raise FormConfigError({"form": _("Unknown form.")})
    by_name = {row["name"]: row for row in field_rows(form_key)}
    errors = {}
    out = []
    seen = set()
    if not isinstance(rows, list):
        rows = []
    for raw in rows:
        name = raw.get("name") if isinstance(raw, dict) else None
        if name not in by_name or name in seen:
            if strict:
                errors["form"] = _("Unknown or repeated field: %(name)s") % {"name": str(name)[:100]}
            continue
        seen.add(name)
        spec = by_name[name]
        state = raw.get("state") or STATE_MAIN
        if state not in STATES:
            if strict:
                errors[name] = _("Unknown state.")
            state = STATE_MAIN
        if spec["kind"] == KIND_ALWAYS_REQUIRED and state != STATE_MAIN:
            if strict:
                errors[name] = _("This field is Always Required: it cannot be disabled, made optional or moved to "
                                 "Optional Fields.")
            state = STATE_MAIN
        if spec["boolean"] and state == STATE_REQUIRED:
            if strict:
                errors[name] = _("A checkbox cannot be required.")
            state = STATE_MAIN
        label = _clean_text(raw.get("label"), MAX_FORM_LABEL_LENGTH, _("The label"), errors, name)
        help_text = _clean_text(raw.get("help_text"), MAX_FORM_HELP_LENGTH, _("The help text"), errors, name)
        default = _clean_default(form_key, name, raw.get("default"), errors if strict else {})
        out.append({"name": name, "state": state, "label": label, "help_text": help_text, "default": default})
    out.extend({"name": name, "state": STATE_MAIN, "label": "", "help_text": "", "default": ""}
               for name in by_name if name not in seen)
    if strict and errors:
        raise FormConfigError(errors)
    return out


def default_rows(form_key) -> list[dict]:
    return normalize(form_key, [])


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

@dojo_settings_cache(key=FORM_CONFIG_CACHE_KEY)
def saved_configurations() -> dict:
    """``{form_key: {"fields": [...], "expand_optional": bool}}`` for every saved row. Read at most once per request."""
    from dojo.pro.shell.models import FormConfiguration  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return {row["form_key"]: {"fields": row["fields"], "expand_optional": row["expand_optional"]}
            for row in FormConfiguration.objects.values("form_key", "fields", "expand_optional")}


def configuration(form_key) -> dict | None:
    """The saved configuration of ``form_key``, normalized, or None (the OSS form)."""
    try:
        saved = saved_configurations().get(form_key)
    except DatabaseError:
        logger.warning("form configuration: could not read the saved configurations; using the OSS forms")
        return None
    if saved is None or form_key not in FORMS:
        return None
    return {"fields": normalize(form_key, saved["fields"]), "expand_optional": bool(saved["expand_optional"])}


def customized_counts() -> dict:
    from dojo.pro.shell.models import FormConfiguration  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return {row.form_key: row for row in FormConfiguration.objects.select_related("updated_by")}


def save_configuration(user, form_key, rows, *, expand_optional) -> None:
    """Validate and store one form's configuration (superusers only: checked here as well as in the view)."""
    from dojo.pro.shell.models import FormConfiguration  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not getattr(user, "is_superuser", False):
        raise PermissionError
    fields = normalize(form_key, rows, strict=True)
    with transaction.atomic():
        row = FormConfiguration.objects.select_for_update().filter(form_key=form_key).first()
        if row is None:
            row = FormConfiguration(form_key=form_key)
        row.fields = fields
        row.expand_optional = bool(expand_optional)
        row.updated_by = user
        row.save()
    invalidate_cache()
    logger.info("Form configuration %s saved by user %s", form_key, user.pk)


def reset_configuration(user, form_key) -> bool:
    from dojo.pro.shell.models import FormConfiguration  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not getattr(user, "is_superuser", False):
        raise PermissionError
    if form_key not in FORMS:
        raise FormConfigError({"form": _("Unknown form.")})
    deleted, _rows = FormConfiguration.objects.filter(form_key=form_key).delete()
    invalidate_cache()
    logger.info("Form configuration %s reset by user %s", form_key, user.pk)
    return bool(deleted)


def invalidate_cache(*args, **kwargs) -> None:
    """Drop this thread's cached configurations; other processes re-read at their next request or task."""
    invalidate_dojo_settings_cache(FORM_CONFIG_CACHE_KEY)


# ---------------------------------------------------------------------------
# Applying a configuration to a form instance
# ---------------------------------------------------------------------------

class _NoMedia:
    css = ""
    js = ""


class OptionalFields:

    """
    The fields placed in Optional Fields, shaped like the form ``dojo/form_fields.html`` expects, so the Pro block
    renders them with the OSS field markup. It has no hidden fields, media or non-field errors of its own: the main
    pass of the template renders those once.
    """

    media = _NoMedia()
    disclaimer = None
    pro_optional_fields = None

    def __init__(self, form, names, expand):
        self._form = form
        self._names = names
        self._expand = expand
        self.required_css_class = getattr(form, "required_css_class", None)
        self.error_css_class = getattr(form, "error_css_class", None)

    def __iter__(self):
        return iter(self.visible_fields())

    def __bool__(self):
        return bool(self.visible_fields())

    def visible_fields(self):
        return [self._form[name] for name in self._names if name in self._form.fields]

    def hidden_fields(self):
        return []

    def non_field_errors(self):
        return ""

    @property
    def open(self):
        """Expanded by the setting, or whenever one of its fields has an error (so the error is seen)."""
        return self._expand or (self._form.is_bound and any(self._form[n].errors for n in self._names
                                                            if n in self._form.fields))


def _has_default(value) -> bool:
    """A normalized default is "" (none), a string, or a checkbox's True/False (False is a default too)."""
    return isinstance(value, bool) or bool(value)


def _default_value(field, default):
    """The default as the field's own clean() reads it, or raises ValidationError."""
    if isinstance(field, forms.BooleanField):
        return bool(default)
    return field.clean(default)


def _plan(form, config):
    """What to do with this form instance, decided before anything is changed (runtime rules win over the row)."""
    remove, optional, require, relabel, defaults = [], [], [], {}, {}
    for row in config["fields"]:
        name = row["name"]
        field = form.fields.get(name)
        if field is None:
            continue
        if row["label"] or row["help_text"]:
            relabel[name] = (row["label"], row["help_text"])
        required_now = field.required
        state = row["state"]
        if state == STATE_DISABLED:
            if required_now or field.disabled or _model_field(type(form), name) is None:
                continue  # never remove a field the form requires, OSS has locked, or the model does not store
            value = None
            if _has_default(row["default"]) and form.instance.pk is None:
                try:
                    value = _default_value(field, row["default"])
                except ValidationError:
                    logger.warning("form configuration: the default of %s is no longer valid; field kept", name)
                    continue
            remove.append((name, value))
        elif state == STATE_OPTIONAL:
            if not required_now:
                optional.append(name)
        elif state == STATE_REQUIRED:
            if not isinstance(field, forms.BooleanField):
                require.append(name)
        if state != STATE_DISABLED and _has_default(row["default"]):
            defaults[name] = row["default"]
    return remove, optional, require, relabel, defaults


def apply(form, form_key) -> None:
    """Apply the saved configuration of ``form_key`` to ``form`` (no row: return without touching it)."""
    config = configuration(form_key)
    if config is None:
        return
    remove, optional, require, relabel, defaults = _plan(form, config)
    creating = getattr(getattr(form, "instance", None), "pk", 1) is None
    for name, (label, help_text) in relabel.items():
        if label:
            form.fields[name].label = label
        if help_text:
            form.fields[name].help_text = help_text
    for name in require:
        form.fields[name].required = True
    if creating and not form.is_bound:
        for name, value in defaults.items():
            if name not in form.initial:
                form.initial[name] = value
    for name, value in remove:
        del form.fields[name]
        if creating and value is not None:
            setattr(form.instance, form.instance._meta.get_field(name).attname, value)
    # Reorder: allow-listed fields take the slots allow-listed fields held, in the configured order; every other
    # field keeps its place.
    configured = [row["name"] for row in config["fields"] if row["name"] in form.fields]
    if configured:
        slots = iter(configured)
        allowed = set(configured)
        form.order_fields([next(slots) if name in allowed else name for name in list(form.fields)])
    if optional:
        optional_fields = OptionalFields(form, optional, config["expand_optional"])
        main = form.visible_fields

        def visible_fields():
            return [bound for bound in main() if bound.name not in optional]

        form.visible_fields = visible_fields
        form.pro_optional_fields = optional_fields
        for name in optional:
            form.fields[name].widget.attrs["data-pro-placement"] = STATE_OPTIONAL


def _wrap(cls, form_key):
    original = cls.__init__
    if getattr(original, "_pro_form_config", False):
        return

    @functools.wraps(original)
    def __init__(self, *args, **kwargs):
        original(self, *args, **kwargs)
        if type(self) is cls:  # subclasses are other forms: never configured through their parent
            try:
                apply(self, form_key)
            except Exception:
                logger.exception("form configuration: could not apply the %s configuration", form_key)

    __init__._pro_form_config = True
    cls.__init__ = __init__


def install() -> None:
    """Wrap every listed OSS form class (``ShellConfig.ready``); idempotent."""
    for form_key in FORMS:
        for cls in _classes(form_key):
            _wrap(cls, form_key)
