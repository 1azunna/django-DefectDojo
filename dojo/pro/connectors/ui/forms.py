"""Forms of the Connect area. They validate input only; the services do the work."""
from __future__ import annotations

from datetime import time
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from django import forms
from django.core.validators import MaxLengthValidator
from django.utils.translation import gettext_lazy as _

from dojo.forms import ImportScanForm
from dojo.models import Engagement, Product_Type
from dojo.pro.archived import live
from dojo.pro.connectors.constants import (
    INTERVAL_CHOICES,
    MINIMUM_SEVERITY_CHOICES,
    ConnectorType,
    Engine,
    RecordState,
    RemapMode,
)

if TYPE_CHECKING:
    from dojo.pro.connectors.registry import ConnectorSpec

HOUR_CHOICES = [(h, f"{h:02d}") for h in range(1, 13)]
MINUTE_CHOICES = [(m, f"{m:02d}") for m in range(0, 60, 5)]
AMPM_CHOICES = (("AM", "AM"), ("PM", "PM"))


def style_widgets(form: forms.Form) -> None:
    """Design-system classes on the widgets (dd-input / dd-select / dd-checkbox)."""
    for field in form.fields.values():
        widget = field.widget
        if isinstance(widget, forms.CheckboxSelectMultiple | forms.RadioSelect):
            continue
        if isinstance(widget, forms.CheckboxInput):
            css = "dd-checkbox"
        elif isinstance(widget, forms.Select):
            css = "dd-select w-full"
        elif isinstance(widget, forms.FileInput):
            css = "dd-file-input"  # rendered by the template, which carries the utility classes
        else:
            css = "dd-input w-full"
        widget.attrs["class"] = f"{widget.attrs.get('class', '')} {css}".strip()


def split_time(value: time) -> tuple[int, int, str]:
    hour = value.hour % 12 or 12
    return hour, value.minute - value.minute % 5, "PM" if value.hour >= 12 else "AM"


def join_time(hour: int, minute: int, ampm: str) -> time:
    return time((hour % 12) + (12 if ampm == "PM" else 0), minute)


def _origin(url: str | None) -> tuple:
    try:
        parsed = urlparse(url or "")
        return parsed.scheme.lower(), (parsed.hostname or "").lower(), parsed.port
    except ValueError:
        return ("", "", None)


def format_time(value: time) -> str:
    hour, minute, ampm = split_time(value)
    return f"{hour}:{minute:02d} {ampm}"


def schedule_sentence(noun: str, interval_hours: int, at: time) -> str:
    """Pro's live sentence under the schedule controls: "Discovery will occur daily at 12:00 AM."."""
    if interval_hours == 24:
        return _("%(noun)s will occur daily at %(time)s.") % {"noun": noun, "time": format_time(at)}
    return _("%(noun)s will occur every %(hours)s hours, starting at %(time)s.") % {
        "noun": noun, "hours": interval_hours, "time": format_time(at)}


class DisabledChoiceSelect(forms.Select):

    def __init__(self, *args, disabled_choices: dict[str, str] | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.disabled_choices = disabled_choices or {}

    def create_option(self, name, value, label, selected, index, subindex=None, attrs=None):
        option = super().create_option(name, value, label, selected, index, subindex=subindex, attrs=attrs)
        if value in self.disabled_choices:
            option["attrs"]["disabled"] = True
            option["attrs"]["title"] = self.disabled_choices[value]
        return option


class DisabledCheckboxSelectMultiple(forms.CheckboxSelectMultiple):

    def __init__(self, *args, disabled_choices: dict[str, str] | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.disabled_choices = disabled_choices or {}

    def create_option(self, name, value, label, selected, index, subindex=None, attrs=None):
        option = super().create_option(name, value, label, selected, index, subindex=subindex, attrs=attrs)
        if value in self.disabled_choices:
            option["attrs"]["disabled"] = True
            option["attrs"]["title"] = self.disabled_choices[value]
        return option


class SecretTextarea(forms.Textarea):

    """A textarea for a multi-line secret (a JSON key file) that, like PasswordInput, never renders its value."""

    def format_value(self, value):
        return None


IMMUTABLE_HELP = _("This cannot be modified after creating a connection.")


def blank_choice_name(field_spec) -> str:
    """The form field of the box that chooses an import field's blank value (FieldSpec.blank_choice_label)."""
    return f"{field_spec.name}__all"


MISSING_OPTION_HELP = _("Not set for this connector yet: choose a value.")
# The optional second secret (ConnectorSpec.secret_2) and the box that chooses its blank value
SECRET_2 = "secret_2"  # noqa: S105 -- a form field name, not a password
SECRET_2_BOX = "secret_2__all"  # noqa: S105 -- a form field name, not a password


class UpstreamConnectorForm(forms.Form):

    """The New / Edit Connector form, built from the catalog spec of the tool."""

    secret = forms.CharField(
        label=_("Secret"), max_length=900, strip=True,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}),
        help_text=_("The secret key or token used to authenticate a user with the tool."))
    location = forms.CharField(label=_("Location URL"), max_length=2000,
                               help_text=_("An accessible URL for the tool."))
    label = forms.CharField(label=_("Label"), max_length=200,
                            help_text=_("A human readable label to be associated with the tool."))
    minimum_severity = forms.ChoiceField(label=_("Minimum Severity"), choices=MINIMUM_SEVERITY_CHOICES,
                                         initial="Info",
                                         help_text=_("Findings below this severity are not imported."))
    enabled = forms.BooleanField(label=_("Enable Scheduled Runs"), required=False, initial=True,
                                 help_text=_("When disabled, discovery and synchronization only run when started "
                                             "by hand."))
    auto_map = forms.BooleanField(
        label=_("Enable Auto-Mapping"),
        required=False,
        initial=True,
        help_text=_("When enabled, new assets will be mapped and created automatically."),
    )
    auto_map_organization = forms.ModelChoiceField(
        queryset=Product_Type.objects.none(),
        required=False,
        label=_("Organization for New Assets"),
        help_text=_(
            "Assets created by auto-mapping are added to this organization. "
            "Scheduled discoveries act as the creator, who must have permission to add assets to this organization.",
        ),
    )

    def __init__(self, *args, spec: ConnectorSpec, connector=None, user=None, **kwargs):
        self.spec = spec
        self.connector = connector
        self.user = user
        super().__init__(*args, **kwargs)

        sec_spec = spec.secret_spec
        self.fields["secret"].label = sec_spec.label
        secret_field = self.fields["secret"]
        secret_field.max_length = sec_spec.max_length
        # CharField builds its MaxLengthValidator from the class default (900): replace it with the spec's
        secret_field.validators = [v for v in secret_field.validators if not isinstance(v, MaxLengthValidator)]
        secret_field.validators.append(MaxLengthValidator(sec_spec.max_length))
        if sec_spec.widget == "textarea":
            secret_field.widget = SecretTextarea(attrs={"rows": 4, "autocomplete": "new-password"})
        secret_field.widget.attrs["maxlength"] = str(sec_spec.max_length)

        if connector is not None:
            self.fields["secret"].required = False
            self.fields["secret"].help_text = _("A secret is stored. Leave this empty to keep it.") \
                if connector.has_secret else _("No secret is stored. Enter one to run this connector.")
            for name in spec.immutable_fields:
                if name in self.fields:
                    self.fields[name].disabled = True
        else:
            self.fields["secret"].help_text = sec_spec.help_text or self.fields["secret"].help_text

        if spec.secret_2 is not None:
            self._add_secret_2(spec, connector)

        if spec.secret_help and not sec_spec.help_text:
            self.fields["secret"].help_text = f"{self.fields['secret'].help_text} {spec.secret_help}"
        if spec.location_help:
            self.fields["location"].help_text = spec.location_help
        if spec.location_fixed:
            self.fields["location"].required = False
            self.fields["location"].disabled = True
            self.fields["location"].initial = spec.location_default
        elif spec.location_default:
            self.fields["location"].initial = spec.location_default

        for field_spec in spec.import_fields:
            self.fields[field_spec.name] = self._import_field(field_spec)
            if connector is not None and field_spec.immutable:
                self.fields[field_spec.name].disabled = True
            if (connector is not None and (field_spec.required or field_spec.ask_if_missing)
                    and not field_spec.disabled_reason
                    and field_spec.name not in (connector.options or {})):
                # Saved before the field existed (a connector from before upstream 3.6.0): ask, never assume
                field = self.fields[field_spec.name]
                field.initial = None
                field.help_text = f"{MISSING_OPTION_HELP} {field.help_text}".strip()
                if field_spec.blank_choice_label and not field_spec.required:
                    # Blank means "every ..." here: only the box chooses it, so saving the form never does silently
                    self.fields[blank_choice_name(field_spec)] = forms.BooleanField(
                        label=field_spec.blank_choice_label, required=False, initial=False,
                        help_text=_("Tick this, or enter a value above, to choose: the connector does not run until "
                                    "one is saved."))

        self.schedules = [("sync", _("Synchronization"))]
        if spec.supports_discovery:
            self.schedules.insert(0, ("discovery", _("Discovery")))
        for prefix, _noun in self.schedules:
            default_time = time(0, 0) if prefix == "discovery" else time(0, 15)
            self.fields[f"{prefix}_interval_hours"] = forms.TypedChoiceField(
                label=_("Frequency"), choices=INTERVAL_CHOICES, coerce=int, initial=24,
                help_text=_("How often discovery runs.") if prefix == "discovery"
                else _("How often synchronization runs."))
            hour, minute, ampm = split_time(default_time)
            self.fields[f"{prefix}_hour"] = forms.TypedChoiceField(label=_("Hour"), choices=HOUR_CHOICES, coerce=int,
                                                                   initial=hour)
            self.fields[f"{prefix}_minute"] = forms.TypedChoiceField(label=_("Minute"), choices=MINUTE_CHOICES,
                                                                     coerce=int, initial=minute)
            self.fields[f"{prefix}_ampm"] = forms.ChoiceField(label=_("AM/PM"), choices=AMPM_CHOICES, initial=ampm,
                                                              widget=forms.RadioSelect)
        if not spec.supports_discovery:
            self.fields.pop("auto_map", None)
            self.fields.pop("auto_map_organization", None)
        else:
            from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415
            from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415
            if user is not None:
                import crum  # noqa: PLC0415
                with crum.impersonate(user):
                    self.fields["auto_map_organization"].queryset = live(get_authorized_product_types(Permissions.Product_Type_Add_Product))
            else:
                self.fields["auto_map_organization"].queryset = live(get_authorized_product_types(Permissions.Product_Type_Add_Product))

        if spec.connector_type == ConnectorType.ASSETS or spec.engine == Engine.ASSETS:
            self.fields.pop("minimum_severity", None)

        # Only a field that is really locked after creation says so; an editable field never does
        for name in {*spec.immutable_fields, *(f.name for f in spec.import_fields if f.immutable)}:
            if name in self.fields:
                self.fields[name].help_text = f"{self.fields[name].help_text} {IMMUTABLE_HELP}".strip()

        # Per Scan Type: Pro's per-subtype defaults, for a connector with more than one scan type
        self.subtype_specs = []
        if "minimum_severity" in self.fields and len(spec.effective_subtypes) > 1:
            stored = (connector.subtype_defaults or {}) if connector is not None else {}
            inherit = (_("Inherit (Minimum: %(min)s)") % {"min": connector.minimum_severity}
                       if connector is not None and connector.minimum_severity else _("Inherit (Connector Default)"))
            for subtype in spec.effective_subtypes:
                default = stored.get(subtype.key) or {}
                self.fields[f"subtype_{subtype.key}_enabled"] = forms.BooleanField(
                    label=subtype.label, required=False, initial=default.get("enabled", True) is not False,
                    widget=forms.CheckboxInput(attrs={"aria-label": _("Enable %(type)s") % {"type": subtype.label}}))
                self.fields[f"subtype_{subtype.key}_minimum_severity"] = forms.ChoiceField(
                    label=subtype.label, required=False, initial=default.get("minimum_severity") or "",
                    choices=(("", inherit), *MINIMUM_SEVERITY_CHOICES),
                    widget=forms.Select(attrs={"aria-label": _("Severity Override for %(type)s")
                                                             % {"type": subtype.label}}))
                self.subtype_specs.append(subtype)

        if connector is not None and not self.is_bound:
            self.initial.update(self._initial_from(connector))
        style_widgets(self)

    def _secret_2_chosen(self) -> bool:
        """The connector has chosen its second secret: one is stored, or its blank value was chosen explicitly."""
        connector, spec = self.connector, self.spec
        if connector is None or connector.has_secret_2:
            return True
        chosen = spec.secret_2_blank_chosen
        return bool(chosen(connector.options or {})) if chosen else True

    def _add_secret_2(self, spec, connector) -> None:
        """
        The optional second secret (SecretSpec ``spec.secret_2``): write-only like the first, never rendered, blank
        keeps a stored one. The box ``secret_2__all`` chooses its blank value: offered to remove a stored secret, and
        to a connector that has made no choice yet, which must then enter one or tick the box (never chosen silently).
        """
        s2 = spec.secret_2
        field = forms.CharField(
            label=s2.label, required=False, max_length=s2.max_length, strip=True, help_text=s2.help_text,
            widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password",
                                                                  "maxlength": str(s2.max_length)}))
        self.fields[SECRET_2] = field
        if connector is None or not spec.secret_2_blank_choice_label:
            return
        box_help = ""
        if connector.has_secret_2:
            field.help_text = s2.stored_help or _("A value is stored. Leave this empty to keep it.")
            box_help = _("Tick this to remove the stored value.")
        elif not self._secret_2_chosen():
            # Saved before the field existed (a connector from before upstream 3.6.0): ask, never assume
            field.help_text = f"{MISSING_OPTION_HELP} {field.help_text}".strip()
            box_help = _("Tick this, or enter a value above, to choose: the connector does not run until one is "
                         "saved.")
        if box_help:
            self.fields[SECRET_2_BOX] = forms.BooleanField(label=spec.secret_2_blank_choice_label, required=False,
                                                           initial=False, help_text=box_help)

    def clean_secret_2(self):
        value = (self.cleaned_data.get(SECRET_2) or "").strip()
        validate = self.spec.secret_2.validate if self.spec.secret_2 is not None else None
        if value and validate:
            from django.utils.module_loading import import_string  # noqa: PLC0415
            import_string(validate)(value)
        return value

    def _clean_secret_2(self, cleaned: dict) -> None:
        if self.spec.secret_2 is None:
            return
        value, box = cleaned.get(SECRET_2) or "", bool(cleaned.get(SECRET_2_BOX))
        label = self.spec.secret_2_blank_choice_label
        if value and box:
            self.add_error(SECRET_2, _("Enter a value or tick %(label)s, not both.") % {"label": label})
        elif SECRET_2_BOX in self.fields and not self._secret_2_chosen() and not value and not box:
            self.add_error(SECRET_2, _("Enter a value, or tick %(label)s.") % {"label": label})
        location = cleaned.get("location")
        if (self.connector is not None and self.connector.has_secret_2 and location and not value and not box
                and _origin(location) != _origin(self.connector.location)):
            # Like the first secret, a stored second one may not follow the connector to another host unseen
            self.add_error(SECRET_2, _("Enter the %(label)s again to send it to a different location host.")
                           % {"label": self.spec.secret_2.label})

    def secret_2_bound_fields(self):
        return [self[name] for name in (SECRET_2, SECRET_2_BOX) if name in self.fields]

    @staticmethod
    def _import_field(field_spec):
        common = {"label": field_spec.label, "help_text": field_spec.help_text, "required": field_spec.required}
        if field_spec.default is not None:
            common["initial"] = field_spec.default
        if field_spec.disabled_reason:
            common["disabled"] = True

        field: forms.Field
        if field_spec.kind == "multichoice":
            widget = (DisabledCheckboxSelectMultiple(disabled_choices=field_spec.disabled_choices)
                      if field_spec.disabled_choices else forms.CheckboxSelectMultiple)
            field = forms.MultipleChoiceField(choices=field_spec.choices, widget=widget, **common)
        elif field_spec.kind == "choice":
            widget = (DisabledChoiceSelect(disabled_choices=field_spec.disabled_choices)
                      if field_spec.disabled_choices else forms.Select)
            field = forms.ChoiceField(choices=field_spec.choices, widget=widget, **common)
        elif field_spec.kind == "bool":
            field = forms.BooleanField(required=False, label=field_spec.label, help_text=field_spec.help_text,
                                       initial=bool(field_spec.default))
        elif field_spec.kind == "int":
            field = forms.IntegerField(min_value=field_spec.min_value, max_value=field_spec.max_value, **common)
        elif field_spec.kind == "date":
            field = forms.DateField(widget=forms.DateInput(attrs={"type": "date"}), **common)
        elif field_spec.kind in {"textarea", "json"}:
            field = forms.CharField(widget=forms.Textarea(attrs={"rows": 4, "placeholder": field_spec.placeholder}),
                                    **common)
        else:
            field = forms.CharField(max_length=200, strip=True,
                                    widget=forms.TextInput(attrs={"placeholder": field_spec.placeholder}), **common)
        field.disabled_reason = field_spec.disabled_reason
        field.disabled_choices = field_spec.disabled_choices
        return field

    def _initial_from(self, connector) -> dict:
        initial = {"label": connector.label, "location": connector.location, "minimum_severity": connector.minimum_severity,
                   "enabled": connector.enabled}
        if self.spec.supports_discovery:
            initial["auto_map"] = connector.auto_map
            initial["auto_map_organization"] = connector.auto_map_organization_id
        initial.update(self.spec.initial_from_options(connector.options or {}))
        for prefix, _noun in self.schedules:
            hour, minute, ampm = split_time(getattr(connector, f"{prefix}_time"))
            initial.update({f"{prefix}_interval_hours": getattr(connector, f"{prefix}_interval_hours"),
                            f"{prefix}_hour": hour, f"{prefix}_minute": minute, f"{prefix}_ampm": ampm})
        return initial

    def clean_secret(self):
        secret = (self.cleaned_data.get("secret") or "").strip()
        if secret and self.spec.secret_spec.validate:
            from django.utils.module_loading import import_string  # noqa: PLC0415
            try:
                fn = import_string(self.spec.secret_spec.validate)
                fn(secret)
            except forms.ValidationError:
                raise
            except Exception as exc:
                raise forms.ValidationError(str(exc)) from exc
        return secret

    def clean_location(self):
        if self.spec.location_fixed:
            return self.spec.location_default
        value = (self.cleaned_data.get("location") or "").strip()
        if self.spec.normalize_location:
            value = self.spec.normalize_location(value)
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise forms.ValidationError(_("Enter a full http:// or https:// URL."))
        if parsed.username or parsed.password:
            raise forms.ValidationError(_("Do not put credentials in the URL; use the Secret field."))
        if self.spec.location_hosts:
            hostname = (parsed.hostname or "").lower()
            allowed = False
            for h in self.spec.location_hosts:
                h_lower = h.lower()
                if h_lower.startswith("."):
                    if hostname.endswith(h_lower) or hostname == h_lower.lstrip("."):
                        allowed = True
                        break
                elif hostname == h_lower:
                    allowed = True
                    break
            if not allowed:
                raise forms.ValidationError(
                    _("This connector only sends its credentials to %(hosts)s.")
                    % {"hosts": ", ".join(self.spec.location_hosts)},
                )
        return value

    def clean(self):
        cleaned = super().clean()
        location = cleaned.get("location")
        if (self.connector is not None and self.connector.has_secret and location and not cleaned.get("secret")
                and _origin(location) != _origin(self.connector.location)):
            # The stored secret is write-only: it may not follow the connector to another host unseen
            self.add_error("secret", _("Enter the secret again to send it to a different location host."))
        self._clean_secret_2(cleaned)
        for prefix, _noun in self.schedules:
            parts = [cleaned.get(f"{prefix}_{name}") for name in ("hour", "minute", "ampm")]
            if None not in parts and "" not in parts:
                cleaned[f"{prefix}_time"] = join_time(*parts)

        for field_spec in self.spec.import_fields:
            val = cleaned.get(field_spec.name)
            box = blank_choice_name(field_spec)
            if box in self.fields:
                if val in {None, ""} and not cleaned.get(box):
                    self.add_error(field_spec.name, _("Enter a value, or tick %(label)s.")
                                   % {"label": field_spec.blank_choice_label})
                elif val not in {None, ""} and cleaned.get(box):
                    self.add_error(field_spec.name, _("Enter a value or tick %(label)s, not both.")
                                   % {"label": field_spec.blank_choice_label})
            if field_spec.kind == "json" and val:
                import json  # noqa: PLC0415
                try:
                    json.loads(val)
                except Exception as exc:
                    self.add_error(field_spec.name, _("Invalid JSON: %(err)s") % {"err": exc})
            if field_spec.disabled_choices and val:
                chosen = val if isinstance(val, (list, tuple)) else [val]
                for ch in chosen:
                    if ch in field_spec.disabled_choices:
                        self.add_error(field_spec.name, field_spec.disabled_choices[ch])
            if field_spec.validate and val not in {None, ""}:
                from django.utils.module_loading import import_string  # noqa: PLC0415
                try:
                    fn = import_string(field_spec.validate)
                    fn(val)
                except forms.ValidationError as exc:
                    self.add_error(field_spec.name, exc)
                except Exception as exc:
                    self.add_error(field_spec.name, str(exc))

        if self.spec.validate_form and not self.errors:
            from django.utils.module_loading import import_string  # noqa: PLC0415
            try:
                fn = import_string(self.spec.validate_form)
                fn(cleaned, self.user)
            except forms.ValidationError:
                raise
            except Exception as exc:
                raise forms.ValidationError(str(exc)) from exc

        opts = self.spec.options_for(cleaned) if not self.errors else {}
        import json  # noqa: PLC0415
        try:
            encoded = json.dumps(opts)
            if len(encoded) > 16384:
                raise forms.ValidationError(_("The import options are too long to be stored (16 KB at most)."))
        except TypeError as exc:
            raise forms.ValidationError(_("The import options cannot be serialized to JSON: %(err)s") % {"err": exc})

        if self.spec.supports_discovery:
            if cleaned.get("auto_map") and not cleaned.get("auto_map_organization"):
                self.add_error("auto_map_organization", _("Select an organization for auto-mapped assets."))

        # The selects always post, so their absence means the table was not on the page (an unchecked box is off)
        if any(f"subtype_{subtype.key}_minimum_severity" in self.data for subtype in self.subtype_specs):
            severities = [level for level, _label in MINIMUM_SEVERITY_CHOICES]
            floor = cleaned.get("minimum_severity") or "Info"
            defaults = {}
            for subtype in self.subtype_specs:
                severity = cleaned.get(f"subtype_{subtype.key}_minimum_severity") or ""
                if severity and floor in severities and severities.index(severity) < severities.index(floor):
                    self.add_error(f"subtype_{subtype.key}_minimum_severity",
                                   _("Minimum severity must be at or above the connector's setting (%(min)s).")
                                   % {"min": floor})
                defaults[subtype.key] = {"enabled": bool(cleaned.get(f"subtype_{subtype.key}_enabled")),
                                         "minimum_severity": severity}
            cleaned["subtype_defaults"] = defaults

        return cleaned

    def subtype_rows(self):
        """Bound fields per scan type for the Per Scan Type table."""
        return [{"label": subtype.label, "scan_type": subtype.scan_type,
                 "enabled": self[f"subtype_{subtype.key}_enabled"],
                 "severity": self[f"subtype_{subtype.key}_minimum_severity"]} for subtype in self.subtype_specs]

    def schedule_rows(self):
        """Bound fields per schedule section, for the template."""
        rows = []
        for prefix, noun in self.schedules:
            interval = self[f"{prefix}_interval_hours"].value()
            parts = [self[f"{prefix}_{name}"].value() for name in ("hour", "minute", "ampm")]
            try:
                sentence = schedule_sentence(noun, int(interval), join_time(int(parts[0]), int(parts[1]), parts[2]))
            except (TypeError, ValueError):
                sentence = ""
            rows.append({"prefix": prefix, "noun": noun, "interval": self[f"{prefix}_interval_hours"],
                         "hour": self[f"{prefix}_hour"], "minute": self[f"{prefix}_minute"],
                         "ampm": self[f"{prefix}_ampm"], "sentence": sentence})
        return rows

    def import_bound_fields(self):
        bound = []
        for field_spec in self.spec.import_fields:
            bound.append(self[field_spec.name])
            if blank_choice_name(field_spec) in self.fields:
                bound.append(self[blank_choice_name(field_spec)])
        return bound


class RecordProductChoiceField(forms.ModelChoiceField):

    def to_python(self, value):
        if value in self.empty_values or value == "__new__":
            return None
        return super().to_python(value)


class RecordForm(forms.Form):

    """Map a record to an asset (and optionally one of its engagements), or change its state."""

    STATE_CHOICES = ((RecordState.GOOD, _("Good")), (RecordState.IGNORED, _("Ignored")))

    product = RecordProductChoiceField(
        queryset=None,
        label=_("Asset in DefectDojo"),
        required=False,
        empty_label=_("Select Asset Name"),
    )
    asset_name = forms.CharField(
        max_length=255,
        required=False,
        label=_("Asset Name"),
        strip=True,
    )
    organization = forms.ModelChoiceField(
        queryset=None,
        required=False,
        label=_("Organization"),
        empty_label=_("Select Organization"),
    )
    remap_findings = forms.ChoiceField(
        choices=RemapMode.choices,
        widget=forms.RadioSelect,
        initial=RemapMode.MOVE,
        required=False,
        label=_("Existing Findings"),
    )
    engagement = forms.ModelChoiceField(
        queryset=Engagement.objects.none(),
        label=_("Engagement"),
        required=False,
        empty_label=_("Create a connector engagement on the first sync"),
        help_text=_("Leave empty to import into an engagement named after the "
                    "connector."),
    )
    state = forms.ChoiceField(choices=STATE_CHOICES, label=_("State"))

    def __init__(self, *args, products, record=None, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.record = record
        self.user = user
        self.warnings: list[str] = []
        self.fields["product"].queryset = products
        self.fields["engagement"].queryset = live(Engagement.objects.filter(product__in=products)).select_related("product")
        from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415
        from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415
        if user is not None:
            import crum  # noqa: PLC0415
            with crum.impersonate(user):
                self.fields["organization"].queryset = live(get_authorized_product_types(Permissions.Product_Type_Add_Product))
        else:
            self.fields["organization"].queryset = live(get_authorized_product_types(Permissions.Product_Type_Add_Product))
        style_widgets(self)

    def clean(self):
        cleaned = super().clean()
        product = cleaned.get("product")
        asset_name = cleaned.get("asset_name")
        organization = cleaned.get("organization")
        engagement = cleaned.get("engagement")
        state = cleaned.get("state")
        remap_findings = cleaned.get("remap_findings")

        # Both engagement checks hold for every state: a crafted POST must not pair an engagement with
        # another asset, or with a new asset (which has no engagements yet), whatever state it asks for.
        if engagement is not None and (product is None or engagement.product_id != product.id):
            self.add_error("engagement", _("The engagement does not belong to the selected asset."))

        if state == RecordState.GOOD:
            has_product = product is not None
            has_asset_name = bool(asset_name)
            if not has_product and not has_asset_name:
                self.add_error("product", _("Select an existing asset or create a new one."))
            elif has_product and has_asset_name:
                self.add_error("asset_name", _("Choose either an existing asset or a new asset name, not both."))
            if has_asset_name and organization is None:
                self.add_error("organization", _("Select the organization for the new asset."))

            if self.record is not None and self.record.product_id:
                asset_changed = (has_product and product.id != self.record.product_id) or has_asset_name
                if asset_changed and not remap_findings:
                    self.add_error("remap_findings", _("Select how to handle existing findings."))

        if self.record is not None and self.record.connector_id:
            from dojo.pro.connectors.registry import get_spec  # noqa: PLC0415
            spec = get_spec(self.record.connector.connector_key)
            if (spec and getattr(spec, "tenant_covers_projects", False)
                    and state == RecordState.GOOD and (product is not None or asset_name)):
                from dojo.pro.connectors.constants import RecordKind  # noqa: PLC0415
                from dojo.pro.connectors.models import UpstreamRecord  # noqa: PLC0415
                other_qs = UpstreamRecord.objects.filter(connector_id=self.record.connector_id,
                                                         product__isnull=False).exclude(id=self.record.id)
                conflict = (
                    (self.record.kind == RecordKind.TENANT and other_qs.filter(kind=RecordKind.PROJECT).exists())
                    or (self.record.kind == RecordKind.PROJECT and other_qs.filter(kind=RecordKind.TENANT).exists())
                )
                if conflict:
                    self.warnings.append(_("The tenant record also imports the findings of every project; "
                                           "mapping both imports them twice."))
        return cleaned


class AddFindingsForm(ImportScanForm):

    """
    Pro's global Add Findings form: the OSS import form (same fields, same validation) plus the
    organization / asset / engagement the scan goes to, chosen or created by name.
    """

    organization_name = forms.CharField(max_length=255, label=_("Organization Name"),
                                        help_text=_("Select an existing organization or enter a new name to "
                                                    "create it."))
    asset_name = forms.CharField(max_length=255, label=_("Asset Name"),
                                 help_text=_("Select an existing asset or enter a new name to create it in the "
                                             "organization."))
    engagement_name = forms.CharField(max_length=255, label=_("Engagement Name"),
                                      help_text=_("Select an existing engagement or enter a new name to create it "
                                                  "in the asset."))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # The endpoint choices belong to one asset; this page is not scoped to one.
        self.fields.pop("endpoints", None)
        self.fields["scan_date"].label = _("Scan Date")
        self.fields["scan_date"].help_text = _("When empty, findings keep the dates in the report, or today's date "
                                               "when the report has none.")
        self.fields["scan_date"].widget = forms.DateInput(attrs={"type": "date"})
        self.fields["file"].label = _("Scan File")
        self.fields["minimum_severity"].initial = "Info"
        self.fields["minimum_severity"].label = _("Minimum Severity")
        self.fields["active"].label = _("Active")
        self.fields["verified"].label = _("Verified")
        self.fields["environment"].label = _("Environment")
        self.fields["environment"].to_field_name = "name"
        self.fields["environment"].empty_label = None
        self.fields["scan_type"].label = _("Scan Type")
        self.fields["scan_type"].choices = [("", _("Select Scan Type")), *self.fields["scan_type"].choices]
        self.fields["file"].required = True
        self.fields["tags"].label = _("Tags")
        self.fields["endpoints_to_add"].label = _("Endpoints to Add")
        self.fields["source_code_management_uri"].label = _("Source Code Management URI")
        self.fields["close_old_findings"].label = _("Close Old Findings")
        self.fields["close_old_findings_product_scope"].label = _("Close Old Findings Within This Asset")
        tri_state = [("not_specified", _("Not Specified (Default)")), ("force_to_true", _("Force to True")),
                     ("force_to_false", _("Force to False"))]
        self.fields["active"].choices = tri_state
        self.fields["verified"].choices = tri_state
        if "group_by" in self.fields:
            self.fields["group_by"].label = _("Group By")
            self.fields["create_finding_groups_for_all_findings"].label = _("Create Finding Groups for All Findings")
        for name in ("organization_name", "asset_name", "engagement_name"):
            self.fields[name].widget.attrs.update({"autocomplete": "off", "list": f"pro-{name}-list"})
        self.fields["endpoints_to_add"].widget.attrs.pop("cols", None)
        style_widgets(self)

    @property
    def optional_field_names(self):
        names = ["endpoints_to_add", "version", "branch_tag", "commit_hash", "build_id", "service",
                 "source_code_management_uri"]
        if "group_by" in self.fields:
            names += ["group_by", "create_finding_groups_for_all_findings"]
        return [*names, "test_title", "close_old_findings", "close_old_findings_product_scope"]
