from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.pro.prioritization.constants import SCALAR_FIELDS, SCALAR_MAX, SCALAR_MIN, RiskBand
from dojo.pro.prioritization.models import FindingEnrichmentSettings, PrioritizationEngine

THRESHOLD_FIELDS = ("low_risk_threshold", "medium_risk_threshold", "needs_action_risk_threshold", "urgent_risk_threshold")


class PrioritizationEngineForm(forms.ModelForm):
    actively_exploited_risk_floor = forms.TypedChoiceField(
        choices=[("", _("No floor")), *RiskBand.choices[::-1]], required=False, empty_value=None,
        label=_("Actively-Exploited Risk Floor"),
        help_text=PrioritizationEngine._meta.get_field("actively_exploited_risk_floor").help_text)
    reachable_risk_floor = forms.TypedChoiceField(
        choices=[("", _("No Floor")), *RiskBand.choices[::-1]], required=False, empty_value=None,
        label=_("Reachable Risk Floor"),
        help_text=PrioritizationEngine._meta.get_field("reachable_risk_floor").help_text)
    unreachable_risk_ceiling = forms.TypedChoiceField(
        choices=[("", _("No Ceiling")), *RiskBand.choices[::-1]], required=False, empty_value=None,
        label=_("Unreachable Risk Ceiling"),
        help_text=PrioritizationEngine._meta.get_field("unreachable_risk_ceiling").help_text)

    class Meta:
        model = PrioritizationEngine
        fields = ("name", "description", *SCALAR_FIELDS, *THRESHOLD_FIELDS, "actively_exploited_risk_floor",
                  "reachable_risk_floor", "unreachable_risk_ceiling")
        widgets = {
            "description": forms.TextInput(),
            **{name: forms.HiddenInput() for name in SCALAR_FIELDS},
            **{name: forms.NumberInput(attrs={"step": "0.01", "min": "0"}) for name in THRESHOLD_FIELDS},
        }

    def clean(self):
        cleaned = super().clean()
        for name in SCALAR_FIELDS:
            value = cleaned.get(name)
            if value is not None:
                if not SCALAR_MIN <= float(value) <= SCALAR_MAX:
                    self.add_error(name, _("Multipliers must be between 0% and 200%."))
                    continue
                cleaned[name] = round(float(value), 2)
        for name in THRESHOLD_FIELDS:
            if cleaned.get(name) is not None:
                cleaned[name] = round(float(cleaned[name]), 2)
        return cleaned


class PreviewForm(forms.Form):

    """Multipliers posted by the engine form's live preview (compute only)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name in SCALAR_FIELDS:
            self.fields[name] = forms.FloatField(min_value=SCALAR_MIN, max_value=SCALAR_MAX, required=True)


class AssetEngineForm(forms.Form):
    engine = forms.ModelChoiceField(queryset=PrioritizationEngine.objects.all(), empty_label=None,
                                    label=_("Prioritization Engine"),
                                    help_text=_("The engine that scores this asset's findings."))


class PriorityOverrideForm(forms.Form):
    overridden = forms.BooleanField(required=False, label=_("Override Priority/Risk Calculation"),
                                    help_text=_("Keep the values below; recalculation skips this finding until the "
                                                "override is removed."))
    priority = forms.FloatField(min_value=0, required=False, label=_("Priority"))
    risk = forms.TypedChoiceField(choices=[("", _("From priority")), *RiskBand.choices], required=False,
                                  empty_value=None, label=_("Risk"))

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("overridden") and cleaned.get("priority") is None:
            self.add_error("priority", _("Enter the priority to keep."))
        return cleaned


class FindingEnrichmentSettingsForm(forms.ModelForm):
    class Meta:
        model = FindingEnrichmentSettings
        fields = ("epss_lookup_enabled", "epss_url", "kev_lookup_enabled", "kev_url")
        widgets = {"epss_url": forms.URLInput(), "kev_url": forms.URLInput()}
