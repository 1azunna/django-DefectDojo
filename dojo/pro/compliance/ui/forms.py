from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.models import Regulation, Test_Type
from dojo.pro.compliance import queries
from dojo.pro.compliance.constants import ATTESTATION_FORMATS, SCOPE_SELECTOR, SELECTORS
from dojo.pro.compliance.models import ComplianceSettings, RegulatoryProfile, ScanCadencePolicy
from dojo.pro.compliance.regulatory import EDITABLE_FIELDS


class ScanCadencePolicyForm(forms.ModelForm):

    """
    Pro's "New Cadence Policy" / "Edit Cadence Policy" dialog. The selector of the chosen scope is required and the
    other selectors are cleared, so the model's one-selector constraint always holds.
    """

    class Meta:
        model = ScanCadencePolicy
        fields = ("name", "scope_type", "product_type", "regulation", "business_criticality", "product",
                  "required_test_types", "interval_days", "grace_days", "critical_functions_only", "notify", "enabled")

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["product_type"].queryset = queries.viewable_product_types(user)
        self.fields["product"].queryset = queries.viewable_products(user)
        self.fields["regulation"].queryset = Regulation.objects.order_by("name")
        self.fields["required_test_types"].queryset = Test_Type.objects.order_by("name")
        self.fields["required_test_types"].help_text = _("Any selected type qualifies. Leave empty to accept every type.")
        if queries.profiles_enabled():
            self.fields["critical_functions_only"].help_text = _(
                "Narrows the scope to assets whose Regulatory Profile says they support a critical or important "
                "function.")
        else:
            self.fields["critical_functions_only"].help_text = _(
                "Narrows the scope to assets that support a critical or important function. Regulatory profiles are "
                "not enabled, so High and Very High business criticality is used instead.")
        self.fields["interval_days"].widget.attrs.update({"min": 1, "class": "dd-input w-full"})
        self.fields["grace_days"].widget.attrs.update({"min": 0, "class": "dd-input w-full"})
        self.fields["name"].widget.attrs.update({"class": "dd-input w-full"})

    def clean(self):
        cleaned = super().clean()
        selector = SCOPE_SELECTOR.get(cleaned.get("scope_type"))
        for name in SELECTORS:
            if name != selector:
                cleaned[name] = "" if name == "business_criticality" else None
        if selector and not cleaned.get(selector) and selector not in self.errors:
            self.add_error(selector, _("Choose a value for this scope."))
        return cleaned


class AttestationForm(forms.Form):
    policy = forms.ModelChoiceField(queryset=ScanCadencePolicy.objects.none(),
                                    error_messages={"invalid_choice": _("Choose a policy."), "required": _("Choose a policy.")})
    start = forms.DateField(error_messages={"required": _("Choose a start date."), "invalid": _("Enter a valid start date.")})
    end = forms.DateField(error_messages={"required": _("Choose an end date."), "invalid": _("Enter a valid end date.")})
    format = forms.ChoiceField(choices=[(value, value) for value in ATTESTATION_FORMATS])

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["policy"].queryset = queries.visible_policies(user)


class RegulatoryProfileForm(forms.ModelForm):

    """The asset's Regulatory Profile. The asset itself comes from the URL, never from the posted data."""

    class Meta:
        model = RegulatoryProfile
        fields = EDITABLE_FIELDS
        widgets = {
            "support_period_end": forms.DateInput(attrs={"type": "date", "class": "dd-input w-full"}, format="%Y-%m-%d"),
            "security_contact": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "cvd_policy_url": forms.URLInput(attrs={"class": "dd-input w-full", "placeholder": "https://"}),
            "notes": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 4}),
        }


class ComplianceSettingsForm(forms.ModelForm):
    class Meta:
        model = ComplianceSettings
        fields = ("regulatory_profiles_enabled",)
