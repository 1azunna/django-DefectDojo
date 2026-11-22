from datetime import UTC, date, datetime

from django import forms
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Regulation, Test_Type
from dojo.pro.compliance import cra, pci, queries
from dojo.pro.compliance.constants import ATTESTATION_FORMATS, MAX_FORM_OPTIONS, SCOPE_SELECTOR, SELECTORS
from dojo.pro.compliance.models import (
    ComplianceSettings,
    CraReport,
    EuEvidenceOverride,
    FedrampProfile,
    PciAsvScan,
    PoamItemDetail,
    RegulatoryProfile,
    ScanCadencePolicy,
    TargetedRiskAnalysis,
)
from dojo.pro.compliance.regulatory import EDITABLE_FIELDS, FDA_FIELDS, PCI_FIELDS
from dojo.user.queries import get_authorized_users_for_product_and_product_type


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

    """
    The asset's Regulatory Profile. The asset itself comes from the URL, never from the posted data. ``fields`` is
    ``regulatory.editable_fields()``: the fields of each switch that is on; the others are neither shown nor saved.
    """

    pci_public_facing_web_app = forms.NullBooleanField(
        label=RegulatoryProfile._meta.get_field("pci_public_facing_web_app").verbose_name, required=False,
        help_text=RegulatoryProfile._meta.get_field("pci_public_facing_web_app").help_text,
        widget=forms.NullBooleanSelect(attrs={"class": "dd-select w-full", "data-dd-search": "false"}))

    class Meta:
        model = RegulatoryProfile
        fields = (*EDITABLE_FIELDS, *PCI_FIELDS, *FDA_FIELDS)
        widgets = {
            "support_period_end": forms.DateInput(attrs={"type": "date", "class": "dd-input w-full"}, format="%Y-%m-%d"),
            "security_contact": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "cvd_policy_url": forms.URLInput(attrs={"class": "dd-input w-full", "placeholder": "https://"}),
            "notes": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 4}),
            "pci_assessment_anchor": forms.DateInput(attrs={"type": "date", "class": "dd-input w-full"},
                                                     format="%Y-%m-%d"),
            "device_identifier": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "patch_cycle_days": forms.NumberInput(attrs={"class": "dd-input w-full", "min": 1}),
            "patch_cycle_rationale": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 3}),
        }

    def __init__(self, *args, fields, **kwargs):
        super().__init__(*args, **kwargs)
        for name in list(self.fields):
            if name not in fields:
                del self.fields[name]


class ComplianceSettingsForm(forms.ModelForm):
    class Meta:
        model = ComplianceSettings
        fields = ("regulatory_profiles_enabled", "pci_dss_enabled", "eu_evidence_packs_enabled",
                  "certification_catalogs_enabled", "fda_cyber_device_pack_enabled", "federal_compliance_enabled")

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("eu_evidence_packs_enabled") and not cleaned.get("regulatory_profiles_enabled"):
            self.add_error("eu_evidence_packs_enabled",
                           _("EU Evidence Packs reads the Regulatory Profile: turn on Regulatory Profiles too."))
        if cleaned.get("certification_catalogs_enabled") and not cleaned.get("regulatory_profiles_enabled"):
            self.add_error("certification_catalogs_enabled",
                           _("Certification Catalogs reads the Regulatory Profile: turn on Regulatory Profiles too."))
        if cleaned.get("fda_cyber_device_pack_enabled") and not cleaned.get("regulatory_profiles_enabled"):
            self.add_error("fda_cyber_device_pack_enabled",
                           _("FDA Cyber Device Pack reads the Regulatory Profile: turn on Regulatory Profiles too."))
        return cleaned


class FedrampProfileForm(forms.ModelForm):

    """An asset's FedRAMP profile (Pro's Compliance Profile): asset edit permission."""

    class Meta:
        model = FedrampProfile
        fields = ("enabled", "poam_prefix", "impact_level", "csp_name", "system_name", "system_id", "default_poc",
                  "scan_item_policy", "oscal_ssp_href")
        widgets = {
            "enabled": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "poam_prefix": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "impact_level": forms.Select(attrs={"class": "dd-select w-full", "data-dd-search": "false"}),
            "csp_name": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "system_name": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "system_id": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "default_poc": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "scan_item_policy": forms.Select(attrs={"class": "dd-select w-full", "data-dd-search": "false"}),
            "oscal_ssp_href": forms.TextInput(attrs={"class": "dd-input w-full"}),
        }

    def clean_oscal_ssp_href(self):
        value = (self.cleaned_data.get("oscal_ssp_href") or "").strip()
        if value and any(char.isspace() for char in value):
            raise forms.ValidationError(_("A reference has no spaces."))
        return value


class PoamItemDetailForm(forms.ModelForm):

    """What people enter for one POA&M item; the vendor's product is required with a vendor dependency."""

    class Meta:
        model = PoamItemDetail
        fields = ("point_of_contact", "resources_required", "remediation_plan", "vendor_dependency",
                  "last_vendor_checkin", "vendor_product_name", "comments")
        widgets = {
            "point_of_contact": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "resources_required": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 3}),
            "remediation_plan": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 5}),
            "vendor_dependency": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "last_vendor_checkin": forms.DateInput(attrs={"class": "dd-input w-full", "type": "date"},
                                                   format="%Y-%m-%d"),
            "vendor_product_name": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "comments": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 3}),
        }


class PoamSnapshotForm(forms.Form):

    """The ConMon month a snapshot is generated for (YYYY-MM)."""

    period = forms.CharField(label=_("Period"), max_length=7,
                             widget=forms.TextInput(attrs={"class": "dd-input", "type": "month"}))

    def clean_period(self):
        value = self.cleaned_data["period"].strip()
        try:
            period = datetime.strptime(value, "%Y-%m").date()
        except ValueError as error:
            raise forms.ValidationError(_("Enter a month as YYYY-MM.")) from error
        if period > timezone.localdate().replace(day=1) or period < date(2000, 1, 1):
            raise forms.ValidationError(_("Choose this month or an earlier one."))
        return period


class EuEvidenceOverrideForm(forms.ModelForm):

    """An assessor's status for one control: a justification is required, a reference is optional."""

    class Meta:
        model = EuEvidenceOverride
        fields = ("status", "justification", "reference")
        widgets = {
            "status": forms.Select(attrs={"class": "dd-select w-full", "data-dd-search": "false"}),
            "justification": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 5}),
            "reference": forms.TextInput(attrs={"class": "dd-input w-full"}),
        }

    def clean_justification(self):
        value = (self.cleaned_data.get("justification") or "").strip()
        if not value:
            raise forms.ValidationError(_("A justification is required."))
        return value


class UtcDateTimeInput(forms.DateTimeInput):

    """A datetime-local input whose value is UTC wall time (the pages label these fields "(UTC)")."""

    input_type = "datetime-local"

    def __init__(self, attrs=None):
        super().__init__(attrs={"class": "dd-input w-full", "step": 60, **(attrs or {})}, format="%Y-%m-%dT%H:%M")

    def format_value(self, value):
        if isinstance(value, datetime) and timezone.is_aware(value):
            value = value.astimezone(UTC).replace(tzinfo=None)
        return super().format_value(value)


class UtcDateTimeField(forms.DateTimeField):

    """Reads a naive date and time as UTC, whatever the instance time zone."""

    widget = UtcDateTimeInput

    def __init__(self, **kwargs):
        super().__init__(input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"], **kwargs)

    def to_python(self, value):
        with timezone.override(UTC):
            return super().to_python(value)


class CraReportForm(forms.ModelForm):

    """
    A CRA Article 14 report. New: asset (among those the user may edit), kind, title, times, notes. Existing: the asset
    and kind are fixed; the owner is chosen among the people who can view the asset, and linked findings among the
    asset's findings the user can view. The submission times are recorded by the Mark ... Submitted actions only.
    """

    aware_at = UtcDateTimeField(label=_("Aware At (UTC)"), help_text=CraReport._meta.get_field("aware_at").help_text)
    corrective_measure_at = UtcDateTimeField(
        label=_("Corrective Measure Available At (UTC)"), required=False,
        help_text=CraReport._meta.get_field("corrective_measure_at").help_text)

    class Meta:
        model = CraReport
        fields = ("product", "kind", "title", "aware_at", "corrective_measure_at", "owner", "findings", "notes")
        widgets = {
            "title": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "notes": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 4}),
        }

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        if self.instance.pk:
            del self.fields["product"], self.fields["kind"]
            product = self.instance.product
            users = Dojo_User.objects.filter(is_active=True).order_by("username")
            self.fields["owner"].queryset = get_authorized_users_for_product_and_product_type(
                users, product, Permissions.Product_View)
            self.fields["findings"].queryset = cra.visible_findings(user, product)
            self.fields["findings"].required = False
        else:
            del self.fields["owner"], self.fields["findings"]
            self.fields["product"].queryset = cra.editable_products(user).order_by("name")
            self.fields["product"].label = _("Asset")

    def finding_options(self):
        """The options rendered for Linked Findings: the newest visible findings, plus every one already selected."""
        if "findings" not in self.fields:
            return []
        selected = {str(value) for value in (self["findings"].value() or [])}
        queryset = self.fields["findings"].queryset.select_related("test")
        options = list(queryset.order_by("-id")[:MAX_FORM_OPTIONS])
        shown = {str(finding.id) for finding in options}
        missing = selected - shown
        if missing:
            options += list(queryset.filter(id__in=[int(i) for i in missing if i.isdigit()]))
        return [(finding, str(finding.id) in selected) for finding in options]

    def product_options(self):
        if "product" not in self.fields:
            return []
        return list(self.fields["product"].queryset[:MAX_FORM_OPTIONS])

    def owner_options(self):
        if "owner" not in self.fields:
            return []
        return list(self.fields["owner"].queryset[:MAX_FORM_OPTIONS])


class CraMarkForm(forms.Form):

    """Mark ... Submitted: when the person submitted that report (now when left empty)."""

    submitted_at = UtcDateTimeField(label=_("Submitted At (UTC)"), required=False)


class TargetedRiskAnalysisForm(forms.ModelForm):

    """A targeted risk analysis (Requirement 12.3.1). The owner is any active user; approval is a separate action."""

    class Meta:
        model = TargetedRiskAnalysis
        fields = pci.TRA_FIELDS
        widgets = {
            "requirement": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "title": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "assets_and_threats": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 4}),
            "likelihood_and_impact": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 4}),
            "decision": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 4}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["owner"].queryset = Dojo_User.objects.filter(is_active=True).order_by("username")

    def owner_options(self):
        """Up to MAX_FORM_OPTIONS active users, plus the current owner."""
        queryset = self.fields["owner"].queryset
        options = list(queryset[:MAX_FORM_OPTIONS])
        selected = str(self["owner"].value() or "")
        if selected.isdigit() and int(selected) not in {user.id for user in options}:
            options += list(queryset.filter(id=int(selected)))
        return options


class PciAsvScanForm(forms.ModelForm):

    """An ASV scan record (Requirement 11.3.2): what the vendor's report says, entered by a person."""

    class Meta:
        model = PciAsvScan
        fields = pci.ASV_FIELDS
        widgets = {
            "completed_on": forms.DateInput(attrs={"type": "date", "class": "dd-input w-full"}, format="%Y-%m-%d"),
            "vendor": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "reference": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "notes": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 3}),
        }

    def clean_completed_on(self):
        value = self.cleaned_data["completed_on"]
        if value > pci.local_today():
            raise forms.ValidationError(_("A scan cannot be completed in the future."))
        return value
