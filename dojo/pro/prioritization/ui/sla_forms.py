"""Forms of the Service Level Agreements pages (risk-based SLAs and Criticality to SLA)."""
from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.models import SLA_Configuration
from dojo.pro.prioritization.constants import RISK_SLA_FIELD, RiskBand, SLAConfigurationType
from dojo.pro.prioritization.models import CriticalitySLAMapping, RiskSLAConfiguration
from dojo.pro.prioritization.sla import RISK_FIELDS

# Severity rows of OSS's SLA configuration and Risk rows of Pro's, in Pro's order: (label, days field, enforce field).
SEVERITY_ROWS = (
    (_("Critical"), "critical", "enforce_critical"),
    (_("High"), "high", "enforce_high"),
    (_("Medium"), "medium", "enforce_medium"),
    (_("Low"), "low", "enforce_low"),
)
RISK_ROWS = tuple((RiskBand(band).label, f"{prefix}_risk", f"enforce_{prefix}_risk")
                  for band, prefix in RISK_SLA_FIELD.items())


class RiskSLAConfigurationForm(forms.ModelForm):
    configuration_type = forms.ChoiceField(choices=SLAConfigurationType.choices, widget=forms.RadioSelect,
                                           label=_("Service Level Configuration Type"),
                                           help_text=RiskSLAConfiguration._meta.get_field("configuration_type").help_text)

    class Meta:
        model = RiskSLAConfiguration
        fields = RISK_FIELDS


class RiskSLASettingsForm(forms.Form):
    enabled = forms.BooleanField(required=False, label=_("Risk-Based SLAs"))


class CriticalitySLAMappingForm(forms.ModelForm):
    sla_configuration = forms.ModelChoiceField(queryset=SLA_Configuration.objects.order_by("name"),
                                               label=_("Service Level Agreement"), empty_label=None,
                                               help_text=CriticalitySLAMapping._meta.get_field("sla_configuration").help_text)

    class Meta:
        model = CriticalitySLAMapping
        fields = ("business_criticality", "sla_configuration", "enabled")
