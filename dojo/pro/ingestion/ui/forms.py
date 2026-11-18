from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.pro.ingestion.constants import (
    MAX_STALE_AFTER_MISSED_RUNS,
    MAX_VOLUME_DROP_PERCENT,
    MIN_STALE_AFTER_MISSED_RUNS,
    MIN_VOLUME_DROP_PERCENT,
    REASON_MAX_LENGTH,
    SourceKind,
)
from dojo.pro.ingestion.models import IngestionSource


class AcknowledgeForm(forms.Form):

    """Pro's Acknowledge Anomaly dialog: the reason is required."""

    reason = forms.CharField(label=_("Reason"), max_length=REASON_MAX_LENGTH, widget=forms.Textarea(attrs={
        "rows": 4, "class": "dd-input w-full"}), error_messages={"required": _("Enter a reason.")},
        help_text=_("Why the anomaly is expected or how it is being handled."))


class ThresholdsForm(forms.ModelForm):

    """
    Pro's Thresholds dialog. Volume Drop Below and Alert on Zero Results apply to connectors and API import streams
    only, so a scheduled rule's form has Stale After Missed Runs and Snooze Until.
    """

    HELP = {
        "volume_drop_percent": _("A run that submits fewer findings than this share of the 30-day median opens a volume "
                                 "drop anomaly. A run that submits none is a zero result instead."),
        "snooze_until": _("The source opens no new anomaly through this date. Anomalies already open stay open, and a "
                          "later run still resolves them."),
    }

    class Meta:
        model = IngestionSource
        fields = ("volume_drop_percent", "stale_after_missed_runs", "snooze_until", "alert_on_zero_results")
        widgets = {"snooze_until": forms.DateInput(attrs={"type": "date", "class": "dd-input w-full"})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        kind = self.instance.kind
        if kind == SourceKind.SCHEDULED_RULE:
            del self.fields["volume_drop_percent"]
            del self.fields["alert_on_zero_results"]
        for name, text in self.HELP.items():
            if name in self.fields:
                self.fields[name].help_text = text
        self.fields["stale_after_missed_runs"].help_text = (
            _("How many runs the stream may miss before it is stale: each of its usual intervals with no successful "
              "import is a missed run. A gap the stream has had before in the last 30 days never counts as stale.")
            if kind == SourceKind.API_IMPORT else
            _("How many scheduled runs in a row the source may miss before it is stale."))
        if "alert_on_zero_results" in self.fields:
            self.fields["alert_on_zero_results"].help_text = (
                _("Open an anomaly when an import returns no findings against a baseline above zero.")
                if kind == SourceKind.API_IMPORT else
                _("Open an anomaly when syncs return no findings against a baseline above zero. The zero results chip "
                  "on the connector still shows either way."))
        bounds = {"volume_drop_percent": (MIN_VOLUME_DROP_PERCENT, MAX_VOLUME_DROP_PERCENT),
                  "stale_after_missed_runs": (MIN_STALE_AFTER_MISSED_RUNS, MAX_STALE_AFTER_MISSED_RUNS)}
        for name, (low, high) in bounds.items():
            if name in self.fields:
                self.fields[name].widget.attrs.update({"class": "dd-input w-full", "min": low, "max": high})


class SettingsForm(forms.Form):
    enabled = forms.BooleanField(label=_("Check Ingestion Health"), required=False, help_text=_(
        "When off, nothing is checked, no anomaly is raised and API imports are not recorded. Existing sources and "
        "anomalies are kept and come back when it is turned on again."))
