from django import forms
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

from dojo.pro.remediation.constants import MANUAL_STATUSES, ActionStatus
from dojo.pro.remediation.models import RemediationSettings

MAX_BULK = 500


class StatusForm(forms.Form):
    status = forms.ChoiceField(choices=[(s.value, s.label) for s in ActionStatus if s in MANUAL_STATUSES],
                               label=_("Status"))
    reason = forms.CharField(required=False, max_length=2000, widget=forms.Textarea(attrs={"rows": 3}),
                             label=_("Reason"), help_text=_("Required when the action is blocked."))

    def clean(self):
        data = super().clean()
        if data.get("status") == ActionStatus.BLOCKED and not (data.get("reason") or "").strip():
            self.add_error("reason", _("Say what is blocking the action."))
        return data


class AssignForm(forms.Form):
    assignee = forms.ModelChoiceField(queryset=None, required=False, label=_("Assignee"),
                                      empty_label=_("Unassigned"))

    def __init__(self, *args, users=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["assignee"].queryset = users


class CommentForm(forms.Form):
    body = forms.CharField(max_length=5000, widget=forms.Textarea(attrs={"rows": 3}), label=_("Comment"))


class SuppressForm(forms.Form):
    reason = forms.CharField(required=False, max_length=2000, widget=forms.Textarea(attrs={"rows": 3}),
                             label=_("Reason"))


class TicketForm(forms.Form):
    ticket_url = forms.URLField(required=False, max_length=1000, assume_scheme="https", label=_("Ticket URL"))

    def clean_ticket_url(self):
        url = self.cleaned_data.get("ticket_url") or ""
        if url and not url.lower().startswith(("https://", "http://")):
            raise ValidationError(_("Enter an http:// or https:// link."))
        return url


class BulkForm(forms.Form):
    op = forms.ChoiceField(choices=[("status", "status"), ("assign", "assign"), ("suppress", "suppress"),
                                    ("unsuppress", "unsuppress")])
    ids = forms.CharField()

    def clean_ids(self):
        raw = self.cleaned_data["ids"]
        try:
            ids = sorted({int(v) for v in raw.replace(" ", "").split(",") if v})
        except ValueError as exc:
            raise ValidationError(_("Invalid selection.")) from exc
        if not ids:
            raise ValidationError(_("Select at least one action."))
        if len(ids) > MAX_BULK:
            raise ValidationError(_("Select at most %(n)s actions at a time.") % {"n": MAX_BULK})
        return ids


class MergeForm(forms.Form):
    ids = forms.CharField()

    def clean_ids(self):
        raw = self.cleaned_data["ids"]
        try:
            ids = sorted({int(v) for v in raw.replace(" ", "").split(",") if v})
        except ValueError as exc:
            raise ValidationError(_("Invalid selection.")) from exc
        if not ids:
            raise ValidationError(_("Select at least one action."))
        return ids


class RemediationSettingsForm(forms.ModelForm):
    alert_days = forms.CharField(
        required=False, label=_("Alert Days Before Due Date"),
        help_text=_("Overdue actions are always escalated once."),
        widget=forms.TextInput(attrs={"placeholder": _("Add a number of days")}))

    class Meta:
        model = RemediationSettings
        fields = ("at_risk_days", "due_soon_days", "alerts_enabled", "alert_days")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.is_bound:
            self.initial["alert_days"] = ", ".join(str(d) for d in (self.instance.alert_days or []))

    def clean_alert_days(self):
        raw = self.cleaned_data.get("alert_days") or ""
        days = set()
        for chunk in raw.replace(";", ",").split(","):
            part = chunk.strip()
            if not part:
                continue
            if not part.isdigit() or not (1 <= int(part) <= 365):
                raise ValidationError(_("Use whole numbers of days between 1 and 365."))
            days.add(int(part))
        return sorted(days, reverse=True)
