from django import forms

from dojo.pro.rules.models import TriageEngineSettings


class TriageEngineSettingsForm(forms.ModelForm):
    class Meta:
        model = TriageEngineSettings
        fields = ("restrict_email_to_users", "webhook_receivers_enabled")
