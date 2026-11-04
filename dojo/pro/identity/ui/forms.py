from django import forms
from django.utils.translation import gettext_lazy as _


class MFASettingsForm(forms.Form):
    global_mfa_required = forms.BooleanField(
        required=False, label=_("Require Multi-Factor Authentication Globally"),
        help_text=_("When on, every user without multi-factor authentication is sent to set it up at their next "
                    "request, and cannot skip it."),
        widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))


class ReauthForm(forms.Form):
    password = forms.CharField(
        label=_("Current Password"), strip=False,
        widget=forms.PasswordInput(attrs={"class": "dd-input", "autocomplete": "current-password"}))


class CodeForm(forms.Form):
    code = forms.CharField(
        label=_("Code"), max_length=32,
        help_text=_("Enter the six-digit code from your authenticator app, or one of your recovery codes."),
        widget=forms.TextInput(attrs={"class": "dd-input form-control", "autocomplete": "one-time-code",
                                      "inputmode": "text", "autofocus": True}))
