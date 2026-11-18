from django import forms
from django.conf import settings
from django.utils.translation import gettext_lazy as _

from dojo.pro.governance import mail, services
from dojo.pro.governance.constants import EMAIL_SETTINGS_FIELDS, LOGIN_SETTINGS_FIELDS
from dojo.pro.governance.models import EmailSettings, LoginSettings
from dojo.system_settings.models import System_Settings


class PasswordPolicyForm(forms.ModelForm):

    """The password policy upstream's validators enforce (fields of System_Settings)."""

    class Meta:
        model = System_Settings
        fields = (
            "minimum_password_length",
            "maximum_password_length",
            "number_character_required",
            "special_character_required",
            "lowercase_character_required",
            "uppercase_character_required",
            "non_common_password_required",
        )
        widgets = {
            "minimum_password_length": forms.NumberInput(attrs={"class": "dd-input", "min": 9, "max": 48}),
            "maximum_password_length": forms.NumberInput(attrs={"class": "dd-input", "min": 9, "max": 48}),
            "number_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "special_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "lowercase_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "uppercase_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "non_common_password_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
        }

    LENGTH_FIELDS = ("minimum_password_length", "maximum_password_length")

    def length_fields(self):
        return [self[name] for name in self.LENGTH_FIELDS]

    def rule_fields(self):
        return [self[name] for name in self.Meta.fields if name not in self.LENGTH_FIELDS]

    def clean(self):
        cleaned = super().clean()
        minimum, maximum = cleaned.get("minimum_password_length"), cleaned.get("maximum_password_length")
        if minimum is not None and maximum is not None and minimum > maximum:
            self.add_error("maximum_password_length", _("The maximum length must be at least the minimum length."))
        return cleaned


class LoginSettingsForm(forms.ModelForm):

    """
    Pro's Login Settings card. The view binds it to an unsaved instance built from the settings in force (no extra
    query) and saves through services.update_login_settings, which repeats the lock-out checks.
    """

    class Meta:
        model = LoginSettings
        fields = LOGIN_SETTINGS_FIELDS
        widgets = {
            "session_age": forms.Select(attrs={"class": "dd-select"}),
            **{name: forms.CheckboxInput(attrs={"class": "dd-checkbox"}) for name in LOGIN_SETTINGS_FIELDS[1:]},
        }

    def __init__(self, *args, **kwargs):
        if "instance" not in kwargs:
            kwargs["instance"] = LoginSettings(pk=1, **services.effective_login_settings().values())
        super().__init__(*args, **kwargs)
        self.unavailable = {}
        if not services.enabled_sign_in_providers():
            reason = _("Applies to single sign-on, and no sign-in provider is enabled on this instance.")
            for name in ("create_user", "sso_login_auto_redirect"):
                self.unavailable[name] = reason
        if not settings.FORGOT_PASSWORD:
            self.unavailable["forgot_password"] = _("Set DD_FORGOT_PASSWORD=True and restart to offer password reset.")
        for name, reason in self.unavailable.items():
            self.fields[name].disabled = True
            self.fields[name].help_text = reason
        age = self.fields["session_age"]
        listed = [(value, label) for value, label in age.choices if value]
        age.choices = listed
        if self.instance.session_age not in {value for value, _label in listed}:
            # DD_SESSION_COOKIE_AGE is not one of Pro's choices: show it, and make the admin pick a listed value
            current = services.humanize_seconds(self.instance.session_age)
            age.choices = [("", _("%(current)s (from DD_SESSION_COOKIE_AGE): choose a value") % {"current": current}),
                           *listed]
            self.initial["session_age"] = ""

    def validate_unique(self):
        """The instance is a stand-in for the singleton (pk=1); the service saves the row, so skip the pk check."""

    def clean(self):
        cleaned = super().clean()
        if all(name in cleaned for name in LOGIN_SETTINGS_FIELDS):
            for name, message in services.login_settings_errors(cleaned).items():
                self.add_error(name, message)
        return cleaned


class EmailSettingsForm(forms.ModelForm):

    """
    Pro's Email Settings card. The password is write-only: the field is always rendered empty; blank keeps the saved
    one, a value replaces it, and ``clear_password`` removes it. The view saves through mail.update_email_settings.
    """

    password = forms.CharField(
        label=_("Password"), required=False, strip=False,
        widget=forms.PasswordInput(render_value=False, attrs={"class": "dd-input", "autocomplete": "new-password"}),
        help_text=_("The password of the user to connect to the SMTP server."))
    clear_password = forms.BooleanField(
        label=_("Clear the saved password"), required=False,
        widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))

    class Meta:
        model = EmailSettings
        fields = EMAIL_SETTINGS_FIELDS
        widgets = {
            "host": forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off", "spellcheck": "false"}),
            "username": forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off", "spellcheck": "false"}),
            "port": forms.NumberInput(attrs={"class": "dd-input", "min": 1, "max": 65535}),
            "use_tls": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "use_ssl": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
        }

    def __init__(self, *args, saved=None, **kwargs):
        if "instance" not in kwargs:
            values = {name: saved[name] for name in EMAIL_SETTINGS_FIELDS} if saved else {}
            kwargs["instance"] = EmailSettings(pk=1 if saved else None, **values)
        super().__init__(*args, **kwargs)
        self.password_set = bool(saved and saved["password"])
        if self.password_set:
            self.fields["password"].help_text = _("A password is saved. Leave blank to keep it.")

    def validate_unique(self):
        """The instance is a stand-in for the singleton (pk=1); the service saves the row, so skip the pk check."""

    def clean_host(self):
        host = self.cleaned_data["host"].strip()
        # One colon is a host:port pair; an IPv6 address has several
        if not host or any(c.isspace() for c in host) or "/" in host or "@" in host or host.count(":") == 1:
            raise forms.ValidationError(_("Enter the SMTP server's host name or IP address only, without a scheme, "
                                          "port, or path."))
        return host

    def clean(self):
        cleaned = super().clean()
        for name, message in mail.email_settings_errors(cleaned).items():
            self.add_error(name, message)
        if cleaned.get("password") and cleaned.get("clear_password"):
            self.add_error("clear_password", _("Enter a new password or clear the saved one, not both."))
        return cleaned
