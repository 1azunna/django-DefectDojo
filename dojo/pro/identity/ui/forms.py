import re
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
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


# ---------------------------------------------------------------------------
# SSO provider settings (OIDC and the OAuth 2.0 providers; labels and fields come from providers.SPECS)
# ---------------------------------------------------------------------------

_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
SECRET_HELP = _("Leave blank to keep the saved secret.")


def _egress_error(url):
    from dojo.pro.connectors.egress import EgressConfigError  # noqa: PLC0415 -- lazy import
    from dojo.pro.identity.sso import http  # noqa: PLC0415 -- lazy import
    from dojo.utils_ssrf import SSRFError  # noqa: PLC0415 -- lazy import

    try:
        http.check_url(url)
    except (SSRFError, EgressConfigError) as error:
        return str(error)
    return None


def clean_https_url(value):
    """An https URL with a host and no credentials, query or fragment, whose host passes the SSO egress policy."""
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 -- raises ValueError for a bad port
    except ValueError as error:
        raise forms.ValidationError(_("Enter a valid URL.")) from error
    if parts.scheme != "https" or not parts.hostname:
        raise forms.ValidationError(_("Enter an https:// URL: the client secret and tokens are sent to it."))
    if "@" in parts.netloc or parts.query or parts.fragment or "\\" in value:
        raise forms.ValidationError(_("Enter the URL without credentials, a query string or a fragment."))
    if error := _egress_error(value):
        raise forms.ValidationError(error)
    return value.rstrip("/")


class ProviderSettingsForm(forms.Form):

    """One provider's settings page. The client secret is write-only, and required again when a bound field changes."""

    key = forms.CharField(max_length=255, widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off"}))
    secret = forms.CharField(required=False, max_length=4096, strip=True, help_text=SECRET_HELP,
                             widget=forms.PasswordInput(render_value=False,
                                                        attrs={"class": "dd-input", "autocomplete": "new-password"}))
    enabled = forms.BooleanField(required=False, widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))

    def __init__(self, spec, row, *args, **kwargs):
        from dojo.pro.identity import providers  # noqa: PLC0415 -- lazy import

        self.spec, self.row = spec, row
        saved = providers.row_values(row) if row is not None else {}
        kwargs.setdefault("initial", {**{f.name: f.initial for f in spec.form_fields}, **saved,
                                      "enabled": bool(row and row["enabled"])})
        super().__init__(*args, **kwargs)
        self.saved = saved
        self.stored_secret = bool(row and row["secret"])
        self.fields["key"].label = spec.key_label
        self.fields["secret"].label = spec.secret_label
        self.fields["enabled"].label = spec.enable_label
        for field_spec in spec.form_fields:
            self.fields[field_spec.name] = self._field(field_spec)
        # Pro's order: the client ID, the secret, the provider's fields, then Enable
        self.order_fields(["key", "secret", *(f.name for f in spec.form_fields), "enabled"])

    @staticmethod
    def _field(field_spec):
        attrs = {"class": "dd-input", "autocomplete": "off"}
        if field_spec.placeholder:
            attrs["placeholder"] = field_spec.placeholder
        widget = forms.Textarea(attrs={**attrs, "rows": 4}) if field_spec.kind == "textarea" else forms.TextInput(attrs)
        return forms.CharField(label=field_spec.label, required=field_spec.required, help_text=field_spec.help,
                               max_length=4096 if field_spec.kind == "textarea" else 1024, widget=widget)

    def clean(self):
        from dojo.pro.identity import providers  # noqa: PLC0415 -- lazy import

        cleaned = super().clean()
        for field_spec in self.spec.form_fields:
            value = (cleaned.get(field_spec.name) or "").strip()
            if not value or field_spec.name in self.errors:
                cleaned[field_spec.name] = value
                continue
            try:
                cleaned[field_spec.name] = self._clean_value(field_spec, value)
            except forms.ValidationError as error:
                self.add_error(field_spec.name, error)
        self.clean_provider(cleaned)
        if self.errors:
            return cleaned
        values = {"key": cleaned.get("key", ""), **{f.name: cleaned.get(f.name, "") for f in self.spec.form_fields}}
        if not cleaned.get("secret"):
            if not self.stored_secret:
                self.add_error("secret", _("Enter the client secret."))
            elif self.row["secret_binding"] != providers.secret_binding(self.spec, values):
                changed = [str(self.fields[name].label) for name in ("key", *self.spec.secret_bound)
                           if (self.saved.get(name) or "") != (values.get(name) or "")]
                self.add_error("secret", _("Enter the secret again: %(fields)s changed.")
                               % {"fields": ", ".join(changed) or _("the bound settings")})
        return cleaned

    def _clean_value(self, field_spec, value):
        if field_spec.kind == "url":
            return clean_https_url(value)
        if field_spec.kind == "host":
            host = value.lower().rstrip(".")
            if not _HOST.match(host):
                raise forms.ValidationError(_("Enter a host name, such as your-tenant.auth0.com."))
            if error := _egress_error(f"https://{host}/"):
                raise forms.ValidationError(error)
            return host
        if field_spec.kind == "list":
            if any(ch.isspace() for ch in value):
                raise forms.ValidationError(_("Separate the entries with commas, without spaces."))
            return ",".join(item for item in value.split(",") if item)
        if field_spec.kind == "textarea" and field_spec.setting == "PUBLIC_KEY":
            return self._clean_public_key(value)
        return value

    @staticmethod
    def _clean_public_key(value):
        body = "".join(line.strip() for line in value.splitlines() if line.strip() and "-----" not in line)
        try:
            serialization.load_pem_public_key(f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----".encode())
        except (ValueError, TypeError) as error:
            raise forms.ValidationError(_("Enter the realm's public key (base64, without the BEGIN/END lines).")) \
                from error
        return body

    def clean_provider(self, cleaned):
        """Provider-specific rules (Google: at least one whitelist entry)."""
        if self.spec.key == "google" and not (cleaned.get("whitelisted_domains") or cleaned.get("whitelisted_emails")):
            self.add_error("whitelisted_domains", _("Enter at least one whitelisted domain or email address."))

    def values(self):
        return {"key": self.cleaned_data["key"], **{f.name: self.cleaned_data.get(f.name, "")
                                                    for f in self.spec.form_fields}}


class ClaimMappingForm(forms.Form):
    claim = forms.CharField(max_length=255, label=_("OIDC Claim"),
                            widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off"}))
    field = forms.ChoiceField(label=_("DefectDojo Field"), widget=forms.Select(attrs={"class": "dd-select"}))

    def __init__(self, *args, **kwargs):
        from dojo.pro.identity.providers import CLAIM_FIELDS  # noqa: PLC0415 -- lazy import

        super().__init__(*args, **kwargs)
        self.fields["field"].choices = CLAIM_FIELDS


class BaseClaimMappingFormSet(forms.BaseFormSet):
    def clean(self):
        if any(self.errors):
            return
        fields = [form.cleaned_data["field"] for form in self.forms
                  if form.cleaned_data and not form.cleaned_data.get("DELETE")]
        if len(fields) != len(set(fields)):
            raise forms.ValidationError(_("A DefectDojo field may be fed by one claim only."))

    def mappings(self):
        return [{"claim": form.cleaned_data["claim"].strip(), "field": form.cleaned_data["field"]}
                for form in self.forms if form.cleaned_data and not form.cleaned_data.get("DELETE")]


ClaimMappingFormSet = forms.formset_factory(ClaimMappingForm, formset=BaseClaimMappingFormSet, extra=0, can_delete=True,
                                            max_num=20, validate_max=True)


# ---------------------------------------------------------------------------
# Service users (P4 4.1)
# ---------------------------------------------------------------------------

class ServiceUserForm(forms.Form):

    """New Service User (with Username) and Edit (without: a username never changes). Rules live in service_users."""

    label = forms.CharField(
        label=_("Service User Label"), max_length=150,
        help_text=_("The name shown for this service user, e.g. the pipeline or scanner that uses it."),
        widget=forms.TextInput(attrs={"class": "dd-input w-full", "data-pro-su-label": True}))
    username = forms.CharField(
        label=_("Username"), max_length=150,
        help_text=_("Starts with svc-, in lowercase letters, digits, dots, dashes and underscores. It cannot be "
                    "changed later."),
        widget=forms.TextInput(attrs={"class": "dd-input w-full font-mono", "data-pro-su-username": True,
                                      "autocomplete": "off", "spellcheck": "false"}))
    description = forms.CharField(
        label=_("Description"), required=False,
        widget=forms.Textarea(attrs={"class": "dd-input w-full", "rows": 3}))
    expires_in_days = forms.TypedChoiceField(
        label=_("Token Expires"), required=False, coerce=int, empty_value=None,
        help_text=_("Counted from when the token is issued. A token past its expiry is refused until it is "
                    "regenerated."),
        widget=forms.Select(attrs={"class": "dd-select"}))

    def __init__(self, *args, editing=False, **kwargs):
        from dojo.pro.identity.service_users import EXPIRY_CHOICES  # noqa: PLC0415 -- lazy import, app registry

        super().__init__(*args, **kwargs)
        self.fields["expires_in_days"].choices = [*EXPIRY_CHOICES, ("", _("No Expiration"))]
        if editing:
            del self.fields["username"]
