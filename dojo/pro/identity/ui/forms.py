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
# SAML 2.0 (P4 4.6): Pro's SAML Settings card, in its order
# ---------------------------------------------------------------------------

def _checkbox(label, help_text):
    return forms.BooleanField(required=False, label=label, help_text=help_text,
                              widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))


class SamlSettingsForm(forms.Form):

    """The SAML page. Metadata entered here is parsed before it is accepted; the remote URL is fetched by Celery."""

    entity_id = forms.CharField(
        label=_("Entity ID"), max_length=1024,
        help_text=_("This service provider's entity ID, as registered with the identity provider (usually the SP "
                    "Metadata URL)."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off"}))
    button_text = forms.CharField(
        label=_("Login Button Text"), max_length=100, required=False,
        help_text=_("The text of the sign-in button on the login page."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off", "placeholder": "Login with SAML"}))
    name_id_format = forms.ChoiceField(
        label=_("Name ID Format"), required=False,
        help_text=_("The NameID format requested from the identity provider. A returning user is found by the "
                    "NameID, so a transient one is refused at sign-in."),
        widget=forms.Select(attrs={"class": "dd-select"}))
    required_attributes = forms.CharField(
        label=_("Required Attributes"), max_length=1024, required=False,
        help_text=_("Comma-separated attribute names. A sign-in whose assertion lacks one is refused."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off"}))
    use_local_metadata = _checkbox(_("Use Local SAML Metadata"),
                                   _("Paste or upload the identity provider's metadata instead of fetching it."))
    metadata_url = forms.CharField(
        label=_("Remote SAML Metadata"), max_length=1024, required=False,
        help_text=_("The https:// URL of the identity provider's metadata. It is fetched in the background on save "
                    "and daily, never during a sign-in."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off",
                                      "placeholder": "https://idp.example.com/metadata.xml"}))
    metadata_xml = forms.CharField(
        label=_("Local SAML Metadata"), required=False, strip=True,
        help_text=_("The identity provider's metadata XML. Leave empty to keep the saved document."),
        widget=forms.Textarea(attrs={"class": "dd-input font-mono", "rows": 6, "spellcheck": "false"}))
    metadata_file = forms.FileField(
        label=_("Upload Metadata File"), required=False,
        widget=forms.ClearableFileInput(attrs={"class": "dd-input", "accept": ".xml,application/xml,text/xml"}))
    create_unknown_user = _checkbox(_("Create Unknown User"),
                                    _("Create an account, with no role or permission, for a user with no matching "
                                      "account."))
    use_mapped_username = _checkbox(_("Use Mapped Username"),
                                    _("Name a created account after the mapped Username attribute instead of the "
                                      "NameID. A username never links an existing account."))
    allow_unknown_attributes = _checkbox(_("Allow Unknown Attributes"),
                                         _("Keep attributes the SAML library does not recognise, so they can be "
                                           "mapped."))
    responses_signed = _checkbox(_("Sign Responses"),
                                 _("Also require the whole Response to be signed. The assertion must be signed "
                                   "either way."))
    force_authentication = _checkbox(_("Force Authentication"),
                                     _("Ask the identity provider to authenticate the user again at every sign-in."))
    enabled = _checkbox(_("Enable SAML"), _("Show the SAML button on the login page and accept SAML sign-ins."))

    def __init__(self, row, *args, **kwargs):
        from dojo.pro.identity.sso import saml  # noqa: PLC0415 -- lazy import

        saved = saml.values(row) if row else {}
        initial = {**saml.BOOLEAN_DEFAULTS, "button_text": saml.DEFAULT_BUTTON_TEXT,
                   **{name: saved[name] for name in self.base_fields if name in saved},
                   "enabled": bool(row and row["enabled"])}
        kwargs.setdefault("initial", initial)
        super().__init__(*args, **kwargs)
        self.row = row
        self.saved = saved
        self.fields["name_id_format"].choices = [("", _("Select a Format")), *saml.NAME_ID_FORMATS]

    def clean_metadata_url(self):
        from dojo.pro.identity.sso import saml_metadata  # noqa: PLC0415 -- lazy import

        value = (self.cleaned_data.get("metadata_url") or "").strip()
        if value:
            try:
                saml_metadata.check_url(value)
            except saml_metadata.FetchError as error:
                raise forms.ValidationError(str(error)) from error
        return value

    def clean_required_attributes(self):
        value = self.cleaned_data.get("required_attributes") or ""
        return ",".join(item.strip() for item in value.split(",") if item.strip())

    def clean(self):
        from dojo.pro.identity.sso import saml_metadata  # noqa: PLC0415 -- lazy import

        cleaned = super().clean()
        cleaned["metadata"] = None
        upload = cleaned.get("metadata_file")
        text = cleaned.get("metadata_xml") or ""
        if upload:
            if upload.size > saml_metadata.MAX_METADATA_BYTES:
                self.add_error("metadata_file", _("The file is larger than %(size)s KiB.")
                               % {"size": saml_metadata.MAX_METADATA_BYTES // 1024})
                return cleaned
            try:
                text = upload.read().decode("utf-8")
            except UnicodeDecodeError:
                self.add_error("metadata_file", _("The file is not UTF-8 text."))
                return cleaned
        if cleaned.get("use_local_metadata"):
            if text:
                try:
                    cleaned["metadata"] = (text, saml_metadata.parse(text))
                except saml_metadata.MetadataError as error:
                    self.add_error("metadata_file" if upload else "metadata_xml", str(error))
            elif not (self.saved.get("use_local_metadata") and (self.saved.get("idp") or {}).get("entity_id")):
                self.add_error("metadata_xml", _("Paste or upload the identity provider's metadata."))
        elif not cleaned.get("metadata_url"):
            self.add_error("metadata_url", _("Enter the URL of the identity provider's metadata, or use local "
                                             "metadata."))
        cleaned["button_text"] = (cleaned.get("button_text") or "").strip() or "Login with SAML"
        return cleaned

    def values(self):
        names = ("entity_id", "button_text", "name_id_format", "required_attributes", "use_local_metadata",
                 "metadata_url", "create_unknown_user", "use_mapped_username", "allow_unknown_attributes",
                 "responses_signed", "force_authentication")
        data = {name: self.cleaned_data.get(name) for name in names}
        data["entity_id"] = (data["entity_id"] or "").strip()
        if data["use_local_metadata"]:
            data["metadata_url"] = ""
        return data


class SamlAttributeMappingForm(ClaimMappingForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["claim"].label = _("SAML Attribute")


class BaseSamlAttributeMappingFormSet(BaseClaimMappingFormSet):
    def clean(self):
        super().clean()
        if not any(self.errors) and not self.mappings():
            raise forms.ValidationError(_("At least one mapping is required."))


SamlAttributeMappingFormSet = forms.formset_factory(SamlAttributeMappingForm, formset=BaseSamlAttributeMappingFormSet,
                                                    extra=0, can_delete=True, max_num=20, validate_max=True)


class SamlKeyPairForm(forms.Form):

    """Upload an SP key pair (PEM). Write-only: neither field is ever rendered with a value."""

    private_key = forms.CharField(
        label=_("Private Key (PEM)"), max_length=16384, strip=True,
        widget=forms.Textarea(attrs={"class": "dd-input font-mono", "rows": 4, "autocomplete": "off",
                                     "spellcheck": "false"}))
    certificate = forms.CharField(
        label=_("Certificate (PEM)"), max_length=16384, strip=True,
        widget=forms.Textarea(attrs={"class": "dd-input font-mono", "rows": 4, "spellcheck": "false"}))

    def clean(self):
        from dojo.pro.identity.sso import saml  # noqa: PLC0415 -- lazy import

        cleaned = super().clean()
        if self.errors:
            return cleaned
        try:
            cleaned["private_key"], cleaned["certificate"] = saml.check_key_pair(cleaned["private_key"],
                                                                                 cleaned["certificate"])
        except saml.KeyPairError as error:
            raise forms.ValidationError(str(error)) from error
        return cleaned


# ---------------------------------------------------------------------------
# LDAP (P4 4.6, BETA): Pro's LDAP Settings card, in its order
# ---------------------------------------------------------------------------

class LdapSettingsForm(forms.Form):

    """
    The LDAP page. The bind password is write-only (never rendered) and required again when the server URI or bind
    DN changes; the transport rule is checked here, as at every connection.
    """

    server_uri = forms.CharField(
        label=_("Server URI"), max_length=1024,
        help_text=_("One server, such as ldaps://ldap.example.com:636. Use ldaps://, or ldap:// with StartTLS."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off",
                                      "placeholder": "ldaps://ldap.example.com:636"}))
    bind_dn = forms.CharField(
        label=_("Bind DN"), max_length=1024,
        help_text=_("The service account that searches for users, such as cn=defectdojo,ou=services,dc=example,dc=com."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off"}))
    bind_password = forms.CharField(
        label=_("Bind Password"), required=False, max_length=1024, strip=False,
        help_text=_("Stored encrypted and never shown again. Leave blank to keep the saved password."),
        widget=forms.PasswordInput(render_value=False, attrs={"class": "dd-input", "autocomplete": "new-password"}))
    user_search_base = forms.CharField(
        label=_("User Search Base"), max_length=1024,
        help_text=_("Where users are searched, such as ou=people,dc=example,dc=com."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off"}))
    user_search_filter = forms.CharField(
        label=_("User Search Filter"), max_length=1024,
        help_text=_("Must contain %(user)s, which is replaced by the escaped username: (uid=%(user)s) or "
                    "(sAMAccountName=%(user)s). Exactly one entry must match."),
        widget=forms.TextInput(attrs={"class": "dd-input font-mono", "autocomplete": "off",
                                      "placeholder": "(uid=%(user)s)"}))
    id_attribute = forms.ChoiceField(
        label=_("Entry Identifier"),
        help_text=_("How a returning user's directory entry is recognised. entryUUID and objectGUID survive renames; "
                    "the DN does not."),
        widget=forms.Select(attrs={"class": "dd-select"}))
    start_tls = _checkbox(_("Use StartTLS"), _("Upgrade an ldap:// connection to TLS before binding. The server's "
                                               "certificate is always verified."))
    allow_plain_ldap = _checkbox(_("Allow Plain LDAP"),
                                 _("Send the bind password and users' passwords unencrypted over ldap:// without "
                                   "StartTLS. Allowed only for a server whose addresses are all private."))
    always_update_user = _checkbox(_("Always Update User"),
                                   _("Refresh the mapped first name, last name and email at every sign-in."))
    create_unknown_user = _checkbox(_("Create Unknown User"),
                                    _("Create an account, with no role or permission, for a directory user with no "
                                      "matching account. A username never links an existing account."))
    enabled = _checkbox(_("Enable LDAP"), _("Accept directory usernames and passwords on the login page's form."))

    def __init__(self, row, *args, **kwargs):
        from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import

        saved = ldap_auth.values(row) if row else {}
        initial = {**ldap_auth.BOOLEAN_DEFAULTS, "id_attribute": "entryUUID",
                   "user_search_filter": ldap_auth.DEFAULT_FILTER,
                   **{name: saved[name] for name in self.base_fields if name in saved},
                   "enabled": bool(row and row["enabled"])}
        kwargs.setdefault("initial", initial)
        super().__init__(*args, **kwargs)
        self.row = row
        self.saved = saved
        self.fields["id_attribute"].choices = ldap_auth.ID_ATTRIBUTES

    def clean_server_uri(self):
        from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import

        try:
            return ldap_auth.normalized_uri(self.cleaned_data.get("server_uri"))
        except ldap_auth.ConfigError as error:
            raise forms.ValidationError(str(error)) from error

    def clean_user_search_filter(self):
        from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import

        try:
            return ldap_auth.clean_filter(self.cleaned_data.get("user_search_filter"))
        except ldap_auth.ConfigError as error:
            raise forms.ValidationError(str(error)) from error

    def clean(self):
        from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import

        cleaned = super().clean()
        for name in ("bind_dn", "user_search_base"):
            cleaned[name] = (cleaned.get(name) or "").strip()
        if "server_uri" not in self.errors:
            try:
                ldap_auth.connection_plan(cleaned)
            except ldap_auth.ConfigError as error:
                self.add_error("server_uri", str(error))
        if self.errors:
            return cleaned
        if not cleaned.get("bind_password"):
            if not (self.row and self.row.get("secret")):
                self.add_error("bind_password", _("Enter the bind password."))
            elif self.row.get("secret_binding") != ldap_auth.secret_binding(cleaned):
                self.add_error("bind_password", _("Enter the bind password again: the server URI or bind DN changed."))
        return cleaned

    def values(self):
        names = ("server_uri", "bind_dn", "user_search_base", "user_search_filter", "id_attribute", "start_tls",
                 "allow_plain_ldap", "always_update_user", "create_unknown_user")
        return {name: self.cleaned_data.get(name) for name in names}


class LdapAttributeMappingForm(ClaimMappingForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["claim"].label = _("LDAP Attribute")

    def clean_claim(self):
        from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import

        try:
            return ldap_auth.clean_attribute_name(self.cleaned_data.get("claim"))
        except ldap_auth.ConfigError as error:
            raise forms.ValidationError(str(error)) from error


LdapAttributeMappingFormSet = forms.formset_factory(LdapAttributeMappingForm, formset=BaseSamlAttributeMappingFormSet,
                                                    extra=0, can_delete=True, max_num=20, validate_max=True)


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


# ---------------------------------------------------------------------------
# SCIM provisioning (P4 4.6, BETA)
# ---------------------------------------------------------------------------

class ScimSettingsForm(forms.Form):
    enabled = forms.BooleanField(
        required=False, label=_("Enable SCIM Provisioning"),
        help_text=_("When off, every SCIM URL answers 404."),
        widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))


class ScimTokenForm(forms.Form):
    name = forms.CharField(
        label=_("Token Name"), max_length=100,
        help_text=_("What uses the token, e.g. the identity provider's provisioning app."),
        widget=forms.TextInput(attrs={"class": "dd-input", "autocomplete": "off"}))
    provider = forms.ChoiceField(
        label=_("Identity Provider"),
        help_text=_("The token creates and manages only this provider's users: accounts SCIM provisioned for it, or "
                    "local accounts it links by email."),
        widget=forms.Select(attrs={"class": "dd-input"}))

    def __init__(self, *args, choices=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["provider"].choices = [("", _("Select a provider")), *choices]

    def clean_name(self):
        name = self.cleaned_data["name"].strip()
        if not name:
            raise forms.ValidationError(_("Enter a token name."))
        return name
