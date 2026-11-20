"""
The sign-in provider registry: every provider Pro offers, and this instance's state of each.

``SPECS`` describes each provider: the Pro gallery entry, its settings route and form fields, the social-core
backend behind it, the button text and the fields its client secret is bound to. ``provider_catalog()`` adds this
instance's state:

- OIDC and the seven OAuth 2.0 providers (``spec.page``) are configured on their Pro settings page, stored in
  ``IdentityProviderConfig``: ``configured`` = a row with every required field and a secret bound to the current
  values; ``enabled`` = configured and its Enable box ticked.
- SAML (P4 4.6) has its own page and the same row (sso/saml.py): ``configured`` = an entity ID, at least one
  attribute mapping and parsed IdP metadata; ``installed`` = pysaml2, djangosaml2, xmlschema and xmlsec1 present;
  ``enabled`` = both and its Enable box ticked.
- LDAP (P4 4.6, BETA) has its own page and row (sso/ldap_auth.py): ``configured`` = server URI, bind DN with its
  bound password, search base and filter, and at least one attribute mapping; ``installed`` = python-ldap present;
  ``enabled`` = both and its Enable box ticked. It signs users in through the password form (``password_form``), so
  it has no login button and does not count as a way to sign in without password login.
- SCIM provisioning (P4 4.6, BETA) has its own page and row (scim/service.py), hand-built (no library):
  ``configured`` = at least one active SCIM token; ``enabled`` = configured and Enable SCIM Provisioning ticked. It is
  ``kind`` provisioning: never a login button and never a way to sign in.

Rows are read at most once per request or task (``dojo.caching``; ``signals.py`` drops the cache on save/delete).
Nothing here reads a row's secret except ``client_secret()``.
"""
import hashlib
import importlib.util
import json
from dataclasses import dataclass, field

from django.conf import settings
from django.urls import NoReverseMatch, reverse
from django.utils.translation import gettext_lazy as _

from dojo.caching import dojo_settings_cache
from dojo.utils import prepare_for_view

ROWS_CACHE_KEY = "dojo.pro.identity.sso_providers"
OIDC = "oidc"
SAML = "saml"
LDAP = "ldap"
SCIM = "scim"

# The claims OIDC maps by default, and the DefectDojo fields a claim may feed
STANDARD_CLAIMS = (("preferred_username", "username"), ("email", "email"), ("given_name", "first_name"),
                   ("family_name", "last_name"))
CLAIM_FIELDS = (("username", _("Username")), ("first_name", _("First Name")), ("last_name", _("Last Name")),
                ("email", _("Email")))


@dataclass(frozen=True)
class FieldSpec:

    """One non-secret setting of a provider: a form field, stored in ``IdentityProviderConfig.settings[name]``."""

    name: str
    label: str
    setting: str = ""        # the social-core setting it feeds ("" when only Pro reads it)
    kind: str = "text"       # "text" | "url" | "host" | "list" (comma-separated, no spaces) | "textarea" | "regex"
    required: bool = False
    help: str = ""
    initial: str = ""
    placeholder: str = ""
    group: bool = False      # a group-mapping setting: unavailable until RBAC mode exists


@dataclass(frozen=True)
class ProviderSpec:
    key: str
    name: str
    protocol: str
    kind: str                         # "authentication" | "provisioning"
    beta: bool
    icon: str
    docs_slug: str
    settings_route: str               # Pro's route, relative to its UI (the gallery contract)
    query_value: str = ""             # the ?provider= value of an OAuth page
    page: bool = False                # configured on a Pro settings page here (else: by local settings)
    backend_name: str = ""            # social-core backend name: begin /login/<name>/, callback /complete/<name>/
    backend: str = ""                 # the Django authentication backend
    module: str = ""                  # importable module of the library behind it
    package: str = ""                 # its pip distribution name
    settings_names: tuple[str, ...] = ()  # local-settings providers: the Django settings it reads
    fields: tuple[FieldSpec, ...] = ()
    key_label: str = ""
    secret_label: str = ""
    secret_bound: tuple[str, ...] = ()  # the fields (besides the key) the secret is bound to
    enable_label: str = ""
    button_text: str = ""
    button_text_field: str = ""       # a field whose value replaces button_text (Keycloak)
    group_label: str = ""             # the provider's own label for "Enable Group Mapping" ("" = none offered)
    password_form: bool = False       # signs in through the username and password form (no button of its own)

    @property
    def callback_path(self):
        if self.backend_name:
            return f"/complete/{self.backend_name}/"
        return {"saml": "/saml2/acs/", "scim": "/scim/v2/"}.get(self.key, "")

    @property
    def required_fields(self):
        return ("key", *(f.name for f in self.fields if f.required))

    @property
    def form_fields(self):
        """The fields saved by the settings form (group-mapping fields are not, until RBAC mode exists)."""
        return tuple(f for f in self.fields if not f.group)

    def field(self, name):
        return next((f for f in self.fields if f.name == name), None)


def _oauth(key, name, icon, query_value, backend_name, backend_class, key_label, secret_label, fields, bound,
           enable_label, button_text, *, docs_slug=None, **extra):
    return ProviderSpec(
        key=key, name=name, protocol="OAuth 2.0", kind="authentication", beta=False, icon=icon,
        docs_slug=docs_slug or query_value, settings_route=f"settings/oauth?provider={query_value}",
        query_value=query_value, page=True, backend_name=backend_name,
        backend=f"dojo.pro.identity.sso.backends.{backend_class}", module="social_core",
        package="social-auth-app-django", fields=fields, key_label=key_label, secret_label=secret_label,
        secret_bound=bound, enable_label=enable_label, button_text=button_text, **extra)


SPECS = (
    ProviderSpec(
        key="saml", name="SAML", protocol="SAML 2.0", kind="authentication", beta=False, icon="fa-solid fa-id-card",
        docs_slug="saml", settings_route="settings/saml", page=True,
        backend="dojo.pro.identity.sso.saml.ProSamlBackend", module="djangosaml2", package="djangosaml2",
        enable_label=_("Enable SAML"), button_text="Login with SAML", button_text_field="button_text",
        group_label=_("Enable Group Mapping")),
    ProviderSpec(
        key=OIDC, name="OpenID Connect", protocol="OpenID Connect", kind="authentication", beta=False,
        icon="fa-brands fa-openid", docs_slug="oidc", settings_route="settings/oidc", page=True, backend_name="oidc",
        backend="dojo.pro.identity.sso.backends.ProOpenIdConnectAuth", module="social_core",
        package="social-auth-app-django",
        fields=(FieldSpec("oidc_endpoint", _("Endpoint"), "OIDC_ENDPOINT", "url", required=True,
                          help=_("The issuer's base URL, without /.well-known/openid-configuration."),
                          placeholder="https://idp.example.com/realms/main"),),
        key_label=_("Client ID"), secret_label=_("Client Secret"), secret_bound=("oidc_endpoint",),
        enable_label=_("Enable OIDC"), button_text=_("Log In With OIDC"), group_label=_("Enable Group Mapping")),
    _oauth("google", "Google", "fa-brands fa-google", "google", "google-oauth2", "ProGoogleOAuth2",
           _("Google OAuth Key"), _("Google OAuth Secret"),
           (FieldSpec("whitelisted_domains", _("Whitelisted Domains"), "WHITELISTED_DOMAINS", "list",
                      help=_("Comma-separated, no spaces. Users of these domains may sign in.")),
            FieldSpec("whitelisted_emails", _("Whitelisted Email Addresses"), "WHITELISTED_EMAILS", "list",
                      help=_("Comma-separated, no spaces. These addresses may sign in."))),
           (), _("Enable Google OAuth"), _("Login With Google")),
    _oauth("azuread", "Microsoft Entra ID", "fa-brands fa-microsoft", "azure_ad", "azuread-tenant-oauth2",
           "ProAzureADTenantOAuth2", _("Application (Client) ID"), _("Client Secret"),
           (FieldSpec("tenant_id", _("Directory (Tenant) ID"), "TENANT_ID", required=True),
            FieldSpec("resource", _("Application ID URI"), "RESOURCE", "url", initial="https://graph.microsoft.com",
                      help=_("The resource the access token is issued for.")),
            FieldSpec("groups_filter", _("Azure AD Groups Filter"), "", "regex", group=True,
                      help=_("A regular expression: only matching groups are mapped."))),
           ("tenant_id",), _("Enable Azure AD OAuth"), _("Login With Azure AD"),
           group_label=_("Enable Azure AD OAuth Grouping")),
    _oauth("okta", "Okta", "fa-solid fa-circle-dot", "okta", "okta-oauth2", "ProOktaOAuth2", _("Okta OAuth Key"),
           _("Okta OAuth Secret"),
           (FieldSpec("api_url", _("Okta API URL"), "API_URL", "url", required=True,
                      placeholder="https://your-org.okta.com/oauth2"),),
           ("api_url",), _("Enable Okta OAuth"), _("Login With Okta")),
    _oauth("keycloak", "Keycloak", "fa-solid fa-key", "keycloak", "keycloak", "ProKeycloakOAuth2",
           _("KeyCloak OAuth Key"), _("KeyCloak OAuth Secret"),
           (FieldSpec("public_key", _("KeyCloak Public Key"), "PUBLIC_KEY", "textarea", required=True,
                      help=_("The realm's public key (Realm Settings > Keys), without the BEGIN/END lines.")),
            FieldSpec("authorization_url", _("KeyCloak Authorization URL"), "AUTHORIZATION_URL", "url",
                      required=True),
            FieldSpec("access_token_url", _("KeyCloak Access Token URL"), "ACCESS_TOKEN_URL", "url",
                      required=True),
            FieldSpec("login_button_text", _("KeyCloak OAuth Login Button Text"), initial="Login With Keycloak")),
           ("access_token_url",), _("Enable KeyCloak OAuth"), _("Login With Keycloak"),
           button_text_field="login_button_text"),
    _oauth("auth0", "Auth0", "fa-solid fa-shield-halved", "auth_zero", "auth0", "ProAuth0OAuth2",
           _("Auth0 OAuth Key"), _("Auth0 OAuth Secret"),
           (FieldSpec("domain", _("Auth0 Domain"), "DOMAIN", "host", required=True, placeholder="your-tenant.auth0.com"),),
           ("domain",), _("Enable Auth0 OAuth"), _("Login With Auth0"), docs_slug="auth0"),
    _oauth("gitlab", "GitLab", "fa-brands fa-gitlab", "gitlab", "gitlab", "ProGitLabOAuth2", _("GitLab OAuth Key"),
           _("GitLab OAuth Secret"),
           (FieldSpec("api_url", _("GitLab API URL"), "API_URL", "url", required=True, initial="https://gitlab.com"),),
           ("api_url",), _("Enable GitLab OAuth"), _("Login With GitLab")),
    _oauth("github_enterprise", "GitHub Enterprise", "fa-brands fa-github", "github_enterprise", "github-enterprise",
           "ProGithubEnterpriseOAuth2", _("GitHub Enterprise OAuth Key"), _("GitHub Enterprise OAuth Secret"),
           (FieldSpec("url", _("GitHub Enterprise URL"), "URL", "url", required=True,
                      placeholder="https://github.example.com"),
            FieldSpec("api_url", _("GitHub Enterprise API URL"), "API_URL", "url", required=True,
                      placeholder="https://github.example.com/api/v3")),
           ("url", "api_url"), _("Enable GitHub Enterprise OAuth"), _("Login With GitHub")),
    ProviderSpec(
        key=LDAP, name="LDAP", protocol="LDAP", kind="authentication", beta=True, icon="fa-solid fa-sitemap",
        docs_slug="ldap", settings_route="settings/ldap", page=True,
        backend="dojo.pro.identity.sso.ldap_auth.ProLDAPBackend", module="ldap", package="python-ldap",
        enable_label=_("Enable LDAP"), group_label=_("Enable Group Mapping"), password_form=True),
    ProviderSpec(
        key=SCIM, name="SCIM Provisioning", protocol="SCIM 2.0", kind="provisioning", beta=True,
        icon="fa-solid fa-users-gear", docs_slug="scim", settings_route="settings/scim", page=True),
)
SPECS_BY_KEY = {spec.key: spec for spec in SPECS}
PAGE_SPECS = tuple(spec for spec in SPECS if spec.page)
SPECS_BY_BACKEND_NAME = {spec.backend_name: spec for spec in PAGE_SPECS if spec.backend_name}
SPECS_BY_QUERY_VALUE = {spec.query_value: spec for spec in PAGE_SPECS if spec.query_value}


def spec_for(key):
    return SPECS_BY_KEY.get(key)


def secret_binding(spec, values):
    """SHA-256 of the client ID and the fields the secret is bound to: a different value needs the secret again."""
    bound = [spec.key, values.get("key") or "", *[values.get(name) or "" for name in spec.secret_bound]]
    return hashlib.sha256(json.dumps(bound).encode()).hexdigest()


@dojo_settings_cache(key=ROWS_CACHE_KEY)
def saved_rows():
    """``{key: row values}`` of every saved provider row, secret included (encrypted); read once per request."""
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- lazy import, app registry

    return {row["key"]: row for row in IdentityProviderConfig.objects.values(
        "id", "key", "enabled", "settings", "secret", "secret_binding", "claim_mapping", "group_mapping_enabled",
        "group_claim", "group_filter_regex", "remove_stale_groups", "group_type", "updated_at", "updated_by__username")}


@dataclass(frozen=True)
class ProviderState:

    """One provider as this instance has it. Holds no secret."""

    spec: ProviderSpec
    installed: bool
    configured: bool
    enabled: bool
    values: dict = field(default_factory=dict)  # the saved non-secret values (page providers)
    has_secret: bool = False

    def __getattr__(self, name):
        return getattr(self.spec, name)

    @property
    def button_label(self):
        custom = self.values.get(self.spec.button_text_field) if self.spec.button_text_field else ""
        return custom or str(self.spec.button_text)

    @property
    def settings_url(self):
        """This instance's settings page for the provider ("" when it has none yet)."""
        if not self.spec.page:
            return ""
        try:
            if self.spec.key == OIDC:
                return reverse("pro_sso_oidc_settings")
            if self.spec.key == SAML:
                return reverse("pro_sso_saml_settings")
            if self.spec.key == LDAP:
                return reverse("pro_sso_ldap_settings")
            if self.spec.key == SCIM:
                return reverse("pro_sso_scim_settings")
            return f"{reverse('pro_sso_oauth_settings')}?provider={self.spec.query_value}"
        except NoReverseMatch:
            return ""

    @property
    def begin_url(self):
        """Where the login page's button posts: social:begin, or SAML's own begin."""
        if self.spec.key == SAML:
            return reverse("pro_saml_begin")
        return reverse("social:begin", args=[self.spec.backend_name])

    @property
    def docs_url(self):
        return f"{settings.DOCUMENTATION_URL.rstrip('/')}/admin/sso/pro__{self.spec.docs_slug}/"


def installed(module):
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def row_values(row):
    """A saved row's non-secret values by form field name: the key plus ``settings``."""
    return {**(row.get("settings") or {}), "key": (row.get("settings") or {}).get("key", "")}


def row_has_bound_secret(spec, row):
    return bool(row.get("secret")) and row.get("secret_binding") == secret_binding(spec, row_values(row))


def _page_state(spec, row, is_installed):
    if row is None:
        return ProviderState(spec=spec, installed=is_installed, configured=False, enabled=False)
    values = row_values(row)
    has_secret = row_has_bound_secret(spec, row)
    configured = has_secret and all(values.get(name) for name in spec.required_fields)
    return ProviderState(spec=spec, installed=is_installed, configured=configured,
                         enabled=configured and is_installed and bool(row["enabled"]), values=values,
                         has_secret=has_secret)


def _saml_state(spec, row, is_installed):
    from dojo.pro.identity.sso import saml  # noqa: PLC0415 -- lazy import, saml.py imports this module

    if row is None:
        return ProviderState(spec=spec, installed=is_installed, configured=False, enabled=False)
    configured = saml.configured(row)
    return ProviderState(spec=spec, installed=is_installed, configured=configured,
                         enabled=configured and is_installed and bool(row["enabled"]), values=saml.values(row),
                         has_secret=saml.has_key_pair(row))


def _ldap_state(spec, row, is_installed):
    from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import, ldap_auth.py imports this module

    if row is None:
        return ProviderState(spec=spec, installed=is_installed, configured=False, enabled=False)
    configured = ldap_auth.configured(row)
    return ProviderState(spec=spec, installed=is_installed, configured=configured,
                         enabled=configured and is_installed and bool(row["enabled"]), values=ldap_auth.values(row),
                         has_secret=ldap_auth.has_bind_password(row))


def _scim_state(spec, row):
    from dojo.pro.identity.models import ScimToken  # noqa: PLC0415 -- lazy import, app registry

    configured = ScimToken.objects.filter(lookup__isnull=False).exists()
    return ProviderState(spec=spec, installed=True, configured=configured,
                         enabled=configured and bool(row and row["enabled"]))


def provider_state(spec, rows=None):
    if spec.key == SCIM:
        rows = saved_rows() if rows is None else rows
        return _scim_state(spec, rows.get(spec.key))
    if spec.key == LDAP:
        from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import, ldap_auth.py imports this module

        rows = saved_rows() if rows is None else rows
        return _ldap_state(spec, rows.get(spec.key), ldap_auth.available())
    if spec.key == SAML:
        from dojo.pro.identity.sso import saml  # noqa: PLC0415 -- lazy import, saml.py imports this module

        rows = saved_rows() if rows is None else rows
        return _saml_state(spec, rows.get(spec.key), saml.available())
    is_installed = installed(spec.module)
    if spec.page:
        rows = saved_rows() if rows is None else rows
        return _page_state(spec, rows.get(spec.key), is_installed)
    if spec.kind == "provisioning":
        configured = spec.backend in settings.INSTALLED_APPS
    else:
        configured = spec.backend in settings.AUTHENTICATION_BACKENDS
    return ProviderState(spec=spec, installed=is_installed, configured=configured,
                         enabled=configured and is_installed)


def provider_catalog():
    """Every provider Pro offers with this instance's state, sorted by name."""
    rows = saved_rows()
    return sorted((provider_state(spec, rows) for spec in SPECS), key=lambda p: p.name.lower())


def get_provider(key):
    spec = spec_for(key)
    return provider_state(spec) if spec is not None else None


def enabled_sso_providers():
    """The SSO providers a user can sign in with right now, in registry order (the login buttons; not LDAP)."""
    rows = saved_rows()
    return [state for state in (provider_state(spec, rows) for spec in PAGE_SPECS
                                if spec.kind == "authentication" and not spec.password_form)
            if state.enabled]


def enabled_state_for_backend(backend_name):
    """The enabled provider behind a social-core backend name, else None."""
    spec = SPECS_BY_BACKEND_NAME.get(backend_name)
    if spec is None:
        return None
    state = provider_state(spec)
    return state if state.enabled else None


def client_secret(key):
    """The decrypted client secret, only while it is bound to the saved client ID and fields; else ""."""
    spec = spec_for(key)
    row = saved_rows().get(key)
    if spec is None or row is None or not row_has_bound_secret(spec, row):
        return ""
    return prepare_for_view(row["secret"]) or ""
