"""
Business logic of the governance pages: usage metering, the effective login settings and the
catalogue of sign-in providers. No request, form or serializer objects in here.
"""
import importlib.util
import os
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta

from django.conf import settings
from django.db.models import Count, IntegerField, Sum, Value
from django.db.models.functions import Coalesce, TruncDay, TruncMonth, TruncWeek
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext_lazy as _

from dojo.pro.governance.constants import (
    USAGE_ACTION_SERIES,
    USAGE_DEFAULT_WEEKS,
    USAGE_MAX_BUCKETS,
    UsageBucket,
    UsageDimension,
    UsageEventType,
)

# ---------------------------------------------------------------------------
# Usage metering
# ---------------------------------------------------------------------------


def record_import_usage(*, test_id, product_id, test_import_id, reimport, user_id, counts, timestamp,
                        duration_ms=None):
    """Write (or refresh) the usage record of one import/reimport. Returns the record id."""
    from dojo.models import Dojo_User, Test, Test_Import  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.governance.models import UsageRecord  # noqa: PLC0415 -- app registry

    test = Test.objects.select_related("test_type").filter(id=test_id).first()
    scan_type = (test.scan_type or test.test_type.name) if test else ""
    created = int(counts.get("created", 0))
    closed = int(counts.get("closed", 0))
    reactivated = int(counts.get("reactivated", 0))
    untouched = int(counts.get("untouched", 0))
    when = parse_datetime(timestamp) if isinstance(timestamp, str) else timestamp
    values = {
        "event_type": UsageEventType.REIMPORT if reimport else UsageEventType.IMPORT,
        "event_subtype": scan_type[:255],
        "timestamp": when or timezone.now(),
        "user_id": user_id if user_id and Dojo_User.objects.filter(id=user_id).exists() else None,
        "product_id": product_id if test else None,
        "test_id": test.id if test else None,
        "count": created + closed + reactivated + untouched,
        "count_created": created,
        "count_closed": closed,
        "count_reactivated": reactivated,
        "count_untouched": untouched,
        "duration_ms": duration_ms,
        "metadata": {
            "test_id": test_id, "test_import_id": test_import_id, "scan_type": scan_type,
            "created": created, "closed": closed, "reactivated": reactivated, "untouched": untouched,
        },
    }
    if test_import_id and Test_Import.objects.filter(id=test_import_id).exists():
        record, _created = UsageRecord.objects.update_or_create(test_import_id=test_import_id, defaults=values)
    else:
        record = UsageRecord.objects.create(**values)
    return record.id


def authorized_usage_records(user):
    """Usage records the user may see: everything for a superuser, else the assets they can view."""
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import
    from dojo.pro.governance.models import UsageRecord  # noqa: PLC0415 -- app registry
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import

    records = UsageRecord.objects.all()
    if user.is_superuser:
        return records
    return records.filter(product__in=get_authorized_products(Permissions.Product_View, user))


@dataclass
class UsageFilters:
    bucket: str
    date_after: date
    date_before: date
    dimension: str
    event_types: tuple[str, ...]
    query: str = ""

    @property
    def start(self):
        return datetime.combine(self.date_after, time.min, tzinfo=timezone.get_current_timezone())

    @property
    def end(self):
        return datetime.combine(self.date_before + timedelta(days=1), time.min, tzinfo=timezone.get_current_timezone())


def _date(value):
    try:
        return date.fromisoformat((value or "").strip()[:10])
    except ValueError:
        return None


def parse_usage_filters(params, today=None):
    today = today or timezone.localdate()
    after = _date(params.get("date_after")) or today - timedelta(weeks=USAGE_DEFAULT_WEEKS)
    before = _date(params.get("date_before")) or today
    if after > before:
        after, before = before, after
    bucket = params.get("bucket") if params.get("bucket") in UsageBucket.values else UsageBucket.WEEK
    dimension = params.get("dimension") if params.get("dimension") in UsageDimension.values else UsageDimension.ACTION
    event_types = tuple(t for t in dict.fromkeys(params.getlist("event_type")) if t in UsageEventType.values)
    return UsageFilters(bucket=bucket, date_after=after, date_before=before, dimension=dimension,
                        event_types=event_types, query=(params.get("q") or "").strip()[:200])


def filter_usage(records, filters):
    records = records.filter(timestamp__gte=filters.start, timestamp__lt=filters.end)
    if filters.event_types:
        records = records.filter(event_type__in=filters.event_types)
    return records


_TRUNC = {UsageBucket.DAY: TruncDay, UsageBucket.WEEK: TruncWeek, UsageBucket.MONTH: TruncMonth}


def _bucket_start(value, bucket):
    if bucket == UsageBucket.WEEK:
        return value - timedelta(days=value.weekday())
    if bucket == UsageBucket.MONTH:
        return value.replace(day=1)
    return value


def _next_bucket(value, bucket):
    if bucket == UsageBucket.WEEK:
        return value + timedelta(weeks=1)
    if bucket == UsageBucket.MONTH:
        return (value.replace(day=28) + timedelta(days=4)).replace(day=1)
    return value + timedelta(days=1)


def _bucket_dates(filters):
    current = _bucket_start(filters.date_after, filters.bucket)
    dates = []
    while current <= filters.date_before and len(dates) < USAGE_MAX_BUCKETS:
        dates.append(current)
        current = _next_bucket(current, filters.bucket)
    return dates


def usage_summary(records, filters, now=None):
    """
    Pro's ``usage_records/summary`` contract::

        {last_7_days_count, bucket, date_after, date_before, dimension, series_keys,
         buckets: [{bucket_start: "YYYY-MM-DD", series: {key: int}}]}

    ``records`` must already be authorization-scoped. One grouped query (plus one count). Every bucket
    of the range is present: a zero is a real zero, since every import since metering started is recorded.
    """
    now = now or timezone.now()
    windowed = filter_usage(records, filters)
    trunc = _TRUNC[filters.bucket]("timestamp", tzinfo=timezone.get_current_timezone())
    zero = Value(0, output_field=IntegerField())
    if filters.dimension == UsageDimension.ACTION:
        series_keys = list(USAGE_ACTION_SERIES)
        rows = windowed.annotate(b=trunc).values("b").annotate(
            created=Coalesce(Sum("count_created"), zero), closed=Coalesce(Sum("count_closed"), zero),
            reactivated=Coalesce(Sum("count_reactivated"), zero), untouched=Coalesce(Sum("count_untouched"), zero),
        ).order_by("b")
        grouped = {row["b"].date(): {k: int(row[k]) for k in series_keys} for row in rows}
    else:
        series_keys = list(filters.event_types or UsageEventType.values)
        metric = Count("id") if filters.dimension == UsageDimension.EVENT_COUNT else Coalesce(Sum("count"), zero)
        rows = windowed.annotate(b=trunc).values("b", "event_type").annotate(n=metric).order_by("b")
        grouped = {}
        for row in rows:
            grouped.setdefault(row["b"].date(), dict.fromkeys(series_keys, 0))[row["event_type"]] = int(row["n"])
    buckets = [{"bucket_start": day.isoformat(), "series": grouped.get(day, dict.fromkeys(series_keys, 0))}
               for day in _bucket_dates(filters)]
    return {
        "last_7_days_count": records.filter(timestamp__gte=now - timedelta(days=7)).count(),
        "bucket": filters.bucket,
        "date_after": filters.date_after.isoformat(),
        "date_before": filters.date_before.isoformat(),
        "dimension": filters.dimension,
        "series_keys": series_keys,
        "buckets": buckets,
    }


def usage_record_payload(record):
    """Pro's ``usage_records`` row contract (the API shape of one record)."""
    return {
        "id": record.id,
        "event_type": record.event_type,
        "event_subtype": record.event_subtype,
        "timestamp": record.timestamp.isoformat(),
        "user_id": record.user_id,
        "product_id": record.product_id,
        "count": record.count,
        "count_created": record.count_created,
        "count_closed": record.count_closed,
        "count_reactivated": record.count_reactivated,
        "count_untouched": record.count_untouched,
        "duration_ms": record.duration_ms,
        "metadata": record.metadata,
        "error_message": record.error_message,
    }


# ---------------------------------------------------------------------------
# Login settings (the effective authentication settings of this instance)
# ---------------------------------------------------------------------------

SESSION_AGE_CHOICES = (
    (1800, _("30 Minutes")), (3600, _("1 hour")), (10800, _("3 hours")), (21600, _("6 hours")),
    (43200, _("12 hours")), (64800, _("18 hours")), (86400, _("1 day")), (259200, _("3 days")),
    (432000, _("5 days")), (604800, _("7 days")), (1209600, _("14 days")), (1814400, _("21 days")),
    (2592000, _("30 days")),
)


@dataclass(frozen=True)
class EffectiveSetting:

    """One authentication setting as it is in force right now, and what controls it."""

    key: str
    label: str
    value: object
    display: str
    help: str
    env: str = ""                 # the environment variable that sets it ("" when nothing does)
    source: str = ""              # "environment" | "default" | "fixed" | "unavailable"
    kind: str = "bool"            # "bool" | "text"
    reason: str = ""              # why it cannot be set here (fixed / unavailable)

    @property
    def available(self):
        return self.source != "unavailable"


def humanize_seconds(seconds):
    for value, label in SESSION_AGE_CHOICES:
        if value == seconds:
            return str(label)
    units = ((86400, "day"), (3600, "hour"), (60, "minute"))
    for size, unit in units:
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''}"
    return f"{seconds} seconds"


def _env_setting(key, label, env, value, help_text, kind="bool", display=None):
    source = "environment" if env in os.environ else "default"
    if display is None:
        display = (str(_("On")) if value else str(_("Off"))) if kind == "bool" else str(value)
    return EffectiveSetting(key=key, label=label, value=value, display=display, help=help_text, env=env,
                            source=source, kind=kind)


def configured_sso_providers():
    return [p for p in provider_catalog() if p.configured]


def login_settings():
    """
    Pro's Login Settings fields, resolved against this instance. Pro stores them in the database; here
    they come from Django settings (environment variables), because the upstream login view reads
    settings directly and is not changed by the Pro port.
    """
    sso = configured_sso_providers()
    sso_reason = "" if sso else str(_("Applies to single sign-on, and no sign-in provider is configured on this instance."))
    model_backend = "django.contrib.auth.backends.ModelBackend" in settings.AUTHENTICATION_BACKENDS
    session_age = int(settings.SESSION_COOKIE_AGE)
    return [
        _env_setting("session_age", _("Session Age"), "DD_SESSION_COOKIE_AGE", session_age,
                     _("How long a session stays valid before the user must log in again."),
                     kind="text", display=humanize_seconds(session_age)),
        EffectiveSetting(
            key="show_login_fields", label=str(_("Show Username and Password Fields")), value=settings.CLASSIC_AUTH_ENABLED,
            display=str(_("On")) if settings.CLASSIC_AUTH_ENABLED else str(_("Off")),
            help=str(_("When on, the username and password fields are shown on the login page.")),
            source="fixed", reason=str(_("Always shown on this instance: username and password is the only sign-in method installed."))),
        EffectiveSetting(
            key="classic_auth_enabled", label=str(_("Allow Login via Username and Password")), value=model_backend,
            display=str(_("On")) if model_backend else str(_("Off")),
            help=str(_("When on, classic username and password authentication is allowed.")),
            source="fixed", reason=str(_("Set by AUTHENTICATION_BACKENDS (Django's ModelBackend) in the settings file."))),
        _env_setting("forgot_password", _("Allow Password Reset"), "DD_FORGOT_PASSWORD", bool(settings.FORGOT_PASSWORD),
                     _("When on, users can start the password reset flow from the login page. Requires outgoing email.")),
        _env_setting("forgot_username", _("Allow Username Recovery"), "DD_FORGOT_USERNAME", bool(settings.FORGOT_USERNAME),
                     _("When on, users can have their username emailed to them from the login page.")),
        EffectiveSetting(
            key="create_user", label=str(_("Create User on Successful Login")), value=None, display="",
            help=str(_("When on, a user authenticated by SSO who does not exist yet is created automatically.")),
            source="unavailable" if not sso else "fixed", reason=sso_reason),
        EffectiveSetting(
            key="sso_login_auto_redirect", label=str(_("Auto-Redirect to SSO Login Page")), value=None, display="",
            help=str(_("When on, the login page redirects straight to the SSO provider. Only works with exactly one SSO provider.")),
            source="unavailable" if not sso else "fixed", reason=sso_reason),
    ]


def session_settings():
    return [
        _env_setting("expire_at_browser_close", _("End Session When the Browser Closes"), "DD_SESSION_EXPIRE_AT_BROWSER_CLOSE",
                     bool(settings.SESSION_EXPIRE_AT_BROWSER_CLOSE),
                     _("When on, the session cookie is discarded when the browser closes, whatever the session age.")),
        _env_setting("expire_warning", _("Expiry Warning"), "DD_SESSION_EXPIRE_WARNING", int(settings.SESSION_EXPIRE_WARNING),
                     _("How long before the session expires users are warned."), kind="text",
                     display=humanize_seconds(int(settings.SESSION_EXPIRE_WARNING))),
        _env_setting("single_user_session", _("One Session per User"), "DD_SINGLE_USER_SESSION",
                     bool(getattr(settings, "SINGLE_USER_SESSION", False)),
                     _("When on, signing in ends the user's other sessions.")),
        _env_setting("cookie_secure", _("Secure Session Cookie"), "DD_SESSION_COOKIE_SECURE", bool(settings.SESSION_COOKIE_SECURE),
                     _("When on, the session cookie is only sent over HTTPS.")),
        _env_setting("cookie_httponly", _("HttpOnly Session Cookie"), "DD_SESSION_COOKIE_HTTPONLY",
                     bool(settings.SESSION_COOKIE_HTTPONLY), _("When on, scripts in the page cannot read the session cookie.")),
        _env_setting("cookie_samesite", _("SameSite Policy"), "DD_SESSION_COOKIE_SAMESITE", settings.SESSION_COOKIE_SAMESITE,
                     _("When the browser sends the session cookie with cross-site requests."), kind="text"),
    ]


def protection_settings():
    rate_enabled = bool(getattr(settings, "RATE_LIMITER_ENABLED", False))
    return [
        _env_setting("rate_limiter", _("Login Rate Limiting"), "DD_RATE_LIMITER_ENABLED", rate_enabled,
                     _("When on, repeated login attempts for one username or password are throttled.")),
        _env_setting("rate_limiter_rate", _("Rate Limit"), "DD_RATE_LIMITER_RATE", getattr(settings, "RATE_LIMITER_RATE", ""),
                     _("Attempts allowed per period, e.g. 5/m."), kind="text"),
        _env_setting("rate_limiter_block", _("Block When Limited"), "DD_RATE_LIMITER_BLOCK",
                     bool(getattr(settings, "RATE_LIMITER_BLOCK", False)),
                     _("When on, requests over the limit are refused rather than only logged.")),
        _env_setting("rate_limiter_lockout", _("Force Password Change When Limited"), "DD_RATE_LIMITER_ACCOUNT_LOCKOUT",
                     bool(getattr(settings, "RATE_LIMITER_ACCOUNT_LOCKOUT", False)),
                     _("When on, an account that hits the limit must change its password at the next login.")),
        _env_setting("recovery_emails", _("Account Recovery Emails per Hour"), "DD_ACCOUNT_RECOVERY_EMAILS_PER_HOUR",
                     getattr(settings, "ACCOUNT_RECOVERY_EMAILS_PER_HOUR", ""),
                     _("How many password reset or username emails one address can receive per hour."), kind="text"),
        _env_setting("password_reset_timeout", _("Password Reset Link Lifetime"), "DD_PASSWORD_RESET_TIMEOUT",
                     int(settings.PASSWORD_RESET_TIMEOUT), _("How long a password reset link stays valid."), kind="text",
                     display=humanize_seconds(int(settings.PASSWORD_RESET_TIMEOUT))),
        _env_setting("require_password", _("Require a Password on New Users"), "DD_REQUIRE_PASSWORD_ON_USER",
                     bool(settings.REQUIRE_PASSWORD_ON_USER),
                     _("When on, administrators must set a password when they create a user.")),
    ]


def api_token_settings():
    expiry = int(getattr(settings, "API_TOKEN_DEFAULT_EXPIRY_DAYS", 0) or 0)
    return [
        _env_setting("api_tokens", _("API Tokens"), "DD_API_TOKENS_ENABLED", bool(settings.API_TOKENS_ENABLED),
                     _("When on, users can authenticate to the API with a personal token.")),
        _env_setting("api_token_auth", _("Token Endpoint"), "DD_API_TOKEN_AUTH_ENDPOINT_ENABLED",
                     bool(settings.API_TOKEN_AUTH_ENDPOINT_ENABLED),
                     _("When on, /api/v2/api-token-auth/ exchanges a username and password for a token.")),
        _env_setting("api_token_expiry", _("Default Token Lifetime"), "DD_API_TOKEN_DEFAULT_EXPIRY_DAYS", expiry,
                     _("How long a newly issued API token stays valid. 0 means tokens do not expire."), kind="text",
                     display=(f"{expiry} day{'s' if expiry != 1 else ''}" if expiry else str(_("Never expires")))),
    ]


PASSWORD_POLICY_FIELDS = (
    "minimum_password_length",
    "maximum_password_length",
    "number_character_required",
    "special_character_required",
    "lowercase_character_required",
    "uppercase_character_required",
    "non_common_password_required",
)


def update_password_policy(values):
    """Save the password policy (System_Settings fields read by upstream's password validators)."""
    from dojo.system_settings.models import System_Settings  # noqa: PLC0415 -- lazy import

    system_settings = System_Settings.objects.get(no_cache=True)
    for name in PASSWORD_POLICY_FIELDS:
        setattr(system_settings, name, values[name])
    system_settings.clean()
    system_settings.save(update_fields=PASSWORD_POLICY_FIELDS)
    return system_settings


# ---------------------------------------------------------------------------
# Authorization providers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Provider:

    """A sign-in provider Pro offers, and whether this instance has it configured."""

    key: str
    name: str
    protocol: str
    kind: str                       # "authentication" | "provisioning"
    beta: bool
    icon: str
    module: str                     # importable module of the library that implements it
    package: str                    # its pip distribution name
    backend: str                    # the Django authentication backend (or app, for provisioning)
    settings_names: tuple[str, ...]  # Django settings the backend reads (presence is reported, never values)
    callback_path: str
    docs_slug: str
    installed: bool = False
    configured: bool = False

    @property
    def enabled(self):
        return self.configured and self.installed

    @property
    def urls_module(self):
        """The URL configuration the provider's sign-in/callback views live in ("" when it needs none)."""
        return {"social_core": "social_django.urls", "djangosaml2": "djangosaml2.urls", "django_scim": "django_scim.urls"}.get(
            self.module, "")

    @property
    def docs_url(self):
        return f"{settings.DOCUMENTATION_URL.rstrip('/')}/admin/sso/pro__{self.docs_slug}/"


_SOCIAL = ("social_core", "social-auth-app-django")
PROVIDERS = (
    ("saml", "SAML", "SAML 2.0", "authentication", False, "fa-solid fa-id-card", ("djangosaml2", "djangosaml2"),
     "djangosaml2.backends.Saml2Backend", ("SAML_CONFIG", "SAML_ATTRIBUTE_MAPPING"), "/saml2/acs/", "saml"),
    ("oidc", "OpenID Connect", "OpenID Connect", "authentication", False, "fa-brands fa-openid", _SOCIAL,
     "social_core.backends.open_id_connect.OpenIdConnectAuth",
     ("SOCIAL_AUTH_OIDC_OIDC_ENDPOINT", "SOCIAL_AUTH_OIDC_KEY", "SOCIAL_AUTH_OIDC_SECRET"), "/complete/oidc/", "oidc"),
    ("google", "Google", "OAuth 2.0", "authentication", False, "fa-brands fa-google", _SOCIAL,
     "social_core.backends.google.GoogleOAuth2", ("SOCIAL_AUTH_GOOGLE_OAUTH2_KEY", "SOCIAL_AUTH_GOOGLE_OAUTH2_SECRET"),
     "/complete/google-oauth2/", "google"),
    ("azuread", "Microsoft Entra ID", "OAuth 2.0", "authentication", False, "fa-brands fa-microsoft", _SOCIAL,
     "social_core.backends.azuread_tenant.AzureADTenantOAuth2",
     ("SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_KEY", "SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_SECRET",
      "SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_TENANT_ID"), "/complete/azuread-tenant-oauth2/", "azure_ad"),
    ("okta", "Okta", "OAuth 2.0", "authentication", False, "fa-solid fa-circle-dot", _SOCIAL,
     "social_core.backends.okta.OktaOAuth2",
     ("SOCIAL_AUTH_OKTA_OAUTH2_KEY", "SOCIAL_AUTH_OKTA_OAUTH2_SECRET", "SOCIAL_AUTH_OKTA_OAUTH2_API_URL"),
     "/complete/okta-oauth2/", "okta"),
    ("keycloak", "Keycloak", "OAuth 2.0", "authentication", False, "fa-solid fa-key", _SOCIAL,
     "social_core.backends.keycloak.KeycloakOAuth2",
     ("SOCIAL_AUTH_KEYCLOAK_KEY", "SOCIAL_AUTH_KEYCLOAK_SECRET", "SOCIAL_AUTH_KEYCLOAK_PUBLIC_KEY",
      "SOCIAL_AUTH_KEYCLOAK_AUTHORIZATION_URL", "SOCIAL_AUTH_KEYCLOAK_ACCESS_TOKEN_URL"), "/complete/keycloak/", "keycloak"),
    ("auth0", "Auth0", "OAuth 2.0", "authentication", False, "fa-solid fa-shield-halved", _SOCIAL,
     "social_core.backends.auth0.Auth0OAuth2", ("SOCIAL_AUTH_AUTH0_KEY", "SOCIAL_AUTH_AUTH0_SECRET", "SOCIAL_AUTH_AUTH0_DOMAIN"),
     "/complete/auth0/", "auth0"),
    ("gitlab", "GitLab", "OAuth 2.0", "authentication", False, "fa-brands fa-gitlab", _SOCIAL,
     "social_core.backends.gitlab.GitLabOAuth2", ("SOCIAL_AUTH_GITLAB_KEY", "SOCIAL_AUTH_GITLAB_SECRET", "SOCIAL_AUTH_GITLAB_API_URL"),
     "/complete/gitlab/", "gitlab"),
    ("github_enterprise", "GitHub Enterprise", "OAuth 2.0", "authentication", False, "fa-brands fa-github", _SOCIAL,
     "social_core.backends.github_enterprise.GithubEnterpriseOAuth2",
     ("SOCIAL_AUTH_GITHUB_ENTERPRISE_URL", "SOCIAL_AUTH_GITHUB_ENTERPRISE_API_URL", "SOCIAL_AUTH_GITHUB_ENTERPRISE_KEY",
      "SOCIAL_AUTH_GITHUB_ENTERPRISE_SECRET"), "/complete/github-enterprise/", "github_enterprise"),
    ("ldap", "LDAP", "LDAP", "authentication", True, "fa-solid fa-sitemap", ("django_auth_ldap", "django-auth-ldap"),
     "django_auth_ldap.backend.LDAPBackend", ("AUTH_LDAP_SERVER_URI", "AUTH_LDAP_BIND_DN", "AUTH_LDAP_USER_SEARCH"), "", "ldap"),
    ("scim", "SCIM Provisioning", "SCIM 2.0", "provisioning", True, "fa-solid fa-users-gear", ("django_scim", "django-scim2"),
     "django_scim", ("SCIM_SERVICE_PROVIDER",), "/scim/v2/", "scim"),
)


def _installed(module):
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def provider_catalog():
    """Every provider Pro offers, with this instance's real state, sorted by name."""
    backends = set(settings.AUTHENTICATION_BACKENDS)
    apps = set(settings.INSTALLED_APPS)
    providers = []
    for key, name, protocol, kind, beta, icon, (module, package), backend, names, callback, slug in PROVIDERS:
        configured = backend in apps if kind == "provisioning" else backend in backends
        providers.append(Provider(
            key=key, name=name, protocol=protocol, kind=kind, beta=beta, icon=icon, module=module, package=package,
            backend=backend, settings_names=names, callback_path=callback, docs_slug=slug,
            installed=_installed(module), configured=configured,
        ))
    return sorted(providers, key=lambda p: p.name.lower())


def get_provider(key):
    return next((p for p in provider_catalog() if p.key == key), None)


def provider_settings_presence(provider):
    """``[(setting name, is set)]`` for a provider: which settings exist, never their values."""
    return [(name, bool(getattr(settings, name, None))) for name in provider.settings_names]


def other_backends():
    """Authentication backends in use that are not one of Pro's providers (e.g. ModelBackend)."""
    known = {p.backend for p in provider_catalog()}
    return [b for b in settings.AUTHENTICATION_BACKENDS if b not in known]


def providers_payload():
    """Pro's ``authorization_connections`` contract. Never contains secrets."""
    providers = provider_catalog()
    return {
        "providers": [{
            "key": p.key, "name": p.name, "protocol": p.protocol, "kind": p.kind, "beta": p.beta,
            "enabled": p.enabled, "configured": p.configured, "installed": p.installed, "docs_url": p.docs_url,
        } for p in providers],
        "configured_count": sum(1 for p in providers if p.configured),
        "enabled_count": sum(1 for p in providers if p.enabled),
    }
