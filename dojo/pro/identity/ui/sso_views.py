"""
SSO provider settings pages (OIDC, the OAuth 2.0 providers), their data contract, Validate Config, the Login Attempts
card's data and capture switch, and the data of the Login Settings page's Login Attempts card (every kind). Superusers.
"""
import ipaddress
from functools import wraps

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.pro.identity import ledger, providers
from dojo.pro.identity.constants import ATTEMPTS_MAX_PAGE_SIZE, ATTEMPTS_PAGE_SIZE
from dojo.pro.identity.models import LoginAttempt
from dojo.pro.identity.sso import services, validate
from dojo.pro.identity.ui.forms import ClaimMappingFormSet, ProviderSettingsForm
from dojo.utils import add_breadcrumb

GROUPS_UNAVAILABLE = _("Groups grant no access while this instance runs legacy authorization.")


def _superuser_required(view):
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if not request.user.is_superuser:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapped


def _row(spec):
    return providers.saved_rows().get(spec.key)


def _claim_initial(row):
    if row is None:
        return [{"claim": claim, "field": field} for claim, field in providers.STANDARD_CLAIMS]
    return list(row.get("claim_mapping") or [])


def _redirect_uri(request, spec):
    return request.build_absolute_uri(reverse("social:complete", args=[spec.backend_name]))


def _settings_page(request, spec):
    row = _row(spec)
    is_oidc = spec.key == providers.OIDC
    form = ProviderSettingsForm(spec, row, request.POST or None)
    claims = ClaimMappingFormSet(request.POST or None, prefix="claims", initial=_claim_initial(row)) if is_oidc else None
    if request.method == "POST":
        if form.is_valid() and (claims is None or claims.is_valid()):
            services.save_provider(spec, form.values(), secret=form.cleaned_data["secret"],
                                   enabled=form.cleaned_data["enabled"],
                                   claim_mapping=claims.mappings() if claims is not None else None, user=request.user)
            messages.add_message(request, messages.SUCCESS, _("%(provider)s settings saved.") % {"provider": spec.name},
                                 extra_tags="alert-success")
            return redirect(providers.get_provider(spec.key).settings_url)
        messages.add_message(request, messages.ERROR, _("The settings were not saved. Check the highlighted fields."),
                             extra_tags="alert-danger")
    state = providers.get_provider(spec.key)
    title = _("OIDC Settings") if is_oidc else _("%(provider)s Settings") % {"provider": spec.name}
    add_breadcrumb(title=title, top_level=True, request=request)
    return render(request, "pro/identity/sso_settings.html", {
        "spec": spec,
        "state": state,
        "title": title,
        "form": form,
        "claims": claims,
        "secret_saved": state.has_secret,
        "group_fields": [f for f in spec.fields if f.group],
        "groups_unavailable": GROUPS_UNAVAILABLE,
        "group_mapping": group_mapping_context(spec),
        "redirect_uri": _redirect_uri(request, spec),
        "validate_url": reverse("pro_sso_validate", args=[spec.key]),
    })


@require_http_methods(["GET", "POST"])
@_superuser_required
def oidc_settings(request):
    return _settings_page(request, providers.spec_for(providers.OIDC))


@require_GET
@_superuser_required
def oidc_settings_data(request):
    """Pro's ``oidc_settings/initial`` contract. The secret is never returned."""
    state = providers.get_provider(providers.OIDC)
    return JsonResponse({"oidc_endpoint": state.values.get("oidc_endpoint", ""),
                         "oidc_client_id": state.values.get("key", ""), "oidc_client_secret": "",
                         "oidc_enabled": state.enabled})


@require_http_methods(["GET", "POST"])
@_superuser_required
def oauth_settings(request):
    spec = providers.SPECS_BY_QUERY_VALUE.get(request.GET.get("provider", ""))
    if spec is None:
        raise Http404
    return _settings_page(request, spec)


@require_POST
@_superuser_required
def validate_settings(request, key):
    """Validate Config: checks the posted values without saving them."""
    spec = providers.spec_for(key)
    if spec is None or not spec.page or spec.kind != "authentication":  # SCIM has no Validate Config
        raise Http404
    if spec.key == providers.SAML:
        from dojo.pro.identity.ui.saml_views import validate_saml  # noqa: PLC0415 -- lazy import, import cycle

        return validate_saml(request)
    if spec.key == providers.LDAP:
        from dojo.pro.identity.ui.ldap_views import validate_ldap  # noqa: PLC0415 -- lazy import, import cycle

        return validate_ldap(request)
    row = _row(spec)
    form = ProviderSettingsForm(spec, row, request.POST)
    form.is_valid()
    data = getattr(form, "cleaned_data", {})
    values = {name: data.get(name) or "" for name in ("key", *(f.name for f in spec.form_fields))
              if name not in form.errors}  # an invalid URL is never fetched
    claims = []
    if spec.key == providers.OIDC:
        formset = ClaimMappingFormSet(request.POST, prefix="claims")
        claims = formset.mappings() if formset.is_valid() else []
    result = validate.run_checks(
        spec, values, secret_available=bool(data.get("secret")) or providers.row_has_bound_secret(spec, row or {}),
        redirect_uri=_redirect_uri(request, spec), claim_mapping=claims)
    field_names = {"key", *(f.name for f in spec.form_fields)}
    for name, errors in form.errors.items():
        if name in field_names:
            label = form.fields[name].label
            result["checks"].insert(0, {"check": str(label), "status": validate.ERROR, "message": " ".join(errors)})
    return JsonResponse(result)


def _ledger_backend(value):
    """A registry key, or None (unknown or missing)."""
    return value if providers.spec_for(value or "") is not None else None


def _address(value):
    """``(ok, address)``: no ``ip`` given is (True, None); an invalid one is (False, None)."""
    if value in {None, ""}:
        return True, None
    try:
        return True, str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return False, None


def _count(value, default):
    try:
        number = int(value) if value not in {None, ""} else default
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


@require_GET
@_superuser_required
def login_attempts(request):
    """
    Pro's ``login_attempts`` contract: ``?backend=`` (a registry key, required), ``limit`` (at most 100), ``offset``,
    and ``ip`` (optional: attempts from that REMOTE_ADDR).
    """
    backend = _ledger_backend(request.GET.get("backend"))
    limit = _count(request.GET.get("limit"), ATTEMPTS_PAGE_SIZE)
    offset = _count(request.GET.get("offset"), 0)
    ip_ok, ip = _address(request.GET.get("ip"))
    if backend is None or limit is None or offset is None or not ip_ok:
        return JsonResponse({"error": _("Unknown sign-in provider, or an invalid limit, offset or IP address.")},
                            status=400)
    return JsonResponse(ledger.attempts_payload(backend, min(limit, ATTEMPTS_MAX_PAGE_SIZE), offset, ip=ip))


@require_GET
@_superuser_required
def all_login_attempts(request):
    """
    The Login Settings page's Login Attempts card: ``{results, count}`` of every kind, or of ``?kind=`` (a
    LoginAttempt kind), with ``ip`` (REMOTE_ADDR), ``limit`` (at most 100) and ``offset`` as above.
    """
    kind = request.GET.get("kind") or None
    limit = _count(request.GET.get("limit"), ATTEMPTS_PAGE_SIZE)
    offset = _count(request.GET.get("offset"), 0)
    ip_ok, ip = _address(request.GET.get("ip"))
    if (kind is not None and kind not in dict(LoginAttempt.KINDS)) or limit is None or offset is None or not ip_ok:
        return JsonResponse({"error": _("Unknown kind, or an invalid limit, offset or IP address.")}, status=400)
    return JsonResponse(ledger.all_attempts_payload(kind, min(limit, ATTEMPTS_MAX_PAGE_SIZE), offset, ip=ip))


@require_POST
@_superuser_required
def login_attempts_capture(request):
    """Turn the provider's debug capture on (for an hour) or off: ``backend`` and ``enabled`` ("true" / "false")."""
    backend = _ledger_backend(request.POST.get("backend"))
    enabled = request.POST.get("enabled")
    if backend is None or enabled not in {"true", "false"}:
        return JsonResponse({"error": _("Unknown sign-in provider, or enabled is not true or false.")}, status=400)
    return JsonResponse({"debug_capture": ledger.set_capture(backend, enabled == "true", request.user)})


# --- Group mapping (R4, RBAC mode only): one card on the OIDC, OAuth, SAML and LDAP pages ---

GROUP_SOURCE_LABELS = {"saml": _("Group Attribute Name"), "ldap": _("Group Search Base")}
GROUP_SOURCE_HELP = {
    "saml": _("The assertion attribute that lists the user's groups."),
    "ldap": _("Groups under this base that list the user as a member are the user's groups (their DN and cn)."),
}


def group_mapping_context(spec):
    """The Group Mapping card's context; ``{"on": False}`` while RBAC mode is off (the page shows it unavailable)."""
    from dojo.pro.rbac import identity_sync, mode  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.rbac.models import Dojo_Group, Role  # noqa: PLC0415 -- lazy import, app registry

    if not mode.enabled() or spec.key not in identity_sync.MAPPING_PROVIDERS:
        return {"on": False}
    row = providers.saved_rows().get(spec.key) or {}
    return {
        "on": True,
        "key": spec.key,
        "label": spec.group_label or _("Enable Group Mapping"),
        "enabled": bool(row.get("group_mapping_enabled")),
        "claim": row.get("group_claim") or "",
        "claim_label": GROUP_SOURCE_LABELS.get(spec.key, _("Group Claim Name")),
        "claim_help": GROUP_SOURCE_HELP.get(spec.key, _("The ID token or userinfo claim that lists the user's "
                                                        "groups.")),
        "filter_regex": row.get("group_filter_regex") or "",
        "remove_stale": bool(row.get("remove_stale_groups")),
        "group_type": row.get("group_type") or "",
        "group_types": [value for value in identity_sync.LDAP_GROUP_TYPES if value] if spec.key == providers.LDAP
        else [],
        "rows": identity_sync.mappings(spec.key),
        "groups": list(Dojo_Group.objects.order_by("name")),
        "roles": list(Role.objects.filter(is_owner=False).order_by("name")),
        "action": reverse("pro_sso_group_mapping", args=[spec.key]),
    }


@require_POST
def group_mapping(request, key):
    """Save a provider's group mapping (``identity_sync.save_group_mapping``). 404 while RBAC mode is off."""
    from dojo.pro.rbac import identity_sync, mode  # noqa: PLC0415 -- lazy import, app registry

    spec = providers.spec_for(key)
    if not mode.enabled() or spec is None or key not in identity_sync.MAPPING_PROVIDERS:
        raise Http404
    if not request.user.is_superuser:
        raise PermissionDenied
    rows = list(zip(request.POST.getlist("idp_group"), request.POST.getlist("group"), request.POST.getlist("role"),
                    strict=False))
    try:
        identity_sync.save_group_mapping(
            request.user, key, enabled=request.POST.get("group_mapping_enabled") == "on",
            claim=request.POST.get("group_claim", ""), filter_regex=request.POST.get("group_filter_regex", ""),
            remove_stale=request.POST.get("remove_stale_groups") == "on", rows=rows,
            group_type=request.POST.get("group_type", ""))
    except identity_sync.IdentitySyncError as error:
        messages.add_message(request, messages.ERROR, _("The group mapping was not saved: %(error)s") % {
            "error": error}, extra_tags="alert-danger")
    else:
        messages.add_message(request, messages.SUCCESS, _("%(provider)s group mapping saved.") % {
            "provider": spec.name}, extra_tags="alert-success")
    return redirect(f"{providers.get_provider(key).settings_url}#pro-group-mapping")
