"""
The SCIM settings page (Pro's ``/ui/settings/scim``, BETA): Enable SCIM Provisioning, the Tenant URL and the SCIM
Tokens (generate, shown once; rotate; revoke). Superusers only; tokens are audited (pghistory on ScimToken, the hash
excluded). The endpoints themselves are scim/views.py.
"""
from functools import wraps

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.pro.identity import providers
from dojo.pro.identity.models import ScimIdentity, ScimToken
from dojo.pro.identity.scim import service
from dojo.pro.identity.ui.forms import ScimSettingsForm, ScimTokenForm
from dojo.utils import add_breadcrumb

GROUPS_UNAVAILABLE = _("Group provisioning waits for RBAC mode: SCIM answers Groups requests as not supported.")


def _superuser_required(view):
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if not request.user.is_superuser:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapped


def _page(request, *, settings_form=None, token_form=None, new_token=None, new_token_row=None, status=200):
    state = providers.get_provider(service.SCIM)
    title = _("SCIM Settings")
    add_breadcrumb(title=title, top_level=True, request=request)
    names = dict(service.token_providers())
    tokens = list(ScimToken.objects.select_related("created_by", "revoked_by").order_by("revoked_at", "name", "id"))
    for token in tokens:
        token.provider_name = names.get(token.provider, token.provider)
    accounts = {row["provider"]: row["n"] for row in ScimIdentity.objects.values("provider").annotate(n=Count("id"))}
    return render(request, "pro/identity/scim_settings.html", {
        "spec": state.spec, "state": state, "title": title,
        "settings_form": settings_form or ScimSettingsForm(initial={"enabled": service.enabled()}),
        "token_form": token_form or ScimTokenForm(choices=service.token_providers()),
        "tokens": tokens, "accounts": [(names.get(key, key), count) for key, count in sorted(accounts.items())],
        "tenant_url": request.build_absolute_uri(reverse("pro_scim_root")),
        "new_token": new_token, "new_token_row": new_token_row, "groups_unavailable": GROUPS_UNAVAILABLE,
        "groups_on": service.groups_enabled(),
    }, status=status)


@require_http_methods(["GET", "POST"])
@_superuser_required
def scim_settings(request):
    if request.method == "GET":
        return _page(request)
    form = ScimSettingsForm(request.POST)
    if form.is_valid():
        service.save_settings(enabled=form.cleaned_data["enabled"], user=request.user)
        messages.add_message(request, messages.SUCCESS, _("SCIM settings saved."), extra_tags="alert-success")
        return redirect("pro_sso_scim_settings")
    return _page(request, settings_form=form, status=400)


@require_POST
@_superuser_required
def scim_token_create(request):
    form = ScimTokenForm(request.POST, choices=service.token_providers())
    if not form.is_valid():
        return _page(request, token_form=form, status=400)
    row, token = service.create_token(name=form.cleaned_data["name"], provider=form.cleaned_data["provider"],
                                      acting_user=request.user)
    return _page(request, new_token=token, new_token_row=row)


@require_POST
@_superuser_required
def scim_token_rotate(request, token_id):
    row = get_object_or_404(ScimToken, pk=token_id, lookup__isnull=False)
    token = service.rotate_token(row, acting_user=request.user)
    return _page(request, new_token=token, new_token_row=row)


@require_POST
@_superuser_required
def scim_token_revoke(request, token_id):
    row = get_object_or_404(ScimToken, pk=token_id, lookup__isnull=False)
    service.revoke_token(row, acting_user=request.user)
    messages.add_message(request, messages.SUCCESS, _("The token was revoked: it no longer works."),
                         extra_tags="alert-success")
    return redirect("pro_sso_scim_settings")
