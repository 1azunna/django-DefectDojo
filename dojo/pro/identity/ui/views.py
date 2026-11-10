"""
MFA pages: MFA Settings, the set-up steps, the sign-in challenge, forced set-up and the administrator reset.

MFAMiddleware dispatches pro_mfa_challenge, pro_mfa_forced_setup, pro_mfa_setup and pro_mfa_verify itself for a
session that still owes the second factor, so CsrfViewMiddleware.process_view never runs for them: @csrf_protect is
what protects them. Every code or password check is counted by mfa.rate_limited first.
"""
import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from django_ratelimit.exceptions import Ratelimited
from rest_framework import exceptions as drf_exceptions
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView

from dojo.models import Dojo_User
from dojo.pro.identity import ledger, mfa
from dojo.pro.identity.constants import (
    CHALLENGE,
    MAX_CHALLENGE_FAILURES,
    SESSION_FAILURES,
    SESSION_STATE,
    SETUP,
    TOO_MANY,
    WRONG_CODE,
    WRONG_PASSWORD,
)
from dojo.pro.identity.models import MFASettings
from dojo.pro.identity.ui.forms import CodeForm, MFASettingsForm, ReauthForm
from dojo.utils import add_breadcrumb

logger = logging.getLogger(__name__)


def _next_url(request, default=None):
    """The ``next`` parameter when it stays on this site, else ``default`` (the post-login page)."""
    target = request.POST.get("next") or request.GET.get("next")
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return target
    return default or settings.LOGIN_REDIRECT_URL


def _forced(request):
    return request.session.get(SESSION_STATE) == SETUP


def _render_step(request, step, context, *, forced, status=200):
    """A set-up step: inside the sign-in card for forced set-up, inside the MFA Settings page otherwise."""
    context = {"step": step, "next": _next_url(request), **context}
    if forced:
        return render(request, "pro/identity/mfa_forced_setup.html", context, status=status)
    add_breadcrumb(title=_("MFA Settings"), top_level=True, request=request)
    return render(request, "pro/identity/mfa_enroll.html", context, status=status)


def _setup_context(request, secret, form):
    return {"qr_svg": mfa.qr_svg(request.user, secret), "secret": secret, "form": form}


def _reauthenticated(request, password):
    """Set-up needs the current password; an account without one can enrol only from forced set-up at sign-in."""
    user = request.user
    if not user.has_usable_password():
        return _forced(request)
    return user.check_password(password)


# ---------------------------------------------------------------------------
# MFA Settings
# ---------------------------------------------------------------------------

@require_http_methods(["GET", "POST"])
def mfa_settings(request):
    """Every signed-in user sees their own card; only a superuser may POST the global card."""
    current = MFASettings.get()
    if request.method == "POST":
        if not request.user.is_superuser:
            raise PermissionDenied
        settings_form = MFASettingsForm(request.POST)
        if settings_form.is_valid():
            mfa.update_settings(global_mfa_required=settings_form.cleaned_data["global_mfa_required"],
                                user=request.user)
            messages.add_message(request, messages.SUCCESS, _("MFA settings saved."), extra_tags="alert-success")
            return redirect("pro_mfa_settings")
    else:
        settings_form = MFASettingsForm(initial={"global_mfa_required": current.global_mfa_required})
    add_breadcrumb(title=_("MFA Settings"), top_level=True, request=request)
    return render(request, "pro/identity/mfa_settings.html", {
        "status": mfa.status_payload(request.user),
        "reauth_form": ReauthForm(),
        "code_form": CodeForm(),
        "settings_form": settings_form if request.user.is_superuser else None,
        "mfa_settings": current,
    })


@require_GET
def mfa_settings_data(request):
    """Pro's ``mfa_settings/initial`` contract."""
    return JsonResponse(mfa.settings_payload(request.user))


@require_GET
def mfa_status(request):
    """Pro's ``mfa/status`` contract."""
    return JsonResponse(mfa.status_payload(request.user))


@csrf_protect
@require_POST
def mfa_setup(request):
    """Step 1: after the current password, a new secret kept (encrypted) in the session only, and its QR code."""
    forced = _forced(request)
    if mfa.is_enrolled(request.user):
        messages.add_message(request, messages.ERROR, _("Multi-factor authentication is already set up."),
                             extra_tags="alert-danger")
        return redirect("pro_mfa_settings")
    form = ReauthForm(request.POST)
    error = None
    if mfa.rate_limited(request, request.user):
        error = TOO_MANY
    elif not form.is_valid() or not _reauthenticated(request, form.cleaned_data["password"]):
        error = WRONG_PASSWORD
    if error is not None:
        if forced:
            return _render_step(request, "start", {"reauth_form": ReauthForm(), "error": error}, forced=True,
                                status=400)
        messages.add_message(request, messages.ERROR, error, extra_tags="alert-danger")
        return redirect("pro_mfa_settings")
    secret = mfa.new_secret()
    mfa.store_pending_secret(request, secret)
    return _render_step(request, "setup", _setup_context(request, secret, CodeForm()), forced=forced)


@csrf_protect
@require_POST
def mfa_verify(request):
    """Step 2: a code from the pending secret enables MFA; the recovery codes are shown this once."""
    forced = _forced(request)
    secret = mfa.pending_secret(request)
    if secret is None:
        messages.add_message(request, messages.ERROR, _("Start the set-up again."), extra_tags="alert-danger")
        return redirect("pro_mfa_forced_setup" if forced else "pro_mfa_settings")
    form = CodeForm(request.POST)
    error = None
    codes = None
    if mfa.rate_limited(request, request.user):
        error = TOO_MANY
    elif not form.is_valid():
        error = WRONG_CODE
    else:
        try:
            codes = mfa.enable(request.user, secret, form.cleaned_data["code"])
        except mfa.MFAError as e:
            error = str(e)
    if error is not None:
        return _render_step(request, "setup", {**_setup_context(request, secret, CodeForm()), "error": error},
                            forced=forced, status=400)
    continue_url = _next_url(request) if forced else reverse("pro_mfa_settings")
    mfa.mark_verified(request)
    logger.info("MFA enabled by user %s", request.user.pk)
    return _render_step(request, "codes", {"codes": codes, "continue_url": continue_url}, forced=forced)


@csrf_protect
@require_POST
def mfa_regenerate(request):
    """New recovery codes, after a current authenticator code (a recovery code is not enough)."""
    if not mfa.is_enrolled(request.user):
        return redirect("pro_mfa_settings")
    form = CodeForm(request.POST)
    if mfa.rate_limited(request, request.user):
        error = TOO_MANY
    elif not form.is_valid() or not mfa.verify_second_factor(request.user, form.cleaned_data["code"],
                                                             allow_recovery=False):
        error = _("Enter a current code from your authenticator app.")
    else:
        codes = mfa.issue_recovery_codes(request.user)
        return _render_step(request, "codes", {"codes": codes, "continue_url": reverse("pro_mfa_settings")},
                            forced=False)
    messages.add_message(request, messages.ERROR, error, extra_tags="alert-danger")
    return redirect("pro_mfa_settings")


@csrf_protect
@require_POST
def mfa_disable(request):
    form = CodeForm(request.POST)
    if mfa.rate_limited(request, request.user):
        messages.add_message(request, messages.ERROR, TOO_MANY, extra_tags="alert-danger")
    elif form.is_valid() and mfa.disable(request.user, form.cleaned_data["code"]):
        messages.add_message(request, messages.SUCCESS, _("Multi-factor authentication is now disabled."),
                             extra_tags="alert-success")
    else:
        messages.add_message(request, messages.ERROR, WRONG_CODE, extra_tags="alert-danger")
    return redirect("pro_mfa_settings")


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------

@csrf_protect
@require_http_methods(["GET", "POST"])
def mfa_challenge(request):
    if request.session.get(SESSION_STATE) != CHALLENGE:
        return redirect(_next_url(request))
    form = CodeForm(request.POST or None)
    error = None
    if request.method == "POST":
        user = request.user
        factor = mfa.factor_of(request.POST.get("code", ""))  # the ledger keeps the factor, never the code
        try:
            limited = mfa.rate_limited(request, user)
        except Ratelimited:
            ledger.record_sign_in(request, "mfa", factor, "failure", user=user, error="rate_limited")
            raise
        if limited:
            ledger.record_sign_in(request, "mfa", factor, "failure", user=user, error="rate_limited")
            error = TOO_MANY
        elif form.is_valid() and mfa.verify_second_factor(user, form.cleaned_data["code"]):
            target = _next_url(request)
            mfa.mark_verified(request)
            logger.info("MFA challenge passed by user %s", user.pk)
            ledger.record_sign_in(request, "mfa", factor, "success", user=user)
            return redirect(target)
        else:
            ledger.record_sign_in(request, "mfa", factor, "failure", user=user, error="wrong_code")
            failures = request.session.get(SESSION_FAILURES, 0) + 1
            request.session[SESSION_FAILURES] = failures
            logger.warning("Wrong MFA code %s of %s for user %s from %s", failures, MAX_CHALLENGE_FAILURES, user.pk,
                           request.META.get("REMOTE_ADDR"))
            if failures >= MAX_CHALLENGE_FAILURES:
                logout(request)
                messages.add_message(request, messages.ERROR, _("Too many wrong codes. Sign in again."),
                                     extra_tags="alert-danger")
                return redirect("login")
            error = WRONG_CODE
    return render(request, "pro/identity/mfa_challenge.html", {"form": form, "error": error,
                                                               "next": _next_url(request)},
                  status=400 if error else 200)


@csrf_protect
@require_GET
def mfa_forced_setup(request):
    if not _forced(request):
        return redirect(_next_url(request))
    return _render_step(request, "start", {"reauth_form": ReauthForm()}, forced=True)


# ---------------------------------------------------------------------------
# Administrator reset
# ---------------------------------------------------------------------------

def reset_allowed(acting_user, target_id):
    return bool(acting_user.is_superuser and target_id != acting_user.pk and MFASettings.get().admin_reset_enabled)


@require_POST
def mfa_reset(request, uid):
    if not reset_allowed(request.user, uid):
        raise PermissionDenied
    target = get_object_or_404(Dojo_User, pk=uid)
    if mfa.reset(target, request.user):
        messages.add_message(request, messages.SUCCESS,
                             _("Multi-factor authentication was reset for %(user)s, who has been notified.")
                             % {"user": target.username}, extra_tags="alert-success")
    else:
        messages.add_message(request, messages.INFO,
                             _("%(user)s has no multi-factor authentication set up. Nothing was changed.")
                             % {"user": target.username}, extra_tags="alert-info")
    return redirect(_next_url(request, reverse("view_user", args=(uid,))))


class MFAResetAPIView(APIView):

    """POST /api/v2/users/{id}/reset_mfa/ (superuser, not self, Administrator MFA Reset on) -> {"removed": bool}."""

    permission_classes = (IsAuthenticated,)
    renderer_classes = (JSONRenderer,)
    schema = None  # not part of the generated REST API schema, like McpEndpoint

    def post(self, request, pk):
        if not reset_allowed(request.user, pk):
            raise drf_exceptions.PermissionDenied
        target = get_object_or_404(Dojo_User, pk=pk)
        return Response({"removed": mfa.reset(target, request.user)})
