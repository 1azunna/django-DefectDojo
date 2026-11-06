"""
The SSO sign-in views, served as ``social:begin`` (``login/<backend>/``) and ``social:complete``
(``complete/<backend>/``) in place of social_django's own URL module (sso/urls.py).

- A provider that is not enabled is 404 at both, before social-auth runs.
- begin is POST-only with CSRF (as social_django 7's own view). ``next`` is kept only when it stays on this site; a
  session that is already signed in goes straight to it.
- Both are rate-limited per client address, and complete also per provider and client address
  (constants.SSO_RATE_*): over a limit, 429 on the login page before the identity provider is called.
- complete runs the whole pipeline in one transaction. Any failure (a refused, denied, forged or expired sign-in, a
  refusal of the linking rules, or any other exception, whose type and stack frames are logged) rolls back every account change, is recorded in Diagnostics, and sends
  the browser to the login page with one generic message, never the provider's own error text.
- ``auto_redirect(request)`` answers the login page while Login Settings' Auto-Redirect is on and exactly one
  provider is enabled: a page that posts to that provider's begin URL, keeping ``next``.
"""
import logging
import traceback

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.forms import AuthenticationForm
from django.db import transaction
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme, urlencode
from django.utils.translation import gettext as _
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django_ratelimit import ALL
from django_ratelimit.core import is_ratelimited
from social_core.exceptions import SocialAuthBaseException
from social_django import views as social_views

from dojo.pro.identity import providers
from dojo.pro.identity.constants import (
    SSO_RATE_GROUP_IP,
    SSO_RATE_GROUP_PROVIDER,
    SSO_RATE_PER_IP,
    SSO_RATE_PER_PROVIDER,
    SSO_TOO_MANY,
)

logger = logging.getLogger(__name__)

NEXT = "next"
# Set when a sign-in failed, so the login page shows the message instead of auto-redirecting into the provider again
SESSION_SSO_FAILED = "pro_sso_failed"
FORCE_LOGIN_FORM = "force_login_form"


def safe_next(request, target):
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return target
    return ""


def _enabled_or_404(backend):
    state = providers.enabled_state_for_backend(backend)
    if state is None:
        raise Http404
    return state


def failure_message(state):
    # The spec's wording, the right-pointing angle quote included
    message = _("Sign-in with %(provider)s failed. Ask an administrator to check Connect › Diagnostics.")  # noqa: RUF001
    return message % {"provider": state.name}


def _client_ip(request):
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    return forwarded.split(",")[0].strip() or request.META.get("REMOTE_ADDR") or None


def _throttled(request, state, *, per_provider=False):
    """
    A 429 login page when this address is over its limit (or, at complete, over its limit for this provider); else
    None. Every bucket is keyed by the client address (django-ratelimit's "ip" key): a bucket shared by all clients
    would let one client lock everyone else out, and nothing the request claims is used before the provider verified
    it.
    """
    limited = is_ratelimited(request=request, group=SSO_RATE_GROUP_IP, key="ip", rate=SSO_RATE_PER_IP, method=ALL,
                             increment=True)
    if per_provider:
        limited = is_ratelimited(request=request, group=f"{SSO_RATE_GROUP_PROVIDER}.{state.backend_name}", key="ip",
                                 rate=SSO_RATE_PER_PROVIDER, method=ALL, increment=True) or limited
    if not limited:
        return None
    logger.warning("SSO sign-in with %s rate-limited from %s", state.backend_name, request.META.get("REMOTE_ADDR"))
    request.session[SESSION_SSO_FAILED] = True
    messages.add_message(request, messages.ERROR, SSO_TOO_MANY, extra_tags="alert-danger")
    return render(request, "dojo/login.html", {"form": AuthenticationForm(request)}, status=429)


def _failed(request, state, error, signed_in_before):
    from dojo.pro.diagnostics.constants import Source, Status, Trigger  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- lazy import, app registry

    code = getattr(error, "code", "") or type(error).__name__
    stage = getattr(error, "stage", "") or ""
    # Never the exception text: it can carry the provider's own error description
    logger.warning("SSO sign-in with %s failed: %s (code=%s, stage=%s)", state.backend_name, type(error).__name__,
                   code, stage)
    record_event(source=Source.SSO, operation="login", status=Status.FAILED, provider=state.name,
                 summary=f"Sign-in with {state.name} failed ({code})", trigger=Trigger.UI,
                 detail={"backend": state.backend_name, "code": code, "stage": stage, "error": type(error).__name__},
                 remote_ip=_client_ip(request))
    if request.user.is_authenticated and request.user.pk != signed_in_before:
        logout(request)  # the account changes were rolled back: never keep a session for them
    request.session[SESSION_SSO_FAILED] = True
    messages.add_message(request, messages.ERROR, failure_message(state), extra_tags="alert-danger")
    target = safe_next(request, request.session.get(NEXT, ""))
    login_url = reverse("login")
    return HttpResponseRedirect(f"{login_url}?{urlencode({NEXT: target})}" if target else login_url)


def _unexpected(state, error):
    """Log an error that is not social-auth's own: its type and stack frames, never its text or local values."""
    logger.error("Unexpected %s during SSO sign-in with %s:\n%s", type(error).__name__, state.backend_name,
                 "".join(traceback.format_tb(error.__traceback__)))


@never_cache
@require_POST
def begin(request, backend):
    state = _enabled_or_404(backend)
    if (throttled := _throttled(request, state)) is not None:
        return throttled
    target = safe_next(request, request.POST.get(NEXT, ""))
    if request.user.is_authenticated:
        return HttpResponseRedirect(target or settings.LOGIN_REDIRECT_URL)
    if request.POST.get(NEXT) and not target:
        data = request.POST.copy()
        del data[NEXT]
        request.POST = data
    try:
        return social_views.auth(request, backend)
    except SocialAuthBaseException as error:
        return _failed(request, state, error, None)
    except Exception as error:  # anything else ends the same way, never as a 500
        _unexpected(state, error)
        return _failed(request, state, error, None)


@never_cache
@csrf_exempt  # the provider's redirect carries no CSRF token: social-auth's state parameter is the check
def complete(request, backend):
    state = _enabled_or_404(backend)
    if (throttled := _throttled(request, state, per_provider=True)) is not None:
        return throttled
    signed_in_before = request.user.pk if request.user.is_authenticated else None
    try:
        with transaction.atomic():
            return social_views.complete(request, backend)
    except SocialAuthBaseException as error:
        return _failed(request, state, error, signed_in_before)
    except Exception as error:  # rolled back like a refusal, never a 500
        _unexpected(state, error)
        return _failed(request, state, error, signed_in_before)


def auto_redirect(request):
    """The auto-submitting page that starts the single enabled provider's sign-in, or None to show the login page."""
    from dojo.pro.governance.services import effective_login_settings  # noqa: PLC0415 -- lazy import

    if FORCE_LOGIN_FORM in request.GET or request.user.is_authenticated:
        return None
    if request.session.pop(SESSION_SSO_FAILED, False):
        return None
    policy = effective_login_settings()
    if not policy.saved or not policy.sso_login_auto_redirect:
        return None
    enabled = providers.enabled_sso_providers()
    if len(enabled) != 1:
        return None
    return render(request, "pro/identity/sso_redirect.html", {
        "provider": enabled[0], "next": safe_next(request, request.GET.get(NEXT, ""))})
