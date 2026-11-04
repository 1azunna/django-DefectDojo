"""
LoginSettingsMiddleware: enforces the saved Login Settings on the login and password reset views.

Listed right after "dojo.middleware.LoginRequiredMiddleware" (one Pro: line in settings.dist.py). It acts in
process_view, where the URL is resolved, and only on the login and password reset views, so every other request
costs nothing. Hiding the fields on the login page is not enforcement: the refusal is here, server-side.
"""
import logging

from django.contrib.auth import authenticate
from django.contrib.auth.forms import AuthenticationForm
from django.core.exceptions import NON_FIELD_ERRORS
from django.http import Http404
from django.shortcuts import render
from django_ratelimit.exceptions import Ratelimited

from dojo.decorators import dojo_ratelimit
from dojo.pro.governance import services
from dojo.pro.governance.constants import PASSWORD_LOGIN_OFF, PASSWORD_RESET_URL_NAMES
from dojo.user.ui.views import login_password_ratelimit_key

logger = logging.getLogger(__name__)

FORCE_LOGIN_FORM = "force_login_form"


@dojo_ratelimit(key="post:username")
@dojo_ratelimit(key=login_password_ratelimit_key)
def break_glass_allowed(request):
    """
    Break-glass (owner's decision): with password login off, /login?force_login_form accepts the password of an
    active superuser only. Rate-limited per username and per password like login_view, with its own counters.
    """
    if getattr(request, "limited", False):  # over the limit while RATE_LIMITER_BLOCK is off
        return False
    user = authenticate(request, username=request.POST.get("username", ""), password=request.POST.get("password", ""))
    return bool(user is not None and user.is_active and user.is_superuser)


def refusal(request):
    """The one answer to every refused password sign-in: same status, template and message whatever the account."""
    form = AuthenticationForm(request)
    form.full_clean()  # unbound: leaves an empty error dict to add the refusal to
    form.errors[NON_FIELD_ERRORS] = form.error_class([str(PASSWORD_LOGIN_OFF)], error_class="nonfield")
    # The form carries the message, so it is shown even when Login Settings hide the fields
    return render(request, "dojo/login.html", {"form": form, "PRO_SHOW_LOGIN_FORM": True}, status=403)


class LoginSettingsMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        match = request.resolver_match
        name = match.url_name if match is not None and not match.namespace else None
        if name == "login" and request.method == "POST":
            if services.effective_login_settings().classic_auth_enabled:
                return None
            if FORCE_LOGIN_FORM in request.GET:
                return self.break_glass(request)
            return refusal(request)
        if name in PASSWORD_RESET_URL_NAMES and not services.effective_login_settings().forgot_password:
            raise Http404
        return None

    @staticmethod
    def break_glass(request):
        username = request.POST.get("username", "")[:150]
        address = request.META.get("REMOTE_ADDR")
        try:
            allowed = break_glass_allowed(request)
        except Ratelimited:
            logger.warning("Break-glass password sign-in rate-limited for %r from %s", username, address)
            raise
        if allowed:
            logger.info("Break-glass password sign-in allowed for superuser %r from %s", username, address)
            return None
        logger.warning("Break-glass password sign-in refused for %r from %s", username, address)
        return refusal(request)
