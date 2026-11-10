"""
LoginSettingsMiddleware: enforces the saved Login Settings on the login and password reset views.

Listed right after "dojo.middleware.LoginRequiredMiddleware" (one Pro: line in settings.dist.py). It acts in
process_view, where the URL is resolved, and only on the password sign-in views (is_password_login), the password
reset views and a GET of the login page (Auto-Redirect to the single enabled SSO provider), so every other request
costs nothing. Hiding the fields on the login page is not enforcement: the
refusal is here, server-side.
"""
import logging

from django.contrib.auth import authenticate
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.views import LoginView
from django.core.exceptions import NON_FIELD_ERRORS
from django.http import Http404
from django.shortcuts import render
from django_ratelimit.exceptions import Ratelimited

from dojo.decorators import dojo_ratelimit
from dojo.pro.governance import services
from dojo.pro.governance.constants import PASSWORD_LOGIN_OFF, PASSWORD_RESET_URL_NAMES
from dojo.pro.identity.sso import views as sso_views
from dojo.user.ui.views import login_password_ratelimit_key

logger = logging.getLogger(__name__)

FORCE_LOGIN_FORM = "force_login_form"


RATE_LIMITED = "rate_limited"
INVALID_CREDENTIALS = "invalid_credentials"
NOT_SUPERUSER = "not_superuser"
PASSWORD_LOGIN_OFF_ERROR = "password_login_off"  # noqa: S105 -- a ledger error code, not a password


def is_break_glass(request):
    """A request on ?force_login_form while password login is off (the only case break-glass applies)."""
    return FORCE_LOGIN_FORM in request.GET and not services.effective_login_settings().classic_auth_enabled


@dojo_ratelimit(key="post:username")
@dojo_ratelimit(key=login_password_ratelimit_key)
def break_glass_refusal(request):
    """
    Break-glass (owner's decision): with password login off, /login?force_login_form accepts the password of an
    active superuser only. Rate-limited per username and per password like login_view, with its own counters.
    Returns None when allowed, else why it is refused (for the login attempt ledger only; the user always gets the
    same refusal): RATE_LIMITED, INVALID_CREDENTIALS (an inactive account included) or NOT_SUPERUSER.
    """
    if getattr(request, "limited", False):  # over the limit while RATE_LIMITER_BLOCK is off
        return RATE_LIMITED
    user = authenticate(request, username=request.POST.get("username", ""), password=request.POST.get("password", ""))
    if user is None:
        return INVALID_CREDENTIALS
    return None if user.is_active and user.is_superuser else NOT_SUPERUSER


def record_refusal(request, kind, error):
    """A refused password sign-in in the login attempt ledger (never raises; no username unless it names an account)."""
    from dojo.pro.identity import ledger, sign_ins  # noqa: PLC0415 -- lazy import, import cycle

    ledger.record_sign_in(request, kind, sign_ins.password_route(request) or "login", "failure",
                          typed_username=request.POST.get("username", ""), error=error)


def refusal(request):
    """The one answer to every refused password sign-in: same status, template and message whatever the account."""
    form = AuthenticationForm(request)
    form.full_clean()  # unbound: leaves an empty error dict to add the refusal to
    form.errors[NON_FIELD_ERRORS] = form.error_class([str(PASSWORD_LOGIN_OFF)], error_class="nonfield")
    # The form carries the message, so it is shown even when Login Settings hide the fields
    return render(request, "dojo/login.html", {"form": form, "PRO_SHOW_LOGIN_FORM": True}, status=403)


def is_password_login(match, view_func):
    """
    A view that signs a user in with a username and password: upstream's ``login``, Django admin's ``admin:login``
    (mounted when DD_DJANGO_ADMIN_ENABLED), or any other LoginView. The API token endpoint and HTTP Basic are left to
    their DD_API_* settings, as the spec says.
    """
    if match is None:
        return False
    if match.url_name == "login" and (not match.namespace or match.app_name == "admin"):
        return True
    view_class = getattr(view_func, "view_class", None)
    return isinstance(view_class, type) and issubclass(view_class, LoginView)


class LoginSettingsMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        match = request.resolver_match
        name = match.url_name if match is not None and not match.namespace else None
        if request.method == "POST" and is_password_login(match, view_func):
            if services.effective_login_settings().classic_auth_enabled:
                return None
            if FORCE_LOGIN_FORM in request.GET:
                return self.break_glass(request)
            record_refusal(request, "password", PASSWORD_LOGIN_OFF_ERROR)
            return refusal(request)
        if name in PASSWORD_RESET_URL_NAMES and not services.effective_login_settings().forgot_password:
            raise Http404
        if request.method == "GET" and name == "login":
            # Auto-Redirect: straight on to the single enabled SSO provider (None: show the login page)
            return sso_views.auto_redirect(request)
        return None

    @staticmethod
    def break_glass(request):
        username = request.POST.get("username", "")[:150]
        address = request.META.get("REMOTE_ADDR")
        try:
            refused = break_glass_refusal(request)
        except Ratelimited:
            logger.warning("Break-glass password sign-in rate-limited for %r from %s", username, address)
            record_refusal(request, "break_glass", RATE_LIMITED)
            raise
        if refused is None:  # the sign-in itself is recorded by the ledger's user_logged_in receiver
            logger.info("Break-glass password sign-in allowed for superuser %r from %s", username, address)
            return None
        logger.warning("Break-glass password sign-in refused for %r from %s", username, address)
        record_refusal(request, "break_glass", refused)
        return refusal(request)
