"""Template context for the login page from the saved Login Settings (one Pro: line in settings.dist.py)."""
import contextlib
import time

from django.conf import settings

from dojo.pro.governance import services
from dojo.pro.identity.providers import enabled_sso_providers

FORCE_LOGIN_FORM = "force_login_form"


def login_settings(request):
    """
    Listed after upstream's session_expiry_notification, so these keys override it and globalize_vars.

    The login settings are read only to render the login page (at most one query, request-scoped cache); every
    other page gets the defaults that leave login.html as upstream renders it.
    """
    context = {"PRO_SHOW_LOGIN_FORM": True, "PRO_PASSWORD_LOGIN": True}
    user = getattr(request, "user", None)
    if user is not None and user.is_authenticated and hasattr(request, "session"):
        # The session's own expiry: a saved Session Age is set on it at sign-in; without one this equals
        # SESSION_COOKIE_AGE, which is what upstream computes from. Errors leave upstream's value, as upstream does.
        with contextlib.suppress(Exception):
            last_activity = request.session.get("_last_activity", time.time())
            context["session_notify_time"] = (last_activity + request.session.get_expiry_age()
                                              - settings.SESSION_EXPIRE_WARNING)
    match = getattr(request, "resolver_match", None)
    if match is None or match.url_name != "login" or match.namespace:
        return context
    # The SSO buttons (pro/identity/_sso_buttons.html): every enabled provider, whatever the Login Settings say
    context["PRO_SSO_PROVIDERS"] = enabled_sso_providers()
    policy = services.effective_login_settings()
    if not policy.saved:
        return context
    force = FORCE_LOGIN_FORM in request.GET
    context.update({
        # The reset URLs exist only when DD_FORGOT_PASSWORD was true at start-up: never offer more than that
        "FORGOT_PASSWORD": bool(settings.FORGOT_PASSWORD) and policy.forgot_password,
        "PRO_SHOW_LOGIN_FORM": policy.show_login_fields or force,
        "PRO_PASSWORD_LOGIN": policy.classic_auth_enabled or force,
    })
    return context
