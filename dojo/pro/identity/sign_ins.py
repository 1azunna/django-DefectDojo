"""
The ledger's receivers of Django's ``user_logged_in`` and ``user_login_failed`` (connected in signals.py): which
sign-in a request is, and its row.

Only requests to a password sign-in view (``login``, ``admin:login``: governance's ``is_password_login``) and to
api-token-auth are recorded here; a signal without a resolved request (the test client, management commands, an
``authenticate`` outside a sign-in view such as MFA's re-authentication) is not a sign-in attempt. SSO sign-ins are
recorded by the pipeline (sso/pipeline.py), and refusals that never reach ``authenticate`` by their own code:
LoginSettingsMiddleware (password login off, every break-glass refusal), the MFA challenge, MFAAuthTokenSerializer
and the MCP consent view.
"""
from functools import wraps

from dojo.pro.identity import ledger
from dojo.pro.identity.sso.ldap_auth import BACKEND_PATH as LDAP_BACKEND

API_TOKEN_URL_NAME = "api-token-auth"  # noqa: S105 -- a URL name, not a token
API_TOKEN_BACKEND = "api-token-auth"  # noqa: S105 -- a ledger backend value, not a token
INVALID_CREDENTIALS = "invalid_credentials"
# Set on the request once user_login_failed recorded it, so MFAAuthTokenSerializer does not record it again
RECORDED = "pro_ledger_failure_recorded"


def _never_raises(receiver):
    @wraps(receiver)
    def wrapped(*args, **kwargs):
        try:
            receiver(*args, **kwargs)
        except Exception:
            ledger.log_failure("Could not record a sign-in attempt")
    return wrapped


def _match(request):
    return getattr(request, "resolver_match", None) if request is not None else None


def password_route(request):
    """``"admin"`` or ``"login"`` for a request to a password sign-in view, else None."""
    from dojo.pro.governance.middleware import is_password_login  # noqa: PLC0415 -- lazy import, import cycle

    match = _match(request)
    if match is None or not is_password_login(match, match.func):
        return None
    return "admin" if match.app_name == "admin" else "login"


def is_api_token_request(request):
    match = _match(request)
    return match is not None and not match.namespace and match.url_name == API_TOKEN_URL_NAME


def password_kind(request):
    from dojo.pro.governance.middleware import is_break_glass  # noqa: PLC0415 -- lazy import, import cycle
    from dojo.pro.identity.models import LoginAttempt  # noqa: PLC0415 -- lazy import, app registry

    return LoginAttempt.BREAK_GLASS if is_break_glass(request) else LoginAttempt.PASSWORD


@_never_raises
def signed_in(request, user):
    """A password or break-glass sign-in that succeeded."""
    from dojo.pro.identity.models import LoginAttempt  # noqa: PLC0415 -- lazy import, app registry

    route = password_route(request)
    if route is not None and getattr(user, "backend", "") != LDAP_BACKEND:  # LDAP records its own (backend ldap)
        ledger.record_sign_in(request, password_kind(request), route, LoginAttempt.SUCCESS, user=user)


@_never_raises
def sign_in_failed(request, credentials):
    """
    Wrong credentials (or an inactive account) at a password sign-in view or api-token-auth. Break-glass refusals are
    LoginSettingsMiddleware's to record: it knows why it refused.
    """
    from dojo.pro.identity.models import LoginAttempt  # noqa: PLC0415 -- lazy import, app registry

    typed = (credentials or {}).get("username")
    if is_api_token_request(request):
        kind, route = LoginAttempt.API_TOKEN, API_TOKEN_BACKEND
    else:
        route = password_route(request)
        if route is None or password_kind(request) == LoginAttempt.BREAK_GLASS:
            return
        kind = LoginAttempt.PASSWORD
    ledger.record_sign_in(request, kind, route, LoginAttempt.FAILURE, typed_username=typed,
                          error=INVALID_CREDENTIALS)
    setattr(request, RECORDED, True)
