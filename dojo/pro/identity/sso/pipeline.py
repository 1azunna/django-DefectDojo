"""
Pro's SSO pipeline steps (SOCIAL_AUTH_PIPELINE in settings.dist.py lists them between social-core's own).

Linking rule (owner's decision):
- Once linked, an identity is found by the provider's stable uid only (social-core's ``social_user``).
- Usernames are compared under one normalization (``normalize_username``: NFKC and casefold). On a first sign-in,
  an existing account is linked when it is the only account whose username matches the provider's username under
  that normalization, and that username also equals it exactly (the login form compares usernames exactly). A
  look-alike match (case or Unicode form) or more than one match is refused. The same normalization decides whether
  a new account's username collides. A
  username that comes from an email claim needs ``email_verified: true`` from the provider. Superuser and staff
  accounts, inactive accounts and accounts already linked to another identity of the same provider are never linked.
- With no account to link, one is created only when Login Settings' Create User on Successful Login is on. It gets
  no global role, no group and no permission.
- A session that is already signed in never links an identity to its account here.
- An identity whose account was deleted (an ``SSOIdentityTombstone``, recorded by signals.py) is never linked by
  username again.

Every refusal raises a social-core exception; the sign-in views turn each one into the same generic message and
roll back everything the pipeline wrote.
"""
import logging
import re
import unicodedata

from social_core.exceptions import AuthAssociationError, AuthPolicyError

from dojo.pro.identity import providers

logger = logging.getLogger(__name__)

# Keys of the token response that the pipeline's ``response`` also carries: never claims
TOKEN_RESPONSE_KEYS = frozenset({"access_token", "refresh_token", "id_token", "token_type", "expires_in", "scope"})
EMAIL_CLAIMS = frozenset({"email"})
# Where each provider's username comes from (OIDC: its claim mapping, else preferred_username)
USERNAME_CLAIMS = {"google": "email", "azuread": "upn", "okta": "preferred_username",
                   "keycloak": "preferred_username", "gitlab": "username", "github_enterprise": "login",
                   "auth0": "nickname"}
_USERNAME_CHARS = re.compile(r"[\w@.+_-]")


def sanitize_username(username):
    """Upstream's rule: keep letters, digits and @ . + _ - only."""
    return "".join(filter(_USERNAME_CHARS.match, str(username or "")))[:150]


def normalize_username(username):
    """NFKC, casefold, NFKC again (casefolding can leave a string that NFKC changes): stable under repetition."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", str(username or "")).casefold())


def accounts_matching(username):
    """``[(id, username)]`` of every account whose username equals ``username`` under normalize_username."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    target = normalize_username(username)
    if not target:
        return []
    # Python, not SQL: PostgreSQL's lower() is not casefold, and normalize() depends on the server encoding
    return [(pk, name) for pk, name in Dojo_User.objects.values_list("id", "username").iterator()
            if normalize_username(name) == target]


def claims_of(backend, response):
    """The validated ID token's claims (OIDC) over the userinfo / provider response, without token fields."""
    claims = {key: value for key, value in (response or {}).items() if key not in TOKEN_RESPONSE_KEYS}
    id_token = getattr(backend, "id_token", None)
    if isinstance(id_token, dict):
        claims.update(id_token)
    return claims


def _key(backend):
    return getattr(backend, "pro_key", "")


def pro_apply_claim_mapping(backend, details, response, *args, **kwargs):
    """
    The username, email and names the pipeline uses. OIDC: each mapped claim feeds one field, and a mapped claim
    the provider did not send keeps the standard value. Other providers: their username claim (USERNAME_CLAIMS).
    """
    key = _key(backend)
    claims = claims_of(backend, response)
    details = dict(details)
    username_claim = USERNAME_CLAIMS.get(key, "preferred_username")
    if key == providers.OIDC:
        row = providers.saved_rows().get(key) or {}
        for mapping in row.get("claim_mapping") or ():
            claim, field = mapping.get("claim"), mapping.get("field")
            value = claims.get(claim)
            if field in dict(providers.CLAIM_FIELDS) and isinstance(value, str) and value.strip():
                details[field] = value.strip()
                if field == "username":
                    username_claim = claim
    elif username_claim in claims and isinstance(claims[username_claim], str):
        details["username"] = claims[username_claim]
    return {"details": details, "pro_username_claim": username_claim}


def _refuse(backend, reason, code="identity_in_use"):
    logger.warning("SSO sign-in with %s refused: %s", getattr(backend, "name", "?"), reason)
    raise AuthAssociationError(backend, code=code, stage="pipeline")


def pro_associate_existing_user(backend, details, response, *args, user=None, social=None, pro_username_claim="",
                                uid=None, **kwargs):
    if user is not None:
        if social is None:
            _refuse(backend, "a signed-in session cannot link an identity")
        return None
    from dojo.pro.identity.models import SSOIdentityTombstone  # noqa: PLC0415 -- lazy import, app registry

    if uid is not None and SSOIdentityTombstone.objects.filter(provider=backend.name, uid=str(uid)).exists():
        _refuse(backend, "the identity belonged to a deleted account", code="identity_deleted")
    username = details.get("username") or ""
    if not username:
        return None
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    matches = accounts_matching(username)
    if not matches:
        return None
    if len(matches) > 1:
        _refuse(backend, "more than one account matches the username after normalization")
    existing_id, existing_username = matches[0]
    if existing_username != username:
        _refuse(backend, "only a look-alike username (case or Unicode form) matches")
    existing = Dojo_User.objects.get(pk=existing_id)
    if pro_username_claim in EMAIL_CLAIMS and claims_of(backend, response).get("email_verified") is not True:
        _refuse(backend, "the username comes from an unverified email claim")
    if existing.is_superuser or existing.is_staff:
        _refuse(backend, "superuser and staff accounts are never linked automatically")
    if not existing.is_active:
        _refuse(backend, "the matching account is inactive")
    if existing.social_auth.filter(provider=backend.name).exists():
        _refuse(backend, "the matching account is linked to another identity of this provider")
    return {"user": existing, "is_new": False}


def pro_create_user(strategy, details, backend, *args, user=None, **kwargs):
    if user is not None:
        return None
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.governance.services import effective_login_settings  # noqa: PLC0415 -- lazy import

    if not effective_login_settings().create_user:
        logger.warning("SSO sign-in with %s refused: no matching account and Create User is off", backend.name)
        raise AuthPolicyError(backend, code="authentication_disallowed", stage="pipeline")
    username = sanitize_username(details.get("username"))
    if not username or accounts_matching(username):
        _refuse(backend, "no usable username for a new account (empty, or it collides after normalization)")
    new_user = Dojo_User(username=username, email=(details.get("email") or "")[:254],
                         first_name=(details.get("first_name") or "")[:150],
                         last_name=(details.get("last_name") or "")[:150],
                         is_active=True, is_staff=False, is_superuser=False)
    new_user.set_unusable_password()
    new_user.save()
    logger.info("SSO sign-in with %s created user %s", backend.name, new_user.pk)
    return {"user": new_user, "is_new": True}


def pro_sync_groups(backend, *args, user=None, **kwargs):
    """Group mapping grants nothing while this instance runs legacy authorization (no RBAC mode): a no-op."""
    return


def pro_record_success(backend, *args, user=None, **kwargs):
    # The Login attempt ledger is not built on this instance; the sign-in is logged only
    logger.info("SSO sign-in with %s for user %s", backend.name, getattr(user, "pk", None))
