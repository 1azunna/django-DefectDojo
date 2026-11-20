"""
Pro's SSO pipeline steps (SOCIAL_AUTH_PIPELINE in settings.dist.py lists them between social-core's own).

Linking rule (owner's decision: "Only link the account by email if it was existing on DefectDojo (non-SSO user)"):
- Once linked, an identity is found by the provider's stable uid only (social-core's ``social_user``).
- A username claim never links an existing account. On a first sign-in, an existing account is linked only by the
  email the provider vouches for (``provider_email``: per provider, VERIFIED_EMAIL_FLAG must be ``true``), and only
  when exactly one account has that email (trimmed, NFKC and casefold: ``normalize_email``) and that account is a
  local one: active, not superuser or staff, with no association with any provider and never linked to one (no
  ``SSOLinkedAccount``, which outlives a deleted association, and no ``SSOIdentityTombstone`` recording it).
  Any other match (unverified, more than one account, or an account that fails one of those) is refused.
- With no account matching the email, one is created only when Login Settings' Create User on Successful Login is
  on. It gets no global role and no permission (only the default group of new users and its group mapping, both
  RBAC mode only), and its username (the provider's username claim) may not
  collide with an existing one under ``normalize_username`` (NFKC and casefold).
- A session that is already signed in never links an identity to its account here.
- An identity whose association was deleted, on its own or with its account (an ``SSOIdentityTombstone``, recorded by
  signals.py), is refused before any account is looked up.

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
# Where each provider's username comes from (OIDC: its claim mapping, else preferred_username). It names a new
# account only: it never links an existing one
USERNAME_CLAIMS = {"google": "email", "azuread": "upn", "okta": "preferred_username",
                   "keycloak": "preferred_username", "gitlab": "username", "github_enterprise": "login",
                   "auth0": "nickname"}
_USERNAME_CHARS = re.compile(r"[\w@.+_-]")
# The claim that must be exactly true for the provider's ``email`` claim to link an account. Entra sends no
# email_verified: xms_edov (email domain owner verified) is an optional claim the app registration must add. GitLab
# and GitHub Enterprise send no flag (their verified-email lists are not read): their email never links
VERIFIED_EMAIL_FLAG = {"oidc": "email_verified", "google": "email_verified", "okta": "email_verified",
                       "keycloak": "email_verified", "auth0": "email_verified", "azuread": "xms_edov"}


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


def normalize_email(email):
    """normalize_username, then trimmed."""
    return normalize_username(email).strip()


def accounts_with_email(email):
    """Ids of every account whose email equals ``email`` under normalize_email."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    target = normalize_email(email)
    if not target:
        return []
    return [pk for pk, address in Dojo_User.objects.exclude(email="").values_list("id", "email").iterator()
            if normalize_email(address) == target]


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
    return {"details": details}


def provider_email(backend, details, response):
    """
    ``(email, verified)``: the provider's ``email`` claim (never another claim, such as Entra's upn) and whether its
    VERIFIED_EMAIL_FLAG is exactly true. Auth0's validated ID token reaches the pipeline as the details only.
    """
    key = _key(backend)
    source = details if key == "auth0" else claims_of(backend, response)
    email = source.get("email")
    if not isinstance(email, str) or not email.strip():
        return "", False
    flag = VERIFIED_EMAIL_FLAG.get(key)
    return email, flag is not None and source.get(flag) is True


def _refuse(backend, reason, code="identity_in_use"):
    logger.warning("SSO sign-in with %s refused: %s", getattr(backend, "name", "?"), reason)
    raise AuthAssociationError(backend, code=code, stage="pipeline")


def pro_associate_existing_user(backend, details, response, *args, user=None, social=None, uid=None, **kwargs):
    if user is not None:
        if social is None:
            _refuse(backend, "a signed-in session cannot link an identity")
        return None
    from dojo.pro.identity.models import (  # noqa: PLC0415 -- lazy import, app registry
        SSOIdentityTombstone,
        SSOLinkedAccount,
    )

    if uid is not None and SSOIdentityTombstone.objects.filter(provider=backend.name, uid=str(uid)).exists():
        _refuse(backend, "the identity belonged to a deleted account", code="identity_deleted")
    email, verified = provider_email(backend, details, response)
    matches = accounts_with_email(email)
    if not matches:
        return None  # pro_create_user decides
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    if not verified:
        _refuse(backend, "the email matches an account but the provider does not vouch for it")
    if len(matches) > 1:
        _refuse(backend, "more than one account has the email")
    existing = Dojo_User.objects.get(pk=matches[0])
    if existing.is_superuser or existing.is_staff:
        _refuse(backend, "superuser and staff accounts are never linked automatically")
    if not existing.is_active:
        _refuse(backend, "the matching account is inactive")
    # The marker, and (defence in depth) a tombstone recording the account: either means it was SSO-linked once
    if (existing.social_auth.exists() or SSOLinkedAccount.objects.filter(user_id=existing.pk).exists()
            or SSOIdentityTombstone.objects.filter(user_id=existing.pk).exists()):
        _refuse(backend, "the matching account is not a local account (it has or had an SSO identity)")
    return {"user": existing, "is_new": False}


def pro_create_user(strategy, details, backend, *args, user=None, **kwargs):
    if user is not None:
        return None
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.governance.services import effective_login_settings  # noqa: PLC0415 -- lazy import

    if not effective_login_settings().create_user:
        logger.warning("SSO sign-in with %s refused: no matching account and Create User is off", backend.name)
        raise AuthPolicyError(backend, code="authentication_disallowed", stage="pipeline")
    claimed = details.get("username")
    username = sanitize_username(claimed)
    # The claim as sent and the username it becomes: a look-alike of an existing account is refused either way
    if not username or accounts_matching(username) or accounts_matching(claimed):
        _refuse(backend, "no usable username for a new account (empty, or it collides after normalization)")
    new_user = Dojo_User(username=username, email=(details.get("email") or "")[:254],
                         first_name=(details.get("first_name") or "")[:150],
                         last_name=(details.get("last_name") or "")[:150],
                         is_active=True, is_staff=False, is_superuser=False)
    new_user.set_unusable_password()
    new_user.save()
    logger.info("SSO sign-in with %s created user %s", backend.name, new_user.pk)
    return {"user": new_user, "is_new": True}


def pro_sync_groups(backend, *args, user=None, response=None, **kwargs):
    """
    The provider's group mapping (``dojo.pro.rbac.identity_sync``): only with RBAC mode on and Enable Group Mapping
    ticked; the user's groups come from the claim named Group Claim Name (ID token over userinfo). A no-op otherwise.
    """
    from dojo.pro.rbac import identity_sync, mode  # noqa: PLC0415 -- lazy import, app registry

    key = _key(backend)
    if not mode.enabled() or user is None or not key:
        return
    row = providers.saved_rows().get(key) or {}
    if not row.get("group_mapping_enabled"):
        return
    claims = claims_of(backend, response)
    identity_sync.sync_groups(key, user, identity_sync.reported_groups(claims.get(row.get("group_claim") or "")))


def pro_record_success(backend, *args, user=None, response=None, uid=None, is_new=False, **kwargs):
    """
    The successful attempt in the ledger. Its details (the uid and the provider's claims, never a token) are kept
    only while the provider's debug capture is on (ledger.record_login_attempt).
    """
    from dojo.pro.identity import ledger  # noqa: PLC0415 -- lazy import, app registry

    ledger.record_login_attempt(backend.strategy.request, _key(backend) or backend.name, "success", user=user,
                                details={"uid": uid, "is_new": bool(is_new), "claims": claims_of(backend, response)})
