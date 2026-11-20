"""Receivers of the identity app (connected in apps.py)."""
import logging

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.core.exceptions import PermissionDenied
from django.db.models import QuerySet
from django.db.models.signals import post_delete, post_save, pre_delete, pre_save
from django.dispatch import receiver
from django.utils import timezone
from rest_framework import exceptions as drf_exceptions
from rest_framework.authtoken.models import Token
from social_django.models import UserSocialAuth

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Dojo_User
from dojo.pro.identity import mfa, providers, service_users, sign_ins
from dojo.pro.identity.constants import SERVICE_OSS_TOKEN_REFUSED, SERVICE_SIGN_IN_REFUSED, SETTINGS_CACHE_KEY
from dojo.pro.identity.models import (
    IdentityProviderConfig,
    LdapIdentity,
    MFADevice,
    MFASettings,
    SamlIdentity,
    SSOIdentityTombstone,
    SSOLinkedAccount,
)

logger = logging.getLogger(__name__)

# Service users (P4 4.1). Connected before the sign-in receivers below, so a refused sign-in is never recorded as a
# success or given an MFA state.
ACCOUNT_RULE_FIELDS = frozenset({"password", "email", "is_staff", "is_superuser"})


class ServiceUserRefused(drf_exceptions.PermissionDenied, PermissionDenied):

    """403 from the REST API (DRF) and from Django views alike; a caller catching DRF's PermissionDenied sees it too."""


@receiver(user_logged_in, dispatch_uid="pro_identity_service_user_sign_in")
def refuse_service_user_sign_in(sender, request, user, **kwargs):
    """
    Every session sign-in (the login page with or without force_login_form, Django admin, SSO, remote user, the test
    client's force_login) goes through django.contrib.auth.login, which sends user_logged_in: a service user's new
    session is emptied, and the sign-in fails with 403. A service user has no usable password, so this is the second
    line, after the password check itself.
    """
    if not service_users.is_service_user(user):
        return
    logger.warning("Sign-in refused for service user %s", user.pk)
    if request is not None and hasattr(request, "session"):
        request.session.flush()
        request.user = AnonymousUser()
    raise ServiceUserRefused(str(SERVICE_SIGN_IN_REFUSED))


@receiver(pre_save, sender=settings.AUTH_USER_MODEL, dispatch_uid="pro_identity_service_user_rules_user")
@receiver(pre_save, sender=Dojo_User, dispatch_uid="pro_identity_service_user_rules_dojo_user")
def keep_service_user_rules(sender, instance, update_fields=None, **kwargs):
    """
    A service user never gets a usable password, an email or the staff or superuser flag, whatever form or API saves
    it (the OSS user pages, Django admin, a password reset). One query per save that may change those fields.
    """
    if instance.pk is None or (update_fields is not None and not ACCOUNT_RULE_FIELDS & set(update_fields)):
        return
    if service_users.is_service_user(instance.pk):
        service_users.enforce_account_rules(instance)


@receiver(pre_save, sender=Token, dispatch_uid="pro_identity_service_user_no_oss_token")
def refuse_oss_token(sender, instance, **kwargs):
    """
    A service user never holds an OSS API token (the Users page's Reset API Token, the users API's reset_api_token,
    the force_token_reset command, Django admin): its own ddsu_ token is managed on the Service Users page.
    """
    if service_users.is_service_user(instance.user_id):
        raise ServiceUserRefused(str(SERVICE_OSS_TOKEN_REFUSED))


@receiver(pre_save, sender=UserSocialAuth, dispatch_uid="pro_identity_service_user_no_sso")
def refuse_sso_association(sender, instance, **kwargs):
    """A service user is never linked to an SSO identity (the SSO views roll the sign-in back and refuse it)."""
    if service_users.is_service_user(instance.user_id):
        raise ServiceUserRefused(str(SERVICE_SIGN_IN_REFUSED))


@receiver(user_logged_in, dispatch_uid="pro_identity_mfa_sign_in")
def start_mfa_session(sender, request, user, **kwargs):
    """
    Every sign-in (the login page, Django admin, break-glass) decides what the new session still owes: a code
    ("challenge") when the user has MFA, set-up ("setup") when it is required globally and they have none.
    """
    if request is not None and hasattr(request, "session"):
        mfa.start_session(request, user, sign_in=True)


@receiver(user_logged_in, dispatch_uid="pro_identity_ledger_signed_in")
def record_signed_in(sender, request, user, **kwargs):
    """A password or break-glass sign-in, in the login attempt ledger (sign_ins.py; never raises)."""
    sign_ins.signed_in(request, user)


@receiver(user_login_failed, dispatch_uid="pro_identity_ledger_sign_in_failed")
def record_sign_in_failed(sender, credentials, request=None, **kwargs):
    """Wrong credentials at a password sign-in view or api-token-auth, in the ledger. Django cleanses ``credentials``."""
    sign_ins.sign_in_failed(request, credentials)


@receiver(post_save, sender=MFASettings, dispatch_uid="pro_identity_mfa_settings_saved")
@receiver(post_delete, sender=MFASettings, dispatch_uid="pro_identity_mfa_settings_deleted")
def drop_cached_mfa_settings(sender, **kwargs):
    invalidate_dojo_settings_cache(SETTINGS_CACHE_KEY)
    mfa.forget_settings_stamp()


@receiver(post_save, sender=MFADevice, dispatch_uid="pro_identity_mfa_device_saved")
@receiver(post_delete, sender=MFADevice, dispatch_uid="pro_identity_mfa_device_deleted")
def drop_mfa_stamp(sender, *, created=True, **kwargs):
    """A device added or removed changes the MFA stamp: this process evaluates "ok" sessions again at once."""
    if created:  # a save that only records the last used time step changes nothing
        mfa.forget_settings_stamp()


@receiver(post_save, sender=IdentityProviderConfig, dispatch_uid="pro_identity_sso_provider_saved")
@receiver(post_delete, sender=IdentityProviderConfig, dispatch_uid="pro_identity_sso_provider_deleted")
def drop_cached_provider_rows(sender, **kwargs):
    invalidate_dojo_settings_cache(providers.ROWS_CACHE_KEY)


@receiver(pre_delete, sender=settings.AUTH_USER_MODEL, dispatch_uid="pro_identity_sso_tombstone_user")
@receiver(pre_delete, sender=Dojo_User, dispatch_uid="pro_identity_sso_tombstone_dojo_user")
def tombstone_sso_identities(sender, instance, **kwargs):
    """
    A deleted user's SSO identities (provider + uid) are kept as tombstones, inside the delete's transaction: the
    pipeline refuses them before looking up any account (sso/pipeline.py). The sender is the class deleted, so both the user
    model and its Dojo_User proxy are connected.
    """
    identities = list(instance.social_auth.values_list("provider", "uid"))
    identities += [("saml", key) for key in SamlIdentity.objects.filter(user_id=instance.pk)
                   .values_list("identity_key", flat=True)]
    identities += [("ldap", key) for key in LdapIdentity.objects.filter(user_id=instance.pk)
                   .values_list("identity_key", flat=True)]
    if identities:
        SSOIdentityTombstone.objects.bulk_create(
            [SSOIdentityTombstone(provider=provider, uid=uid, user_id=instance.pk, username=instance.username[:150])
             for provider, uid in identities], ignore_conflicts=True)


@receiver(post_save, sender=UserSocialAuth, dispatch_uid="pro_identity_sso_linked_account")
def mark_sso_linked_account(sender, instance, created, **kwargs):
    """
    An account given an association is marked SSO-linked for good (SSOLinkedAccount, kept when the association is
    deleted): the pipeline never links it by email again. The first association's provider is kept.
    """
    if created:
        SSOLinkedAccount.objects.get_or_create(user_id=instance.user_id, defaults={"provider": instance.provider})


@receiver(pre_delete, sender=UserSocialAuth, dispatch_uid="pro_identity_sso_tombstone_association")
def tombstone_sso_association(sender, instance, origin=None, **kwargs):
    """
    A deleted association (disconnect, admin, ORM or queryset delete; queryset deletes send pre_delete per row) leaves
    its identity's tombstone, inside the delete's transaction, so that identity is refused from then on. Its account
    is marked SSO-linked too, before the row is gone, in case the association was made without post_save
    (bulk_create); not when the account itself is being deleted (a marker made now would outlive it).
    """
    origin_model = origin.model if isinstance(origin, QuerySet) else type(origin)
    if not issubclass(origin_model, get_user_model()):
        SSOLinkedAccount.objects.get_or_create(user_id=instance.user_id, defaults={
            "provider": instance.provider, "first_linked_at": instance.created or timezone.now()})
    username = Dojo_User.objects.filter(pk=instance.user_id).values_list("username", flat=True).first() or ""
    SSOIdentityTombstone.objects.bulk_create(
        [SSOIdentityTombstone(provider=instance.provider, uid=instance.uid, user_id=instance.user_id,
                              username=username[:150])], ignore_conflicts=True)


@receiver(pre_save, sender=SamlIdentity, dispatch_uid="pro_identity_saml_no_service_user")
def refuse_saml_service_user(sender, instance, **kwargs):
    """A service user is never linked to a SAML identity (the ACS view rolls the sign-in back and refuses it)."""
    if service_users.is_service_user(instance.user_id):
        raise ServiceUserRefused(str(SERVICE_SIGN_IN_REFUSED))


@receiver(post_save, sender=SamlIdentity, dispatch_uid="pro_identity_saml_linked_account")
def mark_saml_linked_account(sender, instance, created, **kwargs):
    """As for an SSO association: the account is SSO-linked for good and never linked by email again."""
    if created:
        SSOLinkedAccount.objects.get_or_create(user_id=instance.user_id, defaults={"provider": "saml"})


@receiver(pre_delete, sender=SamlIdentity, dispatch_uid="pro_identity_saml_tombstone")
def tombstone_saml_identity(sender, instance, origin=None, **kwargs):
    """A deleted SAML link leaves its identity's tombstone (uid: the identity key), as for an SSO association."""
    origin_model = origin.model if isinstance(origin, QuerySet) else type(origin)
    if not issubclass(origin_model, get_user_model()):
        SSOLinkedAccount.objects.get_or_create(user_id=instance.user_id, defaults={
            "provider": "saml", "first_linked_at": instance.created_at or timezone.now()})
    username = Dojo_User.objects.filter(pk=instance.user_id).values_list("username", flat=True).first() or ""
    SSOIdentityTombstone.objects.bulk_create(
        [SSOIdentityTombstone(provider="saml", uid=instance.identity_key, user_id=instance.user_id,
                              username=username[:150])], ignore_conflicts=True)


@receiver(pre_save, sender=LdapIdentity, dispatch_uid="pro_identity_ldap_no_service_user")
def refuse_ldap_service_user(sender, instance, **kwargs):
    """A service user is never linked to an LDAP identity (the sign-in is rolled back and refused)."""
    if service_users.is_service_user(instance.user_id):
        raise ServiceUserRefused(str(SERVICE_SIGN_IN_REFUSED))


@receiver(post_save, sender=LdapIdentity, dispatch_uid="pro_identity_ldap_linked_account")
def mark_ldap_linked_account(sender, instance, created, **kwargs):
    """As for an SSO association: the account is SSO-linked for good and never linked by email again."""
    if created:
        SSOLinkedAccount.objects.get_or_create(user_id=instance.user_id, defaults={"provider": "ldap"})


@receiver(pre_delete, sender=LdapIdentity, dispatch_uid="pro_identity_ldap_tombstone")
def tombstone_ldap_identity(sender, instance, origin=None, **kwargs):
    """A deleted LDAP link leaves its identity's tombstone (uid: the identity key), as for an SSO association."""
    origin_model = origin.model if isinstance(origin, QuerySet) else type(origin)
    if not issubclass(origin_model, get_user_model()):
        SSOLinkedAccount.objects.get_or_create(user_id=instance.user_id, defaults={
            "provider": "ldap", "first_linked_at": instance.created_at or timezone.now()})
    username = Dojo_User.objects.filter(pk=instance.user_id).values_list("username", flat=True).first() or ""
    SSOIdentityTombstone.objects.bulk_create(
        [SSOIdentityTombstone(provider="ldap", uid=instance.identity_key, user_id=instance.user_id,
                              username=username[:150])], ignore_conflicts=True)
