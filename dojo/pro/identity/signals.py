"""Receivers of the identity app (connected in apps.py)."""
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.db.models import QuerySet
from django.db.models.signals import post_delete, post_save, pre_delete
from django.dispatch import receiver
from django.utils import timezone
from social_django.models import UserSocialAuth

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Dojo_User
from dojo.pro.identity import mfa, providers, sign_ins
from dojo.pro.identity.constants import SETTINGS_CACHE_KEY
from dojo.pro.identity.models import (
    IdentityProviderConfig,
    MFADevice,
    MFASettings,
    SSOIdentityTombstone,
    SSOLinkedAccount,
)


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
