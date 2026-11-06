"""Receivers of the identity app (connected in apps.py)."""
from django.contrib.auth.signals import user_logged_in
from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver

from dojo.caching import invalidate_dojo_settings_cache
from dojo.pro.identity import mfa, providers
from dojo.pro.identity.constants import SETTINGS_CACHE_KEY
from dojo.pro.identity.models import IdentityProviderConfig, MFADevice, MFASettings


@receiver(user_logged_in, dispatch_uid="pro_identity_mfa_sign_in")
def start_mfa_session(sender, request, user, **kwargs):
    """
    Every sign-in (the login page, Django admin, break-glass) decides what the new session still owes: a code
    ("challenge") when the user has MFA, set-up ("setup") when it is required globally and they have none.
    """
    if request is not None and hasattr(request, "session"):
        mfa.start_session(request, user, sign_in=True)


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
