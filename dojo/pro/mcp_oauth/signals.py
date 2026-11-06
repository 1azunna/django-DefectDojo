"""
Receivers of the MCP OAuth app (connected in apps.py).

* A session signed in through break-glass (/login?force_login_form while password login is off) is marked, so the
  consent page refuses it.
* A password change, a deactivation and a removed MFA device end every MCP OAuth token and consent of the user.
"""
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in
from django.db.models.signals import post_delete, pre_save
from django.dispatch import receiver

from dojo.pro.governance.middleware import FORCE_LOGIN_FORM
from dojo.pro.governance.services import effective_login_settings
from dojo.pro.identity.models import MFADevice
from dojo.pro.mcp_oauth import services
from dojo.pro.mcp_oauth.constants import SESSION_BREAK_GLASS, RevokeReason

WATCHED_USER_FIELDS = {"password", "is_active"}


@receiver(user_logged_in, dispatch_uid="pro_mcp_oauth_mark_break_glass")
def mark_break_glass(sender, request, user, **kwargs):
    if request is None or not hasattr(request, "session"):
        return
    if FORCE_LOGIN_FORM in request.GET and not effective_login_settings().classic_auth_enabled:
        request.session[SESSION_BREAK_GLASS] = True


@receiver(pre_save, dispatch_uid="pro_mcp_oauth_watch_user_credentials")
def revoke_on_credential_change(sender, instance, *, raw=False, update_fields=None, **kwargs):
    user_model = get_user_model()
    if raw or not isinstance(instance, user_model) or instance.pk is None:
        return
    if update_fields is not None and not WATCHED_USER_FIELDS.intersection(update_fields):
        return  # e.g. update_last_login
    previous = user_model.objects.filter(pk=instance.pk).values("password", "is_active").first()
    if previous is None:
        return
    if previous["password"] != instance.password:
        services.revoke_user_tokens(instance.pk, reason=RevokeReason.PASSWORD_CHANGE)
    elif previous["is_active"] and not instance.is_active:
        services.revoke_user_tokens(instance.pk, reason=RevokeReason.DEACTIVATED)


@receiver(post_delete, sender=MFADevice, dispatch_uid="pro_mcp_oauth_revoke_on_mfa_removal")
def revoke_on_mfa_removal(sender, instance, **kwargs):
    services.revoke_user_tokens(instance.user_id, reason=RevokeReason.MFA_RESET)
