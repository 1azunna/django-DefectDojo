import pghistory
from django.db import models
from django.utils.translation import gettext_lazy as _


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent(), exclude=["secret"])
class MFADevice(models.Model):

    """
    A user's confirmed TOTP authenticator (RFC 6238, 30-second step, 6 digits). One per user.

    ``secret`` is stored encrypted with ``dojo_crypto_encrypt`` and read only by ``mfa.verify_totp``; it is never
    rendered after set-up and never reaches the audit trail (``exclude``).
    """

    user = models.OneToOneField("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    secret = models.TextField(editable=False, help_text=_("Encrypted with dojo_crypto_encrypt; never rendered."))
    confirmed_at = models.DateTimeField()
    last_used_step = models.BigIntegerField(null=True, blank=True, help_text=_("The last accepted time step, so a "
                                                                               "code cannot be used twice."))
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("MFA Device")

    def __str__(self):
        return f"MFA device of user {self.user_id}"


class MFARecoveryCode(models.Model):

    """A single-use recovery code, stored as a salted HMAC only. ``used_at`` is set when it is consumed."""

    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    code_hash = models.CharField(max_length=64, db_index=True)
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("MFA Recovery Code")

    def __str__(self):
        return f"MFA recovery code of user {self.user_id}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class MFASettings(models.Model):

    """Instance MFA settings: a singleton (pk=1). With no row, the defaults below apply."""

    global_mfa_required = models.BooleanField(
        default=False, verbose_name=_("Require Multi-Factor Authentication Globally"),
        help_text=_("When on, every user without multi-factor authentication is sent to set it up at their next "
                    "request, and cannot skip it."))
    admin_reset_enabled = models.BooleanField(
        default=True, verbose_name=_("Administrator MFA Reset"),
        help_text=_("When on, superusers can reset another user's multi-factor authentication."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("MFA Settings")
        verbose_name_plural = _("MFA Settings")

    def __str__(self):
        return "MFA Settings"

    @classmethod
    def get(cls):
        """The saved row, or an unsaved instance with the defaults. Request/task-scoped cache (see mfa.py)."""
        from dojo.pro.identity.mfa import saved_mfa_settings  # noqa: PLC0415 -- lazy import, avoids circular dependency

        values = saved_mfa_settings()
        return cls(**values) if values is not None else cls(pk=None)
