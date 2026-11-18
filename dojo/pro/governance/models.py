import pghistory
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.governance.constants import SESSION_AGE_CHOICES, UsageEventType


class UsageRecord(models.Model):

    """
    One metered unit of work (Pro's usage record): an import or a reimport and what it did.

    Written after every import/reimport by the post-import hook (see signals.py), and backfilled from
    upstream's ``Test_Import`` history by migration 0002. Backfilled rows carry
    ``metadata["backfilled"] = True`` and no duration, because upstream never recorded one.
    """

    event_type = models.CharField(max_length=32, choices=UsageEventType.choices)
    event_subtype = models.CharField(max_length=255, blank=True, default="", help_text=_("The scan type."))
    timestamp = models.DateTimeField()
    user = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    test_import = models.OneToOneField("dojo.Test_Import", null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    count = models.PositiveIntegerField(default=0)
    count_created = models.PositiveIntegerField(default=0)
    count_closed = models.PositiveIntegerField(default=0)
    count_reactivated = models.PositiveIntegerField(default=0)
    count_untouched = models.PositiveIntegerField(default=0)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True, default="")

    class Meta:
        ordering = ("-timestamp", "-id")
        indexes = [
            models.Index(fields=["timestamp"], name="pro_gov_usage_ts_idx"),
            models.Index(fields=["event_type", "timestamp"], name="pro_gov_usage_type_ts_idx"),
        ]
        permissions = [
            ("view_audit_log", "Can view the instance audit log"),
        ]

    def __str__(self):
        return f"{self.event_type} {self.event_subtype} ({self.timestamp:%Y-%m-%d %H:%M})"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class LoginSettings(models.Model):

    """
    Pro's editable Login Settings: a singleton (pk=1). With no row, the environment-derived values stay in
    force and the login page behaves exactly as upstream's. Read through services.saved_login_settings().
    """

    session_age = models.PositiveIntegerField(
        choices=SESSION_AGE_CHOICES, verbose_name=_("Session Age"),
        help_text=_("How long a session stays valid before the user must log in again. Applies from the next sign-in."))
    show_login_fields = models.BooleanField(
        default=True, verbose_name=_("Show Username and Password Fields"),
        help_text=_("When off, the login page hides the username and password fields; /login?force_login_form still "
                    "shows them."))
    classic_auth_enabled = models.BooleanField(
        default=True, verbose_name=_("Allow Login via Username and Password"),
        help_text=_("When off, the login page refuses passwords, except a superuser's on /login?force_login_form "
                    "(break-glass). The API token endpoint and HTTP Basic stay governed by their DD_API_* variables."))
    forgot_password = models.BooleanField(
        default=True, verbose_name=_("Allow Password Reset"),
        help_text=_("When on, users can reset a local password from the login page. Requires outgoing email."))
    create_user = models.BooleanField(
        default=False, verbose_name=_("Create User on Successful Login"),
        help_text=_("When on, a user authenticated by SSO who does not exist yet is created, with no permissions."))
    sso_login_auto_redirect = models.BooleanField(
        default=False, verbose_name=_("Auto-Redirect to SSO Login Page"),
        help_text=_("When on, the login page sends visitors straight to the SSO provider. Needs exactly one enabled "
                    "provider."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Login Settings")
        verbose_name_plural = _("Login Settings")

    def __str__(self):
        return "Login Settings"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=["password"],
)
class EmailSettings(models.Model):

    """
    Pro's editable Email Settings: the SMTP server, a singleton (pk=1). With no row, or while the deployment sets
    DD_EMAIL_URL, mail goes out exactly as upstream sends it. Used through mail.email_backend (EMAIL_BACKEND).

    ``password`` is encrypted with ``dojo_crypto_encrypt``. It is write-only: never rendered, never in the audit trail
    (``exclude``); ``password_updated_at`` is what the audit trail shows when it changes.
    """

    host = models.CharField(max_length=255, verbose_name=_("Host"), help_text=_("The host of the SMTP server."))
    username = models.CharField(max_length=255, blank=True, default="", verbose_name=_("User Name"),
                                help_text=_("The username of the user to connect to the SMTP server."))
    password = models.TextField(blank=True, default="", editable=False,
                                help_text=_("Encrypted with dojo_crypto_encrypt; never rendered."))
    password_updated_at = models.DateTimeField(null=True, blank=True, editable=False)
    port = models.PositiveIntegerField(validators=[MinValueValidator(1), MaxValueValidator(65535)],
                                       verbose_name=_("Port"), help_text=_("The port that the SMTP server is running on."))
    use_tls = models.BooleanField(default=False, verbose_name=_("Use TLS"),
                                  help_text=_("Whether to use TLS when connecting to the SMTP Server (usually on port "
                                              "587)."))
    use_ssl = models.BooleanField(default=False, verbose_name=_("Use SSL"),
                                  help_text=_("Whether to use SSL when connecting to the SMTP Server (usually on port "
                                              "465)."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Email Settings")
        verbose_name_plural = _("Email Settings")

    def __str__(self):
        return "Email Settings"
