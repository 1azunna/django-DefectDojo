import pghistory
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.mcp_oauth.constants import RevokeReason


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class McpClient(models.Model):

    """
    An OAuth client of the MCP service: the Pro side of a django-oauth-toolkit Application.

    Holds no secret (the client secret is hashed on the Application and never copied here), so the audit trail of
    registrations (insert), first use and removal (delete) can be shown in full.
    """

    application = models.OneToOneField("oauth2_provider.Application", on_delete=models.CASCADE,
                                       related_name="pro_mcp_client")
    client_id = models.CharField(max_length=255, help_text=_("The public client identifier, kept for the audit "
                                                             "trail."))
    name = models.CharField(max_length=255, blank=True)
    redirect_uris = models.TextField()
    self_registered = models.BooleanField(
        default=False, help_text=_("Registered through Dynamic Client Registration: the name was chosen by the "
                                   "client itself and is not verified."))
    confidential = models.BooleanField(default=False)
    registered_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                      related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    first_authorized_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("MCP OAuth Client")

    def __str__(self):
        return self.name or self.client_id


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class McpAuthorization(models.Model):

    """
    One user's consent to one MCP client. A revocation keeps the row (revoked_at, revoked_reason) so the audit trail
    shows who allowed what and when it ended; a new consent after a revocation is a new row.
    """

    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    client = models.ForeignKey(McpClient, on_delete=models.CASCADE, related_name="authorizations")
    scope = models.CharField(max_length=100)
    granted_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_reason = models.CharField(max_length=32, blank=True, choices=RevokeReason.choices)
    revoked_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("MCP OAuth Authorization")
        constraints = [
            models.UniqueConstraint(fields=["user", "client"], condition=models.Q(revoked_at__isnull=True),
                                    name="pro_mcp_oauth_one_live_authorization"),
        ]

    def __str__(self):
        return f"MCP authorization of user {self.user_id} for client {self.client_id}"
