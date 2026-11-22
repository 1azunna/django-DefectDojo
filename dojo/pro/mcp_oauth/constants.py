from datetime import timedelta

from django.db import models
from django.utils.translation import gettext_lazy as _

# The one scope an MCP OAuth token carries (every core tool and every toolset read tool needs only this)
MCP_SCOPE = "mcp:read"
# Needed by the MCP toolsets' write tools. A REST API token holds it (it already writes through the REST API); this
# server never issues it to an MCP OAuth client, so an OAuth token never reaches a write tool.
MCP_WRITE_SCOPE = "mcp:write"

# Dynamic Client Registration (RFC 7591): open, so it is bounded. A client nobody has authorized within
# UNUSED_CLIENT_TTL is removed (refused at once, deleted at the next registration).
DCR_RATE_PER_ADDRESS = "10/h"
DCR_RATE_GLOBAL = "100/h"
DCR_RATE_GROUP = "pro.mcp_oauth.register"
DCR_MAX_PENDING = 500  # self-registered clients not yet authorized by anyone
# Postgres advisory transaction lock ("mcp_dcr") serialising registration, the unused-client purge and consent
DCR_LOCK_KEY = 0x6D63705F646372
DCR_MAX_BODY = 16 * 1024
DCR_MAX_REDIRECT_URIS = 10
DCR_MAX_URI_LENGTH = 2000
DCR_MAX_NAME_LENGTH = 100
UNUSED_CLIENT_TTL = timedelta(hours=24)
PURGE_BATCH = 200

# request.session key set when the session was signed in through break-glass (/login?force_login_form while password
# login is off). Such a session can never approve an MCP client.
SESSION_BREAK_GLASS = "pro_mcp_oauth_break_glass"

LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


class RevokeReason(models.TextChoices):
    USER = "user", _("Revoked by the user")
    ADMIN = "admin", _("Revoked by an administrator")
    PASSWORD_CHANGE = "password_change", _("Password changed")
    MFA_RESET = "mfa_reset", _("Multi-factor authentication removed")
    DEACTIVATED = "deactivated", _("User deactivated")
