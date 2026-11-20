import pghistory
from django.db import models
from django.utils import timezone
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


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=["secret"],
)
class IdentityProviderConfig(models.Model):

    """
    One SSO provider's configuration (OIDC or an OAuth 2.0 provider), keyed by the registry key in providers.py.

    ``secret`` is the client secret, encrypted with ``dojo_crypto_encrypt``. It is write-only: never rendered, never
    in the audit trail (``exclude``), and bound to the fields it was entered for (``secret_binding``, a SHA-256 of
    them), so it is not sent to a changed client ID or endpoint until it is entered again. ``secret_updated_at`` is
    what the audit trail shows when it changes.
    """

    key = models.CharField(max_length=32, unique=True)
    enabled = models.BooleanField(default=False)
    settings = models.JSONField(default=dict, blank=True, help_text=_("Non-secret values by form field name."))
    secret = models.TextField(blank=True, default="", editable=False,
                              help_text=_("Encrypted with dojo_crypto_encrypt; never rendered."))
    secret_binding = models.CharField(max_length=64, blank=True, default="", editable=False)
    secret_updated_at = models.DateTimeField(null=True, blank=True, editable=False)
    claim_mapping = models.JSONField(default=list, blank=True, help_text=_('[{"claim": ..., "field": ...}]'))
    group_mapping_enabled = models.BooleanField(default=False)
    group_claim = models.CharField(max_length=255, blank=True, default="")
    group_filter_regex = models.CharField(max_length=1024, blank=True, default="")
    remove_stale_groups = models.BooleanField(default=False)
    group_type = models.CharField(max_length=32, blank=True, default="",
                                  help_text=_("LDAP only: how a group entry lists its members."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Identity Provider Configuration")

    def __str__(self):
        return f"Identity provider {self.key}"


class SSOIdentityTombstone(models.Model):

    """
    An SSO identity (provider backend name and the provider's uid) whose association was deleted, on its own or with
    its account. Recorded by signals.py; the SSO pipeline then refuses that identity before looking up any account,
    so it cannot silently attach to another account that has, or later takes, the same email or username.
    """

    provider = models.CharField(max_length=32)
    uid = models.CharField(max_length=255)
    user_id = models.IntegerField(null=True, blank=True, help_text=_("The id of the account it was linked to."))
    username = models.CharField(max_length=150, blank=True, default="",
                                help_text=_("The username of the account it was linked to."))
    deleted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("SSO Identity Tombstone")
        constraints = [models.UniqueConstraint(fields=["provider", "uid"], name="pro_identity_sso_tombstone_unique")]

    def __str__(self):
        return f"Deleted SSO identity {self.provider}:{self.uid}"


class SSOLinkedAccount(models.Model):

    """
    An account that has been linked to an SSO identity at least once. Written when an association is created
    (signals.py; migration 0005 backfills the associations made before) and kept when the association is deleted:
    the SSO pipeline links only accounts without one by email, so an account once used through SSO never becomes a
    "local" account again. Deleted with the account.
    """

    user = models.OneToOneField("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    provider = models.CharField(max_length=32, help_text=_("The provider of the first association."))
    first_linked_at = models.DateTimeField(default=timezone.now)

    class Meta:
        verbose_name = _("SSO Linked Account")

    def __str__(self):
        return f"SSO-linked account {self.user_id}"


class LoginAttempt(models.Model):

    """
    One sign-in attempt (ledger.py writes it; the provider page's Login Attempts card lists a provider's ``sso`` rows,
    the Login Settings page's card every kind). ``kind`` is how the user signed in; ``backend`` is, for ``sso``, the
    registry key (``oidc``, ``saml``, ``ldap`` or an OAuth key), and for the other kinds the route or factor:
    ``login`` / ``admin`` (password, break-glass), ``totp`` / ``recovery_code`` (mfa), ``api-token-auth``,
    ``mcp`` (the MCP OAuth consent, with the registered client's ``client_id`` and ``client_name``). ``username`` is
    the account's; a failed attempt naming no account stores none (``unknown_account``), so typed text is never kept. ``ip`` is REMOTE_ADDR; ``forwarded_for`` is the first X-Forwarded-For entry when it is an IP
    address, as the client sent it (client-supplied, never used for filtering or security). ``details`` is kept only while a ``DebugCapture`` is on for the backend, redacted, and cleared
    by the daily purge once that capture has expired.
    """

    SUCCESS = "success"
    FAILURE = "failure"
    OUTCOMES = ((SUCCESS, _("Success")), (FAILURE, _("Failure")))
    SSO = "sso"
    PASSWORD = "password"  # noqa: S105 -- a kind, not a password
    BREAK_GLASS = "break_glass"
    MFA = "mfa"
    API_TOKEN = "api_token"  # noqa: S105 -- a kind, not a token
    MCP_CONSENT = "mcp_consent"
    KINDS = ((SSO, _("SSO")), (PASSWORD, _("Password")), (BREAK_GLASS, _("Break-glass")), (MFA, _("MFA")),
             (API_TOKEN, _("API token")), (MCP_CONSENT, _("MCP consent")))

    timestamp = models.DateTimeField(default=timezone.now)
    kind = models.CharField(max_length=16, choices=KINDS, default=SSO)
    backend = models.CharField(max_length=32)
    outcome = models.CharField(max_length=16, choices=OUTCOMES)
    user = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    username = models.CharField(max_length=150, blank=True, default="")
    unknown_account = models.BooleanField(default=False)
    client_id = models.CharField(max_length=255, blank=True, default="")
    client_name = models.CharField(max_length=255, blank=True, default="")
    ip = models.GenericIPAddressField(null=True, blank=True)
    forwarded_for = models.CharField(max_length=45, null=True, blank=True)  # null: no valid address was sent
    user_agent = models.CharField(max_length=512, blank=True, default="")
    error = models.TextField(blank=True, default="")
    details = models.JSONField(null=True, blank=True)

    class Meta:
        verbose_name = _("Login Attempt")
        indexes = [models.Index(fields=["backend", "timestamp"], name="pro_identity_attempt_backend"),
                   models.Index(fields=["kind", "timestamp"], name="pro_identity_attempt_kind")]

    def __str__(self):
        return f"{self.kind} {self.backend} {self.outcome} at {self.timestamp:%Y-%m-%d %H:%M:%S}"


class DebugCapture(models.Model):

    """While ``expires_at`` is in the future, sign-in attempts of ``backend`` keep their (redacted) details."""

    backend = models.CharField(max_length=32, unique=True)
    expires_at = models.DateTimeField()
    enabled_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Debug Capture")

    def __str__(self):
        return f"Debug capture of {self.backend}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=["token_hash", "last_used_at", "last_used_ip"],
)
class ServiceUser(models.Model):

    """
    Marks a user as a service user (P4 4.1): API-only, no email, no usable password, never signed in to the UI, and
    authorized like any user (OSS ``authorized_users``). It holds at most one token, ``ddsu_<lookup>_<secret>``: only
    ``lookup`` and the SHA-256 of the whole token are stored (service_users.py), and the token is shown once. Disabling
    is the user's ``is_active``. The audit trail never holds the hash, and Last Used changes write no event.
    """

    user = models.OneToOneField("dojo.Dojo_User", on_delete=models.CASCADE, related_name="pro_service_user")
    label = models.CharField(_("Service User Label"), max_length=150)
    description = models.TextField(_("Description"), blank=True, default="",
                                   help_text=_("What this service user is for, e.g. the pipeline or scanner that "
                                               "uses it"))
    lookup = models.CharField(max_length=16, unique=True, null=True, blank=True, editable=False,
                              help_text=_("The public part of the token; empty once the token is revoked."))
    token_hash = models.CharField(max_length=64, blank=True, default="", editable=False)
    expires_in_days = models.PositiveSmallIntegerField(_("Token Expires"), null=True, blank=True,
                                                       help_text=_("Token lifetime in days; empty is No Expiration."))
    token_issued_at = models.DateTimeField(_("Token Issued"), null=True, blank=True)
    token_issued_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                        related_name="+")
    expires_at = models.DateTimeField(_("Token Expires"), null=True, blank=True)
    last_used_at = models.DateTimeField(_("Last Used"), null=True, blank=True)
    last_used_ip = models.GenericIPAddressField(_("Last Used From"), null=True, blank=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Service User")
        ordering = ("label", "id")

    def __str__(self):
        return self.label


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class SamlIdpMetadata(models.Model):

    """
    The SAML identity provider's metadata (P4 4.6): one row, written only after it parsed (sso/saml_metadata.py), by
    the settings page (pasted XML, Use Local SAML Metadata) or by the Celery task that fetches the Remote SAML
    Metadata URL. Sign-ins read it from here and never fetch it. ``error`` is the last fetch's failure, without the
    response body.
    """

    LOCAL = "local"
    REMOTE = "remote"
    SOURCES = ((LOCAL, _("Local")), (REMOTE, _("Remote")))

    xml = models.TextField(blank=True, default="")
    sha256 = models.CharField(max_length=64, blank=True, default="")
    source = models.CharField(max_length=8, choices=SOURCES, default=LOCAL)
    url = models.CharField(max_length=1024, blank=True, default="", help_text=_("The URL it was fetched from."))
    fetched_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=512, blank=True, default="")
    error_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("SAML Identity Provider Metadata")

    def __str__(self):
        return "SAML identity provider metadata"


class SamlIdentity(models.Model):

    """
    A SAML identity (the identity provider's entity ID and a persistent NameID) linked to an account: a returning user
    is found by it only. ``identity_key`` is the SHA-256 of both, which is also the uid of its ``SSOIdentityTombstone``
    (provider ``saml``) once the link is deleted. Linking one marks the account SSO-linked (signals.py).
    """

    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    identity_key = models.CharField(max_length=64, unique=True)
    issuer = models.CharField(max_length=1024)
    name_id = models.CharField(max_length=1024)
    created_at = models.DateTimeField(auto_now_add=True)
    last_login_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("SAML Identity")
        verbose_name_plural = _("SAML Identities")

    def __str__(self):
        return f"SAML identity of user {self.user_id}"


class LdapIdentity(models.Model):

    """
    A directory entry (the server's host and the entry's identifier: entryUUID, objectGUID or the DN) linked to an
    account: a returning LDAP user is found by it only. ``identity_key`` is the SHA-256 of both, which is also the uid
    of its ``SSOIdentityTombstone`` (provider ``ldap``) once the link is deleted. Linking one marks the account
    SSO-linked (signals.py). ``dn`` is the entry's DN at the last sign-in, for display only.
    """

    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    identity_key = models.CharField(max_length=64, unique=True)
    server = models.CharField(max_length=255)
    entry_id = models.CharField(max_length=1024)
    dn = models.CharField(max_length=1024, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    last_login_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("LDAP Identity")
        verbose_name_plural = _("LDAP Identities")

    def __str__(self):
        return f"LDAP identity of user {self.user_id}"


class SamlAssertionUse(models.Model):

    """
    An assertion already consumed (the SHA-256 of its issuer and ID), kept until it expires: the replay cache. A second
    response carrying the same assertion is refused even in a session that holds a matching request.
    """

    assertion_key = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        verbose_name = _("SAML Assertion Use")

    def __str__(self):
        return f"SAML assertion {self.assertion_key[:12]}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=["token_hash", "last_used_at", "last_used_ip"],
)
class ScimToken(models.Model):

    """
    A SCIM bearer token (P4 4.6, BETA) of one identity provider (``provider``, a registry key such as ``okta``): the
    users that token creates, reads, updates and deactivates are that provider's only (scim/service.py). The token is
    ``ddscim_<lookup>_<secret>``: only ``lookup`` and the SHA-256 of the whole token are stored, and the token is shown
    once. Rotating replaces both; revoking clears them and keeps the row (``revoked_at``) so Last Used stays visible.
    The audit trail never holds the hash, and Last Used changes write no event.
    """

    name = models.CharField(_("Token Name"), max_length=100)
    provider = models.CharField(_("Identity Provider"), max_length=32)
    lookup = models.CharField(max_length=16, unique=True, null=True, blank=True, editable=False,
                              help_text=_("The public part of the token; empty once the token is revoked."))
    token_hash = models.CharField(max_length=64, blank=True, default="", editable=False)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    rotated_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    last_used_at = models.DateTimeField(_("Last Used"), null=True, blank=True)
    last_used_ip = models.GenericIPAddressField(_("Last Used From"), null=True, blank=True)

    class Meta:
        verbose_name = _("SCIM Token")
        ordering = ("name", "id")

    def __str__(self):
        return self.name


class ScimIdentity(models.Model):

    """
    An account provisioned by SCIM (created, or linked by the SSO core's email rule) for one identity provider. Only
    that provider's tokens see or change it. ``external_id`` is the identity provider's own id for the user (SCIM
    ``externalId``), unique per provider when set. Never linked to a superuser, staff or service user (scim/service.py).
    """

    user = models.OneToOneField("dojo.Dojo_User", on_delete=models.CASCADE, related_name="pro_scim_identity")
    provider = models.CharField(max_length=32)
    external_id = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("SCIM Identity")
        verbose_name_plural = _("SCIM Identities")
        constraints = [models.UniqueConstraint(fields=["provider", "external_id"], condition=~models.Q(external_id=""),
                                               name="pro_identity_scim_external_id_unique")]

    def __str__(self):
        return f"SCIM identity of user {self.user_id}"


class ScimGroup(models.Model):

    """
    A group created through SCIM (R4, RBAC mode only) for one identity provider: only that provider's tokens see or
    change it, and SCIM never touches a group without one (scim/service.py). ``external_id`` is the identity provider's
    own id for the group (SCIM ``externalId``), unique per provider when set.
    """

    group = models.OneToOneField("pro_rbac.Dojo_Group", on_delete=models.CASCADE, related_name="pro_scim_group",
                                 db_constraint=False)
    provider = models.CharField(max_length=32)
    external_id = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("SCIM Group")
        constraints = [models.UniqueConstraint(fields=["provider", "external_id"], condition=~models.Q(external_id=""),
                                               name="pro_identity_scim_group_external_id_unique")]

    def __str__(self):
        return f"SCIM group {self.group_id}"
