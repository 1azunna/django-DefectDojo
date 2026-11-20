"""
RBAC tables.

Adopted tables: the role, group and membership tables upstream created (migrations 0076-0111) and released to Pro in
0268 (``dojo/authorization/models.py`` keeps them as ``managed=False`` shells). They exist in every database, so
migration 0001 adopts them state-only: no DDL ever runs on a ``dojo_*`` table, and the dojo shells keep working for
OSS code that imports them. The fields match the upstream columns exactly. The tables have no unique (object, user)
constraint; the resolver unions duplicate rows, and writers (R3) enforce uniqueness in the application.

Side tables (Pro's own): RoleDetail and RolePermission, tracked by pghistory for Role History, GroupDetail (a group's
email and creator, R3), LegacyRbacSnapshot, which the switch-over fills before it prunes stale rows, and RbacState,
which records that it ran.

History of the adopted tables (R3): pghistory event models with manual events only (``_recorded``), written by the
RBAC receivers (``mirror``) on every save and delete through these models. No trigger is installed: a trigger is DDL
on a ``dojo_*`` table, which this app never runs. Writes that bypass model signals (``QuerySet.update``,
``bulk_create``, raw SQL, and writes through the dojo shells) are not recorded unless the writer records them itself,
as ``services.delete_role`` does for the rows it reassigns.

Deletion: every foreign key from an adopted model to a model outside this app (Dojo_User, Product, Product_Type,
auth.Group) is DO_NOTHING, because the dojo shell's foreign key on the same column is CASCADE and already collects
and deletes those rows. A second CASCADE would make Django collect each row twice, which changes OSS behaviour (the
user delete preview lists every membership twice). Foreign keys among the adopted models stay CASCADE. If upstream
ever drops the shells, these must become CASCADE (unittests.pro.test_rbac_tables fails until they do).
"""
import pghistory
from django.db import models
from django.utils.translation import gettext_lazy as _

_AUDIT_META = {
    "indexes": [
        models.Index(fields=["pgh_created_at"]),
        models.Index(fields=["pgh_label"]),
        models.Index(fields=["pgh_context_id"]),
    ],
}


def _tracked(model):
    return pghistory.track(
        pghistory.InsertEvent(),
        pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
        pghistory.DeleteEvent(),
        meta=_AUDIT_META,
    )(model)


# Labels of the manual events recorded for the adopted tables.
INSERT, UPDATE, DELETE = "insert", "update", "delete"


def _recorded(model):
    """Event model for an adopted table, filled by ``pghistory.create_event`` (no trigger on the dojo table)."""
    return pghistory.track(
        pghistory.ManualEvent(INSERT),
        pghistory.ManualEvent(UPDATE),
        pghistory.ManualEvent(DELETE),
        meta=_AUDIT_META,
    )(model)


# --- Adopted tables (state only; see migration 0001) ---


class Role(models.Model):
    name = models.CharField(max_length=255, unique=True)
    is_owner = models.BooleanField(default=False)

    class Meta:
        db_table = "dojo_role"
        ordering = ("name",)

    def __str__(self):
        return self.name


@_recorded
class Dojo_Group(models.Model):
    AZURE = "AzureAD"
    REMOTE = "Remote"
    SOCIAL_CHOICES = (
        (AZURE, _("AzureAD")),
        (REMOTE, _("Remote")),
    )
    name = models.CharField(max_length=255, unique=True)
    description = models.CharField(max_length=4000, null=True, blank=True)
    auth_group = models.ForeignKey("auth.Group", null=True, blank=True, on_delete=models.DO_NOTHING,
                                   related_name="pro_rbac_dojo_groups")
    social_provider = models.CharField(max_length=10, choices=SOCIAL_CHOICES, blank=True, null=True,
                                       help_text=_("Group imported from a social provider."),
                                       verbose_name=_("Social Authentication Provider"))

    class Meta:
        db_table = "dojo_dojo_group"

    def __str__(self):
        return self.name


@_recorded
class Dojo_Group_Member(models.Model):
    group = models.ForeignKey(Dojo_Group, on_delete=models.CASCADE, related_name="members")
    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.DO_NOTHING, related_name="pro_rbac_group_memberships")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="group_members",
                             help_text=_("This role determines the permissions of the user to manage the group."),
                             verbose_name=_("Group role"))

    class Meta:
        db_table = "dojo_dojo_group_member"


@_recorded
class Global_Role(models.Model):
    user = models.OneToOneField("dojo.Dojo_User", null=True, blank=True, on_delete=models.DO_NOTHING,
                                related_name="pro_rbac_global_role")
    group = models.OneToOneField(Dojo_Group, null=True, blank=True, on_delete=models.CASCADE,
                                 related_name="global_role")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, null=True, blank=True, related_name="global_roles",
                             help_text=_("The global role will be applied to all product types and products."),
                             verbose_name=_("Global role"))

    class Meta:
        db_table = "dojo_global_role"


@_recorded
class Product_Member(models.Model):
    product = models.ForeignKey("dojo.Product", on_delete=models.DO_NOTHING, related_name="pro_rbac_members")
    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.DO_NOTHING, related_name="pro_rbac_product_memberships")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="product_members")

    class Meta:
        db_table = "dojo_product_member"


@_recorded
class Product_Group(models.Model):
    product = models.ForeignKey("dojo.Product", on_delete=models.DO_NOTHING, related_name="pro_rbac_groups")
    group = models.ForeignKey(Dojo_Group, on_delete=models.CASCADE, related_name="product_groups")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="product_groups")

    class Meta:
        db_table = "dojo_product_group"


@_recorded
class Product_Type_Member(models.Model):
    product_type = models.ForeignKey("dojo.Product_Type", on_delete=models.DO_NOTHING, related_name="pro_rbac_members")
    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.DO_NOTHING,
                             related_name="pro_rbac_product_type_memberships")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="product_type_members")

    class Meta:
        db_table = "dojo_product_type_member"


@_recorded
class Product_Type_Group(models.Model):
    product_type = models.ForeignKey("dojo.Product_Type", on_delete=models.DO_NOTHING, related_name="pro_rbac_groups")
    group = models.ForeignKey(Dojo_Group, on_delete=models.CASCADE, related_name="product_type_groups")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="product_type_groups")

    class Meta:
        db_table = "dojo_product_type_group"


# --- Side tables ---


class PermissionScope(models.IntegerChoices):
    OBJECT = 1, _("Object")
    GLOBAL = 2, _("Global")


@_tracked
class RoleDetail(models.Model):

    """
    What Pro adds to a role: description, built-in flag and clone origin. Built-ins are read-only (clone only).
    ``name`` copies ``dojo_role.name`` on every write through ``services``, so Role History (pghistory on this table)
    records renames without a trigger on the dojo table; blank on rows no service has written yet. ``revision`` goes up
    by one on every such write, so each write has an event here and Role History orders writes exactly (events in one
    transaction share their timestamp).
    """

    role = models.OneToOneField(Role, on_delete=models.CASCADE, related_name="detail")
    name = models.CharField(max_length=255, blank=True, default="",
                            help_text=_("The role's name as of the last change, for Role History"))
    revision = models.PositiveIntegerField(default=0, help_text=_("Writes through the Roles page or API so far"))
    description = models.TextField(blank=True, default="")
    is_system = models.BooleanField(default=False, help_text=_("Built-in role: read-only, may only be cloned"))
    cloned_from = models.ForeignKey(Role, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.role_id}"


@_tracked
class RolePermission(models.Model):

    """
    One permission a role grants. ``permission`` is an OSS ``Permissions`` id. Object scope applies wherever the role
    is held (organization, asset or global); global scope applies only when the role is held as a global role.
    """

    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="role_permissions")
    permission = models.PositiveIntegerField()
    scope = models.PositiveSmallIntegerField(choices=PermissionScope.choices, default=PermissionScope.OBJECT)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["role", "permission", "scope"], name="pro_rbac_role_permission_unique"),
        ]

    def __str__(self):
        return f"{self.role_id}:{self.permission}:{self.scope}"


@_tracked
class GroupDetail(models.Model):

    """What Pro adds to a group (R3): the email address for the weekly digest and who created it."""

    group = models.OneToOneField(Dojo_Group, on_delete=models.CASCADE, related_name="detail")
    email = models.EmailField(max_length=254, blank=True, default="",
                              help_text=_("Address that receives the group's weekly digest"))
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.group_id}"


class LegacyRbacSnapshot(models.Model):

    """The rows of one adopted table as they were before the switch-over (R1b) changed them, one row per table."""

    table = models.CharField(max_length=64)
    rows = models.JSONField(default=list)
    created = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.table} @ {self.created}"


class RbacState(models.Model):

    """
    The switch-over has run (build plan §3.2): at most one row, id 1. Without it RBAC fails closed, granting object
    access to superusers only; ``pro_rbac_switch_back`` deletes it.
    """

    SINGLETON_ID = 1

    switched_over_at = models.DateTimeField()
    switched_over_by = models.CharField(max_length=150, blank=True, default="")
    counts = models.JSONField(default=dict)

    def __str__(self):
        return f"switched over @ {self.switched_over_at}"


# --- Identity integrations (R4) ---


@_tracked
class GroupMapping(models.Model):

    """
    One row of a sign-in provider's group mapping (R4): users the provider reports in ``idp_group`` (an OIDC or OAuth
    claim value, a SAML attribute value, an LDAP group's DN or cn) are made members of ``group`` with ``role`` on
    sign-in (``identity_sync``). Only groups listed here are ever touched by a sync, and never with the Owner role.

    ``configured_by`` is the superuser who saved the row, the actor of record of every membership the sync writes;
    ``approved_grants`` is what ``group`` held then (``identity_sync.group_grants``). A sync adds no one while the
    actor is no longer an active superuser, or while the group holds a grant that was not approved.
    """

    provider = models.CharField(max_length=32)
    idp_group = models.CharField(max_length=512)
    group = models.ForeignKey(Dojo_Group, on_delete=models.CASCADE, related_name="+", db_constraint=False)
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="+", db_constraint=False)
    approved_grants = models.JSONField(default=dict, blank=True)
    configured_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                      related_name="+")
    configured_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["provider", "idp_group", "group"], name="pro_rbac_group_mapping_unique"),
        ]

    def __str__(self):
        return f"{self.provider}: {self.idp_group} -> {self.group_id}"


class SyncedMembership(models.Model):

    """
    A group membership a sign-in provider's sync created (R4): the origin record that lets a later sync remove it
    again. A membership without one (added by hand, or before the mapping existed) is never removed by a sync.
    """

    provider = models.CharField(max_length=32)
    group = models.ForeignKey(Dojo_Group, on_delete=models.CASCADE, related_name="+", db_constraint=False)
    user = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["provider", "group", "user"], name="pro_rbac_synced_membership_unique"),
        ]

    def __str__(self):
        return f"{self.provider}: {self.user_id} in {self.group_id}"


@_tracked
class DefaultGroupSettings(models.Model):

    """
    The default group of new users (R4; upstream's ``System_Settings.default_group``, ``default_group_role`` and
    ``default_group_email_pattern``, whose columns 0268 dropped): a singleton, pk 1. A user created while RBAC mode
    is on (local, SSO first sign-in, SCIM) joins ``group`` with ``role`` when ``email_pattern`` is empty or fully
    matches their email. Never the Owner role. ``configured_by`` and ``approved_grants`` work as on GroupMapping.
    """

    SINGLETON_ID = 1

    group = models.ForeignKey(Dojo_Group, null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                              db_constraint=False, help_text=_("New users will be assigned to this group."))
    role = models.ForeignKey(Role, null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                             db_constraint=False,
                             help_text=_("New users will be assigned to their default group with this role."))
    email_pattern = models.CharField(max_length=200, blank=True, default="",
                                     help_text=_("New users will only be assigned to the default group when their "
                                                 "email address matches this regex pattern. Optional."))
    approved_grants = models.JSONField(default=dict, blank=True)
    configured_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                      related_name="+")
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return "Default group settings"


@_tracked
class ContentOwner(models.Model):

    """
    Who owns a piece of Pro content after an Unowned Content transfer (R5a, P4 4.3; ``ownership``): a group, whose
    Owners and Maintainers then manage it, or the instance. Content without a row keeps its own owner field (a rule's
    ``owner``, a schedule's ``created_by``). A row whose group was deleted (``group`` set to null, ``owner_type``
    still ``group``) makes the content unowned again. ``kind`` is an ``ownership.KINDS`` key.
    """

    GROUP, INSTANCE = "group", "instance"
    OWNER_TYPES = ((GROUP, _("Group")), (INSTANCE, _("Instance")))

    kind = models.CharField(max_length=32)
    object_id = models.PositiveBigIntegerField()
    owner_type = models.CharField(max_length=16, choices=OWNER_TYPES)
    group = models.ForeignKey(Dojo_Group, null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                              db_constraint=False)
    transferred_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    transferred_at = models.DateTimeField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["kind", "object_id"], name="pro_rbac_content_owner_unique"),
        ]
        indexes = [models.Index(fields=["group"])]

    def __str__(self):
        return f"{self.kind}:{self.object_id} -> {self.owner_type}:{self.group_id}"
