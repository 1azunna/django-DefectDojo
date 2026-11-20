import pghistory
from django.db import models
from django.db.models.functions import Lower
from django.utils.translation import gettext_lazy as _


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class SidebarPreset(models.Model):

    """
    A named set of hidden navigation keys (P5 5.3), personal (``owner`` only) or shared with everyone.

    Hiding is cosmetic: a preset only removes entries from the rail and the command palette's Navigate mode for users
    who could already see them. It never shows an entry, never grants access, and the pages stay reachable by URL.
    ``hidden_keys`` holds registry keys (``navigation.preset_keys()``); ``known_keys`` is the registry when the preset
    was last saved, so the editor can mark entries added since.
    """

    name = models.CharField(max_length=100)
    description = models.CharField(max_length=500, blank=True, default="")
    owner = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    is_shared = models.BooleanField(default=False)
    hidden_keys = models.JSONField(default=list, blank=True)
    known_keys = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Sidebar Preset")
        constraints = [
            models.UniqueConstraint(Lower("name"), condition=models.Q(is_shared=True),
                                    name="pro_shell_preset_shared_name_unique"),
            models.UniqueConstraint(Lower("name"), "owner", condition=models.Q(is_shared=False),
                                    name="pro_shell_preset_personal_name_unique"),
        ]

    def __str__(self):
        return self.name


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class InstanceTheme(models.Model):

    """
    The instance-wide colours of the Appearance page (P5 5.6): a singleton (pk=1). With no row, every colour is the
    preset's. ``colors`` is ``{"shared": {swatch: "#rrggbb"}, "light": {...}, "dark": {...}}``, keyed by
    ``appearance.SWATCHES``; it is written through ``services.update_instance_theme`` only, and every read passes
    ``appearance.coerce``. pghistory keeps who changed what for the Audit Log.
    """

    colors = models.JSONField(default=dict, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Instance Colors")
        verbose_name_plural = _("Instance Colors")

    def __str__(self):
        return "Instance Colors"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class UiDefaults(models.Model):

    """
    Instance Defaults (P5 5.1): a singleton (pk=1), written by superusers only through ``defaults.update_instance``.
    With no row, nothing is restricted and every default is the built-in one. ``landing_page`` is a navigation
    registry key (never a URL); the default dashboard is ``DashboardLayout.is_global_default``.
    """

    restrict_layout_customization = models.BooleanField(default=False)
    landing_page = models.CharField(max_length=100, blank=True, default="")
    sidebar_preset = models.ForeignKey(SidebarPreset, null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Instance Defaults")
        verbose_name_plural = _("Instance Defaults")

    def __str__(self):
        return "Instance Defaults"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class DefaultProfile(models.Model):

    """
    A ranked Default Profile (P5 5.1) assigned to users and, in RBAC mode, to groups (R4): a user's own choices come
    first, then the top-ranked profile assigned to them directly, then the top-ranked profile of a group they belong to,
    then the Instance Defaults (``defaults.profile_for``). Every value is optional; an empty one falls through to the
    Instance Defaults.
    """

    name = models.CharField(max_length=100)
    description = models.CharField(max_length=500, blank=True, default="")
    rank = models.PositiveIntegerField(default=0)
    layout_customization = models.CharField(max_length=10, default="inherit", choices=(
        ("inherit", _("Instance Setting")), ("allowed", _("Allowed")), ("restricted", _("Restricted"))))
    landing_page = models.CharField(max_length=100, blank=True, default="")
    sidebar_preset = models.ForeignKey(SidebarPreset, null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    dashboard = models.ForeignKey("pro_dashboards.DashboardLayout", null=True, blank=True,
                                  on_delete=models.SET_NULL, related_name="+")
    users = models.ManyToManyField("dojo.Dojo_User", blank=True, related_name="pro_default_profiles")
    groups = models.ManyToManyField("pro_rbac.Dojo_Group", blank=True, related_name="pro_default_profiles")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Default Profile")
        ordering = ("rank", "id")
        constraints = [
            models.UniqueConstraint(Lower("name"), name="pro_shell_default_profile_name_unique"),
        ]

    def __str__(self):
        return self.name


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class FormConfiguration(models.Model):

    """
    Form Configuration (P5 5.4): how one create/edit form of ``form_config.FORMS`` is laid out, instance-wide.

    Written by superusers only through ``form_config.save_configuration``; Reset to Defaults deletes the row, and no
    row means the OSS form exactly as upstream. ``fields`` is the form's rows in order, ``[{name, state, label,
    help_text, default}]``; every read passes ``form_config.normalize``, and Always Required is computed from the
    form and model, never stored.
    """

    form_key = models.CharField(max_length=40, unique=True)
    fields = models.JSONField(default=list, blank=True)
    expand_optional = models.BooleanField(default=False)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Form Configuration")

    def __str__(self):
        return self.form_key


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class TableView(models.Model):

    """
    A saved table view (P5 5.5): the columns (visible, in order), row density and query (sort and filters) of one
    table of ``constants.TABLES``, personal to ``owner`` or ``shared`` with everyone.

    A view stores layout and filter values only. Applying it re-runs the page's own authorized query for the
    viewer, and ``table_views.state_for`` drops the columns, filters and object references that viewer may not use,
    so a shared view never shows what its viewer could not see without it. Written only through ``table_views``.
    """

    table = models.CharField(max_length=64)
    name = models.CharField(max_length=100)
    owner = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    shared = models.BooleanField(default=False)
    shared_groups = models.ManyToManyField("pro_rbac.Dojo_Group", blank=True, related_name="+",
                                           help_text=_("Specific Groups (RBAC mode): members of these groups may use "
                                                       "it."))
    owner_group = models.ForeignKey("pro_rbac.Dojo_Group", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+", help_text=_("Transferred to this group (RBAC mode): its Owners "
                                                                  "and Maintainers manage it."))
    state = models.JSONField(default=dict, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Table View")
        constraints = [
            models.UniqueConstraint(fields=("owner", "table", "name"), name="pro_shell_table_view_name_unique"),
        ]
        indexes = [models.Index(fields=("table", "shared"), name="pro_shell_tv_table_shared")]

    def __str__(self):
        return self.name


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class TableViewDefault(models.Model):

    """
    The default view of one table for one scope (P5 5.5 with 5.1): a user's own choice (``user``), a Default
    Profile's (``profile``) or the instance's (neither). Resolution follows ``defaults``: the user's choice unless
    layout customization is restricted for them, then their profile's, then the instance's, then the built-in
    layout. Profile and instance defaults point at shared views only; each is used only while the viewer may use it.
    """

    table = models.CharField(max_length=64)
    view = models.ForeignKey(TableView, on_delete=models.CASCADE, related_name="+")
    user = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    profile = models.ForeignKey(DefaultProfile, null=True, blank=True, on_delete=models.CASCADE,
                                related_name="table_view_defaults")
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Table View Default")
        constraints = [
            models.CheckConstraint(condition=~models.Q(user__isnull=False, profile__isnull=False),
                                   name="pro_shell_tv_default_one_scope"),
            models.UniqueConstraint(fields=("table",), condition=models.Q(user__isnull=True, profile__isnull=True),
                                    name="pro_shell_tv_default_instance_unique"),
            models.UniqueConstraint(fields=("table", "profile"), condition=models.Q(profile__isnull=False),
                                    name="pro_shell_tv_default_profile_unique"),
            models.UniqueConstraint(fields=("table", "user"), condition=models.Q(user__isnull=False),
                                    name="pro_shell_tv_default_user_unique"),
        ]

    def __str__(self):
        return f"{self.table}: {self.view_id}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class PageLayout(models.Model):

    """
    A saved page layout (P5 5.5 part 2): how the cards of one object page of ``constants.PAGE_LAYOUT_PAGES`` are
    arranged, personal to ``owner`` or ``shared`` with everyone.

    ``widgets`` and ``layout`` keep Pro's shape (``[{id, type: "card", config: {card}, title, icon}]`` and
    ``{id: {x, y, w, h, ...}}`` on a 12-column grid); ``hidden`` lists the cards the layout removed, so a card the
    page gains later is shown rather than lost. A layout stores card keys and positions only: the page still renders
    what its OSS view authorized for the viewer, and the layout can only reorder, resize or hide it. Written only
    through ``page_layouts``.
    """

    page_key = models.CharField(max_length=32)
    name = models.CharField(max_length=100)
    owner = models.ForeignKey("dojo.Dojo_User", on_delete=models.CASCADE, related_name="+")
    shared = models.BooleanField(default=False)
    shared_groups = models.ManyToManyField("pro_rbac.Dojo_Group", blank=True, related_name="+",
                                           help_text=_("Specific Groups (RBAC mode): members of these groups may use "
                                                       "it."))
    owner_group = models.ForeignKey("pro_rbac.Dojo_Group", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+", help_text=_("Transferred to this group (RBAC mode): its Owners "
                                                                  "and Maintainers manage it."))
    widgets = models.JSONField(default=list, blank=True)
    layout = models.JSONField(default=dict, blank=True)
    hidden = models.JSONField(default=list, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Page Layout")
        constraints = [
            models.UniqueConstraint(fields=("owner", "page_key", "name"), name="pro_shell_page_layout_name_unique"),
        ]
        indexes = [models.Index(fields=("page_key", "shared"), name="pro_shell_pl_page_shared")]

    def __str__(self):
        return self.name


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class PageLayoutDefault(models.Model):

    """
    The default layout of one page for one scope (P5 5.5 part 2 with 5.1): a user's own choice (``user``), a Default
    Profile's (``profile``) or the instance's (neither). Resolved like ``TableViewDefault``; profile and instance
    defaults point at shared layouts only, and each is used only while the viewer may use it.
    """

    page_key = models.CharField(max_length=32)
    layout = models.ForeignKey(PageLayout, on_delete=models.CASCADE, related_name="+")
    user = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    profile = models.ForeignKey(DefaultProfile, null=True, blank=True, on_delete=models.CASCADE,
                                related_name="page_layout_defaults")
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Page Layout Default")
        constraints = [
            models.CheckConstraint(condition=~models.Q(user__isnull=False, profile__isnull=False),
                                   name="pro_shell_pl_default_one_scope"),
            models.UniqueConstraint(fields=("page_key",), condition=models.Q(user__isnull=True, profile__isnull=True),
                                    name="pro_shell_pl_default_instance_unique"),
            models.UniqueConstraint(fields=("page_key", "profile"), condition=models.Q(profile__isnull=False),
                                    name="pro_shell_pl_default_profile_unique"),
            models.UniqueConstraint(fields=("page_key", "user"), condition=models.Q(user__isnull=False),
                                    name="pro_shell_pl_default_user_unique"),
        ]

    def __str__(self):
        return f"{self.page_key}: {self.layout_id}"
