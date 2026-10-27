"""
Dashboard layouts (Pro dashboard-v2).

A layout is a 12-column grid of widgets. ``widgets`` is the ordered list of widget definitions
``[{id, type, title, config, refresh_interval}]`` and ``layout`` maps each widget id to its grid
position ``{x, y, w, h, min_w, min_h, max_w, max_h}``. Widget data is always computed for the
person viewing the layout, so sharing a layout shares its arrangement, never data.

Catalog templates (``is_catalog``) ship with the app (data migration), have no owner and are
read-only; people "Use" them, which clones them into a personal layout.
"""
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _


class DashboardLayout(models.Model):
    owner = models.ForeignKey(
        "dojo.Dojo_User", null=True, blank=True, on_delete=models.CASCADE, related_name="pro_dashboard_layouts",
        help_text=_("Empty for catalog templates."),
    )
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True, default="")
    category = models.CharField(max_length=60, blank=True, default="")
    icon = models.CharField(max_length=60, blank=True, default="")
    is_shared = models.BooleanField(default=False, help_text=_("Visible, read-only, to every signed-in user."))
    is_catalog = models.BooleanField(default=False, help_text=_("A template shipped with DefectDojo."))
    is_starter = models.BooleanField(default=False, help_text=_("The template shown to people with no layout."))
    is_global_default = models.BooleanField(
        default=False, help_text=_("Loads for everyone who has not picked a default of their own."),
    )
    catalog_key = models.SlugField(max_length=60, null=True, blank=True, unique=True)
    layout = models.JSONField(default=dict, blank=True)
    widgets = models.JSONField(default=list, blank=True)
    settings = models.JSONField(default=dict, blank=True)
    cloned_from = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, related_name="clones")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name", "id")
        constraints = [
            models.CheckConstraint(condition=Q(is_catalog=False) | Q(owner__isnull=True),
                                   name="pro_dash_catalog_has_no_owner"),
            models.CheckConstraint(condition=Q(is_catalog=True) | Q(owner__isnull=False),
                                   name="pro_dash_personal_has_owner"),
            models.UniqueConstraint(fields=["is_global_default"], condition=Q(is_global_default=True),
                                    name="pro_dash_one_global_default"),
        ]
        indexes = [models.Index(fields=["owner", "name"]), models.Index(fields=["is_shared"])]

    def __str__(self):
        return self.name

    def can_view(self, user):
        return bool(user and user.is_authenticated) and (
            self.is_catalog or self.is_shared or self.owner_id == user.id
        )

    def can_manage(self, user):
        return bool(user and user.is_authenticated) and not self.is_catalog and self.owner_id == user.id


class DashboardPreference(models.Model):
    user = models.OneToOneField("dojo.Dojo_User", on_delete=models.CASCADE, related_name="pro_dashboard_preference")
    default_layout = models.ForeignKey(DashboardLayout, null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    updated = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Dashboard preference of {self.user_id}"
