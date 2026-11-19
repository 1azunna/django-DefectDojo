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
