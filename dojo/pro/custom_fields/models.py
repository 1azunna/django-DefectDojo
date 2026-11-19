"""
Custom Fields (Pro: Settings > Configuration > Custom Fields).

``CustomFieldDefinition``  one typed field of one record type (Pro's ``entity_type``): its name (the key in URLs and
                           the API), label, data type, options (select types), whether it allows an Other value and
                           whether it is required.
``CustomFieldValue``       side table: the value of one field on one record. Exactly one of the six record columns is
                           set, the one of the definition's record type. ``value`` keeps the value as entered, in its
                           canonical text form; ``value_options`` keeps a Multi Select field's choices. No column is
                           added to an OSS table, and OSS metadata (``DojoMeta``) is left as it is.

A value is read through its definition's current data type (``services.typed_value``): after a type change, values
that no longer fit are treated as empty, as in Pro, and come back if the type is changed back. Deleting a definition
deletes its values (CASCADE), and deleting a record deletes the values on it. Both models are tracked by pghistory,
so the Audit Log lists every change.
"""
import pghistory
from django.core.validators import RegexValidator
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.pro.custom_fields.constants import NAME_MAX_LENGTH, NAME_PATTERN, EntityType, FieldType

_AUDIT_META = {
    "indexes": [
        models.Index(fields=["pgh_created_at"]),
        models.Index(fields=["pgh_label"]),
        models.Index(fields=["pgh_context_id"]),
    ],
}

# The record columns of CustomFieldValue, one per entity type (the column is named after the entity type).
RECORD_FIELDS = tuple(EntityType.values)


def _tracked(model):
    return pghistory.track(
        pghistory.InsertEvent(),
        pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
        pghistory.DeleteEvent(),
        meta=_AUDIT_META,
    )(model)


@_tracked
class CustomFieldDefinition(models.Model):
    entity_type = models.CharField(_("Record Type"), max_length=32, choices=EntityType.choices,
                                   default=EntityType.FINDING,
                                   help_text=_("The object type this custom field applies to"))
    name = models.CharField(_("Name"), max_length=NAME_MAX_LENGTH, validators=[RegexValidator(
        NAME_PATTERN, _("Use lowercase letters, digits and underscores only."))],
        help_text=_("The stable identifier used in URLs and as the column/filter/sort key (a slug)"))
    label = models.CharField(_("Label"), max_length=NAME_MAX_LENGTH, blank=True, help_text=_(
        "The human-readable display label shown as the column header and field label; falls back to the name when "
        "blank"))
    field_type = models.CharField(_("Data Type"), max_length=20, choices=FieldType.choices, default=FieldType.TEXT,
                                  help_text=_("The datatype used to validate values and to filter and sort the field"))
    options = models.JSONField(_("Options"), default=list, blank=True,
                               help_text=_("Allowed values for single/multi-select fields; ignored for other types"))
    allow_other = models.BooleanField(_("Allow Other"), default=False, help_text=_(
        "Whether a single/multi-select field also offers an Other choice that takes a typed value; ignored for other "
        "types"))
    required = models.BooleanField(_("Required"), default=False,
                                   help_text=_("Whether a value for this field is required on its entity"))
    created = models.DateTimeField(_("Created Timestamp"), auto_now_add=True,
                                   help_text=_("The time that the definition was created"))
    updated = models.DateTimeField(_("Updated Timestamp"), auto_now=True,
                                   help_text=_("The last time the definition was updated"))

    class Meta:
        ordering = ("-created", "-id")
        verbose_name = _("Custom Field Definition")
        verbose_name_plural = _("Custom Field Definitions")
        constraints = [
            models.UniqueConstraint(fields=["entity_type", "name"], name="pro_cf_definition_unique_name"),
        ]

    def __str__(self):
        return f"{self.entity_type}.{self.name}"

    @property
    def display_label(self):
        return self.label or self.name


def _exactly_one_record():
    """Exactly one record column is set."""
    condition = Q()
    for name in RECORD_FIELDS:
        condition |= Q(**{f"{name}__isnull": False}, **{f"{other}__isnull": True for other in RECORD_FIELDS if other != name})
    return condition


def _record(model, related_name):
    # Indexed through the per-record unique constraint below, which leads with the record column.
    return models.ForeignKey(model, null=True, blank=True, on_delete=models.CASCADE, db_index=False,
                             related_name=related_name)


@_tracked
class CustomFieldValue(models.Model):
    definition = models.ForeignKey(CustomFieldDefinition, on_delete=models.CASCADE, related_name="values")
    finding = _record("dojo.Finding", "pro_custom_field_values")
    product = _record("dojo.Product", "pro_custom_field_values")
    product_type = _record("dojo.Product_Type", "pro_custom_field_values")
    engagement = _record("dojo.Engagement", "pro_custom_field_values")
    test = _record("dojo.Test", "pro_custom_field_values")
    risk_acceptance = _record("dojo.Risk_Acceptance", "pro_custom_field_values")
    value = models.TextField(_("Value"), blank=True, default="",
                             help_text=_("The raw value as entered; the canonical form that always round-trips"))
    value_options = models.JSONField(_("Value Options"), default=list, blank=True,
                                     help_text=_("Selected options for multi-select fields"))
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Custom Field Value")
        verbose_name_plural = _("Custom Field Values")
        constraints = [
            models.CheckConstraint(condition=_exactly_one_record(), name="pro_cf_value_one_record"),
            *(models.UniqueConstraint(fields=[name, "definition"], condition=Q(**{f"{name}__isnull": False}),
                                      name=f"pro_cf_value_unique_{name}") for name in RECORD_FIELDS),
        ]

    def __str__(self):
        return f"{self.definition_id}: {self.value}"

    @property
    def record_id(self):
        return next((getattr(self, f"{name}_id") for name in RECORD_FIELDS if getattr(self, f"{name}_id")), None)
