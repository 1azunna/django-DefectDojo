"""Shared vocabulary of the custom fields app (no model imports)."""
from django.db import models
from django.utils.translation import gettext_lazy as _


class EntityType(models.TextChoices):

    """The record types a field can belong to: Pro's ``entity_type`` values and labels."""

    FINDING = "finding", _("Finding")
    PRODUCT = "product", _("Asset")
    PRODUCT_TYPE = "product_type", _("Organization")
    ENGAGEMENT = "engagement", _("Engagement")
    TEST = "test", _("Test")
    RISK_ACCEPTANCE = "risk_acceptance", _("Risk Acceptance")


# Pro's query aliases (definitions ?entity_type= and the values filters): asset is product, organization product_type.
ENTITY_ALIASES = {"asset": EntityType.PRODUCT, "organization": EntityType.PRODUCT_TYPE}

# The order of Pro's Entity picker (Settings > Configuration > Custom Fields).
ENTITY_ORDER = (EntityType.PRODUCT_TYPE, EntityType.PRODUCT, EntityType.ENGAGEMENT, EntityType.TEST,
                EntityType.FINDING, EntityType.RISK_ACCEPTANCE)

# Record types whose OSS page carries the Custom Fields card (owner decision 2026-11-19); the others are filled in
# through /api/v2/custom_fields/values/.
EDITOR_ENTITIES = (EntityType.FINDING, EntityType.PRODUCT, EntityType.ENGAGEMENT)


class FieldType(models.TextChoices):
    TEXT = "text", _("Text")
    INTEGER = "integer", _("Integer")
    DECIMAL = "decimal", _("Decimal")
    DATE = "date", _("Date")
    BOOLEAN = "boolean", _("Boolean")
    SINGLE_SELECT = "single_select", _("Single Select")
    MULTI_SELECT = "multi_select", _("Multi Select")


SELECT_TYPES = frozenset({FieldType.SINGLE_SELECT, FieldType.MULTI_SELECT})

NAME_MAX_LENGTH = 120  # Pro's name and label maxLength
NAME_PATTERN = r"^[a-z0-9_]+$"
# Bounds Pro does not state: they keep one value row and one definition small.
TEXT_MAX_LENGTH = 10000
OPTION_MAX_LENGTH = 255
MAX_OPTIONS = 500
DECIMAL_MAX_DIGITS = 30
INTEGER_MAX = 2**63 - 1

# The configuration permission that stands for Pro's global CustomFieldManage: the settings page and every
# definition write. Superusers and staff hold it (dojo.authorization.authorization.user_has_configuration_permission).
MANAGE_PERMISSION = "pro_custom_fields.change_customfielddefinition"
