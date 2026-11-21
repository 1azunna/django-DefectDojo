"""Compliance constants: Scan Cadence scopes, statuses and bounds, and the Regulatory Profile's choices."""
from django.db import models
from django.utils.translation import gettext_lazy as _

DOCUMENTATION_URL = "https://docs.defectdojo.com/sensei/scan_cadence_policies/"


class Scope(models.TextChoices):

    """Pro's ``scope_type`` values: exactly one selector of the policy is set for each (none for ALL)."""

    ALL = "all", _("All assets")
    ORGANIZATION = "product_type", _("Organization")
    REGULATION = "regulation", _("Regulation")
    CRITICALITY = "criticality", _("Business Criticality")
    ASSET = "product", _("Asset")


# The selector field each scope requires; every other selector must be empty.
SCOPE_SELECTOR = {
    Scope.ALL: None,
    Scope.ORGANIZATION: "product_type",
    Scope.REGULATION: "regulation",
    Scope.CRITICALITY: "business_criticality",
    Scope.ASSET: "product",
}
SELECTORS = ("product_type", "regulation", "business_criticality", "product")


class CadenceStatus(models.TextChoices):
    COMPLIANT = "compliant", _("Compliant")
    DUE = "due", _("Due")
    OVERDUE = "overdue", _("Overdue")
    NEVER_SCANNED = "never_scanned", _("Never Scanned")


# Worst first, as Pro's dashboard widget lists them.
STATUS_ORDER = (CadenceStatus.OVERDUE, CadenceStatus.NEVER_SCANNED, CadenceStatus.DUE, CadenceStatus.COMPLIANT)
STATUS_TAG = {
    CadenceStatus.COMPLIANT: "dd-tag--ok",
    CadenceStatus.DUE: "dd-tag--warn",
    CadenceStatus.OVERDUE: "dd-tag--danger",
    CadenceStatus.NEVER_SCANNED: "dd-tag--neutral",
}

# "Only Critical or Important Functions" while regulatory profiles are off: Pro's documented fallback.
CRITICAL_FUNCTION_FALLBACK = ("very high", "high")

MAX_DAYS = 36500  # Pro's bound on interval_days and grace_days
DEFAULT_INTERVAL_DAYS = 7
DEFAULT_GRACE_DAYS = 0
NAME_LENGTH = 200

PAGE_SIZES = (10, 25, 50, 100)
MAX_FILTER_OPTIONS = 500  # per filter dropdown on the status table
MAX_FORM_OPTIONS = 2000  # assets and organizations offered by the policy form
MAX_ALERTS_PER_RUN = 200  # overdue alerts sent by one evaluation; the rest go out on the next run
BULK_BATCH = 500
MAX_ATTESTATION_ASSETS = 10000
MAX_ATTESTATION_DAYS = 3660
DEFAULT_ATTESTATION_DAYS = 90
ATTESTATION_FORMATS = ("xlsx", "csv")


class CraProductClass(models.TextChoices):

    """
    The product's category under the Cyber Resilience Act (Regulation (EU) 2024/2847, Article 7 and Annexes III and
    IV). Pro's ``cra_product_class`` values; anything but Not Applicable puts the asset in CRA scope.
    """

    NOT_APPLICABLE = "not_applicable", _("Not Applicable")
    DEFAULT = "default", _("Default")
    IMPORTANT_CLASS_1 = "important_class_1", _("Important, Class I")
    IMPORTANT_CLASS_2 = "important_class_2", _("Important, Class II")
    CRITICAL = "critical", _("Critical")


# The API's 403 body while the superuser setting is off (Pro's wording for its disabled feature flag).
PROFILES_DISABLED = "Regulatory profiles are not enabled."
SECURITY_CONTACT_LENGTH = 255
CVD_POLICY_URL_LENGTH = 512
URL_SCHEMES = ("http", "https")
