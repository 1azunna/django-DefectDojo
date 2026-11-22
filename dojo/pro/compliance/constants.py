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


class CraReportKind(models.TextChoices):

    """What a CRA Article 14 report is about: Article 14(2) or Article 14(4) of Regulation (EU) 2024/2847."""

    VULNERABILITY = "vulnerability", _("Actively Exploited Vulnerability")
    INCIDENT = "incident", _("Severe Incident")


class CraStage(models.TextChoices):

    """The three reports Article 14 asks for, in the order they are due."""

    EARLY_WARNING = "early_warning", _("Early Warning")
    NOTIFICATION = "notification", _("Notification")
    FINAL_REPORT = "final_report", _("Final Report")


class CraStageStatus(models.TextChoices):
    SUBMITTED = "submitted", _("Submitted")
    OVERDUE = "overdue", _("Overdue")
    DUE_SOON = "due_soon", _("Due Soon")
    DUE = "due", _("Due")
    NOT_YET_DUE = "not_yet_due", _("Not Yet Due")


CRA_STAGE_TAG = {
    CraStageStatus.SUBMITTED: "dd-tag--ok",
    CraStageStatus.OVERDUE: "dd-tag--danger",
    CraStageStatus.DUE_SOON: "dd-tag--warn",
    CraStageStatus.DUE: "dd-tag--info",
    CraStageStatus.NOT_YET_DUE: "dd-tag--neutral",
}
# The stage each mark needs submitted first.
CRA_STAGE_BEFORE = {CraStage.NOTIFICATION: CraStage.EARLY_WARNING, CraStage.FINAL_REPORT: CraStage.NOTIFICATION}
CRA_EARLY_WARNING_HOURS = 24  # Article 14(2)(a) and 14(4)(a): from becoming aware
CRA_NOTIFICATION_HOURS = 72  # Article 14(2)(b) and 14(4)(b): from becoming aware
CRA_VULNERABILITY_FINAL_DAYS = 14  # Article 14(2)(c): after a corrective or mitigating measure is available
CRA_INCIDENT_FINAL_MONTHS = 1  # Article 14(4)(c): after the incident notification was submitted
CRA_DUE_SOON_HOURS = 12  # a stage is "due soon", and alerted once, this close to its deadline
CRA_TITLE_LENGTH = 300
MAX_CRA_SUGGESTIONS = 50  # suggestions listed on the page; the card says how many more there are
MAX_CRA_ALERTS_PER_RUN = 200
MAX_CRA_FINDING_OPTIONS = 500  # findings offered when linking findings to a report


class PresetStatus(models.TextChoices):
    APPLIED = "applied", _("Applied")
    REVERTED = "reverted", _("Reverted")


class PresetChangeKind(models.TextChoices):
    SLA_CONFIGURATION = "sla_configuration", _("SLA Configuration")
    CADENCE_POLICY = "cadence_policy", _("Scan Cadence Policy")


class PresetChangeAction(models.TextChoices):
    CREATE = "create", _("Create")
    UPDATE = "update", _("Update")


PRESET_HISTORY_ROWS = 50  # applications listed on the Framework Presets page, newest first
MAX_PRESET_TARGET_OPTIONS = 500  # SLA configurations offered as a preset target


class PciScope(models.TextChoices):

    """Where the asset sits in the entity's PCI DSS scope (Requirement 12.5.2); the first two put it in scope."""

    NOT_ASSESSED = "not_assessed", _("Not Assessed")
    CDE = "cde", _("In the Cardholder Data Environment")
    CONNECTED = "connected", _("Connected-to or Security-Impacting")
    OUT_OF_SCOPE = "out_of_scope", _("Out of Scope")


PCI_IN_SCOPE = (PciScope.CDE, PciScope.CONNECTED)


class PciComponentKind(models.TextChoices):
    UNSPECIFIED = "unspecified", _("Unspecified")
    APPLICATION = "application", _("Application")
    SERVER = "server", _("Server")
    NETWORK_DEVICE = "network_device", _("Network Device")
    CLOUD_SERVICE = "cloud_service", _("Cloud Service")
    WORKSTATION = "workstation", _("Workstation")
    OTHER = "other", _("Other")


PCI_SCOPE_CONFIRM_MONTHS = 12  # Requirement 12.5.2: scope confirmed at least once every 12 months
PCI_TRA_REVIEW_MONTHS = 12  # Requirement 12.3.1: each analysis reviewed at least once every 12 months
PCI_CRITICAL_PATCH_MONTHS = 1  # Requirement 6.3.3: critical vulnerabilities resolved within one month
PCI_QUARTER_MONTHS = 3  # Requirements 11.3.1 and 11.3.2: at least once every three months
PCI_YEARS_OFFERED = 5  # the current assessment year and the four before it, as Pro's year select
PCI_HIGH_SEVERITIES = ("Critical", "High")
PCI_REQUIREMENT_DEFAULT = "6.3.3"
PCI_REQUIREMENT_LENGTH = 20
PCI_TEXT_LENGTH = 300
MAX_PCI_ROWS = 5000  # rows per workbook sheet and per page list; the page says when more exist
MAX_PCI_PAGE_ROWS = 200


class TraStatus(models.TextChoices):
    DRAFT = "draft", _("Draft")
    APPROVED = "approved", _("Approved")
    REVIEW_OVERDUE = "review_overdue", _("Review Overdue")
    RETIRED = "retired", _("Retired")


TRA_STATUS_TAG = {
    TraStatus.DRAFT: "dd-tag--neutral",
    TraStatus.APPROVED: "dd-tag--ok",
    TraStatus.REVIEW_OVERDUE: "dd-tag--danger",
    TraStatus.RETIRED: "dd-tag--neutral",
}


class EvidenceStatus(models.TextChoices):
    SATISFIED = "satisfied", _("Satisfied")
    NOT_SATISFIED = "not_satisfied", _("Not Satisfied")
    ATTENTION = "attention", _("Needs Attention")
    IN_PROGRESS = "in_progress", _("In Progress")
    NOT_YET = "not_yet", _("Not Yet")
    NOT_APPLICABLE = "not_applicable", _("Not Applicable")


EVIDENCE_STATUS_TAG = {
    EvidenceStatus.SATISFIED: "dd-tag--ok",
    EvidenceStatus.NOT_SATISFIED: "dd-tag--danger",
    EvidenceStatus.ATTENTION: "dd-tag--warn",
    EvidenceStatus.IN_PROGRESS: "dd-tag--info",
    EvidenceStatus.NOT_YET: "dd-tag--neutral",
    EvidenceStatus.NOT_APPLICABLE: "dd-tag--neutral",
}


class EuCatalog(models.TextChoices):

    """The EU obligation catalogs of EU Evidence Packs (dojo.pro.compliance.eu_catalogs)."""

    CRA = "cra", _("Cyber Resilience Act")
    DORA = "dora", _("Digital Operational Resilience Act")


class CertCatalog(models.TextChoices):

    """The certification control catalogs of Certification Catalogs (dojo.pro.compliance.cert_catalogs)."""

    ISO27001 = "iso27001", _("ISO/IEC 27001:2022 Annex A")
    SOC2 = "soc2", _("SOC 2 Trust Services Criteria")
    NIS2 = "nis2", _("NIS2 Directive")


class FdaCatalog(models.TextChoices):

    """The FDA catalog of the FDA Cyber Device Pack (dojo.pro.compliance.fda_catalog)."""

    FDA524B = "fda524b", _("FDA Section 524B Cyber Device")


# Every catalog an evidence override or pack can name: the EU ones (6.5), the certification ones (6.6), then FDA (6.7).
class CmmcCatalog(models.TextChoices):

    """The CMMC Level 2 catalog of Federal Compliance part B (dojo.pro.compliance.cmmc_catalog)."""

    CMMC_L2 = "cmmc_l2", _("CMMC Level 2 (NIST SP 800-171 Rev. 2)")


EVIDENCE_CATALOG_CHOICES = [*EuCatalog.choices, *CertCatalog.choices, *FdaCatalog.choices, *CmmcCatalog.choices]


class SubmissionStage(models.TextChoices):

    """Where a cyber device stands with its FDA premarket submission, as the manufacturer records it."""

    NOT_APPLICABLE = "not_applicable", _("Not Applicable")
    PREPARING = "preparing", _("Preparing a Premarket Submission")
    SUBMITTED = "submitted", _("Premarket Submission Sent")
    ON_MARKET = "on_market", _("On the Market")


class EuStatus(models.TextChoices):

    """A control's automatic status: what DefectDojo's records show. Manual: no record in DefectDojo can show it."""

    EVIDENCE_PRESENT = "evidence_present", _("Evidence Present")
    GAP = "gap", _("Gap")
    NOT_APPLICABLE = "not_applicable", _("Not Applicable")
    MANUAL = "manual", _("Manual")


class EuOverrideStatus(models.TextChoices):

    """What an assessor recorded for a control, beside its automatic status."""

    EVIDENCE_PRESENT = "evidence_present", _("Evidence Present")
    GAP = "gap", _("Gap")
    NOT_APPLICABLE = "not_applicable", _("Not Applicable")


EU_STATUS_TAG = {
    EuStatus.EVIDENCE_PRESENT: "dd-tag--ok",
    EuStatus.GAP: "dd-tag--danger",
    EuStatus.NOT_APPLICABLE: "dd-tag--neutral",
    EuStatus.MANUAL: "dd-tag--info",
}
EU_CONTROL_ID_LENGTH = 32
EU_REFERENCE_LENGTH = 300
EU_WEEKLY_SCAN_DAYS = 7  # RTS 2024/1774 Article 10(2)(b): weekly for assets supporting critical or important functions
EU_YEARLY_TEST_MONTHS = 12  # DORA Article 24(6): at least yearly
MAX_EU_REPORTS = 500  # CRA reports of one asset read for the Article 14 rules
MAX_EU_PACKS_LISTED = 20  # packs listed per asset and catalog, newest first
EU_ASSETS_PER_PAGE = 50
CERT_SUMMARY_MAX_LENGTH = 160  # a certification control summary is a short description in our own words, never the text
DEVICE_IDENTIFIER_LENGTH = 100
PATCH_CYCLE_MAX_DAYS = 3650
MAX_INVENTORY_COMPONENTS = 2000  # inventory rows read per cyber device; the page and the SBOM say when it is truncated

# Federal Compliance (PRO-FEATURE-MAP 6.8 part A): FedRAMP POA&M items, the monthly ConMon workbook and OSCAL POA&M.


class FedrampImpactLevel(models.TextChoices):
    LI_SAAS = "li_saas", _("LI-SaaS")
    LOW = "low", _("Low")
    MODERATE = "moderate", _("Moderate")
    HIGH = "high", _("High")


class ScanItemPolicy(models.TextChoices):

    """Pro's Scan Item Policy: which open items the deliverables (snapshot workbook and OSCAL) carry."""

    ALL_OPEN = "all_open", _("Include All Open Items")
    PAST_DUE_ONLY = "past_due_only", _("Past-Due Items Only (ConMon Minimum)")


# DefectDojo severity -> FedRAMP risk rating. The POA&M template's rating list is Low, Moderate and High, and FedRAMP
# remediates Critical with High; Info is not a POA&M item.
FEDRAMP_RISK_BY_SEVERITY = {"Critical": "High", "High": "High", "Medium": "Moderate", "Low": "Low"}
# The template's Scheduled Completion Date: Original Detection Date plus these calendar days.
FEDRAMP_REMEDIATION_DAYS = {"High": 30, "Moderate": 90, "Low": 180}
POAM_PREFIX_LENGTH = 10
POAM_DEFAULT_PREFIX = "V"
FEDRAMP_TEXT_LENGTH = 300
OSCAL_HREF_LENGTH = 500
MAX_POAM_ITEMS = 5000  # items per workbook tab and per OSCAL document; the deliverable says when more exist
MAX_POAM_ASSET_IDS = 20  # asset identifiers listed per item
MAX_FEDRAMP_INVENTORY_ROWS = 2000
POAM_ITEMS_PER_PAGE = 25
MAX_POAM_SNAPSHOTS_LISTED = 24
MAX_FEDRAMP_SEARCH_RESULTS = 20
EXCEL_CELL_LIMIT = 32000  # Excel refuses a cell over 32,767 characters

# Federal Compliance part B (PRO-FEATURE-MAP 6.8): CMMC Level 2 and NIST SP 800-53 coverage.
CMMC_MAXIMUM_SCORE = 110  # 32 CFR 170.24(c)(2): the number of CMMC Level 2 requirements
CMMC_CONDITIONAL_RATIO = 0.8  # 32 CFR 170.21(a)(2)(i): the score share a Conditional Level 2 status needs
CMMC_CONMON_DAYS = 31  # 3.12.3 reads a ConMon snapshot generated within this many days as ongoing monitoring
