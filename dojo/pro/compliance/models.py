"""
Compliance side tables. Nothing here changes an OSS table: Scan Cadence policies point at OSS Product_Type,
Regulation, Product and Test_Type rows, and statuses are what the evaluator last computed for each in-scope asset of a
policy. A Regulatory Profile is a one-to-one side row of an asset; ComplianceSettings holds the superuser switch that
turns profiles on. A CRA report records what people did about one Article 14 obligation of an asset and when; it never
says that anything was sent to an authority on its own. A Targeted Risk Analysis and a PCI ASV scan record are what
people entered for PCI DSS; neither says that anything is compliant. An EU evidence override is what an assessor
recorded for one control of a CRA or DORA catalog, and an EU evidence pack is a dated, frozen copy of that evidence.
A FedRAMP profile, POA&M item details and POA&M snapshots are what people recorded for Federal Compliance and a frozen
copy of the POA&M; none says that anything is authorized or compliant.
"""
import crum
import pghistory
from django.core.exceptions import ValidationError
from django.core.validators import (
    EmailValidator,
    MaxValueValidator,
    MinValueValidator,
    RegexValidator,
    URLValidator,
)
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.pro.compliance.constants import (
    CRA_TITLE_LENGTH,
    CVD_POLICY_URL_LENGTH,
    DEFAULT_GRACE_DAYS,
    DEFAULT_INTERVAL_DAYS,
    DEVICE_IDENTIFIER_LENGTH,
    EU_CONTROL_ID_LENGTH,
    EU_REFERENCE_LENGTH,
    EVIDENCE_CATALOG_CHOICES,
    FEDRAMP_TEXT_LENGTH,
    MAX_DAYS,
    NAME_LENGTH,
    OSCAL_HREF_LENGTH,
    PATCH_CYCLE_MAX_DAYS,
    PCI_IN_SCOPE,
    PCI_REQUIREMENT_DEFAULT,
    PCI_REQUIREMENT_LENGTH,
    PCI_TEXT_LENGTH,
    POAM_DEFAULT_PREFIX,
    POAM_PREFIX_LENGTH,
    SCOPE_SELECTOR,
    SECURITY_CONTACT_LENGTH,
    SELECTORS,
    URL_SCHEMES,
    CadenceStatus,
    CraProductClass,
    CraReportKind,
    CraStage,
    EuOverrideStatus,
    FedrampImpactLevel,
    PciComponentKind,
    PciScope,
    PresetChangeAction,
    PresetChangeKind,
    PresetStatus,
    ScanItemPolicy,
    Scope,
    SubmissionStage,
)
from dojo.product.models import Product

_EMPTY = {"product_type": Q(product_type__isnull=True), "regulation": Q(regulation__isnull=True),
          "business_criticality": Q(business_criticality=""), "product": Q(product__isnull=True)}


def _scope_condition():
    """Each scope requires its own selector and forbids the others (Pro: exactly one selector is populated)."""
    condition = Q()
    for scope, selector in SCOPE_SELECTOR.items():
        part = Q(scope_type=scope)
        for name in SELECTORS:
            part &= ~_EMPTY[name] if name == selector else _EMPTY[name]
        condition |= part
    return condition


class ScanCadencePolicy(models.Model):
    name = models.CharField(_("Policy Name"), max_length=NAME_LENGTH)
    enabled = models.BooleanField(_("Enable Policy"), default=True)
    scope_type = models.CharField(_("Scope"), max_length=20, choices=Scope.choices, default=Scope.ALL)
    # A policy's scope target going away takes the policy with it: it would cover nothing.
    product_type = models.ForeignKey("dojo.Product_Type", null=True, blank=True, on_delete=models.CASCADE,
                                     related_name="+")
    regulation = models.ForeignKey("dojo.Regulation", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    business_criticality = models.CharField(max_length=9, choices=Product.BUSINESS_CRITICALITY_CHOICES, blank=True,
                                            default="")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    critical_functions_only = models.BooleanField(_("Only Critical or Important Functions"), default=False)
    required_test_types = models.ManyToManyField("dojo.Test_Type", blank=True, related_name="+",
                                                 verbose_name=_("Qualifying Test Types"))
    interval_days = models.PositiveIntegerField(_("Interval (Days)"), default=DEFAULT_INTERVAL_DAYS,
                                                validators=[MinValueValidator(1), MaxValueValidator(MAX_DAYS)])
    grace_days = models.PositiveIntegerField(_("Grace (Days)"), default=DEFAULT_GRACE_DAYS,
                                             validators=[MaxValueValidator(MAX_DAYS)])
    notify = models.BooleanField(_("Alert When an Asset Becomes Overdue"), default=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name", "id")
        constraints = [
            models.CheckConstraint(condition=_scope_condition(), name="pro_compliance_policy_one_selector"),
            models.CheckConstraint(condition=Q(interval_days__gte=1, interval_days__lte=MAX_DAYS, grace_days__lte=MAX_DAYS),
                                   name="pro_compliance_policy_day_bounds"),
        ]

    def __str__(self):
        return self.name


class ScanCadenceStatus(models.Model):

    """Pro's ProductCadenceStatus: one row per enabled policy and in-scope asset, written only by the evaluator."""

    policy = models.ForeignKey(ScanCadencePolicy, on_delete=models.CASCADE, related_name="statuses")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    status = models.CharField(max_length=20, choices=CadenceStatus.choices)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_test_type = models.ForeignKey("dojo.Test_Type", null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    # When the evaluator first saw this asset overdue; cleared once it is not. alerted_at: when that episode alerted.
    overdue_since = models.DateTimeField(null=True, blank=True)
    alerted_at = models.DateTimeField(null=True, blank=True)
    computed_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=("policy", "product"), name="pro_compliance_status_unique")]
        indexes = [
            models.Index(fields=("product", "status"), name="pro_cad_status_prod_idx"),
            models.Index(fields=("policy", "status"), name="pro_cad_status_policy_idx"),
        ]

    def __str__(self):
        return f"{self.policy_id}/{self.product_id}: {self.status}"


def validate_security_contact(value):
    """An email address, or an http(s) URL of a page or form for reporting vulnerabilities."""
    if not value:
        return
    if "@" in value and "://" not in value:
        EmailValidator(message=_("Enter a valid email address or an http(s) URL."))(value)
        return
    URLValidator(schemes=URL_SCHEMES, message=_("Enter a valid email address or an http(s) URL."))(value)


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class ComplianceSettings(models.Model):

    """Compliance instance settings: a singleton (pk=1), changed by superusers only. With no row, the defaults apply."""

    regulatory_profiles_enabled = models.BooleanField(
        default=False, verbose_name=_("Enable Regulatory Profiles"),
        help_text=_("Show the Regulatory Profile card on each asset, let people with edit permission on the asset fill "
                    "it in, serve /api/v2/regulatory_profiles/, and let Scan Cadence policies limited to critical or "
                    "important functions read the profile instead of business criticality."))
    pci_dss_enabled = models.BooleanField(
        default=False, verbose_name=_("Enable PCI DSS"),
        help_text=_("Show Targeted Risk Analyses and PCI Scan Evidence under Act, and the PCI DSS scope fields of each "
                    "asset's Regulatory Profile. The pages record evidence for an assessor; they do not assess "
                    "compliance."))
    eu_evidence_packs_enabled = models.BooleanField(
        default=False, verbose_name=_("Enable EU Evidence Packs"),
        help_text=_("Show EU Evidence Packs under Act: each CRA-scope or DORA-relevant asset's evidence against the "
                    "CRA and DORA catalogs, assessor overrides and dated packs. Needs Regulatory Profiles. A pack "
                    "collects evidence for an assessor; it does not assess compliance."))
    certification_catalogs_enabled = models.BooleanField(
        default=False, verbose_name=_("Enable Certification Catalogs"),
        help_text=_("Show Certification Catalogs under Act: each asset's evidence against the ISO/IEC 27001 Annex A, "
                    "SOC 2 and NIS2 catalogs by control identifier, the Shared Evidence view, assessor overrides and "
                    "dated packs. Needs Regulatory Profiles. It shows evidence for an assessor; it does not assess "
                    "or attest anything."))
    fda_cyber_device_pack_enabled = models.BooleanField(
        default=False, verbose_name=_("Enable FDA Cyber Device Pack"),
        help_text=_("Show FDA Cyber Device Pack under Act and the FDA fields of each asset's Regulatory Profile: each "
                    "cyber device's evidence against a catalog written for FD&C Act section 524B, its component "
                    "inventory and CycloneDX export, assessor overrides and dated packs. Needs Regulatory Profiles. "
                    "It collects evidence for the manufacturer's submission team; it does not decide clearance, "
                    "approval or compliance."))
    federal_compliance_enabled = models.BooleanField(
        default=False, verbose_name=_("Enable Federal Compliance"),
        help_text=_("Show Federal Compliance under Act: each tracked asset's FedRAMP POA&M items from its findings, "
                    "item details, the monthly ConMon workbook as dated snapshots and an OSCAL POA&M export. It "
                    "prepares material from DefectDojo's records for the provider's own submission; it does not "
                    "decide authorization or compliance."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Compliance Settings")
        verbose_name_plural = _("Compliance Settings")

    def __str__(self):
        return "Compliance Settings"

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        # The rest of this request reads the saved settings, not the copy ``for_request`` kept before the save
        request = crum.get_current_request()
        if request is not None and hasattr(request, REQUEST_CACHE_ATTR):
            delattr(request, REQUEST_CACHE_ATTR)

    @classmethod
    def load(cls):
        """The saved row, or an unsaved instance with the defaults (GET handlers must not write)."""
        return cls.objects.filter(pk=1).first() or cls()

    @classmethod
    def for_request(cls, request):
        """
        ``load()`` once per request: the shell's nav and the asset page's Regulatory Profile card share one read, so
        the card's `Pro:` line on the OSS page adds no query of its own. Without a request it reads now.
        """
        if request is None:
            return cls.load()
        loaded = getattr(request, REQUEST_CACHE_ATTR, None)
        if loaded is None:
            loaded = cls.load()
            setattr(request, REQUEST_CACHE_ATTR, loaded)
        return loaded


# The request attribute ComplianceSettings.for_request keeps its read on
REQUEST_CACHE_ATTR = "_pro_compliance_settings"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class RegulatoryProfile(models.Model):

    """
    Pro's per-asset Regulatory Profile: the facts regulation asks a manufacturer or financial entity to record about a
    product. Each field is the entity's own determination; DefectDojo records it and never decides it. The PCI DSS
    fields are shown while PCI DSS is enabled, the FDA section 524B fields while the FDA Cyber Device Pack is in effect.
    """

    product = models.OneToOneField("dojo.Product", on_delete=models.CASCADE, related_name="pro_regulatory_profile")
    supports_critical_or_important_function = models.BooleanField(
        _("Supports a Critical or Important Function"), default=False,
        help_text=_("The asset supports a function whose disruption would materially impair the business (DORA, "
                    "Regulation (EU) 2022/2554, Article 8(1)). Scan Cadence policies limited to critical or important "
                    "functions cover it."))
    cra_product_class = models.CharField(
        _("CRA Product Class"), max_length=20, choices=CraProductClass.choices, default=CraProductClass.NOT_APPLICABLE,
        help_text=_("The category of the product with digital elements under the Cyber Resilience Act (Regulation (EU) "
                    "2024/2847, Article 7, Annexes III and IV). Any class other than Not Applicable puts the asset in "
                    "CRA scope."))
    support_period_end = models.DateField(
        _("Support Period End"), null=True, blank=True,
        help_text=_("The last day of the support period during which vulnerabilities are handled (CRA Article 13(8))."))
    security_contact = models.CharField(
        _("Security Contact"), max_length=SECURITY_CONTACT_LENGTH, blank=True, default="",
        validators=[validate_security_contact],
        help_text=_("Where to report a vulnerability in the product: an email address or an http(s) URL (CRA Annex I, "
                    "Part II, point 6)."))
    cvd_policy_url = models.URLField(
        _("Disclosure Policy URL"), max_length=CVD_POLICY_URL_LENGTH, blank=True, default="",
        validators=[URLValidator(schemes=URL_SCHEMES)],
        help_text=_("The published coordinated vulnerability disclosure policy (CRA Annex I, Part II, point 5). "
                    "Recorded only; DefectDojo never fetches it."))
    sla_locked = models.BooleanField(
        _("SLA Locked"), default=False,
        help_text=_("Keep the asset's SLA configuration: Criticality to SLA mappings do not move it while regulatory "
                    "profiles are enabled."))
    notes = models.TextField(_("Notes"), blank=True, default="")
    pci_scope = models.CharField(
        _("PCI DSS Scope"), max_length=20, choices=PciScope.choices, default=PciScope.NOT_ASSESSED,
        help_text=_("Where the asset sits in your PCI DSS scope (Requirement 12.5.2). In the cardholder data "
                    "environment and connected-to or security-impacting put it in scope and on PCI Scan Evidence."))
    pci_component_kind = models.CharField(
        _("PCI DSS Component Kind"), max_length=20, choices=PciComponentKind.choices,
        default=PciComponentKind.UNSPECIFIED,
        help_text=_("What kind of system component the asset is, for your inventory of in-scope components."))
    pci_public_facing_web_app = models.BooleanField(
        _("Public-Facing Web Application"), null=True, blank=True,
        help_text=_("Whether the asset is a public-facing web application (Requirement 6.4.2). Unknown follows the "
                    "asset's Internet Accessible setting."))
    pci_assessment_anchor = models.DateField(
        _("Assessment Year Starts"), null=True, blank=True,
        help_text=_("The first day of your PCI DSS assessment year; the quarters of PCI Scan Evidence run from it. "
                    "Empty means January 1."))
    is_cyber_device = models.BooleanField(
        _("Cyber Device"), default=False,
        help_text=_("The manufacturer has determined that the asset is a cyber device under FD&C Act section 524B(c): "
                    "it includes sponsor-validated software, can connect to the internet, and has characteristics "
                    "that could be vulnerable to cybersecurity threats. It puts the asset in the FDA Cyber Device "
                    "Pack."))
    device_identifier = models.CharField(
        _("Device Identifier"), max_length=DEVICE_IDENTIFIER_LENGTH, blank=True, default="",
        help_text=_("The device identifier of the device's UDI, or the manufacturer's model or catalog number."))
    submission_stage = models.CharField(
        _("Submission Stage"), max_length=20, choices=SubmissionStage.choices, default=SubmissionStage.NOT_APPLICABLE,
        help_text=_("Where the device stands with its premarket submission, as the manufacturer records it."))
    patch_cycle_days = models.PositiveIntegerField(
        _("Routine Update Interval (Days)"), null=True, blank=True,
        validators=[MinValueValidator(1), MaxValueValidator(PATCH_CYCLE_MAX_DAYS)],
        help_text=_("How often routine security updates are released for the device (section 524B(b)(2)(A))."))
    patch_cycle_rationale = models.TextField(
        _("Update Interval Rationale"), blank=True, default="",
        help_text=_("Why that interval fits the device and its risk."))
    pci_scope_confirmed_at = models.DateTimeField(_("Scope Confirmed At"), null=True, blank=True)
    pci_scope_confirmed_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                               related_name="+", verbose_name=_("Scope Confirmed By"))
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Regulatory Profile")
        verbose_name_plural = _("Regulatory Profiles")

    def __str__(self):
        return f"Regulatory profile of {self.product_id}"

    @property
    def in_cra_scope(self):
        return self.cra_product_class != CraProductClass.NOT_APPLICABLE

    @property
    def in_pci_scope(self):
        return self.pci_scope in PCI_IN_SCOPE

    @property
    def effective_public_facing_web_app(self):
        """The recorded answer, or the asset's OSS Internet Accessible setting while it is Unknown."""
        if self.pci_public_facing_web_app is not None:
            return self.pci_public_facing_web_app
        return bool(self.product.internet_accessible)


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class CraReport(models.Model):

    """
    One report obligation under Article 14 of the Cyber Resilience Act (Regulation (EU) 2024/2847) for an asset: an
    actively exploited vulnerability or a severe incident. The deadlines are computed from ``aware_at`` (and, for the
    final report, ``corrective_measure_at`` or ``notification_submitted_at``); the ``*_submitted_at`` fields are when a
    person says they submitted that report through the single reporting platform. DefectDojo sends nothing.
    """

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_cra_reports")
    kind = models.CharField(_("Kind"), max_length=20, choices=CraReportKind.choices,
                            default=CraReportKind.VULNERABILITY)
    title = models.CharField(_("Title"), max_length=CRA_TITLE_LENGTH)
    findings = models.ManyToManyField("dojo.Finding", blank=True, related_name="pro_cra_reports",
                                      verbose_name=_("Linked Findings"))
    aware_at = models.DateTimeField(
        _("Aware At"), help_text=_("When the manufacturer became aware of the actively exploited vulnerability or the "
                                   "severe incident. The early warning and notification deadlines run from here."))
    corrective_measure_at = models.DateTimeField(
        _("Corrective Measure Available At"), null=True, blank=True,
        help_text=_("Vulnerabilities only: when a corrective or mitigating measure became available. The final "
                    "report is due 14 days later."))
    early_warning_submitted_at = models.DateTimeField(_("Early Warning Submitted At"), null=True, blank=True)
    notification_submitted_at = models.DateTimeField(_("Notification Submitted At"), null=True, blank=True)
    final_report_submitted_at = models.DateTimeField(_("Final Report Submitted At"), null=True, blank=True)
    owner = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                              verbose_name=_("Owner"))
    notes = models.TextField(_("Notes"), blank=True, default="")
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("CRA Article 14 Report")
        verbose_name_plural = _("CRA Article 14 Reports")
        ordering = ("-aware_at", "-id")
        indexes = [models.Index(fields=("product", "aware_at"), name="pro_cra_report_prod_idx")]

    def __str__(self):
        return self.title

    def submitted_at(self, stage):
        return getattr(self, f"{stage}_submitted_at")


class CraSuggestionDismissal(models.Model):

    """A known-exploited finding an editor said needs no Article 14 report: it is no longer suggested."""

    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, related_name="pro_cra_dismissal")
    dismissed_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    dismissed_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"CRA suggestion dismissed for finding {self.finding_id}"


class CraDeadlineAlert(models.Model):

    """One row per report and stage whose approaching deadline was alerted, so each stage alerts once."""

    report = models.ForeignKey(CraReport, on_delete=models.CASCADE, related_name="alerts")
    stage = models.CharField(max_length=20, choices=CraStage.choices)
    alerted_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=("report", "stage"), name="pro_cra_alert_unique")]

    def __str__(self):
        return f"{self.report_id}/{self.stage}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class FrameworkPresetApplication(models.Model):

    """One application of a Framework Preset: which definition, by whom, and whether it was reverted."""

    preset_key = models.CharField(max_length=64)
    preset_version = models.CharField(max_length=32)
    variant = models.CharField(max_length=16, blank=True, default="")
    status = models.CharField(max_length=16, choices=PresetStatus.choices, default=PresetStatus.APPLIED)
    applied_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    applied_at = models.DateTimeField()
    reverted_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    reverted_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("Framework Preset Application")
        verbose_name_plural = _("Framework Preset Applications")
        ordering = ("-applied_at", "-id")

    def __str__(self):
        return f"{self.preset_key} {self.variant} ({self.status})".replace("  ", " ")


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent())
class FrameworkPresetChange(models.Model):

    """
    The revert log: one row per object an application created or updated, with the values the preset governs before
    (None for a created object) and after. The object is referenced by id only, so the row outlives it.
    """

    application = models.ForeignKey(FrameworkPresetApplication, on_delete=models.CASCADE, related_name="changes")
    item_key = models.CharField(max_length=64)
    kind = models.CharField(max_length=20, choices=PresetChangeKind.choices)
    action = models.CharField(max_length=10, choices=PresetChangeAction.choices)
    object_id = models.PositiveIntegerField()
    object_name = models.CharField(max_length=128)
    before = models.JSONField(null=True, blank=True)
    after = models.JSONField()

    class Meta:
        ordering = ("id",)

    def __str__(self):
        return f"{self.application_id}: {self.action} {self.kind} {self.object_id}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class TargetedRiskAnalysis(models.Model):

    """
    A PCI DSS targeted risk analysis (Requirement 12.3.1) supporting a frequency or timeframe the entity chose, such as
    the patch windows of Requirement 6.3.3. Instance-wide, as in Pro. The status and the review due date are computed
    from ``approved_at`` (dojo.pro.compliance.pci); editing the analysis after an approval makes it a draft again.
    """

    requirement = models.CharField(
        _("PCI DSS Requirement"), max_length=PCI_REQUIREMENT_LENGTH, default=PCI_REQUIREMENT_DEFAULT,
        validators=[RegexValidator(r"^\d{1,2}(\.\d{1,2}){0,4}$", _("Enter a requirement number such as 6.3.3."))],
        help_text=_("The requirement whose frequency or timeframe this analysis supports, such as 6.3.3."))
    title = models.CharField(_("Title"), max_length=PCI_TEXT_LENGTH)
    assets_and_threats = models.TextField(
        _("Assets and Threats"), help_text=_("The assets being protected and the threats the requirement protects "
                                             "them against."))
    likelihood_and_impact = models.TextField(
        _("Likelihood and Impact"), help_text=_("What makes those threats more or less likely to be realized, and what "
                                                "drives their impact."))
    decision = models.TextField(
        _("Decision"), help_text=_("How often the activity is performed, or how quickly, and why that frequency keeps "
                                   "the likelihood of the threats low."))
    owner = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                              verbose_name=_("Owner"))
    approved_at = models.DateTimeField(_("Approved At"), null=True, blank=True)
    approved_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+", verbose_name=_("Approved By"))
    retired = models.BooleanField(_("Retired"), default=False,
                                  help_text=_("No longer in use; kept for the record."))
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Targeted Risk Analysis")
        verbose_name_plural = _("Targeted Risk Analyses")
        ordering = ("requirement", "title", "id")

    def __str__(self):
        return f"{self.requirement} {self.title}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class PciAsvScan(models.Model):

    """
    An external vulnerability scan by an Approved Scanning Vendor (Requirement 11.3.2), as a person recorded it. Whether
    it passed is what that person entered from the vendor's report; DefectDojo does not read or verify the report.
    """

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_pci_asv_scans")
    completed_on = models.DateField(_("Scan Completed On"))
    vendor = models.CharField(_("Approved Scanning Vendor"), max_length=PCI_TEXT_LENGTH)
    passing = models.BooleanField(_("Passing Scan"), default=False,
                                  help_text=_("The vendor's report says this scan passed."))
    reference = models.CharField(
        _("Report Reference"), max_length=PCI_TEXT_LENGTH, blank=True, default="",
        help_text=_("The vendor's report ID, or where the report is kept. DefectDojo does not open it."))
    notes = models.TextField(_("Notes"), blank=True, default="")
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("PCI ASV Scan")
        verbose_name_plural = _("PCI ASV Scans")
        ordering = ("-completed_on", "-id")
        indexes = [models.Index(fields=("product", "completed_on"), name="pro_pci_asv_prod_idx")]

    def __str__(self):
        return f"{self.vendor} {self.completed_on}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class EuEvidenceOverride(models.Model):

    """
    What an assessor recorded for one control of an EU or certification catalog on one asset, with the required justification. It is
    shown beside the control's automatic status and never replaces it; ``catalog_version`` is the catalog it was
    recorded against.
    """

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_eu_overrides")
    catalog = models.CharField(_("Catalog"), max_length=16, choices=EVIDENCE_CATALOG_CHOICES)
    control_id = models.CharField(_("Control"), max_length=EU_CONTROL_ID_LENGTH)
    catalog_version = models.CharField(_("Catalog Version"), max_length=32)
    status = models.CharField(_("Assessor Status"), max_length=20, choices=EuOverrideStatus.choices)
    justification = models.TextField(_("Justification"),
                                     help_text=_("Why the evidence shows this status. Required, and kept in the pack."))
    reference = models.CharField(_("Reference"), max_length=EU_REFERENCE_LENGTH, blank=True, default="",
                                 help_text=_("Where the supporting evidence is kept, such as a document ID or a URL. "
                                             "DefectDojo does not open it."))
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("EU Evidence Override")
        verbose_name_plural = _("EU Evidence Overrides")
        constraints = [models.UniqueConstraint(fields=("product", "catalog", "control_id"),
                                               name="pro_eu_override_unique")]

    def __str__(self):
        return f"{self.catalog} {self.control_id} on {self.product_id}: {self.status}"

    def clean(self):
        # An empty justification is refused by the field itself (blank=False); this refuses one of only spaces.
        if self.justification and not self.justification.strip():
            raise ValidationError({"justification": _("A justification is required.")})


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent())
class EuEvidencePack(models.Model):

    """
    A dated, frozen copy of one asset's evidence against one EU or certification catalog: every control's automatic status and its
    override at ``generated_at``, as JSON. A pack is never changed after it is saved (``save`` refuses); it can only be
    deleted.
    """

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_eu_packs")
    catalog = models.CharField(_("Catalog"), max_length=16, choices=EVIDENCE_CATALOG_CHOICES)
    catalog_version = models.CharField(_("Catalog Version"), max_length=32)
    generated_at = models.DateTimeField(_("Generated At"))
    generated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    data = models.JSONField()

    class Meta:
        verbose_name = _("EU Evidence Pack")
        verbose_name_plural = _("EU Evidence Packs")
        ordering = ("-generated_at", "-id")
        indexes = [models.Index(fields=("product", "catalog", "generated_at"), name="pro_eu_pack_prod_idx")]

    def __str__(self):
        return f"{self.catalog} pack of {self.product_id} at {self.generated_at:%Y-%m-%d %H:%M}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            msg = "An EU evidence pack is immutable once saved."
            raise ValidationError(msg)
        super().save(*args, **kwargs)


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class FedrampProfile(models.Model):

    """
    Pro's per-asset Compliance Profile for FedRAMP: the asset is one system boundary, and Track POA&M lists it under
    Federal Compliance. The names and identifiers are the provider's own, copied into the deliverables.
    """

    product = models.OneToOneField("dojo.Product", on_delete=models.CASCADE, related_name="pro_fedramp_profile")
    enabled = models.BooleanField(_("Track POA&M"), default=False,
                                  help_text=_("List this asset under Federal Compliance and derive POA&M items from "
                                              "its findings."))
    poam_prefix = models.CharField(
        _("POA&M ID Prefix"), max_length=POAM_PREFIX_LENGTH, default=POAM_DEFAULT_PREFIX,
        validators=[RegexValidator(r"^[A-Za-z0-9][A-Za-z0-9_-]*$",
                                   _("Use letters, digits, hyphens and underscores, starting with a letter or digit."))],
        help_text=_("Each item's POA&M ID is this prefix, a hyphen and the finding's ID."))
    impact_level = models.CharField(_("Impact Level"), max_length=10, choices=FedrampImpactLevel.choices, blank=True,
                                    default="")
    csp_name = models.CharField(_("Cloud Service Provider"), max_length=FEDRAMP_TEXT_LENGTH, blank=True, default="")
    system_name = models.CharField(_("Cloud Service Offering"), max_length=FEDRAMP_TEXT_LENGTH, blank=True,
                                   default="", help_text=_("The system or offering name, as in the SSP."))
    system_id = models.CharField(_("FedRAMP System Identifier"), max_length=100, blank=True, default="")
    default_poc = models.CharField(_("Default Point of Contact"), max_length=FEDRAMP_TEXT_LENGTH, blank=True,
                                   default="", help_text=_("Used for items with no point of contact of their own."))
    scan_item_policy = models.CharField(_("Scan Item Policy"), max_length=16, choices=ScanItemPolicy.choices,
                                        default=ScanItemPolicy.ALL_OPEN,
                                        help_text=_("Which open items the snapshot workbook and the OSCAL export "
                                                    "carry. The POA&M Items page always lists every item."))
    oscal_ssp_href = models.CharField(_("OSCAL SSP Reference"), max_length=OSCAL_HREF_LENGTH, blank=True, default="",
                                      help_text=_("Where the OSCAL system security plan is kept, written into the "
                                                  "export's import-ssp. DefectDojo does not open it."))
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("FedRAMP Profile")
        verbose_name_plural = _("FedRAMP Profiles")

    def __str__(self):
        return f"FedRAMP profile of {self.product_id}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class PoamItemDetail(models.Model):

    """What people entered for one finding's POA&M item: who resolves it, the plan and milestones, vendor dependency."""

    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, related_name="pro_poam_detail")
    point_of_contact = models.CharField(_("Point of Contact"), max_length=FEDRAMP_TEXT_LENGTH, blank=True, default="")
    resources_required = models.TextField(_("Resources Required"), blank=True, default="")
    remediation_plan = models.TextField(_("Remediation Plan"), blank=True, default="",
                                        help_text=_("The plan to resolve the weakness, with its planned milestones "
                                                    "and dates."))
    vendor_dependency = models.BooleanField(_("Vendor Dependency"), default=False,
                                            help_text=_("Remediation depends on a downstream vendor."))
    last_vendor_checkin = models.DateField(_("Last Vendor Check-in Date"), null=True, blank=True)
    vendor_product_name = models.CharField(_("Vendor Dependent Product Name"), max_length=FEDRAMP_TEXT_LENGTH,
                                           blank=True, default="")
    comments = models.TextField(_("Comments"), blank=True, default="")
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("POA&M Item Detail")
        verbose_name_plural = _("POA&M Item Details")

    def __str__(self):
        return f"POA&M details of finding {self.finding_id}"

    def clean(self):
        # The template: the vendor's product is required with a vendor dependency and left blank without one.
        if self.vendor_dependency and not self.vendor_product_name.strip():
            raise ValidationError({"vendor_product_name": _("Name the vendor's product for a vendor dependency.")})
        if not self.vendor_dependency and (self.vendor_product_name.strip() or self.last_vendor_checkin):
            raise ValidationError({"vendor_dependency": _("Vendor fields need a vendor dependency.")})


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent())
class PoamSnapshot(models.Model):

    """
    A dated, frozen copy of one asset's POA&M for a ConMon month: the profile header, the Open and Closed items, an
    inventory and the counts, as JSON. Never changed after it is saved (``save`` refuses); it can only be deleted.
    """

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_poam_snapshots")
    period = models.DateField(_("Period"), help_text=_("The first day of the ConMon month."))
    generated_at = models.DateTimeField(_("Generated At"))
    generated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    data = models.JSONField()

    class Meta:
        verbose_name = _("POA&M Snapshot")
        verbose_name_plural = _("POA&M Snapshots")
        ordering = ("-generated_at", "-id")
        indexes = [models.Index(fields=("product", "generated_at"), name="pro_poam_snap_prod_idx")]

    def __str__(self):
        return f"POA&M snapshot of {self.product_id} for {self.period:%Y-%m}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            msg = "A POA&M snapshot is immutable once saved."
            raise ValidationError(msg)
        super().save(*args, **kwargs)
