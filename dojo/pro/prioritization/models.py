"""
Prioritization models.

``PrioritizationEngine``  named, shared scoring configuration (Pro's field names, so a JSON API maps 1:1).
``ProductPrioritization`` side table: asset -> engine (no row = the Default engine). No column on dojo_product.
``FindingPriority``       side table: the scored result per finding (``Finding.pro_priority``). No column on
                          dojo_finding, so the hot table is never rewritten or locked by this app.
``FindingEnrichmentSettings`` singleton: EPSS / CISA KEV lookup switches, feed URLs and last-run status.
``ReachabilityVerdict``   one source's reachability verdict for one finding (scanner import, API or a person).
``FindingRiskInputs``     side table: the resolved reachability the engine scores (``Finding.pro_risk_inputs``).
                          Written by Celery only; pages read it.
``RiskSLASettings``       singleton: whether risk-based SLAs are on (superuser-only; off by default).
``RiskSLAConfiguration``  side table of ``dojo.SLA_Configuration``: Severity or Risk type, the days per Risk band and
                          the KEV cap. No row = Severity type, no cap. No column on dojo_sla_configuration.
``CriticalitySLAMapping`` a business-criticality band and the SLA configuration its assets on the default move to.
"""
import pghistory
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator, URLValidator
from django.db import models
from django.db.models import ProtectedError
from django.utils.translation import gettext_lazy as _

from dojo.pro.prioritization.constants import (
    BUSINESS_CRITICALITY_CHOICES,
    DEFAULT_EPSS_URL,
    DEFAULT_KEV_URL,
    RISK_SLA_FIELD,
    SCALAR_MAX,
    SCALAR_MIN,
    VERDICT_CHOICES,
    Reachability,
    RiskBand,
    SLAConfigurationType,
    VerdictSourceKind,
)

https_only = URLValidator(schemes=["https"], message=_("Enter a valid https:// URL."))


def _scalar(verbose_name, help_text):
    return models.FloatField(
        default=1.0,
        validators=[MinValueValidator(SCALAR_MIN), MaxValueValidator(SCALAR_MAX)],
        verbose_name=verbose_name,
        help_text=help_text,
    )


def _band(verbose_name, help_text, default=None):
    return models.CharField(
        max_length=16, choices=RiskBand.choices, null=True, blank=True, default=default,
        verbose_name=verbose_name, help_text=help_text,
    )


class PrioritizationEngine(models.Model):
    name = models.CharField(max_length=100, unique=True, verbose_name=_("Prioritization Engine Name"),
                            help_text=_("The unique name for this prioritization engine."))
    description = models.TextField(blank=True, default="", verbose_name=_("Description"),
                                   help_text=_("The description of this prioritization engine."))
    is_default = models.BooleanField(default=False, editable=False,
                                     help_text=_("The engine used by every asset without an explicit engine. It cannot be deleted."))

    finding_severity_scalar = _scalar(_("Severity Multiplier"), _("Scales the severity base of the priority."))
    finding_external_score_scalar = _scalar(_("Exploitability Multiplier"),
                                            _("Scales the exploitability term (EPSS probability; CISA KEV counts as the maximum)."))
    finding_endpoints_ratio_scalar = _scalar(_("Endpoint Multiplier"), _("Scales the term for the number of affected endpoints."))
    finding_reachability_scalar = _scalar(_("Reachability Multiplier"), _("Scales the term for reachability evidence."))
    product_business_criticality_scalar = _scalar(_("Business Criticality Multiplier"), _("Weight of the asset's business criticality."))
    product_user_records_ratio_scalar = _scalar(_("User Records Multiplier"), _("Weight of the asset's user record count."))
    product_revenue_ratio_scalar = _scalar(_("Revenue Multiplier"), _("Weight of the asset's revenue."))
    product_external_audience_scalar = _scalar(_("External Audience Multiplier"), _("Weight of the asset serving an external audience."))
    product_internet_accessible_scalar = _scalar(_("Internet Accessible Multiplier"), _("Weight of the asset being reachable from the internet."))

    low_risk_threshold = models.FloatField(validators=[MinValueValidator(0.0)], verbose_name=_("Low Risk Threshold"),
                                           help_text=_("Highest value Priority for Low risk findings."))
    medium_risk_threshold = models.FloatField(validators=[MinValueValidator(0.0)], verbose_name=_("Medium Risk Threshold"),
                                              help_text=_("Highest value Priority for Medium risk findings."))
    needs_action_risk_threshold = models.FloatField(validators=[MinValueValidator(0.0)], verbose_name=_("Needs Action Risk Threshold"),
                                                    help_text=_("Highest value Priority for Needs Action risk findings."))
    urgent_risk_threshold = models.FloatField(validators=[MinValueValidator(0.0)], verbose_name=_("Urgent Risk Threshold"),
                                              help_text=_("Highest value Priority for Urgent risk findings."))

    actively_exploited_risk_floor = _band(
        _("Actively-Exploited Risk Floor"),
        _("Minimum Risk for findings whose threat intelligence reports active exploitation in the wild. Priority is "
          "raised to the floor band's threshold when it would otherwise fall below it: it is never lowered. Select "
          "No floor to disable."),
        default=RiskBand.NEEDS_ACTION,
    )
    reachable_risk_floor = _band(
        _("Reachable Risk Floor"),
        _("Minimum Risk band for findings whose vulnerable code is confirmed reachable (observed at runtime, or a "
          "static call path from an entry point). Only ever raises a band."),
    )
    unreachable_risk_ceiling = _band(
        _("Unreachable Risk Ceiling"),
        _("Maximum Risk band for findings reported unreachable. Only ever lowers a band, and never closes or hides a "
          "finding: it caps where it sorts. A finding whose CVE is actively exploited in the wild is never capped."),
    )
    unreachable_ceiling_min_confidence = models.FloatField(
        default=0.8, validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
        verbose_name=_("Unreachable Ceiling Minimum Confidence"),
        help_text=_("The ceiling only applies when the unreachable verdict has at least this confidence."),
    )

    async_updating = models.BooleanField(default=False, editable=False,
                                         help_text=_("True while a recalculation for this engine is queued or running."))
    last_recalculated_at = models.DateTimeField(null=True, blank=True, editable=False)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)
        verbose_name = _("Prioritization Engine")
        verbose_name_plural = _("Prioritization Engines")
        constraints = [
            models.UniqueConstraint(fields=["is_default"], condition=models.Q(is_default=True),
                                    name="pro_prio_single_default_engine"),
        ]

    def __str__(self):
        return self.name

    def clean(self):
        super().clean()
        values = [self.low_risk_threshold, self.medium_risk_threshold, self.needs_action_risk_threshold,
                  self.urgent_risk_threshold]
        if None in values:
            return
        if not (0 < values[0] < values[1] < values[2] < values[3]):
            raise ValidationError(_("Risk thresholds must be positive and strictly increasing: "
                                    "Low < Medium < Needs Action < Urgent."))

    def delete(self, *args, **kwargs):
        if self.is_default:
            msg = "The Default prioritization engine cannot be deleted."
            raise ProtectedError(msg, {self})
        return super().delete(*args, **kwargs)

    def threshold_for(self, band):
        return {
            RiskBand.LOW: self.low_risk_threshold,
            RiskBand.MEDIUM: self.medium_risk_threshold,
            RiskBand.NEEDS_ACTION: self.needs_action_risk_threshold,
            RiskBand.URGENT: self.urgent_risk_threshold,
        }[band]


class ProductPrioritization(models.Model):

    """Asset -> engine. An asset without a row uses the Default engine."""

    product = models.OneToOneField("dojo.Product", on_delete=models.CASCADE, primary_key=True,
                                   related_name="pro_prioritization")
    # Deleting an engine deletes these rows, so its assets fall back to the Default engine.
    engine = models.ForeignKey(PrioritizationEngine, on_delete=models.CASCADE, related_name="assignments")
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Asset Prioritization Engine")

    def __str__(self):
        return f"{self.product_id} -> {self.engine_id}"


class FindingPriority(models.Model):

    """
    The scored result for one finding. A finding without a row is *unscored*: show it as such, never as Low.

    ``factors`` explains every term of the calculation (see services.compute_priority) so the UI can say why.
    """

    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, primary_key=True,
                                   related_name="pro_priority")
    priority = models.FloatField()
    risk = models.CharField(max_length=16, choices=RiskBand.choices, null=True, blank=True)
    risk_score = models.PositiveSmallIntegerField(validators=[MaxValueValidator(100)])
    factors = models.JSONField(default=dict, blank=True)
    engine = models.ForeignKey(PrioritizationEngine, null=True, blank=True, on_delete=models.SET_NULL,
                               related_name="finding_priorities")
    overridden = models.BooleanField(default=False, help_text=_("Priority and Risk were set by hand; recalculation skips this finding."))
    calculated_at = models.DateTimeField()

    class Meta:
        verbose_name = _("Finding Priority")
        verbose_name_plural = _("Finding Priorities")
        indexes = [
            models.Index(fields=["risk"], name="pro_prio_fp_risk"),
            models.Index(fields=["-priority"], name="pro_prio_fp_priority"),
            models.Index(fields=["engine"], name="pro_prio_fp_engine"),
        ]

    def __str__(self):
        return f"{self.finding_id}: {self.priority:.2f} ({self.risk})"


class FindingEnrichmentSettings(models.Model):

    """Singleton (pk=1). Both lookups are off until an administrator turns them on."""

    epss_lookup_enabled = models.BooleanField(
        default=False, verbose_name=_("EPSS Lookup Enabled"),
        help_text=_("Specifies if EPSS data will be added to Findings from the FIRST database."))
    epss_url = models.CharField(
        max_length=1000, default=DEFAULT_EPSS_URL, validators=[https_only], verbose_name=_("EPSS Lookup URL"),
        help_text=_("Specifies the URL to use for EPSS lookups."))
    kev_lookup_enabled = models.BooleanField(
        default=False, verbose_name=_("KEV Lookup Enabled"),
        help_text=_("Specifies if KEV data will be added to Findings from the CISA database."))
    kev_url = models.CharField(
        max_length=1000, default=DEFAULT_KEV_URL, validators=[https_only], verbose_name=_("KEV Lookup URL"),
        help_text=_("Specifies the URL to use for KEV lookups."))

    # Last-run status per source. "success" stamps *_last_success_at; a failure never touches feed data.
    epss_last_attempt_at = models.DateTimeField(null=True, blank=True, editable=False)
    epss_last_success_at = models.DateTimeField(null=True, blank=True, editable=False)
    epss_last_status = models.CharField(max_length=16, blank=True, default="", editable=False)
    epss_last_detail = models.TextField(blank=True, default="", editable=False)
    epss_last_records = models.PositiveIntegerField(null=True, blank=True, editable=False)
    kev_last_attempt_at = models.DateTimeField(null=True, blank=True, editable=False)
    kev_last_success_at = models.DateTimeField(null=True, blank=True, editable=False)
    kev_last_status = models.CharField(max_length=16, blank=True, default="", editable=False)
    kev_last_detail = models.TextField(blank=True, default="", editable=False)
    kev_last_records = models.PositiveIntegerField(null=True, blank=True, editable=False)
    sync_queued_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        verbose_name = _("Finding Enrichment Settings")
        verbose_name_plural = _("Finding Enrichment Settings")

    def __str__(self):
        return "Finding Enrichment Settings"

    @classmethod
    def load(cls):
        """The singleton, or unsaved defaults when the row is missing (reading never writes)."""
        return cls.objects.filter(pk=1).first() or cls(pk=1)

    @property
    def any_enabled(self):
        return self.epss_lookup_enabled or self.kev_lookup_enabled


class ReachabilityVerdict(models.Model):

    """
    One source's verdict on whether a finding's vulnerable code is reachable.

    ``source`` is the scan type for scanner rows, "Manual" for a person's verdict, or the name an API caller
    gives. Scanner rows keep the test that asserted them: a reimport into that test retracts the verdicts it
    no longer reports. All sources compete in ``reachability.resolve``.
    """

    finding = models.ForeignKey("dojo.Finding", on_delete=models.CASCADE, related_name="pro_reachability_verdicts")
    source = models.CharField(max_length=100)
    source_kind = models.CharField(max_length=16, choices=VerdictSourceKind.choices)
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    verdict = models.CharField(max_length=32, choices=VERDICT_CHOICES)
    confidence = models.FloatField(null=True, blank=True, validators=[MinValueValidator(0.0), MaxValueValidator(1.0)])
    detail = models.JSONField(default=dict, blank=True)
    analyzed_commit = models.CharField(max_length=64, blank=True, default="")
    observed_at = models.DateTimeField()
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")

    class Meta:
        verbose_name = _("Reachability Verdict")
        verbose_name_plural = _("Reachability Verdicts")
        constraints = [
            models.UniqueConstraint(fields=["finding", "source"], name="pro_prio_reach_finding_source"),
        ]
        indexes = [
            models.Index(fields=["source_kind", "updated"], name="pro_prio_reach_kind_upd"),
        ]

    def __str__(self):
        return f"{self.finding_id}: {self.source} -> {self.verdict}"


class FindingRiskInputs(models.Model):

    """Resolved scoring inputs per finding. No row means Unknown reachability."""

    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, primary_key=True,
                                   related_name="pro_risk_inputs")
    reachability = models.CharField(max_length=32, choices=Reachability.choices, default=Reachability.UNKNOWN)
    reachability_confidence = models.FloatField(null=True, blank=True)
    reachability_source = models.CharField(max_length=100, blank=True, default="")
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Finding Risk Inputs")
        verbose_name_plural = _("Finding Risk Inputs")
        indexes = [
            models.Index(fields=["reachability"], name="pro_prio_fri_reach"),
        ]

    def __str__(self):
        return f"{self.finding_id}: {self.reachability}"


_AUDIT_META = {
    "indexes": [
        models.Index(fields=["pgh_created_at"]),
        models.Index(fields=["pgh_label"]),
        models.Index(fields=["pgh_context_id"]),
    ],
}


def _tracked(model):
    """Track a configuration model with pghistory, so the Audit Log lists every change."""
    return pghistory.track(
        pghistory.InsertEvent(),
        pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
        pghistory.DeleteEvent(),
        meta=_AUDIT_META,
    )(model)


@_tracked
class RiskSLASettings(models.Model):

    """Singleton (pk=1). Off by default: with it off every SLA follows severity exactly as in DefectDojo."""

    enabled = models.BooleanField(
        _("Risk-Based SLAs"), default=False,
        help_text=_("When on, SLA configurations of type Risk set each finding's deadline from its Risk band, and a "
                    "change of band moves the deadline without restarting the clock. When off, every SLA follows "
                    "severity, and turning it off recalculates the deadlines Pro changed back to their severity "
                    "deadlines."))
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Risk-Based SLA Settings")
        verbose_name_plural = _("Risk-Based SLA Settings")

    def __str__(self):
        return f"Risk-based SLAs ({'on' if self.enabled else 'off'})"

    @classmethod
    def load(cls):
        """The singleton, or unsaved defaults when the row is missing (reading never writes)."""
        return cls.objects.filter(pk=1).first() or cls(pk=1)


def _risk_days(default, verbose_name, help_text):
    return models.PositiveIntegerField(default=default, validators=[MinValueValidator(1), MaxValueValidator(3650)],
                                       verbose_name=verbose_name, help_text=help_text)


@_tracked
class RiskSLAConfiguration(models.Model):

    """Pro's Risk fields of an SLA configuration. An SLA configuration without a row is Severity type, no KEV cap."""

    sla_configuration = models.OneToOneField("dojo.SLA_Configuration", on_delete=models.CASCADE, primary_key=True,
                                             related_name="pro_risk_sla")
    configuration_type = models.CharField(
        _("Service Level Configuration Type"), max_length=16, choices=SLAConfigurationType.choices,
        default=SLAConfigurationType.SEVERITY,
        help_text=_("Indicates what basis the SLA will be calculated on for findings associated with this SLA "
                    "configuration."))
    urgent_risk = _risk_days(7, _("Urgent Risk Finding SLA Days"),
                             _("The number of days to remediate an urgent risk finding."))
    enforce_urgent_risk = models.BooleanField(default=True, verbose_name=_("Enforce Urgent Risk Finding SLA Days"), help_text=_(
        "When enabled, urgent risk findings will be assigned an SLA expiration date based on the urgent risk finding SLA "
        "days within this SLA configuration."))
    needs_action_risk = _risk_days(30, _("Needs Action Risk Finding SLA Days"),
                                   _("The number of days to remediate a needs action risk finding."))
    enforce_needs_action_risk = models.BooleanField(default=True, verbose_name=_("Enforce Needs Action Risk Finding SLA Days"), help_text=_(
        "When enabled, needs action risk findings will be assigned an SLA expiration date based on the needs action "
        "risk finding SLA days within this SLA configuration."))
    medium_risk = _risk_days(90, _("Medium Risk Finding SLA Days"),
                             _("The number of days to remediate a medium risk finding."))
    enforce_medium_risk = models.BooleanField(default=True, verbose_name=_("Enforce Medium Risk Finding SLA Days"), help_text=_(
        "When enabled, medium risk findings will be assigned an SLA expiration date based on the medium risk finding SLA "
        "days within this SLA configuration."))
    low_risk = _risk_days(120, _("Low Risk Finding SLA Days"), _("The number of days to remediate a low risk finding."))
    enforce_low_risk = models.BooleanField(default=True, verbose_name=_("Enforce Low Risk Finding SLA Days"), help_text=_(
        "When enabled, low risk findings will be assigned an SLA expiration date based on the low risk finding SLA days "
        "within this SLA configuration."))
    cap_by_kev_due_date = models.BooleanField(
        _("Cap by KEV Due Date"), default=False,
        help_text=_("When enabled, enforced SLA expiration dates are capped at the CISA Known Exploited "
                    "Vulnerabilities due date of the finding's CVEs (the earliest one)."))
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Risk SLA Configuration")
        verbose_name_plural = _("Risk SLA Configurations")

    def __str__(self):
        return f"{self.sla_configuration_id}: {self.configuration_type}"

    @property
    def is_risk(self):
        return self.configuration_type == SLAConfigurationType.RISK

    def period_for(self, band):
        """(days, enforce) for a Risk band."""
        prefix = RISK_SLA_FIELD[band]
        return getattr(self, f"{prefix}_risk"), getattr(self, f"enforce_{prefix}_risk")


@_tracked
class CriticalitySLAMapping(models.Model):

    """
    Pro's Criticality to SLA: assets in this business-criticality band that are on the default SLA configuration move
    to ``sla_configuration``. Assets with a hand-set SLA configuration are never moved; nothing moves back when the
    mapping is disabled or deleted.
    """

    business_criticality = models.CharField(
        _("Business Criticality"), max_length=9, choices=BUSINESS_CRITICALITY_CHOICES, unique=True,
        help_text=_("The asset business-criticality band this mapping applies to."))
    sla_configuration = models.ForeignKey(
        "dojo.SLA_Configuration", on_delete=models.CASCADE, related_name="+", verbose_name=_("Service Level Agreement"),
        help_text=_("The SLA configuration assets in this criticality band should be moved to."))
    enabled = models.BooleanField(_("Enabled"), default=True, help_text=_(
        "When off, this mapping is ignored and no asset is reassigned from it."))
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)
        verbose_name = _("Criticality to SLA Mapping")
        verbose_name_plural = _("Criticality to SLA Mappings")

    def __str__(self):
        return f"{self.business_criticality} -> {self.sla_configuration_id}"
