"""
Framework Presets registry (PRO-FEATURE-MAP 6.3): what each bundled preset sets, in code and versioned.

The numbers come from the published framework text, read on 2026-11-22 and cited in
``dojo/pro/guide/platform-settings.md`` ("Framework Presets"); the wording is the fork's own. A preset aligns SLA
deadlines and scan cadence with a scheme's published timeframes; it never certifies anything.

Severity stands in for the vendor's assessment: Critical is "assessed as critical", High, Medium and Low are
"non-critical". "48 hours" is 2 days, "two weeks" 14 and "one month" 30. Bump a preset's ``version`` whenever its
values change, so an application records which definition it applied.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from django.utils.translation import gettext_lazy as _

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class SlaItem:

    """One SLA configuration a preset sets. ``days`` holds the governed severities only, each enforced."""

    key: str
    name: str
    description: str
    days: dict
    note: str = ""

    def governed(self) -> dict:
        values = {}
        for severity, days in self.days.items():
            values[severity] = days
            values[f"enforce_{severity}"] = True
        return values


@dataclass(frozen=True)
class CadenceItem:

    """One Scan Cadence policy a preset installs: scope All, disabled, alerts off (the user switches it on)."""

    key: str
    name: str
    interval_days: int
    grace_days: int = 0
    note: str = ""


@dataclass(frozen=True)
class Unavailable:

    """A requirement of the scheme this instance cannot express, and why."""

    text: str
    reason: str


@dataclass(frozen=True)
class Variant:
    key: str
    label: str
    description: str
    sla: tuple[SlaItem, ...]
    cadence: tuple[CadenceItem, ...] = ()
    unavailable: tuple[Unavailable, ...] = ()


@dataclass(frozen=True)
class Preset:
    key: str
    name: str
    version: str
    framework: str
    source_version: str
    publisher: str
    source_url: str
    summary: str
    notes: str
    variants: tuple[Variant, ...] = field(default_factory=tuple)

    def variant(self, key: str | None) -> Variant | None:
        if not key:
            return self.variants[0]
        return next((variant for variant in self.variants if variant.key == key), None)

    @property
    def has_variants(self) -> bool:
        return len(self.variants) > 1


NOT_CERTIFICATION = _("Applying a preset sets SLA deadlines and scan cadence to the scheme's published timeframes. "
                      "It does not certify the instance or show that the scheme's requirements are met.")

UNSUPPORTED_SOFTWARE = Unavailable(
    _("Software its vendor no longer supports is removed."),
    _("DefectDojo holds no vendor support data for components, so this cannot be tracked here."))
EXPLOIT_48_HOURS = Unavailable(
    _("A 48-hour window when a working exploit exists, whatever the vendor's rating."),
    _("SLA configurations set deadlines by severity. The risk-based SLA's Cap by KEV due date uses CISA's KEV due "
      "date, not 48 hours, so the presets leave it off."))
SCANS_BY_CLASS = Unavailable(
    _("A daily vulnerability scan of online services and internet-facing systems, and a weekly scan of "
      "untrusted-content applications."),
    _("Scan Cadence policies cannot be scoped by internet exposure or application type. Add an asset-scoped policy by "
      "hand where it matters."))


def _cyber_essentials() -> Preset:
    return Preset(
        key="uk_cyber_essentials",
        name="UK Cyber Essentials",
        version="2026-11-22",
        framework="Cyber Essentials",
        source_version="Requirements for IT Infrastructure v3.3 (April 2026)",
        publisher="UK National Cyber Security Centre",
        source_url="https://www.ncsc.gov.uk/cyberessentials/resources",
        summary=_("Cyber Essentials expects security updates for vulnerabilities the vendor rates critical or high "
                  "risk, or scores 7 or more on CVSS v3, to be installed within 14 days of release. This preset sets "
                  "14-day Critical and High deadlines in one SLA configuration."),
        notes=_("The scheme sets no scanning interval, so no cadence policy is installed. Medium and Low are left to "
                "the configuration: a new one takes the default configuration's days without enforcing them. Updates "
                "the vendor gives no severity for also fall under the 14 days; check how each scanner rates them."),
        variants=(Variant(
            key="",
            label="",
            description="",
            sla=(SlaItem(
                key="ce_sla",
                name="UK Cyber Essentials",
                description=("Set by the UK Cyber Essentials framework preset (Requirements for IT Infrastructure "
                             "v3.3): Critical and High findings within 14 days of release."),
                days={"critical": 14, "high": 14},
                note=_("Critical and High: 14 days, enforced. Medium and Low: not set by the preset.")),),
            unavailable=(UNSUPPORTED_SOFTWARE,),
        ),),
    )


def _e8_sla(level: int, online: tuple, untrusted: tuple, other: tuple) -> tuple[SlaItem, ...]:
    def item(suffix, label, days, note):
        return SlaItem(
            key=f"e8_ml{level}_{suffix}",
            name=f"Essential Eight ML{level}: {label}",
            description=(f"Set by the Australian Essential Eight framework preset (Maturity Level {level}, November "
                         f"2023 model) for {label}."),
            days=dict(zip(SEVERITIES, days, strict=True)),
            note=note)

    return (
        item("online", "online services", online,
             _("Online services and internet-facing servers and network devices: 48 hours when the vendor rates it "
               "critical, otherwise two weeks.")),
        item("untrusted", "untrusted-content applications", untrusted,
             _("Office suites, web browsers and their extensions, email clients, PDF software and security products: "
               "two weeks, and 48 hours for vendor-critical ones from Maturity Level Three.")),
        item("other", "other systems", other,
             _("Other applications and the operating systems of workstations and internal servers and network "
               "devices: one month, and 48 hours for vendor-critical ones from Maturity Level Three.")),
    )


def _essential_eight() -> Preset:
    def variant(level, description, untrusted, other):
        return Variant(
            key=f"ml{level}",
            label=f"Maturity Level {level}",
            description=description,
            sla=_e8_sla(level, (2, 14, 14, 14), untrusted, other),
            cadence=(CadenceItem(
                key=f"e8_ml{level}_fortnightly",
                name=f"Essential Eight ML{level}: scan every asset at least fortnightly",
                interval_days=14,
                note=_("Every maturity level asks for at least a fortnightly scan of workstations and internal "
                       "systems. Installed disabled with alerts off; switch it on in Scan Cadence.")),),
            unavailable=(EXPLOIT_48_HOURS, SCANS_BY_CLASS, UNSUPPORTED_SOFTWARE),
        )

    return Preset(
        key="au_essential_eight",
        name="Australian Essential Eight",
        version="2026-11-22",
        framework="Essential Eight Maturity Model",
        source_version="November 2023",
        publisher="Australian Signals Directorate",
        source_url=("https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/"
                    "essential-eight/essential-eight-maturity-model"),
        summary=_("The Essential Eight's patching strategies set windows by asset class and maturity level: 48 hours "
                  "for vendor-critical vulnerabilities in online services, two weeks for other updates to online "
                  "services and untrusted-content applications, and one month for other systems. This preset sets "
                  "one SLA configuration per asset class for the chosen level."),
        notes=_("Point each asset at the configuration for its class. Applying never moves an asset."),
        variants=(
            variant(1, _("Two weeks for untrusted-content applications, one month for other systems."),
                    (14, 14, 14, 14), (30, 30, 30, 30)),
            variant(2, _("As Maturity Level One; other applications also get the one-month window."),
                    (14, 14, 14, 14), (30, 30, 30, 30)),
            variant(3, _("Adds 48 hours for vendor-critical vulnerabilities in untrusted-content applications and "
                         "other systems."),
                    (2, 14, 14, 14), (2, 30, 30, 30)),
        ),
    )


PRESETS: tuple[Preset, ...] = (_cyber_essentials(), _essential_eight())


def get(key: str) -> Preset | None:
    return next((preset for preset in PRESETS if preset.key == key), None)
