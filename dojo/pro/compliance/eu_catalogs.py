"""
The EU obligation catalogs of EU Evidence Packs (PRO-FEATURE-MAP 6.5): the Cyber Resilience Act and DORA, as the
obligations a vulnerability management tool can hold evidence for.

Authored for this fork from the public EUR-Lex texts (checked 2026-11-22): Regulation (EU) 2024/2847, Regulation (EU)
2022/2554 and Commission Delegated Regulation (EU) 2024/1774. Every summary is our own wording and cites the article,
annex or point it paraphrases; read the regulation for the obligation itself. Nothing here is copied from DefectDojo
Pro's catalogs.

``rule`` names the automatic evidence rule of a control (dojo.pro.compliance.eu.RULES); a control without one is
manual: no record in DefectDojo can show it. ``also`` names further rules whose evidence the control reads too (the
certification catalogs use it; every CRA and DORA control has one rule). Bump a catalog's ``version`` whenever a control is added, removed or
reworded, so packs and overrides say which text they were recorded against.
"""
from dataclasses import dataclass

from django.utils.translation import gettext_lazy as _

from dojo.pro.compliance.constants import EuCatalog


@dataclass(frozen=True)
class Control:
    id: str
    family: str
    reference: str
    summary: str
    rule: str = ""
    also: tuple = ()

    @property
    def manual(self):
        return not self.rule

    @property
    def rules(self):
        """Every automatic rule the control reads, ``rule`` first (none for a manual control)."""
        return (self.rule, *self.also) if self.rule else ()


@dataclass(frozen=True)
class Catalog:
    key: str
    name: str
    regulation: str
    version: str
    source_url: str
    controls: tuple
    # "eu" (EU Evidence Packs), "cert" (Certification Catalogs), "fda" (FDA Cyber Device Pack) or "cmmc" (Federal
    # Compliance part B)
    group: str = "eu"
    # A function (user, product, profile, now) -> dict of further facts its rules read, merged over the shared facts
    # (the FDA catalog's profile fields, component inventory and lifecycle metrics); None for the other catalogs.
    extra_facts: object = None
    # A function (evidence data) -> dict frozen into the evidence and its packs as ``score`` (the CMMC catalog's
    # estimated score); None for the other catalogs.
    score: object = None

    def control(self, control_id):
        return next((control for control in self.controls if control.id == control_id), None)

    def families(self):
        """[(family, [controls])] in catalog order."""
        groups = {}
        for control in self.controls:
            groups.setdefault(control.family, []).append(control)
        return list(groups.items())


_CRA_PRODUCT = _("Annex I, Part I: product properties")
_CRA_HANDLING = _("Annex I, Part II: vulnerability handling")
_CRA_MANUFACTURER = _("Article 13: manufacturer duties")
_CRA_REPORTING = _("Article 14: reporting")

CRA = Catalog(
    key=EuCatalog.CRA,
    name=_("Cyber Resilience Act"),
    regulation=_("Regulation (EU) 2024/2847"),
    version="2026.1",
    source_url="https://eur-lex.europa.eu/eli/reg/2024/2847/oj",
    controls=(
        Control("CRA-I-1", _CRA_PRODUCT, _("Annex I, Part I, point (1)"),
                _("The product's cybersecurity is planned, built and produced in proportion to its risks.")),
        Control("CRA-I-2a", _CRA_PRODUCT, _("Annex I, Part I, point (2)(a)"),
                _("No known exploitable vulnerability is present when the product is made available."),
                "known_exploited_open"),
        Control("CRA-I-2b", _CRA_PRODUCT, _("Annex I, Part I, point (2)(b)"),
                _("The product ships with a secure default configuration and can be reset to it.")),
        Control("CRA-I-2c", _CRA_PRODUCT, _("Annex I, Part I, point (2)(c)"),
                _("Vulnerabilities can be fixed through security updates, automatic by default with an easy opt-out.")),
        Control("CRA-I-2d", _CRA_PRODUCT, _("Annex I, Part I, point (2)(d)"),
                _("Access controls protect against unauthorised access, and attempts are reported.")),
        Control("CRA-I-2e", _CRA_PRODUCT, _("Annex I, Part I, point (2)(e)"),
                _("Data held or sent by the product stays confidential, for example through encryption.")),
        Control("CRA-I-2f", _CRA_PRODUCT, _("Annex I, Part I, point (2)(f)"),
                _("Data, commands, programs and configuration are protected from unauthorised change, and corruption "
                  "is reported.")),
        Control("CRA-I-2g", _CRA_PRODUCT, _("Annex I, Part I, point (2)(g)"),
                _("The product processes only the data its intended purpose needs.")),
        Control("CRA-I-2h", _CRA_PRODUCT, _("Annex I, Part I, point (2)(h)"),
                _("Essential functions stay available, including under denial-of-service conditions.")),
        Control("CRA-I-2i", _CRA_PRODUCT, _("Annex I, Part I, point (2)(i)"),
                _("The product limits its own harm to the availability of other devices and networks.")),
        Control("CRA-I-2j", _CRA_PRODUCT, _("Annex I, Part I, point (2)(j)"),
                _("Attack surfaces, external interfaces included, are kept small.")),
        Control("CRA-I-2k", _CRA_PRODUCT, _("Annex I, Part I, point (2)(k)"),
                _("Exploitation mitigations reduce what an incident can do.")),
        Control("CRA-I-2l", _CRA_PRODUCT, _("Annex I, Part I, point (2)(l)"),
                _("Relevant internal activity is logged and monitored, and the user can opt out.")),
        Control("CRA-I-2m", _CRA_PRODUCT, _("Annex I, Part I, point (2)(m)"),
                _("Users can erase all their data and settings permanently and securely.")),
        Control("CRA-II-1", _CRA_HANDLING, _("Annex I, Part II, point (1)"),
                _("Vulnerabilities and components are identified and documented, including a software bill of "
                  "materials of at least the top-level dependencies."), "scanned"),
        Control("CRA-II-2", _CRA_HANDLING, _("Annex I, Part II, point (2)"),
                _("Vulnerabilities are fixed without delay, with security updates kept apart from feature updates "
                  "where feasible."), "sla_breaches"),
        Control("CRA-II-3", _CRA_HANDLING, _("Annex I, Part II, point (3)"),
                _("The product's security is tested and reviewed effectively and regularly."), "cadence"),
        Control("CRA-II-4", _CRA_HANDLING, _("Annex I, Part II, point (4)"),
                _("Once an update is out, information about the vulnerabilities it fixes is published, unless a "
                  "justified case for delay exists.")),
        Control("CRA-II-5", _CRA_HANDLING, _("Annex I, Part II, point (5)"),
                _("A coordinated vulnerability disclosure policy is in place and enforced."), "cvd_policy"),
        Control("CRA-II-6", _CRA_HANDLING, _("Annex I, Part II, point (6)"),
                _("Vulnerability information is shared, and a contact address for reporting vulnerabilities is "
                  "provided."), "security_contact"),
        Control("CRA-II-7", _CRA_HANDLING, _("Annex I, Part II, point (7)"),
                _("Updates are distributed through secure channels, automatically where applicable.")),
        Control("CRA-II-8", _CRA_HANDLING, _("Annex I, Part II, point (8)"),
                _("Security updates go out without delay, generally free of charge, with advisory messages.")),
        Control("CRA-13-2", _CRA_MANUFACTURER, _("Article 13(2) and (3)"),
                _("A cybersecurity risk assessment is carried out, documented and kept up to date over the support "
                  "period.")),
        Control("CRA-13-5", _CRA_MANUFACTURER, _("Article 13(5)"),
                _("Third-party components, free and open-source ones included, are checked with due diligence so they "
                  "do not weaken the product.")),
        Control("CRA-13-6", _CRA_MANUFACTURER, _("Article 13(6)"),
                _("A vulnerability found in a component is reported to whoever maintains that component.")),
        Control("CRA-13-8", _CRA_MANUFACTURER, _("Article 13(8)"),
                _("A support period is set and documented, as a rule at least five years."), "support_period"),
        Control("CRA-13-9", _CRA_MANUFACTURER, _("Article 13(9)"),
                _("Each security update stays available for at least ten years, or for the rest of the support "
                  "period if longer.")),
        Control("CRA-14-2", _CRA_REPORTING, _("Article 14(1) and (2)"),
                _("An actively exploited vulnerability is reported through the single reporting platform: early "
                  "warning within 24 hours, notification within 72 hours, final report within 14 days of a fix."),
                "cra_vulnerability_reports"),
        Control("CRA-14-4", _CRA_REPORTING, _("Article 14(3) and (4)"),
                _("A severe incident is reported the same way: early warning within 24 hours, notification within 72 "
                  "hours, final report within one month of the notification."), "cra_incident_reports"),
        Control("CRA-14-8", _CRA_REPORTING, _("Article 14(8)"),
                _("Affected users are told about the exploited vulnerability or severe incident and what they can do "
                  "about it.")),
    ),
)

_DORA_RISK = _("ICT risk management (Articles 5 to 16)")
_DORA_RTS = _("Vulnerability and patch management (Delegated Regulation (EU) 2024/1774, Article 10)")
_DORA_INCIDENTS = _("ICT incidents (Articles 17 to 23)")
_DORA_TESTING = _("Resilience testing (Articles 24 to 27)")
_DORA_THIRD_PARTY = _("ICT third-party risk (Articles 28 to 30)")

DORA = Catalog(
    key=EuCatalog.DORA,
    name=_("Digital Operational Resilience Act"),
    regulation=_("Regulation (EU) 2022/2554 and Delegated Regulation (EU) 2024/1774"),
    version="2026.1",
    source_url="https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
    controls=(
        Control("DORA-5", _DORA_RISK, _("Article 5"),
                _("The management body defines, approves and answers for the ICT risk management arrangements.")),
        Control("DORA-6-1", _DORA_RISK, _("Article 6(1)"),
                _("A sound, complete and documented ICT risk management framework is part of overall risk "
                  "management.")),
        Control("DORA-8-1", _DORA_RISK, _("Article 8(1)"),
                _("Business functions, ICT assets and their dependencies are identified, classified and documented."),
                "asset_identified"),
        Control("DORA-8-2", _DORA_RISK, _("Article 8(2)"),
                _("Sources of ICT risk, cyber threats and ICT vulnerabilities are identified and assessed on an ongoing "
                  "basis."), "scanned"),
        Control("DORA-9-4f", _DORA_RISK, _("Article 9(4)(f)"),
                _("Documented policies cover patches and updates."), "patch_policy"),
        Control("DORA-10-1", _DORA_RISK, _("Article 10(1)"),
                _("Anomalous activity and single points of failure are detected promptly.")),
        Control("DORA-11-1", _DORA_RISK, _("Article 11(1)"),
                _("An ICT business continuity policy is in place.")),
        Control("DORA-12-1", _DORA_RISK, _("Article 12(1)"),
                _("Backup, restoration and recovery procedures are defined.")),
        Control("DORA-13-1", _DORA_RISK, _("Article 13(1)"),
                _("People and means exist to gather information on vulnerabilities, threats and incidents and to "
                  "analyse their impact.")),
        Control("DORA-14-1", _DORA_RISK, _("Article 14(1)"),
                _("Crisis communication plans allow responsible disclosure of major incidents or vulnerabilities.")),
        Control("DORA-RTS-10-1", _DORA_RTS, _("Delegated Regulation (EU) 2024/1774, Article 10(1)"),
                _("Vulnerability management procedures are written down and followed.")),
        Control("DORA-RTS-10-2b", _DORA_RTS, _("Delegated Regulation (EU) 2024/1774, Article 10(2)(b)"),
                _("Automated vulnerability scans run at a frequency that fits the asset, at least weekly for assets "
                  "supporting critical or important functions."), "weekly_scan"),
        Control("DORA-RTS-10-2d", _DORA_RTS, _("Delegated Regulation (EU) 2024/1774, Article 10(2)(d)"),
                _("Third-party libraries, open-source ones included, used by critical or important services are "
                  "tracked.")),
        Control("DORA-RTS-10-2e", _DORA_RTS, _("Delegated Regulation (EU) 2024/1774, Article 10(2)(e)"),
                _("Responsible disclosure procedures exist for clients, counterparties and the public."), "disclosure"),
        Control("DORA-RTS-10-2f", _DORA_RTS, _("Delegated Regulation (EU) 2024/1774, Article 10(2)(f)"),
                _("Patches and other mitigations are deployed in order of severity and risk."), "known_exploited_open"),
        Control("DORA-RTS-10-2g", _DORA_RTS, _("Delegated Regulation (EU) 2024/1774, Article 10(2)(g)"),
                _("Remediation is monitored and verified."), "sla_breaches"),
        Control("DORA-RTS-10-4d", _DORA_RTS, _("Delegated Regulation (EU) 2024/1774, Article 10(4)(d)"),
                _("Deadlines for installing patches and updates are set, with escalation when they cannot be met."),
                "patch_policy"),
        Control("DORA-17-1", _DORA_INCIDENTS, _("Article 17(1)"),
                _("An ICT-related incident management process detects, handles and notifies incidents.")),
        Control("DORA-18-1", _DORA_INCIDENTS, _("Article 18(1)"),
                _("Incidents are classified against the regulation's criteria.")),
        Control("DORA-19-1", _DORA_INCIDENTS, _("Article 19(1)"),
                _("Major ICT-related incidents are reported to the competent authority.")),
        Control("DORA-24-1", _DORA_TESTING, _("Article 24(1)"),
                _("A digital operational resilience testing programme is part of the ICT risk management framework."),
                "cadence"),
        Control("DORA-24-5", _DORA_TESTING, _("Article 24(5)"),
                _("Issues found by testing are prioritised, classified and remedied."), "sla_breaches"),
        Control("DORA-24-6", _DORA_TESTING, _("Article 24(6)"),
                _("Systems and applications supporting critical or important functions are tested at least once a "
                  "year."), "yearly_test"),
        Control("DORA-26-1", _DORA_TESTING, _("Article 26(1)"),
                _("Entities identified by their authority run threat-led penetration testing at least every three "
                  "years.")),
        Control("DORA-28-1", _DORA_THIRD_PARTY, _("Article 28(1)"),
                _("ICT third-party risk is managed within the ICT risk management framework.")),
        Control("DORA-28-3", _DORA_THIRD_PARTY, _("Article 28(3)"),
                _("A register of information on all contracts for ICT services from third parties is kept.")),
        Control("DORA-30-2", _DORA_THIRD_PARTY, _("Article 30(2)"),
                _("Contracts with ICT third-party providers carry the key provisions the regulation lists.")),
    ),
)

CATALOGS = {CRA.key: CRA, DORA.key: DORA}


def get(key):
    return CATALOGS.get(key)
