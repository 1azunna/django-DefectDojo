"""
The certification control catalogs of Certification Catalogs (PRO-FEATURE-MAP 6.6): ISO/IEC 27001:2022 Annex A, the
SOC 2 Trust Services Criteria and NIS2, as the controls a vulnerability management tool can hold evidence for.

ISO/IEC 27001 and the AICPA Trust Services Criteria are copyrighted: only their control identifiers are used, and every
summary is our own short description of what an assessor looks for, never the standard's title or text. NIS2 is
summarised in our own words from the public EUR-Lex text of Directive (EU) 2022/2555 (checked 2026-11-22), citing the
article it paraphrases. Nothing here is copied from DefectDojo Pro's catalogs.

Controls are dojo.pro.compliance.eu_catalogs.Control rows, evaluated by the same engine (dojo.pro.compliance.eu). A
control's ``rule`` and ``also`` name its automatic evidence rules (dojo.pro.compliance.eu.RULES); a control without any
is manual: no record in DefectDojo can show it. Bump a catalog's ``version`` whenever a control is added, removed or
reworded, so packs and overrides say which text they were recorded against.
"""
from django.utils.translation import gettext_lazy as _

from dojo.pro.compliance.constants import CertCatalog
from dojo.pro.compliance.eu_catalogs import Catalog, Control

CERT = "cert"

_ISO_ORG = _("Organisational controls (Annex A clause 5)")
_ISO_TECH = _("Technological controls (Annex A clause 8)")

ISO27001 = Catalog(
    key=CertCatalog.ISO27001,
    name=_("ISO/IEC 27001:2022 Annex A"),
    regulation=_("ISO/IEC 27001:2022, Annex A (control identifiers only)"),
    version="2026.1",
    source_url="https://www.iso.org/standard/27001",
    group=CERT,
    controls=(
        Control("A.5.9", _ISO_ORG, _("Annex A 5.9"),
                _("Evidence: an asset list kept current; in DefectDojo, each asset's recorded owner and business "
                  "criticality."), "criticality_recorded"),
        Control("A.5.19", _ISO_ORG, _("Annex A 5.19"),
                _("Evidence: a supplier register and the risk reviews held when a supplier is chosen and while it is "
                  "used.")),
        Control("A.5.20", _ISO_ORG, _("Annex A 5.20"),
                _("Evidence: contract clauses naming who handles which security duty; kept outside DefectDojo.")),
        Control("A.5.21", _ISO_ORG, _("Annex A 5.21"),
                _("Evidence: scan results for bought-in libraries and components, showing which supplied parts carry "
                  "known flaws."), "scanned"),
        Control("A.5.24", _ISO_ORG, _("Annex A 5.24"),
                _("Evidence: a written incident plan with named people, dated before the incidents it would cover.")),
        Control("A.5.26", _ISO_ORG, _("Annex A 5.26"),
                _("Evidence: incident tickets whose recorded steps can be traced back to the written plan.")),
        Control("A.5.30", _ISO_ORG, _("Annex A 5.30"),
                _("Evidence: results of recovery drills for the IT services critical business work depends on.")),
        Control("A.5.35", _ISO_ORG, _("Annex A 5.35"),
                _("Evidence: scheduled review reports written by people outside the security team.")),
        Control("A.5.36", _ISO_ORG, _("Annex A 5.36"),
                _("Evidence: Scan Cadence results showing whether each asset is tested as often as internal policy "
                  "sets."), "cadence"),
        Control("A.8.8", _ISO_TECH, _("Annex A 8.8"),
                _("Evidence: scan coverage, open KEV findings, SLA breaches and documented risk acceptances for each "
                  "asset."),
                "sla_breaches", ("scanned", "known_exploited_open", "documented_exceptions")),
        Control("A.8.9", _ISO_TECH, _("Annex A 8.9"),
                _("Evidence: baseline settings for each system type and the checks that catch departures from them.")),
        Control("A.8.15", _ISO_TECH, _("Annex A 8.15"),
                _("Evidence: log retention settings and proof that stored logs cannot be quietly altered.")),
        Control("A.8.16", _ISO_TECH, _("Annex A 8.16"),
                _("Evidence: alert rules for odd activity and the follow-up recorded on each alert raised.")),
        Control("A.8.19", _ISO_TECH, _("Annex A 8.19"),
                _("Evidence: an approval step before anyone adds a package or program to a production host.")),
        Control("A.8.25", _ISO_TECH, _("Annex A 8.25"),
                _("Evidence: design reviews, threat models and release gates in the delivery process.")),
        Control("A.8.28", _ISO_TECH, _("Annex A 8.28"),
                _("Evidence: coding guidelines, peer review and static analysis findings tracked until closed.")),
        Control("A.8.29", _ISO_TECH, _("Annex A 8.29"),
                _("Evidence: Scan Cadence and the yearly penetration test show testing happens around each release."),
                "cadence", ("yearly_test",)),
        Control("A.8.32", _ISO_TECH, _("Annex A 8.32"),
                _("Evidence: change tickets showing a request, a review and a rollback plan before go-live.")),
    ),
)

_SOC2_COMMUNICATION = _("Information and communication (CC2)")
_SOC2_RISK = _("Risk assessment (CC3)")
_SOC2_MONITORING = _("Monitoring activities (CC4)")
_SOC2_OPERATIONS = _("System operations (CC7)")
_SOC2_CHANGE = _("Change management (CC8)")
_SOC2_MITIGATION = _("Risk mitigation (CC9)")

SOC2 = Catalog(
    key=CertCatalog.SOC2,
    name=_("SOC 2 Trust Services Criteria"),
    regulation=_("AICPA 2017 Trust Services Criteria, Security common criteria (identifiers only)"),
    version="2026.1",
    source_url="https://www.aicpa-cima.com/",
    group=CERT,
    controls=(
        Control("CC2.3", _SOC2_COMMUNICATION, _("TSC CC2.3"),
                _("Evidence: a published contact for reporting security issues, recorded on each asset's regulatory "
                  "profile."),
                "disclosure"),
        Control("CC3.2", _SOC2_RISK, _("TSC CC3.2"),
                _("Evidence: findings from scans of each asset, the input an assessor expects behind risk treatment "
                  "decisions."), "scanned"),
        Control("CC3.4", _SOC2_RISK, _("TSC CC3.4"),
                _("Evidence: notes from reviews held when the business, its technology or its leadership shifted.")),
        Control("CC4.1", _SOC2_MONITORING, _("TSC CC4.1"),
                _("Evidence: Scan Cadence results and the yearly penetration test, showing how often testing really "
                  "happens."), "cadence", ("yearly_test",)),
        Control("CC4.2", _SOC2_MONITORING, _("TSC CC4.2"),
                _("Evidence: SLA breach counts, showing whether found weaknesses reached their owners and closed by "
                  "the due date."), "sla_breaches"),
        Control("CC6.8", _SOC2_OPERATIONS, _("TSC CC6.8"),
                _("Evidence: anti-malware tooling, limits on what can run, and the alerts both have raised.")),
        Control("CC7.1", _SOC2_OPERATIONS, _("TSC CC7.1"),
                _("Evidence: Scan Cadence and open KEV findings, showing how soon new weaknesses come to light."),
                "cadence", ("known_exploited_open",)),
        Control("CC7.2", _SOC2_OPERATIONS, _("TSC CC7.2"),
                _("Evidence: alerting on servers and services, with each suspicious alert's review noted.")),
        Control("CC7.3", _SOC2_OPERATIONS, _("TSC CC7.3"),
                _("Evidence: triage notes recording which security events were escalated and why.")),
        Control("CC7.4", _SOC2_OPERATIONS, _("TSC CC7.4"),
                _("Evidence: a response playbook and the case records of incidents worked under it.")),
        Control("CC7.5", _SOC2_OPERATIONS, _("TSC CC7.5"),
                _("Evidence: restoration records after each incident and the lessons fed back into the plan.")),
        Control("CC8.1", _SOC2_CHANGE, _("TSC CC8.1"),
                _("Evidence: a change log where each entry carries its approver, test results and release date.")),
        Control("CC9.2", _SOC2_MITIGATION, _("TSC CC9.2"),
                _("Evidence: scan findings in supplied components, one input to the supplier review held outside "
                  "DefectDojo."), "scanned"),
    ),
)

_NIS2_GOVERNANCE = _("Governance (Article 20)")
_NIS2_MEASURES = _("Risk-management measures (Article 21(2))")
_NIS2_REPORTING = _("Reporting (Article 23)")

NIS2 = Catalog(
    key=CertCatalog.NIS2,
    name=_("NIS2 Directive"),
    regulation=_("Directive (EU) 2022/2555"),
    version="2026.1",
    source_url="https://eur-lex.europa.eu/eli/dir/2022/2555/oj",
    group=CERT,
    controls=(
        Control("NIS2-20-1", _NIS2_GOVERNANCE, _("Article 20(1)"),
                _("The management body approves the cybersecurity risk-management measures and oversees them.")),
        Control("NIS2-21-2a", _NIS2_MEASURES, _("Article 21(2)(a)"),
                _("Policies on risk analysis and information system security are in place.")),
        Control("NIS2-21-2b", _NIS2_MEASURES, _("Article 21(2)(b)"),
                _("Incidents are handled.")),
        Control("NIS2-21-2c", _NIS2_MEASURES, _("Article 21(2)(c)"),
                _("Business continuity is planned, including backups, disaster recovery and crisis management.")),
        Control("NIS2-21-2d", _NIS2_MEASURES, _("Article 21(2)(d)"),
                _("Supply chain security covers the relationship with each direct supplier."), "scanned"),
        Control("NIS2-21-2e", _NIS2_MEASURES, _("Article 21(2)(e)"),
                _("Systems are acquired, built and maintained securely, with vulnerability handling and disclosure."),
                "sla_breaches", ("known_exploited_open", "disclosure")),
        Control("NIS2-21-2f", _NIS2_MEASURES, _("Article 21(2)(f)"),
                _("The effectiveness of the measures is assessed by set policies and procedures."), "cadence"),
        Control("NIS2-21-2g", _NIS2_MEASURES, _("Article 21(2)(g)"),
                _("Basic cyber hygiene is practised and staff are trained in cybersecurity.")),
        Control("NIS2-21-2h", _NIS2_MEASURES, _("Article 21(2)(h)"),
                _("Policies govern the use of cryptography and, where relevant, encryption.")),
        Control("NIS2-21-2i", _NIS2_MEASURES, _("Article 21(2)(i)"),
                _("Staff security, access control and asset management are covered by policy."),
                "criticality_recorded"),
        Control("NIS2-21-2j", _NIS2_MEASURES, _("Article 21(2)(j)"),
                _("Multi-factor or continuous authentication and secured communications are used where fitting.")),
        Control("NIS2-23-1", _NIS2_REPORTING, _("Article 23(1)"),
                _("Significant incidents are notified to the CSIRT or competent authority without undue delay.")),
        Control("NIS2-23-4", _NIS2_REPORTING, _("Article 23(4)"),
                _("Notifications follow the stages: early warning in 24 hours, notification in 72 hours, final report "
                  "within a month.")),
    ),
)

CATALOGS = {ISO27001.key: ISO27001, SOC2.key: SOC2, NIS2.key: NIS2}


def get(key):
    return CATALOGS.get(key)
