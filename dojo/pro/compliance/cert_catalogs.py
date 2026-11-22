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
                _("Each asset is inventoried with an owner and an agreed importance."), "criticality_recorded"),
        Control("A.5.19", _ISO_ORG, _("Annex A 5.19"),
                _("Security risks from suppliers are managed across the relationship.")),
        Control("A.5.20", _ISO_ORG, _("Annex A 5.20"),
                _("Supplier contracts set out the security each side must provide.")),
        Control("A.5.21", _ISO_ORG, _("Annex A 5.21"),
                _("Risks from third-party hardware, software and components are tracked."), "scanned"),
        Control("A.5.24", _ISO_ORG, _("Annex A 5.24"),
                _("Roles and procedures for handling security incidents are prepared in advance.")),
        Control("A.5.26", _ISO_ORG, _("Annex A 5.26"),
                _("Security incidents are responded to by the documented procedures.")),
        Control("A.5.30", _ISO_ORG, _("Annex A 5.30"),
                _("ICT services are ready to keep the business running through a disruption.")),
        Control("A.5.35", _ISO_ORG, _("Annex A 5.35"),
                _("The security approach is reviewed by someone independent, at planned intervals.")),
        Control("A.5.36", _ISO_ORG, _("Annex A 5.36"),
                _("Adherence to the organisation's own security policies is checked regularly."), "cadence"),
        Control("A.8.8", _ISO_TECH, _("Annex A 8.8"),
                _("Technical vulnerabilities are found, weighed and fixed in good time, exceptions recorded."),
                "sla_breaches", ("scanned", "known_exploited_open", "documented_exceptions")),
        Control("A.8.9", _ISO_TECH, _("Annex A 8.9"),
                _("Secure configurations are defined, applied and watched for drift.")),
        Control("A.8.15", _ISO_TECH, _("Annex A 8.15"),
                _("Activity, faults and security events are logged, and the logs are protected.")),
        Control("A.8.16", _ISO_TECH, _("Annex A 8.16"),
                _("Networks, systems and applications are watched for unusual behaviour.")),
        Control("A.8.19", _ISO_TECH, _("Annex A 8.19"),
                _("Software installed on live systems is controlled.")),
        Control("A.8.25", _ISO_TECH, _("Annex A 8.25"),
                _("Security is built into each stage of software and system development.")),
        Control("A.8.28", _ISO_TECH, _("Annex A 8.28"),
                _("Code is written following secure coding practice.")),
        Control("A.8.29", _ISO_TECH, _("Annex A 8.29"),
                _("Security testing is part of development and of accepting a release."), "cadence", ("yearly_test",)),
        Control("A.8.32", _ISO_TECH, _("Annex A 8.32"),
                _("Changes to systems and information processing go through change control.")),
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
                _("Outside parties can tell the organisation about security issues, and are told what they need."),
                "disclosure"),
        Control("CC3.2", _SOC2_RISK, _("TSC CC3.2"),
                _("Risks to the system are identified and analysed to decide how to handle them."), "scanned"),
        Control("CC3.4", _SOC2_RISK, _("TSC CC3.4"),
                _("Changes that could affect internal control are identified and assessed.")),
        Control("CC4.1", _SOC2_MONITORING, _("TSC CC4.1"),
                _("Controls are evaluated on an ongoing or periodic basis."), "cadence", ("yearly_test",)),
        Control("CC4.2", _SOC2_MONITORING, _("TSC CC4.2"),
                _("Control weaknesses are reported to those who must fix them, and fixed in time."), "sla_breaches"),
        Control("CC6.8", _SOC2_OPERATIONS, _("TSC CC6.8"),
                _("Unauthorised or malicious software is prevented or detected.")),
        Control("CC7.1", _SOC2_OPERATIONS, _("TSC CC7.1"),
                _("New vulnerabilities and configuration changes are detected through regular monitoring."), "cadence",
                ("known_exploited_open",)),
        Control("CC7.2", _SOC2_OPERATIONS, _("TSC CC7.2"),
                _("System components are monitored for anomalies that may signal an attack.")),
        Control("CC7.3", _SOC2_OPERATIONS, _("TSC CC7.3"),
                _("Security events are evaluated to decide whether they are incidents.")),
        Control("CC7.4", _SOC2_OPERATIONS, _("TSC CC7.4"),
                _("Incidents are responded to through a defined programme.")),
        Control("CC7.5", _SOC2_OPERATIONS, _("TSC CC7.5"),
                _("Recovery from incidents is planned and carried out.")),
        Control("CC8.1", _SOC2_CHANGE, _("TSC CC8.1"),
                _("Changes to infrastructure and software are authorised, tested, approved and recorded.")),
        Control("CC9.2", _SOC2_MITIGATION, _("TSC CC9.2"),
                _("Risks from vendors and business partners are assessed and managed."), "scanned"),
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
