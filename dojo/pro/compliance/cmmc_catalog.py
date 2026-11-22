"""
The CMMC Level 2 catalog of Federal Compliance part B (PRO-FEATURE-MAP 6.8): the 110 security requirements of NIST SP
800-171 Revision 2, which 32 CFR 170.2 incorporates for CMMC Level 2, with the point values of the CMMC Scoring
Methodology (32 CFR 170.24), and the NIST SP 800-53 Rev. 5 controls of the Coverage view.

Authored for this fork from public US Government works (checked 2026-11-22): NIST SP 800-171 Rev. 2, February 2020
(includes updates as of 28 January 2021), its requirement list and its Appendix D mapping to SP 800-53; 32 CFR Part 170
as published on eCFR (as of 1 November 2025), sections 170.21 and 170.24; NIST SP 800-53 Rev. 5 release 5.2.0 of
27 August 2025. Every summary is our own short wording of the requirement it identifies; read SP 800-171 for the
requirement itself. Nothing here is copied from DefectDojo Pro's catalog.

Controls are dojo.pro.compliance.eu_catalogs.Control rows, evaluated by the shared engine (dojo.pro.compliance.eu)
over the shared facts plus ``cmmc.extra_facts`` (POA&M items and ConMon snapshots of part A). A requirement without a
rule is manual: no record in DefectDojo can show it. Bump ``version`` whenever a requirement is added, removed or
reworded, or a point value changes, so packs and overrides say which text they were recorded against.
"""
from dataclasses import dataclass

from django.utils.functional import lazy
from django.utils.translation import gettext_lazy as _

from dojo.pro.compliance import cmmc
from dojo.pro.compliance.constants import CmmcCatalog
from dojo.pro.compliance.eu_catalogs import Catalog, Control

SP800171_URL = "https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final"

# 32 CFR 170.24(c)(2)(i)(B): the points a Not Met requirement subtracts from the maximum score of 110. Five points:
# the basic and derived requirements of paragraph (1), and 3.5.3 and 3.13.11 when not implemented at all (paragraph
# (4); their three-point partial credit is not applied here). Three points: paragraph (2). The system security plan
# (3.12.4) has no point value: without it an assessment cannot be completed (paragraph (5)). One point: the rest.
FIVE_POINTS = frozenset({
    "3.1.1", "3.1.2", "3.2.1", "3.2.2", "3.3.1", "3.4.1", "3.4.2", "3.5.1", "3.5.2", "3.6.1", "3.6.2", "3.7.2",
    "3.8.3", "3.9.2", "3.10.1", "3.10.2", "3.12.1", "3.12.3", "3.13.1", "3.13.2", "3.14.1", "3.14.2", "3.14.3",
    "3.1.12", "3.1.13", "3.1.16", "3.1.17", "3.1.18", "3.3.5", "3.4.5", "3.4.6", "3.4.7", "3.4.8", "3.5.10", "3.7.5",
    "3.8.7", "3.11.2", "3.13.5", "3.13.6", "3.13.15", "3.14.4", "3.14.6", "3.5.3", "3.13.11",
})
THREE_POINTS = frozenset({
    "3.3.2", "3.7.1", "3.8.1", "3.8.2", "3.9.1", "3.11.1", "3.12.2", "3.1.5", "3.1.19", "3.7.4", "3.8.8", "3.13.8",
    "3.14.5", "3.14.7",
})
PARTIAL_CREDIT = frozenset({"3.5.3", "3.13.11"})
SYSTEM_SECURITY_PLAN = "3.12.4"
# 32 CFR 170.21(a)(2)(iii): requirements that may never be on the POA&M of a Conditional Level 2 status.
NOT_ON_POAM = ("3.1.20", "3.1.22", "3.12.4", "3.10.3", "3.10.4", "3.10.5")
# NIST SP 800-171 Rev. 2 marks these basic (from FIPS 200); the other 79 are derived (from SP 800-53).
BASIC = frozenset({
    "3.1.1", "3.1.2", "3.2.1", "3.2.2", "3.3.1", "3.3.2", "3.4.1", "3.4.2", "3.5.1", "3.5.2", "3.6.1", "3.6.2",
    "3.7.1", "3.7.2", "3.8.1", "3.8.2", "3.8.3", "3.9.1", "3.9.2", "3.10.1", "3.10.2", "3.11.1", "3.12.1", "3.12.2",
    "3.12.3", "3.12.4", "3.13.1", "3.13.2", "3.14.1", "3.14.2", "3.14.3",
})


def points(requirement_id):
    """The points a Not Met ``requirement_id`` subtracts under 32 CFR 170.24 (0 for the system security plan)."""
    if requirement_id == SYSTEM_SECURITY_PLAN:
        return 0
    if requirement_id in FIVE_POINTS:
        return 5
    return 3 if requirement_id in THREE_POINTS else 1


def _reference(requirement_id):
    kind = _("basic") if requirement_id in BASIC else _("derived")
    return _("SP 800-171 Rev. 2 %(id)s, %(kind)s") % {"id": requirement_id, "kind": kind}


reference = lazy(_reference, str)

_AC = _("Access Control (3.1)")
_AT = _("Awareness and Training (3.2)")
_AU = _("Audit and Accountability (3.3)")
_CM = _("Configuration Management (3.4)")
_IA = _("Identification and Authentication (3.5)")
_IR = _("Incident Response (3.6)")
_MA = _("Maintenance (3.7)")
_MP = _("Media Protection (3.8)")
_PS = _("Personnel Security (3.9)")
_PE = _("Physical Protection (3.10)")
_RA = _("Risk Assessment (3.11)")
_CA = _("Security Assessment (3.12)")
_SC = _("System and Communications Protection (3.13)")
_SI = _("System and Information Integrity (3.14)")

# (id, family, summary[, rule[, also]]): our own short wording of each requirement.
_REQUIREMENTS = (
    ("3.1.1", _AC, _("Only authorized people, the processes working for them and approved devices can get into the system.")),
    ("3.1.2", _AC, _("Each authorized user can run only the kinds of transactions and functions their role allows.")),
    ("3.1.3", _AC, _("CUI moves only along the paths that approved authorizations allow.")),
    ("3.1.4", _AC, _("Duties are split between people so that misuse would need more than one person.")),
    ("3.1.5", _AC, _("Accounts, security functions and privileged accounts get no more access than their job needs.")),
    ("3.1.6", _AC, _("People use ordinary accounts or roles for work that has nothing to do with security.")),
    ("3.1.7", _AC, _("Ordinary users cannot run privileged functions, and every privileged run is written to the audit log.")),
    ("3.1.8", _AC, _("Repeated failed sign-in attempts are capped.")),
    ("3.1.9", _AC, _("Privacy and security notices that fit the CUI rules are shown to users.")),
    ("3.1.10", _AC, _("An idle session locks and hides what was on the screen.")),
    ("3.1.11", _AC, _("A user session ends by itself when a set condition is reached.")),
    ("3.1.12", _AC, _("Remote access sessions are watched and controlled.")),
    ("3.1.13", _AC, _("Remote access sessions are kept confidential with cryptography.")),
    ("3.1.14", _AC, _("Remote access passes through managed access control points.")),
    ("3.1.15", _AC, _("Running privileged commands remotely, or reaching security information remotely, needs prior authorization.")),
    ("3.1.16", _AC, _("Wireless connections are authorized before they are allowed.")),
    ("3.1.17", _AC, _("Wireless access is protected by authentication and encryption.")),
    ("3.1.18", _AC, _("Connecting mobile devices is controlled.")),
    ("3.1.19", _AC, _("CUI on mobile devices and mobile platforms is encrypted.")),
    ("3.1.20", _AC, _("Connections to external systems, and their use, are checked and limited.")),
    ("3.1.21", _AC, _("Portable storage is used on external systems only within set limits.")),
    ("3.1.22", _AC, _("CUI posted to or processed on publicly reachable systems is controlled.")),
    ("3.2.1", _AT, _("Managers, administrators and users know the security risks of their work and the rules that apply to it.")),
    ("3.2.2", _AT, _("Staff are trained for the security duties they are given.")),
    ("3.2.3", _AT, _("Awareness training covers spotting and reporting signs of an insider threat.")),
    ("3.3.1", _AU, _("Audit logs are created and kept long enough to monitor, investigate and report unlawful or unauthorized activity.")),
    ("3.3.2", _AU, _("Each user's actions can be traced back to that user.")),
    ("3.3.3", _AU, _("The set of logged events is reviewed and updated.")),
    ("3.3.4", _AU, _("An alert is raised when audit logging fails.")),
    ("3.3.5", _AU, _("Audit review, analysis and reporting are tied together to investigate and respond to suspicious activity.")),
    ("3.3.6", _AU, _("Audit records can be reduced and reported on demand.")),
    ("3.3.7", _AU, _("System clocks are compared and synchronized with an authoritative time source for audit time stamps.")),
    ("3.3.8", _AU, _("Audit information and logging tools are protected from unauthorized access, change and deletion.")),
    ("3.3.9", _AU, _("Only a small group of privileged users manages audit logging.")),
    ("3.4.1", _CM, _("Baseline configurations and inventories of hardware, software, firmware and documentation are kept current over the life cycle.")),
    ("3.4.2", _CM, _("Security configuration settings for the IT products in use are set and enforced.")),
    ("3.4.3", _CM, _("Changes to systems are tracked, reviewed, approved or refused, and logged.")),
    ("3.4.4", _CM, _("The security impact of a change is analyzed before it is made.")),
    ("3.4.5", _CM, _("Physical and logical access restrictions for making changes are defined, approved and enforced.")),
    ("3.4.6", _CM, _("Systems are configured to offer only the capabilities that are essential.")),
    ("3.4.7", _CM, _("Nonessential programs, functions, ports, protocols and services are restricted or turned off.")),
    ("3.4.8", _CM, _("Software runs under a deny-by-exception or a permit-by-exception policy.")),
    ("3.4.9", _CM, _("Software that users install is controlled and monitored.")),
    ("3.5.1", _IA, _("Users, the processes working for them and devices are identified.")),
    ("3.5.2", _IA, _("Users, processes and devices prove who they are before they get access.")),
    ("3.5.3", _IA, _("Privileged accounts and network access to ordinary accounts use multifactor authentication.")),
    ("3.5.4", _IA, _("Network sign-in to privileged and ordinary accounts resists replay.")),
    ("3.5.5", _IA, _("An identifier is not reused for a set period.")),
    ("3.5.6", _IA, _("Identifiers are disabled after a set period of inactivity.")),
    ("3.5.7", _IA, _("New passwords meet a minimum complexity and change enough characters.")),
    ("3.5.8", _IA, _("Passwords are not reused for a set number of generations.")),
    ("3.5.9", _IA, _("A temporary password works only until it is changed to a permanent one at sign-in.")),
    ("3.5.10", _IA, _("Passwords are stored and sent only in cryptographically protected form.")),
    ("3.5.11", _IA, _("Feedback while authenticating does not reveal the authentication information.")),
    ("3.6.1", _IR, _("An operational incident handling capability covers preparation, detection, analysis, containment, recovery and user response.")),
    ("3.6.2", _IR, _("Incidents are tracked, documented and reported to the officials and authorities designated for them.")),
    ("3.6.3", _IR, _("The incident response capability is tested.")),
    ("3.7.1", _MA, _("Systems are maintained.")),
    ("3.7.2", _MA, _("The tools, techniques, mechanisms and people used for maintenance are controlled.")),
    ("3.7.3", _MA, _("Equipment sent off site for maintenance is cleared of CUI first.")),
    ("3.7.4", _MA, _("Media with diagnostic or test programs are checked for malicious code before use.")),
    ("3.7.5", _MA, _("Remote maintenance over external networks uses multifactor authentication, and the session is closed when the work ends.")),
    ("3.7.6", _MA, _("Maintenance staff without the needed access authorization are supervised.")),
    ("3.8.1", _MP, _("Paper and digital media holding CUI are physically controlled and stored securely.")),
    ("3.8.2", _MP, _("Only authorized users can reach CUI on system media.")),
    ("3.8.3", _MP, _("Media holding CUI are sanitized or destroyed before disposal or reuse.")),
    ("3.8.4", _MP, _("Media carry the CUI markings and distribution limits they need.")),
    ("3.8.5", _MP, _("Access to CUI media is controlled, and the media are accounted for while carried outside controlled areas.")),
    ("3.8.6", _MP, _("CUI on digital media in transport is encrypted unless other physical safeguards protect it.")),
    ("3.8.7", _MP, _("The use of removable media on system components is controlled.")),
    ("3.8.8", _MP, _("Portable storage devices with no identifiable owner are not used.")),
    ("3.8.9", _MP, _("Backed-up CUI is kept confidential where it is stored.")),
    ("3.9.1", _PS, _("People are screened before they get access to systems holding CUI.")),
    ("3.9.2", _PS, _("Systems with CUI stay protected during and after terminations, transfers and similar personnel actions.")),
    ("3.10.1", _PE, _("Physical access to systems, equipment and their operating environments is limited to authorized people.")),
    ("3.10.2", _PE, _("The facility and its support infrastructure are physically protected and monitored.")),
    ("3.10.3", _PE, _("Visitors are escorted and their activity is monitored.")),
    ("3.10.4", _PE, _("Logs of physical access are kept.")),
    ("3.10.5", _PE, _("Physical access devices such as keys and badges are controlled and managed.")),
    ("3.10.6", _PE, _("CUI is safeguarded at alternate work sites.")),
    ("3.11.1", _RA, _("The risk that running the systems with CUI poses to operations, assets and people is assessed periodically.")),
    ("3.11.2", _RA, _("Systems and applications are scanned for vulnerabilities periodically and when new vulnerabilities affecting them come to light."),
     "cadence", ("scanned",)),
    ("3.11.3", _RA, _("Vulnerabilities are remediated in line with the risk assessments."),
     "sla_breaches", ("known_exploited_open", "documented_exceptions")),
    ("3.12.1", _CA, _("Security controls are assessed periodically to see whether they work as applied.")),
    ("3.12.2", _CA, _("Plans of action are developed and carried out to correct deficiencies and reduce or remove vulnerabilities."),
     "poam_plans"),
    ("3.12.3", _CA, _("Security controls are monitored continuously so they stay effective."),
     "cadence", ("conmon_snapshot",)),
    ("3.12.4", _CA, _("System security plans describe boundaries, environments, how each requirement is met and connections to other systems, and are kept up to date.")),
    ("3.13.1", _SC, _("Communications at external and key internal boundaries are monitored, controlled and protected.")),
    ("3.13.2", _SC, _("Architecture, development and engineering practices that support security are used.")),
    ("3.13.3", _SC, _("User functions are kept apart from system management functions.")),
    ("3.13.4", _SC, _("Shared system resources do not let information pass to unauthorized or unintended parties.")),
    ("3.13.5", _SC, _("Publicly reachable components sit in subnetworks separated from internal networks.")),
    ("3.13.6", _SC, _("Network traffic is denied by default and allowed only by exception.")),
    ("3.13.7", _SC, _("Remote devices cannot use split tunneling to reach external resources while connected.")),
    ("3.13.8", _SC, _("CUI in transit is protected by cryptography unless other physical safeguards protect it.")),
    ("3.13.9", _SC, _("Network connections end with the session or after a set period of inactivity.")),
    ("3.13.10", _SC, _("Cryptographic keys for the cryptography in use are established and managed.")),
    ("3.13.11", _SC, _("Cryptography that protects the confidentiality of CUI is FIPS-validated.")),
    ("3.13.12", _SC, _("Collaborative devices such as cameras and microphones cannot be switched on remotely and show when they are in use.")),
    ("3.13.13", _SC, _("The use of mobile code is controlled and monitored.")),
    ("3.13.14", _SC, _("The use of Voice over IP is controlled and monitored.")),
    ("3.13.15", _SC, _("The authenticity of communication sessions is protected.")),
    ("3.13.16", _SC, _("CUI at rest is kept confidential.")),
    ("3.14.1", _SI, _("System flaws are found, reported and corrected in good time."),
     "sla_breaches", ("known_exploited_open",)),
    ("3.14.2", _SI, _("Malicious code protection is in place at designated points in the systems.")),
    ("3.14.3", _SI, _("Security alerts and advisories are watched and acted on."), "known_exploited_open"),
    ("3.14.4", _SI, _("Malicious code protection is updated when new releases come out.")),
    ("3.14.5", _SI, _("Systems are scanned periodically, and files from outside sources are scanned in real time when downloaded, opened or run.")),
    ("3.14.6", _SI, _("Systems and their inbound and outbound traffic are monitored to detect attacks and signs of attacks.")),
    ("3.14.7", _SI, _("Unauthorized use of the systems is identified.")),
)

CMMC_L2 = Catalog(
    key=CmmcCatalog.CMMC_L2,
    name=_("CMMC Level 2 (NIST SP 800-171 Rev. 2)"),
    regulation=_("32 CFR Part 170 (CMMC Program) and NIST SP 800-171 Rev. 2, February 2020, updated January 2021"),
    version="2026.1",
    source_url=SP800171_URL,
    group=cmmc.CMMC,
    extra_facts=cmmc.extra_facts,
    score=cmmc.score,
    controls=tuple(Control(requirement_id, family, reference(requirement_id), summary, *rules)
                   for requirement_id, family, summary, *rules in _REQUIREMENTS),
)

CATALOGS = {CMMC_L2.key: CMMC_L2}


def get(key):
    return CATALOGS.get(key)


# NIST SP 800-53 Rev. 5 controls of the Coverage view (dojo.pro.compliance.cmmc.coverage): the controls a
# vulnerability management tool holds evidence for, each with its identifier, family, NIST's control name, our own
# summary, the evidence rules that answer it (dojo.pro.compliance.eu.RULES) and the CMMC requirements NIST SP 800-171
# Rev. 2 Appendix D maps to it.
SP80053_VERSION = "SP 800-53 Rev. 5, release 5.2.0 (2025-08-27)"
SP80053_URL = "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"


@dataclass(frozen=True)
class CoverageControl:
    id: str
    family: str
    name: str
    summary: str
    rules: tuple = ()
    cmmc: tuple = ()


_RA53 = _("Risk Assessment (RA)")
_SI53 = _("System and Information Integrity (SI)")
_CA53 = _("Assessment, Authorization, and Monitoring (CA)")
_CM53 = _("Configuration Management (CM)")
_SA53 = _("System and Services Acquisition (SA)")

COVERAGE = (
    CoverageControl("RA-3", _RA53, _("Risk Assessment"),
                    _("Risks from operating the system are assessed, documented and reviewed."), (), ("3.11.1",)),
    CoverageControl("RA-5", _RA53, _("Vulnerability Monitoring and Scanning"),
                    _("Systems and applications are scanned for vulnerabilities on a schedule and when new ones are "
                      "reported, and the results are analyzed and shared."),
                    ("cadence", "scanned"), ("3.11.2", "3.11.3")),
    CoverageControl("RA-7", _RA53, _("Risk Response"),
                    _("Findings from assessments, monitoring and audits are answered by fixing, accepting or "
                      "otherwise treating the risk."), ("sla_breaches", "documented_exceptions")),
    CoverageControl("SI-2", _SI53, _("Flaw Remediation"),
                    _("Flaws are identified, reported and fixed, with security updates installed within set times."),
                    ("sla_breaches", "known_exploited_open"), ("3.14.1",)),
    CoverageControl("SI-5", _SI53, _("Security Alerts, Advisories, and Directives"),
                    _("Security alerts, advisories and directives from outside sources are received and acted on."),
                    ("known_exploited_open",), ("3.14.3",)),
    CoverageControl("CA-2", _CA53, _("Control Assessments"),
                    _("Controls are assessed on a schedule to see whether they are implemented and working."),
                    ("yearly_test",), ("3.12.1",)),
    CoverageControl("CA-5", _CA53, _("Plan of Action and Milestones"),
                    _("A plan of action with milestones records the planned fixes for weaknesses found, and is kept "
                      "up to date."), ("poam_plans",), ("3.12.2",)),
    CoverageControl("CA-7", _CA53, _("Continuous Monitoring"),
                    _("Controls and risk are monitored continuously under a monitoring strategy, with regular "
                      "reporting."), ("cadence", "conmon_snapshot"), ("3.12.3",)),
    CoverageControl("CA-8", _CA53, _("Penetration Testing"),
                    _("The system is penetration tested on a schedule."), ("yearly_test",)),
    CoverageControl("CM-8", _CM53, _("System Component Inventory"),
                    _("An accurate inventory of the system's components is kept and reviewed."),
                    ("criticality_recorded", "scanned"), ("3.4.1",)),
    CoverageControl("SA-11", _SA53, _("Developer Testing and Evaluation"),
                    _("Developers test and evaluate the system for security flaws, and the flaws found are fixed."),
                    ("scanned", "sla_breaches")),
)
