"""
The FDA section 524B catalog of the FDA Cyber Device Pack (PRO-FEATURE-MAP 6.7): what FD&C Act section 524B (21 U.S.C.
360n-2) and FDA's premarket cybersecurity guidance ask a cyber device's manufacturer to show, as the items a
vulnerability management tool can hold evidence for.

Authored for this fork from the public texts (checked 2026-11-22): section 524B as published by Cornell LII, and the
final guidance "Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket
Submissions" issued 3 February 2026 (docket FDA-2021-D-1158). Every summary is our own wording and cites the statute
subsection or guidance section it paraphrases; read the source for the requirement itself. Nothing here is copied
from DefectDojo Pro's catalog.

Controls are dojo.pro.compliance.eu_catalogs.Control rows, evaluated by the shared engine (dojo.pro.compliance.eu)
over the shared facts plus ``fda.extra_facts`` (the profile's FDA fields, the component inventory, lifecycle metrics).
A control without a rule is manual: no record in DefectDojo can show it. Bump ``version`` whenever a control is added,
removed or reworded, so packs and overrides say which text they were recorded against.
"""
from django.utils.translation import gettext_lazy as _

from dojo.pro.compliance import fda
from dojo.pro.compliance.constants import FdaCatalog
from dojo.pro.compliance.eu_catalogs import Catalog, Control

FDA = "fda"
GUIDANCE_URL = ("https://www.fda.gov/regulatory-information/search-fda-guidance-documents/"
                "cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket")

_POSTMARKET = _("Postmarket vulnerabilities (section 524B(b)(1))")
_PROCESSES = _("Processes, updates and patches (section 524B(b)(2))")
_SBOM = _("Software bill of materials (section 524B(b)(3))")
_OTHER = _("Other requirements (section 524B(b)(4))")
_DOCUMENTATION = _("Premarket documentation (FDA guidance)")

FDA524B = Catalog(
    key=FdaCatalog.FDA524B,
    name=_("FDA Section 524B Cyber Device"),
    regulation=_("FD&C Act section 524B (21 U.S.C. 360n-2) and FDA premarket cybersecurity guidance, February 2026"),
    version="2026.1",
    source_url=GUIDANCE_URL,
    group=FDA,
    extra_facts=fda.extra_facts,
    controls=(
        Control("524B-B1-PLAN", _POSTMARKET, _("Section 524B(b)(1); guidance VII.C.1"),
                _("A plan says how vulnerabilities and exploits found after release are watched for, assessed and "
                  "dealt with in a reasonable time."), "cadence", ("scanned",)),
        Control("524B-B1-CVD", _POSTMARKET, _("Section 524B(b)(1)"),
                _("Coordinated disclosure: a published way to report a vulnerability, and a contact who receives the "
                  "reports."), "disclosure"),
        Control("524B-B1-KEV", _POSTMARKET, _("Section 524B(b)(1); guidance V.A.4(b)"),
                _("Vulnerabilities known to be exploited, such as entries in CISA's KEV catalog, are found and dealt "
                  "with."), "known_exploited_open"),
        Control("524B-B2", _PROCESSES, _("Section 524B(b)(2)"),
                _("Processes and procedures give reasonable assurance that the device and its related systems are "
                  "secure.")),
        Control("524B-B2A", _PROCESSES, _("Section 524B(b)(2)(A)"),
                _("Known unacceptable vulnerabilities are fixed in routine updates, released on an interval the "
                  "manufacturer can justify."), "patch_cycle", ("sla_breaches",)),
        Control("524B-B2B", _PROCESSES, _("Section 524B(b)(2)(B)"),
                _("Critical vulnerabilities that could leave risk uncontrolled are fixed as soon as possible, outside "
                  "the routine cycle."), "critical_out_of_cycle"),
        Control("524B-B2-SUPPORT", _PROCESSES, _("Section 524B(b)(2); guidance VI.A"),
                _("The device's support period is stated, so users know until when updates will come."),
                "support_period"),
        Control("524B-B2-FIELD", _PROCESSES, _("Guidance V.A.6"),
                _("The time a released update takes to reach devices in the field is measured.")),
        Control("524B-B3", _SBOM, _("Section 524B(b)(3)"),
                _("A bill of materials lists the device's commercial, open-source and off-the-shelf components, not "
                  "only its own code."), "component_inventory"),
        Control("524B-B3-ELEMENTS", _SBOM, _("Guidance V.A.4(b); NTIA minimum elements"),
                _("Each component carries a supplier, a name, a version and a unique identifier, in a "
                  "machine-readable form."), "sbom_elements"),
        Control("524B-B3-SUPPORT", _SBOM, _("Guidance V.A.4(b)"),
                _("Each component records the support its maker gives it and the date that support ends."),
                "component_support"),
        Control("524B-B3-VULNS", _SBOM, _("Guidance V.A.4(b)"),
                _("The known vulnerabilities of each component are identified, each with a risk assessment and its "
                  "risk controls."), "component_vulnerabilities"),
        Control("524B-B4", _OTHER, _("Section 524B(b)(4)"),
                _("Further requirements FDA sets by regulation for cyber devices are identified and addressed.")),
        Control("GD-RISK", _DOCUMENTATION, _("Guidance V.A.1-2"),
                _("A threat model and a cybersecurity risk assessment are kept current over the device's life.")),
        Control("GD-ARCH", _DOCUMENTATION, _("Guidance V.B"),
                _("Security architecture views show the device's connections and the controls on each.")),
        Control("GD-TEST", _DOCUMENTATION, _("Guidance V.C"),
                _("Security testing, such as vulnerability scans and penetration tests, is recorded with its "
                  "results."), "yearly_test", ("scanned",)),
        Control("GD-METRICS", _DOCUMENTATION, _("Guidance V.A.6"),
                _("Measures of how many vulnerabilities get fixed and how long fixes take are tracked."),
                "lifecycle_metrics"),
        Control("GD-LABEL", _DOCUMENTATION, _("Guidance VI.A"),
                _("Labeling tells users about the device's security controls, its bill of materials and its end of "
                  "support.")),
    ),
)

CATALOGS = {FDA524B.key: FDA524B}


def get(key):
    return CATALOGS.get(key)
