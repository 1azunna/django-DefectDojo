"""
The grouping rules: which remediation action an open finding belongs to. Pure functions, no database.

Rules, applied in order (the first that matches wins). One action per grouping key; the key always
includes the asset, so an action never spans assets (authorization is per asset).

=============  ========================================  ==============================  ===========  ==========
rule           applies to                                key (besides the asset)         type         confidence
=============  ========================================  ==============================  ===========  ==========
component      SCA / container findings with a           component name                  upgrade      exact
               component name
title_patch    infrastructure findings whose title or    host + advisory                 patch        exact
               tool id names a vendor advisory
               (ALAS, RHSA, USN, DSA, DLA, ELSA, SUSE-SU,
               MSyy-nnn, KBnnnnnnn)
title_upgrade  infrastructure findings whose title names host + product + fixed version   upgrade      heuristic
               a product and a fixed version
               ("PHP 7.3.x < 7.3.24", "Upgrade X to 1.2")
code_cwe       SAST findings with a file and a CWE        file + CWE                      code_change  exact
code_title     SAST findings with a file, no CWE          file + line + title             code_change  heuristic
site_cwe       DAST findings on a host, with a CWE        host + CWE                      code_change  heuristic
site_title     DAST / infrastructure findings on a host   host + title                    configuration heuristic
title          everything else                            title                           other        heuristic
=============  ========================================  ==============================  ===========  ==========

Each action also gets a campaign ``subject`` (the same change on other assets): ``component:<name>``,
``patch:<advisory>``, ``upgrade:<product>:<version>``, ``cwe:<n>`` or ``title:<normalised title>``.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from itertools import starmap

from django.utils.translation import gettext as _

from dojo.pro.remediation.constants import ActionType, Confidence, Rule, ScopeType, SourceCategory

SHORT_TITLE_LENGTH = 40

# Scanner (Test_Type name) -> source category. Matched as lower-case substrings, first match wins, so the
# more specific names come first. Test types not listed fall back to static_tool / dynamic_tool, then Other.
SOURCE_KEYWORDS = (
    # container and image scanners
    ("trivy", SourceCategory.CONTAINER), ("anchore", SourceCategory.CONTAINER), ("grype", SourceCategory.CONTAINER),
    ("clair", SourceCategory.CONTAINER), ("twistlock", SourceCategory.CONTAINER), ("aqua", SourceCategory.CONTAINER),
    ("harbor", SourceCategory.CONTAINER), ("sysdig", SourceCategory.CONTAINER), ("docker", SourceCategory.CONTAINER),
    ("neuvector", SourceCategory.CONTAINER), ("deepfence", SourceCategory.CONTAINER), ("dockle", SourceCategory.CONTAINER),
    # software composition analysis
    ("gitlab container scan", SourceCategory.SCA), ("dependency", SourceCategory.SCA), ("snyk scan", SourceCategory.SCA),
    ("npm audit", SourceCategory.SCA), ("yarn audit", SourceCategory.SCA), ("pip-audit", SourceCategory.SCA),
    ("osv", SourceCategory.SCA), ("github vulnerability", SourceCategory.SCA), ("mend", SourceCategory.SCA),
    ("whitesource", SourceCategory.SCA), ("blackduck", SourceCategory.SCA), ("black duck", SourceCategory.SCA),
    ("jfrog", SourceCategory.SCA), ("xray", SourceCategory.SCA), ("sonatype", SourceCategory.SCA),
    ("retire", SourceCategory.SCA), ("bundler", SourceCategory.SCA), ("cyclonedx", SourceCategory.SCA),
    ("govulncheck", SourceCategory.SCA), ("nancy", SourceCategory.SCA), ("ossindex", SourceCategory.SCA),
    ("composer audit", SourceCategory.SCA), ("cargo audit", SourceCategory.SCA), ("mobsf", SourceCategory.SAST),
    # static analysis
    ("semgrep", SourceCategory.SAST), ("checkmarx", SourceCategory.SAST), ("sonarqube", SourceCategory.SAST),
    ("bandit", SourceCategory.SAST), ("brakeman", SourceCategory.SAST), ("gosec", SourceCategory.SAST),
    ("eslint", SourceCategory.SAST), ("fortify", SourceCategory.SAST), ("codeql", SourceCategory.SAST),
    ("sarif", SourceCategory.SAST), ("gitlab sast", SourceCategory.SAST), ("horusec", SourceCategory.SAST),
    ("snyk code", SourceCategory.SAST), ("bearer", SourceCategory.SAST), ("kiuwan", SourceCategory.SAST),
    ("veracode", SourceCategory.SAST), ("coverity", SourceCategory.SAST), ("spotbugs", SourceCategory.SAST),
    ("findsecbugs", SourceCategory.SAST), ("pmd", SourceCategory.SAST), ("phpcs", SourceCategory.SAST),
    ("gitleaks", SourceCategory.SAST), ("trufflehog", SourceCategory.SAST), ("detect-secrets", SourceCategory.SAST),
    ("checkov", SourceCategory.SAST), ("tfsec", SourceCategory.SAST), ("kics", SourceCategory.SAST),
    ("hadolint", SourceCategory.SAST),
    # dynamic analysis
    ("zap", SourceCategory.DAST), ("burp", SourceCategory.DAST), ("acunetix", SourceCategory.DAST),
    ("arachni", SourceCategory.DAST), ("nikto", SourceCategory.DAST), ("netsparker", SourceCategory.DAST),
    ("invicti", SourceCategory.DAST), ("appspider", SourceCategory.DAST), ("webinspect", SourceCategory.DAST),
    ("wapiti", SourceCategory.DAST), ("nuclei", SourceCategory.DAST), ("qualys webapp", SourceCategory.DAST),
    ("stackhawk", SourceCategory.DAST), ("appscan", SourceCategory.DAST), ("wfuzz", SourceCategory.DAST),
    ("sslyze", SourceCategory.DAST), ("testssl", SourceCategory.DAST), ("sslscan", SourceCategory.DAST),
    # cloud posture
    ("prowler", SourceCategory.CLOUD), ("scout", SourceCategory.CLOUD), ("security hub", SourceCategory.CLOUD),
    ("cloudsploit", SourceCategory.CLOUD), ("azure security center", SourceCategory.CLOUD), ("wiz", SourceCategory.CLOUD),
    ("aws inspector", SourceCategory.CLOUD), ("kube-bench", SourceCategory.CLOUD), ("kubehunter", SourceCategory.CLOUD),
    # infrastructure / network
    ("qualys", SourceCategory.INFRASTRUCTURE), ("tenable", SourceCategory.INFRASTRUCTURE),
    ("nessus", SourceCategory.INFRASTRUCTURE), ("openvas", SourceCategory.INFRASTRUCTURE),
    ("nmap", SourceCategory.INFRASTRUCTURE), ("nexpose", SourceCategory.INFRASTRUCTURE),
    ("rapid7", SourceCategory.INFRASTRUCTURE), ("outpost24", SourceCategory.INFRASTRUCTURE),
    ("msdefender", SourceCategory.INFRASTRUCTURE), ("defender", SourceCategory.INFRASTRUCTURE),
    ("crowdstrike", SourceCategory.INFRASTRUCTURE), ("ms defender", SourceCategory.INFRASTRUCTURE),
)
COMPONENT_SOURCES = (SourceCategory.SCA, SourceCategory.CONTAINER)
HOST_SOURCES = (SourceCategory.DAST, SourceCategory.INFRASTRUCTURE)

ADVISORY_RE = re.compile(
    r"\b(ALAS\d?-\d{4}-\d+|RHSA-\d{4}:\d+|RHBA-\d{4}:\d+|USN-\d+-\d+|DSA-\d+-\d+|DLA-\d+-\d+|ELSA-\d{4}-\d+"
    r"|SUSE-SU-\d{4}:\d+|openSUSE-SU-\d{4}:\d+|FEDORA-\d{4}-[0-9a-f]+|MS\d{2}-\d{3}|KB\d{6,7})\b",
    re.IGNORECASE,
)
_VERSION = r"\d+(?:\.\d+)+[a-z]?"
UPGRADE_RES = (
    re.compile(rf"(?i)\bupgrade\s+(?P<product>[A-Za-z][\w.+\- ]{{0,60}}?)\s+to\s+(?:version\s+)?(?P<version>{_VERSION})"),
    re.compile(rf"^(?P<product>[A-Za-z][\w.+\-]*(?:\s+[A-Za-z][\w.+\-]*){{0,3}})\s+(?:[\dx.]+\s+)?<\s*(?P<version>{_VERSION})\b"),
)
MITIGATION_VERSION_RE = re.compile(r"(?i)\bto\s+version\s+(?P<versions>\d[\w.\-]*(?:\s*(?:,|or)\s*\d[\w.\-]*)*)")
_WS_RE = re.compile(r"\s+")

# Campaign titles for a CWE when the actions' own titles differ (Pro's playbook titles).
CWE_PLAYBOOK = {
    16: "Harden the configuration",
    94: "Stop evaluating user-controlled code",
    95: "Stop evaluating user-controlled code",
}


@dataclass
class FindingFacts:

    """The finding columns the rules read (one ``values()`` row plus its hosts)."""

    id: int
    product_id: int
    product_name: str
    title: str
    severity: str = ""
    test_type: str = ""
    static_tool: bool = False
    dynamic_tool: bool = False
    component_name: str = ""
    component_version: str = ""
    fix_version: str = ""
    file_path: str = ""
    line: int | None = None
    cwe: int | None = None
    vuln_id_from_tool: str = ""
    mitigation: str = ""
    hosts: list = field(default_factory=list)  # [(protocol, host, port)]


@dataclass
class Classification:
    rule: str
    key: str
    confidence: str
    action_type: str
    source_category: str
    scope_type: str
    scope_label: str
    scope_detail: str
    title: str
    subject: str
    subject_label: str
    campaign_title: str
    rationale_text: str
    evidence: dict
    component_name: str = ""

    @property
    def grouping_key(self) -> str:
        return hashlib.sha256(self.key.encode("utf-8")).hexdigest()


def normalize_title(title: str) -> str:
    return _WS_RE.sub(" ", (title or "").strip()).lower()


def clean_title(title: str) -> str:
    return _WS_RE.sub(" ", (title or "").strip())


def short_title(text: str, length: int = SHORT_TITLE_LENGTH) -> str:
    text = clean_title(text)
    return text if len(text) <= length else text[: length - 1].rstrip() + "…"


def source_category(test_type: str, *, static_tool: bool = False, dynamic_tool: bool = False) -> str:
    name = (test_type or "").lower()
    for keyword, category in SOURCE_KEYWORDS:
        if keyword in name:
            return category
    if static_tool:
        return SourceCategory.SAST
    if dynamic_tool:
        return SourceCategory.DAST
    return SourceCategory.OTHER


def primary_host(hosts):
    """The host the finding sits on: (scope_type, label, detail) or None. Web URLs give a site, others a host."""
    candidates = sorted({(p or "", h, port) for p, h, port in hosts if h}, key=lambda x: (x[1], x[0], x[2] or 0))
    if not candidates:
        return None
    web = [c for c in candidates if c[0].lower() in {"http", "https"}]
    if web:
        protocol, host, port = web[0]
        default_port = {"http": 80, "https": 443}[protocol.lower()]
        site = f"{protocol.lower()}://{host}" + (f":{port}" if port and port != default_port else "")
        return ScopeType.SITE, host, site
    return ScopeType.HOST, candidates[0][1], ""


def _cwe(value):
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def classify(f: FindingFacts) -> Classification:
    """Apply the rules to one open finding."""
    source = source_category(f.test_type, static_tool=f.static_tool, dynamic_tool=f.dynamic_tool)
    title = clean_title(f.title) or _("Untitled finding")
    norm = normalize_title(title)
    cwe = _cwe(f.cwe)
    asset = f.product_name
    component = clean_title(f.component_name)

    def make(rule, key, confidence, action_type, scope, *, action_title, subject, subject_label, campaign_title,
             rationale, evidence, component_name=""):
        scope_type, scope_label, scope_detail = scope
        return Classification(
            rule=rule, key=f"{rule}|{f.product_id}|{key}", confidence=confidence, action_type=action_type,
            source_category=source, scope_type=scope_type, scope_label=scope_label[:500], scope_detail=scope_detail[:1000],
            title=action_title[:600], subject=subject[:255], subject_label=subject_label, campaign_title=campaign_title[:600],
            rationale_text=rationale, evidence=evidence, component_name=component_name[:255],
        )

    asset_scope = (ScopeType.ASSET, asset, "")

    # 1. component
    if source in COMPONENT_SOURCES and component:
        return make(
            Rule.COMPONENT, component.lower(), Confidence.EXACT, ActionType.UPGRADE, asset_scope,
            action_title=_("Upgrade %(component)s to a fixed version") % {"component": component},
            subject=f"component:{component.lower()}", subject_label=component,
            campaign_title=_("Upgrade %(component)s to a fixed version") % {"component": component},
            rationale=_("The findings share the component %(component)s on %(asset)s.") % {"component": component, "asset": asset},
            evidence={"component": component, "version": f.component_version or ""}, component_name=component,
        )

    host = primary_host(f.hosts) if source in HOST_SOURCES else None

    if source == SourceCategory.INFRASTRUCTURE and host:
        host_scope = (ScopeType.HOST, host[1], "")
        # 2. title_patch
        match = ADVISORY_RE.search(title) or ADVISORY_RE.search(f.vuln_id_from_tool or "")
        if match:
            advisory = match.group(1).upper()
            return make(
                Rule.TITLE_PATCH, f"{host[1].lower()}|{advisory.lower()}", Confidence.EXACT, ActionType.PATCH, host_scope,
                action_title=_("Apply %(advisory)s") % {"advisory": advisory},
                subject=f"patch:{advisory.lower()}", subject_label=advisory,
                campaign_title=_("Apply %(advisory)s") % {"advisory": advisory},
                rationale=_("The findings are all fixed by the vendor update %(advisory)s on %(host)s.") % {
                    "advisory": advisory, "host": host[1]},
                evidence={"patch": advisory},
            )
        # 3. title_upgrade
        for pattern in UPGRADE_RES:
            match = pattern.search(title)
            if match:
                product = clean_title(match.group("product"))
                version = match.group("version")
                label = f"{product} {version}"
                return make(
                    Rule.TITLE_UPGRADE, f"{host[1].lower()}|{product.lower()}|{version}", Confidence.HEURISTIC,
                    ActionType.UPGRADE, host_scope,
                    action_title=_("Upgrade %(product)s to %(version)s") % {"product": product, "version": version},
                    subject=f"upgrade:{product.lower()}:{version}", subject_label=label,
                    campaign_title=_("Upgrade %(product)s to %(version)s") % {"product": product, "version": version},
                    rationale=_("The scanner titles name the product %(product)s and a fixed version, on %(host)s.") % {
                        "product": product, "host": host[1]},
                    evidence={"component": product, "version": version}, component_name=product,
                )

    # 4/5. code locations
    if source == SourceCategory.SAST and f.file_path:
        path = f.file_path.strip()
        if cwe:
            return make(
                Rule.CODE_CWE, f"{path}|{cwe}", Confidence.EXACT, ActionType.CODE_CHANGE, (ScopeType.CODE, asset, path),
                action_title=_("Fix: %(title)s") % {"title": title},
                subject=f"cwe:{cwe}", subject_label=f"CWE-{cwe}",
                campaign_title=CWE_PLAYBOOK.get(cwe) or _("Fix: CWE-%(cwe)s") % {"cwe": cwe},
                rationale=_("The findings report the same weakness (CWE-%(cwe)s) at the same code location.") % {"cwe": cwe},
                evidence={"cwe": cwe, "file": path},
            )
        location = f"{path}:{f.line}" if f.line else path
        return make(
            Rule.CODE_TITLE, f"{location}|{norm}", Confidence.HEURISTIC, ActionType.CODE_CHANGE,
            (ScopeType.CODE, asset, location),
            action_title=_("Fix: %(title)s") % {"title": title},
            subject=f"title:{norm}", subject_label=title, campaign_title=_("Fix: %(title)s") % {"title": title},
            rationale=_("The findings report the same issue at the same code location."),
            evidence={"file": path, "line": f.line} if f.line else {"file": path},
        )

    # 6/7. sites and hosts
    if host:
        _scope_type, label, detail = host
        evidence = {"host": label, "site": detail} if detail else {"host": label}
        if source == SourceCategory.DAST and cwe:
            return make(
                Rule.SITE_CWE, f"{label.lower()}|{cwe}", Confidence.HEURISTIC, ActionType.CODE_CHANGE, host,
                action_title=_("Fix: %(title)s") % {"title": title},
                subject=f"cwe:{cwe}", subject_label=f"CWE-{cwe}",
                campaign_title=CWE_PLAYBOOK.get(cwe) or _("Fix: CWE-%(cwe)s") % {"cwe": cwe},
                rationale=_("The findings report the same weakness (CWE-%(cwe)s) on %(host)s.") % {"cwe": cwe, "host": label},
                evidence={"cwe": cwe, **evidence},
            )
        return make(
            Rule.SITE_TITLE, f"{label.lower()}|{norm}", Confidence.HEURISTIC, ActionType.CONFIGURATION, host,
            action_title=_("Fix: %(title)s") % {"title": title},
            subject=f"title:{norm}", subject_label=title, campaign_title=_("Fix: %(title)s") % {"title": title},
            rationale=_("The findings report the same issue on %(host)s.") % {"host": label},
            evidence=evidence,
        )

    # 8. fallback
    return make(
        Rule.TITLE, norm, Confidence.HEURISTIC, ActionType.OTHER, asset_scope,
        action_title=_("Fix: %(title)s") % {"title": title},
        subject=f"title:{norm}", subject_label=title, campaign_title=_("Fix: %(title)s") % {"title": title},
        rationale=_("The findings share the same title on %(asset)s.") % {"asset": asset},
        evidence={"title": title},
    )


# --------------------------------------------------------------------------------------------------
# Upgrade targets
# --------------------------------------------------------------------------------------------------

def _parse_version(text):
    from packaging.version import InvalidVersion, Version  # noqa: PLC0415 -- only needed for upgrades

    try:
        return Version(str(text).strip())
    except (InvalidVersion, TypeError):
        return None


def sort_versions(values) -> list[str]:
    """Distinct versions, lowest first (PEP 440 order; unparsable ones last, alphabetically)."""
    distinct = {v for v in values if v}
    parsed = sorted((v for v in distinct if _parse_version(v) is not None), key=_parse_version)
    return parsed + sorted(v for v in distinct if _parse_version(v) is None)


def fix_candidates(fix_version: str, mitigation: str, component: str) -> list[str]:
    """Versions that fix one finding: the scanner's fix_version, else the versions its remediation text names."""
    values = []
    if fix_version:
        values = [v.strip() for v in re.split(r"[,\s]+(?:or\s+)?", fix_version) if v.strip()]
    elif mitigation and component and component.lower() in mitigation.lower():
        match = MITIGATION_VERSION_RE.search(mitigation)
        if match:
            values = [v.strip() for v in re.split(r"\s*(?:,|\bor\b)\s*", match.group("versions")) if v.strip()]
    return [v for v in values if _parse_version(v) is not None]


def _chosen_fix(current, candidates):
    """The smallest fixing version on the current major line, else the smallest one above the current version."""
    parsed = sorted(v for v in (_parse_version(c) for c in candidates) if v is not None)
    if not parsed:
        return None
    cur = _parse_version(current) if current else None
    if cur is not None:
        same = [v for v in parsed if v.major == cur.major and v > cur]
        if same:
            return same[0]
        above = [v for v in parsed if v > cur]
        if above:
            return above[0]
    return parsed[0]


def upgrade_target(rows):
    """
    rows: [(current_version, [candidate fix versions])] for the action's open findings.

    Returns (target, alternatives, major_upgrade). The target is known only when every finding has a fix:
    the highest of the per-finding fixes, so one upgrade resolves them all.
    """
    chosen = list(starmap(_chosen_fix, rows))
    known = [c for c in chosen if c is not None]
    currents = [v for v in (_parse_version(cur) for cur, _cands in rows if cur) if v is not None]
    top_current = max(currents) if currents else None
    alternatives = [{
        "version": str(version),
        "resolves": sum(1 for c in known if c <= version),
        "same_major": bool(top_current is not None and version.major == top_current.major),
    } for version in sorted(set(known))]
    if not rows or len(known) != len(rows):
        return "", alternatives, False
    target = max(known)
    major = bool(top_current is not None and target.major > top_current.major)
    return str(target), alternatives, major
