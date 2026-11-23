"""
AI Governance Policies: matching, precedence and evaluation (P7 7.4; spec: ai-sensei.md "AI Governance Policies").

A component is one AI package of one asset (the AI Inventory's row), known by its normalized catalog name and the
versions its findings carry. Its Package URLs are ``pkg:generic/<name>`` and, per version,
``pkg:generic/<name>@<version>`` (``purl.component_purl``): the inventory has no ecosystem. Each version is decided on
its own, and the package takes its strictest version's decision.

Precedence among the enabled policies that cover the asset and match the version: the most specific scope (asset,
organization, global; Pro's rule), then the most specific match (exact Package URL, Package URL pattern, provider, AI
category), then the strictest decision (unauthorized, needs review, authorized), then the lowest id. No match: Needs
Review.
"""
import json
from dataclasses import dataclass
from datetime import timedelta

import crum
from django.contrib.postgres.aggregates import ArrayAgg
from django.core.files.base import ContentFile
from django.db.models import Q, Value
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.importers.services import import_scan, reimport_scan
from dojo.models import Dojo_User, Engagement, Finding, Product, Test
from dojo.pro.archived import live
from dojo.pro.attack_surface import ai
from dojo.pro.attack_surface.constants import (
    GOVERNANCE_ENGAGEMENT,
    GOVERNANCE_NEEDS_REVIEW_SEVERITY,
    GOVERNANCE_SCAN_TYPE,
    GOVERNANCE_SEVERITY_DEFAULT,
)
from dojo.pro.attack_surface.models import AIComponentVerdict, AIGovernancePolicy, AIGovernanceSettings
from dojo.pro.attack_surface.purl import component_purl
from dojo.pro.attack_surface.queries import with_ai_name
from dojo.pro.connectors.importers import ConnectorImporter, ConnectorReImporter

SCOPE_RANK = {"asset": 0, "organization": 1, "global": 2}
MATCH_RANK = {"purl": 0, "purl_glob": 1, "provider": 2, "category": 3}
DECISION_RANK = {ai.UNAUTHORIZED: 0, ai.NEEDS_REVIEW: 1, ai.AUTHORIZED: 2}


@dataclass(frozen=True)
class Decision:
    decision: str
    policy: object = None
    severity: str = ""
    versions: tuple = ()


def canonical(value):
    """A match value or a Package URL as policies compare them (``ai.normalize`` on the whole string)."""
    return ai.normalize(value)


def glob_match(pattern, text):
    """
    ``*`` matches any run (also empty) and ``?`` one character; every other character matches itself. Greedy
    two-pointer matching with backtracking to the last ``*`` only: no regular expression, O(len(pattern) *
    len(text)) at worst.
    """
    p = t = 0
    star = mark = -1
    while t < len(text):
        if p < len(pattern) and pattern[p] in {"?", text[t]} and pattern[p] != "*":
            p += 1
            t += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def matches(policy, name, version):
    """Whether ``policy`` matches version ``version`` ("" when the findings carry none) of package ``name``."""
    value = canonical(policy.match_value)
    if policy.match_type in {"provider", "category"}:
        entry = ai.CATALOG.get(name)
        return entry is not None and canonical(entry[0 if policy.match_type == "provider" else 1]) == value
    purls = [canonical(component_purl(name, ""))]
    if version:
        purls.append(canonical(component_purl(name, version)))
    if policy.match_type == "purl":
        return value in purls
    if policy.match_type == "purl_glob":
        return any(glob_match(value, purl) for purl in purls)
    return False


def covers(policy, product):
    """Whether the policy's scope includes the asset."""
    if policy.scope == "global":
        return True
    if policy.scope == "organization":
        return policy.organization_id is not None and policy.organization_id == product.prod_type_id
    if policy.scope == "asset":
        return policy.asset_id is not None and policy.asset_id == product.id
    return False


def precedence(policy):
    return (SCOPE_RANK[policy.scope], MATCH_RANK[policy.match_type], DECISION_RANK[policy.decision], policy.id)


def severity_of(decision, policy):
    if decision == ai.UNAUTHORIZED:
        return (policy.severity if policy is not None else "") or GOVERNANCE_SEVERITY_DEFAULT
    if decision == ai.NEEDS_REVIEW:
        return GOVERNANCE_NEEDS_REVIEW_SEVERITY
    return ""


def decide_version(policies, product, name, version):
    """The winning policy for one version, or None."""
    candidates = [policy for policy in policies
                  if policy.enabled and covers(policy, product) and matches(policy, name, version)]
    return min(candidates, key=precedence, default=None)


def decide(policies, product, name, versions):
    """The package's decision: its strictest version's, with that decision's policy, severity and versions."""
    per_version = {}
    for version in sorted(set(versions or [""])):
        winner = decide_version(policies, product, name, version)
        per_version[version] = (winner.decision if winner else ai.NEEDS_REVIEW, winner)
    decision = min((d for d, _winner in per_version.values()), key=DECISION_RANK.__getitem__)
    covered = tuple(version for version, (d, _winner) in per_version.items() if d == decision)
    winners = [winner for d, winner in per_version.values() if d == decision and winner is not None]
    policy = min(winners, key=precedence, default=None)
    return Decision(decision, policy, severity_of(decision, policy), covered)


# --------------------------------------------------------------------------------------------------
# Evaluation: verdicts, and findings through the OSS importer path
# --------------------------------------------------------------------------------------------------

def policies_for(product):
    """The enabled policies whose scope covers ``product``, in one query."""
    return list(AIGovernancePolicy.objects.filter(enabled=True).filter(
        Q(scope="global") | Q(scope="organization", organization_id=product.prod_type_id)
        | Q(scope="asset", asset_id=product.id)))


def components_of(product_id):
    """{normalized name: [versions]} of the asset's AI packages: the AI Inventory's rows for it, in one query."""
    rows = (with_ai_name(live(Finding.objects.filter(test__engagement__product_id=product_id)))
            .values("ai_name").annotate(versions=ArrayAgg("component_version", distinct=True, default=Value([]))))
    return {row["ai_name"]: sorted(version for version in row["versions"] if version) for row in rows}


def evaluate(product, policies, components):
    """{name: Decision} for every component of the asset."""
    return {name: decide(policies, product, name, versions) for name, versions in components.items()}


def save_verdicts(product, decisions, now):
    """Bring the asset's verdict rows in line with ``decisions``; a row that already says the same is left alone."""
    existing = {row.name: row for row in AIComponentVerdict.objects.filter(product=product)}
    create, update = [], []
    for name, result in decisions.items():
        values = {"decision": result.decision, "policy_id": result.policy.id if result.policy else None,
                  "policy_name": result.policy.name if result.policy else "", "severity": result.severity,
                  "versions": ", ".join(version for version in result.versions if version)[:2000]}
        row = existing.pop(name, None)
        if row is None:
            create.append(AIComponentVerdict(product=product, name=name, evaluated_at=now, **values))
        elif any(getattr(row, field) != value for field, value in values.items()):
            for field, value in values.items():
                setattr(row, field, value)
            row.evaluated_at = now
            update.append(row)
    AIComponentVerdict.objects.bulk_create(create)
    AIComponentVerdict.objects.bulk_update(update, ["decision", "policy_id", "policy_name", "severity", "versions",
                                                    "evaluated_at"])
    if existing:
        AIComponentVerdict.objects.filter(id__in=[row.id for row in existing.values()]).delete()


def report_rows(decisions, *, needs_review_findings):
    """The governance report: one row per unauthorized package (and per needs review one when the setting is on)."""
    rows = []
    for name, result in sorted(decisions.items()):
        if result.decision == ai.UNAUTHORIZED:
            title = _("Unauthorized AI Package: %(name)s") % {"name": name}
            reason = _('The AI Governance Policy "%(policy)s" does not authorize it.') % {"policy": result.policy.name}
        elif result.decision == ai.NEEDS_REVIEW and needs_review_findings:
            title = _("AI Package Needs Review: %(name)s") % {"name": name}
            reason = _("No enabled AI Governance Policy decides it.") if result.policy is None else (
                _('The AI Governance Policy "%(policy)s" marks it as needing review.') % {"policy": result.policy.name})
        else:
            continue
        provider, category = ai.CATALOG.get(name, ("", ""))
        versions = ", ".join(version for version in result.versions if version) or _("not reported")
        lines = [_("The AI package %(name)s was found in this asset. %(reason)s") % {"name": name, "reason": reason}]
        if result.policy is not None and result.policy.justification:
            lines.append(_("Justification: %(text)s") % {"text": result.policy.justification})
        lines.extend((_("Versions: %(versions)s") % {"versions": versions},
                      _("Provider: %(provider)s. Category: %(category)s. Package URL: %(purl)s")
                      % {"provider": provider, "category": ai.CATEGORY_LABELS.get(category, category),
                         "purl": component_purl(name, "")}))
        rows.append({"title": str(title)[:511], "severity": result.severity, "description": "\n\n".join(map(str, lines)),
                     "mitigation": str(_("Remove the package from the asset, or authorize it with an AI Governance "
                                         "Policy.")),
                     "unique_id_from_tool": f"ai-governance:{name}"})
    return rows


class GovernanceParser:

    """Reads the governance report this module writes (a JSON list of finding fields) into unsaved findings."""

    def get_scan_types(self):
        return [GOVERNANCE_SCAN_TYPE]

    def get_label_for_scan_types(self, scan_type):
        return GOVERNANCE_SCAN_TYPE

    def get_description_for_scan_types(self, scan_type):
        return str(_("AI packages the AI Governance Policies do not authorize."))

    def get_findings(self, scan_file, test):
        content = scan_file.read()
        rows = json.loads(content.decode("utf-8") if isinstance(content, bytes) else content)
        return [Finding(test=test, title=row["title"], severity=row["severity"], description=row["description"],
                        mitigation=row["mitigation"], unique_id_from_tool=row["unique_id_from_tool"],
                        static_finding=True, dynamic_finding=False) for row in rows]


def governance_engagement(product, user, *, create):
    """The asset's AI Governance engagement, found by asset and name (the newest), created on first need."""
    engagement = (Engagement.objects.filter(product=product, name=GOVERNANCE_ENGAGEMENT).order_by("-id").first())
    if engagement is not None or not create:
        return engagement
    today = timezone.now().date()
    return Engagement.objects.create(
        name=GOVERNANCE_ENGAGEMENT, product=product, engagement_type="CI/CD", status="In Progress", active=True,
        lead=user, target_start=today, target_end=today + timedelta(days=365),
        description=str(_("Findings raised by the AI Governance Policies for AI packages they do not authorize.")))


def sync_findings(product, rows, user):
    """Import (first time) or reimport (with close-old) the asset's governance report; None when nothing to do."""
    engagement = governance_engagement(product, user, create=bool(rows))
    test = None if engagement is None else (
        Test.objects.filter(engagement=engagement, test_type__name=GOVERNANCE_SCAN_TYPE).order_by("id").first())
    if test is None and not rows:
        return None
    report = ContentFile(json.dumps(rows).encode("utf-8"), name="ai-governance.json")
    options = {"user": user, "scan_file": report, "scan_type": GOVERNANCE_SCAN_TYPE, "parser": GovernanceParser(),
               "minimum_severity": "Info", "environment": "Development", "auto_create_context": True}
    with crum.impersonate(user):
        if test is not None:
            return reimport_scan(test=test, close_old_findings=True, reimporter_class=ConnectorReImporter, **options)
        return import_scan(engagement=engagement, test_title=GOVERNANCE_SCAN_TYPE, active=True, verified=False,
                           importer_class=ConnectorImporter, **options)


def evaluate_asset(product, user):
    """Decide the asset's AI packages, store the verdicts and raise or close its governance findings."""
    decisions = evaluate(product, policies_for(product), components_of(product.id))
    save_verdicts(product, decisions, timezone.now())
    rows = report_rows(decisions, needs_review_findings=AIGovernanceSettings.load().needs_review_findings)
    return sync_findings(product, rows, user)


def assets_to_evaluate(product_ids=None):
    """Ids of the assets to evaluate: the given ones, or every live asset with an AI package, a verdict or a test."""
    products = live(Product.objects.all())
    if product_ids is not None:
        return list(products.filter(id__in=product_ids).order_by("id").values_list("id", flat=True))
    with_components = with_ai_name(live(Finding.objects.all())).values("test__engagement__product_id")
    return list(products.filter(Q(id__in=with_components)
                                | Q(id__in=AIComponentVerdict.objects.values("product_id"))
                                | Q(id__in=Test.objects.filter(test_type__name=GOVERNANCE_SCAN_TYPE)
                                    .values("engagement__product_id")))
                .order_by("id").values_list("id", flat=True))


def assets_covered_by(policy):
    """Ids of the assets a policy's scope covers (None: every asset)."""
    if policy.scope == "organization" and policy.organization_id:
        return list(Product.objects.filter(prod_type_id=policy.organization_id).values_list("id", flat=True))
    if policy.scope == "asset" and policy.asset_id:
        return [policy.asset_id]
    return None


def run_user(user_id):
    """The user the findings are attributed to: ``user_id``, else the active superuser with the lowest id."""
    users = Dojo_User.objects.filter(is_active=True)
    if user_id is not None:
        found = users.filter(id=user_id).first()
        if found is not None:
            return found
    return users.filter(is_superuser=True).order_by("id").first()
