"""
What a tabular or detail block can show: the models, their fields, orderings, variable lookups and filters.

Every field is whitelisted here. A block's stored configuration only references these keys, so nothing a
user types reaches the ORM as a lookup path. Querysets always start from the requesting user's authorized
objects (``base_queryset``); counts are correlated subqueries, so a row costs no extra query.
"""
from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from django.db.models import Count, IntegerField, OuterRef, Q, Subquery, Value
from django.db.models.functions import Coalesce
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.archived import live
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.reporting.constants import SEVERITIES, Variable

if TYPE_CHECKING:
    from collections.abc import Callable

# Field kinds drive formatting, filter operators and value validation.
TEXT, LONGTEXT, INT, FLOAT, BOOL, DATE, DATETIME, SEVERITY, RISK = (
    "text", "longtext", "int", "float", "bool", "date", "datetime", "severity", "risk")

OPERATORS = {
    "eq": _("equals"),
    "ne": _("does not equal"),
    "contains": _("contains"),
    "in": _("is one of (comma separated)"),
    "gt": _("greater than / after"),
    "gte": _("greater than or equal / on or after"),
    "lt": _("less than / before"),
    "lte": _("less than or equal / on or before"),
    "within_days": _("within the last N days"),
    "is_true": _("is true"),
    "is_false": _("is false"),
    "empty": _("is empty"),
    "not_empty": _("is not empty"),
}
NO_VALUE_OPERATORS = ("is_true", "is_false", "empty", "not_empty")
OPERATORS_BY_KIND = {
    TEXT: ("eq", "ne", "contains", "in", "empty", "not_empty"),
    LONGTEXT: ("contains", "empty", "not_empty"),
    SEVERITY: ("eq", "ne", "in"),
    RISK: ("eq", "ne", "in", "empty", "not_empty"),
    INT: ("eq", "ne", "gt", "gte", "lt", "lte", "in", "empty", "not_empty"),
    FLOAT: ("eq", "ne", "gt", "gte", "lt", "lte", "empty", "not_empty"),
    BOOL: ("is_true", "is_false"),
    DATE: ("eq", "gt", "gte", "lt", "lte", "within_days", "empty", "not_empty"),
    DATETIME: ("gt", "gte", "lt", "lte", "within_days", "empty", "not_empty"),
}
RISK_VALUES = tuple(RiskBand.values)


@dataclass(frozen=True)
class FieldSpec:
    key: str
    label: str
    kind: str = TEXT
    path: str | None = None            # ORM path read with .values(); defaults to key
    annotation: Callable | None = None  # (user) -> expression, annotated under ``key``
    compute: Callable | None = None     # (row: dict, today) -> value, from ``requires`` paths
    requires: tuple = ()
    order_path: str | None = None       # ORM ordering used for this field; None = not orderable
    filterable: bool = True
    detail_only: bool = False

    @property
    def value_path(self):
        if self.annotation is not None:
            return self.key
        return self.path or self.key

    @property
    def orderable(self):
        return self.order_path is not None


@dataclass(frozen=True)
class ModelSpec:
    key: str
    label: str
    plural: str
    title_field: str
    fields: tuple[FieldSpec, ...]
    variable_paths: dict = field(default_factory=dict)
    default_order: str = "id"

    def get(self, key):
        return self._by_key().get(key)

    def _by_key(self):
        return {f.key: f for f in self.fields}

    def field_choices(self, *, detail=False):
        return [(f.key, f.label) for f in self.fields if detail or not f.detail_only]

    def ordering_choices(self):
        return [(f.key, f.label) for f in self.fields if f.orderable]

    def filter_choices(self):
        return [(f.key, f.label) for f in self.fields if f.filterable]


def _f(key, label, kind=TEXT, *, path=None, orderable=True, filterable=True, detail_only=False, order_path=None):
    target = path or key
    return FieldSpec(key=key, label=label, kind=kind, path=path,
                     order_path=(order_path or target) if orderable else None,
                     filterable=filterable, detail_only=detail_only)


def _authorized_product_ids(user):
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return live(get_authorized_products(Permissions.Product_View, user)).order_by().values("id")


def _count(key, label, model_path, outer, extra=None):
    """
    A correlated COUNT of findings per row: ``model_path`` is the Finding lookup that equals the row's pk.

    Counted findings are limited to assets the user may view, so an organization row never counts findings of
    assets the user cannot see.
    """
    def expression(user):
        from dojo.models import Finding  # noqa: PLC0415 -- lazy import, avoids circular dependency
        qs = live(Finding.objects.all()).filter(**{model_path: OuterRef(outer)},
                                    test__engagement__product_id__in=_authorized_product_ids(user))
        if extra is not None:
            qs = qs.filter(extra)
        sub = qs.order_by().values(model_path).annotate(c=Count("id")).values("c")
        return Coalesce(Subquery(sub, output_field=IntegerField()), Value(0))
    return FieldSpec(key=key, label=label, kind=INT, annotation=expression, order_path=key)


def _child_count(key, label, model_label, fk, product_path):
    """A correlated COUNT of child rows (assets of an organization, engagements of an asset) the user may view."""
    def expression(user):
        from django.apps import apps  # noqa: PLC0415 -- lazy import, avoids circular dependency
        model = apps.get_model("dojo", model_label)
        qs = model.objects.filter(**{fk: OuterRef("pk"), product_path + "__in": _authorized_product_ids(user)})
        sub = qs.order_by().values(fk).annotate(c=Count("id")).values("c")
        return Coalesce(Subquery(sub, output_field=IntegerField()), Value(0))
    return FieldSpec(key=key, label=label, kind=INT, annotation=expression, order_path=key)


ACTIVE = Q(active=True)
VERIFIED = Q(active=True, verified=True)
MITIGATED = Q(is_mitigated=True)
RISK_ACCEPTED = Q(risk_accepted=True)
DUPLICATE = Q(duplicate=True)


def _age_days(row, today):
    found = row.get("date")
    return (today - found).days if found else None


def _sla_days_remaining(row, today):
    expires = row.get("sla_expiration_date")
    if not expires or row.get("is_mitigated") or not row.get("active"):
        return None
    return (expires - today).days


def _days_to_target_end(row, today):
    end = row.get("target_end")
    return (end - today).days if end else None


FINDING = ModelSpec(
    key="finding", label=_("Finding"), plural=_("Findings"), title_field="title", default_order="numerical_severity",
    variable_paths={
        Variable.ORGANIZATION: "test__engagement__product__prod_type_id",
        Variable.ASSET: "test__engagement__product_id",
        Variable.ENGAGEMENT: "test__engagement_id",
        Variable.TEST: "test_id",
    },
    fields=(
        _f("id", _("ID"), INT),
        _f("title", _("Title")),
        _f("severity", _("Severity"), SEVERITY, order_path="numerical_severity"),
        _f("numerical_severity", _("Numerical Severity")),
        _f("date", _("Date"), DATE),
        _f("sla_expiration_date", _("SLA Expiration Date"), DATE),
        _f("publish_date", _("Publish Date"), DATE),
        _f("active", _("Active"), BOOL),
        _f("verified", _("Verified"), BOOL),
        _f("false_p", _("False Positive"), BOOL),
        _f("duplicate", _("Duplicate"), BOOL),
        _f("out_of_scope", _("Out of Scope"), BOOL),
        _f("risk_accepted", _("Risk Accepted"), BOOL),
        _f("under_review", _("Under Review"), BOOL),
        _f("is_mitigated", _("Is Mitigated"), BOOL),
        _f("mitigated", _("Mitigated"), DATETIME),
        _f("fix_available", _("Fix Available"), BOOL),
        _f("fix_version", _("Fix Version")),
        _f("cwe", _("CWE"), INT),
        _f("cve", _("Vulnerability ID")),
        _f("cvssv3_score", _("CVSS v3 Score"), FLOAT),
        _f("cvssv4_score", _("CVSS v4 Score"), FLOAT),
        _f("epss_score", _("EPSS Score"), FLOAT),
        _f("epss_percentile", _("EPSS Percentile"), FLOAT),
        _f("known_exploited", _("Known Exploited"), BOOL),
        _f("ransomware_used", _("Ransomware Used"), BOOL),
        _f("kev_date", _("KEV Date Added"), DATE),
        _f("unique_id_from_tool", _("Unique ID from Tool")),
        _f("vuln_id_from_tool", _("Vulnerability ID from Tool")),
        _f("component_name", _("Component Name")),
        _f("component_version", _("Component Version")),
        _f("file_path", _("File Path")),
        _f("line", _("Line"), INT),
        _f("service", _("Service")),
        _f("static_finding", _("Static Finding"), BOOL),
        _f("dynamic_finding", _("Dynamic Finding"), BOOL),
        _f("planned_remediation_date", _("Planned Remediation Date"), DATE),
        _f("planned_remediation_version", _("Planned Remediation Version")),
        _f("effort_for_fixing", _("Effort for Fixing")),
        _f("reporter__username", _("Reporter")),
        _f("test__title", _("Test Title")),
        _f("test__version", _("Test Version")),
        _f("test__test_type__name", _("Test Type")),
        _f("test__engagement__name", _("Engagement Name")),
        _f("test__engagement__version", _("Engagement Version")),
        _f("test__engagement__product__name", _("Asset Name")),
        _f("test__engagement__product__prod_type__name", _("Organization Name")),
        _f("last_status_update", _("Last Status Update"), DATETIME),
        _f("last_reviewed", _("Last Reviewed"), DATETIME),
        _f("created", _("Created"), DATETIME),
        _f("updated", _("Updated"), DATETIME),
        FieldSpec("age_days", _("Age (Days)"), INT, compute=_age_days, requires=("date",), order_path="-date",
                  filterable=False),
        FieldSpec("sla_days_remaining", _("SLA Days Remaining"), INT, compute=_sla_days_remaining,
                  requires=("sla_expiration_date", "is_mitigated", "active"), order_path="sla_expiration_date",
                  filterable=False),
        _f("priority", _("Priority"), FLOAT, path="pro_priority__priority"),
        _f("risk", _("Risk"), RISK, path="pro_priority__risk", order_path="pro_priority__risk_score"),
        _f("risk_score", _("Risk Score"), INT, path="pro_priority__risk_score"),
        _f("description", _("Description"), LONGTEXT, orderable=False, detail_only=True),
        _f("mitigation", _("Mitigation"), LONGTEXT, orderable=False, detail_only=True),
        _f("impact", _("Impact"), LONGTEXT, orderable=False, detail_only=True),
        _f("steps_to_reproduce", _("Steps to Reproduce"), LONGTEXT, orderable=False, detail_only=True),
        _f("references", _("References"), LONGTEXT, orderable=False, detail_only=True),
        _f("severity_justification", _("Severity Justification"), LONGTEXT, orderable=False, detail_only=True),
    ),
)

TEST = ModelSpec(
    key="test", label=_("Test"), plural=_("Tests"), title_field="title",
    variable_paths={
        Variable.ORGANIZATION: "engagement__product__prod_type_id",
        Variable.ASSET: "engagement__product_id",
        Variable.ENGAGEMENT: "engagement_id",
        Variable.TEST: "id",
    },
    fields=(
        _f("id", _("ID"), INT),
        _f("title", _("Title")),
        _f("test_type__name", _("Test Type")),
        _f("version", _("Version")),
        _f("target_start", _("Target Start"), DATETIME),
        _f("target_end", _("Target End"), DATETIME),
        _f("percent_complete", _("Percent Complete"), INT),
        _f("branch_tag", _("Branch/Tag")),
        _f("build_id", _("Build ID")),
        _f("commit_hash", _("Commit Hash")),
        _f("lead__username", _("Lead")),
        _f("engagement__name", _("Engagement Name")),
        _f("engagement__product__name", _("Asset Name")),
        _f("engagement__product__prod_type__name", _("Organization Name")),
        _f("created", _("Created"), DATETIME),
        _f("updated", _("Updated"), DATETIME),
        _count("total_findings_count", _("Total Findings"), "test_id", "pk"),
        _count("active_findings_count", _("Active Findings"), "test_id", "pk", ACTIVE),
        _count("verified_findings_count", _("Verified Findings"), "test_id", "pk", VERIFIED),
        _count("mitigated_findings_count", _("Mitigated Findings"), "test_id", "pk", MITIGATED),
        _count("duplicate_findings_count", _("Duplicate Findings"), "test_id", "pk", DUPLICATE),
        _f("scan_type", _("Scan Type"), LONGTEXT, orderable=False, detail_only=True),
        _f("description", _("Description"), LONGTEXT, orderable=False, detail_only=True),
    ),
)

ENGAGEMENT = ModelSpec(
    key="engagement", label=_("Engagement"), plural=_("Engagements"), title_field="name",
    variable_paths={
        Variable.ORGANIZATION: "product__prod_type_id",
        Variable.ASSET: "product_id",
        Variable.ENGAGEMENT: "id",
    },
    fields=(
        _f("id", _("ID"), INT),
        _f("name", _("Name")),
        _f("status", _("Status")),
        _f("engagement_type", _("Engagement Type")),
        _f("active", _("Active"), BOOL),
        _f("version", _("Version")),
        _f("target_start", _("Target Start"), DATE),
        _f("target_end", _("Target End"), DATE),
        _f("first_contacted", _("First Contacted"), DATE),
        _f("branch_tag", _("Branch/Tag")),
        _f("build_id", _("Build ID")),
        _f("commit_hash", _("Commit Hash")),
        _f("lead__username", _("Lead")),
        _f("product__name", _("Asset Name")),
        _f("product__prod_type__name", _("Organization Name")),
        _f("created", _("Created"), DATETIME),
        _f("updated", _("Updated"), DATETIME),
        FieldSpec("days_to_target_end", _("Days to Target End"), INT, compute=_days_to_target_end,
                  requires=("target_end",), order_path="target_end", filterable=False),
        _count("active_findings", _("Active Findings"), "test__engagement_id", "pk", ACTIVE),
        _count("verified_findings", _("Verified Findings"), "test__engagement_id", "pk", VERIFIED),
        _count("mitigated_findings", _("Mitigated Findings"), "test__engagement_id", "pk", MITIGATED),
        _count("risk_accepted_findings", _("Risk Accepted Findings"), "test__engagement_id", "pk", RISK_ACCEPTED),
        _count("duplicate_findings", _("Duplicate Findings"), "test__engagement_id", "pk", DUPLICATE),
        _f("description", _("Description"), LONGTEXT, orderable=False, detail_only=True),
        _f("source_code_management_uri", _("Source Code Management URI"), LONGTEXT, orderable=False,
           detail_only=True),
    ),
)

ASSET = ModelSpec(
    key="asset", label=_("Asset"), plural=_("Assets"), title_field="name", default_order="name",
    variable_paths={Variable.ORGANIZATION: "prod_type_id", Variable.ASSET: "id"},
    fields=(
        _f("id", _("ID"), INT),
        _f("name", _("Name")),
        _f("prod_type__name", _("Organization Name")),
        _f("business_criticality", _("Business Criticality")),
        _f("platform__name", _("Platform")),
        _f("lifecycle__name", _("Lifecycle")),
        _f("origin__name", _("Origin")),
        _f("revenue", _("Revenue"), FLOAT),
        _f("user_records", _("User Records"), INT),
        _f("external_audience", _("External Audience"), BOOL),
        _f("internet_accessible", _("Internet Accessible"), BOOL),
        _f("prod_numeric_grade", _("Numeric Grade"), INT),
        _f("product_manager__username", _("Asset Manager")),
        _f("technical_contact__username", _("Technical Contact")),
        _f("team_manager__username", _("Team Manager")),
        _f("created", _("Created"), DATETIME),
        _f("updated", _("Updated"), DATETIME),
        _count("findings_count", _("Findings"), "test__engagement__product_id", "pk"),
        _count("active_findings_count", _("Active Findings"), "test__engagement__product_id", "pk", ACTIVE),
        _child_count("engagements_count", _("Engagements"), "Engagement", "product_id", "product_id"),
        _f("description", _("Description"), LONGTEXT, orderable=False, detail_only=True),
    ),
)

ORGANIZATION = ModelSpec(
    key="organization", label=_("Organization"), plural=_("Organizations"), title_field="name", default_order="name",
    variable_paths={Variable.ORGANIZATION: "id"},
    fields=(
        _f("id", _("ID"), INT),
        _f("name", _("Name")),
        _f("critical_product", _("Critical Asset"), BOOL),
        _f("key_product", _("Key Asset"), BOOL),
        _f("created", _("Created"), DATETIME),
        _f("updated", _("Updated"), DATETIME),
        _child_count("product_count", _("Assets"), "Product", "prod_type_id", "id"),
        _count("active_findings_count", _("Active Findings"), "test__engagement__product__prod_type_id", "pk",
               ACTIVE),
        _count("verified_findings_count", _("Verified Findings"), "test__engagement__product__prod_type_id", "pk",
               VERIFIED),
        _f("description", _("Description"), LONGTEXT, orderable=False, detail_only=True),
    ),
)

MODELS = {spec.key: spec for spec in (ORGANIZATION, ASSET, ENGAGEMENT, TEST, FINDING)}
MODEL_CHOICES = [(spec.key, spec.label) for spec in MODELS.values()]


def base_queryset(model_key, user):
    """The requesting user's authorized rows of ``model_key`` (never all rows)."""
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if model_key == "finding":
        from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return live(get_authorized_findings(Permissions.Finding_View, user=user))
    if model_key == "test":
        from dojo.test.queries import get_authorized_tests  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return live(get_authorized_tests(Permissions.Test_View))
    if model_key == "engagement":
        from dojo.engagement.queries import get_authorized_engagements  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return live(get_authorized_engagements(Permissions.Engagement_View))
    if model_key == "asset":
        from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return live(get_authorized_products(Permissions.Product_View, user))
    if model_key == "organization":
        from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return live(get_authorized_product_types(Permissions.Product_Type_View))
    msg = f"Unknown model {model_key!r}"
    raise ValueError(msg)


# ---- filters -------------------------------------------------------------------------------------------------

def _split(value):
    return [part.strip() for part in str(value).split(",") if part.strip()]


def coerce_value(spec: FieldSpec, operator, raw):
    """Validate and convert a filter value for ``spec``; raises ValueError with a readable message."""
    if operator in NO_VALUE_OPERATORS:
        return None
    raw = "" if raw is None else str(raw).strip()
    if not raw:
        msg = _("A value is required for this operator.")
        raise ValueError(msg)
    if operator == "within_days":
        days = int(raw)
        if not 0 < days <= 36500:
            msg = _("Enter a number of days between 1 and 36500.")
            raise ValueError(msg)
        return days
    if operator == "in":
        return [coerce_value(spec, "eq", part) for part in _split(raw)][:200]
    kind = spec.kind
    if kind == SEVERITY:
        match = next((s for s in SEVERITIES if s.lower() == raw.lower()), None)
        if match is None:
            msg = _("Severity must be one of %(values)s.") % {"values": ", ".join(SEVERITIES)}
            raise ValueError(msg)
        return match
    if kind == RISK:
        match = next((r for r in RISK_VALUES if r.lower() == raw.lower()), None)
        if match is None:
            msg = _("Risk must be one of %(values)s.") % {"values": ", ".join(RISK_VALUES)}
            raise ValueError(msg)
        return match
    if kind == INT:
        return int(raw)
    if kind == FLOAT:
        return float(raw)
    if kind in {DATE, DATETIME}:
        return datetime.date.fromisoformat(raw).isoformat()
    return raw[:500]


def filter_q(spec: FieldSpec, operator, value, today=None):
    """Turn one validated filter entry into a Q object."""
    path = spec.value_path
    date_path = path + "__date" if spec.kind == DATETIME else path
    if operator == "is_true":
        return Q(**{path: True})
    if operator == "is_false":
        return Q(**{path: False})
    if operator == "empty":
        q = Q(**{path + "__isnull": True})
        if spec.kind in {TEXT, LONGTEXT}:
            q |= Q(**{path: ""})
        return q
    if operator == "not_empty":
        q = Q(**{path + "__isnull": False})
        if spec.kind in {TEXT, LONGTEXT}:
            q &= ~Q(**{path: ""})
        return q
    if operator == "within_days":
        today = today or timezone.localdate()
        return Q(**{date_path + "__gte": today - datetime.timedelta(days=int(value))})
    if spec.kind in {DATE, DATETIME}:
        value = datetime.date.fromisoformat(value)
        path = date_path
    if operator == "eq":
        return Q(**{path + "__iexact" if spec.kind == TEXT else path: value})
    if operator == "ne":
        return ~Q(**{path + "__iexact" if spec.kind == TEXT else path: value})
    if operator == "contains":
        return Q(**{path + "__icontains": value})
    if operator == "in":
        return Q(**{path + "__in": value})
    if operator in {"gt", "gte", "lt", "lte"}:
        return Q(**{f"{path}__{operator}": value})
    msg = f"Unknown operator {operator!r}"
    raise ValueError(msg)


def options_payload():
    """Field, ordering and filter options per model, for the block form's script (json_script)."""
    payload = {}
    for key, spec in MODELS.items():
        payload[key] = {
            "label": str(spec.label),
            "fields": [{"key": f.key, "label": str(f.label), "detail_only": f.detail_only} for f in spec.fields],
            "ordering": [{"key": f.key, "label": str(f.label)} for f in spec.fields if f.orderable],
            "filters": [{"key": f.key, "label": str(f.label), "kind": f.kind,
                         "operators": list(OPERATORS_BY_KIND[f.kind])} for f in spec.fields if f.filterable],
            "variables": [v for v in Variable.values if v in spec.variable_paths],
        }
    return payload
