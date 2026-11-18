"""
Keyboard Triage: the queue behind /finding/triage, built from an OSS findings list.

The queue is the list the user came from: its view (Open, Verified, Closed, ...), its asset or engagement scope, and
its filters and sort order, rebuilt here with the OSS list's own BaseListFindings so the two cannot drift apart. Triage
reads only; a note is added through the OSS /api/v2/findings/{id}/notes/ action, nothing else changes a finding.
"""
from dataclasses import dataclass
from urllib.parse import urlsplit

from crum import impersonate
from django.db.models import Q
from django.http import QueryDict
from django.urls import Resolver404, resolve, reverse

from dojo.authorization.authorization import user_has_permission
from dojo.finding.queries import get_authorized_findings
from dojo.finding.ui import views as finding_views
from dojo.models import Note_Type
from dojo.notes.helper import visible_notes
from dojo.pro.archived import live
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout

# Queue rows read per request; the page asks for the next page as the user nears the end of the loaded rows.
PAGE_SIZE = 50
# The furthest offset a queue page may start at. Deeper offsets cost the database more than any user walks.
MAX_OFFSET = 100_000
# The list's own paging parameters are not filters.
PAGING_PARAMS = ("page", "page_size")

# The OSS list views Triage can walk, with the filter name each one sets before it lists.
LIST_FILTERS = {
    finding_views.ListFindings: "All",
    finding_views.ListOpenFindings: "Open",
    finding_views.ListVerifiedFindings: "Verified",
    finding_views.ListOutOfScopeFindings: "Out of Scope",
    finding_views.ListFalsePositiveFindings: "False Positive",
    finding_views.ListInactiveFindings: "Inactive",
    finding_views.ListAcceptedFindings: "Accepted",
    finding_views.ListClosedFindings: "Closed",
}


class QueueUnavailableError(Exception):

    """The queue's rows took longer than the statement timeout to read."""


@dataclass(frozen=True)
class TriageList:
    filter_name: str
    product_id: int | None
    engagement_id: int | None
    test_id: int | None
    query: QueryDict
    back_url: str


def default_source() -> str:
    return reverse("open_findings")


def resolve_list(source) -> TriageList | None:
    """
    The findings list ``source`` (a path with its query string) names, or None when it is not one.

    Only a site path that resolves to one of the OSS findings list views is accepted, so Back to Findings and Esc can
    never leave the site.
    """
    if not source or not isinstance(source, str):
        return None
    parts = urlsplit(source)
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        return None
    try:
        match = resolve(parts.path)
    except Resolver404:
        return None
    filter_name = LIST_FILTERS.get(getattr(match.func, "view_class", None))
    if filter_name is None:
        return None
    query = QueryDict(parts.query, mutable=True)
    for name in PAGING_PARAMS:
        query.pop(name, None)
    ids = {key: int(match.kwargs[key]) if match.kwargs.get(key) else None
           for key in ("product_id", "engagement_id", "test_id")}
    return TriageList(filter_name=filter_name, query=query,
                      back_url=parts.path + (f"?{parts.query}" if parts.query else ""), **ids)


class _ListRequest:

    """The two attributes of a request that BaseListFindings.filter_findings_by_form reads."""

    def __init__(self, user, query):
        self.user = user
        self.GET = query


def queue_queryset(user, triage_list: TriageList):
    """
    The list's findings that no archive hides, filtered and ordered as the list shows them, with the id as the final
    tie-breaker.
    """
    lister = finding_views.BaseListFindings(
        filter_name=triage_list.filter_name, product_id=triage_list.product_id,
        engagement_id=triage_list.engagement_id, test_id=triage_list.test_id)
    # get_filtered_findings reads the current user (get_authorized_findings("view")); pin it to this user.
    with impersonate(user):
        findings = lister.get_filtered_findings()
        filtered = lister.filter_findings_by_form(_ListRequest(user, triage_list.query), findings).qs
    # Archived findings are left out (P3 3.7): the detail pane refuses them, so the queue and its count never hold them.
    return live(filtered).order_by(*filtered.query.order_by, "id")


def queue_page(user, triage_list: TriageList, offset: int) -> dict:
    """
    One page of the queue: at most PAGE_SIZE rows from ``offset``, and the queue's length.

    Two queries, whatever the queue's length. The length is None when counting ran past the statement timeout; the rows
    raise QueueUnavailableError instead.
    """
    offset = min(max(offset, 0), MAX_OFFSET)
    findings = queue_queryset(user, triage_list)
    try:
        with statement_timeout():
            rows = list(findings.values("id", "title", "severity", "test__engagement__product__name")
                        [offset:offset + PAGE_SIZE + 1])
    except ReadTimeoutError:
        raise QueueUnavailableError from None
    try:
        with statement_timeout():
            total = findings.count()
    except ReadTimeoutError:
        total = None
    return {
        "offset": offset,
        "total": total,
        "has_more": len(rows) > PAGE_SIZE,
        "rows": [{"id": row["id"], "title": row["title"], "severity": row["severity"],
                  "asset": row["test__engagement__product__name"]} for row in rows[:PAGE_SIZE]],
    }


def _link(name, obj):
    return {"name": str(obj), "url": reverse(name, args=(obj.id,))}


def note_types_for(finding, user):
    """The active note types a new note on ``finding`` may use (OSS rules), or None when note types are off."""
    if not Note_Type.objects.filter(is_active=True).exists():
        return None
    notes = visible_notes(finding.notes.all(), user)
    return [{"id": note_type.id, "name": note_type.name}
            for note_type in finding_views.find_available_notetypes(notes)]


def finding_detail(user, finding_id):
    """The Triage detail of a finding the user may view, or None (missing and hidden findings alike)."""
    finding = (live(get_authorized_findings("view", user=user))
               .select_related("test__engagement__product__prod_type", "test__test_type")
               .filter(Q(pk=finding_id)).first())
    if finding is None:
        return None
    engagement = finding.test.engagement
    product = engagement.product
    can_add_note = user_has_permission(user, finding, "add")
    return {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status(),
        "organization": _link("view_product_type", product.prod_type),
        "asset": _link("view_product", product),
        "engagement": _link("view_engagement", engagement),
        "test": _link("view_test", finding.test),
        "description": finding.description or "",
        "mitigation": finding.mitigation or "",
        "url": reverse("view_finding", args=(finding.id,)),
        "can_add_note": can_add_note,
        # The OSS API's note action: its permission check, note history, last-reviewed stamp, @mentions and JIRA comment.
        "notes_url": reverse("finding-notes", args=(finding.id,)),
        "note_types": note_types_for(finding, user) if can_add_note else None,
    }
