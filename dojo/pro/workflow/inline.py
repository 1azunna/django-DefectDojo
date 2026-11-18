"""
Inline Editing on the OSS finding page: the fields Pro edits in place, and the version that refuses a stale save.

Pro's editable fields are Title and Tags in the page header and Severity, Assignees, Planned Remediation Date and
Description; OSS has no assignees, so the fork edits the other five. Status is never edited in place (Pro neither).
A save is validated and written by the OSS FindingSerializer and FindingViewSet.perform_update (see
api/views.FindingInlineEditView); this module only says what may be edited and whether the finding changed since the
page loaded.
"""
import hashlib
import json

from django.apps import apps

from dojo.models import SEVERITIES

EDITABLE_FIELDS = ("title", "tags", "severity", "planned_remediation_date", "description")
# The order Pro lists severities in.
SEVERITY_ORDER = tuple(s for s in ("Critical", "High", "Medium", "Low", "Info") if s in SEVERITIES)


def current_values(finding) -> dict:
    """The editable fields as the page shows them (dates as ISO strings, tags as sorted names)."""
    date = finding.planned_remediation_date
    return {
        "title": finding.title,
        "tags": sorted(tag.name for tag in finding.tags.all()),
        "severity": finding.severity,
        "planned_remediation_date": date.isoformat() if date else None,
        "description": finding.description or "",
    }


def version_token(finding) -> str:
    """
    A digest of what an inline save could overwrite: the finding's ``updated`` stamp and the editable values.

    ``updated`` moves on every save of the finding, whatever changed; the values also catch writes that bypass
    save() (queryset updates, tag and many-to-many changes).
    """
    stamp = finding.updated.isoformat() if finding.updated else ""
    payload = json.dumps([stamp, current_values(finding)], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def last_change(finding) -> dict:
    """Who last changed the finding and when, from OSS's pghistory audit trail (falls back to ``updated``)."""
    from dojo.models import Dojo_User  # noqa: PLC0415

    event = None
    try:
        event_model = apps.get_model("dojo", "FindingEvent")
    except LookupError:
        event_model = None
    if event_model is not None:
        event = (event_model.objects.filter(pgh_obj_id=finding.id).select_related("pgh_context")
                 .order_by("-pgh_id").only("pgh_created_at", "pgh_context__metadata").first())
    user_id = None
    if event is not None and event.pgh_context is not None:
        user_id = (event.pgh_context.metadata or {}).get("user")
    user = Dojo_User.objects.filter(id=user_id).only("username").first() if user_id else None
    when = event.pgh_created_at if event is not None else finding.updated
    return {"by": user.username if user else None, "at": when.isoformat() if when else None}
