"""
Ticket Routing via Jira (connectors-import.md "Ticket Routing", P9 9.5; owner decision 2026-12-02): a read-mostly
overview over the OSS ``JIRA_Project`` rows. Pro calls a Jira project key on an instance an Issue Tracker Mapping and
each asset or engagement that pushes to it an Issue Tracker Assignment; here both are only read from OSS.

- ``mapping_rows`` is one row per Jira instance and project key, counting the assignments the viewer may see.
- ``decorate`` adds to one page of those rows the first ``TARGETS_SHOWN`` assets or engagements, the instance and the
  viewer's push error count (``jira_errors.counts_by_project``), in a fixed number of queries.
- ``assignments`` lists one mapping's assignments with their stored settings and, where the viewer may edit the asset
  or engagement, a link to the OSS page that edits its Jira settings.
- ``two_way_sync`` reads the OSS Jira webhook setting (System Settings): OSS ``jira_web_hook`` stays the only receiver.

Scope: the assignments whose live asset (``Product_View``) or live engagement (``Engagement_View``) the viewer may see
(``jira_errors.visible_projects``), RBAC on or off; ``JIRA_Project`` rows stamped archived, rows with no Jira
instance and rows with no project key (nothing to route to) are left out. Nothing here writes or contacts Jira.
"""
from __future__ import annotations

import json

from django.db.models import Count, F, Min, Q, Window
from django.db.models.functions import RowNumber
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.jira.models import JIRA_Instance
from dojo.models import Engagement
from dojo.pro.connectors import jira_errors
from dojo.product.queries import get_authorized_products
from dojo.system_settings.models import System_Settings

ROWS_PER_PAGE = 25
ASSIGNMENTS_PER_PAGE = 25
TARGETS_SHOWN = 3
INSTANCE_CHANGE_PERMISSION = "dojo.change_jira_instance"  # what the OSS edit_jira page checks
DOCS_URL = "https://docs.defectdojo.com/connectors/os_jira/os__jira_guide/#step-4-configure-bidirectional-sync-jira-webhook"

# Pro's assignment Configuration labels for what OSS stores: push_all_issues on, or manual pushes only
PUSH_ALL = _("Automatically Link New and Update Existing Link on Finding Edit")
MANUAL = _("Only Explicitly Publish Changes to Target")


def projects(user):
    """The ``JIRA_Project`` rows ``user`` may see on these pages (see the module docstring)."""
    return (jira_errors.visible_projects(user).filter(archived_at__isnull=True, jira_instance__isnull=False)
            .exclude(project_key=""))


def mapping_rows(user, instance=None):
    """One row per (Jira instance, project key): its assignments, assets and engagements, ``user``'s scope only."""
    rows = projects(user)
    if instance is not None:
        rows = rows.filter(jira_instance=instance)
    return (rows.order_by().values("jira_instance_id", "project_key")
            .annotate(assignments=Count("id"), engagements=Count("id", filter=Q(engagement__isnull=False)),
                      assets=Count("id", filter=Q(engagement__isnull=True)),
                      label=Min("jira_instance__configuration_name"))
            .order_by("label", "jira_instance_id", "project_key"))


def _target(project) -> dict:
    if project.engagement_id:
        engagement = project.engagement
        return {"kind": _("Engagement"), "name": f"{engagement.product.name} / {engagement.name}",
                "url": reverse("view_engagement", args=[engagement.id])}
    return {"kind": _("Asset"), "name": project.product.name, "url": reverse("view_product", args=[project.product_id])}


def mapping_url(instance_id, project_key) -> str:
    return reverse("pro_connectors_downstream_jira_mapping", args=[instance_id, project_key])


def decorate(rows, user) -> list[dict]:
    """The rows of one page with their instance, first targets, push error count and links: four queries at most."""
    rows = [dict(row) for row in rows]
    if not rows:
        return rows
    pairs = Q()
    for row in rows:
        pairs |= Q(jira_instance_id=row["jira_instance_id"], project_key=row["project_key"])
    instances = JIRA_Instance.objects.in_bulk({row["jira_instance_id"] for row in rows})
    shown = (projects(user).filter(pairs)
             .annotate(position=Window(RowNumber(), partition_by=[F("jira_instance_id"), F("project_key")],
                                       order_by=F("id").asc()))
             .filter(position__lte=TARGETS_SHOWN)
             .select_related("product", "engagement__product").order_by("jira_instance_id", "project_key", "id"))
    targets: dict[tuple[int, str], list[dict]] = {}
    for project in shown:
        targets.setdefault((project.jira_instance_id, project.project_key), []).append(_target(project))
    errors = jira_errors.counts_by_project(user, instances.keys())
    for row in rows:
        pair = (row["jira_instance_id"], row["project_key"])
        row["instance"] = instances[row["jira_instance_id"]]
        row["targets"] = targets.get(pair, [])
        row["more"] = row["assignments"] - len(row["targets"])
        row["errors"] = errors.get(pair, 0)
        row["url"] = mapping_url(*pair)
        row["errors_url"] = reverse("pro_connectors_downstream_jira_errors", args=list(pair))
    return rows


def _fields(value) -> str:
    """Transition fields as OSS stored them (JSON), for display; empty when none are set."""
    return json.dumps(value, sort_keys=True) if value else ""


def assignments(user, instance, project_key):
    """One mapping's assignments ``user`` may see, assets first."""
    return (projects(user).filter(jira_instance=instance, project_key=project_key)
            .select_related("product", "engagement__product")
            .order_by(F("engagement_id").asc(nulls_first=True), "product__name", "engagement__product__name",
                      "engagement__name", "id"))


def assignment_rows(page_projects, user) -> list[dict]:
    """One page of assignments with their settings and OSS Edit links: two queries for the edit permissions."""
    page_projects = list(page_projects)
    product_ids = [project.product_id for project in page_projects if not project.engagement_id]
    engagement_ids = [project.engagement_id for project in page_projects if project.engagement_id]
    editable_products, editable_engagements = set(), set()
    if product_ids:
        editable_products = set(get_authorized_products(Permissions.Product_Edit, user)
                                .filter(id__in=product_ids).values_list("id", flat=True))
    if engagement_ids:
        editable_engagements = set(Engagement.objects.filter(
            id__in=engagement_ids, product__in=get_authorized_products(Permissions.Engagement_Edit, user))
            .values_list("id", flat=True))
    rows = []
    for project in page_projects:
        row = {"project": project, **_target(project), "configuration": PUSH_ALL if project.push_all_issues else MANUAL,
               "close_fields": _fields(project.close_transition_fields),
               "reopen_fields": _fields(project.reopen_transition_fields), "edit_url": ""}
        if project.engagement_id and project.engagement_id in editable_engagements:
            row["edit_url"] = reverse("edit_engagement", args=[project.engagement_id])
        elif not project.engagement_id and project.product_id in editable_products:
            row["edit_url"] = reverse("edit_product", args=[project.product_id])
        rows.append(row)
    return rows


def instance_edit_url(user, instance) -> str:
    """The OSS edit page of the Jira instance, for the users that page lets in."""
    if user_has_configuration_permission(user, INSTANCE_CHANGE_PERMISSION):
        return reverse("edit_jira", args=[instance.id])
    return ""


def two_way_sync(user) -> dict:
    """
    The OSS Jira webhook state: whether it is enabled and whether Jira integration is. The receiver URL carries the
    webhook secret, so it is never returned; superusers get the link to the OSS System Settings page that shows it.
    """
    settings = System_Settings.objects.get(no_cache=True)
    return {"enabled": bool(settings.enable_jira_web_hook), "jira_enabled": bool(settings.enable_jira),
            "settings_url": reverse("system_settings") if getattr(user, "is_superuser", False) else "",
            "docs_url": DOCS_URL}
