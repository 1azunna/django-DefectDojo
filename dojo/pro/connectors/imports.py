"""
The global Add Findings page's import (Pro's ``/ui/import``): business logic, no request or form.

The target is resolved exactly like ``POST /api/v2/import-scan/`` with ``auto_create_context``
(``AutoCreateContextManager`` + ``check_auto_create_permission``): an existing engagement needs the import
permission on it, a new engagement in an existing asset needs the add and import permissions on the asset, and
a new asset needs the add permission on its organization (or the global add permission for a new
organization). The scan then goes through the OSS importer facade (``dojo.importers.services.import_scan``),
so deduplication, Test_Import history, notifications, Jira pushes and the Pro post-import hooks all run.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pghistory
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils.translation import gettext as _
from rest_framework.exceptions import PermissionDenied as DRFPermissionDenied
from rest_framework.exceptions import ValidationError as DRFValidationError

from dojo.authorization.api_permissions import check_auto_create_permission
from dojo.endpoint.utils import save_endpoints_to_add
from dojo.importers.auto_create_context import AutoCreateContextManager
from dojo.importers.services import ImportResult, import_scan
from dojo.jira import services as jira_services
from dojo.location.feature import locations_enabled
from dojo.location.utils import save_locations_to_add
from dojo.utils import get_system_setting

if TYPE_CHECKING:
    from django.db.models import Model

    from dojo.models import Engagement

logger = logging.getLogger(__name__)

TARGET_ERROR = "Need organization_name, asset_name and engagement_name to perform import"


class AddFindingsError(Exception):

    """The import cannot be carried out; the message is safe to show to the user."""


class AddFindingsDeniedError(AddFindingsError):

    """The user may not import into (or create) the requested target."""


@dataclass(frozen=True)
class Target:
    organization_name: str
    asset_name: str
    engagement_name: str
    source_code_management_uri: str | None = None


def _message(exc: Exception) -> str:
    detail = getattr(exc, "detail", None)
    if isinstance(detail, list | tuple) and detail:
        return str(detail[0])
    if isinstance(detail, dict) and detail:
        first = next(iter(detail.values()))
        return str(first[0] if isinstance(first, list | tuple) and first else first)
    if isinstance(exc, DjangoValidationError) and exc.messages:
        return exc.messages[0]
    return str(detail or exc)


def resolve_engagement(user, target: Target) -> tuple[Engagement, Model | None]:
    """
    Find or create the target engagement after checking the user's permissions on it (or its parents).

    Returns the engagement and the outermost object this call created (the organization, the asset or the
    engagement; None when everything existed), so a failed import can remove what it created.
    """
    auto = AutoCreateContextManager()
    context: dict[str, Any] = {
        "product_name": target.asset_name,
        "engagement_name": target.engagement_name,
        "product_type_name": target.organization_name,
        "auto_create_context": True,
    }
    try:
        auto.process_import_meta_data_from_dict(context)
        context["product_type"] = auto.get_target_product_type_if_exists(**context)
        context["product"] = auto.get_target_product_if_exists(**context)
        context["engagement"] = auto.get_target_engagement_if_exists(**context)
        allowed = check_auto_create_permission(
            user, context.get("product"), target.asset_name, context.get("engagement"), target.engagement_name,
            context.get("product_type"), target.organization_name, TARGET_ERROR)
    except (DRFPermissionDenied, DjangoPermissionDenied) as exc:
        raise AddFindingsDeniedError(_message(exc)) from exc
    except (DRFValidationError, DjangoValidationError, ValueError, TypeError) as exc:
        raise AddFindingsError(_message(exc)) from exc
    if not allowed:
        raise AddFindingsDeniedError(_("You are not authorized to import findings into this engagement."))
    if target.source_code_management_uri:
        context["source_code_management_uri"] = target.source_code_management_uri
    try:
        with transaction.atomic():
            engagement = auto.get_or_create_engagement(**context)
    except (ValueError, TypeError) as exc:
        raise AddFindingsError(_message(exc)) from exc
    if context.get("product_type") is None:
        created = engagement.product.prod_type
    elif context.get("product") is None:
        created = engagement.product
    elif context.get("engagement") is None:
        created = engagement
    else:
        created = None
    return engagement, created


def _endpoints_to_add(engagement: Engagement, endpoints_to_add_list) -> list:
    if not endpoints_to_add_list:
        return []
    if locations_enabled():
        return save_locations_to_add(endpoints_to_add_list)
    return save_endpoints_to_add(endpoints_to_add_list, engagement.product)


def _active_verified(choice: str | None) -> bool | None:
    return {"force_to_true": True, "force_to_false": False}.get(choice or "")


def add_findings(user, target: Target, *, scan_file, scan_type: str, options: dict) -> ImportResult:
    """
    Import ``scan_file`` into a new test of the target engagement.

    ``options`` holds the cleaned OSS import form values: scan_date, minimum_severity, active, verified
    (not_specified / force_to_true / force_to_false), environment (a Development_Environment), tags,
    test_title, version, branch_tag, commit_hash, build_id, service, close_old_findings,
    close_old_findings_product_scope, apply_tags_to_findings, apply_tags_to_endpoints, group_by,
    create_finding_groups_for_all_findings, and endpoints_to_add_list (validated by the form).
    """
    engagement, created = resolve_engagement(user, target)
    try:
        return _import(user, engagement, scan_file=scan_file, scan_type=scan_type, options=options)
    except BaseException:
        # The importer runs outside any transaction (it dispatches deduplication and hook tasks mid-import that
        # must see committed rows), so a failed import is undone by deleting the context this call created.
        if created is not None:
            try:
                created.delete()
            except Exception:
                logger.exception("Add Findings: could not remove the %s created for a failed import", created)
        raise


def _import(user, engagement: Engagement, *, scan_file, scan_type: str, options: dict) -> ImportResult:
    close_old_product_scope = bool(options.get("close_old_findings_product_scope"))
    push_to_jira = bool(get_system_setting("enable_jira") and jira_services.get_project(engagement)
                        and jira_services.is_push_all_issues(engagement))
    environment = options.get("environment")
    extra = {
        "branch_tag": options.get("branch_tag") or None,
        "commit_hash": options.get("commit_hash") or None,
        "build_id": options.get("build_id") or None,
        "apply_tags_to_findings": bool(options.get("apply_tags_to_findings")),
        "apply_tags_to_endpoints": bool(options.get("apply_tags_to_endpoints")),
        "endpoints_to_add": _endpoints_to_add(engagement, options.get("endpoints_to_add_list")),
    }
    if options.get("create_finding_groups_for_all_findings") is not None:
        extra["create_finding_groups_for_all_findings"] = bool(options["create_finding_groups_for_all_findings"])
    pghistory.context(source="import", scan_type=scan_type)
    result = import_scan(
        user=user,
        scan_file=scan_file,
        scan_type=scan_type,
        engagement=engagement,
        environment=getattr(environment, "name", None) or "Development",
        minimum_severity=options.get("minimum_severity") or "Info",
        active=_active_verified(options.get("active")),
        verified=_active_verified(options.get("verified")),
        # close_old_findings_product_scope is a modifier of close_old_findings (as in the OSS import view)
        close_old_findings=bool(options.get("close_old_findings")) or close_old_product_scope,
        close_old_findings_product_scope=close_old_product_scope,
        tags=options.get("tags") or None,
        scan_date=options.get("scan_date"),
        service=options.get("service") or None,
        version=options.get("version") or None,
        test_title=options.get("test_title") or None,
        group_by=options.get("group_by") or None,
        push_to_jira=push_to_jira,
        **{key: value for key, value in extra.items() if value is not None},
    )
    pghistory.context(test_id=result.test.id)
    return result
