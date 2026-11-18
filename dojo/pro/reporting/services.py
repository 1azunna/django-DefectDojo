"""
Reporting business logic: scopes, document building, generation requests and their lifecycle.

Data access always runs as the requesting user: ``build_document`` impersonates that user, and every block
starts from ``registry.base_queryset`` (the user's authorized rows). A report's scope object (the
organization, asset, engagement or test it is about) is permission-checked when the report is requested
and again when its file is downloaded.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from crum import impersonate
from django.core.exceptions import PermissionDenied
from django.core.files.base import ContentFile
from django.db import transaction
from django.utils import timezone
from django.utils.text import slugify
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import is_live
from dojo.pro.reporting import blocks as block_rendering
from dojo.pro.reporting.constants import (
    FORMAT_FILE,
    MAX_TEMPLATE_BLOCKS,
    UNFINISHED_STATUSES,
    BlockType,
    OutputFormat,
    ReportStatus,
    Variable,
)
from dojo.pro.reporting.models import GeneratedReport, ReportBlock, ReportTemplate, ReportTemplateBlock

logger = logging.getLogger(__name__)

# Most specific first: a report about a test also knows its engagement, asset and organization.
SPECIFICITY = (Variable.TEST, Variable.ENGAGEMENT, Variable.ASSET, Variable.ORGANIZATION)
VIEW_PERMISSION = {
    Variable.ORGANIZATION: Permissions.Product_Type_View,
    Variable.ASSET: Permissions.Product_View,
    Variable.ENGAGEMENT: Permissions.Engagement_View,
    Variable.TEST: Permissions.Test_View,
}
SCOPE_MODEL_KEY = {
    Variable.ORGANIZATION: "organization",
    Variable.ASSET: "asset",
    Variable.ENGAGEMENT: "engagement",
    Variable.TEST: "test",
}
MAX_ERROR_LENGTH = 2000


# ---- scope -------------------------------------------------------------------------------------------------

@dataclass
class Scope:

    """The object a report is about, with the objects above it in the hierarchy."""

    variable: str = ""
    organization: object = None
    asset: object = None
    engagement: object = None
    test: object = None

    def object_for(self, variable):
        return getattr(self, str(variable), None)

    def value(self, variable):
        obj = self.object_for(variable)
        return obj.pk if obj is not None else None

    @property
    def obj(self):
        return self.object_for(self.variable) if self.variable else None

    @property
    def label(self):
        return scope_label(self.variable, self.obj) if self.variable else ""


def scope_label(variable, obj):
    if obj is None:
        return ""
    if variable == Variable.ORGANIZATION:
        return obj.name
    if variable == Variable.ASSET:
        return obj.name
    if variable == Variable.ENGAGEMENT:
        return f"{obj.product.name} / {obj.name or _('Engagement %(id)s') % {'id': obj.pk}}"
    return f"{obj.engagement.product.name} / {obj.engagement.name or obj.engagement_id} / {obj}"


def build_scope(variable, obj):
    if not variable or obj is None:
        return Scope()
    scope = Scope(variable=variable)
    if variable == Variable.TEST:
        scope.test = obj
        obj = obj.engagement
    if variable in {Variable.TEST, Variable.ENGAGEMENT}:
        scope.engagement = obj
        obj = obj.product
    if variable in {Variable.TEST, Variable.ENGAGEMENT, Variable.ASSET}:
        scope.asset = obj
        obj = obj.prod_type
    scope.organization = obj
    return scope


def block_variables(block):
    """Variables a block depends on: its variable filters plus placeholders in its text."""
    found = set(block.variables or []) if block.block_type != BlockType.STOCK else set()
    config = block.config or {}
    for text in (block.header, config.get("title"), config.get("subtitle"), config.get("text_content")):
        found |= block_rendering.placeholder_variables(text)
    return found


def template_variables(blocks):
    found = set()
    for block in blocks:
        found |= block_variables(block)
    return found


def scope_variable(variables):
    """The one object a report must be generated for: the most specific variable its blocks use."""
    return next((v for v in SPECIFICITY if v in variables), "")


def scope_queryset(user, variable):
    """Objects the user may generate a report about, for the scope select."""
    from dojo.pro.reporting.registry import base_queryset  # noqa: PLC0415 -- lazy import, avoids circular dependency
    with impersonate(user):
        qs = base_queryset(SCOPE_MODEL_KEY[variable], user).order_by()
    if variable == Variable.ORGANIZATION:
        return qs.order_by("name")
    if variable == Variable.ASSET:
        return qs.select_related("prod_type").order_by("name")
    if variable == Variable.ENGAGEMENT:
        return qs.select_related("product").order_by("product__name", "name", "id")
    return qs.select_related("engagement__product", "test_type").order_by(
        "engagement__product__name", "engagement__name", "title", "id")


class ScopeArchivedError(PermissionDenied):

    """The report's object is archived (P3 3.7): nothing is generated until it is restored."""

    def __init__(self):
        super().__init__(_("Not generated: the scope is archived. Restore it from the Archived page to report on it."))


def resolve_scope(user, variable, object_id):
    """
    The Scope for ``object_id`` of ``variable``; PermissionDenied unless the user may view it, and ScopeArchivedError
    (a PermissionDenied) when an archive hides it.
    """
    if not variable:
        return Scope()
    from django.apps import apps  # noqa: PLC0415 -- lazy import, avoids circular dependency
    model = apps.get_model("dojo", {"organization": "Product_Type", "asset": "Product", "engagement": "Engagement",
                                    "test": "Test"}[variable])
    try:
        obj = model.objects.get(pk=int(object_id))
    except (TypeError, ValueError, model.DoesNotExist):
        raise PermissionDenied from None
    if not user_has_permission(user, obj, VIEW_PERMISSION[variable]):
        raise PermissionDenied
    if not is_live(obj):  # said only to a user who may view the object
        raise ScopeArchivedError
    return build_scope(variable, obj)


def report_scope(report, user):
    """Re-check that ``user`` may still view the object ``report`` was generated for (download time)."""
    if not report.scope_type:
        return Scope()
    return resolve_scope(user, report.scope_type, report.scope_id)


# ---- document ----------------------------------------------------------------------------------------------

@dataclass
class RenderContext:
    user: object
    scope: Scope
    preview: bool = False
    today: object = None
    risk_available: bool = True


@dataclass
class Document:
    name: str
    template_name: str
    scope: Scope
    generated_at: object
    requested_by: str
    theme: object = None
    preview: bool = False
    blocks: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def toc(self):
        return [{"anchor": f"block-{i}", "label": b.header or b.title}
                for i, b in enumerate(self.blocks) if (b.header or b.title) and b.kind not in {
                    "cover_page", "table_of_contents", "page_break"}]


def block_error(block, exc):
    return _('Report block "%(name)s" (id %(id)s) could not be rendered: %(error)s') % {
        "name": block.name, "id": block.id, "error": str(exc) or exc.__class__.__name__}


def build_document(*, name, blocks, user, scope, theme=None, template_name="", preview=False):
    """Render every block as ``user``. A block that raises is recorded in ``errors``, the others still render."""
    from dojo.pro.prioritization.services import risk_scoring_available  # noqa: PLC0415 -- lazy import, avoids circular dependency
    document = Document(name=name, template_name=template_name, scope=scope, generated_at=timezone.now(),
                        requested_by=getattr(user, "username", ""), theme=theme, preview=preview)
    with impersonate(user):
        ctx = RenderContext(user=user, scope=scope, preview=preview, today=timezone.localdate(),
                            risk_available=risk_scoring_available())
        for block in blocks:
            try:
                document.blocks.append(block_rendering.render_block(block, ctx))
            except Exception as exc:  # every failure is reported per block, as Pro does
                logger.debug("Report block %s failed: %s", block.pk, exc, exc_info=True)
                document.errors.append(block_error(block, exc))
    return document


def template_blocks(template):
    return [tb.block for tb in template.template_blocks.select_related("block").order_by("order", "id")]


def preview_template(template, user, scope):
    return build_document(name=template.name, blocks=template_blocks(template), user=user, scope=scope,
                          theme=template.theme, template_name=template.name, preview=True)


def preview_block(block, user, scope):
    return build_document(name=block.name, blocks=[block], user=user, scope=scope, preview=True)


# ---- generation --------------------------------------------------------------------------------------------

def new_report(*, template, user, file_format, scope, name=""):
    """Create a pending GeneratedReport. The caller has resolved ``scope`` for ``user``."""
    if file_format not in OutputFormat.values:
        raise ValueError(file_format)
    return GeneratedReport.objects.create(
        template=template, name=(name or template.name)[:200], template_name=template.name,
        scope_type=scope.variable or "", scope_id=scope.value(scope.variable) if scope.variable else None,
        scope_label=scope.label[:400], requested_by=user, file_format=file_format)


def request_report(*, template, user, file_format, scope, name=""):
    """Create a pending GeneratedReport and queue its rendering. The caller has resolved ``scope`` for ``user``."""
    report = new_report(template=template, user=user, file_format=file_format, scope=scope, name=name)

    def dispatch():
        from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- lazy import, avoids circular dependency
        from dojo.pro.reporting.tasks import generate_report_task  # noqa: PLC0415 -- lazy import, avoids circular dependency
        dojo_dispatch_task(generate_report_task, report.id)

    transaction.on_commit(dispatch)
    return report


def file_name(report):
    extension = FORMAT_FILE[report.file_format][0]
    base = slugify(report.name) or "report"
    stamp = (report.requested_at or timezone.now()).strftime("%Y%m%d-%H%M%S")
    return f"{base}-{report.id}-{stamp}.{extension}"


def run_report(report_id, *, trigger=None):
    """
    Render a queued report (called by the Celery tasks). Returns the report.

    Pro marks a report Failed when any block cannot be rendered and lists the block errors; so do we.
    """
    from dojo.pro.diagnostics.constants import Source, Status, Trigger  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.reporting import writers  # noqa: PLC0415 -- lazy import, avoids circular dependency

    updated = GeneratedReport.objects.filter(pk=report_id, status=ReportStatus.PENDING).update(
        status=ReportStatus.RUNNING, started_at=timezone.now())
    report = GeneratedReport.objects.select_related("template__theme", "requested_by").filter(pk=report_id).first()
    if report is None or not updated:
        return report
    started = report.started_at
    try:
        user = report.requested_by
        if user is None or not user.is_active:
            raise PermissionDenied(_("The requesting user no longer exists or is inactive."))
        if report.template is None:
            raise ValueError(_("The report template was deleted."))
        scope = report_scope(report, user)
        document = build_document(name=report.name, blocks=template_blocks(report.template), user=user,
                                  scope=scope, theme=report.template.theme, template_name=report.template_name)
        if document.errors:
            _finish(report, ReportStatus.FAILED, error="\n".join(document.errors))
        else:
            content = writers.write(document, report.file_format)
            report.file.save(file_name(report), ContentFile(content), save=False)
            report.file_size = len(content)
            _finish(report, ReportStatus.COMPLETED)
    except PermissionDenied as exc:
        _finish(report, ReportStatus.FAILED,
                error=str(exc) or _("The requesting user can no longer view the object this report is about."))
    except Exception as exc:
        logger.exception("Report %s failed", report_id)
        _finish(report, ReportStatus.FAILED, error=repr(exc))
    ok = report.status == ReportStatus.COMPLETED
    record_event(
        source=Source.SYSTEM, operation="generate report", provider="Reporting",
        status=Status.SUCCESS if ok else Status.FAILED,
        summary=(_("Report generated: %(name)s (%(format)s)") if ok else _("Report failed: %(name)s (%(format)s)"))
        % {"name": report.name, "format": report.get_file_format_display()},
        trigger=trigger or Trigger.UI, actor=report.requested_by, related_object=report,
        product=report.scope_id if report.scope_type == Variable.ASSET else None,
        detail={"report_id": report.id, "template_id": report.template_id, "format": report.file_format,
                "scope_type": report.scope_type, "scope_id": report.scope_id, "bytes": report.file_size},
        detail_message=report.error_message, started_at=started, finished_at=report.completed_at)
    return report


def _finish(report, status, error=""):
    report.status = status
    report.error_message = error[:MAX_ERROR_LENGTH]
    report.completed_at = timezone.now()
    report.save(update_fields=["status", "error_message", "completed_at", "file", "file_size"])


def visible_reports(user):
    qs = GeneratedReport.objects.select_related("requested_by")
    return qs if user.is_superuser else qs.filter(requested_by=user)


def can_access_report(user, report):
    return user.is_superuser or (report.requested_by_id is not None and report.requested_by_id == user.id)


def delete_report(report):
    if report.file:
        report.file.delete(save=False)
    report.delete()


def unfinished(reports):
    return [r for r in reports if r.status in UNFINISHED_STATUSES]


# ---- templates ---------------------------------------------------------------------------------------------

def set_template_blocks(template, block_ids):
    """Replace a template's ordered block list (ids already validated)."""
    block_ids = list(block_ids)[:MAX_TEMPLATE_BLOCKS]
    with transaction.atomic():
        template.template_blocks.all().delete()
        ReportTemplateBlock.objects.bulk_create(
            ReportTemplateBlock(template=template, block_id=block_id, order=index)
            for index, block_id in enumerate(block_ids))


def duplicate_template(template, user):
    with transaction.atomic():
        copy = ReportTemplate.objects.create(name=(_("%(name)s (Copy)") % {"name": template.name})[:200],
                                             description=template.description, theme=template.theme,
                                             created_by=user)
        set_template_blocks(copy, template.template_blocks.order_by("order", "id").values_list("block_id", flat=True))
    return copy


def duplicate_block(block, user):
    copy = ReportBlock(name=(_("%(name)s (Copy)") % {"name": block.name})[:200], block_type=block.block_type,
                       header=block.header, description=block.description, config=dict(block.config or {}),
                       variables=list(block.variables or []), filters=list(block.filters or []), created_by=user)
    if block.image:
        try:
            with block.image.open("rb") as handle:
                copy.image.save(block.image.name.rsplit("/", 1)[-1], ContentFile(handle.read()), save=False)
        except OSError:
            logger.warning("Image of report block %s could not be copied", block.pk)
    copy.save()
    return copy


def append_block(template, block):
    last = template.template_blocks.order_by("-order").values_list("order", flat=True).first()
    if template.template_blocks.count() >= MAX_TEMPLATE_BLOCKS:
        return None
    return ReportTemplateBlock.objects.create(template=template, block=block, order=(last or 0) + 1)
