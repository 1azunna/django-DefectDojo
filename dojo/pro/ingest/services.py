"""
Universal Parser business logic (connectors-import.md "Universal Parser"): no request, form or serializer here.

Definitions live in pro_ingest tables. An import resolves the target (an engagement for a new test, or an existing
test of the parser's scan type for a reimport), re-checks the user's import permission on it, parses the file before
anything is written, and runs the OSS importer facade with the parser passed in, so OSS deduplication, Test_Import
history, notifications, Jira pushes and the Pro post-import hooks all run. Owner decision 2026-11-29: nothing here
registers the parser with ``dojo.tools.factory``, so the OSS import pages and ``/api/v2/import-scan/`` never accept
these scan types.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import pghistory
from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Max
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy as _lazy

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.importers.services import ImportResult, import_scan, reimport_scan
from dojo.jira import services as jira_services
from dojo.models import Test_Type
from dojo.pro.archived import is_live, live
from dojo.pro.ingest.constants import IDENTITY_WARNING, MAX_IMPORT_BYTES, PREVIEW_LIMIT, SCAN_TYPE_PREFIX
from dojo.pro.ingest.importers import IngestImporter, IngestReImporter
from dojo.pro.ingest.models import UniversalParser, UniversalParserMapping, UniversalParserRevision
from dojo.pro.ingest.parsing import (
    IDENTITY_FIELDS,
    DefinitionError,
    MappedParser,
    ParserSpec,
    finding_preview,
)
from dojo.utils import get_system_setting

if TYPE_CHECKING:
    from dojo.models import Dojo_User, Engagement, Test


class IngestError(Exception):

    """The request cannot be carried out; the message is safe to show to the user."""


class ImportDeniedError(IngestError):

    """The user may not import into the requested target."""


class IdentityChangeError(IngestError):

    """A mapping edit changes fields deduplication uses and was not acknowledged."""

    def __init__(self, changed_fields: list[str]):
        self.changed_fields = changed_fields
        super().__init__(_("This edit changes fields used to match findings (%(fields)s). %(warning)s Confirm to "
                           "save it.") % {"fields": ", ".join(changed_fields), "warning": IDENTITY_WARNING})


FLAGS = ("static_tool", "dynamic_tool", "soc")
INACTIVE = _lazy("This Universal Parser is inactive. Activate it to import with it.")


def spec_for(parser: UniversalParser) -> ParserSpec:
    """The stored definition as a ParserSpec (mappings in position order)."""
    return ParserSpec.build(label=parser.label, file_type=parser.file_type, records_path=parser.records_path,
                            mappings=[m.as_dict() for m in parser.mappings.all()], static_tool=parser.static_tool,
                            dynamic_tool=parser.dynamic_tool, soc=parser.soc, check_label=False)


def _write_mappings(parser: UniversalParser, spec: ParserSpec) -> None:
    UniversalParserMapping.objects.filter(parser=parser).delete()
    UniversalParserMapping.objects.bulk_create(
        UniversalParserMapping(parser=parser, position=index, **mapping.as_dict())
        for index, mapping in enumerate(spec.mappings))


def create_parser(*, label, file_type, records_path, flags: dict, mappings, user: Dojo_User) -> UniversalParser:
    """Create a parser, its Test_Type and revision 1. Raises DefinitionError. Imports nothing."""
    spec = ParserSpec.build(label=label, file_type=file_type, records_path=records_path, mappings=mappings,
                            **{flag: bool(flags.get(flag)) for flag in FLAGS})
    taken = {"label": [_("A Universal Parser with this name already exists.")]}
    if UniversalParser.objects.filter(label__iexact=spec.label).exists():
        raise DefinitionError(taken)
    # Never take over a test type someone created by hand (its tests and settings belong to another tool)
    type_taken = {"label": [_("A test type named %(name)s already exists. Choose another Parser Name.")
                            % {"name": spec.scan_type}]}
    if Test_Type.objects.filter(name__iexact=spec.scan_type).exists():
        raise DefinitionError(type_taken)
    try:
        with transaction.atomic():
            test_type = Test_Type.objects.create(name=spec.scan_type, static_tool=spec.static_tool,
                                                 dynamic_tool=spec.dynamic_tool, active=True)
            parser = UniversalParser.objects.create(
                label=spec.label, file_type=spec.file_type, records_path=spec.records_path,
                static_tool=spec.static_tool, dynamic_tool=spec.dynamic_tool, soc=spec.soc, test_type=test_type,
                created_by=user)
            _write_mappings(parser, spec)
            UniversalParserRevision.objects.create(parser=parser, number=1, saved_by=user, identity_change=False,
                                                   mappings=[m.as_dict() for m in spec.mappings], changed_fields=[])
    except IntegrityError as exc:  # a concurrent create of the same label
        raise DefinitionError(taken) from exc
    return parser


def _inputs(mappings) -> dict[str, list[tuple[str, str]]]:
    by_field: dict[str, list[tuple[str, str]]] = {}
    for mapping in mappings:
        by_field.setdefault(mapping["defectdojo_field"], []).append((mapping["query_path"], mapping["scan_file_field"]))
    return by_field


def classify(old_mappings, new_mappings) -> tuple[str, list[str]]:
    """("identity" | "presentation" | "unchanged", sorted changed field names)."""
    old, new = _inputs(old_mappings), _inputs(new_mappings)
    changed = sorted(name for name in set(old) | set(new) if old.get(name) != new.get(name))
    if not changed:
        return "unchanged", []
    return ("identity" if any(name in IDENTITY_FIELDS for name in changed) else "presentation"), changed


def _new_spec(parser: UniversalParser, mappings) -> ParserSpec:
    return ParserSpec.build(label=parser.label, file_type=parser.file_type, records_path=parser.records_path,
                            mappings=mappings, check_label=False)


def update_mappings(parser: UniversalParser, mappings, *, user: Dojo_User,
                    acknowledge_identity_change: bool = False) -> UniversalParserRevision:
    """Replace the mappings and keep a revision. An identity change needs acknowledgment and bumps the generation."""
    spec = _new_spec(parser, mappings)
    new = [m.as_dict() for m in spec.mappings]
    with transaction.atomic():
        locked = UniversalParser.objects.select_for_update().get(pk=parser.pk)
        classification, changed = classify([m.as_dict() for m in locked.mappings.all()], new)
        identity = classification == "identity"
        if identity and not acknowledge_identity_change:
            raise IdentityChangeError(changed)
        _write_mappings(locked, spec)
        if identity:
            locked.identity_generation += 1
        locked.save(update_fields=["identity_generation", "updated_at"])
        number = (locked.revisions.aggregate(top=Max("number"))["top"] or 0) + 1
        revision = UniversalParserRevision.objects.create(parser=locked, number=number, mappings=new,
                                                          identity_change=identity, changed_fields=changed,
                                                          saved_by=user)
    parser.identity_generation = locked.identity_generation
    return revision


def impact(parser: UniversalParser, mappings, user: Dojo_User) -> dict:
    """What an edit would change, and how many existing findings of this scan type the user can see."""
    spec = _new_spec(parser, mappings)
    classification, changed = classify([m.as_dict() for m in parser.mappings.all()],
                                       [m.as_dict() for m in spec.mappings])
    existing = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(
        test__test_type_id=parser.test_type_id).count()
    return {"classification": classification, "changed_fields": changed, "existing_findings": existing}


def set_active(parser: UniversalParser, *, active: bool) -> None:
    """Deactivating hides the scan type from the import choices; existing tests and findings are untouched."""
    with transaction.atomic():
        UniversalParser.objects.filter(pk=parser.pk).update(active=active)
        Test_Type.objects.filter(pk=parser.test_type_id).update(active=active)
    parser.active = active


def importable_parsers():
    return UniversalParser.objects.filter(active=True).order_by("label")


def parser_for_scan_type(name: str) -> UniversalParser | None:
    if not isinstance(name, str) or not name.startswith(SCAN_TYPE_PREFIX):
        return None
    return importable_parsers().filter(label=name[len(SCAN_TYPE_PREFIX):]).first()


def preview(spec: ParserSpec, data: bytes) -> dict:
    """The findings a definition would produce from a sample: the first 25 and the total. Writes nothing."""
    mapped = MappedParser(spec)
    values = mapped.map_bytes(data)
    shown = [finding_preview(finding) for finding in mapped.findings_for(values[:PREVIEW_LIMIT])]
    return {"total": len(values), "shown": len(shown), "findings": shown}


def import_limit() -> int:
    return min(MAX_IMPORT_BYTES, int(getattr(settings, "SCAN_FILE_MAX_SIZE", 100)) * 1024 * 1024)


def read_upload(scan_file, limit: int) -> bytes:
    scan_file.seek(0)
    data = scan_file.read(limit + 1)
    scan_file.seek(0)
    return data if isinstance(data, bytes) else data.encode()


def import_file(parser: UniversalParser, *, user: Dojo_User, scan_file, engagement: Engagement | None = None,
                test: Test | None = None, minimum_severity: str = "Info", close_old_findings: bool | None = None,
                active: bool | None = None, verified: bool | None = None, scan_date=None, version: str | None = None,
                tags: list[str] | None = None) -> ImportResult:
    """
    Import ``scan_file`` into a new test of ``engagement``, or reimport it into ``test``.

    Raises ImportDeniedError when the user lacks the import permission on the target, IngestError for an inactive
    parser or a test of another scan type, and IngestFileError (from parsing) for a file that cannot be read; in
    every case before anything is written.
    """
    if (engagement is None) == (test is None):
        raise IngestError(_("Choose an engagement to import into, or a test to reimport into."))
    parser = UniversalParser.objects.select_related("test_type").get(pk=parser.pk)
    target = test if test is not None else engagement
    # The permission comes first, so no other answer depends on a target the user cannot see
    if not user_has_permission(user, target, Permissions.Import_Scan_Result):
        raise ImportDeniedError(_("You are not authorized to import findings into this target."))
    if not is_live(target):
        raise IngestError(_("This target is archived. Restore it to import into it."))
    if not parser.active:
        raise IngestError(INACTIVE)
    if test is not None and test.test_type_id != parser.test_type_id:
        raise IngestError(_("This test was not imported with this Universal Parser."))
    limit = import_limit()
    mapped = MappedParser(spec_for(parser), max_bytes=limit)
    mapped.prepare(read_upload(scan_file, limit))  # a broken file fails here, before the importer creates a test
    product_engagement = test.engagement if test is not None else engagement
    push_to_jira = bool(get_system_setting("enable_jira") and jira_services.get_project(product_engagement)
                        and jira_services.is_push_all_issues(product_engagement))
    options = {"user": user, "scan_file": scan_file, "scan_type": parser.scan_type,
               "minimum_severity": minimum_severity or "Info", "active": active, "verified": verified,
               "scan_date": scan_date, "version": version or None, "tags": tags or None, "push_to_jira": push_to_jira,
               "parser": mapped}
    pghistory.context(source="import", scan_type=parser.scan_type)
    if test is not None:
        result = reimport_scan(test=test, reimporter_class=IngestReImporter,
                               close_old_findings=True if close_old_findings is None else close_old_findings,
                               **options)
    else:
        result = import_scan(engagement=engagement, importer_class=IngestImporter,
                             close_old_findings=bool(close_old_findings), **options)
    pghistory.context(test_id=result.test.id)
    return result
