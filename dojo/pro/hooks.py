"""
Extension points through which the Pro apps hook into OSS flows.

Each hook has exactly one call site in OSS code, so upstream merges stay trivial.
Handlers are registered from an app's ``AppConfig.ready()`` and must be cheap:
dispatch a Celery task (``dojo_dispatch_task``) rather than doing the work inline.
A failing handler is logged and skipped; it never breaks the import that fired it.

Handlers run once the import's data is committed (``transaction.on_commit``: at once
under autocommit, which is how the importers run), each in its own atomic block, so a
handler's database error is rolled back alone and can never poison the import's
transaction or the next handler.

The module also hosts context-scoped controls:
- ``import_in_progress()``: signals skip per-save work while an importer writes findings.
- ``strict_api_pull()`` / ``api_pull_is_strict()``: connector syncs raise on partial failures.

``record_parser_extras`` is the importers' second call site: it keeps what a parser reported beyond the Finding's
own fields (``unsaved_reachability``, and the container images among ``unsaved_locations``, which OSS drops) on the
importer, keyed by finding id, and ``run_post_import`` moves it onto the event, so each import pass carries only its
own evidence.

``record_scan_report`` is the third: for a scan type an app registered (``register_scan_report_types``), it keeps the
uploaded report's bytes (at most MAX_SCAN_REPORT_BYTES) for the event, which the importer does not keep otherwise.

``jira_push_failed`` is called from the two ``Pro:`` lines in ``dojo/jira/helper.py`` (``log_jira_alert`` and
``log_jira_cannot_be_pushed_reason``, owner decision 2026-11-29): the handler an app registered
(``register_jira_push_failed``; the connectors app's ``jira_errors.record_push_failure``) records the failure for the
Jira push errors view. It returns None and never raises, so the OSS helper's return values and exceptions are
unchanged; with no handler registered it returns at once.

``follow_renames_and_moves`` is the call site in ``AutoCreateContextManager.process_import_meta_data_from_dict``
(Imports Follow Renames and Moves): the resolver an app registered (``register_import_name_resolver``; the hierarchy
app's ``identity.follow_renames_and_moves``) may rewrite the import's names to current ones before any lookup.
"""
import contextlib
import contextvars
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

import crum
from django.db import transaction

from dojo.pro.safe_logging import log_error

logger = logging.getLogger(__name__)

# Set while an importer is writing findings (BaseImporter.import_lock_scope). Finding-save signal handlers skip
# their per-save scheduling then: the post-import hook covers every finding the import touched, once.
_import_in_progress = contextvars.ContextVar("pro_import_in_progress", default=False)


def mark_import_in_progress() -> contextvars.Token:
    return _import_in_progress.set(True)


def unmark_import_in_progress(token: contextvars.Token) -> None:
    _import_in_progress.reset(token)


def import_in_progress() -> bool:
    return _import_in_progress.get()


# Set during upstream connector syncs so API pulls raise on partial failures instead of
# silently continuing and closing unreturned findings.
_strict_api_pull = contextvars.ContextVar("pro_strict_api_pull", default=False)


@contextlib.contextmanager
def strict_api_pull():
    """Context manager setting strict API pull mode for the duration of the block."""
    token = _strict_api_pull.set(True)
    try:
        yield
    finally:
        _strict_api_pull.reset(token)


def api_pull_is_strict() -> bool:
    """Return whether strict API pull mode is currently enabled."""
    return _strict_api_pull.get()


@dataclass(frozen=True)
class ImportEvent:

    """A scan landed: fired once per import or reimport, after findings are saved."""

    test_id: int
    product_id: int
    test_import_id: int | None
    reimport: bool
    user_id: int | None
    new_finding_ids: tuple[int, ...] = field(default_factory=tuple)
    closed_finding_ids: tuple[int, ...] = field(default_factory=tuple)
    reactivated_finding_ids: tuple[int, ...] = field(default_factory=tuple)
    untouched_finding_ids: tuple[int, ...] = field(default_factory=tuple)
    started_at: datetime | None = None
    scan_type: str = ""
    # {finding_id: the parser's raw reachability value, or None when the parser reported the finding without
    # reachability}, for every finding this pass recorded from a parser that reports reachability. A finding
    # missing here was not asserted by this pass, so its earlier verdicts are left alone.
    reachability: dict[int, object] = field(default_factory=dict)
    # The container images this pass's findings were reported in (``LocationData.image`` data, as the parser gave
    # it), each with the ids of those findings: ({"image": {...}, "finding_ids": (ids...)}, ...), at most
    # MAX_IMAGES_PER_IMPORT images.
    images: tuple[dict, ...] = field(default_factory=tuple)
    # The URL name of the request that ran the import ("importscan-list" for the REST API), "" outside a request.
    # Read when the event is built: handlers run on commit, which a test or an atomic caller defers past the response.
    route: str = ""
    # The uploaded report, for a scan type registered with register_scan_report_types (b"" otherwise, or when it was
    # larger than MAX_SCAN_REPORT_BYTES), and its file name.
    scan_report: bytes = b""
    scan_report_name: str = ""


_post_import_handlers: list[Callable[[ImportEvent], None]] = []


def register_post_import(handler: Callable[[ImportEvent], None]) -> None:
    if handler not in _post_import_handlers:
        _post_import_handlers.append(handler)


_REACHABILITY = "_pro_reachability"              # {finding_id: raw value or None}, this pass only
_REACHABILITY_PENDING = "_pro_reachability_pending"  # [(unsaved finding, raw value or None)]
_IMAGES = "_pro_images"                          # {image key: {"image": data, "finding_ids": set, "pending": list}}
# Distinct images one import pass keeps (a scan reports the one image it ran on, or a few digests of it).
MAX_IMAGES_PER_IMPORT = 50
_SCAN_REPORT = "_pro_scan_report"                # (file name, bytes), this pass only
# The largest report record_scan_report keeps (the SBOM reader's own bound is the same).
MAX_SCAN_REPORT_BYTES = 10 * 1024 * 1024
_scan_report_types: set[str] = set()


def register_scan_report_types(scan_types) -> None:
    """Ask for the uploaded report of these scan types on the post-import event (``ImportEvent.scan_report``)."""
    _scan_report_types.update(scan_types)


def record_scan_report(importer, scan) -> None:
    """
    Keep the uploaded report of a registered scan type for the post-import event: called once per import pass by
    BaseImporter.parse_findings, after the parser read the file. The file is read again from its start (at most
    MAX_SCAN_REPORT_BYTES + 1 bytes) and rewound; a larger report, a report of another type, or no file (an API pull)
    keeps nothing. Never raises: a Pro extra must not break an import.
    """
    try:
        importer.__dict__.pop(_SCAN_REPORT, None)
        if str(getattr(importer, "scan_type", "") or "") not in _scan_report_types or not hasattr(scan, "read"):
            return
        scan.seek(0)
        data = scan.read(MAX_SCAN_REPORT_BYTES + 1)
        scan.seek(0)
        data = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if len(data) > MAX_SCAN_REPORT_BYTES:
            logger.warning("Pro: the %s report is larger than %d bytes and was not kept", importer.scan_type,
                           MAX_SCAN_REPORT_BYTES)
            return
        name = str(getattr(scan, "name", "") or "").replace("\\", "/").rsplit("/", 1)[-1]  # the file name, no path
        importer.__dict__[_SCAN_REPORT] = (name[:255], data)
    except Exception:
        logger.exception("Pro: the scan report could not be kept")


def record_parser_extras(importer, finding, parsed) -> None:
    """
    Keep the parser's extra output for the post-import event: called once per saved finding by the importers.

    ``parsed`` is the parser's Finding (the same object as ``finding`` on import, the report's copy on reimport).
    A parser that reports reachability sets ``unsaved_reachability`` on every finding, None when the tool said
    nothing; None is kept as "reported without reachability". A parser that knows the scanned container image adds
    it to ``unsaved_locations`` as an image location (OSS stores URL locations only and drops it). Stored by finding
    id at once, so no Finding object is retained; only findings still unsaved here (an importer that buffers inserts)
    are kept until the event resolves their ids. Never raises: a parser extra must not break an import.
    """
    try:
        _record_images(importer, finding, parsed)
    except Exception:
        logger.exception("Pro parser image locations could not be recorded")
    try:
        if "unsaved_reachability" not in vars(parsed):
            return  # this parser does not report reachability
        value = parsed.unsaved_reachability
        if finding.id:
            _keep_reachability(importer.__dict__.setdefault(_REACHABILITY, {}), finding.id, value)
        else:
            importer.__dict__.setdefault(_REACHABILITY_PENDING, []).append((finding, value))
    except Exception:
        logger.exception("Pro parser extras could not be recorded")


def _record_images(importer, finding, parsed) -> None:
    for location in vars(parsed).get("unsaved_locations") or ():
        if getattr(location, "type", None) != "image" or not isinstance(getattr(location, "data", None), dict):
            continue
        store = importer.__dict__.setdefault(_IMAGES, {})
        key = tuple(sorted((str(k), str(v)) for k, v in location.data.items()))
        entry = store.get(key)
        if entry is None:
            if len(store) >= MAX_IMAGES_PER_IMPORT:
                continue
            entry = store[key] = {"image": dict(location.data), "finding_ids": set(), "pending": []}
        if finding.id:
            entry["finding_ids"].add(finding.id)
        else:
            entry["pending"].append(finding)


def _take_images(importer) -> tuple[dict, ...]:
    """Remove this pass's images from the importer and return them with their findings' ids."""
    store = importer.__dict__.pop(_IMAGES, None) or {}
    images = []
    for entry in store.values():
        ids = set(entry["finding_ids"]) | {finding.id for finding in entry["pending"] if finding.id}
        images.append({"image": entry["image"], "finding_ids": tuple(sorted(ids))})
    return tuple(images)


def _keep_reachability(store, finding_id, value) -> None:
    # A report can name one finding twice (same-report duplicates): an explicit value beats "no reachability".
    if value is not None or finding_id not in store:
        store[finding_id] = value


def _take_reachability(importer) -> dict[int, object]:
    """Remove this pass's evidence from the importer and return it by finding id."""
    store = importer.__dict__.pop(_REACHABILITY, None) or {}
    for finding, value in importer.__dict__.pop(_REACHABILITY_PENDING, None) or ():
        if finding.id:
            _keep_reachability(store, finding.id, value)
    return store


def run_post_import(importer, *, test_import=None, new_finding_ids=(), closed_finding_ids=(),
                    reactivated_finding_ids=(), untouched_finding_ids=(), reimport=False) -> None:
    try:
        reachability = _take_reachability(importer)  # scoped to this pass, even when no handler runs
    except Exception:
        logger.exception("Pro parser extras could not be read")
        reachability = {}
    try:
        images = _take_images(importer)
    except Exception:
        logger.exception("Pro parser image locations could not be read")
        images = ()
    report_name, report = importer.__dict__.pop(_SCAN_REPORT, None) or ("", b"")
    if not _post_import_handlers:
        return
    try:
        test = importer.test
        user = getattr(importer, "user", None)
        event = ImportEvent(
            test_id=test.id,
            product_id=test.engagement.product_id,
            test_import_id=getattr(test_import, "id", None),
            reimport=reimport,
            user_id=getattr(user, "id", None),
            new_finding_ids=tuple(_ids(new_finding_ids)),
            closed_finding_ids=tuple(_ids(closed_finding_ids)),
            reactivated_finding_ids=tuple(_ids(reactivated_finding_ids)),
            untouched_finding_ids=tuple(_ids(untouched_finding_ids)),
            started_at=getattr(importer, "now", None),
            scan_type=str(getattr(importer, "scan_type", "") or ""),
            reachability=reachability,
            images=images,
            route=_route(),
            scan_report=report,
            scan_report_name=report_name,
        )
    except Exception:
        logger.exception("Pro post-import event could not be built; handlers skipped")
        return
    transaction.on_commit(lambda: _run_handlers(event))


def _route() -> str:
    match = getattr(crum.get_current_request(), "resolver_match", None)
    return str(getattr(match, "url_name", "") or "")


def _run_handlers(event: ImportEvent) -> None:
    for handler in tuple(_post_import_handlers):
        try:
            with transaction.atomic():
                handler(event)
        except Exception:
            logger.exception("Pro post-import handler %r failed for test %s", handler, event.test_id)


def _ids(items):
    for item in items or ():
        yield item if isinstance(item, int) else item.id


_risk_recalculated_handlers: list[Callable[[list[int]], None]] = []


def register_risk_recalculated(handler: Callable[[list[int]], None]) -> None:
    if handler not in _risk_recalculated_handlers:
        _risk_recalculated_handlers.append(handler)


def run_risk_recalculated(product_ids) -> None:
    if not _risk_recalculated_handlers or not product_ids:
        return
    ids = list(dict.fromkeys(int(pid) for pid in product_ids))
    if not ids:
        return
    transaction.on_commit(lambda: _run_risk_handlers(ids))


def _run_risk_handlers(product_ids: list[int]) -> None:
    for handler in tuple(_risk_recalculated_handlers):
        try:
            with transaction.atomic():
                handler(product_ids)
        except Exception:
            logger.exception("Pro risk-recalculated handler %r failed for %d product(s)", handler, len(product_ids))


_jira_push_failed_handlers: list[Callable[..., None]] = []


def register_jira_push_failed(handler: Callable[..., None]) -> None:
    if handler not in _jira_push_failed_handlers:
        _jira_push_failed_handlers.append(handler)


def jira_push_failed(error, obj, *, kind: str) -> None:
    """
    Report a failed OSS Jira push of ``obj`` (``kind`` "push_failed" or "cannot_be_pushed") to the registered
    handlers. Each runs inline, in its own savepoint, so a failing handler is rolled back alone, logged without the
    exception's text (it may carry the message being recorded), and never reaches the OSS caller.
    """
    if not _jira_push_failed_handlers:
        return
    for handler in tuple(_jira_push_failed_handlers):
        try:
            with transaction.atomic():
                handler(error, obj, kind=kind)
        except Exception:
            log_error(logger, "Pro Jira push failure handler %r failed", handler)


_import_name_resolver: Callable[[dict], None] | None = None


def register_import_name_resolver(resolver: Callable[[dict], None]) -> None:
    global _import_name_resolver  # noqa: PLW0603 -- one resolver per process, registered from AppConfig.ready
    _import_name_resolver = resolver


def follow_renames_and_moves(data: dict) -> None:
    """
    Let the registered resolver rewrite ``data``'s ``product_name`` / ``product_type_name`` in place. A ValueError
    (a name several assets had) is the import's answer and propagates; any other failure is logged and the import
    goes on with the names it sent, as it would without Pro.
    """
    if _import_name_resolver is None:
        return
    try:
        _import_name_resolver(data)
    except ValueError:
        raise
    except Exception:
        logger.exception("Pro import name resolver failed; the import keeps the names it sent")
