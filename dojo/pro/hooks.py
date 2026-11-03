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
own fields (today ``unsaved_reachability``) on the importer, and ``run_post_import`` puts it on the event.
"""
import contextlib
import contextvars
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from django.db import transaction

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
    # {finding_id: the parser's raw reachability value}, for findings whose parser reported one.
    reachability: dict[int, object] = field(default_factory=dict)


_post_import_handlers: list[Callable[[ImportEvent], None]] = []


def register_post_import(handler: Callable[[ImportEvent], None]) -> None:
    if handler not in _post_import_handlers:
        _post_import_handlers.append(handler)


def record_parser_extras(importer, finding, parsed) -> None:
    """
    Keep the parser's extra output for the post-import event: called once per saved finding by the importers.

    ``parsed`` is the parser's Finding (the same object as ``finding`` on import, the report's copy on reimport).
    Findings still unsaved here (an importer that buffers inserts) are resolved to ids when the event is built.
    Never raises: a parser extra must not break an import.
    """
    try:
        value = getattr(parsed, "unsaved_reachability", None)
        if value is None:
            return
        importer.__dict__.setdefault("_pro_reachability", []).append((finding, value))
    except Exception:
        logger.exception("Pro parser extras could not be recorded")


def _reachability_of(importer) -> dict[int, object]:
    return {finding.id: value for finding, value in importer.__dict__.get("_pro_reachability", ()) if finding.id}


def run_post_import(importer, *, test_import=None, new_finding_ids=(), closed_finding_ids=(),
                    reactivated_finding_ids=(), untouched_finding_ids=(), reimport=False) -> None:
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
            reachability=_reachability_of(importer),
        )
    except Exception:
        logger.exception("Pro post-import event could not be built; handlers skipped")
        return
    transaction.on_commit(lambda: _run_handlers(event))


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
