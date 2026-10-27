"""
Extension points through which the Pro apps hook into OSS flows.

Each hook has exactly one call site in OSS code, so upstream merges stay trivial.
Handlers are registered from an app's ``AppConfig.ready()`` and must be cheap:
dispatch a Celery task (``dojo_dispatch_task``) rather than doing the work inline.
A failing handler is logged and skipped; it never breaks the import that fired it.
"""
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger(__name__)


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


_post_import_handlers: list[Callable[[ImportEvent], None]] = []


def register_post_import(handler: Callable[[ImportEvent], None]) -> None:
    if handler not in _post_import_handlers:
        _post_import_handlers.append(handler)


def run_post_import(importer, *, test_import=None, new_finding_ids=(), closed_finding_ids=(),
                    reactivated_finding_ids=(), untouched_finding_ids=(), reimport=False) -> None:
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
    )
    for handler in _post_import_handlers:
        try:
            handler(event)
        except Exception:
            logger.exception("Pro post-import handler %r failed for test %s", handler, test.id)


def _ids(items):
    for item in items or ():
        yield item if isinstance(item, int) else item.id
