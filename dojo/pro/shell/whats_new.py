"""
What's New (PRO-FEATURE-MAP.md P5 5.6; owner answer Q25): the release notes bundled with this fork release.

The notes are ``whats_new.json`` next to this module, written by hand for each fork release; nothing is fetched (Pro's
air-gapped behaviour). ``validate`` is the schema, and a test runs it on the bundled file. Entries are plain text: the
panel renders them autoescaped and the schema refuses markup, so nothing in the file becomes HTML.
"""
import datetime
import json
import logging
import re
from pathlib import Path

from dojo.pro.shell.navigation import registry

logger = logging.getLogger(__name__)

BUNDLE_PATH = Path(__file__).with_name("whats_new.json")
SCHEMA = 1
VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}(-pro\.\d{1,4})?$")
MARKUP = re.compile(r"<\s*/?\s*[a-zA-Z!]|\]\(|\*\*")  # HTML tags and Markdown links or bold: the notes are plain text
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MAX_ENTRIES = 30
MAX_AREA = 40
MAX_TEXT = 600
BADGE_MAX = 9  # the footer badge shows at most "9+"
ENTRY_KEYS = {"area", "text", "nav_key"}
REQUIRED_KEYS = {"schema", "version", "date", "entries"}

_cache: dict = {}


def _nav_keys() -> set[str]:
    keys = set()

    def walk(items):
        for item in items:
            if not item.children:  # a group has no page to open
                keys.add(item.key)
            walk(item.children)

    for section in registry():
        walk(section.items)
    return keys


def _plain(value, limit) -> bool:
    return isinstance(value, str) and value.strip() == value and 0 < len(value) <= limit and not CONTROL.search(value) \
        and not MARKUP.search(value)


def validate(data) -> list[str]:
    """The schema: every problem with ``data`` as a list of messages (empty when the bundle is valid)."""
    if not isinstance(data, dict):
        return ["the bundle must be a JSON object"]
    errors = []
    if set(data) != REQUIRED_KEYS:
        errors.append(f"the bundle's keys must be exactly {sorted(REQUIRED_KEYS)}")
    if data.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA}")
    if not isinstance(data.get("version"), str) or not VERSION.match(data["version"]):
        errors.append("version must look like 3.5.100 or 3.5.100-pro.1")
    try:
        datetime.date.fromisoformat(data.get("date"))
    except (TypeError, ValueError):
        errors.append("date must be YYYY-MM-DD")
    entries = data.get("entries")
    if not isinstance(entries, list) or not 0 < len(entries) <= MAX_ENTRIES:
        return [*errors, f"entries must be a list of 1 to {MAX_ENTRIES} entries"]
    nav_keys = _nav_keys()
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) or not {"area", "text"} <= set(entry) <= ENTRY_KEYS:
            errors.append(f"entry {i}: keys must be area, text and an optional nav_key")
            continue
        if not _plain(entry["area"], MAX_AREA):
            errors.append(f"entry {i}: area must be plain text of 1 to {MAX_AREA} characters")
        if not _plain(entry["text"], MAX_TEXT):
            errors.append(f"entry {i}: text must be plain text of 1 to {MAX_TEXT} characters, without markup")
        if "nav_key" in entry and entry["nav_key"] not in nav_keys:
            errors.append(f"entry {i}: nav_key {entry['nav_key']!r} is not in the navigation registry")
    return errors


def load(path: Path | None = None) -> dict | None:
    """The bundle, or None when it is missing or invalid (logged once per file version). Cached per file version."""
    path = path or BUNDLE_PATH
    try:
        stamp = (str(path), path.stat().st_mtime_ns)
    except OSError:
        logger.exception("What's New: the bundled release notes are missing (%s)", path)
        return None
    if stamp in _cache:
        return _cache[stamp]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    errors = validate(data) if data is not None else ["not valid JSON"]
    if errors:
        logger.error("What's New: the bundled release notes are invalid (%s): %s", path, "; ".join(errors))
        data = None
    _cache.clear()
    _cache[stamp] = data
    return data


def current() -> dict | None:
    return load(BUNDLE_PATH)


def is_unseen(bundle: dict | None, prefs: dict) -> bool:
    return bundle is not None and prefs.get("whats_new_seen") != bundle["version"]


def badge(bundle: dict) -> str:
    count = len(bundle["entries"])
    return f"{BADGE_MAX}+" if count > BADGE_MAX else str(count)


def panel_entries(bundle: dict, nav: dict) -> list[dict]:
    """The entries with an "Open" link to their page, only when the page is in the viewer's own navigation."""
    from dojo.pro.shell.services import iter_leaves  # noqa: PLC0415 -- lazy import, avoids circular dependency
    hrefs = {node["key"]: node["href"] for _section, node in iter_leaves(nav) if node["href"]}
    return [{"area": e["area"], "text": e["text"], "href": hrefs.get(e.get("nav_key"))} for e in bundle["entries"]]
