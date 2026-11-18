from django import template

from dojo.pro.reporting.constants import BLOCK_TYPE_ICON, BLOCK_TYPE_TAG, STATUS_TAG, RunStatus

register = template.Library()

_CSS_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ")


@register.filter
def css_string(value):
    """
    Escape text for a double-quoted CSS string (e.g. @page margin-box ``content``).

    Every character outside [A-Za-z0-9 ] becomes a CSS hex escape, so the value can never close the string,
    the rule or the <style> element. The result only contains characters HTML auto-escaping leaves alone.
    """
    return "".join(ch if ch in _CSS_SAFE else f"\\{ord(ch):06x}" for ch in str(value or "")[:300])


@register.filter
def block_tag(block_type):
    return BLOCK_TYPE_TAG.get(block_type, "dd-tag--neutral")


@register.filter
def block_icon(block_type):
    return BLOCK_TYPE_ICON.get(block_type, "fa-solid fa-cube")


@register.filter
def status_tag(status):
    return STATUS_TAG.get(status, "dd-tag--neutral")


@register.filter
def run_status_label(status):
    return RunStatus(status).label if status in RunStatus.values else status


@register.filter
def filesize_short(value):
    if value is None:
        return ""
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return ""
