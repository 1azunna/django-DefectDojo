from django import template

register = template.Library()

STATUS_TAG = {
    "success": "dd-tag--ok", "failed": "dd-tag--danger", "timeout": "dd-tag--danger", "running": "dd-tag--accent",
    "queued": "dd-tag--accent", "skipped": "dd-tag--warn", "dry_run": "dd-tag--neutral",
}
SEVERITY_TAG = {"info": "dd-tag--info", "warning": "dd-tag--warn", "error": "dd-tag--high", "critical": "dd-tag--critical"}


@register.filter
def status_tag(status):
    return STATUS_TAG.get(status, "dd-tag--neutral")


@register.filter
def severity_tag(severity):
    return SEVERITY_TAG.get(severity, "dd-tag--neutral")


@register.filter
def duration(ms):
    if ms is None:
        return ""
    if ms < 1000:
        return f"{ms} ms"
    seconds = ms / 1000
    if seconds < 60:
        return f"{seconds:.1f} s"
    return f"{int(seconds // 60)} min {int(seconds % 60)} s"
