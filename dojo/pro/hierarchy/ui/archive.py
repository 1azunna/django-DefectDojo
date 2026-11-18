"""
Archive pages (P3 3.7): EXPLORE > Archived (Pro's ``/ui/archived``), the Archive dialog as a page, and Unarchive.

Every page is thin over ``dojo.pro.hierarchy.archive``: the Archived page lists ``archive.visible_records`` (archives
whose every row the viewer may edit), so an archive with a row the viewer may not change is not shown at all; the
Archive page previews and archives one object (or the Findings selected on a findings list), and refusals keep the
same wording whatever the hidden rows are. Writes are POSTs (CSRF); reads write nothing.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.pro.hierarchy import archive
from dojo.pro.hierarchy.models import ArchiveModel, ArchiveSource
from dojo.utils import add_breadcrumb

PAGE_SIZES = (10, 25, 50, 100)
# The URL's words for the archivable models (Pro's names), and the OSS page each object's link goes back to.
SLUGS = {
    "organization": ArchiveModel.ORGANIZATION,
    "asset": ArchiveModel.ASSET,
    "engagement": ArchiveModel.ENGAGEMENT,
    "test": ArchiveModel.TEST,
    "finding": ArchiveModel.FINDING,
}
VIEW_URLS = {
    ArchiveModel.ORGANIZATION: "view_product_type",
    ArchiveModel.ASSET: "view_product",
    ArchiveModel.ENGAGEMENT: "view_engagement",
    ArchiveModel.TEST: "view_test",
    ArchiveModel.FINDING: "view_finding",
}


def _int(value, default, allowed):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return value if value in allowed else default


@login_required
@require_GET
def archived(request):
    kind = request.GET.get("model") or ""
    search = (request.GET.get("search") or "").strip()[:200]
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    records = archive.visible_records(request.user)
    if kind in ArchiveModel.values:
        records = records.filter(model=kind)
    if search:
        records = records.filter(Q(reason__icontains=search) | Q(label__icontains=search))
    page = Paginator(records, page_size).get_page(request.GET.get("page"))
    contents = archive.summary(page.object_list)
    rows = [{"record": record, "contents": contents[record.id]} for record in page.object_list]
    add_breadcrumb(title=_("Archived"), top_level=True, request=request)
    return render(request, "pro/hierarchy/archived.html", {
        "rows": rows,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "kind": kind,
        "kinds": ArchiveModel.choices,
        "filtered": bool(search or kind),
    })


@login_required
@require_POST
def unarchive(request, record_id):
    try:
        record = archive.unarchive(request.user, record_id)
    except archive.ArchiveNotFoundError:
        raise Http404 from None
    except archive.ArchiveError as error:
        messages.add_message(request, messages.ERROR, error.message, extra_tags="alert-danger")
    else:
        messages.add_message(request, messages.SUCCESS, archive.message_for(record), extra_tags="alert-success")
    return redirect("pro_archived")


def _back(request, fallback):
    target = request.POST.get("next") or request.GET.get("next")
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return target
    return fallback


@login_required
@require_http_methods(["GET", "POST"])
def archive_object(request, slug, object_id):
    root = SLUGS.get(slug)
    if root is None:
        raise Http404
    return _archive_page(request, root, [object_id], reverse(VIEW_URLS[root], args=[object_id]))


@login_required
@require_POST
def archive_findings(request):
    """The findings list's bulk Archive: the selected ids are posted here, previewed, then posted again to archive."""
    ids = request.POST.getlist("finding")
    if not ids or len(ids) > archive.BULK_LIMIT:
        messages.add_message(request, messages.ERROR,
                             _("Select between 1 and %(max)s findings to archive.") % {"max": archive.BULK_LIMIT},
                             extra_tags="alert-danger")
        return redirect(_back(request, reverse("open_findings")))
    return _archive_page(request, ArchiveModel.FINDING, ids, reverse("open_findings"), bulk=True)


def _archive_page(request, root, ids, fallback, *, bulk=False):
    back = _back(request, fallback)
    error = None
    reason = (request.POST.get("reason") or "") if request.method == "POST" else ""
    if request.method == "POST" and request.POST.get("confirm") == "1":
        try:
            record = archive.archive(request.user, root, ids, reason, source=ArchiveSource.UI)
        except archive.ArchiveNotFoundError:
            raise Http404 from None
        except archive.ArchiveError as error_:
            error = error_
        else:
            messages.add_message(request, messages.SUCCESS, archive.message_for(record), extra_tags="alert-success")
            return redirect("pro_archived")
    try:
        counts = archive.preview(request.user, root, ids)
    except archive.ArchiveNotFoundError:
        raise Http404 from None
    except archive.ArchiveError as error_:
        error, counts = error_, None
    level = archive.LEVEL[root]
    add_breadcrumb(title=_("Archive"), top_level=False, request=request)
    return render(request, "pro/hierarchy/archive_confirm.html", {
        "level": level,
        "ids": ids,
        "bulk": bulk,
        "label": "" if bulk or not counts else str(level.model.objects.filter(pk=ids[0]).first() or ""),
        "counts": [(lv.label if counts[lv.key] == 1 else lv.plural, counts[lv.key])
                   for lv in archive.LEVELS if counts and counts.get(lv.key)],
        "total": sum(counts.values()) if counts else 0,
        "reason": reason,
        "reason_max": archive.REASON_MAX,
        "error": error,
        "back": back,
        "action": request.path,
    }, status=403 if isinstance(error, archive.ArchivePermissionError) else 200)
