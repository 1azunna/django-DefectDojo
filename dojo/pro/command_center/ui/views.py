"""Command Center pages: Home (the scene), its JSON feed, the posture and drill drawers, and the TV kiosk."""
from datetime import datetime, timedelta

from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import urlencode
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET

from dojo.models import IMPORT_ACTIONS, Test_Import
from dojo.pro.command_center import formula, queries, services
from dojo.utils import add_breadcrumb

ROTATIONS = ((0, _("No Rotation")), (20, _("Every 20 Seconds")), (30, _("Every 30 Seconds")),
             (45, _("Every 45 Seconds")), (120, _("Every 2 Minutes")))
REFRESHES = ((60, _("Every Minute")), (300, _("Every 5 Minutes")), (900, _("Every 15 Minutes")))
THEMES = (("dark", _("Dark (Wall)")), ("light", _("Light")))
DEFAULT_ROTATE, DEFAULT_REFRESH = 30, 300
DRILL_LIMIT = 200


def _scene_request(request):
    today = timezone.localdate()
    window = services.clamp_window(request.GET.get("window") or request.GET.get("window_days"))
    as_of = services.clamp_as_of(request.GET.get("as_of"), today)
    return window, as_of, today


def _page_context(request, scene, window, as_of, today):
    return {
        "scene": scene,
        "generated": datetime.fromisoformat(scene["generated_at"]),
        "table": services.numbers_table(scene),
        "window": window,
        "windows": services.WINDOWS,
        "as_of": as_of,
        "today": today,
        "history_days": services.HISTORY_DAYS,
        "scrub_value": services.HISTORY_DAYS - (today - as_of).days,
        "config": {
            "sceneUrl": reverse("pro_home_scene"),
            "homeUrl": reverse("pro_home"),
            "kioskUrl": request.build_absolute_uri(reverse("pro_kiosk")),
            "today": today.isoformat(),
            "historyDays": services.HISTORY_DAYS,
        },
    }


@login_required
@require_GET
def home(request):
    window, as_of, today = _scene_request(request)
    scene = services.build_scene(request.user, window, as_of)
    add_breadcrumb(title=_("Home"), top_level=True, request=request)
    context = _page_context(request, scene, window, as_of, today)
    context.update({"rotations": ROTATIONS, "refreshes": REFRESHES, "themes": THEMES,
                    "default_rotate": DEFAULT_ROTATE, "default_refresh": DEFAULT_REFRESH})
    return render(request, "pro/command_center/home.html", context)


@login_required
@require_GET
def ui_alias(request):
    """Pro's /ui/ path: the Command Center lives at the site root here."""
    url = reverse("pro_home")
    if request.GET:
        url = f"{url}?{request.GET.urlencode()}"
    return redirect(url)


@login_required
@require_GET
def scene_data(request):
    window, as_of, _today = _scene_request(request)
    return JsonResponse(services.build_scene(request.user, window, as_of))


@login_required
@require_GET
def posture_formula(request):
    return JsonResponse(formula.formula_document())


@login_required
@require_GET
def why(request):
    """The Score Breakdown drawer (an HTML fragment for DDPro.drawer)."""
    _window, as_of, _today = _scene_request(request)
    scene = services.build_scene(request.user, services.DEFAULT_WINDOW, as_of)
    score = scene["score"]
    inputs = score.get("inputs") or {}
    rows = []
    for key, raw in inputs.items():
        if isinstance(raw, dict):
            shown = ", ".join(f"{sub} {count:,}" for sub, count in raw.items()) or "0"
        elif raw is None:
            shown = "—"
        elif isinstance(raw, int):
            shown = f"{raw:,}"
        else:
            shown = raw
        rows.append((key, shown))
    return render(request, "pro/command_center/_why_drawer.html", {
        "score": score, "inputs": rows, "formula_url": reverse("pro_home_formula"),
        "basis_labels": formula.BASIS_LABELS,
    })


def _asset_rows(request, kind):
    product_ids, findings = services.authorized_scope(request.user)
    now = timezone.now()
    today = timezone.localdate(now)
    evidence = queries.scan_evidence(product_ids, now)
    open_counts = dict(findings.filter(queries.OPEN_Q).order_by().values_list(queries.PRODUCT)
                       .annotate(n=Count("id")).values_list(queries.PRODUCT, "n"))
    from dojo.models import Product  # noqa: PLC0415 -- avoid a model import at module load for the URLconf

    cutoff_30 = queries.day_start(today - timedelta(days=29))
    rows = []
    for product in Product.objects.filter(id__in=product_ids).only("id", "name").order_by("name"):
        last = (evidence.get(product.id) or {}).get("last")
        open_n = open_counts.get(product.id, 0)
        keep = {
            "vulnerable": open_n > 0,
            "never_scanned": not (evidence.get(product.id) or {}).get("first"),
            "scanned_30d": bool(last and last >= cutoff_30),
        }[kind]
        if keep:
            rows.append({"product": product, "open": open_n, "last_scanned": last})
    if kind == "vulnerable":
        rows.sort(key=lambda row: (-row["open"], row["product"].name.lower()))
    return rows


@login_required
@require_GET
def drill(request, kind):
    """Evidence drawers for numbers that have no matching OSS list (assets, import receipts)."""
    if kind in {"vulnerable", "never_scanned", "scanned_30d"}:
        rows = _asset_rows(request, kind)
        return render(request, "pro/command_center/_drill_assets.html", {
            "kind": kind, "rows": rows[:DRILL_LIMIT], "total": len(rows), "more": max(0, len(rows) - DRILL_LIMIT),
        })
    if kind == "receipts":
        window, as_of, _today = _scene_request(request)
        start = as_of - timedelta(days=window - 1)
        product_ids, _findings = services.authorized_scope(request.user)
        action = {label.lower(): code for code, label in IMPORT_ACTIONS}
        imports = (Test_Import.objects.filter(test__engagement__product_id__in=product_ids)
                   .filter(queries.between_days("created", start, as_of))
                   .select_related("test__test_type", "test__engagement__product")
                   .annotate(**{f"n_{name}": Count("test_import_finding_action",
                                                    filter=Q(test_import_finding_action__action=code))
                                for name, code in action.items()})
                   .order_by("-created", "-id"))
        total = imports.count()
        return render(request, "pro/command_center/_drill_receipts.html", {
            "imports": imports[:DRILL_LIMIT], "total": total, "more": max(0, total - DRILL_LIMIT),
            "start": start, "end": as_of,
            "all_url": reverse("all_findings") + "?" + urlencode([
                ("after", (start - timedelta(days=1)).isoformat()), ("before", (as_of + timedelta(days=1)).isoformat())]),
        })
    raise Http404


@login_required
@require_GET
def kiosk(request):
    """The TV view: the scene alone, no navigation, with a clock and a periodic data refresh."""
    window, _as_of, today = _scene_request(request)

    def choice(name, allowed, default):
        try:
            value = int(request.GET.get(name, default))
        except (TypeError, ValueError):
            return default
        return value if value in allowed else default

    rotate = choice("rotate", {value for value, _label in ROTATIONS}, DEFAULT_ROTATE)
    refresh = choice("refresh", {value for value, _label in REFRESHES}, DEFAULT_REFRESH)
    theme = request.GET.get("theme") if request.GET.get("theme") in {"dark", "light"} else "dark"
    scene = services.build_scene(request.user, window, today)
    context = _page_context(request, scene, window, today, today)
    context.update({"rotate": rotate, "refresh": refresh, "theme": theme, "kiosk": True})
    context["config"].update({"kiosk": True, "refresh": refresh, "rotate": rotate, "window": window})
    return render(request, "pro/command_center/kiosk.html", context)
