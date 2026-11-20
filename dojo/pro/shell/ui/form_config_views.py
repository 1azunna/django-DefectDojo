"""
Settings > UI Defaults > Form Configuration (P5 5.4), superusers only. Thin views over ``dojo.pro.shell.form_config``.

GET renders one form's field list (``?form=<key>``); POST saves that form (``action=save``) or deletes its row
(``action=reset``, Reset to Defaults). Only the forms and fields of ``form_config.FORMS`` are accepted: an unknown
form is 404 and a posted value for a field outside the form's list is refused.
"""
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods

from dojo.pro.shell import form_config
from dojo.pro.shell.constants import (
    MAX_FORM_CONFIG_BODY,
    MAX_FORM_DEFAULT_LENGTH,
    MAX_FORM_HELP_LENGTH,
    MAX_FORM_LABEL_LENGTH,
)

_ROW_KEY = re.compile(r"^(state|label|help|default)_(.+)$")
DEFAULT_FORM = "finding"


def _too_large(request):
    try:
        length = int(request.headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > MAX_FORM_CONFIG_BODY:
        return HttpResponse(_("Request too large."), status=413)
    return None


def _rows_for_page(form_key, rows, errors):
    """The page's rows: the configuration's values next to what the field may do, and its error if any."""
    meta = {row["name"]: row for row in form_config.field_rows(form_key)}
    out = []
    for row in rows:
        spec = meta[row["name"]]
        states = [s for s in form_config.STATES if not (spec["boolean"] and s == form_config.STATE_REQUIRED)]
        out.append({**row, **{k: spec[k] for k in ("label", "kind", "boolean", "accepts_default")},
                    "custom_label": row["label"], "error": errors.get(row["name"]),
                    "states": [(s, form_config.STATE_LABELS[s]) for s in states],
                    "default": "" if row["default"] in {"", None} else
                    ("true" if row["default"] is True else "false" if row["default"] is False else row["default"])})
    return out


def _render(request, form_key, *, rows=None, expand=None, errors=None, status=200):
    saved = form_config.customized_counts()
    config = form_config.configuration(form_key)
    if rows is None:
        rows = config["fields"] if config else form_config.default_rows(form_key)
    if expand is None:
        expand = bool(config and config["expand_optional"])
    row = saved.get(form_key)
    context = {
        "forms": [{"key": key, "label": spec.label, "row": saved.get(key)} for key, spec in form_config.FORMS.items()],
        "form_key": form_key,
        "form_label": form_config.FORMS[form_key].label,
        "saved": row,
        "rows": _rows_for_page(form_key, rows, errors or {}),
        "not_configurable": form_config.not_configurable(form_key),
        "expand_optional": expand,
        "errors": errors or {},
        "unavailable": form_config.UNAVAILABLE,
        "max_label": MAX_FORM_LABEL_LENGTH,
        "max_help": MAX_FORM_HELP_LENGTH,
        "max_default": MAX_FORM_DEFAULT_LENGTH,
    }
    return render(request, "pro/shell/form_configuration.html", context, status=status)


def _submitted_rows(post):
    """The posted rows in the posted order; a value for a field not in that order is refused."""
    order = post.getlist("field")
    rows = [{"name": name, "state": post.get(f"state_{name}", ""), "label": post.get(f"label_{name}", ""),
             "help_text": post.get(f"help_{name}", ""), "default": post.get(f"default_{name}", "")}
            for name in order]
    listed = set(order)
    for key in post:
        match = _ROW_KEY.match(key)
        if match and match.group(2) not in listed:
            raise form_config.FormConfigError({"form": _("Unknown field: %(name)s") % {"name": match.group(2)[:100]}})
    return rows


@login_required
@require_http_methods(["GET", "POST"])
def form_configuration(request):
    if not request.user.is_superuser:
        return render(request, "403.html", {}, status=403)  # PermissionDenied would render OSS's 400
    if request.method == "GET":
        form_key = request.GET.get("form") or DEFAULT_FORM
        if form_key not in form_config.FORMS:
            raise Http404
        return _render(request, form_key)

    if (too_large := _too_large(request)) is not None:
        return too_large
    form_key = request.POST.get("form", "")
    if form_key not in form_config.FORMS:
        raise Http404
    url = f"{reverse('pro_form_configuration')}?form={form_key}"
    label = form_config.FORMS[form_key].label
    if request.POST.get("action") == "reset":
        form_config.reset_configuration(request.user, form_key)
        messages.success(request, _("The %(form)s form is back to its defaults.") % {"form": label})
        return HttpResponseRedirect(url)
    expand = request.POST.get("expand_optional") == "on"
    rows = []
    try:
        rows = _submitted_rows(request.POST)
        form_config.save_configuration(request.user, form_key, rows, expand_optional=expand)
    except form_config.FormConfigError as e:
        return _render(request, form_key, rows=form_config.normalize(form_key, rows), expand=expand,
                       errors=e.errors, status=400)
    messages.success(request, _("The %(form)s form configuration was saved.") % {"form": label})
    return HttpResponseRedirect(url)
