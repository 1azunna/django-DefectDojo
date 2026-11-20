"""Settings > UI Defaults > Sidebar Presets (P5 5.3). Thin views over ``dojo.pro.shell.presets``."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.pro.shell import defaults, presets, services
from dojo.pro.shell.constants import MAX_PRESET_DESCRIPTION_LENGTH, MAX_PRESET_NAME_LENGTH

DOCS_URL = "https://docs.defectdojo.com/navigation/pro__sidebar_presets/"


def _parse_id(raw):
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _usable_or_404(user, preset_id):
    preset = presets.get_usable(user, preset_id)
    if preset is None:
        raise Http404
    return preset


def _hidden_from_post(post, stored=()) -> list[str]:
    """
    The editor lists every toggleable entry (``listed``) and submits the shown ones; the rest are hidden. Stored keys
    the editor did not list (an entry whose page this instance does not serve) are kept.
    """
    listed = post.getlist("listed")
    shown = set(post.getlist("shown"))
    return [key for key in listed if key not in shown] + [key for key in stored if key not in set(listed)]


def _read_only_mode() -> bool:
    from dojo.utils import get_system_setting  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return bool(get_system_setting("read_only_mode"))


def _render(request, *, preset=None, creating=False, form=None, errors=None, status=200):
    user = request.user
    listed = presets.usable_presets(user)
    current_choice = services.get_shell_prefs(user)["sidebar_preset"]
    editable = creating or (preset is not None and presets.can_edit(user, preset))
    if form is None:
        form = {
            "name": preset.name if preset else "",
            "description": preset.description if preset else "",
            "is_shared": bool(preset and preset.is_shared),
            "hidden": set(preset.hidden_keys if preset and isinstance(preset.hidden_keys, list) else []),
        }
    # Entries added to the sidebar since the preset was last saved (Pro's "New Since Last Saved").
    known = preset.known_keys if preset is not None and isinstance(preset.known_keys, list) else ()
    read_only_mode = _read_only_mode()
    customization_locked = defaults.is_restricted(user)
    editable = editable and not customization_locked
    context = {
        "presets": listed,
        "preset": preset,
        "creating": creating,
        "editable": editable and not read_only_mode,
        "read_only_mode": read_only_mode,
        "customization_locked": customization_locked,
        "restricted_message": defaults.RESTRICTED_MESSAGE,
        "can_share": presets.can_share(user),
        "current_choice": current_choice,
        "form": form,
        "errors": errors or {},
        "editor": presets.editor_sections(user, form["hidden"], known) if (preset is not None or creating) else None,
        "docs_url": DOCS_URL,
        "max_name": MAX_PRESET_NAME_LENGTH,
        "max_description": MAX_PRESET_DESCRIPTION_LENGTH,
    }
    return render(request, "pro/shell/sidebar_presets.html", context, status=status)


def _form_from_post(post) -> dict:
    return {
        "name": post.get("name", ""),
        "description": post.get("description", ""),
        "is_shared": post.get("is_shared") == "on",
        "hidden": set(_hidden_from_post(post)),
    }


def _error_dict(error: presets.SidebarPresetError) -> dict:
    return {error.field or "form": str(error)}


@login_required
@require_http_methods(["GET", "POST"])
def sidebar_presets(request):
    """GET lists the presets (``?new=1`` opens an empty editor); POST creates one."""
    if request.method == "GET":
        return _render(request, creating=request.GET.get("new") == "1")
    form = _form_from_post(request.POST)
    try:
        preset = presets.create_preset(request.user, name=form["name"], description=form["description"],
                                       is_shared=form["is_shared"], hidden_keys=_hidden_from_post(request.POST))
    except presets.SidebarPresetError as e:
        return _render(request, creating=True, form=form, errors=_error_dict(e), status=400)
    messages.add_message(request, messages.SUCCESS,
                         _('Sidebar preset "%(name)s" was created successfully.') % {"name": preset.name},
                         extra_tags="alert-success")
    return HttpResponseRedirect(reverse("pro_sidebar_preset", args=[preset.pk]))


@login_required
@require_http_methods(["GET", "POST"])
def sidebar_preset(request, preset_id):
    """GET opens the editor for a preset the user can see (read-only unless they may edit it); POST saves it."""
    preset = _usable_or_404(request.user, preset_id)
    if request.method == "GET":
        return _render(request, preset=preset)
    form = _form_from_post(request.POST)
    try:
        stored = preset.hidden_keys if isinstance(preset.hidden_keys, list) else []
        presets.update_preset(request.user, preset, name=form["name"], description=form["description"],
                              is_shared=form["is_shared"] if presets.can_share(request.user) else None,
                              hidden_keys=_hidden_from_post(request.POST, stored))
    except presets.SidebarPresetError as e:
        preset.refresh_from_db()
        return _render(request, preset=preset, form=form, errors=_error_dict(e), status=400)
    messages.add_message(request, messages.SUCCESS,
                         _('Sidebar preset "%(name)s" was updated successfully.') % {"name": preset.name},
                         extra_tags="alert-success")
    return HttpResponseRedirect(reverse("pro_sidebar_preset", args=[preset.pk]))


@login_required
@require_POST
def sidebar_preset_delete(request, preset_id):
    preset = _usable_or_404(request.user, preset_id)
    name = preset.name
    try:
        presets.delete_preset(request.user, preset)
    except presets.SidebarPresetError as e:
        messages.add_message(request, messages.ERROR, str(e), extra_tags="alert-danger")
        return HttpResponseRedirect(reverse("pro_sidebar_preset", args=[preset.pk]))
    messages.add_message(request, messages.SUCCESS,
                         _('Sidebar preset "%(name)s" was deleted successfully.') % {"name": name},
                         extra_tags="alert-success")
    return HttpResponseRedirect(reverse("pro_sidebar_presets"))


@login_required
@require_POST
def sidebar_preset_duplicate(request, preset_id):
    preset = _usable_or_404(request.user, preset_id)
    try:
        copy = presets.duplicate_preset(request.user, preset, name=request.POST.get("name"))
    except presets.SidebarPresetError as e:
        messages.add_message(request, messages.ERROR, str(e), extra_tags="alert-danger")
        return HttpResponseRedirect(reverse("pro_sidebar_preset", args=[preset.pk]))
    messages.add_message(request, messages.SUCCESS, _("Sidebar preset duplicated."), extra_tags="alert-success")
    return HttpResponseRedirect(reverse("pro_sidebar_preset", args=[copy.pk]))


@login_required
@require_POST
def sidebar_preset_use(request):
    """Apply a preset to the caller's own sidebar (``preset`` empty: the full sidebar). The Profile picker posts here."""
    raw = request.POST.get("preset", "")
    preset = None
    if raw:
        preset_id = _parse_id(raw)
        preset = presets.get_usable(request.user, preset_id) if preset_id else None
        if preset is None:
            raise Http404
    try:
        presets.use_preset(request.user, preset)
    except services.ShellPrefsError as e:
        messages.add_message(request, messages.ERROR, str(e), extra_tags="alert-danger")
    else:
        if preset is None:
            messages.add_message(request, messages.SUCCESS, _("The sidebar shows every entry again."),
                                 extra_tags="alert-success")
        else:
            messages.add_message(request, messages.SUCCESS,
                                 _('Sidebar preset "%(name)s" now shapes the sidebar.') % {"name": preset.name},
                                 extra_tags="alert-success")
    target = reverse("pro_sidebar_preset", args=[preset.pk]) if preset else reverse("pro_sidebar_presets")
    back = _parse_id(request.POST.get("back"))
    if back and presets.get_usable(request.user, back):
        target = reverse("pro_sidebar_preset", args=[back])
    return HttpResponseRedirect(target)
