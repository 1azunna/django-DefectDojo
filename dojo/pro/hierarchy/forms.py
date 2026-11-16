"""
The Parent Asset and Move Children Along fields of the OSS New / Edit Asset form (``dojo.product.ui.forms.ProductForm``
calls ``add_fields``, ``clean`` and ``save``; each call is one ``Pro:`` line there).

The form has no user argument, so the user comes from crum, as for its Organization choices. Parent Asset is a
remote-search picker: the page holds only the current parent (or none), and hierarchy-form.js loads one page of the
assets the user may edit in the chosen Organization (``queries.link_options``: never the asset itself or its
descendants), asking again while the user types and when the Organization changes. The submitted id is checked by
``services.validate_parent`` under the hierarchy statement timeout, and saved through ``services.set_parent``, which
checks the rules again under the Organization lock.
"""
from crum import get_current_request, get_current_user
from django import forms
from django.contrib import messages
from django.db import transaction
from django.templatetags.static import static
from django.urls import reverse
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from dojo.pro.hierarchy import queries, services
from dojo.pro.hierarchy.models import AssetLink, Relationship

PARENT = "pro_parent"
MOVE_CHILDREN = "pro_move_children"


class ParentAssetSelect(forms.Select):

    """The picker's select (only the current choice is rendered), plus the script that loads the options."""

    def render(self, name, value, attrs=None, renderer=None):
        html = super().render(name, value, attrs=attrs, renderer=renderer)
        script = format_html('<script src="{}" defer></script>', static("dojo/js/pro/hierarchy-form.js"))
        return mark_safe(html + script)


class ParentAssetField(forms.Field):

    """An asset id or None; which ids are allowed is decided by ``services.validate_parent`` in ``clean``."""

    widget = ParentAssetSelect

    def to_python(self, value):
        if value in self.empty_values:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            raise forms.ValidationError(_("Select a valid choice. That choice is not one of the available choices."),
                                        code="invalid_choice") from None


def _current_parent(product):
    if not product.pk:
        return None
    return AssetLink.objects.filter(relationship=Relationship.PARENT, target_id=product.pk).values_list(
        "source_id", flat=True).first()


def add_fields(form):
    user = get_current_user()
    product = form.instance
    current = _current_parent(product)
    field = ParentAssetField(
        label=_("Parent Asset"), required=False,
        help_text=_("The asset this one is nested under. It must be in the same organization."),
        widget=ParentAssetSelect(attrs={"data-pro-parent-asset": "true",
                                        "data-options-url": reverse("pro_asset_hierarchy_options"),
                                        "data-node": product.pk or ""}))
    choices = [("", _("Select Asset"))]
    named = dict(queries.viewable_products(user).filter(id=current).values_list("id", "name")) if current else {}
    if current is not None:
        field.initial = current
        if not queries.editable_ids(user, [current]):
            # A parent the user cannot edit is kept as it is: the field is locked, never cleared (save() skips it);
            # a parent the user cannot even see is not named at all.
            field.disabled = True
            field.help_text = _("You cannot change the parent asset: you are not allowed to edit the current one.")
            if current not in named:
                field.initial = None
        choices += list(named.items())
    elif not product.pk:
        request = get_current_request()
        wanted = request.GET.get("parent") if request is not None else None
        if wanted and wanted.isdigit() and queries.editable_ids(user, [int(wanted)]):
            field.initial = int(wanted)
            choices += list(queries.viewable_products(user).filter(id=int(wanted)).values_list("id", "name"))
    field.widget.choices = choices
    fields = list(form.fields.items())
    at = next((i + 1 for i, (key, _f) in enumerate(fields) if key == "prod_type"), len(fields))
    fields.insert(at, (PARENT, field))
    if product.pk and queries.has_children(product.pk):
        fields.insert(at + 1, (MOVE_CHILDREN, forms.BooleanField(
            label=_("Move Children Along"), required=False, initial=True,
            help_text=_("When this asset moves to another organization, the assets nested under it move too. "
                        "Unchecked, they stay behind as top-level assets."))))
    form.fields = dict(fields)


def clean(form, cleaned_data):
    user = get_current_user()
    product = form.instance
    organization = cleaned_data.get("prod_type")
    parent_id = cleaned_data.get(PARENT)
    moving = bool(product.pk and organization is not None and product.prod_type_id
                  and organization.id != product.prod_type_id)
    if moving and parent_id is not None and parent_id == _current_parent(product):
        # The old parent stays behind: the move removes that link (Pro), so it is not an error here.
        parent_id = None
    parent = None
    if not form.fields[PARENT].disabled and parent_id is not None:
        try:
            with queries.statement_timeout():
                parent = services.validate_parent(product, parent_id, organization.id if organization else None,
                                                  user=user)
        except queries.ReadTimeoutError:
            form.add_error(PARENT, _("Checking the parent asset took too long. Try again."))
        except services.HierarchyError as error:
            form.add_error(PARENT, error.detail)
    if PARENT in cleaned_data:
        cleaned_data[PARENT] = parent
    move_children = bool(cleaned_data.get(MOVE_CHILDREN)) if MOVE_CHILDREN in form.fields else False
    if moving:
        try:
            services.check_organization_move(product, organization.id, move_children=move_children, user=user)
        except services.HierarchyError as error:
            form.add_error(MOVE_CHILDREN if move_children and MOVE_CHILDREN in form.fields else "prod_type",
                           _move_refused(user, error))
        # Read by the Product post_save receiver: the subtree follows the asset only when asked to.
        product._pro_hierarchy_move_children = move_children
    return cleaned_data


def _move_refused(user, error):
    """The form error for a refused Organization move: who blocks it, named only when the user may see it."""
    name = queries.viewable_products(user).filter(id=error.product).values_list("name", flat=True).first() \
        if error.product else None
    if name is None:
        return error.detail
    return _("%(detail)s Moving this asset would change the hierarchy of %(name)s, which you are not allowed to edit, "
             "so nothing was saved.") % {"detail": error.detail, "name": name}


def saving():
    """
    The transaction ProductForm.save runs in: an Organization move is then checked under the Organization row locks
    (taken by the Product pre_save receiver), saved and cleaned up before anything commits; a refusal saves nothing.
    """
    return transaction.atomic()


def save(form):
    """After the asset is saved: apply Parent Asset through the services (the rules are checked again there)."""
    field = form.fields.get(PARENT)
    if field is None or field.disabled:
        return
    product = form.instance
    if not product.pk:
        return
    wanted = form.cleaned_data.get(PARENT)
    if (wanted.id if wanted else None) == _current_parent(product):
        return
    try:
        services.set_parent(product, wanted, user=get_current_user())
    except services.HierarchyError as error:
        # Checked in clean(); only a concurrent change gets here. The asset itself is saved.
        request = get_current_request()
        if request is not None:
            messages.add_message(request, messages.ERROR, error.detail, extra_tags="alert-danger")
