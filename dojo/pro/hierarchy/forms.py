"""
The Parent Asset and Move Children Along fields of the OSS New / Edit Asset form (``dojo.product.ui.forms.ProductForm``
calls ``add_fields``, ``clean`` and ``save``; each call is one ``Pro:`` line there).

The form has no user argument, so the user comes from crum, as for its Organization choices. Parent Asset offers the
assets the user may edit, except the asset itself and its descendants; hierarchy-form.js shows only those of the
chosen Organization and keeps the field locked until one is chosen. The change is saved through ``services``, which
checks permissions and the rules again under the Organization lock.
"""
from crum import get_current_request, get_current_user
from django import forms
from django.contrib import messages
from django.db import transaction
from django.templatetags.static import static
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product
from dojo.pro.hierarchy import queries, services
from dojo.pro.hierarchy.models import AssetLink, Relationship
from dojo.product.queries import get_authorized_products

PARENT = "pro_parent"
MOVE_CHILDREN = "pro_move_children"


class ParentAssetSelect(forms.Select):

    """A select whose options carry their Organization, plus the script that filters them by the chosen one."""

    def __init__(self, *args, organizations=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.organizations = organizations or {}

    def create_option(self, name, value, label, selected, index, subindex=None, attrs=None):
        option = super().create_option(name, value, label, selected, index, subindex=subindex, attrs=attrs)
        key = getattr(value, "value", value)
        if key in self.organizations:
            option["attrs"]["data-organization"] = self.organizations[key]
        return option

    def render(self, name, value, attrs=None, renderer=None):
        html = super().render(name, value, attrs=attrs, renderer=renderer)
        script = format_html('<script src="{}" defer></script>', static("dojo/js/pro/hierarchy-form.js"))
        return mark_safe(html + script)


def _current_parent(product):
    if not product.pk:
        return None
    return AssetLink.objects.filter(relationship=Relationship.PARENT, target_id=product.pk).values_list(
        "source_id", flat=True).first()


def add_fields(form):
    user = get_current_user()
    product = form.instance
    excluded = {product.pk, *services.parent_descendants(product.pk)} if product.pk else set()
    choices = (get_authorized_products(Permissions.Product_Edit, user).exclude(id__in=[i for i in excluded if i])
               .order_by("name") if user is not None else Product.objects.none())
    organizations = dict(choices.values_list("id", "prod_type_id"))
    current = _current_parent(product)
    field = forms.ModelChoiceField(
        label=_("Parent Asset"), queryset=choices, required=False, empty_label=_("Select Asset"),
        help_text=_("The asset this one is nested under. It must be in the same organization."),
        widget=ParentAssetSelect(organizations=organizations, attrs={"data-pro-parent-asset": "true"}))
    if current is not None:
        field.initial = current
        if current not in organizations:
            # A parent the user cannot edit is kept as it is: the field is locked, never cleared (save() skips it).
            # A disabled field still validates its initial value, so the queryset must hold it; a parent the user
            # cannot even see is not named at all.
            field.disabled = True
            field.help_text = _("You cannot change the parent asset: you are not allowed to edit the current one.")
            if queries.viewable_products(user).filter(id=current).exists():
                field.queryset = Product.objects.filter(id__in=[current, *organizations]).order_by("name")
            else:
                field.initial = None
    elif not product.pk:
        request = get_current_request()
        wanted = request.GET.get("parent") if request is not None else None
        if wanted and wanted.isdigit() and int(wanted) in organizations:
            field.initial = int(wanted)
    fields = list(form.fields.items())
    at = next((i + 1 for i, (key, _f) in enumerate(fields) if key == "prod_type"), len(fields))
    fields.insert(at, (PARENT, field))
    if product.pk and services.parent_descendants(product.pk):
        fields.insert(at + 1, (MOVE_CHILDREN, forms.BooleanField(
            label=_("Move Children Along"), required=False, initial=True,
            help_text=_("When this asset moves to another organization, the assets nested under it move too. "
                        "Unchecked, they stay behind as top-level assets."))))
    form.fields = dict(fields)


def clean(form, cleaned_data):
    user = get_current_user()
    product = form.instance
    organization = cleaned_data.get("prod_type")
    parent = cleaned_data.get(PARENT)
    moving = bool(product.pk and organization is not None and product.prod_type_id
                  and organization.id != product.prod_type_id)
    if moving and parent is not None and parent.id == _current_parent(product):
        # The old parent stays behind: the move removes that link (Pro), so it is not an error here.
        cleaned_data[PARENT] = parent = None
    if form.fields[PARENT].disabled:
        parent = None
    elif parent is not None and organization is not None and parent.prod_type_id != organization.id:
        form.add_error(PARENT, services.cross_organization_message(Relationship.PARENT))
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
