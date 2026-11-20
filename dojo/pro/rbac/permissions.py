"""
Action -> permission id (build plan §2.2, "the noun problem").

OSS call sites mostly pass action strings ("view", "edit", "add", ...) rather than ``Permissions`` ids, because OSS
authorization ignores the noun. Roles are noun-specific, so RBAC derives the id from (object type, action):

- A ``Permissions`` member, its int, or its name ("Product_Edit") is used as-is, except ``Permissions.Risk_Acceptance``
  (1208), which no Pro role carries: it maps to Engagement_Edit (1206), where OSS sent it (``permission_to_action``
  makes it an Edit on the engagement).
- An action string or ``Action`` maps through ``OBJECT_ACTIONS`` by the object's class. A pair the table has no id for
  (for example "import" on a Finding_Group, or "superuser_only" anywhere) resolves to None, which denies.

The "add" ambiguity: "add" on a parent means "create a child", and the table names one canonical child per parent
(Product -> Engagement_Add 1203, Test -> Finding_Add 1403, Finding -> Note_Add 1803, ...). A template that guards a
different child with ``has_object_permission:"add"`` (for example "Add Tracking File" on an asset, whose own id is
2603) is checked against the canonical child's id. Every built-in role that has 1203 also has 2603 except
API_Importer, which never reaches those pages, so the imprecision grants or denies nothing a built-in role would not.
The precise fix is to pass ``Permissions`` ids at those call sites (Pro templates only; OSS templates stay as they
are); it is a recorded follow-up, not part of R1a.

Membership rows are checked on their parent object (``MEMBERSHIP_ACTIONS``); see ``resolver``.
"""
from dojo.authorization.roles_permissions import Action, Permissions
from dojo.location.models import AbstractLocation, Location
from dojo.models import (
    App_Analysis,
    Endpoint,
    Engagement,
    Finding,
    Finding_Group,
    Languages,
    Product,
    Product_API_Scan_Configuration,
    Product_Type,
    Risk_Acceptance,
    Test,
)

P = Permissions

_LOCATION = {Action.View: P.Location_View, Action.Edit: P.Location_Edit, Action.Delete: P.Location_Delete,
             Action.Add: P.Location_Add}

# (classes, {action: permission}), matched with isinstance in order. The Dojo_Group row is matched by class name in
# OBJECT_ACTIONS_BY_NAME, because both the dojo shell and pro_rbac's adopted model represent a group.
OBJECT_ACTIONS = (
    ((Product_Type,), {
        Action.View: P.Product_Type_View, Action.Edit: P.Product_Type_Edit, Action.Delete: P.Product_Type_Delete,
        Action.Add: P.Product_Type_Add_Product, Action.Import: P.Import_Scan_Result,
        Action.StaffOnly: P.Product_Type_Manage_Members,
    }),
    ((Product,), {
        Action.View: P.Product_View, Action.Edit: P.Product_Edit, Action.Delete: P.Product_Delete,
        Action.Add: P.Engagement_Add, Action.Import: P.Import_Scan_Result, Action.StaffOnly: P.Product_Manage_Members,
    }),
    ((Engagement,), {
        Action.View: P.Engagement_View, Action.Edit: P.Engagement_Edit, Action.Delete: P.Engagement_Delete,
        Action.Add: P.Test_Add, Action.Import: P.Import_Scan_Result,
    }),
    ((Test,), {
        Action.View: P.Test_View, Action.Edit: P.Test_Edit, Action.Delete: P.Test_Delete, Action.Add: P.Finding_Add,
        Action.Import: P.Import_Scan_Result,
    }),
    ((Finding,), {
        Action.View: P.Finding_View, Action.Edit: P.Finding_Edit, Action.Delete: P.Finding_Delete,
        Action.Add: P.Note_Add, Action.Import: P.Import_Scan_Result,
    }),
    ((Finding_Group,), {
        Action.View: P.Finding_Group_View, Action.Edit: P.Finding_Group_Edit, Action.Delete: P.Finding_Group_Delete,
        Action.Add: P.Finding_Group_Add,
    }),
    ((Risk_Acceptance,), {
        Action.View: P.Engagement_View, Action.Edit: P.Engagement_Edit, Action.Delete: P.Engagement_Delete,
    }),
    ((Location, AbstractLocation, Endpoint), _LOCATION),
    ((Languages,), {
        Action.View: P.Language_View, Action.Edit: P.Language_Edit, Action.Delete: P.Language_Delete,
        Action.Add: P.Language_Add,
    }),
    ((App_Analysis,), {
        Action.View: P.Technology_View, Action.Edit: P.Technology_Edit, Action.Delete: P.Technology_Delete,
        Action.Add: P.Technology_Add,
    }),
    ((Product_API_Scan_Configuration,), {
        Action.View: P.Product_API_Scan_Configuration_View, Action.Edit: P.Product_API_Scan_Configuration_Edit,
        Action.Delete: P.Product_API_Scan_Configuration_Delete, Action.Add: P.Product_API_Scan_Configuration_Add,
    }),
)

OBJECT_ACTIONS_BY_NAME = {
    "Dojo_Group": {
        Action.View: P.Group_View, Action.Edit: P.Group_Edit, Action.Delete: P.Group_Delete,
        Action.StaffOnly: P.Group_Manage_Members,
    },
}

# Membership rows, by class name (dojo shell or pro_rbac model): (parent attribute, {action: permission on the
# parent}). Self-removal is handled in the resolver.
MEMBERSHIP_ACTIONS = {
    "Product_Member": ("product", {
        Action.View: P.Product_View, Action.Delete: P.Product_Member_Delete, Action.Edit: P.Product_Manage_Members,
        Action.Add: P.Product_Manage_Members, Action.StaffOnly: P.Product_Manage_Members,
    }),
    "Product_Type_Member": ("product_type", {
        Action.View: P.Product_Type_View, Action.Delete: P.Product_Type_Member_Delete,
        Action.Edit: P.Product_Type_Manage_Members, Action.Add: P.Product_Type_Manage_Members,
        Action.StaffOnly: P.Product_Type_Manage_Members,
    }),
    "Product_Group": ("product", {
        Action.View: P.Product_Group_View, Action.Delete: P.Product_Group_Delete, Action.Edit: P.Product_Group_Edit,
        Action.Add: P.Product_Group_Add, Action.StaffOnly: P.Product_Group_Edit,
    }),
    "Product_Type_Group": ("product_type", {
        Action.View: P.Product_Type_Group_View, Action.Delete: P.Product_Type_Group_Delete,
        Action.Edit: P.Product_Type_Group_Edit, Action.Add: P.Product_Type_Group_Add,
        Action.StaffOnly: P.Product_Type_Group_Edit,
    }),
    "Dojo_Group_Member": ("group", {
        Action.View: P.Group_View, Action.Delete: P.Group_Member_Delete, Action.Edit: P.Group_Manage_Members,
        Action.Add: P.Group_Manage_Members, Action.StaffOnly: P.Group_Manage_Members,
    }),
}

# Global checks (``user_has_global_permission``): "add" means "add an organization"; the others ask whether a global
# role grants the asset-level id everywhere.
GLOBAL_ACTIONS = {
    Action.Add: P.Product_Type_Add,
    Action.View: P.Product_View,
    Action.Edit: P.Product_Edit,
    Action.Delete: P.Product_Delete,
    Action.Import: P.Import_Scan_Result,
}


def _exact(permission):
    """The permission id when ``permission`` names one exactly (member, int or member name), else None."""
    if isinstance(permission, Action):
        return None
    if isinstance(permission, int):
        value = int(permission)
    elif isinstance(permission, str):
        member = Permissions.__members__.get(permission)
        if member is None:
            return None
        value = int(member)
    else:
        return None
    if value == P.Risk_Acceptance:
        return int(P.Engagement_Edit)
    return value


def _action(permission):
    try:
        return Action(permission)
    except ValueError:
        return None


def object_actions(obj_or_model):
    """The {action: permission} map for a model instance or class, or None for a class RBAC does not cover."""
    cls = obj_or_model if isinstance(obj_or_model, type) else type(obj_or_model)
    for classes, actions in OBJECT_ACTIONS:
        if issubclass(cls, classes):
            return actions
    return OBJECT_ACTIONS_BY_NAME.get(cls.__name__)


def resolve(obj_or_model, permission):
    """The permission id a check of ``permission`` on ``obj_or_model`` needs, or None (deny)."""
    exact = _exact(permission)
    if exact is not None:
        return exact
    action = _action(permission)
    if action is None:
        return None
    actions = object_actions(obj_or_model) or {}
    value = actions.get(action)
    return int(value) if value is not None else None


def resolve_membership(obj, permission):
    """(parent attribute, permission id on the parent) for a membership row, or None when it is not one."""
    entry = MEMBERSHIP_ACTIONS.get(type(obj).__name__)
    if entry is None:
        return None
    parent_attr, actions = entry
    exact = _exact(permission)
    if exact is not None:
        return parent_attr, exact
    action = _action(permission)
    value = actions.get(action) if action is not None else None
    return parent_attr, (int(value) if value is not None else None)


def resolve_global(permission):
    """The permission id a global check of ``permission`` needs, or None (deny)."""
    exact = _exact(permission)
    if exact is not None:
        return exact
    action = _action(permission)
    value = GLOBAL_ACTIONS.get(action) if action is not None else None
    return int(value) if value is not None else None
