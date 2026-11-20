"""
The permissions catalog the Roles page and ``GET /api/v2/roles/permissions_catalog/`` serve (identity.md "RBAC mode
with Roles and Groups pages"), in Pro's shape, built from OSS ``Permissions`` ids only.

Rows follow the Pro demo (captured read-only 2026-11-20): each row is one object with its actions; the row's gate is
its View action, or Manage where the row has no View (the member rows). A row's other permissions need the gate, and
the server refuses a set that holds one without it (``validate``). Rows with no View action (Note, Benchmark: view is
inherited from the parent) have no gate. Organization Add (1008, "add an organization") is a global-scope id, as in
the built-in Maintainer and Owner sets, and like Pro it is not gated by the row's View: it is the one id stored with
scope 2.

Omitted (this fork has no permission id for them, or nothing checks the id):
- Risk Acceptance row (Pro ids 100402-100407): risk acceptances follow their engagement's permissions here.
- Every Global Feature row (Generated Report, Connector, Sensei, Asset Hierarchy, Version Manager, Tuner, Dedupe
  Pool, Universal Parser, Mitigation Policy, Audit Log, Metering, Threat Model, Recommendation, Form Configuration,
  Sidebar Preset): their ids are Pro-only. Version Manager, Tuner, Universal Parser, Metering, Threat Model and
  Recommendation are features this fork lacks; the others exist but their pages check superuser or a Django
  configuration permission, never a role id, so a row would grant nothing.
- Group Content (Rule, Report Template, Service User, Integration) and Configuration Permissions rows: Pro-only ids;
  configuration permissions stay Django permissions here (build plan §2.3 option A).
- Additional Permissions other than 1106, 1404 and 1802 (Review Findings, PAIN, Approve Risk Acceptances, the Share
  permissions, Manage Custom Fields): Pro-only ids.
"""
from dojo.authorization.roles_permissions import Permissions
from dojo.labels import get_labels
from dojo.pro.rbac.builtins import GLOBAL, OBJECT

P = Permissions

# (group, label key, [(permission, action)], view_help). Label keys "org"/"asset" follow the instance's labels.
OBJECT_ROWS = (
    ("Product_Type", "orgs", ((P.Product_Type_View, "View"), (P.Product_Type_Add, "Add"),
                              (P.Product_Type_Edit, "Edit"), (P.Product_Type_Delete, "Delete")), None),
    ("Product", "asset", ((P.Product_View, "View"), (P.Product_Type_Add_Product, "Add"), (P.Product_Edit, "Edit"),
                          (P.Product_Delete, "Delete")), None),
    ("Engagement", "Engagement", ((P.Engagement_View, "View"), (P.Engagement_Add, "Add"),
                                  (P.Engagement_Edit, "Edit"), (P.Engagement_Delete, "Delete")), None),
    ("Test", "Test", ((P.Test_View, "View"), (P.Test_Add, "Add"), (P.Test_Edit, "Edit"),
                      (P.Test_Delete, "Delete")), None),
    ("Finding", "Finding", ((P.Finding_View, "View"), (P.Finding_Add, "Add"), (P.Finding_Edit, "Edit"),
                            (P.Finding_Delete, "Delete")), None),
    ("Finding_Group", "Finding Group", ((P.Finding_Group_View, "View"), (P.Finding_Group_Add, "Add"),
                                        (P.Finding_Group_Edit, "Edit"), (P.Finding_Group_Delete, "Delete")), None),
    ("Location", "Location", ((P.Location_View, "View"), (P.Location_Add, "Add"), (P.Location_Edit, "Edit"),
                              (P.Location_Delete, "Delete")), None),
    ("Component", "Component", ((P.Component_View, "View"),), None),
    ("Note", "Note", ((P.Note_Add, "Add"), (P.Note_Edit, "Edit"), (P.Note_Delete, "Delete")),
     "View for Notes is granted by having View on the note's parent Engagement, Test, or Finding."),
    ("Benchmark", "Benchmark", ((P.Benchmark_Edit, "Edit"), (P.Benchmark_Delete, "Delete")),
     "View for Benchmarks is granted by having View on the parent {asset}."),
    ("Language", "Language", ((P.Language_View, "View"), (P.Language_Add, "Add"), (P.Language_Edit, "Edit"),
                              (P.Language_Delete, "Delete")), None),
    ("Technology", "Technology", ((P.Technology_View, "View"), (P.Technology_Add, "Add"),
                                  (P.Technology_Edit, "Edit"), (P.Technology_Delete, "Delete")), None),
    ("Product_API_Scan_Configuration", "{asset} API Scan Configuration", (
        (P.Product_API_Scan_Configuration_View, "View"), (P.Product_API_Scan_Configuration_Add, "Add"),
        (P.Product_API_Scan_Configuration_Edit, "Edit"), (P.Product_API_Scan_Configuration_Delete, "Delete")), None),
    ("Product_Tracking_Files", "{asset} Tracking Files", (
        (P.Product_Tracking_Files_View, "View"), (P.Product_Tracking_Files_Add, "Add"),
        (P.Product_Tracking_Files_Edit, "Edit"), (P.Product_Tracking_Files_Delete, "Delete")), None),
    ("Group", "Group", ((P.Group_View, "View"), (P.Group_Edit, "Edit"), (P.Group_Delete, "Delete")), None),
)

GROUP_MEMBER_ROWS = (
    ("Product_Type_Group", "{org} Group", (
        (P.Product_Type_Group_View, "View"), (P.Product_Type_Group_Add, "Add"),
        (P.Product_Type_Group_Add_Owner, "Add_Owner"), (P.Product_Type_Group_Edit, "Edit"),
        (P.Product_Type_Group_Delete, "Delete")), None),
    ("Product_Group", "{asset} Group", (
        (P.Product_Group_View, "View"), (P.Product_Group_Add, "Add"), (P.Product_Group_Add_Owner, "Add_Owner"),
        (P.Product_Group_Edit, "Edit"), (P.Product_Group_Delete, "Delete")), None),
    ("Product_Type_Member", "{org} Member", (
        (P.Product_Type_Member_Delete, "Delete"), (P.Product_Type_Manage_Members, "Manage"),
        (P.Product_Type_Member_Add_Owner, "Add_Owner")), None),
    ("Product_Member", "{asset} Member", (
        (P.Product_Member_Delete, "Delete"), (P.Product_Manage_Members, "Manage"),
        (P.Product_Member_Add_Owner, "Add_Owner")), None),
    ("Group_Member", "Group Member", (
        (P.Group_Member_Delete, "Delete"), (P.Group_Manage_Members, "Manage"), (P.Group_Add_Owner, "Add_Owner")),
     None),
)

STANDALONE = (
    (P.Product_Configure_Notifications, "Configure {asset} Notifications",
     ("Configure which notifications a single {asset} sends and to which channels (e.g. Slack or email alerts on "
      "scan completion, new findings, or SLA breaches).")),
    (P.Import_Scan_Result, "Import Scan Result",
     ("Import and re-import scan results into engagements and tests, creating and updating findings from uploaded "
      "scanner reports.")),
    (P.Note_View_History, "View Note History",
     "View the edit history of notes (who changed a note and when) on engagements, tests, and findings."),
)

# Global-scope ids: they apply only to a role held as a global role, and carry no gate.
GLOBAL_ONLY = frozenset({int(P.Product_Type_Add)})


def _gate(permissions):
    by_action = {action: int(permission) for permission, action in permissions}
    return by_action.get("View") or by_action.get("Manage")


def _gates():
    gates = {}
    for _group, _label, permissions, _help in (*OBJECT_ROWS, *GROUP_MEMBER_ROWS):
        gate = _gate(permissions)
        for permission, _action in permissions:
            if gate is not None and int(permission) != gate and int(permission) not in GLOBAL_ONLY:
                gates[int(permission)] = gate
    return gates


GATES = _gates()  # permission id -> the gate id it needs
SCOPES = {int(permission): (GLOBAL if int(permission) in GLOBAL_ONLY else OBJECT)
          for _group, _label, permissions, _help in (*OBJECT_ROWS, *GROUP_MEMBER_ROWS)
          for permission, _action in permissions}
SCOPES.update({int(permission): OBJECT for permission, _label, _help in STANDALONE})


def _labels():
    labels = get_labels()
    return {"org": str(labels.ORG_LABEL), "asset": str(labels.ASSET_LABEL), "orgs": str(labels.ORG_PLURAL_LABEL)}


def _fill(text, labels):
    return text.format(**labels) if text else text


def _row(group, label, permissions, view_help, labels):
    row = {
        "group": group,
        "label": labels[label] if label in labels else _fill(label, labels),
        "permissions": [{"value": int(p), "name": p.name, "label": p.name.replace("_", " "), "action": action}
                        for p, action in permissions],
    }
    if view_help:
        row["view_help"] = _fill(view_help, labels)
    return row


def catalog():
    labels = _labels()
    return {
        "object_permissions": [_row(*row, labels) for row in OBJECT_ROWS],
        "group_member_permissions": [_row(*row, labels) for row in GROUP_MEMBER_ROWS],
        "global_permissions": [],
        "standalone": [{"value": int(p), "name": p.name, "label": _fill(label, labels), "help": _fill(help_text, labels)}
                       for p, label, help_text in STANDALONE],
    }


def validate(pairs):
    """
    Problems with a set of (permission, scope) pairs, as messages: an id not in the catalog, a scope other than the
    id's own, or a permission without its row's gate. An empty list means the set may be saved.
    """
    problems = []
    granted = {permission for permission, _scope in pairs}
    for permission, scope in sorted(pairs):
        if permission not in SCOPES:
            problems.append(f"{permission} is not a permission a role can grant.")
        elif scope != SCOPES[permission]:
            problems.append(f"{permission} must have scope {SCOPES[permission]}.")
        elif permission in GATES and GATES[permission] not in granted:
            problems.append(f"{Permissions(permission).name} requires {Permissions(GATES[permission]).name}.")
    return problems


def normalize(items):
    """[{permission, scope?}] -> set of (permission, scope); a missing scope takes the id's own."""
    pairs = set()
    for item in items:
        permission = int(item["permission"])
        scope = item.get("scope")
        pairs.add((permission, int(scope) if scope is not None else SCOPES.get(permission, OBJECT)))
    return pairs
