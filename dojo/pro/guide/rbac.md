# RBAC mode (P4 4.2 → 4.3/4.4/4.5): build plan

The build plan for the RBAC programme, written from a read-only exploration of `dev` at 5c5906231 and then
updated with the owner's answers to its open questions (§6). Inputs: identity.md "RBAC mode with Roles and Groups
pages", the IMPLEMENTATION_GUIDE "RBAC mode" owner-decision row, the PRO-FEATURE-MAP "Owner answers (2026-11-20)"
blocks (the RBAC programme and the RBAC switch-over), and AGENTS.md "Fork: Pro feature apps". The Pro demo was not
queried again: the built-in permission sets and contracts in identity.md are already a capture of the live demo, and
nothing below depends on UI detail beyond them. File:line references are from that commit and shift as the code
changes; find each place by name.

Build status: R1a, R1b, R2, R3a, R3b and R4 (§5) are built in `dojo/pro/rbac/` (PROGRESS.md "RBAC core, R1a", "RBAC
start-up, switch-over and mirror, R1b", "RBAC Roles page and Roles API, R2", "RBAC membership and group services and
APIs, R3a", "RBAC Groups pages and member cards, R3b" and "RBAC identity integrations, R4"), and so is R5a, the
ownership and Access Administration half of R5 (PROGRESS "RBAC Unowned Content and Access Administration group parts,
R5a"), and R5b, View As (PROGRESS "RBAC View As User, R5b"). Where R1b, R2, R3a, R3b, R4 or R5 settled a question this
plan left open, or deviates from it, the section says so under "R1b:", "R2:", "R3a:", "R3b:", "R4:", "R5a:" or "R5b:".

Owner decisions (settled, not reopened here): `DD_PRO_RBAC_ENABLED` is read once at start-up, and unset means OSS
authorization exactly. The wire-in is a runtime shadow at the end of `ready()`, with no `Pro:` lines in
`dojo/authorization/`. Roles replace legacy access: each `authorized_users` entry becomes a **Reader** membership on
switch-over. Non-superuser staff become global **Maintainers**. `authorized_users` is kept in sync one-way from the
memberships. Stale pre-0268 rows are snapshotted, pruned when `authorized_users` does not back them, and capped at
Reader. The switch-over runs from the initializer or a management command, never from `ready()`. Custom roles are
allowed, written by superusers and built-in global Owners.

---

## 0. Findings that shape the design

1. **List scoping already has a plug-in point, so it needs no shadow.** All 30 `get_authorized_*` helpers in the
   per-module `queries.py` files look up their implementation through `dojo.authorization.query_filters.get_auth_filter(key)`
   when they are called. `register_auth_filter(key, fn, override=True)` replaces the OSS default whatever the
   `ready()` order (`query_filters.py:15-21`). RBAC lists go through the registry, not through module patching.
2. **Object checks have no such point.** `user_has_permission`, `user_has_global_permission`,
   `user_has_configuration_permission` and `user_is_superuser_or_global_owner` are plain functions bound by name into
   **76 loaded modules** (runtime scan below). These four are what the shadow must replace.
3. **The `_or_403` variants, the decorators and the template filters need no patching.** They call the leaf
   functions through `dojo.authorization.authorization`'s (or `template_filters`') module globals. If we patch the
   leaf in its source module and sweep every other binding, they follow automatically.
4. **OSS call sites mostly pass action strings, not permission ids.** In Python code there are 35 `"view"`, 22
   `"edit"`, 23 `"add"`, 6 `"delete"` and 5 `"import"`. In templates there are 180 `has_object_permission:"edit"`,
   60 `"delete"`, 54 `"add"`, 14 `"view"`, 14 `"import"` and 12 `"staff_only"`. Only about 35 distinct
   `Permissions.X` names are still used. To reach role granularity, RBAC has to derive the permission id from **(object
   type, action)**, and for `"add"` on a parent it has to guess which child is meant (§2.2).
5. **The membership tables exist in every database.** Upstream migrations 0107+ create them, and 0268 only flips
   their state to `managed=False` (`0268_release_authorization_to_pro.py:136-147`). No later migration drops them.
   Confirmed in the dev database: `dojo_role` (seeded 1 API_Importer, 2 Writer, 3 Maintainer, 4 Owner `is_owner`,
   5 Reader), `dojo_global_role`, `dojo_product_member`, `dojo_product_type_member`, `dojo_product_group`,
   `dojo_product_type_group`, `dojo_dojo_group`, `dojo_dojo_group_member`, all with their FKs. The member tables have
   no unique `(object, user)` constraint. Only `global_role.user` and `global_role.group` are UNIQUE.
6. **There are stale pre-0268 rows.** The dev database has `dojo_product_type_member` (pt1, user1, Owner) and (pt5,
   user8, Owner). 0268 copied them into `authorized_users`, and since then only `authorized_users` has changed. A
   member row is therefore not evidence of current access (§3.2).
7. **Many OSS reads and writes of `authorized_users` bypass `get_authorized_*`.**
   - Writers: `product/ui/views.py:1699,1721`, `product_type/ui/views.py:203,224`, `user/ui/views.py:536,562,584,602`,
     the writable M2M on the Product and Product_Type serializers (guarded by `serializer_guards.py`), and Pro
     `connectors/services.py:619`.
   - Direct readers: `user/ui/views.py:384-389`, `product/ui/forms.py:105,124`, `product_type/ui/forms.py:46`,
     `forms.py:213`, `user/queries.py` (the OSS registry impls), and in Pro `identity/access.py`,
     `identity/service_users.py`, `identity/ui/service_user_views.py:126`.

   None of these can be shadowed by name. Keeping `authorized_users` mirrored from memberships (§3.3) keeps them all
   correct.
8. **Pro already reads the group tables.** `pro/remediation/queries.py:66-76` (My Teams scope) reads them, and
   `pro/identity/sso/pipeline.py:198` `pro_sync_groups` is a no-op waiting for RBAC.

---

## 1. Shadow target inventory

### 1.1 Names to replace (only when `DD_PRO_RBAC_ENABLED`)

| Name | Source | Action | Why |
|---|---|---|---|
| `user_has_permission` | `authorization.py:79` | **shadow** | object checks (the main path) |
| `user_has_global_permission` | `authorization.py:182` | **shadow** | global role checks; `"add"` → `Product_Type_Add` |
| `user_has_configuration_permission` | `authorization.py:51` | **shadow** | staff semantics change (§2.3); group `auth_group` perms |
| `user_is_superuser_or_global_owner` | `authorization.py:68` | **shadow** | built-in global Owner = Owner role on `Global_Role` |
| `get_roles_for_permission`, `role_has_permission`, `role_has_global_permission` | `authorization.py:226-241` | shadow (real impls) | inert stubs; no current callers outside the module, so they are replaced for completeness only |
| `user_has_permission_or_403`, `user_has_global_permission_or_403`, `user_has_configuration_permission_or_403` | `authorization.py:202-214` | **no patch** | they call the leaf through the `authorization` module globals |
| `_user_authorized_for`, `authorized_product_id_set`, `authorized_product_type_id_set` | `authorization.py:117`, `query_registrations.py:94,113` | **no patch** | called only from inside the replaced functions or OSS impls; they become dead while RBAC is on |
| `permission_to_action` | `roles_permissions.py:337` | **no patch** | RBAC wraps it (§2.2) and does not replace it |
| `Permissions`, `Roles`, `Action` enums | `roles_permissions.py` | **no patch** | ids are reused as-is |
| decorators `user_is_authorized`, `user_has_global_permission` (decorator), `user_is_configuration_authorized` | `authorization_decorators.py` | **no patch** | they resolve `user_has_*` through `authorization_decorators` globals, which the sweep patches. The decorators were applied at import time, but they call at request time |
| template filters `has_object_permission`, `has_global_permission`, `has_configuration_permission` | `template_filters.py` → `templatetags/authorization_tags.py:14-16` | **no patch** | registered wrappers; they call `template_filters` globals, which the sweep patches (incl. alias `configuration_permission`) |
| `AuthorizationMiddleware.process_view` | `middleware.py` | **no patch** | URL_PERMISSIONS checks go through module globals (patched) |
| DRF classes (`UserHas*Permission`, `IsSuperUserOrGlobalOwner`, `check_*_permission`, `check_auto_create_permission`) | `api_permissions.py`; `api_v2/permissions.py` is `import *` | **no patch** | method bodies use `api_permissions` globals (patched). `IsSuperUser` stays `is_superuser` |
| `AuthorizedUsersMemberGuardMixin` | `serializer_guards.py:43` | **no patch** | lazy-imports `user_has_permission` at call time, so it gets the patched name. Checks `*_Manage_Members` (1104/1004) |
| 30 registry keys | `query_registrations.py` | `register_auth_filter(..., override=True)` | lists; see 1.3 |
| prefetch policies | `api_v2/prefetch/registrations.py` → `authorized_querysets.register` | **no patch** | they call the `get_authorized_*` wrappers, which reach the registry |

### 1.2 Modules binding the leaf names (runtime scan after `import dojo.urls`)

Found with a read-only runtime scan (`manage.py shell`, after `import dojo.urls`) that reports every `sys.modules`
entry under `dojo*` whose attribute *is* one of the functions defined in the authorization modules. The same scan
is `dojo.pro.rbac.shadow.oss_bindings()`, which the R1a tests use.

- `user_has_permission` (27): api_v2.permissions, api_v3.import_routes, api_v3.subresources, auditlog.ui.views,
  authorization.api_permissions, authorization.template_filters, engagement.api_v3.routes, finding.api.serializer,
  finding.api_v3.routes, pro.connectors.services, pro.connectors.services_downstream, pro.connectors.ui.downstream_views,
  pro.connectors.ui.views, pro.ingestion.queries, pro.prioritization.api.views, pro.remediation.ui.views,
  pro.reporting.services, pro.rules.services, pro.sensei.services, pro.sensei.threat_model, pro.sensei.ui.views,
  pro.workflow.triage, pro.workflow.ui.views, product.api_v3.routes, product_type.api_v3.routes, test.api_v3.routes,
  dojo.views.
- `user_has_configuration_permission` (30): api_v2.permissions, api_v2.prefetch.authorized_querysets,
  authorization.api_permissions, authorization.authorization_decorators, authorization.template_filters (as
  `configuration_permission`), cicd_infrastructure.api.serializers, home.views, jira.views,
  pro.connectors.ui.{downstream_views,views}, pro.custom_fields.api.views, pro.identity.access, pro.ingestion.queries,
  pro.insights.ui.views, pro.prioritization.ui.{sla_views,views}, pro.remediation.ui.views, pro.reporting.ui.views,
  pro.rules.{recipients,ui.views}, pro.sensei.{advisor,ui.views}, pro.workflow.{api.views,ui.dedupe_views,
  ui.matching_views,ui.views}, survey.ui.views, tool_config.queries, user.api_v3.routes, user.ui.forms.
- `user_has_global_permission` (12): api_v2.permissions, auditlog.ui.views, authorization.api_permissions,
  authorization.template_filters, pro.compliance.queries, pro.hierarchy.plans, pro.identity.access,
  pro.sensei.{queries,threat_model,ui.views}, product_type.api_v3.routes, search.views.
- `user_is_superuser_or_global_owner` (5): api_v2.permissions, authorization.api_permissions, user.authentication,
  user.ui.forms, user.ui.views.
- `_or_403` bindings (17 + 3 + 7): listed by the scan. **Not patched** (finding 3), but the generic sweep below
  catches them anyway because it replaces by identity.
- Lazy (function-body) imports, e.g. `pro/prioritization/templatetags/pro_prioritization.py:244,296` and
  `serializer_guards.py:50`, resolve at call time and get the patched source attribute.

### 1.3 Mechanism: `dojo/pro/rbac/shadow.py`

```python
_ORIGINALS: dict[tuple[str, str], object] = {}   # (module, attr) -> original, for uninstall()
_REGISTRY_PREV: dict[str, object] = {}

def install():          # idempotent; called from PRO_RBAC ready() when the setting is on, and by tests
    replacements = {orig_fn: rbac_fn, ...}            # the 4 leaves + 3 role helpers
    # 1. source modules first, so modules imported later (dojo.urls and every view module load lazily on the first
    #    request) bind the RBAC function
    # 2. sweep sys.modules: for each module named dojo* / unittests*, for each attr whose value `is` a key, setattr
    #    and record (module, attr, original)
    # 3. registry: for each key, save get_auth_filter(key), then register_auth_filter(key, rbac_impl, override=True)
def uninstall():        # restores both, for tests
```

- **Placement.** Add a new app `dojo.pro.rbac` (label `pro_rbac`) as the **last** `dojo.pro.*` entry in
  `INSTALLED_APPS`. Its `ready()` calls `install()` only if `settings.PRO_RBAC_ENABLED` is set
  (`env.bool("DD_PRO_RBAC_ENABLED", False)`, one `Pro:` block in settings.dist.py). Every `dojo` and `dojo.pro.*`
  `ready()` has run by then. Later third-party apps do not import authorization.
- **Matching is by identity (`is`), never by name**, so aliases (`as configuration_permission`) and the star re-export
  in `api_v2.permissions` are covered, and a same-named unrelated function is never touched.
- **Celery worker and beat run `ready()` too**, so the setting must be set in every container, not only uwsgi. A
  mismatch would scope notification recipients (`get_authorized_users_for_product*`) and task-side checks
  differently. Guard: a Django system check (`pro_rbac.E001`) compares the setting with the persisted `RbacState`
  (§3.4). Each process logs its mode at start-up.

### 1.4 Request caches

- `cache_for_request_or_task` keys on `fn.__name__` + effective user pk + args (`request_cache/__init__.py:50`). The
  `queries.py` wrappers cache whatever impl the registry returned for that request, which is correct because the mode
  is fixed per process.
- The RBAC resolver uses the same decorator under a **distinct function name** (`rbac_effective_access`), so OSS
  `authorized_product_id_set` cache entries cannot collide with it.
- Outside a request or task the decorator does not cache (shell, management commands, most unit tests). Tests that
  need cache behaviour go through the client.
- **Process-level role→permission map.** Built-in sets never change, and custom roles change rarely. Load
  `RolePermission` once per request (1 query, inside the resolver). There is no process cache, so a role edit takes
  effect on the next request in every worker without a cache-bust protocol.

### 1.5 What cannot be shadowed, and the narrowest fallback

| Site | Problem | Fallback |
|---|---|---|
| Direct `.is_staff` gates: `user/ui/views.py:525,551,577,595` (`user_passes_test(lambda u: u.is_staff)` on the OSS add/remove-authorized-user pages), `user/utils.py:133`, `user/api/serializer.py:177`, `user/api_v3/routes.py:124` | not a name | Leave them. Staff keep reaching those pages (owner answer: `is_staff` keeps its configuration bypass). With the one-way sync (§3.3) their writes to `authorized_users` are not a source of access while RBAC is on |
| ~80 direct `.is_superuser` checks outside `dojo/authorization` | not a name | Superuser semantics do not change, so nothing is needed |
| Direct `authorized_users` ORM reads listed in finding 7 | bypass the registry | Kept correct by the mirror. Pro readers (`identity/access.py`, service users) are Pro code and branch on `rbac.enabled()` in R1/R3 |
| Closures or stored references to the leaf functions | would keep the OSS function | None found (`functools.partial` at `authorization_decorators.py:44` is the decorator itself; DRF stores classes). R1 adds a test that rescans `sys.modules` after `install()` and asserts zero remaining bindings to the OSS leaves |
| OSS `Product_Type` creation does not add the creator anywhere | under RBAC a non-superuser creator with global `1008` would lose sight of the new organization | `post_save` receiver in `pro_rbac` (when enabled, `created`, `crum` user is not a superuser) adds an Owner `Product_Type_Member`. This is upstream's pre-3.x behaviour |

---

## 2. Semantics with RBAC on

### 2.1 Resolution (one resolver for objects and lists)

`dojo/pro/rbac/resolver.py`

- `effective_access(user) -> Access(global_roles: set[int], pt_roles: dict[pt_id, set[role_id]], prod_roles: dict[prod_id, set[role_id]], group_roles: dict[group_id, set[role_id]])`.
  Request-cached, with a **fixed 4 queries**:
  1. `Global_Role` for the user ∪ for the user's groups (one `UNION`).
  2. `Product_Type_Member(user)` ∪ `Product_Type_Group(group in user's groups)`.
  3. `Product_Member(user)` ∪ `Product_Group(group in user's groups)`.
  4. `RolePermission` (all rows; small).
- `role_perms(role_id) -> frozenset[int]` (object scope) and `role_global_perms(role_id)` (scope 2).
- Object check for a product-scoped object with permission `p`:
  - `p ∈ ⋃ perms(global_roles)` or
  - `p ∈ ⋃ perms(prod_roles[pid])` or
  - `p ∈ ⋃ perms(pt_roles[prod.prod_type_id])`.

  Sources, in order of breadth: global role, product-type member, product-type group, product member, product group.
  The answer is the union (no deny rules, which matches Pro).
- **Product_Type object.** Global ∪ PT roles. For `Product_Type_View` only, also true when the user can view **any**
  product in it. Upstream did this, and breadcrumbs, filters and the organization list need it. The list
  implementation adds the same clause (`Q(prod_type__product__in=viewable_products)`) so list and object agree.
- **Dojo_Group object.** Global ∪ `Dojo_Group_Member` role on that group (Group_View 2202 / Edit 2206 / Delete 2207
  / Manage 2204 / Member_Delete 2203 / Add_Owner 2205).
- **Membership rows** (`Product_Member`, `Product_Type_Member`, `Product_Group`, `Product_Type_Group`,
  `Dojo_Group_Member`): checked on the parent object with the matching member permission (1103/1104/1105,
  1003/1004/1005, 2103-2107, 2003-2007, 2203-2205). Self-removal is allowed, except for the last Owner of the
  object.
- Child objects map to their product exactly as `_user_authorized_for` does today: Engagement → product; Test →
  engagement.product; Finding / Finding_Group → test.engagement.product; Risk_Acceptance → `engagement_set.first()`;
  Location → any `products` ref; AbstractLocation → location; Endpoint / Languages / App_Analysis /
  Product_API_Scan_Configuration → product. An unknown class raises `NoAuthorizationImplementedError`, as OSS does,
  and never falls back to legacy.
- **Lists** build lazy SQL from the same inputs. `roles_with(p)` is the set of role ids whose permission set contains
  `p` (in memory).
  - `Product.objects.filter(Q(id__in=Product_Member/Group where role∈roles_with(p) and user/group match) | Q(prod_type_id__in=PT member/group …))`
  - or `.all()` if a global role grants `p`.

  Every registry key composes `_filter_by_products(qs, path, p)` on top, as the OSS file does. Object and list
  derive from the same `roles_with(p)` and the same five sources, which is the agreement guarantee. A test enforces it
  (§4.3).
- **Superuser**: everything, as now. **Anonymous**: nothing.

### 2.2 Action → permission id (the noun problem)

`rbac.permissions.resolve(obj_or_model, permission) -> int`:

- A `Permissions` member or its int is used **as-is** (exact).
- An action string or `Action` is mapped by (object class, action):

| obj \ action | view | edit | delete | add (child create) | import | staff_only |
|---|---|---|---|---|---|---|
| Product_Type | 1002 | 1006 | 1007 | 1001 (add product) | 1404* | 1004 |
| Product | 1102 | 1107 | 1108 | 1203 (add engagement) | 1404 | 1104 |
| Engagement | 1202 | 1206 | 1207 | 1303 (add test) | 1404 | — |
| Test | 1302 | 1306 | 1307 | 1403 (add finding) | 1404 | — |
| Finding | 1402 | 1406 | 1407 | 1803 (add note) | 1404 | — |
| Finding_Group | 1902 | 1906 | 1907 | 1903 | — | — |
| Risk_Acceptance | 1202 | 1208→1206† | 1207 | — | — | — |
| Location / Endpoint / AbstractLocation | 1502 | 1506 | 1507 | 1503 | — | — |
| Languages | 2302 | 2306 | 2307 | 2303 | — | — |
| App_Analysis | 2402 | 2406 | 2407 | 2403 | — | — |
| Product_API_Scan_Configuration | 2502 | 2506 | 2507 | 2503 | — | — |
| Dojo_Group | 2202 | 2206 | 2207 | — | — | 2204 |
| membership rows | parent's member perm (§2.1) |

\* import checks on a product type happen only in the auto-create path before a product exists; keep OSS behaviour
there (the `"add"` check above already gates it).
† `Permissions.Risk_Acceptance` (1208) is not in any Pro set (Pro has no row for it). Map it to Engagement_Edit
(1206), which is how OSS reached it: `permission_to_action` sends it to Edit on the engagement.

Global strings: `"add"` → `Product_Type_Add` (1008). `"edit"`/`"view"` → `Product_Edit`/`Product_View`, granted only
by a global role. Today these are callers asking "can this user act across everything" (`user_has_global_permission(user, Permissions.Product_Edit)` ×8, `pro.identity.access.reaches_everything` with Product_View).

**Known imprecision.** An `"add"` string on a parent has one canonical child. A template `has_object_permission:"add"`
that guards, say, "Add Tracking File" on a product checks 1203, not 2603. All built-in roles that have 1203 also have
2603 except API_Importer, which never sees those UI pages. So this is acceptable for R1 and listed as a follow-up: an
optional `Pro:`-free fix is to pass enums at the ~10 call sites in **Pro** templates, and to leave OSS templates alone.

### 2.3 Staff and superuser

- **Superuser.** Unchanged: full access, the only role that can grant superuser, and implicit global Owner for
  `user_is_superuser_or_global_owner`.
- **is_staff once roles replace legacy.** OSS staff today get view, edit, add, import and **delete** on every object,
  `staff_only` (member management), and all configuration permissions. Options:

| Option | Object access | Config permissions | Consequence |
|---|---|---|---|
| **A. Convert (recommended)** | Switch-over gives each non-superuser staff user an explicit `Global_Role` **Maintainer**. After that, `is_staff` grants **no** object access | `is_staff` keeps the OSS configuration bypass (Django admin, user pages, `auth.view_user`) | Access is visible on the Roles page "Users" count and can be revoked. Staff lose Organization/Asset delete (1007/1108 are Owner-only) and Owner-add rights, compared with OSS. No staff user becomes global Owner, so none can edit roles (owner decision 4) |
| B. Staff = implicit global Owner | resolver treats `is_staff` as global Owner | as OSS | Zero access change, but every staff user can edit custom roles and reach `IsSuperUserOrGlobalOwner` endpoints. That is escalation, and it contradicts "a staff user cannot grant themselves global Owner" (identity.md Done-when) |
| C. Staff = nothing special | none | Django perms only (`has_perm`) | Pure Pro. Staff lose access on the switch, and admins must assign roles first |

Under A, `user_has_configuration_permission` with RBAC on = superuser, or staff, or `user.has_perm(p)`. Group
configuration permissions arrive through `Dojo_Group.auth_group` (members are added to that Django group, as upstream
did), so `has_perm` covers them with no extra code.

### 2.4 OSS `Permissions` ids and the built-in sets

The OSS enum (`roles_permissions.py:69-161`) contains every id that identity.md's built-in sets use: 1001-1008,
1102-1108, 1202-1208, 1302-1307, 1402-1407, 1502-1507, 1606/1607, 1702, 1802-1807, 1902-1907, 2002-2007, 2102-2107,
2202-2207, 2302-2307, 2402-2407, 2502-2507, 2602-2607. There are no gaps and no Pro-only ids are needed for
R1. Pro-only *global feature* rows are omitted (identity.md says so).

Seeds (the `pro_rbac` data migration, onto the **existing** `dojo_role` ids 1-5, matched by name, `get_or_create`
for fresh databases):

- Reader / API_Importer / Writer / Maintainer / Owner exactly as identity.md :693-700. Maintainer gets **global**
  1008. Owner = Maintainer + 1005 1007 1105 1108 2005 2105 2205 2207.
- **API_Importer** = 1002 1102 1202 1203 **1206** 1302 **1306** 1402 1404 1502 1702 1902 2002 2102 2402.
  1206 is needed because reimport with `close_old_findings` / engagement end-date updates run Engagement_Edit, and
  1306 because reimport updates the Test (`UserHasReimportPermission` → test, and the `"edit"` paths in the
  reimporter). A seed test asserts both are present.
- No extra role is created for the switch-over. The plan's "Legacy Member" custom role (exactly the OSS member
  rights) was **not** chosen: the owner decided that legacy entries become built-in **Reader** memberships (§3.1).

---

## 3. Switch-over

### 3.1 Which role an `authorized_users` entry becomes

**Decided (owner, 2026-11-20): Reader.** OSS membership = view/add/edit/import on the object and its children, and
Reader grants view only (plus Note add, 1803). Accepted consequence: existing members lose write access until an
administrator gives them a higher role. The alternatives the plan weighed:

| Option | Δ vs OSS for that user | Notes |
|---|---|---|
| **Reader (decided)** | **loses** add, edit and import | No silent escalation; admins raise roles from the member pages |
| Legacy Member custom role (the plan's recommendation) | none | Not chosen |
| Writer | loses Product_Edit 1107, Product_Type_Edit 1006, Add Product 1001, and some Add/Edit ids | Not chosen |
| Maintainer / Owner | gains deletes and member management | Not chosen (escalation) |

### 3.2 Pre-existing RBAC rows (stale since 0268)

The authoritative current state is `authorized_users` + flags. Switch-over:

1. Snapshot every existing row of the 7 tables into `pro_rbac.LegacyRbacSnapshot` (JSON, one row per table, with a
   timestamp), so nothing is lost.
2. Delete `Product_Member` / `Product_Type_Member` rows **not** backed by an `authorized_users` entry. These grant
   access that OSS revoked after 0268. In the dev database neither stale row is backed: `dojo_product_type_authorized_users`
   holds only (pt7, user9) and (pt11, user12). So (pt1, admin) is deleted, which is harmless because admin is a
   superuser. (pt5, user8 `test_scoped`) is also deleted; keeping it would give that user Owner on an organization OSS
   does not let them see.
3. A backed row is **capped at Reader** (owner answer): any other prior role is set to Reader, which prevents a
   pre-0268 Owner silently regaining delete.
4. `Product_Group` / `Product_Type_Group` / `Global_Role` rows: 0268 already flattened them into `authorized_users`
   and the user flags, so they are snapshotted and **deleted**. `Dojo_Group` and `Dojo_Group_Member` rows are kept:
   they grant nothing without the grant tables.
5. For each `(product, user)` in `dojo_product_authorized_users` and `(pt, user)` in
   `dojo_product_type_authorized_users`, create a Reader member row unless step 3 kept one. Use
   `bulk_create` in batches of 1000, like 0268.
6. Staff conversion per §2.3 option A: `Global_Role(user, Maintainer)` for each `is_staff and not is_superuser`
   without one.
7. Write `RbacState(switched_over_at, by, counts)`.

Idempotency: steps 2-6 are set-based (`exists`/anti-join), so a re-run creates nothing new. The step 1 snapshot is
skipped when `RbacState` already exists. Run the whole thing in one transaction with `select_for_update` on
`RbacState` so two processes cannot race.

R1b: a run after the switch-over (`RbacState` present) changes nothing at all, rather than re-running steps 2-6: on
a live RBAC instance step 3 would demote roles raised since, step 4 would delete group and global grants made since,
and step 6 would make every newly created staff user a global Maintainer on each initializer start. The transaction
inserts `RbacState` id 1 first (or locks it with `select_for_update`); a concurrent run waits on that row and then
finds the switch-over done. Duplicate backed rows for one pair are reduced to the oldest in step 2. `--dry-run`
computes the same counts and writes nothing.

### 3.3 Keeping `authorized_users` in sync (so unsetting is safe)

When the setting is unset, OSS reads `authorized_users` again. If that table is frozen at switch-over, unsetting
**re-grants revoked access and drops new access**, which is a security bug. **Decided (owner): keep it in sync
one-way, from the memberships to `authorized_users`, while RBAC is on.**

- membership create/update/delete (direct or group, on product or product type) → recompute the single
  `(object, user)` pair (or the group's members): `user ∈ obj.authorized_users ⇔ user has any direct or group
  membership on obj`. This uses `post_save`/`post_delete` on the `pro_rbac` member models, and `Dojo_Group_Member`
  changes recompute that user's group-derived pairs.
- One-way: a write to `authorized_users` (the OSS add/remove pages, the API field, Pro connectors) does **not** create
  or delete a membership. Authorization never *reads* `authorized_users` while on; the next recompute of that pair
  restores the value the memberships imply. R1b decides whether those OSS writers are refused or simply overwritten
  while on, and the OSS member pages are replaced by the Pro member tabs in R3.
- R1b: **refused.** An `m2m_changed` pre_add/pre_remove/pre_clear guard on both through tables raises
  `AuthorizedUsersManagedByRbacError` before a row changes; the mirror passes it with a context flag. The web pages
  (asset and organization authorized-user add/remove, the user page's authorize/revoke) answer a message and a
  redirect back (`dojo.pro.rbac.middleware`, one `Pro:` line in `MIDDLEWARE`). The API refuses at validation, a 400 on
  `authorized_users` before any field is saved (the shadow swaps `AuthorizedUsersMemberGuardMixin`'s check while
  installed); echoing the unchanged list passes. Pro connectors skip the member-email sync and count
  `members_skipped`. **Interim gap until R3:** with RBAC on, only the switch-over and the mirror change access; there
  is no page that creates a membership yet.
- Global roles are **not** mirrored to `is_staff`/`is_superuser` (escalation risk). When unsetting, a global
  Maintainer user who was not staff loses global reach. Documented. `pro_rbac_switch_back --apply-global-roles`
  offers the 0268 mapping explicitly.
- Consequence of unsetting (accepted by the owner): any member becomes a full OSS member, since OSS lets any listed
  user edit (OSS has no read-only). Switching back logs the count of Reader and API_Importer members.

### 3.4 Running it

- `manage.py pro_rbac_switch_over [--dry-run]`: prints the counts from §3.2 and is idempotent. When the setting is
  unset it refuses with a message.
- **Automatic**: one `Pro:` line in `docker/entrypoint-initializer.sh` after `migrate`, running
  `python manage.py pro_rbac_switch_over --if-enabled`. That is a no-op when unset, and the initializer is already
  the single migrate-time process. **Not** in `ready()`: DB writes there race between uwsgi workers, Celery and beat,
  and run on `manage.py check`.
- **Fail closed**: if the setting is on and `RbacState` is absent, the resolver grants only superusers. A system
  check `pro_rbac.E002` and a superuser banner say "run pro_rbac_switch_over".
- R1b: the fail-closed condition is part of the role map query (an `EXISTS` on `RbacState`), so it costs no query.
  `pro_rbac.E002` is a **deployment** check (`manage.py check --deploy`): as an ordinary Error it would stop
  `complete_initialization` (which runs the system checks before it migrates, so the switch-over line after it would
  never run) and the uwsgi and Celery entrypoints (`manage.py check` before start), contradicting "only superusers
  until it has run". The banner goes through a new shell banner registry (`dojo/pro/shell/banners.py`, one `Pro:` loop
  in base.html). R3a: E001 is built as an ordinary Error: the setting is unset in this process while `RbacState` exists (the
  database was switched over). It stops `manage.py check`, so the initializer and the uwsgi and Celery entrypoints of
  a container missing the setting refuse to start; `pro_rbac_switch_over` and `pro_rbac_switch_back` skip system
  checks, so `switch_back` (which deletes `RbacState`) clears it. The opposite mismatch stays E002 (deploy).
- `manage.py pro_rbac_switch_back`: re-derives `authorized_users` from memberships (a no-op if the mirror kept up),
  optionally applies global roles to flags, and clears `RbacState`.

### 3.5 Tables and ownership

- The tables exist in every database (finding 5), so no CREATE is needed today.
- **Recommended**: `pro_rbac` declares its own **managed** models on the existing tables, through a
  `SeparateDatabaseAndState` migration with state-only `CreateModel(..., db_table="dojo_product_member")` etc. Fields
  match the upstream schema exactly: `role`, `product`, `user`, and the nullable `user`/`group`/`role` on
  `Global_Role`. The `database_operations` part is a `RunPython` that, **only if a table is missing** (defensive
  against a future upstream squash), calls `schema_editor.create_model` for it. This is migration-time DDL, not
  runtime. Reverse accessors get `pro_`-prefixed `related_name`s.
  - This is the "Pro adopts the tables" design that 0268 itself documents (`pro.0052_pro_authorization_takeover`).
  - The dojo shells stay `managed=False`, so models.E028 does not fire (it ignores unmanaged models).
    `makemigrations --check` for `dojo` stays clean.
  - Any future upstream `DeleteModel` on the shells is state-only, because they are unmanaged, so the tables survive
    an upstream merge.
- Pro side tables:
  - `RoleDetail` (OneToOne → `pro_rbac.Role` on `dojo_role`; `description`, `is_system`, `cloned_from`)
  - `RolePermission(role, permission:int, scope 1|2)` unique `(role, permission, scope)`
  - `GroupDetail` (email, created_by)
  - `RbacState`
  - `LegacyRbacSnapshot`
  - pghistory event models for Role/RolePermission/members, for Role History and Group History
  - R3a: `GroupDetail` (email, created_by) is built and tracked by pghistory triggers (it is Pro's table). The adopted
    membership, group and global-role tables get pghistory event models with **manual events only**
    (`pghistory.ManualEvent`, written by RBAC receivers on every model save and delete, under the pghistory context
    of the actor and action): a trigger is DDL on a `dojo_*` table, which this app never runs. Gap: writes that skip
    model signals (queryset `update`, `bulk_create`, raw SQL, the dojo shells) are not recorded unless their writer
    records them; `services.delete_role`'s reassign does, the switch-over's `bulk_create` does not.
- **Uniqueness**: no DDL on the dojo tables. The app enforces `(object, user)` / `(object, group)` uniqueness with
  `select_for_update` + `get_or_create`. The resolver unions duplicates anyway.
- `0268._role_tables_kept_by_installed_app()` will see `pro_rbac`'s managed model. That matters only when 0268 runs,
  which is fresh installs where the role tables are empty, so it has no effect.

---

## 4. Test strategy

### 4.1 Setting unset (the default)

`./run-pro-unittest.sh rbac unittests.authorization unittests.test_permissions_audit unittests.test_rest_framework unittests.test_schema_snapshot`
must pass **unchanged**.

- `pro_rbac` pages answer 404.
- API routes are registered only when enabled: `dojo/pro/rbac/api/urls.py::add_urls` returns the router untouched
  when off, so the schema snapshot does not move.
- A test asserts that `get_auth_filter(k)` is the OSS function for all 30 keys, and that
  `dojo.authorization.authorization.user_has_permission.__module__ == "dojo.authorization.authorization"`.

### 4.2 Setting on

- `install()`/`uninstall()` are public and idempotent. They are used by `RbacTestMixin`:
  `setUpClass: install(); addClassCleanup(uninstall)` + `@override_settings(PRO_RBAC_ENABLED=True)` (views read the
  setting at request time).
- `override_settings` alone cannot re-run `ready()`, so the mixin provides the missing half.
- The whole suite with the env var on (proves the real `ready()` path, including the Celery side):
  - Add env forwarding to `run-pro-unittest.sh`: `docker compose exec -T -e DD_PRO_RBAC_ENABLED="${DD_PRO_RBAC_ENABLED:-}" uwsgi …`.
  - R1b: built, plus `--testrunner dojo.pro.rbac.testing.SwitchedOverTestRunner` when the variable is set. Upstream
    `TestCase` classes (outside `unittests.pro`) are switched over after their class set-up (fixtures and
    `setUpTestData` written with the guard open), inside the class transaction, as the initializer would on an
    upgraded instance; without that every non-superuser test would only show the fail-closed state.
  - Run with a separate db key: `DD_PRO_RBAC_ENABLED=True ./run-pro-unittest.sh rbacon unittests.pro.test_rbac_startup unittests.pro`.
  - Upstream OSS suites are **not** expected to pass in this pass, because they assert staff bypass and
    authorized_users semantics. Run them only to triage, never as a gate.
- Startup test: `test_rbac_startup` (env on) asserts `install()` ran from `ready()`. It rescans `sys.modules` (the
  §1.2 script as a helper) and asserts **zero** modules still bind an OSS leaf, and that all 30 registry keys are
  RBAC impls.

### Upstream suites with RBAC on (R1b triage)

`DD_PRO_RBAC_ENABLED=True ./run-pro-unittest.sh rcon unittests.pro.test_rbac_startup unittests.authorization
unittests.test_permissions_audit unittests.test_rest_framework` (`SwitchedOverTestRunner`): Ran 1049, failures=59,
errors=7, skipped=395; the 6 `test_rbac_startup` tests pass. The same suites with the setting unset pass (Ran 1043, OK,
skipped=395). Each of the 66 differences was read and classified: **(a)** expected by design under the owner's
decisions, or **(b)** real breakage (RBAC allows what the test expects denied, a 500, or a list/object disagreement).
**Result: 66 (a), 0 (b).** No IDOR, BFLA, cross-engagement or cross-product test was turned into an allow: every one that
expects a denial gets a denial (404 from the API, or OSS's 403 page, which carries status 400 in the UI). The upstream
fixtures give access through `Product_Member` rows that nothing backs at switch-over time, so those users lose access
and the guards behind the permission check are not reached; a fixture written for RBAC (memberships backed by
`authorized_users`, or created after the switch-over) would be needed to exercise them under RBAC.

| Test | Observed | Expected | Class | Reason |
|---|---|---|---|---|
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_engagement_files_post_member_allowed | error: AuthorizedUsersManagedByRbacError | (test set-up completes) | a | Error raised by the test body (`_authorize_reader_user`), which writes `authorized_users` directly: refused while RBAC is on (§3.3, R1b). Not a request; no 500. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_files_post_member_allowed | error: AuthorizedUsersManagedByRbacError | (test set-up completes) | a | Error raised by the test body (`_authorize_reader_user`), which writes `authorized_users` directly: refused while RBAC is on (§3.3, R1b). Not a request; no 500. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_manage_files_member_can_upload_to_finding | error: AuthorizedUsersManagedByRbacError | (test set-up completes) | a | Error raised by the test body (`_authorize_reader_user`), which writes `authorized_users` directly: refused while RBAC is on (§3.3, R1b). Not a request; no 500. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_test_files_post_member_allowed | error: AuthorizedUsersManagedByRbacError | (test set-up completes) | a | Error raised by the test body (`_authorize_reader_user`), which writes `authorized_users` directly: refused while RBAC is on (§3.3, R1b). Not a request; no 500. |
| unittests.test_rest_framework.JiraIssueProjectScopingTest.test_create_allows_authorized_jira_project | error: AuthorizedUsersManagedByRbacError | (test set-up completes) | a | Error raised by `setUp`, which writes `authorized_users` directly: refused while RBAC is on (§3.3, R1b). Not a request; no 500. |
| unittests.test_rest_framework.JiraIssueProjectScopingTest.test_create_rejects_unauthorized_jira_project | error: AuthorizedUsersManagedByRbacError | (test set-up completes) | a | Error raised by `setUp`, which writes `authorized_users` directly: refused while RBAC is on (§3.3, R1b). Not a request; no 500. |
| unittests.test_rest_framework.JiraIssueProjectScopingTest.test_update_rejects_unauthorized_jira_project | error: AuthorizedUsersManagedByRbacError | (test set-up completes) | a | Error raised by `setUp`, which writes `authorized_users` directly: refused while RBAC is on (§3.3, R1b). Not a request; no 500. |
| unittests.authorization.test_authorization.TestRoleHelpersAreInertUnderLegacy.test_get_roles_for_permission_returns_empty | role ids | empty set | a | Asserts the OSS stubs are inert; RBAC replaces them with real implementations (§1.1). Reports role contents, grants nothing. |
| unittests.authorization.test_authorization.TestRoleHelpersAreInertUnderLegacy.test_role_has_global_permission_returns_false | True | False | a | Asserts the OSS stubs are inert; RBAC replaces them with real implementations (§1.1). Reports role contents, grants nothing. |
| unittests.authorization.test_authorization.TestRoleHelpersAreInertUnderLegacy.test_role_has_permission_returns_false | True | False | a | Asserts the OSS stubs are inert; RBAC replaces them with real implementations (§1.1). Reports role contents, grants nothing. |
| unittests.authorization.test_authorization.TestUserHasGlobalPermissionLegacy.test_dojo_add_product_type_carveout | False | True | a | Patches `dojo.authorization.authorization.user_has_configuration_permission`, which the shadow has replaced; the RBAC function checks its own configuration permission (`has_perm('dojo.add_product_type')`), so the patch has no effect. Deny for a user without that permission. |
| unittests.authorization.test_authorization.TestUserHasPermissionLegacy.test_member_edit_own_product | False | True | a | An `authorized_users` member becomes a Reader membership at switch-over (owner answer, §3.1); Reader cannot edit. |
| unittests.authorization.test_authorization.TestUserHasPermissionLegacy.test_staff_can_delete | False | True | a | Staff no longer bypass object checks (owner answer, §2.3 option A); staff become global Maintainers at switch-over, which has no Product_Delete. |
| unittests.test_permissions_audit.TestBenchmarkIDOR.test_update_benchmark_same_product_allowed | 400 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_permissions_audit.TestEngagementMovePermission.test_api_patch_move_to_authorized_product | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestEngagementMovePermission.test_api_patch_move_to_unauthorized_product | 404 | 403 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestEngagementMovePermission.test_api_patch_same_product | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestEngagementMovePermission.test_api_patch_without_product_field | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestEngagementMovePermission.test_api_put_move_to_authorized_product | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestEngagementMovePermission.test_api_put_move_to_unauthorized_product | 404 | 403 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestEngagementMovePermission.test_ui_move_to_unauthorized_product | 400 | [200, 403] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_permissions_audit.TestEngagementPresetsCrossProductIDOR.test_delete_preset_cross_product | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestEngagementPresetsCrossProductIDOR.test_edit_preset_cross_product | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestEngagementPresetsCrossProductIDOR.test_edit_preset_same_product | 400 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_permissions_audit.TestJiraEpicBFLA.test_non_mapping_body_is_rejected | 404 | 400 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestJiraEpicBFLA.test_request_body_cannot_set_dispatch_kwargs | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestJiraEpicBFLA.test_writer_allowed_update_jira_epic | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestManageFilesScopedCleanup.test_post_leaves_files_of_other_objects_alone | 400 | 302 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_permissions_audit.TestNoteRelationshipVerification.test_remove_note_from_correct_finding | 404 | 204 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestNoteRelationshipVerification.test_remove_note_from_wrong_finding | 404 | 400 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestQuestionnaireCrossEngagementIDOR.test_delete_survey_cross_engagement | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestQuestionnaireCrossEngagementIDOR.test_view_questionnaire_cross_engagement | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestQuestionnaireCrossEngagementIDOR.test_view_questionnaire_same_engagement | 400 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_engagement_close_writer_allowed | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_engagement_complete_checklist_writer_allowed | 404 | [201, 400] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_engagement_files_post_writer_allowed | 404 | 201 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_engagement_notes_post_writer_allowed | 404 | [200, 201] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_engagement_reopen_writer_allowed | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_close_writer_allowed | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_files_post_writer_allowed | 404 | 201 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_notes_post_writer_allowed | 404 | [200, 201] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_remove_note_writer_allowed | 404 | [200, 204] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_remove_tags_writer_allowed | 404 | 400 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_request_response_writer_allowed | 404 | 400 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_reset_duplicate_writer | 404 | 400 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_set_original_writer | 404 | [204, 400] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_finding_tags_post_writer_allowed | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_risk_acceptance_download_proof_writer_allowed | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_risk_acceptance_notes_get_writer_allowed | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_risk_acceptance_notes_post_writer_allowed | 404 | [200, 201] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_test_files_post_writer_allowed | 404 | 201 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRelatedObjectPermissions.test_test_notes_post_writer_allowed | 404 | [200, 201] | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRiskAcceptanceCrossEngagementIDOR.test_delete_risk_acceptance_cross_engagement | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceCrossEngagementIDOR.test_edit_risk_acceptance_cross_engagement | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceCrossEngagementIDOR.test_expire_risk_acceptance_cross_engagement | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceCrossEngagementIDOR.test_reinstate_risk_acceptance_cross_engagement | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceCrossEngagementIDOR.test_view_risk_acceptance_cross_engagement | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceCrossEngagementIDOR.test_view_risk_acceptance_same_engagement | 400 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_permissions_audit.TestRiskAcceptanceExposure.test_member_can_see_accepted_risks | 404 | 200 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. |
| unittests.test_permissions_audit.TestRiskAcceptanceRemoveFindingGuard.test_cross_product_finding_id_rejected | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceRemoveFindingGuard.test_finding_not_in_risk_acceptance_returns_404 | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceRemoveFindingGuard.test_nonexistent_finding_id_returns_404 | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceRemoveFindingGuard.test_own_note_on_risk_acceptance_is_deleted | 400 | 302 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_permissions_audit.TestRiskAcceptanceRemoveFindingGuard.test_own_note_outside_risk_acceptance_is_not_deleted | 400 | 404 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) The test expects a denial; it gets one earlier, before the guard it targets runs, so that guard is not exercised under these fixtures (not weakened: the guard is OSS view code that RBAC does not change). |
| unittests.test_permissions_audit.TestRiskAcceptanceRemoveFindingGuard.test_owner_can_remove_finding_via_edit_url | 400 | 302 | a | Denied: its only grant is a `Product_Member` row created in `setUpTestData`; `LegacyAuthMirrorMixin` backs it with `authorized_users` only in `setUp`, after the runner's switch-over, so the switch-over prunes it as unbacked (§3.2 step 2) and the user has no access. (the UI's 400 is OSS's 403 page: `custom_unauthorized_view` renders 403.html with status 400) |
| unittests.test_rest_framework.UsersTest.test_delete_preview | 8 objects | 12 objects | a | The fixture's 4 membership rows for admin (2 product, 1 product type, 1 global role) are not backed by `authorized_users`, so the switch-over prunes them (§3.2 steps 2 and 4); the preview lists 4 fewer objects. |

R3a: the same setting-on run on the R3a branch (`DD_PRO_RBAC_ENABLED=True ./run-pro-unittest.sh r31on
unittests.pro.test_rbac_startup unittests.authorization unittests.test_permissions_audit unittests.test_rest_framework`)
gives Ran 1049, failures=59, errors=7, skipped=395, and the 66 failing tests are exactly the 66 above: no new
difference (the creator-Owner receiver changes none of them). The guards these fixtures cannot reach under RBAC are
exercised by the RBAC-native replay, `unittests.pro.test_rbac_permissions_audit` (§5 R3a). The unset run is unchanged
(Ran 1043, OK, skipped=395).

### 4.3 List/object agreement (one table-driven test)

`unittests/pro/test_rbac_agreement.py`.

- Fixture:
  - 2 orgs × 2 assets × (engagement, test, finding, finding group, risk acceptance, location, endpoint, language,
    app analysis, API scan config, tool settings, preset, meta, jira project/issue, test import, vuln refs)
  - users: direct product member per built-in role, PT member, product-group member, PT-group member, global
    Reader/Maintainer/Owner, converted staff, superuser, outsider
- Table: `KEY → (factory of objects, permission ids to try, how to call the helper)` for **every** registered key
  (30). A completeness assert compares the table to `_AUTH_FILTER_REGISTRY` so a new upstream key fails the test.
- Assert: `set(helper(p, user=u)) ∩ objs == {o for o in objs if user_has_permission(u, o, p)}`.
- Plus each built-in role's set equals identity.md's literal lists (a frozen fixture copied from the demo capture),
  and API_Importer ⊇ {1206, 1306}.

### 4.4 Behaviour and query counts

- Reader cannot remove members.
- Staff user cannot assign or edit a global Owner, or edit roles.
- Built-ins answer 403 to edit/delete.
- Deleting an in-use role needs `reassign_to`.
- Names are unique case-insensitively.
- Last Owner cannot leave.
- A converted `authorized_users` entry is a Reader membership: with RBAC on it can view the object and its children
  and cannot add, edit, import or delete.
- Switch-over: idempotent (run twice; counts zero on the second run), stale rows removed and snapshotted, kept rows
  capped at Reader, staff → global Maintainer, one-way sync membership → `authorized_users`, switch-back restores
  identical `authorized_users`.
- Constant query count (`unittests/pro/query_counts.py`): the product list, the finding list and an API list with 1
  vs 25 visible products give an equal count. 25 object checks in one request = the resolver's 4 queries + 0.

---

## 5. Phased slices (each mergeable with the setting off; off = byte-identical OSS behaviour)

| Slice | Contents | Gate |
|---|---|---|
| **R1 Core** | `dojo/pro/rbac` app (last in INSTALLED_APPS), setting, adopted models + side tables + seed migration (5 built-ins), resolver, `permissions.resolve` table, shadow `install/uninstall`, 30 RBAC registry impls + member/group/global-role keys for later pages, Product_Type creator-Owner receiver, mirror signals, `pro_rbac_switch_over` / `switch_back`, initializer line, system checks E001/E002, `run-pro-unittest.sh` env forwarding, Pro readers of `authorized_users` (`identity/access.py` Role column + Via Group, service users, `remediation` My Teams) branched on `rbac.enabled()` | §4.1 unchanged; §4.2-4.4 green; ruff/check/makemigrations clean |
| **R2 Roles** | `settings/roles` page (list, permissions modal, New/Edit/Clone/Delete with reassign, Role History), `roles/permissions_catalog`, `/api/v2/roles/` (+clone, history, `?reassign_to`), nav item visible only when enabled; global-tier rule ("highest built-in it fully covers, never Owner") | Pro parity in both themes; role CRUD rules |
| **R3 Groups & members** | `group/all`, `group/<id>` (members, orgs, assets, config permissions), creator = group Owner, Asset/Org member and group tabs (Pro pages; the OSS member pages keep working through the mirror), user page global role; APIs `dojo_groups`, `dojo_group_members`, `product_members`, `product_groups`, `product_type_members`, `product_type_groups`, `global_roles` with upstream-compatible shapes | Reader can't manage; Add_Owner gates; last-owner rule |
| **R4 Identity integrations** | `pro_sync_groups` (SSO claim → group, SCIM-created-only rule), default group / role / email pattern (System Settings; values were moved to Pro by 0268, so read wherever they now live), SCIM Groups endpoints, per-group Default Profiles (5.1), "Specific Groups" sharing + Transfer for page layouts and table views (5.5) | each item's own Done-when in its guide |
| **R5 Ownership & oversight** | 4.3 Unowned Content (transfer ownerless rules/reports/schedules to a group or the instance), 4.4 group parts of Access Administration (Role, Via Group, Global Roles columns, Add To/Remove From), 4.5 View As (read-only, 1 h, audited, superuser-only, every write refused via `dojo/pro/read_only.py`) | 4.5 needs its own security review |

R1 is large. If it needs splitting: **R1a** (models, seeds, resolver, `permissions.resolve`, agreement tests, with the
shadow callable but never installed from `ready()`), then **R1b** (`ready()` install, switch-over, mirror, initializer,
checks).

R2: built as the table says, plus decisions the plan left open.
- **Catalog** (`catalog.py`): OSS `Permissions` ids only, in Pro's shape; each row's gate is its View action, or Manage
  on the member rows; Organization Add (1008) is global-scope and ungated, as in Pro. Omitted: the Risk Acceptance row,
  every Global Feature, Group Content and Configuration row, and the Pro-only Additional Permissions (Pro-only ids that
  no check in this fork reads; the list is in `catalog.py` and PROGRESS.md).
- **Global tier** (`tiers.py`): highest built-in fully covered, never Owner for a custom role. The role map counts a
  role as Owner only when it is `is_owner` and built-in; `switch_back --apply-global-roles` maps by tier; configuration
  permissions stay independent of the tier (§2.3 A).
- **Escalation**: a non-superuser grants in a role only ids they hold globally; a reassign target must be one the actor
  may grant (all its ids held globally, and global Owner for an Owner-tier role). Writes are for superusers and
  built-in global Owners only, so staff and global Maintainers cannot create or edit roles, including one they hold.
- **History**: `RoleDetail` gains `name` (copy of `dojo_role.name`) and `revision`, both tracked, so renames and the
  order of writes are recorded without a trigger on `dojo_role` (migration 0006).
- **Caches**: role and role-permission writes drop the request/task role map and cached access
  (`resolver.invalidate_role_map`); nothing caches them longer than one request or task.

R3 is split: **R3a** (services, APIs, the carried R1 items; built) and **R3b** (the pages: `group/all`,
`group/<id>`, the Asset and Organization member and group tabs, the user page's global role).

R3a: built as follows.
- **Services** (`member_services.py`; the Roles services stay in `services.py`). Each membership kind checks its OSS
  ids on the parent: Product_Member 1104 add/edit, 1103 delete, 1105 Add_Owner; Product_Type_Member 1004/1003/1005;
  Product_Group 2103 add, 2106 edit, 2107 delete, 2105 Add_Owner; Product_Type_Group 2003/2006/2007/2005;
  Dojo_Group_Member 2204 add/edit, 2203 delete, 2205 Add_Owner. A parent the actor cannot view is a 404. The last
  Owner row of an asset or organization (direct or group) or of a group cannot be removed or demoted by anyone
  (`authorization.is_last_owner`, also used for self-removal, which now counts group Owner rows too); a member may
  leave otherwise. Escalation: a non-superuser gives only a role whose object permissions they hold on that object
  (`may_grant_on`); adding a member to a group needs the right to give each of the group's grants (its global role,
  asset and organization grants, and its Django configuration permissions), because a member of a group that manages
  it already holds them, the case this closes is a global-role manager. Global roles: superusers and built-in global
  Owners, with R2's `may_grant`. Groups: create needs `auth.add_group` (superuser and staff hold it), the creator
  becomes the group Owner and gets a Django `auth_group` (upstream's carrier of configuration permissions, which only
  an actor holding each changed permission may change); edit 2206, delete 2207 (the `auth_group` is deleted with it).
  Writes take an advisory lock on the parent (no unique constraint on a dojo table), run under a pghistory context,
  pass through the mirror and evict the request's cached access.
- **Last-Owner guard** (review fix, `owner_guard.py`): with RBAC on, a `pre_delete` receiver on the five membership
  kinds (this app's models and the dojo shells, through which deleting a user, product or product type collects
  them) refuses any delete that would leave an asset, organization or group without an Owner: removing the row,
  deleting a group holding the only Owner grant, deleting a user who is the only Owner (OSS user page and API, service
  users, Django admin). Allowed when the delete's origin is the parent itself (or the asset's organization, or the
  group's Django group), and for the RBAC machinery (`owner_guard.bypassed()`: switch-over, role reassign);
  `async_delete` removes rows with compiled SQL and sends no signal. The refusal is a 400 (DRF `APIException`) in the
  API and a message and redirect in web views (`middleware`); `delete_group` and `service_users.delete` refuse up front
  with a message, and `dojo_groups/{id}/delete_preview/` answers 400 with the blocker. **Superusers get no override**:
  give the object another Owner (or delete it) first.
- **Creator becomes Owner**: a `post_save` receiver on `Product_Type` (connected only with RBAC on) gives a signed-in
  non-superuser creator an Owner `Product_Type_Member` (§1.5).
- **APIs**: `dojo_groups`, `dojo_group_members`, `global_roles`, `product_members`, `product_groups`,
  `product_type_members`, `product_type_groups`, with upstream's routes, basenames, filters and shapes (from
  `dojo/api_v2` before 0268); the group shape adds Pro's `email`; `social_provider` is read-only (SSO sets it, R4).
  Member routes have no PATCH (as upstream) and a PUT changes only the role; moving a row is delete and add. Lists show
  rows on objects the caller may view; groups are those the caller belongs to or may view (`auth.view_group` or a
  global Group_View); global roles are all for superusers and global Owners and otherwise one's own and one's groups'.
  A parent, group or user out of sight is rejected exactly like an id that does not exist. Like `roles`, the routes are
  registered always and answer 404 while RBAC is off (this plan's §4.1 "registered only when enabled" was not followed
  in R2 either; the schema snapshot is a database snapshot, unaffected).
- **Carried items**: `identity/access.py` (tables, audit counts, the "All" ordering) and the service user page and
  delete rules read memberships with RBAC on; the remediation My Teams scope already read the group tables and needed
  no change (tested); E001 built; history as §3.5.
- **RBAC-native permission audit** (`unittests.pro.test_rbac_permissions_audit`): every upstream audit class replayed
  on a switched-over instance with its memberships rebuilt through the services (Owner -> Maintainer). Every
  cross-product, cross-engagement, IDOR and BFLA case is denied by its guard and every allowed case passes. Two
  findings: Pro's built-in Writer has no Product_Tracking_Files_Add (2603), so under RBAC a Writer cannot upload files
  (Maintainer can); and a Reader sees a finding without its accepted risks.

R3b: built as follows.
- **Pages** (`ui/group_views.py`, reads in `pages.py`, templates `pro/rbac/`): `group/all` (`pro_groups`: Pro's columns
  ID, Group, Description, Email Address, Global Role, Permissions, Members Count, Organizations Count, Assets Count;
  keyword search, pager, Columns; New Group with Name, Description, Email Address and, for global-role managers, Global
  Role; row menu Edit Group, Permissions, Group History, Delete Group), `group/<id>` (`pro_group`, tabs Overview with
  the details and the Configuration Permissions grid, Members, Access with the group's organizations and assets as
  in the demo's Access tab; the demo's Default Profile and Owned Content tabs belong to R4/R5), `group/<id>/history`,
  and `settings/roles/<id>/users` (the Roles page's Users link). Every write is a POST (CSRF) to a small route that
  calls `member_services` and answers with a message and a redirect (a refusal is a message, never a 500; something
  out of sight is a 404): `group/new`, `group/<id>/{edit,delete,permissions,global-role}`,
  `rbac/<kind>/add`, `rbac/<kind>/<id>/{role,remove}` (kinds `product_member`, `product_group`,
  `product_type_member`, `product_type_group`, `group_member`) and `rbac/user/<id>/global-role`. A GET writes nothing
  (405 on the write routes). Everything is a 404 while RBAC is off.
- **Asset, organization and user pages**: no OSS template line. Upstream left `{% block authorized_users_panel %}`,
  `{% block rbac_members_panel %}` and `{% block rbac_groups_panel %}` in `view_product_details.html` and
  `view_product_type.html`, and `{% block user_product_types_panel %}` in `view_user.html`. `overlay.py` puts
  `rbac/overlay_templates/` first on the filesystem loader's path from `shadow.install()` (so only with RBAC on, and in
  tests through the shadow mixin); each overlay template has the OSS name and extends it (Django's recursive template
  loading), replacing the Authorized Users card with the Members and Groups cards, and adding a Global Role card on the
  user page. Each overridden block falls back to `{{ block.super }}` while `mode.enabled()` is false, so even with the
  overlay on the path the OSS pages render byte for byte (tested).
- **Rules**: none of their own. Role pickers list `member_services.grantable_roles` (the `_check_role` rule: Owner only
  with the kind's Add_Owner, and only roles the actor holds on that object), read once per page through
  `role_catalogue()`; global-role pickers `grantable_global_roles` (R2's `may_grant`, managers only) plus the current
  role. The configuration grid enables only permissions the actor holds and only with Group_Edit; a submit keeps every
  cell the actor could not change. Group delete blockers name an asset or organization only when the actor can view it
  (`group_delete_blockers(group, viewer)`, also used by the API now).
- **Hidden data**: rows and counts come from `visible_memberships` / `visible_groups` / `visible_global_roles` and the
  `get_authorized_*` queries, so the All Groups counts count only grants on objects the viewer can view, a group grant
  on an asset or organization card shows only when the viewer can see the group, Group History leaves out events on
  objects the viewer cannot view, and the Add Member pickers offer only users `get_authorized_users` returns (so an
  asset Owner who is not staff can add only users already sharing an object with them; staff and superusers see
  everyone).
- **Query counts**: constant per page whatever the number of rows (tested for All Groups, the three group tabs and the
  asset page).

R4: built as follows (commits d6a30abb0 R4a, 4675db1d1 R4b). Everything is inert while RBAC mode is off: the group
fields stay unavailable on the provider, Defaults and layout pages, the new routes answer 404 and SCIM `/Groups` 501.
- **Group mapping** (`identity_sync.py`, models `GroupMapping`, `SyncedMembership`): a superuser maps IdP groups (OIDC
  and OAuth claim values, SAML attribute values, LDAP group DNs and cn under the Group Search Base, Group Type
  groupOfNames / groupOfUniqueNames / posixGroup) to Dojo groups with a role, on each provider's page (Group Mapping
  card, `pro_sso_group_mapping`). Each sign-in (social pipeline `pro_sync_groups`, SAML ACS, LDAP backend) touches only
  listed groups, never gives Owner, and writes through `member_services` with the configuring superuser as the actor of
  record. A row is inert once that user is no longer an active superuser, or while its group holds grants beyond the
  snapshot approved when the row was saved (global role, asset and organization grants, configuration permissions), so
  giving a mapped group more access later never reaches users through the sync until a superuser saves the mapping
  again. Removal (Remove Stale Group Memberships) only of memberships the sync created; a last-Owner refusal is logged
  and skipped; a provider that sends no group claim changes nothing; roles changed by hand are kept. Nothing creates a
  group (identity.md's "creates missing groups" is not followed: only listed groups are touched).
- **Default group** (`DefaultGroupSettings`, All Groups page, superusers): 0268 dropped the three System_Settings
  columns and this fork had no Pro app to copy them to, so they start empty. Applied to every user created while RBAC
  is on (a post_save receiver connected with the mirror), email pattern `re.fullmatch`, never Owner, same actor and
  approval rule.
- **SCIM Groups** (`scim/service.py`, `ScimGroup` in pro_identity): a token manages only groups its provider created;
  members listed and accepted only when the provider owns them; new members Reader; hand-added members removed when
  SCIM sets the member list; last Owner kept; delete keeps users and is refused while the group holds an asset's or
  organization's only Owner grant. The actor of record is the token's creator, who must still be an active superuser.
  `member_services.create_provisioned_group` creates the group without an Owner member.
- **Default Profiles per group** (`DefaultProfile.groups`): user's own choice > profile assigned to the user > top-ranked
  profile of one of their groups > instance > built-in.
- **Specific Groups and Transfer** for page layouts and table views (`shell/group_sharing.py`): Visible To Only Me /
  Specific Groups / Everyone (Everyone still needs the publish permission; an author names only groups they can see);
  Transfer needs Group_Edit on the target; afterwards only that group's Owners and Maintainers (and superusers) manage
  the item, its members use it. A viewer never sees groups they cannot see, or items shared with groups they are not in.
- Upstream suites: unset run unchanged; setting-on run compared with the R1b triage (PROGRESS R4 row and the R4 report).

R5 is split: **R5a** (4.3 Unowned Content and the group parts of 4.4 Access Administration; built) and **R5b** (4.5 View
As, which needs its own security review; built).

R5a: built as follows. Everything is inert while RBAC mode is off: the Unowned Content page says it is unavailable and
lists nothing, stored ownership is ignored (every kind keeps its own owner rule), and Access Administration computes
from OSS authorization exactly as before (same tables, same CSV columns).
- **Unowned Content** (`ownership.py`, `ui/ownership_views.py`, page `settings/unowned-content` `pro_unowned_content`,
  POST `settings/unowned-content/transfer`; nav Users & Permissions › Unowned Content for superusers). Kinds, the Pro
  owner fields this fork has that decide who content acts as or who manages it: Rules (`Rule.owner`, runs as), Report
  Templates, Report Blocks, Report Themes (`created_by`), Report Schedules (`ReportSchedule.created_by`, runs as and
  manages) and Webhook Receivers (`WebhookReceiver.owner`). Unowned: no ownership row and the owner deleted (the
  field is null) or disabled, or a row whose group was deleted. Not listed, with the reason in `ownership.py`:
  dashboards, page layouts and table views (deleted with their owner, CASCADE; layouts and views already move to a
  group with R4's Transfer), sidebar presets (cosmetic; a personal one whose owner is gone is used by nobody), and the
  `created_by` of connectors, policies, plans, threat models and other records (who made them; for a connector the
  fallback actor of scheduled operations), which is not ownership.
- **Ownership** is a side table, `ContentOwner(kind, object_id, owner_type group|instance, group, transferred_by,
  transferred_at)` (migration 0009, pghistory-tracked: who transferred what, when), so no Pro app's table changes.
  Transfer (superusers only, the page's Transfer dialog, up to 500 at once; anything no longer unowned is skipped and
  counted): to a group, after which only superusers and the group's Owners and Maintainers (Group_Edit) manage the
  item on top of its kind's own permission (rules: `check_control_permission` and `save_rule`; templates, blocks,
  themes: edit and delete; schedules and receivers: `visible_schedules` / `visible_receivers`, which now show group
  content to those managers and no longer to its former owner); or to the instance, after which the kind's own
  permission decides, schedules and receivers being superusers'. A rule, schedule or receiver is turned off by a
  transfer. Group content whose group is deleted is turned off (a `pre_delete` receiver on `Dojo_Group`, connected
  with the mirror) and is listed again with the reason "Owning group deleted"; until transferred again only superusers
  manage it.
- **Deviation from Pro**: no group automation identity (`svc-group-<name>`). A transferred rule or schedule runs as
  a user: saving it makes the saver the user it runs as (as saving a rule always has; `schedules.runs_as`), so until
  a manager saves it, it stays off. Report schedules are their own kind (Pro keeps them with their template). No Owned
  Content tab on the group page, and no Owned By picker at creation.
- **Access Administration, group parts** (`identity/access.py`, `identity/ui/access_views.py`): with RBAC on, every
  Organization and Asset row carries its Role; each group grant is its own row with Via "Group: <name>"; an Asset
  reached through its Organization names the group when that Organization grant is a group's; the Organizations table
  gets the All / Direct / Group filter; the Access Summary lists Global Roles (own and each group's) and Elevated also
  counts an Owner global role or any global role held through a group (Pro's rule); a Groups table lists the user's
  groups with their group role. The Permission Audit fills its Global Roles and Groups columns, and its CSV adds
  `global_roles` and `groups` (RBAC mode only). Each read is a fixed number of queries (the audit's "All" now reads
  the row's `audit_everything` subquery in RBAC mode instead of the resolver per row; tested before and after adding
  users with roles).
- **Hidden data**: rows and counts stay limited to Organizations and Assets the viewer can view; a group the viewer
  cannot see (`member_services.visible_groups`) is never named anywhere (Via reads "one you cannot see", the Groups
  table and the audit's Groups column leave it out, a group's global role shows without its name). Global role names
  are shown to whoever may open the page, as they are the user's access (wider than R3b's `visible_global_roles`,
  which hides another user's global role from a non-manager).
- **Add To / Remove From** (`pro_permission_audit_bulk`, POST; auditors; `member_services.bulk_add` / `bulk_remove`):
  select users on the Permission Audit, then Add to Group / Organization / Asset (targets and a role) or Remove from
  them. Targets offered and accepted are those the actor may view (`parent_queryset`); each user and target pair is
  its own `add_membership` / `remove_membership` with every rule (Add_Owner, escalation, last Owner, the group-grants
  check); every refusal is named in a message ("user, target: reason"), e.g. "Not a member." Deviation: the dialog
  closes and the refusals show as messages (Pro keeps the window open listing them); on the Permission Audit page,
  not as a mode of the OSS Users list.
- **R4 review item**: `identity_sync.apply_default_group` returns early when the user is already in the default group
  (no second service call and no "already exists" warning).
- **R3a review item (Django admin)**: deleting the last Owner from Django admin already ended in the RBAC middleware's
  message and redirect (`middleware.RbacManagedAccessMiddleware` handles `LastOwnerError` in any view); now tested
  (`AdminLastOwnerTest`, through a test URLconf that mounts admin, which is off unless `DD_DJANGO_ADMIN_ENABLED`).

R5b: built as follows (`view_as.py`, `ui/view_as_views.py`). RBAC mode only: Q7 keeps View As with the RBAC programme,
and nothing in the spec allows it on OSS authorization, so with the setting unset Start is a 404, the user page has no
button and the middleware drops any leftover state and does nothing else.
- **Start and eligibility**: the View As button in the Actions menu of the OSS user page posts to `rbac/view-as/<uid>`
  (Pro starts from the user page with `POST api/vue/view_as/<id>/`, no reason, no dialog; same here). It is one `Pro:`
  line in `dojo/templates/dojo/view_user.html` (owner answer 2026-12-02), `pro/rbac/_view_as_menu_item.html`, shown
  only where Start is allowed (`pro_view_as_allowed` = `view_as.can_start`); the Access page no longer has it. Superusers only (anyone else 404);
  never as themselves, another superuser, a disabled user (cannot sign in) or a service user (cannot sign in to the UI);
  only users `get_authorized_users` gives the superuser; only from a session MFAMiddleware has let through (checked
  again in `start`). The same target rules are re-checked on every request while it lasts.
- **Where `request.user` is swapped**: `ViewAsMiddleware`, one `Pro:` line in settings.dist.py MIDDLEWARE right after
  LoginSettingsMiddleware. Before it (sessions, authentication, LanguagePreference, messages, RbacManagedAccess, MFA,
  LoginRequired with the forced password reset, Login Settings) the real user; it sets `request.user` and
  `request._cached_user` to the target, and everything after it (ReadOnlyMode, PgHistory, crum, AuthorizationMiddleware,
  the request cache, the views, DRF's SessionAuthentication, which reads the Django request's user, the template
  context and the shell) sees the target. `request.pro_view_as` holds the real user, the target and the state; pages the
  middleware renders itself run under `crum.impersonate(target)`. Nothing else reads the real user: no code reads
  `_auth_user_id` from the request's session (SCIM's session purge reads other sessions by user id, which only ends a
  View As whose target is deactivated through the per-request re-check).
- **Session**: the state (id, superuser, target, start time) lives in the superuser's own session; Start and Stop cycle
  the key (no fixation); logout (any method) ends it first and runs as the superuser; the session expiring removes it;
  nothing signs in as the target. Hard cap 3600 s by the server clock; a non-safe request arriving after the cap (or
  after either user stops qualifying) is refused, never run as the superuser.
- **Read-only, layered** (`dojo/pro/read_only.py` is not reused: its ProTask skip is instance-wide read-only mode, not
  one session, and covers only Pro tasks): (1) every non-safe method refused before the view, Stop (POST, CSRF-protected,
  as the superuser) and logout aside; (2) a safe request runs in its own savepoint under a connection execute wrapper
  that refuses every data-changing statement (INSERT, UPDATE, DELETE, MERGE, TRUNCATE, DDL, COPY, a data-modifying
  WITH), the savepoint keeping the caller's transaction usable, and a streamed body stays under the guard while it is
  read. The statement lexer (`write_statement`, review fix) skips leading whitespace, comments and parentheses, reads
  the text with comments removed and as sent (a write in either counts), and searches any statement not led by a
  known read (WITH, EXPLAIN, an unknown or missing word) for a nested INSERT, UPDATE .. SET, DELETE or MERGE, so a
  parenthesised or nested data-modifying WITH is refused (fail closed). A handler that turns a refused write into its
  own error, whose error page then fails in the broken transaction, still gets the refusal page; (3) Celery publishing is refused (`app.send_task` is wrapped by `view_as.install()` from `RbacConfig.enable()`;
  Celery's own signals swallow exceptions, so `before_task_publish` cannot refuse), and a task a block-execution target
  would run inline is under the write guard; (4) the user's own credential pages (API key, change password, MFA pages,
  My MCP Clients and OAuth consent, calendar feed add/rotate/revoke) are refused even to read. The audit row is the
  only write. API and token requests without the superuser's session cookie are not affected at all.
- **GET handlers with side effects**: a GET of every URL pattern as a Writer with real ids found OSS `ad_hoc_finding`
  (creates an "Ad Hoc Engagement"), refused (a 403 page with Stop). `api_v2_key` (Token get-or-create) is a credential
  page, refused outright. Finding images (review fix): OSS `pic_token` writes a FileAccessToken per image, and only the
  reports use it (`dojo/snippets/file_images.html`, included with "include finding images" by the product type,
  product, engagement, test, endpoint and product endpoint reports); the finding, test and engagement pages link files
  through `access_file`, which writes nothing, and the finding list shows no images. `view_as.install()` registers a
  Pro `pic_token` in place of OSS's (`uninstall()` restores it; both reset the cached templates): outside View As it is
  OSS's tag unchanged; while viewing as someone it links the image through `access_file` for the first owner (finding,
  test, engagement) the target may view, writes nothing, and gives no link when there is none (`access_file` checks
  the target's permission again when the image is fetched, and serves the original size, the only size OSS asks for).
  So a report with images renders for the target. `download_finding_pic` (deletes its token) stays refused (a 403
  page with Stop, the token kept). No OSS file is changed.
- **Banner and audit**: the shell banner registry shows who is being viewed and when it ends, with Stop added by
  shell.js from the shell config's `viewAs` entry; every impersonated response is no-store. Diagnostics events (source
  System) `view_as_start`, `view_as_stop` with reason (stopped, logged_out, expired, ended), `view_as_refused` (method,
  path without query string, refused statement's verb and table, or "credentials"), ids only, correlated by the View As
  id. An abandoned View As has a start event and no end event (it ends at the next request or with the session).
- **Deviations**: disabled and service users cannot be viewed as; non-database side
  effects of a GET (outbound HTTP, e-mail, files) are not intercepted, and the sweep found none.

R1 items R1b did not build, carried to the slice that needs them (R3a built all but the Role column and Via Group of
the Access page, which stay R5): the Product_Type creator-Owner
receiver (§1.5; R3, with the member pages), the Pro readers of `authorized_users` branched on `rbac.enabled()`
(`identity/access.py`, service users, `remediation` My Teams; R3/R5; R5a built the Access page's Role column and
Via Group), system check E001, and pghistory on the adopted
membership tables.

---

## 6. Owner answers (2026-11-20)

The plan's open questions, with the owner's answers (recorded in PRO-FEATURE-MAP.md "Owner answers (2026-11-20)",
"RBAC switch-over"):

1. **Role for converted `authorized_users` entries: Reader** (not the recommended Legacy Member). Existing members
   lose write access until an administrator gives them a higher role.
2. **`is_staff`: option A.** Each non-superuser staff user becomes a global Maintainer at switch-over; afterwards
   `is_staff` keeps only its configuration bypass.
3. **`authorized_users` kept in sync one-way** from the memberships while RBAC is on, so unsetting
   `DD_PRO_RBAC_ENABLED` falls back to matching access under OSS semantics.
4. **Stale pre-0268 rows:** snapshot all, delete those `authorized_users` does not back, cap any kept row at Reader.
5. **Switch-over trigger:** the initializer after `migrate`, and by hand through a management command, never in
   `ready()`. Until it has run, only superusers have object access (fails closed).
