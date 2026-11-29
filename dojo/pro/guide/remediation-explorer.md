# Remediation Center and Explorer gaps; asset hierarchy; attack surface

In Pro this area is the work queue that turns findings into remediation actions (Remediation Center), the
read side of the vulnerability registry (Vulnerability Explorer, Root Causes, Assets Needs Attention), the asset
tree (Asset Hierarchy, Change Plans) and the inventory of where findings live (Attack Surface: Locations, URLs,
Dependencies, Source Code, Cloud Resources, AI Inventory). This fork already has the Remediation Center in
`dojo/pro/remediation/` (grouping engine `services.regroup_product`, queue/detail/campaign/settings views,
templates in `dojo/templates/pro/remediation/`, JS `dojo/static/dojo/js/pro/remediation.js`) and the Explorer in
`dojo/pro/explorer/` (vulnerability list/detail in `queries.py`, root causes computed per request in
`rootcauses.py`, Needs Attention with bulk Set Priority Data, templates in `dojo/templates/pro/explorer/`). OSS V3
Locations (`dojo/location/`, URL subtype in `dojo/url/`) are on by default (`DD_V3_FEATURE_LOCATIONS`); their
pages are the classic endpoint views in `dojo/url/ui/views.py`. The features below finish the Remediation and
Explorer gaps inside those two apps, and add two new apps: `dojo/pro/attack_surface/` (Pro-styled views over OSS
Locations and finding-derived inventory) and `dojo/pro/hierarchy/` (asset tree and change plans). Migration file
names below (`0002_activity_kinds`, `0003_remediationticket`, ...) assume the features ship in index order; when
you build out of order, take the app's next free number (let `makemigrations` name it) and keep the suffix.

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| Merge actions, manual membership, hand back | P1 | M | none | no |
| Regroup after a risk recalculation | P1 | S | none | no |
| Attack Surface: Locations and URLs | P2 | M | none | no |
| Create Ticket through Jira | P2 | M | none | no |
| Asset Hierarchy | P2 | L | none | yes: does the roll-up feed OSS metrics and reports, and which permission edits the tree |
| Attack Surface: Dependencies and Source Code | P3 | M | Attack Surface: Locations and URLs | no |
| Change Plans | P3 | L | Asset Hierarchy | no |
| Vulnerability aliases (Link as Alias / Unlink) | P3 | M | none | no |
| Root cause list in SQL | P3 | M | none | no |
| Team ownership and Work by Team | P3 | M | RBAC mode with Roles and Groups pages (`identity.md`): this fork has no other way to create groups or group memberships | yes: is a team a DefectDojo group, and how is an action's team derived |
| Saved table views | P3 | M | none | yes: who may publish Shared views |
| Read-only REST API | P3 | M | none | no |
| Needs Attention: Unplaced reason | P2 | S | Connector framework: asset connectors (`connectors-import.md`) | no |
| Component Support Metadata from SBOMs (P7 7.7) | P7 | M | Attack Surface: Dependencies and Source Code | no (licence storage waits on 7.6 Q4) |
| Asset Identity and Imports Follow Renames and Moves (P8 8.1, 8.2) | P8 | M + L | Asset Hierarchy (moves) | no (Q13 and Q18 answered) |
| Location Map (P8 8.3) | P8 | L | Attack Surface: Locations and URLs, Dependencies and Source Code | no (Q18: no flag) |
| Deeper Hierarchy Cleanup (P8 8.4) | P8 | L | Asset Hierarchy (phase 4 suggestions) | no (Q18: no flag) |
| Asset Discovery: unmanaged devices (P8 8.6) | P8 | S | Attack Surface: Locations and URLs | no (Q10, Q18 answered) |

Shared Pro list chrome (applies to every list page below, and is already implemented by
`dojo/templates/pro/explorer/_table_tools.html`, `_th.html`, `_pager.html`, `_column_filter.html`): Keyword
Search input (placeholder "Keyword Search"), "Columns" chooser, density toggle (aria "Comfortable Rows"), Clear
Filters icon; pager above and below ("Showing 1 to 10 of 10 on this page · 1,718 total", five page buttons,
rows-per-page select, default 10); UPPERCASE headers with sort arrows; a funnel per filterable column opening a
popover (Include/Exclude select, select-all, search, checkbox list, Clear and Apply). Reuse those partials; do not
write a new table frame. Pro's "Default" saved-view picker is **not** implemented yet (`_table_tools.html` holds only
Columns and density); it arrives with [Saved table views](#saved-table-views).

## Merge actions, manual membership, hand back

**Pro reference.**
- Action Queue row kebab (aria "Options for {title}") offers, in order: **Change Status, Assign, Create Ticket,
  Merge Other Actions Into This One, Suppress, Hand Back to Automatic Grouping**. The action detail page's orange
  gear menu offers the same items.
- List row fields: `is_manual bool`, `overridden_fields str[]`, `permissions {work bool, regroup bool}`.
- Action findings rows (`GET .../actions/<id>/findings/`) carry `membership "auto"|"manual"`.
- Activity rows: `{id, kind, kind_label, actor null|{…}, body, message, data, created_at}`; the engine's actor
  renders as "DefectDojo".
- Pro's merge dialog and its membership controls were not captured. Build the dialogs described under
  **Build**, using the same dialog frame as Change Status and Assign (`_dialogs.html`).

**Current state.**
- `RemediationAction.is_manual`, `overridden_fields` and `RemediationActionFinding.membership`
  (`Membership.AUTO|MANUAL`) exist in `dojo/pro/remediation/models.py`.
- The engine respects all three. `services.regroup_product` skips MANUAL members when grouping, never feeds new
  findings into a manual action (`by_key` excludes `is_manual`), never deletes an empty manual action, and
  `_refresh` skips fields listed in `overridden_fields`.
- Nothing writes any of them. `ui/views.py` `ACTION_OPS = ("status", "assign", "comment", "suppress",
  "unsuppress", "ticket")`.
- `ActivityKind` has no `merged`/`regrouped` kinds.
- The kebab in `_action_table.html` and the gear menu in `action.html` lack the Merge and Hand Back items.
- The findings table in `action.html` shows no membership.
- `_json_row` emits `is_manual`/`overridden_fields` but no `permissions`.

**Build.**
1. `constants.py`: add `ActivityKind.MERGED = "merged"`, `MOVED = "moved"` and `REGROUPED = "regrouped"`. The
   choices change needs a migration `0002_activity_kinds` in `dojo/pro/remediation/migrations/`.
2. `services.py` (new functions; each runs in `transaction.atomic()`, locks the asset's actions with
   `select_for_update()` like `regroup_product`, and writes one `RemediationActivity`):
   - `merge(into, others, *, user) -> int`. Every action in `others` must be on `into.product`, not
     `into`, and not complete. Move all memberships of `others` to `into` with `membership=MANUAL`, and set
     `into`'s own members to MANUAL. Set `into.is_manual=True` and add `"title"` to `into.overridden_fields`, so
     the merged action keeps its name. Delete `others`. Write a MERGED activity on `into` with
     `message="Merged %(n)s actions into this one"` and `data={"merged": [{"id", "title"}], "findings": n}`.
     Then call `regroup_product(into.product_id)` so the cached counts, deadline and risk are recomputed.
     Returns the number of findings moved.
   - `move_finding(finding, target, *, user)`. `target` must be an open action on the finding's asset. Set the
     membership to `target` with MANUAL and set `target.is_manual=True`. Write MOVED activities on both actions
     ("Moved finding #%(id)s here" / "Moved finding #%(id)s to %(title)s"), then regroup the asset.
   - `release_finding(finding, *, user)`. Set the membership to AUTO, then regroup the asset; the engine
     re-files the finding by its grouping key. Write a REGROUPED activity.
   - `hand_back(action, *, user)`. Set every membership of the action to AUTO and clear `overridden_fields`. If
     an automatic action with the same `(product, grouping_key)` already exists, delete this action and write the
     REGROUPED activity on that twin; otherwise set `is_manual=False`. Regroup the asset. Status, assignee,
     ticket and comments survive on whichever action remains.
3. `ui/views.py`: extend `ACTION_OPS` with `"merge"` (POST `ids` = source action ids, validated by a new
   `MergeForm` in `ui/forms.py`, every id resolved through `queries.authorized_actions(user)` and
   `_can_work`) and `"handback"`. Add the view `action_membership(request, action_id, finding_id, op)` (POST, op
   `move` with `target` id, or `release`) at path
   `remediation-center/actions/<int:action_id>/findings/<int:finding_id>/<str:op>/`, name
   `pro_remediation_membership`. Resolve the finding through
   `get_authorized_findings(Permissions.Finding_View, user)` filtered on
   `pro_remediation_membership__action=action`. Add the GET JSON view `merge_candidates(request, action_id)` at
   `remediation-center/actions/<int:action_id>/merge-candidates/`, name `pro_remediation_merge_candidates`. It
   returns `{results:[{id, title, scope_label, open_findings, due_date}]}` for the open, unsuppressed actions on
   the same asset (keyword `search`, limit 50). `_json_row` gains `"permissions": {"work": can_work, "regroup":
   can_work}`.
4. Templates.
   - `_action_table.html` kebab: insert "Merge Other Actions Into This One" (icon `fa-object-group`) after
     Assign, and "Hand Back to Automatic Grouping" (icon `fa-rotate-left`) last. Show Hand Back only when
     `a.is_manual` or `a.overridden_fields`; otherwise render it disabled with title "This action is already
     grouped automatically."
   - `action.html` gear: the same two items.
   - `_dialogs.html`: a merge dialog titled "Merge Other Actions Into This One" with the text "The findings of the
     selected actions move into this one. The selected actions are removed." It has a search box and a checkbox
     list fed by `merge_candidates`, and buttons Cancel / "Merge" (orange; disabled until one is checked). Add a
     hand-back confirmation: "Hand this action back to automatic grouping? Findings you moved are re-filed by the
     grouping engine."
   - `action.html` findings table: after FINDING, add a "Manual" neutral tag on MANUAL members, and a row menu
     with "Move to Another Action" (a dialog reusing the candidate list, single choice) and "Return to Automatic
     Grouping" (MANUAL members only).
5. `remediation.js`: fetch the candidate list with `DDPro` fetch (CSRF) and render it with `textContent`.

**Done when.**
- POSTs to `pro_remediation_action_update` op `merge` and op `handback`, and to `pro_remediation_membership`, by a
  user with Product_Edit on the asset redirect with "Action updated." A Product_View-only user gets 403. An action
  or finding on another asset gets 404, and so does a merge source on a different asset than the target. GET on
  each returns 405. `pro_remediation_merge_candidates` returns 200 JSON scoped to the asset, and 404 for an
  action the user cannot see.
- `unittests/pro/test_remediation_merge.py` passes:
  - `test_merge_moves_findings_and_deletes_sources`
  - `test_merged_action_survives_regroup_and_keeps_title`
  - `test_new_finding_with_merged_key_creates_auto_action`
  - `test_move_finding_marks_target_manual`
  - `test_release_finding_refiles_by_key`
  - `test_hand_back_restores_auto_and_merges_into_twin`
  - `test_merge_requires_edit_permission`
  - `test_merge_rejects_cross_asset_ids`
  - `test_get_does_not_write` (`RemediationActivity` count unchanged after GETs of detail and candidates)
- The engine tests in `test_remediation_engine.py` still pass. The Activity timeline shows the merged/moved/
  regrouped entries with the acting user.
- The kebab order matches Pro exactly in light and dark themes. Disabled Hand Back shows its reason on hover.
- `makemigrations --check` is clean after `0002`; ruff is clean.

**Watch for.**
- The partial unique constraint `pro_rem_unique_auto_action` makes clearing `is_manual` fail when an auto twin
  exists. Check for the twin before the update (step 2).
- Regroup inside the request is bounded by one asset. Call `services.regroup_product`, not `services.regroup()`.
- `remediation-center/actions/<int:action_id>/merge-candidates/` also matches the existing
  `.../<int:action_id>/<str:op>/` route (`pro_remediation_action_update`). List it before that route in
  `ui/urls.py`.
- `_refresh` recomputes `title` unless it is in `overridden_fields`. That is why merge pins it and hand-back
  clears it.

## Regroup after a risk recalculation

**Pro reference.** An action's RISK column and gauge (`max_risk`, `max_risk_score`, `risk_bands`) always reflect
the current finding priorities. The Overview's Sankey "Risk" target and the `max_risk` filter use the same
values.

**Current state.**
- Risk on an action is cached by `services._refresh` during a regroup.
- Imports and finding saves regroup 60 s after the 30 s priority recalculation (`tasks.PRODUCT_DEBOUNCE_SECONDS`),
  and the nightly regroup (`pro-remediation-regroup-nightly`, 04:00) follows the 03:30 `recalculate_all`. Both
  are correct.
- Two recalculation paths never trigger a regroup:
  - `dojo/pro/prioritization/tasks.py` `recalculate_engine` (an administrator edits an engine);
  - `_run_sync` (EPSS/KEV enrichment rescoring changed findings).
  After either, actions show stale risk for up to a day.

**Build.**
1. `dojo/pro/hooks.py`: add a second hook beside `register_post_import`: `register_risk_recalculated(handler)`
   and `run_risk_recalculated(product_ids)`. Handlers run on commit (`transaction.on_commit`), each isolated with
   logging, and only dispatch Celery work, the same contract as `_run_handlers`.
2. `dojo/pro/prioritization/tasks.py`. After a successful `recalculate_engine`, call
   `hooks.run_risk_recalculated(list(services.products_for_engine(engine).values_list("id", flat=True)))`. In
   `_run_sync`'s `on_batch`, collect the product ids of `changed_findings` (one `values_list` query) and call the
   hook once per source after the sync.
3. `dojo/pro/remediation/tasks.py`: new task `regroup_products(product_ids, trigger=Trigger.AUTO)`. It calls
   `services.regroup(product_ids)` and records one `record_event(provider=PROVIDER, operation="regroup", ...)`,
   with the same summary format as `regroup_all`. Register the handler in `RemediationConfig.ready()`
   (`apps.py`). The handler dispatches `regroup_products` with `countdown=PRODUCT_DEBOUNCE_SECONDS` for at most
   5,000 ids, and dispatches `regroup_all` above that.

**Done when.**
- `unittests/pro/test_remediation_engine.py` gains
  `test_engine_recalculation_refreshes_action_risk` (change a finding's `FindingPriority` band, run
  `recalculate_engine` eagerly, assert the action's `max_risk` follows) and
  `test_enrichment_sync_regroups_changed_assets_only` (mock the feed; only assets with rescored findings are
  regrouped).
- `test_hooks_import_scope.py` still passes. A new `test_risk_hook_handler_failure_is_isolated` shows that one
  failing handler does not stop the others.
- The Diagnostics page shows one "Remediation Center / regroup" event per triggered run.
- Ruff and check are clean.

**Watch for.** Prioritization must not import remediation. The hook is the only link between the two apps.

## Attack Surface: Locations and URLs

**Pro reference.** The nav group **Attack Surface** (`fa-sitemap`) holds, in order:
- Locations `fa-location-dot` `/ui/location/all`
- URLs `fa-link` `/ui/url/all`
- Dependencies `fa-cubes` `/ui/dependency/all`
- Source Code `fa-code` `/ui/location/code`
- Cloud Resources `fa-cloud` `/ui/location/cloud`
- AI Inventory `fa-robot` `/ui/location/ai-inventory` (NEW badge)
- Components `fa-table-cells-large` `/ui/component/all`

These pages were not captured; the spec below is from Pro's documentation.

- **Locations.** A table of every Location the user can see, not scoped to one asset. It is filterable by type,
  status, Asset, Finding and tag. Clicking a value, or "View Location" in the row menu, opens the detail page.
  Columns: TYPE (tag), VALUE (link), TAGS, STATUS (overall: Active when any reference is active, else Mitigated),
  ASSETS (count), ACTIVE FINDINGS, TOTAL FINDINGS, FIRST SEEN, LAST SEEN.
- **Location detail.**
  - Header: type tag, value, tags, overall status, first and last seen.
  - **Assets** table: Asset (link), Status (Active/Mitigated), Relationship ("is used by" / "is owned by" /
    blank), First Seen, Last Seen. It has search and sort, plus filters for Asset, status and relationship.
  - **Custom Fields** card: "+" on the card and "Add Custom Field" in the Location's menu; a gear on each field
    for Edit/Delete.
  - **Findings**: every finding at the location, with its reference status. A reference uses one of five
    statuses: Active, Mitigated, False Positive, Risk Accepted, Out of Scope.
- **URLs.** "Scoped list of URL Locations only", the successor to the Endpoints page.
  - Columns: VALUE, HOST, PORT, PATH, plus the Locations columns from TAGS onwards.
  - Button "New URL" (structured fields, tags, optional Asset or Finding association).
  - Bulk: select URLs and apply one status to their finding references.

**Current state.**
- OSS data and queries already exist:
  - models: `Location` (`location_type`, `location_value`, `tags`), `URL` (`LOCATION_TYPE = "url"`, `protocol`,
    `host`, `port`, `path`, `query`, `fragment`), `LocationFindingReference` (`status`, `auditor`,
    `audit_time`, `relationship`, `set_status()`), `LocationProductReference`, and `DojoMeta.location`;
  - scoping: `dojo/location/queries.py` (`get_authorized_locations`, `get_authorized_location_finding_reference`,
    `authorized_finding_references`, `authorized_product_references`, `annotate_location_counts_and_status`,
    `prefetch_for_locations`, `fully_authorized_locations`), with filters in `dojo/url/filters.py` `URLFilter`.
- The classic pages are `dojo/url/ui/views.py` (`all_endpoints` → `endpoint`, `all_endpoint_hosts` →
  `endpoint_host`, `view_endpoint`, `add_endpoint_to_product`, `manage_meta_data` → `add_endpoint_meta_data`,
  `endpoint_bulk_update_all` → `endpoints_bulk_all`). They are mounted only when `settings.V3_FEATURE_LOCATIONS`
  is set (`dojo/urls.py`).
- The nav (`dojo/pro/shell/navigation.py` `_explore()`) shows Endpoints, Hosts, Vulnerable Endpoints, Vulnerable
  Hosts, Components and Migrate Endpoints. There is no Pro-styled Locations page and no Location detail page.

**Build.**
1. New app `dojo/pro/attack_surface/` (label `pro_attack_surface`, no models): `apps.py`, `queries.py`,
   `ui/views.py`, `ui/urls.py`, and an `api/urls.py` whose `add_urls` is a no-op. Add it to `INSTALLED_APPS` and
   to `PRO_APPS` in `dojo/pro/urls.py`.
2. `queries.py`:
   - `locations(user, params)`: `get_authorized_locations(Permissions.Location_View,
     Location.objects.all(), user)`, then `annotate_location_counts_and_status(qs, user=user)`. Filters: `type`,
     `status`, `product`, `finding`, `tag`, `search` (`location_value__icontains`). Ordering via `o=` on value,
     type, active_findings, total_products, created, updated.
   - `urls(user, params)`: the same over `location_type=URL.LOCATION_TYPE`, with `select_related("url")` and
     host/port/path filters.
   - `location_detail(user, location_id)`: 404 unless the location is in `get_authorized_locations`.
   - `location_assets(user, location)`: `authorized_product_references(user).filter(location=location)` with
     product, status, relationship, `created`, `updated`.
   - `location_findings(user, location)`: `authorized_finding_references(user)` with finding, severity and
     status.
   - Custom fields: `DojoMeta.objects.filter(location=location)`, shown only when the location is in
     `fully_authorized_locations(user)`. Its fields are shared across assets.
3. Views and URLs (paths mirror Pro without `/ui`):
   - `location/all` → `pro_locations`
   - `location/<int:location_id>` → `pro_location`
   - `url/all` → `pro_urls`
   - `url/bulk-status` (POST) → `pro_urls_bulk_status`. It sets one `FindingLocationStatus` on the selected URLs'
     references from `get_authorized_location_finding_reference(Permissions.Location_Edit, ...)` via
     `set_status(status, request.user, timezone.now())`, and reports skipped references in the message.

   Every view is `login_required`. When `dojo.location.feature.locations_enabled()` is false, return 404.
   "New URL" links to OSS `add_endpoint_to_product` when a single `product` filter is set; otherwise it opens a
   product picker that redirects there. "Add Custom Field" links to `add_endpoint_meta_data`.
4. Templates `dojo/templates/pro/attack_surface/locations.html`, `urls.html`, `location.html`. They extend
   `pro/base_pro.html` and use the explorer table partials. Reference statuses use `dd-tag` tones: Active red,
   Mitigated green, the other three neutral. A toolbar link "Group by Host" goes to OSS `endpoint_host`.
5. Nav (`_explore()`): replace the Attack Surface children with Locations (`pro_locations`, `active_for` includes
   `pro_location`), URLs (`pro_urls`), Dependencies and Source Code (next feature), "Cloud Resources" and
   "AI Inventory" as `locked=True` items, Components (unchanged), and Migrate Endpoints (unchanged, superuser).
   Gate the new items with `visible=` a predicate on `locations_enabled()`. While Locations are off, keep the old
   Endpoints/Hosts items, gated on the opposite predicate.

**Done when.**
- `pro_locations`, `pro_location`, `pro_urls` return 200 for a user with one asset and list only that asset's
  locations, with counts from that user's references only. A location referenced only by another asset returns
  404 at `pro_location`. All three return 404 with locations disabled (`override_settings` plus the resolver).
- `pro_urls_bulk_status` is POST-only and leaves references on unauthorized findings unchanged.
- `unittests/pro/test_attack_surface_locations.py` passes:
  - `test_lists_only_authorized_locations`
  - `test_counts_exclude_other_assets_references`
  - `test_detail_404_for_unscoped_location`
  - `test_custom_fields_hidden_when_shared_with_unauthorized_asset`
  - `test_bulk_status_skips_unauthorized_references`
  - `test_get_does_not_write`
  - `test_list_query_count_is_bounded` (constant across 5 vs 25 locations)
- The nav shows the Pro order, with Cloud Resources and AI Inventory LOCKED ("Not available in this edition").
- The layout matches the reference in light and dark themes.

**Watch for.**
- A Location row is shared across assets. Counts and statuses must come from the user's references
  (`authorized_*_references`), never from `location.findings`/`location.products` directly.
- URL wiring is fixed at import (`settings.V3_FEATURE_LOCATIONS`) while the nav predicate reads the runtime flag.
  Keep both checks.

## Create Ticket through Jira

**Pro reference.**
- Kebab item **Create Ticket**, and the optional queue column **Ticket**.
- The detail page's **Ticket** card copy: "One ticket per action: copy the ready-made description into the
  tracker, then link the ticket here."
- Row field `ticket null | {…}`.
- Pro pushes one ticket per action to the configured downstream tracker.

**Current state.**
- `RemediationAction.ticket_url` exists.
- `services.set_ticket` links a URL; `services.ticket_description(action, findings)` builds the copyable text.
- `TicketForm` exists, and the Ticket card in `action.html` shows Copy and the link field.
- There is no push to any tracker, and no "Create Ticket" menu item.

**Build.**
1. Model `RemediationTicket` in `dojo/pro/remediation/models.py`:
   - `action` OneToOne → `RemediationAction`, CASCADE, `related_name="jira_ticket"`;
   - `jira_instance_id` PositiveIntegerField, null;
   - `jira_key` CharField(64), blank;
   - `state` (`pending|created|failed`);
   - `error` TextField, blank;
   - `created_by` FK `dojo.Dojo_User`, SET_NULL;
   - `created_at`, `updated_at`.

   Migration `0003_remediationticket`.
2. `services.request_ticket(action, *, user)`:
   - Resolve `jira_project = dojo.jira.helper.get_jira_project(action.product)`. Raise `ValueError("No Jira
     project is configured for this asset.")` when `is_jira_enabled()` is false, the project is missing, or
     `jira_project.jira_instance` is missing.
   - Refuse when a ticket is already `created` or `pending`.
   - Create the row as `pending` and dispatch `tasks.create_jira_ticket(action.id, user.id)`.
3. `tasks.create_jira_ticket`:
   - Call `dojo.utils_ssrf.validate_url_for_ssrf(instance.url)`, then `jira = jira_helper.get_jira_connection(instance)`,
     then `jira.create_issue(fields={...})`. The fields are:
     - `project {key: jira_project.project_key}` and `issuetype {name: instance.default_issue_type}`;
     - `summary=action.title[:255]`;
     - `description=services.ticket_description(action, open member findings)`;
     - `priority {name: instance.get_priority(action.max_severity)}`, when a severity is set;
     - `labels` from `jira_project.jira_labels`.
   - On success: set `jira_key`, set `action.ticket_url = f"{instance.url.rstrip('/')}/browse/{key}"` through
     `services.set_ticket`, and record a TICKET activity "Created Jira ticket %(key)s".
   - On failure: `state=failed`, set `error`, and record a `record_event(..., status=Status.FAILED,
     operation="create ticket")`.
4. Views: op `"ticket_create"` in `ACTION_OPS`, handled through `action_update`. `_json_row` and the export gain
   `ticket: {key, url, state} | null`. The Ticket column renders the key as a link.
5. Templates:
   - kebab and gear "Create Ticket" (`fa-ticket`), disabled with the title "No Jira project is configured for this
     asset." when unavailable;
   - Ticket card: a "Create Jira Ticket" button above the copy text when available. A `pending` ticket shows
     "Creating the ticket…". A `failed` ticket shows its error and a "Try Again" button.

**Done when.**
- `unittests/pro/test_remediation_ticket.py` passes, with the Jira client mocked (no network):
  - `test_create_ticket_dispatches_and_links_url`
  - `test_create_ticket_refused_without_jira_project`
  - `test_ticket_task_validates_url_against_ssrf` (a private-range URL ends `failed`)
  - `test_failed_ticket_records_diagnostics_event`
  - `test_create_ticket_requires_edit_permission`
  - `test_second_ticket_refused`
  - `test_get_does_not_write`
- With Jira disabled, the menu item is disabled with its reason, and the copy/link card works as before.
- The Ticket column and the export carry the key.

**Watch for.**
- Use the asset's `JIRA_Project`, never the engagement's. An action spans engagements of one asset.
- Do not create OSS `JIRA_Issue` rows. They require a finding, engagement or finding group, and OSS sync would act
  on them.
- Closing the Jira issue does not complete the action; only its findings closing does. Say so in the card's help
  text.

## Asset Hierarchy

**Pro reference** (`/ui/asset/hierarchy`; nav Assets › Hierarchy `fa-diagram-project`, placed before All).
- Header:
  - title "Asset Hierarchy", subtitle "Pick assets to map, then select a node to change where it sits.";
  - buttons "N assets Not in Any Hierarchy" (no parent and no children; opens that list), "+ New Asset" and
    "Choose Assets";
  - an asset list across the top with filters, and "Hide Asset List" to give the diagram full width.
- Left rail:
  - **ACTIONS** (disabled until a node is selected, with the reason on hover): Open Asset, Edit Asset, Add Child
    (an existing asset or a new one, same organization), Change Parent, Remove From Hierarchy (only when a parent
    exists; asks whether children are orphaned or moved up);
  - **HIERARCHIES** list (root asset + child count);
  - **SHOW ON NODES** checkboxes: Asset ID, Organization ID, Organization Name, Type, Child Count,
    Vulnerabilities, Findings;
  - **CANVAS**: Organization Boundaries toggle;
  - **LEGEND**: selected vs loaded.
- Centre: a pan/zoom node graph inside dashed organization boundaries.
  - Nodes show the name, "N Children" and a findings count.
  - Zoom in, Zoom out and Fit buttons sit bottom-left. Drag the background to pan.
  - "Load Parents" appears above a node whose parent is not loaded. "Load" appears below a node with hidden
    children, with a picker of 5/10/25/50/100.
- Right panel:
  - with nothing selected, "Hierarchy Overview" with the sentence "Nesting one asset under another rolls its
    findings up into the parent, so the hierarchy is what reporting follows.";
  - with a node selected, its Organization, parent, child count, and direct and indirect finding counts.
- Rules:
  - at most one parent;
  - no cycles;
  - a parent link never crosses organizations;
  - counts are computed on read: direct = the asset's own findings, indirect = its descendants', each finding
    counted once;
  - RBAC is unchanged: access to an asset grants nothing on its parent or children.
- The asset list gains PARENT ASSET and CHILD ASSETS (count + orange hierarchy icon) columns.

**Current state.** OSS `Product` has no parent. Nothing in the fork models a tree. The asset list is the OSS
`product` page.

**Build.**
1. New app `dojo/pro/hierarchy/` (label `pro_hierarchy`; register it like the attack surface app). Model
   `AssetParent`:
   - `child` OneToOne → `dojo.Product`, CASCADE, `related_name="pro_parent_link"`;
   - `parent` FK → `dojo.Product`, CASCADE, `related_name="pro_child_links"`;
   - `created_by` FK `dojo.Dojo_User`, SET_NULL;
   - `created_at`;
   - `CheckConstraint(~Q(child=F("parent")))`.

   Decorate it with `pghistory.track(pghistory.InsertEvent(), pghistory.UpdateEvent(), pghistory.DeleteEvent())`
   (the pattern in `dojo/auditlog/services.py`). The Pro Audit Log (`dojo/pro/governance/audit.py` `_registry`)
   then lists every parent-link change with no extra code. Migration `0001_initial` (it includes the event table).
2. `services.py`:
   - `set_parent(child, parent, *, user)`. Same `prod_type` is required. Cycle check: walk `parent`'s ancestors
     (one query loading the organization's links). It holds a per-organization lock
     (`select_for_update` on the organization's `AssetParent` rows) and raises `HierarchyError` with Pro's
     wording.
   - `remove_from_hierarchy(asset, *, children="orphan"|"move_up", user)`.
   - `add_child(parent, child, user)`.
   - The audit trail comes from the pghistory tracking in step 1.
   - Handler `on_product_saved` (post_save on `dojo.Product`, registered in `apps.py`): when `prod_type` changed,
     delete the links that now cross organizations, and notify the asset's owners once via `create_notification`
     (event `other`).
3. `queries.py`:
   - `forest(user, organization=None, roots=None)`: the authorized products
     (`get_authorized_products(Permissions.Product_View, user)`) plus their links in two queries.
   - `rollup_counts(product_ids)`: one aggregate of active findings and distinct vulnerability ids grouped by
     product; indirect counts are summed over descendants in Python.
   - Unauthorized ancestors render as a locked placeholder node "Hidden asset" without name or counts.
   - `unplaced_count(user)`.
4. Views and URLs:
   - `asset/hierarchy` → `pro_asset_hierarchy` (page);
   - `asset/hierarchy/graph` → `pro_asset_hierarchy_graph`, GET JSON `{nodes:[{id, name, organization {id,name},
     asset_type, parent_id, children_count, findings_direct, findings_indirect, vulnerabilities, can_edit}],
     organizations:[...]}`, paged by `roots` and `limit`;
   - `asset/hierarchy/change` → `pro_asset_hierarchy_change` (POST `op` = set_parent | add_child | remove, plus
     `children` mode).

   Edit requires `Permissions.Product_Edit` on the child and on the new parent (pending the owner decision).
5. `dojo/templates/pro/hierarchy/hierarchy.html` and `dojo/static/dojo/js/pro/hierarchy.js`: a hand-rolled SVG
   tidy-tree layout, since no graph library ships in `components/package.json`. Wire the controls above, render
   text with `textContent`, and read colours from CSS tokens so both themes work.
6. The asset list columns PARENT ASSET / CHILD ASSETS need an OSS template touch. Alternatively, show them in this
   app's list only. Pick the single `Pro:` call site in the asset list template, rendering through a template tag
   from this app.
7. Nav: Assets children become Hierarchy (`pro_asset_hierarchy`), Change Plans, All, Needs Attention.

**Done when.**
- `pro_asset_hierarchy` returns 200. The graph JSON lists only authorized assets, and hidden ancestors carry no
  name. A change POST by a View-only user returns 403; a cycle or a cross-organization parent returns 400 with the
  reason. GET writes nothing.
- `unittests/pro/test_hierarchy.py` passes:
  - `test_set_parent_rejects_cycle`
  - `test_set_parent_rejects_cross_organization`
  - `test_single_parent`
  - `test_remove_move_up_and_orphan`
  - `test_org_change_drops_crossing_links_and_notifies`
  - `test_rollup_counts_direct_and_indirect`
  - `test_graph_hides_unauthorized_ancestors`
  - `test_change_requires_edit_on_both_assets`
  - `test_get_does_not_write`
  - `test_graph_query_count_is_bounded`
- The canvas, rail and overview match the reference in both themes.
- The nav item appears under Assets.

**Watch for.** Only the `parent` relationship is in scope. Pro's `contains`, `derived_from` and `deploys_to`
edges, and hierarchy suggestions, need container-image locations OSS lacks.

## Attack Surface: Dependencies and Source Code

**Pro reference.**
- **Dependencies** (`/ui/dependency/all`): a global list of every dependency, with pURL filters (`purl_type`,
  `namespace`, `name`, `version`, tags) and ordering by name, version and active findings.
  - Button "New Dependency".
  - Row contract, as on the Vulnerability Explorer's Affected Dependencies panel: `{purl_type:"generic",
    namespace:"", name, version, purl:"pkg:generic/<name>@<version>", findings_total, findings_active,
    products_impacted, severity}`.
  - Columns: PACKAGE (PURL), TYPE (tag), VERSION, TOTAL FINDINGS, ACTIVE FINDINGS, ASSETS IMPACTED, SEVERITY.
- **Source Code** (`/ui/location/code`): every code location, `path/to/file.py:42` (or the path alone when no
  line), with filtering and tagging.
  - Code locations are shared: two findings at one file:line reference one location.
  - Columns: VALUE, ASSETS, ACTIVE FINDINGS, TOTAL FINDINGS, SEVERITY.

**Current state.**
- OSS has no dependency or code location types; only `url` exists.
- The same inventory is derivable from findings: `component_name`/`component_version`, and `file_path`/`line`.
- `dojo/pro/explorer/queries.py` `dependencies_breakdown(findings, cap)` already builds the pURL rows for one
  vulnerability.
- OSS `components` (`dojo/components/views.py`) lists name/version without pURL or assets.

**Build.**
1. `dojo/pro/attack_surface/queries.py`:
   - `dependencies(user, params)`: `get_authorized_findings(Permissions.Finding_View, user)` excluding empty
     `component_name`, `.values("component_name", "component_version")` with `findings_total`,
     `findings_active`, `products_impacted` (distinct) and `worst` severity. It is filterable by name/version
     (icontains) and `product`, and ordered in SQL. Factor the pURL synthesis out of `dependencies_breakdown` into a
     shared helper and call it from both.
   - `code_locations(user, params)`: the same grouping on `file_path`, `line`.
2. Views:
   - `dependency/all` → `pro_dependencies`;
   - `location/code` → `pro_code_locations`.

   Each row links to the Findings list filtered on the component or file path.
3. Templates `dependencies.html`, `code_locations.html`, with the subtitle "Derived from findings: only
   dependencies (code locations) that a scanner reported a finding on appear here."
4. Leave out "New Dependency" and tagging. There is no dependency record to create or tag. The help tooltip says
   so.
5. Nav items Dependencies (`pro_dependencies`) and Source Code (`pro_code_locations`), both login-gated.

**Done when.**
- Both routes return 200, and the lists include only authorized findings' components/paths. Counts match a direct
  aggregate in tests. The pURL equals the explorer panel's.
- `unittests/pro/test_attack_surface_inventory.py` passes:
  - `test_dependencies_scoped_to_user`
  - `test_code_locations_group_by_path_and_line`
  - `test_purl_matches_explorer_panel`
  - `test_get_does_not_write`
  - `test_list_query_count_is_bounded`
- The layout matches the reference and the derived-data subtitle is visible.

**Watch for.** Group in SQL and page with `Paginator` over the values queryset. Never materialize all
components in Python.

## Component Support Metadata from SBOMs (P7 7.7)

**Pro reference.** PRO-FEATURE-MAP.md P7 row 7.7: "Read supplier and end-of-support data from CycloneDX/SPDX imports
through the post-import hook; carry it into an SBOM export", reusing the Dependency records (Set Support Metadata,
`pro_dependency_support`) and the hooks. No Pro demo capture was made for this slice: Pro reads the same data through
its Locations importer, which has no page of its own.

**Current state.** The OSS CycloneDX (`dojo/tools/cyclonedx/`) and SPDX (`dojo/tools/spdx/`, 2.2/2.3 JSON and
tag-value) parsers keep no supplier, author or support data, and the importer keeps no copy of the report. The
Dependency record (`pro_attack_surface.Dependency`) holds supplier, supplier URL, support level and end of support,
entered by hand only; the Dependencies list and the FDA inventory and CycloneDX export (P6 6.7) read them.

**Fields read** (only these; anything else in the SBOM is ignored):

| Field | CycloneDX 1.4, 1.5, 1.6 (JSON and XML) | SPDX 2.3 (JSON and tag-value; 2.2 has no `validUntilDate`) |
|---|---|---|
| identity | `component.purl`; else `pkg:generic/<name>@<version>` with `group` as namespace | `externalRefs` `PACKAGE-MANAGER`/`purl` (tag-value `ExternalRef: PACKAGE-MANAGER purl`); else `pkg:generic/<name>@<versionInfo>` |
| supplier | `component.supplier.name` (OrganizationalEntity, 1.2+); else `manufacturer.name` (1.6); else `publisher` (1.0+) | `supplier` / `PackageSupplier` (§7.5: `Organization: <name> (<email>)` or `Person: ...`; `NOASSERTION` is none) |
| supplier URL | the first http(s) `supplier.url[]` (else `manufacturer.url[]`) | none (SPDX gives an email only) |
| author | `component.authors[].name` (1.6, joined with ", "); else `component.author` (1.0+, deprecated in 1.6) | `originator` / `PackageOriginator` (§7.6) |
| support level | property `defectdojo:support_level` (one of the Support Level keys) | none |
| end of support | property `defectdojo:end_of_support` (ISO date); else `defectdojo:end_of_life` | `validUntilDate` / `ValidUntilDate` (§7.27, 2.3: "the end of the support period for a package from the supplier") |

CycloneDX 1.4 to 1.6 have no native end-of-support or support-level field (`metadata.lifecycles`, 1.5+, is the SBOM's
own lifecycle phase, not the component's), so the two properties are the names the FDA export already writes
(`defectdojo:` prefix): a DefectDojo export imports back unchanged. SPDX annotations are free text and are not read.
Licences are not stored (7.6 Q4 is open with the owner).

**Build.**
1. Capture. One `Pro:` line in `BaseImporter.parse_findings` calls `hooks.record_scan_report(importer, scan)` after
   the parser ran: for a scan type an app registered (`hooks.register_scan_report_types`; attack_surface registers
   "CycloneDX Scan" and "SPDX Scan"), the report's bytes (at most `MAX_SBOM_BYTES`, 10 MB; a larger report is not
   kept and a warning is logged) are kept on the importer and moved onto `ImportEvent.scan_report` /
   `scan_report_name` by `run_post_import`. The importer itself is unchanged otherwise.
2. Dispatch. attack_surface's post-import handler (on commit, isolated) dispatches `capture_sbom_support` with the
   asset, test, user, scan type, file name and the report compressed (zlib, base64: the Celery serializer is JSON).
   It does nothing else.
3. Parse (`dojo/pro/attack_surface/sbom.py`, pure): JSON with `json.loads` (a document nested too deeply is refused),
   XML with `defusedxml` (DTDs, entities and external references refused), SPDX tag-value line by line; at most
   10,000 components, nested CycloneDX components to depth 10, every value cut to its column. A malformed, oversized
   or refused report records nothing and logs why.
4. Record (`services.record_sbom_support`): only when the importing user may view the asset (`Product_View`; no user,
   no record) and the asset is live. Per component carrying at least one field: the Dependency record of that
   identity in the asset's Organization (created on first sight), tied to the asset and to this test's findings that
   name the component. Idempotent: a re-import of the same SBOM writes nothing.
5. Precedence, per field: **manual > SBOM > none**. `Dependency.sbom_fields` lists the fields currently holding a
   value from an SBOM, with `sbom_recorded_at` and `sbom_test`. An SBOM value is written into a field only when it is
   empty or already an SBOM value. Setting a field by hand (Set Support Metadata, New or Edit Dependency) makes it
   manual; clearing it by hand leaves it empty, so a later SBOM may fill it again. The author has no manual input.
6. Display. The Dependencies list marks each SBOM value with an "SBOM" tag whose title gives the import time, and a
   hand-entered one with the time it was set; a hidden-by-default Author column. The FDA inventory shows the same tag
   and the author.
7. Export. The FDA CycloneDX 1.6 export writes `supplier` (as before), `authors: [{name}]` for the author, and the
   properties `defectdojo:support_level`, `defectdojo:end_of_support` (as before) plus
   `defectdojo:metadata_source` (`<field>=sbom|manual`, comma-separated) for the fields that hold a value.

**Done when.** `unittests/pro/test_attack_surface_sbom.py`: parse fixtures for CycloneDX 1.4/1.5/1.6 JSON and XML and
SPDX 2.3 JSON and tag-value (under `unittests/scans/pro/sbom/`); malformed, oversized, deeply nested and XXE inputs
refused with nothing written; the hook keeps the report and the handler dispatches on commit (dispatch asserted, then
the task run); precedence manual > SBOM; idempotent re-import; the FDA export carries the fields; scoping with RBAC off
and on; query counts bounded.

**Not built.** Licence storage (7.6 Q4), SPDX annotations, SPDX 3.0, CycloneDX 1.7, and reports over 10 MB.

**Status (2026-11-23).** Built as above (`e1a17c300`; tests in `unittests/pro/test_attack_surface_sbom.py`, see PROGRESS.md), with one change made while building: the Author column shows nothing (not the unavailable marker) when unset, since the author has no manual input. Not checked in a browser (no renderer was connected); the dev-stack page was checked over HTTP after one throwaway import.

## Asset Identity and Imports Follow Renames and Moves (P8 8.1, 8.2)

**Pro reference.** Captured read-only from the Pro demo (3.5.200-Pro, 2026-11-23; every non-GET aborted) and from
Pro's docs ("Asset Identity: Aliases" in `asset_modelling/engagements_tests/pro__assets`, "Pipelines that still use
the old names" in `asset_modelling/pro_hierarchy/reorganize_later`):
- The asset page has an **Asset Identity** widget (`fa-fingerprint`), help "Every name a source knows this asset by.",
  empty text "No identities recorded, so sources match this asset by name.", button **Add Identity**. Each identity
  shows its namespace, type, value and an origin tag: User (green, `fa-user-pen`), Connector (purple, `fa-plug`), Rule
  (orange, `fa-wand-magic-sparkles`), Import (blue, `fa-file-import`). Row menu **Withdraw** (confirm "Withdraw
  Identity": for a user identity 'Withdraw "<value>"? Sources that resolve this asset by that identifier will fall back
  to matching it by name.'). The add dialog has **Namespace** ("Select the Issuing Authority"), **Type** ("Select an
  Identifier Type") and **Identifier** ("The identifier, as the source spells it"). Add and Withdraw need AssetEdit.
  Identities are asserted or withdrawn, never edited.
- `GET /api/vue/asset_aliases/vocabulary/`: namespaces `dns` (hostname), `oci` (repository, image_digest, image_tag),
  `purl` (purl), `git` (repo_url, url), `hw` (mac_address, hw_uuid, serial_number), `cloud` (cloud_instance_id).
  `/api/v2/asset_aliases/` rows: `id, product, asset_name, namespace, alias_type, value, origin, connector_config,
  connector_name, created_at, updated_at`. "An identifier resolves to exactly one Asset." Writes to a `connector:`
  namespace are refused. `asset_aliases/conflicts/` lists connector records whose repository resolves to another asset.
- Flags: `asset_aliases` (Asset Identity, off by default in Pro) and `import_name_tolerance` (Imports Follow Renames
  and Moves). With it on, an import by `product_name` / `product_type_name` (`import-scan`, `reimport-scan`,
  `sbom-import`, v3 `import`) follows a rename ("When no Asset has the name the pipeline sends and exactly one Asset
  had it before a rename, the import goes into that Asset"), a move ("the Organization the Asset was in before the
  move, or a former name of the Organization it is in now") and an Organization rename when `auto_create_context`
  creates an asset. Limits: an Organization the asset was never in is refused with the same error as before; a former
  name stops working after 180 days or once another asset or Organization takes it; a name two assets had resolves to
  neither; names match exactly (case included); only a user who can view the asset gets this. Connectors use former
  names too, but never hand one to an asset another record of the same connector already maps.

**Owner answers.** Q13: one `Pro:` call in the importer's asset resolution, consulting the fork's data only while
`import_name_tolerance` is on. Q18: no feature flags; the switch is a superuser-only setting, off by default. Asset
Identity itself gets no switch: Pro's `asset_aliases` flag would only hide the card, and Q13/Q18 name no switch for it.

**Build (app `pro_hierarchy`, migration 0006).**
1. Models. `AssetAlias(product, namespace, alias_type, value, value_key, origin, created_by, created_at, updated_at)`,
   unique on (`namespace`, `alias_type`, `value_key`) across the instance; `value_key` is the normalized value (below).
   The duplicate-identifier validation message reveals only that an identifier exists elsewhere, not which asset holds it.
   `FormerName(kind, name, product, product_type, recorded_at)` with kinds `asset_name` (the asset's earlier name),
   `asset_organization` (the name of an Organization the asset was moved out of) and `organization_name` (an
   Organization's earlier name). FormerName rows are not purged (rows older than 180 days are ignored by resolution).
   `AssetIdentitySettings` singleton (pk=1) with `import_name_tolerance` (default off).
   All three tracked by pghistory.
2. Normalization (`identity.normalize`): every value is stripped; `dns` hostnames, `oci` values, `git` URLs and
   `hw_uuid` are lower-cased; a hostname loses a trailing dot; a git URL loses its scheme or `git@host:` prefix, a
   trailing `/` and `.git`; a MAC address keeps its 12 hex digits as `aa:bb:cc:dd:ee:ff` (anything else is refused);
   `purl`, `serial_number` and `cloud_instance_id` are kept as written. At most 500 characters.
   Identities of free-text types act like extra case-insensitive names that can capture auto-create imports by name
   (so only holders of Product_Edit may add or withdraw them).
3. Recording former names. `signals.py` receivers (no OSS model change): the name and Organization at load time are
   remembered on the instance (`post_init`, no query); `post_save` of a renamed asset writes `asset_name`, of a moved
   asset writes `asset_organization` (one query for the old Organization's name), of a renamed Organization writes
   `organization_name`. Recorded whether or not the switch is on. Bulk `QuerySet.update()` renames bypass model
   signals and are not recorded.
4. Resolver (`identity.py`), the single OSS touch point: `AutoCreateContextManager.process_import_meta_data_from_dict`
   ends with one `Pro:` line, `follow_renames_and_moves(data)`. Every by-name path calls that method before any
   lookup: the API v2 permission check, views and serializers (import, reimport), API v3 `import`, the UI import
   service and connector imports. It rewrites `product_name` / `product_type_name` in the dict to the current names;
   everything after it is the unchanged OSS code, so permissions (Import_Scan_Result on the asset,
   Product_Type_Add_Product on the Organization) and errors are exactly the OSS ones for the current names. With the
   switch off it returns after one cached settings read and the dict is unchanged. With it on, for the current user
   (none: nothing is rewritten):
   a. An asset has the sent name: when `product_type_name` is sent, differs from its Organization, and is the name
      of an Organization the asset was moved out of or a former name of its current Organization (that no
      Organization has now), it is rewritten to the current Organization's name. Otherwise nothing changes (OSS
      raises its conflict error).
   b. No asset has the sent name: candidates are the assets that had it as a former name, else the assets with an
      identity whose normalized value equals the sent name normalized for that identity's type. Only former names
      recorded in the last 180 days count. Candidates the user cannot view (`get_authorized_products(Product_View)`)
      are ignored. One candidate: `product_name` becomes its name, and `product_type_name` its Organization's name
      when (a)'s rule allows; an Organization the asset was never in is left as sent, so OSS refuses it as before.
      Several: refused with "<name> was a name of several assets; import by the current name or by id." (a
      ValueError, which every caller turns into a 400 or a form error). None: nothing changes.
   c. `product_type_name` names no Organization: the Organizations that had it as a former name (180 days) and the
      user may view (`get_authorized_product_types(Product_Type_View)`). One: rewritten; several: refused as in (b).
   Exact matching, case included, for names; identities match by their normalized value.
5. Connectors. `services.auto_map_record`, after the existing by-name match fails and before creating an asset,
   asks the same resolver (with Product_Edit) when the switch is on: one candidate not already mapped by another
   record of the connector is mapped; several give the warning "<record>: <name> was a name of several assets" and the
   record stays NEW.
6. Asset page. The existing `{# Pro: Parent Asset / Child Assets #}` include (`_asset_detail_rows.html`) gains an
   "Asset Identity" row: the identities as chips with their origin, or Pro's empty text, and a link to the asset's
   identity page (no new OSS template line). Page `/asset/<id>/identity`: Pro's card (help, count, origin tags, Add
   Identity form, Withdraw with Pro's confirm text) and a read-only Former Names table (name, kind, recorded,
   expires; former Organization names are shown to asset viewers). View: Product_View; add and withdraw: Product_Edit only, checked in the views.
7. API (Pro's paths, ahead of the v2 router): `GET/POST /api/v2/asset_aliases/` (`?product=`), `GET/DELETE
   /api/v2/asset_aliases/<id>/`, `GET /api/v2/asset_aliases/vocabulary/`. No update. Rows only for assets the caller
   may view (others 404); writes need Product_Edit; a namespace or type outside the vocabulary is refused.
8. Settings. Page `/settings/asset-identity` ("Asset Identity", superuser only, nav Settings > System) with the
   checkbox **Imports Follow Renames and Moves**. Its help text is written for administrators; the developer detail
   it summarises stays here: free-text identities as extra names (Product_Edit only, step 2), the duplicate-identifier
   message (step 1), former Organization names shown to asset viewers (step 6), FormerName rows never purged (step 1)
   and bulk `QuerySet.update()` renames not recorded (step 3).

**Done when.** `unittests/pro/test_hierarchy_asset_identity.py`: normalization and uniqueness; identity page and API
permissions with RBAC off and on; rename and move record former names; with the switch off an import by an old name
behaves exactly as OSS (dict untouched, new asset or the OSS error); with it on import and reimport (API v2 with
`product_name`/`product_type_name`, and the UI import service) land on the renamed or moved asset; a user who may view
but not import is refused as OSS refuses by name; ambiguity refused; connectors use the resolver; bounded queries. The
OSS importer suites (`unittests.test_import_reimport`, `unittests.test_import_request_queries`,
`unittests.test_importers_importer`, `unittests.test_importers_performance`, `unittests.test_rest_framework`) pass.

**Not built.** Pro's `name_resolution` block in the import response (the rewrite is logged instead); the nightly purge
of expired former names (they are ignored after 180 days); connector-asserted identities and repository conflicts
(no connector writes identities yet); Rule-, Smart Upload- and GitLab-import use of former names; the `asset_aliases`
switch (Q18).

## Location Map (P8 8.3)

**Pro reference.** Captured read-only from the Pro demo (3.5.200-Pro, 2026-11-23, admin, asset 23 "BU_A_App1"; every
non-GET aborted, the sign-in excepted) at `/ui/asset/23/location/all/` in light and dark, and from its page chunk
`AllLocations-*.js` (`useLocationMap`, `LocationMapActionsPanel`, `LocationMapDetailsPanel`):
- Breadcrumb Organization > Asset > Locations. Title "<asset> Locations", help "Every location this asset has, grouped
  by what it shares. Tick locations in the list to narrow the map; select a node for its findings." Buttons **New
  Location**, **Add Existing**, **Choose Locations** (shows a location list whose ticks narrow the map).
- The hierarchy canvas layout: a left rail ("Select a node on the canvas to act on it."; ACTIONS View Findings and Copy
  Value, for a single location only: "Select a single location: a group is drawn from several."; SHOW ON NODES
  Location Count and Findings (on), Status and Child Count (off); CANVAS Type Boundaries (on); LEGEND URLs, Source
  Code, Dependencies, Cloud Resources, Container Images, Domains, IP Addresses, Certificates, Selected in the List,
  Type boundary), the canvas with zoom out / in / fit, and a right panel **Map Overview**: "Each dashed region is one
  kind of location: URLs, source files, dependencies, cloud resources, container images, domains, IP addresses,
  certificates." / "Inside a region, locations are grouped by what they share: a host, a directory, a package, an
  account. Load pulls in more of a group." / "Select a node to see its findings by severity; tick locations in the
  list to narrow the map to them." / "Counts are distinct active findings, so a finding recorded on two locations under
  one group counts once there." Empty canvas: "No locations yet." with New Location.
- Data: `POST /api/vue/location_map/load_map/` (`product`, `location_types`, `initial_depth`, `nodes_per_level`,
  optional `location_ids`) returns `location_types` and `trees` (`root`, `nodes`, `edges` of `source_id` ->
  `target_id`); a node has `id`, `node_kind` (`type`, `group`, `location`), `location_type`, `name`, `location_id`,
  `location_value`, `status`, `relationship`, `parent_id`, `level`, `has_more_children`, `total_children`,
  `findings_count`, `locations_count`. `expand_node` (`node_id`, `offset`, `limit`, Load amounts 5/10/25/50/100,
  default 10) returns `nodes`, `edges`, `has_more`, `total`. `node_stats` returns a node's findings by severity. The
  demo's map load was a POST, so it was aborted: no populated map was seen ("Location Map Not Found" toast).

**Owner answers.** Q18: no feature flag (Pro's `locationMap` / `location_map`); gated like the other Locations pages
by `locations_enabled()` (404 when off).

**Build (app `pro_attack_surface`, no models, no migration).**
1. `location_map.py` reads, for one asset the user may view (`get_authorized_products(Product_View)`, live) and only
   from the user's authorized data. Five regions (the fork's location types with per-asset records):
   - URLs: OSS Locations in `get_authorized_locations(Location_View)` that the asset references
     (`LocationProductReference`) or that one of the asset's authorized findings references; grouped by host.
   - Source Code: the asset's authorized findings' `file_path`; grouped by directory.
   - Dependencies: the asset's authorized findings' component `name@version`; grouped by package name.
   - Container Images: the images the asset runs (`ContainerImageAsset`); grouped by registry/repository.
   - Certificates: the certificates seen on the asset (`CertificateAsset`); grouped by issuer.
   Findings counts are distinct active findings of the asset the user may view (`get_authorized_findings`), linked
   to the location (URL references, the finding's own path or component, `ContainerImageFinding`,
   `CertificateFinding`); a node's severity is the worst of them. A location's status is Active when it has one,
   else Mitigated. Another asset's findings, and locations only another asset references, never count or show.
2. Bounds: the initial map is at most the five region nodes, `MAP_PER_LEVEL` (10) groups per region and one overflow
   summary node per region ("N more <groups>") carrying the locations and distinct findings of the groups not drawn.
   A Load (expand) returns at most `MAP_MAX_LIMIT` (100) groups of a region or locations of a group, each page with
   its own overflow summary. Every read is a fixed number of aggregate queries per region, whatever the asset's size,
   under the hierarchy statement timeout (503 JSON when it runs out).
3. Endpoints (GET only, `login_required`, 404 when Locations are off or the asset is not viewable), paths mirror Pro
   without `/ui`: page `asset/<id>/location/all` (`pro_asset_location_map`), JSON `asset/<id>/location/map`
   (`pro_asset_location_map_load`), `asset/<id>/location/map/expand?type=&group=&offset=&limit=`
   (`pro_asset_location_map_expand`), `asset/<id>/location/map/stats?type=&group=&value=`
   (`pro_asset_location_map_stats`, findings by severity).
4. Page `pro/attack_surface/location_map.html` (extends `pro/base_pro.html`), drawn by `location-map.js` with the
   hierarchy canvas (its `dd-hier*` rail, canvas, zoom, card and panel styles; as built, regions stack top to bottom and a
   node's children wrap into rows sized to the canvas, so a 10-group region stays readable instead of one wide tree): rail Actions (Open
   Location, Copy Value), Show On Nodes (Location Count, Findings, Status, Child Count), Type Boundaries, Legend; the
   Map Overview panel with Pro's text; a node panel with its findings by severity. Entry point: a Location Map button
   in the asset page's existing Pro button include (`pro/hierarchy/_asset_detail_button.html`), shown while Locations
   are on; no new OSS template line.

**Done when.** `unittests/pro/test_attack_surface_location_map.py`: the JSON shape (regions, groups, edges, counts);
hidden assets, locations and findings never in nodes, edges or counts, with RBAC off and on; the cap and the
overflow summary with its counts, and Load returning the rest; Locations off -> 404 on the page and every endpoint;
an unviewable asset -> 404; GET writes nothing; query counts independent of the number of locations.

**Not built.** Cloud Resources, Domains and IP Addresses regions (Cloud Resources come from connector records, not
asset locations; Domains and IP Addresses are the URL hosts, already the URL groups); hand-entered Dependency
records without findings; New Location / Add Existing / Choose Locations (narrowing by a ticked list) and the
relationship editor; Pro's per-location reference status (the status shown is derived from active findings).

## Deeper Hierarchy Cleanup (P8 8.4)

The 13 Advisor > Hierarchy routes that answered 404 `not_available` after phase 4 (`hierarchy/ui/urls.py`, the
`NotBuiltView` block). Each is built where this fork has the data, or stays 404 with its reason.

**Pro reference.** Captured read-only from the Pro demo (3.5.200-Pro, 2026-11-29, admin; every non-GET aborted, the
sign-in excepted). Advisor > Hierarchy is now on there (`/ui/advisor/hierarchy`: 41 suggestions of h5, h5_empty, h6,
h7, h10, h12 and h12_hosts; no h1 or h9 suggestion exists, so the placement flow and the pair page were not seen
populated). Sources: GETs of every route under `/api/vue/hierarchy/` (the UI's prefix for the same views), Pro's v2
schema (`/api/v2/oa3/schema/`, whose operation descriptions are quoted below), and the UI chunks
`hierarchySuggestionRequests`, `HierarchySuggestions`, `HierarchySuggestionReview`, `DuplicateComparison`,
`DuplicateClosedReview`, `HierarchyShadowNotice` and `hierarchyVocabulary`.
- Answers seen: `label/` GET `{"label": null}`; `discovery/` GET 400 `{"detail": "This suggestion has no connector
  setting.", "code": "refused"}` on every non-h1 suggestion; `placement/` and `prevention/` GET 405 (POST only);
  `health/shadow/` `{"shadow_mode": false, "shadow_mode_changed_at": null}`; `health/precision/` `{sample_size: 50,
  checks: [{check, version, registered, gate_percent, gate_kinds, labeled, right, wrong, unclear, right_percent,
  needed, not_counted, status}]}` with gates 90 for h1 to h4 and 95 for h9 (`gate_kinds: ["duplicate_merge"]`), null
  elsewhere (`status` `no_gate`); `health/telemetry/` event counts (shown, opened, applying, applied, dismissed,
  snoozed, undone; by check; edits before apply; time to apply; measures with their first-100% times);
  `health/organize/` `{can_start: false, refusal: {code: "not_licensed", ...}, quota, run, proposal}`.
- Schema: `groups/{gid}/name/?name=` returns `lands_in` new / existing (`existing_id`) / existing_hidden / taken /
  group ("another group of this review has that name, named only when you may see it"); `rows/{row}/name/?name=`
  returns `status` free / same / taken ("never named") / in_review (`row`); `pairs/{pair}/` ("12-40", the lower id
  first) shows both assets, what they share, the pair's place among the open pairs you can see (position, count,
  previous, next) and the fixes, 404 for a pair you cannot see whole; `not_copies/` stops suggesting the pair ("with
  no pair left open it is resolved") and `restore/` takes that back ("a suggestion it was the last open pair of opens
  again"), both returning the suggestion detail; `label/` (superusers) GET and POST `{verdict: right|wrong|unclear,
  note}`, replacing any earlier label and recording the check's version and the suggestion's kind, answered as
  `{label: {verdict, note, check_version, kind, labeled_by {id, username}, labeled_at, counts, not_counted_reason}}`
  (`earlier_version`, `kind_changed`, `outside_gate`); `health/shadow/` (superusers) GET and POST `{shadow_mode}`:
  "While it is on, the checks run and store suggestions, only superusers see them (marked as shadow mode), everyone
  else is answered as if the feature were off, and nobody is notified"; `prevention/` creates Pro's Keep It Tidy
  Rules Engine rule ("acts on assets of the organization that have no parent, when one is created ... one whose name
  is in the table goes under that group parent"); `placement/` and `discovery/` turn on a connector's placement
  setting and run its discovery (h1); `organize/` starts an Advisor (AI) run.
- UI: Pro's UI has no shadow-mode switch (the API only). While shadow mode is on, the list and the review show a
  Shadow Mode notice ("Only superusers see these suggestions, and nobody is notified about them." / "Suggestions are
  labeled here, not applied, until shadow mode is turned off."), Undo is hidden, and a **Labeling Precision** table
  sits under the list (Check, Labeled, Right, Wrong, Unclear, Right Share, GA Gate, Status: Meets the Gate, Below the
  Gate, Needs N More, No Gate; "A check with a gate needs 50 labels. Unclear labels count as not right, and labels
  for an earlier version of a check are not counted."). The review page's **Label** card (superusers): Right "The fix
  is what should happen here.", Wrong "The fix should not happen here.", Unclear "It cannot be told yet. Counts as not
  right.", a note ("What made the suggestion right or wrong, for whoever tunes the check. Only superusers see it."),
  "Labeled by %(user)s on %(when)s.", and after saving "The label counts toward the precision of this check." or the
  reason it does not. Possible duplicates: **Compare One Pair**, "Pair %(position)s of %(count)s", Previous Pair /
  Next Pair, per side Created, Connectors, Engagements, Active Findings, Deduplication Pools, then What They Share and
  What Should Happen; a pair marked shows "Marked as not copies. This pair is not suggested again." with Undo; "Every
  pair of this suggestion is reviewed." when none is left.

**Routes.**

| Route | This build | Data source |
|---|---|---|
| `suggestions/{id}/groups/{gid}/name/` GET | **Built**: `lands_in` new, taken, existing_hidden or group (never existing: a renamed group is always created by its plan, and a name an asset holds is refused) | the viewer's groups under their draft (`View.groups`); asset names (unique) |
| `suggestions/{id}/rows/{row}/name/` GET | **Built**: `status` free, same or taken (never named); never in_review (no row of this build's lists is renamed in a review) | `rows_view` rows the viewer sees; asset names |
| `suggestions/{id}/pairs/{pair}/` GET | **Built** with h9 Possible Duplicates (below) | h9's stored pairs; live engagement and active finding counts of the two assets |
| `suggestions/{id}/pairs/{pair}/not_copies/` POST | **Built** | `HierarchyPairSuppression` (new side table, pghistory) |
| `suggestions/{id}/pairs/{pair}/restore/` POST | **Built** | the same |
| `suggestions/{id}/label/` GET, POST | **Built** (superusers) | `HierarchySuggestionLabel` (new side table, pghistory) |
| `health/shadow/` GET, POST | **Built** (superusers) | `HierarchyHealthSettings.shadow_mode`, `shadow_mode_changed_at` (new columns on this app's table) |
| `health/precision/` GET | **Built** (superusers) | labels grouped by check, verdict, version and kind |
| `suggestions/{id}/placement/` POST | Not built: h1 needs connector placement options and a discovery that records where each asset belongs; this build's connectors have neither | — |
| `suggestions/{id}/discovery/` GET, POST | Not built: the same (h1) | — |
| `suggestions/{id}/prevention/` POST | Not built: Keep It Tidy is a Rules Engine rule over assets; this build's Rules Engine acts on findings only (no asset trigger, no action that places an asset under a parent) | — |
| `health/organize/` GET, POST | Not built: Organize with Sensei is an Advisor (AI) run; AI Model Settings (#34) are not built | — |
| `health/telemetry/` GET | Not built: it counts a log of shown, opened, applied, dismissed and undone events that this build does not record | — |

**Build (app `pro_hierarchy`; migration `0007_hierarchy_cleanup`, rollback `migrate pro_hierarchy 0006_asset_identity`).**
1. h9 Possible Duplicates (`checks.check_possible_duplicates`, available, organization scope, not structural):
   - per Organization, each live asset's distinct hash codes of its active findings (live tests and engagements); a
     pair is suggested when the two share at least `duplicate_min_shared_hashes` hash codes and the share of shared
     codes over the union (Jaccard) is at least `duplicate_min_jaccard_percent`;
   - a hash code held by more than `MAX_DUPLICATE_HASH_ASSETS` (50) assets of the Organization is not counted (a
     common finding does not make two assets copies); at most `MAX_DUPLICATE_ROWS` (200,000) asset and hash rows are
     read per Organization, else the check skips it (`too_many_findings`) and leaves its suggestion as it is; at most
     `MAX_DUPLICATE_PAIRS` (500) pairs are stored, the highest share first; one fixed set of statements;
   - pairs marked not copies are left out; one suggestion per Organization (kind `possible_duplicates`, target
     `org:<id>:duplicates`), informational with confidence info: there is no fix to apply, since merging assets
     (Pro's Merge) and deduplication pools (Keep Both) are not built.
   - Viewer (D3; deviation from Pro, review round 3): Possible Duplicates is shown only to people who can see every
     asset and finding of the Organization (Product_View on every live asset, Finding_View on every active finding of
     them; superusers always), because pairs are derived from findings. Anyone else never sees an h9 suggestion: it is
     left out of every list tab, count and top list, and its detail, rows, pairs and actions answer 404, so nothing
     they read depends on what they cannot see (`suggestions.View.blind_in`, two queries). A pair is kept only while
     both assets are still in the suggestion's Organization.
   - Work caps: at most `MAX_DUPLICATE_ASSETS` (5,000) assets with hash codes and `MAX_DUPLICATE_CANDIDATES`
     (1,000,000) candidate pairs per Organization (else skipped, `too_many_assets` / `too_many_pairs`).
2. Pairs (`suggestions.pair_view`, `mark_not_copies`, `restore_pair`), same permission as dismiss (an editor of the
   suggestion's Organization, or a superuser):
   - `pairs/{pair}/`: `{pair, status (open | not_copies), position, count, previous, next, sides: [{id, name,
     organization {id, name}, created, engagements, active_findings}], shared: {findings, jaccard_percent,
     same_name}, fixes: [], marked: {by, at} | null}`; position and neighbours over the viewer's open pairs; 404 for
     a pair that is not one of the suggestion's, or with an asset the viewer cannot see;
   - a mark is per Organization (`HierarchyPairSuppression` unique on organization, low, high; migration
     `0008_pair_suppression_per_organization`); every pair route reads and writes only the suggestion's
     Organization's mark, and a pair whose two assets are not both in that Organization now is a 404;
   - `not_copies/`: on an open suggestion only (409 `not_open`); records the suppression once (a second call changes
     nothing); with no stored pair left open the suggestion is resolved (only viewers who see everything reach it);
     returns the detail;
   - `restore/`: removes the suppression; a suggestion resolved with no pair open opens again unless the check has
     opened another for that Organization since; returns the detail.
3. Name checks (`suggestions.group_name_check`, `row_name_check`), read under the viewer's draft, `name` 1 to 255
   characters (400 otherwise); a group or row the viewer cannot see is a 404; a suggestion with groups has no rows
   (400 `no_rows`), and one without groups has no groups to name (404).
4. Labels and precision (superusers; 403 `permission_denied` otherwise): `label/` GET and POST as Pro; `counts` is
   true when the label's check version is the check's current version and its kind the suggestion's kind now
   (`earlier_version`, `kind_changed`); `health/precision/` for every check of `checks.CHECKS` with Pro's gates (90
   for h1 to h4, 95 for h9), `sample_size` 50. Deviation: `gate_kinds` is null for h9, since this build's h9 has one
   kind (Pro counts only its Merge kind), so `outside_gate` is never answered.
5. Shadow mode (superusers): GET and POST `{shadow_mode}`; `shadow_mode_changed_at` moves only when the value changes.
   While it is on, the checks keep running; anyone but a superuser is answered as if the feature were off (no nav
   item or Sensei Advisor link, the pages 403, the API 403 `permission_denied`, the MCP tool lists nothing); a
   superuser's apply and undo answer 400 `shadow_mode`. This build sends no suggestion notifications, so nothing else
   is held back.
6. Pages: `/advisor/hierarchy` shows h9 in the Checks table, the Shadow Mode notice and the Labeling Precision table
   (superusers, while shadow mode is on; Undo of an applied suggestion is hidden then, as Pro), and a **Not in This
   Build** list naming placement, Keep It Tidy, Organize
   With Sensei and telemetry with their reasons; `/advisor/hierarchy/<id>` adds the Label card (superusers), the pair
   comparison of an h9 suggestion (Previous Pair, Next Pair, These Are Not Copies, Undo) and a live name check under
   each group rename. Shadow mode has no switch on the pages (as Pro: the API only).
7. Audit: labels and pair suppressions are pghistory-tracked models, so the Audit Log lists them as it lists the
   suggestion lifecycle. The shadow switch is a suggestion setting and, like `PATCH health/settings/`, is not audited
   (`HierarchyHealthSettings` is untracked).

**Done when.** `unittests/pro/test_hierarchy_cleanup.py`: each built route's response shape; hidden assets never
suggested, shown or counted (pairs, name checks, precision counts no hidden data), with RBAC off and on; not copies
and restore through their permissions, idempotent, resolving and reopening the suggestion; labels and precision for
superusers only; shadow mode hiding suggestions from everyone else and refusing apply and undo; the not-built routes
still 404 with their reason; GETs write nothing; query counts that do not grow with pairs or labels.

**Not built.** Merge and Keep Both for pairs (no `merge_assets` operation, no deduplication pools); Pro's per-side
connectors, records and pools and the shared identifiers and hosts (this build records none); the in_review status of
a row name; telemetry, Organize with Sensei, Keep It Tidy, connector placement and discovery (table above); a
shadow-mode switch on the pages (Pro has none either).

## Asset Discovery: unmanaged devices (P8 8.6)

**Pro reference.** Captured read-only from the Pro demo (3.5.200-Pro, 2026-11-29, admin; every non-GET aborted, the
sign-in excepted) at `/ui/device/unmanaged`, and from its chunks `appNav-*.js`, `index-*.js` and
`AllUnmanagedDevices-*.js`:
- Nav: EXPLORE › Attack Surface › **Asset Discovery** (`fa-laptop`, NEW), after Certificates and before Components,
  visible with the `deviceDiscovery` flag and the `ConnectorView` permission; the route has the same two checks and
  the docs page `/asset_modelling/pro__unmanaged_devices/`. Palette description: "Devices an EDR connector sees on
  the network without its own agent, as candidates to review."
- Page: title "Asset Discovery" with a Documentation button; tiles Active, Stale and Dismissed (0 each on the demo,
  from `/api/vue/discovered_devices/summary/`); a Show Dismissed switch; the list from `/api/vue/discovered_devices/`
  with columns Name, IP Addresses, MAC Addresses, Operating System, Device Type, Manufacturer, Source, How Found,
  Confidence, Onboarding Status, Last Seen, State; empty state "No devices found." with Documentation. A tour text
  says devices are listed for the CrowdStrike Falcon and Microsoft Defender for Endpoint connections that have
  Report Unmanaged Devices turned on (the `unmanaged_devices` option of Pro's `crowdstrike` and `defender`
  connectors). The demo has no device.

**Owner answers.** Q10: make the page available with Pro's empty state until an EDR asset connector exists; no
invented devices. Q18: no feature flag: gated like the other Locations pages by `locations_enabled()` (404 when off),
and, as in Pro, by the connector view permission (`user_is_configuration_authorized(connectors VIEW_PERMISSION)`).
The nav item uses exactly that check (`ctx.config(VIEW_PERMISSION)` and `locations_enabled()`), so a non-staff user
granted the permission directly or through a group sees it too (P8 8.6 review).

**Build (app `pro_attack_surface`, no model, no migration).** Page `device/unmanaged` (`pro_unmanaged_devices`, GET
only), template `pro/attack_surface/unmanaged_devices.html` (extends `pro/base_pro.html`): the title, Documentation
link, a sentence in our own words that EDR connectors list here the devices they see without an agent and that no
such connector exists in this edition yet, Pro's column headers and the "No devices found." empty state. No tiles,
Show Dismissed or filters: with no source there is nothing to count, and the page shows no number it cannot compute.
Nav item `attack_surface.asset_discovery` with Pro's keywords.

**Done when.** `unittests/pro/test_attack_surface_devices.py`: the page renders the empty state and Pro's columns for
a connector viewer; a non-staff user granted the permission opens it and sees the item; a user without the permission
is denied and does not see the item; the item sits between
Certificates and Components; Locations off hides the item and 404s the page; POST is refused.

**Not built.** Device records, the EDR connectors (CrowdStrike Falcon, Microsoft Defender for Endpoint) and their
Report Unmanaged Devices option, the tiles, Dismiss and Show Dismissed.

## Change Plans

**Pro reference** (`/ui/asset/hierarchy/plans`; nav Assets › Change Plans `fa-list-check`).
- A plan is a list of operations on the asset tree. Creating it writes nothing: DefectDojo resolves names to ids,
  checks each operation, and records a **diff**.
- Operations:
  - `set_parent` (null removes it);
  - `set_organization` (with the subtree unless `move_children:false`);
  - `set_fields` (priority inputs, SLA configuration, contacts, `tags_add`/`tags_remove`);
  - `create_organization`.
- Names match exactly first, then case-insensitively. Ambiguous or unseen objects are errors.
- Diff sections, each with a count: `organizations_created`, `changes` (per asset and field from → to, with
  moved descendants marked), `parent_links_removed`, `recalculation` (affected organizations/assets),
  `errors` (`{code, message}`, `forbidden` for disallowed operations), `summary`.
- Statuses: **draft → applying → applied | failed**, and **stale** when current values drifted from the diff.
- List page: every visible plan with status and counts. Buttons **Import CSV** and **Download Current State as
  CSV**.
- Detail page:
  - the diff grouped by kind, with a filter box narrowing every group;
  - buttons **Export as CSV**, **Run Plan** (draft), **Undo** (applied; creates a reverse draft plan, leaving
    created organizations in place) and **Re-run Dry Run** (stale).
- Apply order: organizations, moves in batches of 500 (never splitting a tree), parent changes, fields in batches
  of 500, then priority recalculation once per affected organization. A failed batch rolls back and stops the
  plan.
- Limits: 10,000 operations per plan, 10,000 CSV rows. CSV: an empty cell changes nothing and `null` clears;
  cells starting with formula characters are exported with a leading apostrophe, and uploads strip it.
- Visibility: the creator, the applier and superusers.

**Current state.** None. It depends on `AssetParent` from Asset Hierarchy.

**Build.**
1. Models in `dojo/pro/hierarchy/models.py`:
   - `ChangePlan`: `name`, `ops` JSON, `diff` JSON, `status`, `result` JSON, `created_by`, `applied_by`,
     `created_at`, `applied_at`, and `undo_of` FK self (null).
   - Migration `0002_changeplan`.
2. `plans.py`:
   - `dry_run(ops, user) -> diff`: pure validation through the hierarchy services and `user_has_permission`, no
     writes.
   - `apply(plan, user)`: re-run the dry run, mark the plan `stale` on drift, otherwise apply in Pro's order
     inside per-batch transactions. Wrap the whole apply in `pghistory.context(change_plan=plan.id)`, so the
     audit log ties every change to the plan.
   - `undo(plan, user)`.
   - `csv_export(user, organization)` and `csv_import(file, user)`, using the formula-escaping rule.
3. Celery `tasks.apply_change_plan(plan_id, user_id)`. It records `record_event` and calls
   `dojo.pro.prioritization.tasks.recalculate_products_task` once per affected organization's products.
4. Views:
   - `asset/hierarchy/plans` → `pro_hierarchy_plans`;
   - `asset/hierarchy/plans/<int:plan_id>` → `pro_hierarchy_plan`;
   - POST `.../run`, `.../undo` and `.../rerun` → `pro_hierarchy_plan_action` (op);
   - GET `.../export.csv` → `pro_hierarchy_plan_export`;
   - GET `asset/hierarchy/assets.csv` → `pro_hierarchy_assets_csv`;
   - POST `asset/hierarchy/plans/import` → `pro_hierarchy_plan_import`.
5. Templates `plans.html`, `plan.html`, and the nav item.

**Done when.**
- Every route returns 200/302 for the creator and 404 for another non-superuser. POST-only actions return 405 on
  GET. A plan with any error cannot be run (the button is disabled with the reason).
- `unittests/pro/test_hierarchy_plans.py` passes:
  - `test_dry_run_writes_nothing`
  - `test_forbidden_op_reported`
  - `test_apply_in_order`
  - `test_drift_marks_stale`
  - `test_undo_creates_reverse_draft`
  - `test_csv_roundtrip_escapes_formulas`
  - `test_limits_enforced`
  - `test_plan_visibility`
- The pages match the reference in both themes.

**Watch for.** Secondary organization memberships (`add_membership`/`remove_membership`) do not exist in OSS.
Reject those operations with code `unsupported`.

## Vulnerability aliases (Link as Alias / Unlink)

**Pro reference.** The vulnerability detail page has a **Related Identifiers** block:
- Linked rows: green tag "Linked" + ID + external icon + "via <source>" + text button "Unlink".
- Co-occurring rows: grey tag "Co-occurring" + ID + icon + text button "Link as Alias".
- Below the rows: an input (placeholder "e.g. CVE-2021-44228") and an orange "Link as Alias" button.
- Empty state: "No related identifiers".
- Contract: `alternative_ids:[{vulnerability_id, vulnerability_id_type, linked:bool, source:str|null, url}]`.
- Writes: `POST vulnerability_aliases/link {vulnerability_id, alias_of}` and
  `POST vulnerability_aliases/reject {...}`.
- The finding detail page's "Linked Identifiers" row lists the aliases.

**Current state.**
- `queries.related_identifiers(user, vulnerability, findings)` returns co-occurring IDs only.
- `vulnerability_detail.html` renders them as "Co-occurring" with the shared-findings count. There is no link
  model or write path.

**Build.**
1. Model `VulnerabilityAlias` in `dojo/pro/explorer/models.py`:
   - `vulnerability` FK `dojo.Vulnerability`, CASCADE;
   - `alias_of` FK `dojo.Vulnerability`, CASCADE;
   - `status` (`linked|rejected`);
   - `source` CharField(64), default `"manual"` (`"osv"` for rows written by the OSV sweep);
   - `linked_by` FK `dojo.Dojo_User`, SET_NULL, null;
   - `created`, `updated`;
   - unique `(vulnerability, alias_of)`;
   - Check constraint: `vulnerability != alias_of`.

   Store each pair once, ordered by id. Migration `0002_vulnerabilityalias`. This is the only alias table: the
   prioritization section's "Vulnerability alias lookup (OSV)" writes `source="osv"` rows into it (and creates this
   model with exactly these fields if it ships first), and builds the finding page's **Linked Identifiers** row
   from it. A person's `rejected` row always wins over OSV.
2. `services.link_alias(a, b, user)` and `unlink_alias(a, b, user)` (sets `rejected`). Typed IDs resolve through
   `queries.find_vulnerability`; an unknown ID returns the error "No findings report %(id)s.". Permission: the
   link is instance-wide, so require `Permissions.Finding_Edit` on every finding referencing either ID, the same
   rule as `rootcauses.can_manage`.
3. `queries.related_identifiers` returns linked rows first (`linked: True`, `source`), then co-occurring rows not
   rejected. Vulnerability search also matches the IDs aliased to the search term.
4. URLs: POST `vulnerability-aliases/link` → `pro_vulnerability_alias_link`, and POST `vulnerability-aliases/unlink`
   → `pro_vulnerability_alias_unlink`. Keep them outside the `vulnerability-explorer/` prefix: the detail regex
   accepts any path.
5. Template: the Linked/Co-occurring rows, the buttons, the input and the empty state exactly as above. Buttons
   appear only for users who pass the permission.

**Done when.**
- Both POSTs work for a user with edit on all referencing findings, return 403 otherwise, and return 405 on GET.
- `unittests/pro/test_explorer_aliases.py` passes:
  - `test_link_and_unlink`
  - `test_link_requires_edit_on_all_referencing_findings`
  - `test_rejected_cooccurrence_hidden`
  - `test_search_matches_alias`
  - `test_unknown_id_rejected`
  - `test_get_does_not_write`
- The block matches Pro's tags and copy in both themes.

**Watch for.** Pro auto-links co-occurring IDs at import (`source "import:cooccurrence"`). Here links are made
only by people or by the OSV lookup (an external alias record, shown "via OSV"). Co-occurrence stays visibly
labelled "Co-occurring"; never present a heuristic as a link. Unlinking an OSV row sets it `rejected`, so the next
sweep does not bring it back.

## Root cause list in SQL

**Pro reference.**
- `/ui/root-cause/all` lists rows `{cause_type, display_name, identity_key, fixed_version, cve_list,
  active_member_count, product_count, organization_count, max_priority, risk, muted, subsumed_by_name}`.
- Server-paged with `?offset&limit&o=`.
- The TYPE column filter is a free-text box with placeholder "component / cve".

**Current state.** `rootcauses.root_causes()` runs two grouped queries (`component_groups`, `cve_groups`),
then merges, filters (`_matches`), sorts (`_sort`) and pages the rows in Python. Rows are bounded by the distinct
component@version and CVEs in the user's scope. The Type filter is a component/cve multi-select.

**Build.**
1. Push every condition into SQL `HAVING` filters on each grouped queryset before evaluation: name, cause_type,
   risk, active_member_count, max_priority, muted (via `Exists` on `RootCauseState`). Keep the coverage rule as it
   is.
2. Replace the Python merge with `component_qs.union(cve_qs, all=True)`, over aligned `.values()` columns cast to
   common types (`Value("component")`/`Value("cve")` as `cause_type`). Order with the `ORDERING` map and page
   with `[offset:offset+limit]`. Only the visible page is post-processed with `_finish`/`_attach_state`.
   `fixed_version` ordering stays in Python and is applied only when `o=fixed_version` is requested.
3. Change the Type filter to Pro's free-text box (`icontains` on `cause_type`).

**Done when.**
- `test_explorer_root_causes.py` passes unchanged, plus `test_root_cause_list_query_count_constant` (identical
  query count for 5 and 200 root causes) and `test_type_text_filter`.
- Results and order are identical to the previous implementation on the fixture world (a parity test).

**Watch for.** CVE coverage needs every component key in the user's scope, not just the filtered page. Compute
that key set once per request, as now.

## Team ownership and Work by Team

**Pro reference.**
- Row field `owner_team null | {id, name}`; optional queue column **Team**.
- Overview **"Work by Team"** table: TEAM | ACTIONS | FINDINGS | OVERDUE (red bold) | UNASSIGNED, with a "No team"
  row for unowned work.
- Sankey target "Team".
- The detail **Ownership** card (pencil, aria "Change ownership") holds Assignee, Team, Asset and Organization.
- **My Teams** scope (`my_teams=true`) means actions owned by the user's teams.

**Current state.**
- No owner team.
- `queries.summary` emits one "No team" row (`queries.py` around line 432), and the overview note says so.
- `queries.team_product_q` interprets My Teams as "assets your groups are members of".
- The Team column and the Ownership card show "No team".
- Nothing in this fork creates groups or group memberships: the OSS group pages and APIs are absent
  (`dojo/urls.py:112-140` comments), and the group tables are `managed=False` shells. Groups become manageable only
  with "RBAC mode with Roles and Groups pages" in `identity.md` (Groups pages, SSO group mapping, SCIM groups).

**Build** (assuming the owner confirms team = DefectDojo group, and after RBAC mode exists; without it every
action stays "No team" and the feature has nothing to show).
1. Add `owner_team_id = PositiveIntegerField(null=True, db_index=True)` to `RemediationAction`. This is the Pro
   app's own table, and a plain id keeps it clear of the `managed=False` `Dojo_Group` shell in
   `dojo/authorization/models.py`. Migration `0004_owner_team`.
2. Engine: in `_refresh`, derive the team when `"owner_team"` is not in `overridden_fields`. Use the single group
   that is a member of the asset (`Product_Group`), or else the single group of its organization
   (`Product_Type_Group`); otherwise null. Prefetch the groups per asset in `regroup_product` (one query).
3. `services.set_team(action, group_id, *, user)` adds `"owner_team"` to `overridden_fields`. The Ownership dialog
   gets a Team select limited to groups that can view the asset.
4. `queries.apply_scope` uses `owner_team_id__in=<user's group ids>` for My Teams. `summary` "teams" groups by
   `owner_team_id`, with names from one `Dojo_Group` lookup. The Sankey team target uses the same values. Remove
   the "No owning team in this edition" notes.

**Done when.**
- `test_remediation_teams.py` passes:
  - `test_team_derived_from_single_asset_group`
  - `test_ambiguous_groups_leave_no_team`
  - `test_manual_team_survives_regroup`
  - `test_my_teams_filters_by_owner_team`
  - `test_work_by_team_counts_scoped`
  - `test_set_team_requires_edit`
- The overview table matches Pro, and its counts are scoped.

**Watch for.** Upstream plans to delete the `dojo/authorization/models.py` shells. Never add an FK to
`Dojo_Group` from a Pro migration.

## Saved table views

**Pro reference.**
- The "Default" picker on every list (table names seen: `RemediationCampaignActionsTable`, `RootCausesTable`,
  `AssetsNeedingAttentionTable`) is the generic Table preferences component.
- Its menu: **My Preferences** (the user's saved views), **Shared Preferences** (views others published), **Save
  as New Preference**, **Reset All Preferences**.
- A view stores columns, density, filters and ordering.
- `GET /api/vue/table_preferences/by_table/<TableName>/` returns a list (empty on the demo).

**Current state.** Column choice and density live in `localStorage` (`remediation.js` `storageGet/storageSet`,
`explorer.js` `STORE`). There is no picker.

**Build** (in `dojo/pro/shell/`, the cross-cutting app). This entry is the single spec of the shared store: the
analytics section ("Saved table views" in `analytics.md`), the governance tables (`identity.md`, "Deliberately not
planned"), the prioritization tables and the platform-settings list pages adopt it by registering their tables in
`TABLES`; none of them adds its own model or URL.
1. Model `TableView`:
   - `table` CharField(64), validated against a `TABLES` registry in `shell/constants.py` (a dict of table key →
     allowed column keys; start with `remediation_actions`, `remediation_campaign_actions`, `root_causes`,
     `assets_needing_attention`, `vulnerability_explorer`);
   - `name` CharField(100);
   - `owner` FK `dojo.Dojo_User`, CASCADE;
   - `shared` bool;
   - `state` JSON `{columns:[str], density:"comfortable"|"compact", query:str, page_size:int}`, validated with
     key and size limits (`columns` must be keys of that table in `TABLES`; at most 20 views per owner and table);
   - `created`, `updated`;
   - unique `(owner, table, name)`.

   A new migration in `dojo/pro/shell/migrations/`: `0001_initial` if no shell model exists yet, otherwise the next
   number (Layout Defaults, Appearance and Form Configuration in `platform-settings.md` also add shell models).
2. Views:
   - `shell/table-views/<str:table>` → `pro_table_views`: GET returns `{mine:[…], shared:[…]}`; POST creates a
     view.
   - `shell/table-views/<str:table>/<int:view_id>` → `pro_table_view`: POST updates or deletes. Only the owner or a
     superuser may change a view; sharing follows the owner decision.
3. Partial `pro/shell/_table_views.html`, included where the explorer and remediation toolbars render "Default",
   driven by one `core.js` helper `DDPro.tableViews(rootEl, {key, columns, defaults})` that every adopting table
   (analytics, governance, platform-settings lists) reuses. Applying a view navigates to its `query` and sets
   columns and density. "Reset All Preferences" clears the localStorage keys.

**Done when.**
- `test_shell_table_views.py` passes:
  - `test_crud_own_views`
  - `test_shared_views_visible_read_only`
  - `test_unknown_table_rejected`
  - `test_state_validation`
  - `test_csrf_required`
  - `test_get_does_not_write`
- The picker appears on the Action Queue, Campaign actions, Root Causes, Needs Attention and Vulnerability
  Explorer lists, with Pro's four menu entries; `reverse("pro_table_views", args=["root_causes"])` resolves and a
  GET for an unregistered table key returns 404.
- `_table_tools.html` renders the picker next to Columns and density.

**Watch for.** `query` is replayed as a URL. Store only the query string (no scheme/host), and re-parse it
through each page's own filter parser.

## Read-only REST API

**Pro reference.** The contracts captured from `/api/vue/` and recorded above in this file and in the code:
- remediation actions list/detail/findings/activity and campaigns (row fields as in `ui/views.py` `_json_row`);
- vulnerability explorer list/detail/products/parsers/dependencies.

All are DRF limit/offset `{count, next, previous, results}`.

**Current state.** `dojo/pro/remediation/api/urls.py` and `dojo/pro/explorer/api/urls.py` `add_urls` are no-ops.
The only JSON is the session-auth `pro_remediation_summary` and the explorer panels.

**Build.**
1. `dojo/pro/remediation/api/serializer.py` and `views.py`: `ReadOnlyModelViewSet`s
   `remediation_actions` (+ `@action findings`, `activity`, `summary`) and `remediation_campaigns`. Querysets
   come from `queries.authorized_actions(request.user)` and `queries.campaigns`. Filters mirror the queue
   (`queries.apply_filters` on `request.query_params`). Field names match Pro's.
2. `dojo/pro/explorer/api/`: a `vulnerability_explorer` viewset over `queries.vulnerability_rows`, with `products`,
   `parsers` and `dependencies` actions.
3. Register both in each `add_urls(router)`. Use `IsAuthenticated` plus object scoping (404 outside scope), no
   write methods, and `extend_schema` annotations.

**Done when.**
- `test_remediation_api.py` and `test_explorer_api.py` pass:
  - a list scoped to one asset;
  - 404 for an action on another asset;
  - 405 on POST/PUT/DELETE;
  - field names equal to Pro's contract;
  - a query bound on the list.
- `unittests.test_schema_snapshot` is updated deliberately and passes, and `unittests.test_rest_framework`
  passes.

**Watch for.** Upstream's API tests enumerate registered routes. Run `unittests.test_apiv2_methods_and_endpoints`.

## Needs Attention: Unplaced reason

**Pro reference.** On Assets > Needs Attention (`/asset/needs-attention`) the Reason segmented control reads
`All (n) | Unplaced (n) | Missing Priority Data (n)`. An asset is **Unplaced** while it still sits in the
organization a connector created by default. Its Reason tag is amber, text "Unplaced", tooltip "Still in the
organization a connector created by default." The CONNECTOR column lists the names of the connectors that placed it
(comma-joined), and a "Connector" dropdown filter appears when any asset has one. The summary's `by_reason` carries
`connector_default_org`. Moving the asset to another organization clears the reason.

**Current state.** `dojo/pro/explorer/constants.py` defines `REASON_UNPLACED = "connector_default_org"`;
`dojo/pro/explorer/queries.py` (`assets_needing_attention`, `needs_attention_summary`, and the comment near the
priority-field rules) computes only Missing Priority Data, and the page hides the Unplaced segment
(`unittests/pro/test_explorer_needs_attention.py` asserts "Unplaced" is absent). The asset-connector framework
(`connectors-import.md`, "Connector framework: asset connectors") gives every ASSETS spec a `default_organization`
and creates that organization in `organization_for(...)` when a discovered record names none.

**Build.**
1. `dojo/pro/connectors/models.py`: new side table `ConnectorOrganization(product_type OneToOne "dojo.Product_Type"
   on_delete CASCADE, connector FK UpstreamConnector on_delete CASCADE, created_at)`. Write a row in
   `organization_for(...)` at the moment the framework creates a default organization (never for an organization
   that already existed). Data migration: link existing organizations whose name equals the `default_organization`
   of a configured connector's spec and that hold only assets mapped by that connector's records.
2. `dojo/pro/connectors/queries.py`: `connector_default_organizations() -> dict[int, list[str]]` (organization id to
   connector names), one query.
3. `dojo/pro/explorer/queries.py`: `assets_needing_attention` accepts `reason="unplaced"` and annotates
   `unplaced = Q(prod_type_id__in=<ids from step 2>)`; `needs_attention_summary` adds
   `by_reason["connector_default_org"]` and `by_connector` in the same aggregate. Replace the comment that says the
   reason cannot be computed.
4. Template: show the Unplaced segment, the amber tag with Pro's tooltip, the Connector column and dropdown only when
   at least one connector default organization exists; otherwise keep today's page.

**Done when.**
- With a connector that created "GitHub Connector" and two assets in it, the page shows `Unplaced (2)`, the amber
  tag with the tooltip text and the connector name; moving one asset to another organization shows `Unplaced (1)`.
- An organization a user created by hand with the same name never counts as Unplaced.
- A reader who can see only one of the two assets sees `Unplaced (1)`; counts come from
  `get_authorized_products(Permissions.Product_View, user)` only.
- With no connector default organization the segment stays hidden, as today.
- New tests in `unittests/pro/test_explorer_needs_attention.py`: `test_unplaced_counts_connector_default_org`,
  `test_unplaced_ignores_hand_made_namesake`, `test_unplaced_is_scoped`, `test_unplaced_hidden_without_default_org`;
  the page stays within its existing query bound. ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.** The data migration must not claim an organization a user made by hand: link only when every asset in
it is mapped by that connector. Deleting a connector deletes its `ConnectorOrganization` rows (the organization and
its assets stay), which ends Unplaced for them.

## Deliberately not planned

- **Beat entries for the Remediation Center.** Already done: `dojo/settings/settings.dist.py` lines 1169-1176
  (`pro-remediation-regroup-nightly` at 04:00, `pro-remediation-due-date-alerts` at 07:00).
- **Remediation nav entries.** Already done: `dojo/pro/shell/navigation.py` lines 213-217 (overview, actions,
  campaigns) and 286 (`pro_remediation_settings`). The settings view requires
  `pro_remediation.change_remediationsettings` (`ui/views.py` `SETTINGS_PERMISSION`).
- **Explorer nav entries and Celery beat.** Already done: navigation.py lines 209-211 and 237. Explorer needs no
  beat job: root causes are computed per request, and enrichment sync belongs to `pro_prioritization`.
- **Finding-correlations panel on the finding page.** Already done:
  `dojo/templates/dojo/view_finding.html` line 456 (`{% finding_root_causes finding %}`).
- **Bulk Set Priority Data verification.** Already covered end to end by
  `unittests/pro/test_explorer_needs_attention.py` (`test_bulk_set_priority_data`,
  `test_bulk_requires_edit_permission_per_asset`, `test_bulk_is_post_only`).
- **Top campaigns widget on the home page or Command Center.** There is no Pro counterpart in the captured
  dashboard catalog. Campaigns already show on the Remediation Overview through `queries.summary`.
- **Reusing Finding Group membership for actions.** Deliberate: Finding Groups are per test, and actions span the
  tests of one asset, as the spec recommends.
- **Single-card queue layout (title + KPIs + table in one card).** Every Pro page in this fork uses the shared
  `pro/base_pro.html` header card (ground rules). The KPI and table cards keep Pro's order and copy.
- **Upgrade targets beyond `fix_version` and the scanner's remediation text.** Not feasible without an external
  advisory database (OSV/GHSA) of fixed versions. "To Be Decided" is the honest value. Revisit if
  `pro_prioritization` enrichment ever ingests fixed versions.
- **Source Ratings.** There is no threat-intelligence ratings source in OSS. The Pro empty state ("No source
  ratings for this vulnerability.") is already rendered (`vulnerability_detail.html` lines 110-113).
- **Hierarchy suggestions banner, "Create a Rule From This Filter".** (The "Unplaced" reason is now planned: see
  [Needs Attention: Unplaced reason](#needs-attention-unplaced-reason).)
  - Hierarchy suggestions: these need container-image locations, which OSS lacks.
  - Create a Rule From This Filter: superseded by the rules-engine section's "Asset nodes and On Asset Event"
    feature (`dojo/pro/guide/rules-engine.md`). Add the button there once an asset trigger exists.
- **Fix With Sensei.** Planned in the AI section, not here: "Sensei code fixes and Fix With Sensei entry points" in
  `dojo/pro/guide/ai-sensei.md` adds the button on Root Causes once AI Model Settings and the fix agent exist.
- **Root cause Domain and Sensei columns.** These need Pro's domain classifier and Sensei's per-root-cause fix data.
  Match stays "Heuristic" because grouping is by reported component/CVE, which is the honest label.
- **EPSS shown as a percentage.** Deliberate: it matches Pro's 0-100 filter scale.
- **Component root cause display casing.** Deliberate: the alphabetically first reported spelling is shown, and
  the identity key is lowercase, so variants collapse to one root cause.
- **Per-panel pagers on the vulnerability detail page.** Already matches Pro (each panel has its own pager).
- **Cloud Resources and AI Inventory pages.** *Out of date (PRO-FEATURE-MAP.md §3 item 11): both are built and
  available, not locked (Attack Surface part 4, PROGRESS.md; Explore › Attack Surface in `navigation.py`).* The
  original reasoning, kept for history: OSS has no cloud-resource or AI location types.
  - Pro fills Cloud Resources from cloud posture scans or connectors with "Connector Location Inventory".
  - Pro fills AI Inventory from its `ai-inventory` scanner and CycloneDX 1.6 AI classification.
  - Both were to appear as LOCKED nav items (Attack Surface: Locations and URLs, step 5).
- **"New Dependency" and dependency tagging.** *Out of date (PRO-FEATURE-MAP.md §3 item 11): built as the Pro
  `Dependency` side table, one record per Organization and package (Attack Surface part 2, PROGRESS.md).* The original
  reasoning: there is no dependency record type in OSS (see Attack Surface: Dependencies and Source Code).
