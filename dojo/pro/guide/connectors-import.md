# Connectors and import: discovery mapping, remap, asset connectors, downstream Jira parity, Smart Upload, Universal Importer/Parser

Pro's **Connect** area pulls data in (Upstream: a catalog of 145 tools, 135 finding connectors and 10 asset
connectors, each with scheduled Discover and Sync runs that produce Records mapped to assets), pushes data out
(Downstream: 18 ticketing, incident and messaging services, with Jira mappings, assignments, two-way sync, ticket
templates and errors) and imports files (Import: Add Findings, Smart Upload, Unassigned Findings, Universal
Importer, Universal Parser). This fork already has `dojo/pro/connectors/` (label `pro_connectors`): models
`UpstreamConnector`, `UpstreamRecord`, `UpstreamOperation`, `UpstreamOperationImport` (`models.py`); the catalog
`registry.PRO_CATALOG` plus the six pullable tools in `registry.SUPPORTED` (the OSS `dojo/tools/api_*` importers);
`services.py` (save/delete connector, `map_record`, `add_record`, `request_operation`, `execute_operation`,
`dispatch_due`), which syncs through `dojo.importers.services.import_scan`/`reimport_scan`; Celery tasks
`tasks.run_operation` and `tasks.dispatch_due_connectors` (beat entry `pro-connectors-dispatch-due` in
`dojo/settings/settings.dist.py`); the read-only downstream tiles in `downstream.py`; the global Add Findings
service in `imports.py`; views in `ui/views.py` (URL names `pro_connectors_upstream*`, `pro_connectors_downstream`,
`pro_add_findings`); templates in `dojo/templates/pro/connectors/`; JS in `dojo/static/dojo/js/pro/connectors.js`;
tests in `unittests/pro/test_connectors_*.py`. The features below extend the record services (remap, auto-map,
asset sync), add Jira management pages over the OSS `dojo.jira` models, and add a new app `dojo/pro/ingest/`
(label `pro_ingest`) for Universal Parser, Smart Upload and External Tools. Both import features plug into the
importer facade through its `importer_class`/`reimporter_class` parameters, so every import keeps OSS
deduplication, Test_Import history, notifications and the `dojo/pro/hooks.py` post-import hook. Migration file
names below (`0002_auto_mapping`, `0003_record_finalized`) assume index order (`pro_connectors` is at
`0001_initial` today); when building out of order, take the next free number and keep the suffix.

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| [Partial-failure guard for API pulls](#partial-failure-guard-for-api-pulls) | P1 | S | — | yes: approve two `Pro:` lines in `dojo/tools/api_sonarqube/importer.py`, or take the fork-only fallback |
| [Record remap: Move / Start Fresh](#record-remap-move--start-fresh) | P1 | M | — | no |
| [Auto-mapping and asset creation](#auto-mapping-and-asset-creation) | P1 | M | Record remap | yes: which organization receives auto-created assets |
| [Universal Parser](#universal-parser) | P1 | L | — | yes: whether the OSS import pages and `/api/v2/import-scan/` also accept Universal Parser scan types |
| [Records table parity](#records-table-parity) | P2 | S | Auto-mapping | no |
| [Connector egress policy](#connector-egress-policy) | P2 | M | — | yes: private-network allowlist setting, and how OSS client sessions are pinned |
| [Asset connector: Backstage](#asset-connector-backstage) | P2 | L | Auto-mapping | yes: may the connector create organizations and groups (global permissions) |
| [Ticket Routing: Jira connectors, mappings and assignments](#ticket-routing-jira-connectors-mappings-and-assignments) | P2 | L | — | no |
| [Two-Way Sync card](#two-way-sync-card) | P2 | S | Ticket Routing | no |
| [Jira push errors](#jira-push-errors) | P2 | M | Ticket Routing | yes: approve two `Pro:` lines in `dojo/jira/helper.py` |
| [Smart Upload and Unassigned Findings](#smart-upload-and-unassigned-findings) | P2 | L | Universal Parser | yes: retention of unrouted findings; whether existing asset endpoints count as assignment rules |
| [Discovery for Bugcrowd and Edgescan](#discovery-for-bugcrowd-and-edgescan) | P3 | S | — | no |
| [Asset connector: GitHub](#asset-connector-github) | P3 | M | Asset connector: Backstage | no |
| [Report-fetch finding connectors](#report-fetch-finding-connectors) | P3 | L | Connector egress policy | yes: which tools after Dependency-Track |
| [Connector Field Mappings](#connector-field-mappings) | P3 | L | Universal Parser | yes: apply to connector syncs only, or to every import of the scan type |
| [Ticket template Test Render](#ticket-template-test-render) | P3 | M | Ticket Routing | no |
| [Messaging Alerts](#messaging-alerts) | P3 | M | `dojo/pro/rules`; Slack and Teams destinations need "Slack and Microsoft Teams egress" (`rules-engine.md`, P1, no owner decision) | no |
| [Asynchronous Add Findings](#asynchronous-add-findings) | P3 | M | — | yes: where queued scan files are stored and for how long |
| [External Tools page](#external-tools-page) | P3 | S | — | yes: whether to list third-party OSS import clients |

Shared vocabulary used below: **connector user** = `op.requested_by or connector.created_by` (scheduled runs act
as the creator, exactly as `services._run_sync` does today); **configuration permission** = the model permissions
in `dojo/pro/connectors/constants.py` (`VIEW_PERMISSION`, `ADD_PERMISSION`, `CHANGE_PERMISSION`,
`DELETE_PERMISSION`) checked with `user_is_configuration_authorized`.

## Partial-failure guard for API pulls

**Pro reference.** A sync either succeeds or is reported as failed: the operation row reads Success or Error, and
the connector tile's health line reads "Last Sync Failed" (`fa-circle-xmark`, red) with the first error message as
its detail ("The last sync failed." when there is none). A sync that silently imports half of a tool's data does
not exist in Pro's contract.

**Current state.** `services._preflight` (`dojo/pro/connectors/services.py`, `def _preflight`) runs the OSS
client's `test_product_connection` before each record import, so authentication and project errors already fail
the record. The gap: `SonarQubeApiImporter.get_findings` (`dojo/tools/api_sonarqube/importer.py:67`) calls
`import_issues` and then `import_hotspots`; each wraps its loop in `except Exception` (lines 255 and 383) that logs,
sends a `sonarqube_failed` notification and returns what it gathered so far. `services._import_record` reimports
with `close_old_findings=True`, so when the hotspot call fails every hotspot finding of the test is closed as
mitigated and the operation reads Success.

**Build.**
1. `dojo/pro/hooks.py`: add a context variable `_strict_api_pull` (default False), a context manager
   `strict_api_pull()` that sets it for the block, and `api_pull_is_strict() -> bool`. Document both in the module
   docstring next to `import_in_progress()`.
2. Owner-approved upstream touch, `dojo/tools/api_sonarqube/importer.py`: in both `except Exception as e:` blocks,
   after `logger.exception(...)` and the notification, add `if api_pull_is_strict(): raise  # Pro: connector
   syncs fail instead of importing a partial result` (one import line at the top, also marked `Pro:`). Outside a
   connector sync the OSS behaviour is unchanged.
3. `services._import_record`: wrap the `import_scan`/`reimport_scan` call in `with hooks.strict_api_pull():`.
   The exception then fails that record's `UpstreamOperationImport` (error text through `_safe_error`), the
   operation ends `failed`, and nothing is closed because the reimporter raises before processing findings.
4. First-import cleanup: when the failing record had no test yet, delete the empty test the importer created
   before parsing (filter the connector engagement for a test titled `record.display_name[:255]`, created after
   the operation's `start_time`, with no findings) inside the same `except` path, so a retry starts clean.
5. Fork-only fallback if the owner declines step 2: pass `close_old_findings=False` for SonarQube records and
   attach a `logging.Handler` to logger `dojo.tools.api_sonarqube.importer` for the duration of the import; when it
   captures an ERROR record, mark the record import failed with the captured message. State in the operation's
   errors that "Old findings were not closed because part of the SonarQube pull failed."

**Done when.**
- `unittests/pro/test_connectors_partial_failure.py` exists and passes:
  `test_hotspot_failure_fails_the_sync_and_closes_nothing` (mock `SonarQubeAPI.find_hotspots` to raise on the
  second sync; assert the operation status is `failed`, its errors name the record, and the open hotspot findings
  of the first sync are still active), `test_issue_failure_fails_the_sync`,
  `test_first_import_failure_leaves_no_empty_test`, and `test_oss_api_import_outside_connectors_is_unchanged`
  (an OSS `import_scan` with an API scan configuration still swallows the error, as upstream does).
- The Diagnostics event for the failed sync (`record_event`, source `connector`) reads "Sync failed: <record>:
  <error>".
- The existing `unittests/pro/test_connectors_upstream.py` and `unittests.test_import_reimport` still pass.
- ruff, `manage.py check` and `makemigrations --check` are clean (no migration in this feature).

**Watch for.**
- Re-raise only after the OSS notification so OSS users still get `sonarqube_failed`.
- Do not catch the re-raised exception inside `_import_record`; `_run_sync` already turns it into a per-record
  failure and keeps going with the next record.

## Record remap: Move / Start Fresh

**Pro reference.** Records table row menu: "Edit Record" (`fa-pencil`) and "Delete Record" (`fa-trash-can`, confirm
"Delete this record?"). The **Edit Record** dialog:
- Section "Asset Mapping": "Asset from <Tool>" (disabled input showing the vendor name) then "Asset in DefectDojo"
  (searchable select over the assets the user can edit, placeholder "Select Asset Name"; typing a name that does
  not exist offers to create that asset).
- "Existing Findings" radio group, shown only when the record is mapped (GOOD) and the selected asset differs from
  the current one:
  - **Move** (default): "Move this record's findings, with their history, to the new asset."
  - **Start Fresh**: "Close the findings on the current asset and import a new set into the new one."
- "State" select (Good / Ignored). Footer button "Update Record", confirm "Update this record?".
- Toasts: "Record Updated"; a NEW record mapped to a newly created asset: "Asset Created — The asset was created and
  the record is now GOOD."
- Behaviour: **Move** carries the connector tests and their findings to the new asset's connector engagement with
  notes, files, history, finding groups, risk acceptances and endpoints/locations; the next sync updates the same
  tests, so findings match instead of duplicating; SLA dates and priority are recalculated; the old asset's
  connector engagement is removed when it is left empty, unless it has notes, files or a risk acceptance.
  **Start Fresh** leaves the tests on the old asset as history, closes their open findings with a note, and the
  next sync imports a new set into the new asset. Auto-mapping always uses Move.
- Permission: change permission on connectors plus edit permission on both the current and the new asset.

**Current state.** `services.map_record` (`dojo/pro/connectors/services.py:137`) refuses a mapped record with "This
record is already mapped to another asset. Delete it and map it again." (line 148); `RecordForm.clean`
(`ui/forms.py`, `class RecordForm`) adds the same error, and `upstream_records.html` shows the
`data-pro-remap-note` paragraph. `views.upstream_record_edit` already checks `Permissions.Product_Edit` on the
current asset, and `RecordForm` limits the target to `_editable_products(user)`. The connector engagement is
created by `services._connector_engagement` and named "<Tool> Connector - <label>"; one engagement per connector
and asset holds one test per record (`UpstreamRecord.test`).

**Build.**
1. `constants.py`: `class RemapMode(models.TextChoices)`: `MOVE = "move", _("Move")`,
   `START_FRESH = "start_fresh", _("Start Fresh")`, with the two Pro help strings in `REMAP_MODE_HELP`.
2. `services.py`:
   - Split `_connector_engagement` into `connector_engagement(connector, spec, product, user, *, create=True)`
     (same name, same fields) and keep the record bookkeeping in the caller.
   - `create_asset(*, name, organization, user, connector) -> Product`: requires
     `user_has_permission(user, organization, Permissions.Product_Type_Add_Product)` (else `ConnectorError`);
     refuses a name that already exists (Product names are unique); description
     `'Created by the %(tool)s upstream connector "%(label)s".'`.
   - `remap_record(record, *, product, mode, user, engagement=None) -> UpstreamRecord`, `@transaction.atomic`.
     Unmapped or same-asset records delegate to `map_record`. Otherwise:
     - **Move**: let `old = record.product`, `test = record.test`. Create the new API Scan Configuration on
       `product` (as `map_record` does), point `test.api_scan_configuration` at it, then delete the old one with
       `_detach_configuration` (no test references it any more). Move the test: if its engagement holds no other
       test and the new asset has no connector engagement, set `engagement.product = product`, save, and call
       `dojo.engagement.services.reassign_engagement_product_endpoints(engagement, old, product)`. Otherwise
       create a staging engagement on `old`, move the test into it (same asset), move the staging engagement to
       `product` with the same OSS helper, then move the test into the new asset's connector engagement if one
       exists and delete the empty staging engagement (or rename the staging engagement to the connector
       engagement name). Risk acceptances live on `Engagement.risk_acceptance`: move each acceptance whose
       `accepted_findings` all belong to the moved test to the target engagement; when an acceptance mixes
       findings of the moved test and other tests, refuse with `ConnectorError(_("A risk acceptance covers
       findings of other records. Split it first, or use Start Fresh."))`. Delete the old connector engagement
       when it is now empty and has no notes, files or risk acceptances.
     - **Start Fresh**: collect the ids of the active findings of `record.test`, detach the old API Scan
       Configuration, set `record.test = None`, map to `product`, and on commit dispatch
       `tasks.close_remapped_findings(finding_ids, user.id, record.id)`.
     - Both: on commit, `dojo.utils.schedule_product_grade(old.id)` and `(product.id)`,
       `dojo.pro.prioritization.tasks.schedule_product_recalculation(product.id)` and `(old.id)`, and when the two
       assets use different SLA configurations dispatch
       `dojo.sla_config.helpers.async_update_sla_expiration_dates_sla_config_sync(product.sla_configuration_id,
       [product.id])`.
3. `tasks.py`: `close_remapped_findings(finding_ids, user_id, record_id)` runs as that user (`crum.impersonate`)
   and calls `dojo.finding.helper.close_finding(finding=f, user=user, is_mitigated=True, mitigated=now,
   mitigated_by=user, false_p=False, out_of_scope=False, duplicate=False, note_entry=<note>)` for each still-active
   finding; note text: `'Closed by Start Fresh: the %(tool)s record "%(record)s" was remapped to %(asset)s.'`.
   It ends with one `record_event(source=Source.CONNECTOR, operation="remap", ...)` summarising the count.
4. `ui/forms.py` `RecordForm`: drop the "already mapped" error; add `remap_findings` (`RadioSelect`, choices
   `RemapMode`, initial MOVE, required only when the record is mapped and the asset changes), `asset_name`
   (create-by-name, `CharField`, optional) and `organization` (`ModelChoiceField` over
   `get_authorized_product_types(Permissions.Product_Type_Add_Product)`, required with `asset_name`). Exactly one
   of `product` and `asset_name` is required for state GOOD.
5. `ui/views.py` `upstream_record_edit`: keep the Product_Edit check on the current asset; the new asset comes from
   the scoped queryset; create the asset with `services.create_asset` when `asset_name` is set; call
   `services.remap_record`; flash "Asset Created: The asset was created and the record is now GOOD." or
   "Record Updated", and for Start Fresh add "The next sync imports a new set into %(asset)s."
6. `upstream_records.html` and `connectors.js`: in the Edit Record dialog add the read-only "Asset from <Tool>"
   input, a "Create a new asset" option that reveals the name and organization fields, and the "Existing Findings"
   fieldset shown only when `data-mapped-product` is set and differs from the selected asset; replace the remap
   note; submit through a `confirm("Update this record?")` step. Keep every action a POST form that works without
   JS.

**Done when.**
- `unittests/pro/test_connectors_remap.py` passes with: `test_move_carries_test_findings_notes_and_endpoints`
  (findings, notes, finding groups and endpoints or locations end on the new asset; the next sync reimports into
  the same test, no duplicates), `test_move_into_existing_connector_engagement`,
  `test_move_refuses_mixed_risk_acceptance`, `test_move_removes_empty_old_engagement_but_keeps_one_with_notes`,
  `test_start_fresh_closes_old_findings_with_a_note` (run the task eagerly; findings are mitigated through
  `close_finding`, the old test stays), `test_remap_requires_edit_on_both_assets` (403 when the user cannot edit
  the current asset; the target select never lists an asset they cannot edit, and a forged id returns the form
  error), `test_create_asset_requires_add_product_on_organization`, and `test_get_records_page_has_no_writes`.
- POST `pro_connectors_upstream_record_edit` returns a redirect for an authorized user and 403 for a user without
  change permission.
- The dialog matches Pro's labels and copy in light and dark themes; the radio group appears only for a mapped
  record whose asset changes.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Keep the fork's engagement name "<Tool> Connector - <label>"; renaming to Pro's "Global Connectors - ..." would
  split existing data across two engagements.
- Moving a test between assets without `reassign_engagement_product_endpoints` leaves endpoints/locations on the
  old asset; always move through an engagement so the OSS helper runs.
- Start Fresh closes findings through `close_finding` (Jira, endpoint statuses and notifications follow); never
  update `active`/`is_mitigated` in bulk.

## Auto-mapping and asset creation

**Pro reference.** New/Edit Connector form, section "Discovery Configuration", after Frequency and Time: checkbox
**"Enable Auto-Mapping"**, checked by default, help "When enabled, new assets will be mapped and created
automatically." It can be turned on or off at any time. Behaviour:
- Each newly discovered record is mapped automatically and lands in **Mapped Records**; with Auto-Mapping off it
  lands in **Unmapped Records** as NEW.
- The asset is chosen by (1) the tool's own identifier, (2) container image repository, (3) name match, (4) a new
  asset. Steps 1 and 2 need Pro's "Asset Identity" feature, off by default; without it matching is by name only.
  Name matching is global.
- A manual remap overrides auto-mapping and later syncs follow it. Auto-mapping always uses Move.
- An IGNORED record put back to NEW returns to its mapping on the next Discover when Auto-Map is on.
- After submit, when the credentials see no projects the connector still saves and shows a **No Data Visible**
  warning (the tile's "Connected, but Nothing Visible" line).

**Current state.** `UpstreamConnectorForm` (`ui/forms.py`) has no auto-mapping field and `UpstreamConnector`
(`models.py`) has no auto-map columns. `services._run_discovery` creates NEW records (`bulk_create`) and flags
vanished GOOD records MISSING; nothing is mapped or created. Asset creation by name arrives with
[Record remap](#record-remap-move--start-fresh) (`services.create_asset`).

**Build.**
1. `models.py` `UpstreamConnector`: `auto_map = BooleanField(default=False, verbose_name=_("Enable
   Auto-Mapping"))` and `auto_map_organization = ForeignKey("dojo.Product_Type", null=True, blank=True,
   on_delete=SET_NULL, related_name="+")`. `UpstreamOperation`: `warnings = JSONField(default=list, blank=True)`.
   Migration `0002_auto_mapping` in `dojo/pro/connectors/migrations/`: existing connectors keep `False`, so an
   upgrade never starts creating assets by itself; the New form's initial is `True` (Pro's default).
2. `ui/forms.py` `UpstreamConnectorForm`: add `auto_map` (Pro label and help) and, pending the owner decision,
   `auto_map_organization` labelled "Organization for New Assets" (help "Assets created by auto-mapping are added
   to this organization."), required when `auto_map` is checked, queryset
   `get_authorized_product_types(Permissions.Product_Type_Add_Product)`. Render both in the Discovery
   Configuration fieldset of `upstream_form.html`; `connectors.js` shows the organization select only while the
   checkbox is checked. Hide both for specs without discovery (`spec.supports_discovery` is False).
3. `services.py`: `auto_map_record(record, *, user) -> str` returning one of `"matched"`, `"created"`,
   `"skipped"`. Order: exact case-insensitive name match of `record.vendor_name` (fall back to `display_name`)
   within `get_authorized_products(Permissions.Product_Edit, user)`; else `create_asset(...)` in
   `connector.auto_map_organization`; then `map_record(...)` (no finalization, see
   [Records table parity](#records-table-parity)). When an asset with that name exists but the user cannot edit
   it, or no organization is set, leave the record NEW and append to `op.warnings` "<record>: an asset named
   <name> exists but <user> cannot edit it" or "<record>: no organization is set for new assets".
4. `_run_discovery`: after the bulk writes, when `connector.auto_map`, run `auto_map_record` (inside
   `crum.impersonate(user)`, user = connector user) for every record created in this run and for every NEW record
   that has never been mapped (`mapped_at` is null). Count results in `op.records_processed` as today and add
   `matched`/`created` counts to the operation's `record_event` detail and summary ("Discovery completed: N
   record(s) found, M mapped, K assets created").
5. Operation status: warnings never fail an operation. The Errors dialog (`upstream_records.html`) lists
   `errors` under "Errors" and `warnings` under "Warnings"; the Errors column shows the icon when either is
   non-empty.

**Done when.**
- `unittests/pro/test_connectors_automap.py` passes with `test_discovery_maps_by_name`,
  `test_discovery_creates_asset_in_configured_organization`, `test_existing_name_not_editable_is_left_new_with_a_warning`,
  `test_auto_map_off_leaves_records_new`, `test_manual_remap_is_not_overridden_by_next_discovery`,
  `test_migration_keeps_existing_connectors_unmapped` (default False on rows created before the field), and
  `test_organization_choices_are_scoped` (an organization the user cannot add assets to is not offered, and a
  forged id is a form error).
- The New Connector page shows "Enable Auto-Mapping" checked by default with Pro's help text, in light and dark
  themes; the Edit page shows the stored value.
- No asset is created by a GET; discovery runs only in Celery.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Scheduled discoveries act as the connector's creator: a creator without Product_Type_Add_Product on the
  organization creates nothing and every record gets a warning; say so in the form help for the organization.
- Pro's tool-identifier and container-repository matching (Asset Identity) are not built; matching is by name only,
  as in Pro with Asset Identity off.

## Universal Parser

**Pro reference.**
- **List, `/ui/universal-parser/all`**: card "All Universal Parsers". Toolbar: orange "+ New Universal Parser",
  "Keyword Search", "Columns" picker, density toggle, clear-filters icon, pagination (10 per page) above and below
  the table. Columns, each sortable: row menu (kebab: "Edit Field Mappings", "Activate"/"Deactivate"), ID, LABEL
  (orange link to the parser), ACTIVE (green check), FILE TYPE, SCAN TYPE, CREATED (`Oct. 22, 2026 08:11:29 AM`).
  Example row: `1 | Custom_CSV_Parser_manual_findings_Import | ✓ | CSV | Universal Parser -
  Custom_CSV_Parser_manual_findings_Import | Oct. 22, 2026 08:11:29 AM`.
- **List contract** (`GET /api/vue/universal_parser_configs/?offset&limit`, results): `id:int, label:str,
  active:bool, file_type:"CSV"|"JSON"|"XML", scan_type:"Universal Parser - <label>", test_type_id:int,
  static_tool:bool, dynamic_tool:bool, soc:bool, created_at:ISO, mappings:[{defectdojo_field:str,
  query_path:str, scan_file_field:str}]` (example `{defectdojo_field:"impact", query_path:"risk",
  scan_file_field:"risk"}`).
- **New, `/ui/universal-parser/new`**: a 3-step stepper "1 File Upload & Inspection", "2 Field Mapping",
  "3 Import Preview", with Back / Next / Submit. Leaving mid-way asks "Abandon Universal Parser Progress".
  - Step 1: Scan File* (Choose), Parser Name* (unique), checkboxes Static Tool, Dynamic Tool, SOC Alerts (each with
    a help tooltip). The sample should be under 1–2 MB and contain values for every optional field.
  - Step 2: one row per DefectDojo field, each with a tree select (chips) over the fields detected in the file,
    shown hierarchically with type icons. Title, Severity and Description need at least one input. Multi fields
    accept several inputs; each value is rendered under a header named after its input field. A CVE input maps to
    Vulnerability IDs.
  - Step 3: "Previewing N of M findings parsed..." (the first 25), "These findings will NOT be imported upon
    submission.", one row per finding with "View Details" (rendered Markdown). Submit creates the parser and
    imports nothing.
- **Supported fields contract** (`universal_parser/supported_fields`): `{<field>: {type, required, multi, target,
  label, help_text, supported[], kwargs, selection_type}}` over: title*, severity*, description* (multi), date,
  unsaved_fix_available_date, cwe, unsaved_cwes, cvssv3, cvssv4, mitigation, impact, references,
  severity_justification, steps_to_reproduce (all multi), component_name, component_version, file_path, line,
  active, verified, false_p, duplicate, epss_score, epss_percentile, unique_id_from_tool, vuln_id_from_tool,
  unsaved_tags, unsaved_endpoints, unsaved_vulnerability_ids, unsaved_reachability, unsaved_exposure.
- **Semantics**: severity accepts any case of Critical, High, Medium, Low, Info; anything else becomes Info. The
  parser becomes scan type "Universal Parser - <name>" in Add Findings' Scan Type list (Add Findings shows under
  Scan Type: "When existing scan types do not fit, configure a new scan type with custom field mappings using
  Universal Parser." linking to the wizard) and is usable from the classic UI and the API. Deactivating hides it
  from scan type lists; existing tests keep working; there is no delete in the UI.
- **Editing mappings** ("Edit Field Mappings"): presentation-only edits (references, mitigation, impact, ...)
  apply immediately; identity-relevant edits (fields used by deduplication: title, severity, description,
  unique_id_from_tool) need confirmation. Step 3 of the edit shows an impact check: classification, changed
  fields and the number of existing findings under the scan type. Every edit is kept as a revision.
- Endpoints (Pro): `universal_parser/supported_fields`, `inspect_file_by_output_fields`, `preview`,
  `POST universal_parser`, `universal_parser/{id}`, `/{id}/impact`, `/{id}/revisions`,
  `universal_parser_configs/{id}`. Permissions: Universal Parser View / Edit.

**Current state.** Not built. The sidebar item exists as a locked entry (`dojo/pro/shell/navigation.py`,
`_connect()`, `NavItem("import.universal_parser", ..., locked=True)`). The importer facade already accepts
`importer_class` / `reimporter_class` (`dojo/importers/services.py`, `import_scan`, `reimport_scan`), and
`BaseImporter.get_parser()` (`dojo/importers/base_importer.py:357`) is the single place a parser is looked up. The
OSS import form takes scan types from the callable `get_choices_sorted` (`dojo/forms.py:274`); the API serializers
freeze them at import time (`dojo/api_v2/serializers.py:721` and `:804`). `AddFindingsForm` (`dojo/pro/connectors/ui/forms.py`)
builds its Scan Type choices from the OSS form.

**Build.**
1. New app `dojo/pro/ingest/` built like the others (`apps.py` `IngestConfig`, `name = "dojo.pro.ingest"`,
   `label = "pro_ingest"`, `verbose_name = "Pro: Import"`; `admin.py`; `migrations/`; `ui/urls.py`;
   `api/urls.py` with `add_urls(router)` returning the router). Register `"dojo.pro.ingest"` in `INSTALLED_APPS`
   after `"dojo.pro.reporting"` (`dojo/settings/settings.dist.py`) and `"ingest"` in `PRO_APPS`
   (`dojo/pro/urls.py`).
2. `models.py`:
   - `UniversalParser`: `label` (CharField 100, unique, immutable after creation), `active` (default True),
     `file_type` (TextChoices `CSV`, `JSON`), `records_path` (CharField 500, blank: where the finding objects sit
     in a JSON file; empty for CSV or a top-level array), `static_tool`, `dynamic_tool`, `soc` (bool),
     `test_type` (FK `dojo.Test_Type`, PROTECT), `identity_generation` (PositiveInteger, default 0),
     `created_by` (FK `dojo.Dojo_User`, SET_NULL), `created_at`, `updated_at`; property `scan_type` returns
     `f"Universal Parser - {label}"`.
   - `UniversalParserMapping`: `parser` (FK, CASCADE, `related_name="mappings"`), `defectdojo_field`,
     `query_path` (CharField 500), `scan_file_field` (CharField 255), `position`; `UniqueConstraint(parser,
     defectdojo_field, query_path)`.
   - `UniversalParserRevision`: `parser`, `number`, `mappings` (JSON snapshot), `identity_change` (bool),
     `changed_fields` (JSON), `saved_by`, `saved_at`.
3. `parsing.py`:
   - `SUPPORTED_FIELDS`: ordered mapping field name → spec (`label`, `type` str|text|int|float|bool|date|list,
     `required`, `multi`, `target` Finding attribute, `help_text`), in Pro's order. `unsaved_fix_available_date`,
     `unsaved_reachability` and `unsaved_exposure` have no OSS Finding attribute: keep them in the list with
     `available=False` and the reason "OSS findings have no field for this value." so the mapping row renders
     disabled.
   - `inspect(file, file_type) -> dict`: CSV via `csv.DictReader` (utf-8-sig) giving one field per header with up
     to 3 sample values; JSON via `json.load`: the finding objects are the top-level array, or else the largest
     array of objects reachable from the root (its path becomes `records_path`); fields are dotted paths, with
     `[]` for list elements, typed from samples. Reject files over 2 MB with "The sample file is larger than 2 MB."
   - `MappedParser(parser_or_spec)`: `get_scan_types()`, `get_label_for_scan_types()`,
     `get_description_for_scan_types()`, `requires_file() -> True`, `get_findings(file, test)` returning unsaved
     `Finding` objects. Rules: multi fields join values as Markdown sections headed by `scan_file_field`;
     severity normalised as above; `cwe` takes the first integer (also from "CWE-79"); `unsaved_endpoints` through
     `Endpoint.from_uri` (legacy) or the location helpers when `dojo.location.feature.locations_enabled()`; CVE and
     other ids into `unsaved_vulnerability_ids`; `static_finding`/`dynamic_finding` from the parser flags.
4. `importers.py`: `ParserOverrideMixin` that pops a `parser` kwarg in `__init__` and returns it from
   `get_parser()`, falling back to `super().get_parser()`; `IngestImporter(ParserOverrideMixin, DefaultImporter)`
   and `IngestReImporter(ParserOverrideMixin, DefaultReImporter)`. Pass the parser through the facade's
   `**extra` (it reaches the importer constructor).
5. `services.py`: `create_parser(*, label, file_type, records_path, flags, mappings, user)` (creates the Test_Type
   with `get_or_create(name=scan_type)`, sets its `static_tool`/`dynamic_tool`, writes revision 1),
   `update_mappings(parser, mappings, *, user, acknowledge_identity_change)` (classifies the change, refuses an
   identity change without acknowledgment, bumps `identity_generation`, writes a revision), `impact(parser,
   mappings, user) -> {classification, changed_fields, existing_findings}` (count from
   `get_authorized_findings(Permissions.Finding_View, user).filter(test__test_type=parser.test_type)`),
   `set_active(parser, active)` (also sets `test_type.active`), and `parser_for_scan_type(name)`.
6. Add Findings integration (`dojo/pro/connectors/`): `AddFindingsForm` appends the active parsers' scan types to
   Scan Type; `imports._import` passes `importer_class=IngestImporter, parser=MappedParser(...)` when the scan
   type belongs to a parser; `add_findings.html` shows the Pro sentence under Scan Type with a link to
   `pro_universal_parser_new` (rendered only when the user may add parsers).
7. Owner decision (OSS pages and API): when approved, `ingest/registry.py` `sync_parsers()` registers one
   `MappedParser` proxy per active parser into `dojo.tools.factory.PARSERS` (the proxy resolves the parser by scan
   type at parse time, so mapping edits apply without re-registration), called from `IngestConfig.ready()`
   (wrapped like `factory.get_inactive_test_types`) and on parser create/toggle; plus one `Pro:` line in
   `ImportScanSerializer`/`ReImportScanSerializer.__init__` refreshing `self.fields["scan_type"].choices` from
   `get_choices_sorted()`. Without approval, Universal Parser scan types are imported through Pro's Add Findings
   page only, and the parser page says so.
8. Views and URLs (`ui/urls.py`), all under `user_is_configuration_authorized` with the `pro_ingest` model
   permissions (`view_universalparser`, `add_universalparser`, `change_universalparser`):
   - `universal-parser/all` → `pro_universal_parsers` (GET; `?q=` keyword search on label and scan type,
     `?o=` sort, 10 per page; one query for the page plus one for the count);
   - `universal-parser/new` → `pro_universal_parser_new` (GET wizard; POST final submit);
   - `universal-parser/<int:pid>` → `pro_universal_parser` (GET edit wizard at step 2 with the stored mappings,
     revisions card; POST save);
   - `universal-parser/inspect` → `pro_universal_parser_inspect` (POST multipart, returns the inspection JSON;
     writes nothing; the file is not stored);
   - `universal-parser/preview` → `pro_universal_parser_preview` (POST multipart file + mappings JSON, returns
     `{total, shown, findings: [...]}` for the first 25; writes nothing);
   - `universal-parser/<int:pid>/impact` → `pro_universal_parser_impact` (POST JSON);
   - `universal-parser/<int:pid>/toggle` → `pro_universal_parser_toggle` (POST).
9. Templates `dojo/templates/pro/ingest/universal_parsers.html` and `universal_parser_wizard.html` (extend
   `pro/base_pro.html`; stepper with `dd-*` classes; the Columns picker and density toggle reuse
   `pro/explorer/_table_tools.html` and its JS); `dojo/static/dojo/js/pro/ingest.js` drives the steps with
   `DDPro` fetch-with-CSRF, renders inspection trees and previews with `textContent`, and asks "Abandon Universal
   Parser Progress" on navigation away from a dirty wizard.
10. Navigation: replace the locked `import.universal_parser` item with `NavItem("import.universal_parser",
    _("Universal Parser"), "fa-globe", ("pro_universal_parsers",), visible=_admin, active_for=("pro_universal_parser_new",
    "pro_universal_parser"), keywords=("csv", "json", "custom parser"))`; update `unittests/pro/test_shell_nav.py`.

**Done when.**
- `unittests/pro/test_ingest_universal_parser.py` passes with: `test_inspect_csv_lists_headers_without_writes`,
  `test_inspect_json_finds_the_findings_array`, `test_preview_shows_first_25_and_writes_nothing`,
  `test_create_registers_test_type_and_revision`, `test_required_fields_are_enforced` (title, severity,
  description), `test_severity_is_normalised_and_unknown_becomes_info`,
  `test_multi_field_values_are_headed_by_input_field`, `test_import_through_add_findings_dedupes_on_reimport`
  (second import of the same file into the same test adds nothing new), `test_deactivated_parser_hides_scan_type`,
  `test_identity_edit_requires_acknowledgment`, `test_impact_counts_only_authorized_findings`,
  `test_non_configuration_user_is_denied` (403 on every route), and `test_list_query_count_is_bounded`.
- Each route returns 200 for a superuser and 403 for a user without the `pro_ingest` permissions.
- Unavailable fields (`unsaved_fix_available_date`, `unsaved_reachability`, `unsaved_exposure`) render as
  disabled rows with their reason, never silently dropped.
- The list and wizard match Pro's labels and copy in light and dark themes.
- ruff, `manage.py check` and `makemigrations --check` are clean; `pro_ingest` migrations only.

**Watch for.**
- Deduplication for these scan types uses the OSS legacy hash (title, CWE, line, file path, description) because
  `HASHCODE_FIELDS_PER_SCANNER` has no entry for them; Pro's per-Test_Type hash editing and its transition window
  that bridges an identity edit are not built: say in the identity-edit confirmation that "Findings imported before
  this change will not match on reimport."
- Never `exec`/`eval` a mapping or use a JSONPath library that evaluates expressions; paths are plain key walks.
- Parse CSV and JSON only from the uploaded file in memory; XML is out of v1 (the file type select offers CSV and
  JSON).

## Records table parity

**Pro reference.** Records page (`/ui/connections/upstream/:cid/records`): a full-width segmented control
"Records From <Tool> - <label>" | "Operations From <Tool> - <label>". Records view: two cards, "Mapped Records"
(`fa-object-group`, Sync button `fa-rotate`) and "Unmapped Records" (`fa-object-ungroup`, Discover button
`fa-magnifying-glass`). Each table has column groups "<Tool> Data" and "DefectDojo Data" and the columns: row menu,
State (tag coloured NEW blue, GOOD green, IGNORED gray, STALE yellow, MISSING orange, ERROR red, with the state
description as tooltip; the column filters by state, several states selectable), vendor-equivalent name (searchable
"Search by vendor equivalent asset"), Asset (`product.name`, or "Does Not Exist"), First Seen, Last Seen,
**Finalized** (the time the record mapping was finalized by a user). Empty states: "No mapped records found." /
"No unmapped records found." with "Clear Filters".

**Current state.** `upstream_records.html` renders both cards with column groups (3 tool, 4 DefectDojo), the
vendor search, State, record key, Asset, an extra **Test** column, First Seen and Last Seen; there is no Finalized
column and no state filter. `UpstreamRecord` has `mapped_at` (set by every `map_record`, including future
auto-mapping) but no finalization fields. `views.upstream_records` pages both tables (`_record_rows`).

**Build.**
1. `models.py` `UpstreamRecord`: `finalized_at` (DateTime, null) and `finalized_by` (FK `dojo.Dojo_User`,
   SET_NULL, null). Migration `0003_record_finalized` (pro_connectors).
2. `services.py`: `finalize(record, user)` sets both; call it from the Edit Record and Add Record views after a
   successful map/remap and from `set_record_state` when a user ignores or restores a record. Auto-mapping and
   discovery never finalize.
3. `queries.connector_records(connector, *, mapped, search, states=())`: filter `state__in=states` when given
   (validated against `RecordState`).
4. `upstream_records.html`: columns exactly menu | State | <record key label> | Asset | First Seen | Last Seen |
   Finalized, groups "<Tool> Data" (menu, State, name) and "DefectDojo Data" (Asset, First Seen, Last Seen,
   Finalized). Move the Test link into the row menu as "View Test" (`view_test`). Finalized renders
   `M. d, Y` with title "Finalized by <user>", or muted "Not Finalized". Add a multi-select state filter
   (checkbox menu in the State header, GET `?state=NEW&state=GOOD`) that keeps the search term and is cleared by
   "Clear Filters".

**Done when.**
- `unittests/pro/test_connectors_records_parity.py` passes with `test_manual_mapping_finalizes_record`,
  `test_auto_mapping_does_not_finalize`, `test_state_filter_accepts_several_states`,
  `test_unknown_state_is_ignored`, and the existing `test_records_and_operations_pages_do_not_query_per_row`
  (`unittests/pro/test_connectors_upstream.py`) still passes with the new column (`finalized_by` is
  `select_related`).
- The records page matches Pro's column order, group headers and empty states in light and dark themes.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- "Not Finalized" is a real state, not a missing metric: do not render it as the unavailable "—".

## Connector egress policy

**Pro reference.** The connector form asks for "Location URL*", help "An accessible URL for the tool."; Pro pulls
from on-premises tools (SonarQube, Dependency-Track, Backstage) as readily as from SaaS ones. A refused location is
reported as a failed operation with its reason.

**Current state.** `services.check_location` (`dojo/pro/connectors/services.py:230`) calls
`dojo.utils_ssrf.validate_url_for_ssrf` before every operation and refuses any location that resolves to a
private, loopback or link-local address, so tools on a private network cannot be pulled from
(`test_private_location_is_refused` in `unittests/pro/test_connectors_upstream.py`). After the check, the OSS
clients make their own requests: `SonarQubeAPI`, `CobaltAPI` and `BugcrowdAPI` build a plain `requests.Session()`,
`EdgescanAPI` calls `requests.get`, `BlackduckAPI` uses `blackduck.Client`, `VulnersAPI` uses the `vulners`
library (`dojo/tools/api_*/api_client.py`). They follow redirects and are not pinned to the checked address, so a
public host can redirect a request to an internal one. `registry._discover_sonarqube` uses the OSS client's
session the same way. The OSS importers construct these clients themselves (`dojo/tools/api_*/importer.py`,
`prepare_client`).

**Build.**
1. Settings (owner decision, one `Pro:` block in `dojo/settings/settings.dist.py` next to the beat block):
   `PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS = env.list("DD_PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS", default=[])`,
   a list of CIDRs (e.g. `10.20.0.0/16`). Empty keeps today's behaviour.
2. New `dojo/pro/connectors/egress.py`:
   - `EgressPolicy.from_settings()`: parsed networks; `allows(ip) -> bool` is true for globally routable
     addresses and for addresses inside an allowed network, and always false for loopback, link-local
     (`169.254.0.0/16`, `fe80::/10`), unspecified and multicast addresses, whatever the allowlist says.
   - `check_url(url, policy)`: scheme http/https, resolve every address, require `policy.allows` for all of them,
     raise `dojo.utils_ssrf.SSRFError` otherwise (same messages as `validate_url_for_ssrf`).
   - `enforce(policy)`: a context manager that, for its duration, makes every new urllib3 connection opened by
     `requests` resolve once, check the address with `policy.allows` and connect to that checked address (the
     pattern of `dojo.utils_ssrf.make_ssrf_safe_session`; write the adapter in this module, do not import that
     module's underscore-prefixed classes). Owner decision on the mechanism: (a, fork-only) patch
     `requests.adapters.HTTPAdapter.init_poolmanager` and `proxy_manager_for` for the block, which covers every
     client including `blackduck.Client` and `vulners`, and is process-wide while it runs (stricter for any other
     thread in the same worker process); or (b) propose upstream that the OSS clients build their sessions with
     `make_ssrf_safe_session()` and accept a policy.
3. `services.check_location` uses `egress.check_url(connector.location, EgressPolicy.from_settings())`;
   `execute_operation` runs discovery and sync inside `with egress.enforce(policy):`. A redirect to a refused
   address then fails the operation with "The location was refused: <reason>".
4. `upstream_form.html`: under Location URL, when the allowlist is non-empty, add the muted note "Private
   addresses in <networks> are allowed by this instance's configuration."

**Done when.**
- `unittests/pro/test_connectors_egress.py` passes with `test_private_address_refused_by_default`,
  `test_allowlisted_private_address_is_accepted`, `test_link_local_and_loopback_always_refused` (even when
  `0.0.0.0/0` or `127.0.0.0/8` is allowlisted), `test_redirect_to_internal_address_fails_the_operation` (a mocked
  socket resolution of the redirect target to `10.x` outside the allowlist), and
  `test_enforce_restores_the_adapter_after_the_block`.
- `test_private_location_is_refused` still passes with an empty allowlist.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Cloud metadata (`169.254.169.254`) must stay unreachable whatever the allowlist holds.
- Keep `enforce` out of web requests: it belongs in the Celery task only.

## Asset connector: Backstage

**Pro reference.** Catalog row "Backstage Connector" with the `fa-boxes-stacked` badge (tooltip "Asset Connector");
`connector_type: "assets"`, 15 `custom_attribute_keys` from `ENTITY_UID` to `ANNOTATIONS` (the middle keys were not
captured). It imports the Backstage Software Catalog to build organizations, assets and ownership; it imports no
findings.
- **Form** (`/ui/connections/upstream/new/backstage`): Authentication Configuration: Secret* (the static external
  access token, configured in Backstage under `backend.auth.externalAccess` with type `static`). Access
  Configuration: Location URL* (backend root, e.g. `https://backstage.example.com`; the connector appends
  `/api/catalog`; use the backend URL, not the web UI), Label*. Import Configuration, all optional text inputs with
  placeholder and help tooltip:
  - Namespaces: "e.g. default,payments (leave blank for all namespaces)"
  - Component Types: "e.g. service ..." (`spec.type` values such as `service,website`; blank imports all)
  - Page Size: "e.g. 250" (1–500, default 250)
  - TLS Verification: "true (default) or false" (false only for certificates DefectDojo cannot verify)
  - Uncategorized Organization: placeholder "Backstage / Uncategorized"
  - Owner Group Role: "e.g. Maintainer" (the role granted to the owning team on mapped assets)
  - Annotation Mappings: `{"github.com/project-slug": "GITHUB_PROJECT"}` (annotation key to record attribute name,
    or to `"tag"` for an asset tag)
  Then Discovery and Synchronization Configuration as for every connector, with "Enable Auto-Mapping".
- **Mapping**: System → organization (components without a system go to the Uncategorized organization);
  Component → asset named from `metadata.title`, falling back to `metadata.name`, with the catalog description;
  owning group (`spec.owner`/`ownedBy`) → a group linked to the asset with the Owner Group Role; owner email →
  existing user added as asset member (users are never created); `metadata.tags`, type, lifecycle, namespace and
  domain → asset tags prefixed `backstage:`; lifecycle experimental → Construction, production → Production,
  deprecated → Retirement (other values skipped; a manually set lifecycle is never overwritten); annotations stored
  on the record. Records are keyed by `metadata.uid`.
- **Runs**: Discover finds components (NEW records, or mapped at once with Auto-Mapping); Sync updates mapped
  assets in place (renames follow the catalog unless the name collides), moves ownership, and marks components that
  left the catalog or carry the `backstage.io/orphan` annotation MISSING. Assets are never deleted. Group membership
  is not synced; only components become assets; domains are tags. Asset connectors never enter the STALE state.

**Current state.** `registry.PRO_CATALOG` lists `("backstage", "Backstage", "assets")`, rendered as not available.
`ConnectorSpec.available` is `scan_type is not None`; `services.map_record` always creates a
`Product_API_Scan_Configuration`; `syncable_records` and `UpstreamRecord.effective_state` assume a finding
connector (STALE when the API Scan Configuration is gone). Auto-mapping and asset creation arrive with
[Auto-mapping](#auto-mapping-and-asset-creation). Authorization in this OSS base is legacy membership
(`dojo/authorization/roles_permissions.py`, `Action` docstring): there are no roles, and `Dojo_Group`
(`dojo/authorization/models.py`) is an unmanaged shell, so groups and the Owner Group Role cannot be represented.

**Build.**
1. `registry.py`: add `asset_sync: Callable | None = None` to `ConnectorSpec`; `available` becomes `scan_type is
   not None or asset_sync is not None`; `DiscoveredRecord` gains `attributes: dict` (default empty). Add the
   `backstage` spec (`connector_type=ConnectorType.ASSETS`, `tool_type_name="Backstage"`,
   `secret_help=_("The static external access token defined under backend.auth.externalAccess.")`,
   `location_help=_("The Backstage backend root URL, for example https://backstage.example.com. /api/catalog is
   appended.")`, `import_fields` for the seven options with Pro's placeholders, `build_extras`/`parse_extras`
   storing them as JSON in `Tool_Configuration.extras`, `discover=_discover_backstage`,
   `asset_sync=_sync_backstage`).
2. `models.py` `UpstreamRecord`: `attributes = JSONField(default=dict, blank=True)` (migration in
   `pro_connectors`). This build's 15 keys: `ENTITY_UID, ENTITY_REF, NAMESPACE, NAME, TITLE, DESCRIPTION, TYPE,
   LIFECYCLE, OWNER, SYSTEM, DOMAIN, TAGS, LINKS, OWNER_EMAIL, ANNOTATIONS`, plus the names defined in Annotation
   Mappings.
3. New `dojo/pro/connectors/backstage.py`: a client using a session from
   [Connector egress policy](#connector-egress-policy) (`Authorization: Bearer <secret>`, `verify` from TLS
   Verification, `settings.REQUESTS_TIMEOUT`):
   - `GET {location}/api/catalog/entities/by-query` with `filter=kind=component[,metadata.namespace=<ns>][,spec.type=<t>]`
     (one `filter` parameter per namespace × type combination), `limit=<page size>` and `cursor` from
     `pageInfo.nextCursor`, stopping at 100 pages;
   - `POST {location}/api/catalog/entities/by-refs` with `{"entityRefs": [...]}` for the referenced systems and
     owners (system title, owner user `spec.profile.email`).
4. Services: `map_record` skips the API Scan Configuration for asset specs; `syncable_records` for asset specs is
   GOOD records with a product; `effective_state` reads NEW (not STALE) for an asset record whose asset was deleted.
   `_run_sync` dispatches to `_run_asset_sync(op, connector, spec)`, which re-reads the catalog and, per GOOD
   record, as the connector user: requires `Permissions.Product_Edit` on the asset; organization from the system
   title, created only with `user_has_global_permission(user, Permissions.Product_Type_Add)`, else the
   Uncategorized organization (created the same way; a refusal is a record error); asset name and description
   (skip the rename and add a warning on collision); tags `backstage:<tag>`, `backstage:type:<t>`,
   `backstage:namespace:<ns>`, `backstage:domain:<d>`, `backstage:owner:<group>`; lifecycle through the
   `Product_Lifecycle` row named Construction/Production/Retirement (skip when missing, or when the asset's
   lifecycle was set by someone else: remember the value the connector wrote in `record.attributes`); owner user by
   email added to `Product.authorized_users`. Components missing from the catalog or annotated
   `backstage.io/orphan` become MISSING. Counts go in the operation and its `record_event`.
5. Owner decision (ownership): this build cannot create groups or grant roles. Proposal: show Owner Group Role as a
   disabled field with the reason "This edition's authorization has no roles; owners are added as authorized
   users of the asset.", record the owning team as the `backstage:owner:<group>` tag, and add owner users found by
   email to `authorized_users`. Alternative: also add the Backstage group's members (resolved by email through
   `by-refs`) as authorized users.
6. Upstream page tiles: asset connectors show "%(count)s of %(total)s Records Mapped" like finding connectors; the
   Sync button tooltip reads "Update the mapped assets from Backstage." for asset specs.

**Done when.**
- `unittests/pro/test_connectors_backstage.py` passes (HTTP mocked with recorded catalog fixtures under
  `unittests/scans/pro/backstage/`): `test_discover_pages_with_cursor_and_filters`,
  `test_auto_map_builds_organizations_and_assets`, `test_component_without_system_goes_to_uncategorized`,
  `test_sync_renames_retags_and_sets_lifecycle_once`, `test_manual_lifecycle_is_not_overwritten`,
  `test_owner_email_adds_existing_user_only`, `test_orphan_and_removed_components_become_missing`,
  `test_sync_refuses_assets_the_user_cannot_edit`, `test_asset_record_is_never_stale`, and
  `test_secret_never_rendered`.
- The Backstage tile is available in the catalog, filtered under "Asset", and its form matches Pro's placeholders
  in light and dark themes.
- No finding is created by an asset connector; no asset is deleted by any run.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Product names are unique across the instance: two components with the same title collide; keep the second
  record unmapped with a warning rather than suffixing names.
- Tags are lower-cased by `TagField(force_lowercase=True)` and limited in length: normalise and truncate before
  saving.

## Ticket Routing: Jira connectors, mappings and assignments

**Pro reference.** Concepts: an Integration Instance (connector: label, location, credentials) has Issue Tracker
Mappings (a vendor project plus severity and status mappings), each with Issue Tracker Assignments (one asset or one
engagement each, saying how its findings are pushed).
- **`/ui/connections/downstream/jira/all`, "All Jira Connectors"**: button "New Connector"; table columns Actions,
  Instance Label (searchable), Authentication Location (searchable), Total Mappings, Total Assignments.
- **`/ui/connections/downstream/jira/:iiid/mapping/all`, "Ticket Routing: All Mappings & Assignments"**: the
  [Two-Way Sync card](#two-way-sync-card); the **Mappings** table: Label, Total Assignments, Assets Assigned,
  Engagements Assigned, "⚠️ Total Errors" (click opens the errors table, see [Jira push errors](#jira-push-errors)).
  Rows expand into the **Assignments** table: Asset or Engagement, Configuration, plus Minimum Severity and Active
  Findings Only.
- **Configuration** (per assignment): "Only Explicitly Publish Changes to Target" (manual push only),
  "Automatically Link New Finding to Target" (create only), "Automatically Update Existing Link on Finding Edit"
  (updates for already-linked findings only), "Automatically Link New and Update Existing Link on Finding Edit"
  (both). **Minimum Severity** (help: only auto-create at or above; blank includes all) and **Active Findings
  Only** filter automatic creation only; updates to linked findings are always sent, and manual pushes ignore both.
- **Mapping form**: "Issue Tracker Mapping Details" (Label, vendor identifier fields, "Push Notes as Comments";
  private notes are never posted), "Severity Mapping Details" (Severity Field Name, Info/Low/Medium/High/Critical;
  Jira defaults `priority`: Lowest, Low, Medium, High, Highest), "Status Mapping Details" (Status Field Name, Active,
  Closed, False Positive, Risk Accepted; Jira defaults `status`: To Do, Done, Done, Done; a "Coming Back From
  <Vendor>" section of inbound state chips), "Custom Fields" (Source: Static Value, Finding, Finding Group, Test,
  Engagement or Asset; Vendor Field; Value; "Apply On": Ticket Creation | Every Update | Transition to
  Active/Closed/False Positive/Risk Accepted), "Ticket Template".
- Contracts (bundle): `downstream/connectors/?limit=` → `{count,next,previous,results:[{id, label,
  authentication:{location, integration_type}, mappings_count, assignments_count}]}`;
  `downstream/issue_tracker_mappings[/id]`, `downstream/issue_tracker_assignments[/id]`.

**Current state.** `dojo/pro/connectors/downstream.py` `_jira()` renders one tile per `JIRA_Instance` with
"N Project Configurations" and "N Linked Tickets" lines and up to `MAPPINGS_SHOWN = 25` read-only
`JIRA_Project` rows scoped to the viewer's assets; "Edit/Delete Configuration" link to the OSS `edit_jira` /
`delete_jira` pages and "Add Configuration" to `add_jira`. The page is guarded by `VIEW_PERMISSION =
"dojo.view_jira_instance"`. OSS stores the severity mapping (`info_mapping_severity` ... `critical_mapping_severity`),
transitions (`open_status_key`, `close_status_key`), inbound resolutions (`accepted_mapping_resolution`,
`false_positive_mapping_resolution`) and `finding_jira_sync` on `JIRA_Instance`, and per asset or engagement the
`JIRA_Project` (`project_key`, `component`, `custom_fields`, `default_assignee`, `jira_labels`, `push_all_issues`,
`push_notes`, `enabled`, epic and notification flags). The global minimum severity is
`System_Settings.jira_minimum_severity`; `dojo.jira.helper.can_be_pushed_to_jira` requires active (and verified
when enforced) findings.

**Build.**
1. New `dojo/pro/connectors/jira_routing.py` (queries, no HTTP): `instances_table(user, *, label="", location="")`
   (one annotated query: Total Mappings = distinct `project_key` over the instance's `JIRA_Project` rows, Total
   Assignments = rows, both restricted to assets/engagements in `get_authorized_products(Permissions.Product_View,
   user)`), `mappings_for(instance, user)` (rows grouped by `project_key`: assignments, assets, engagements),
   `assignments_for(instance, project_key, user, page)` (paginated 25, `select_related("product",
   "engagement__product")`), and `configuration_label(project, instance)`:
   `push_all_issues` → "Automatically Link New and Update Existing Link on Finding Edit"; otherwise
   `instance.finding_jira_sync` → "Automatically Update Existing Link on Finding Edit"; otherwise "Only Explicitly
   Publish Changes to Target". "Automatically Link New Finding to Target" has no OSS equivalent (OSS creates and
   updates together): list it disabled with that reason.
2. Views (`ui/views.py`), URLs (`ui/urls.py`):
   - `connections/downstream/jira/all` → `pro_connectors_downstream_jira_all` (GET, `VIEW_PERMISSION`); "New
     Connector" links to `add_jira`; Actions menu: "Manage Mappings and Assignments", "Edit Configuration"
     (`edit_jira`), "Delete Configuration" (`delete_jira`), the last two for staff/superusers as today.
   - `connections/downstream/jira/<int:iid>/mapping/all` → `pro_connectors_downstream_jira_mappings` (GET).
   - `connections/downstream/jira/<int:iid>/assignment/<int:pid>/edit` →
     `pro_connectors_downstream_jira_assignment_edit` (POST): validates with the OSS `dojo.jira.forms.JIRAProjectForm`
     (instance = the `JIRA_Project`), requires `Permissions.Product_Edit` on the asset or
     `Permissions.Engagement_Edit` on the engagement, 404 for a project of another instance.
3. Templates `pro/connectors/downstream_jira_all.html` and `downstream_jira_mappings.html`: Mappings table with
   expandable rows; Assignments table columns: Asset or Engagement (link), Configuration, Minimum Severity (the
   global value, suffixed "(all assignments)", "All Severities" when blank), Active Findings Only ("Yes", tooltip
   "Only active findings are pushed, and only verified ones when verified status is enforced."), Push Notes as
   Comments, Enabled, Actions ("Edit Assignment" dialog with project key, component, labels, default assignee,
   custom fields JSON, Configuration select bound to `push_all_issues`, Push Notes as Comments, Enabled). A
   read-only "Severity Mapping Details" and "Status Mapping Details" card shows the instance values with Severity
   Field Name "priority", Status transitions by id, and the inbound resolutions as "Coming Back From Jira" chips;
   its "Edit" link goes to `edit_jira`. Custom Fields shows `custom_fields` as Static Value rows; the other sources
   and "Apply On" render disabled with "OSS Jira sends static custom field values on ticket creation only."
4. `downstream.py`: the Jira tile keeps its counts; replace the inline 25-row list with the menu item "Manage
   Mappings and Assignments" (Pro's label) linking to the mappings page.

**Done when.**
- `unittests/pro/test_connectors_jira_routing.py` passes with `test_all_connectors_counts_are_scoped`,
  `test_mappings_group_by_project_key`, `test_assignments_are_paginated_and_query_bounded`,
  `test_configuration_labels_follow_oss_flags`, `test_edit_assignment_requires_edit_on_target` (403 for a user
  who cannot edit the asset; 404 for a project of another instance), `test_edit_assignment_validates_with_oss_form`,
  `test_get_pages_have_no_writes`, and `test_non_configuration_user_is_denied`.
- Both pages return 200 for a staff user and 403 for a non-staff user; the downstream tile links to them.
- Layout, headings and option labels match Pro in light and dark themes; options OSS cannot express render
  disabled with their reason.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- `finding_jira_sync` is instance-wide: never change it from an assignment form; link to the instance edit page.
- Engagement-level `JIRA_Project` rows are `OneToOne` with the engagement: a new assignment for an engagement that
  already has one edits it instead of creating a second.

## Two-Way Sync card

**Pro reference.** On the mappings page: card "Two-Way Sync" with an On/Off toggle and the text "Changes made to
tickets in <Vendor> (closed, reopened, commented) come back to their Findings.", an "Open Receiver" link and a
"Turn On Two-Way Sync" button. Turning it on needs the permission to add Triage Engine rules.

**Current state.** OSS already receives Jira webhooks: `System_Settings.enable_jira_web_hook`,
`disable_jira_webhook_secret` and `jira_webhook_secret`, served at URL names `jira_web_hook_secret` and
`jira_web_hook` (`dojo/jira/urls.py`); resolutions map through `accepted_mapping_resolution` and
`false_positive_mapping_resolution`, and comments become notes. None of it is shown on the Pro pages.

**Build.**
1. `jira_routing.two_way_sync_state(user) -> dict`: `enabled`, `secret_required`, `receiver_url` (absolute, built
   with `dojo.utils.get_full_url(reverse("jira_web_hook_secret", args=[secret]))` or `jira_web_hook` when the
   secret is disabled) returned only for superusers, else None.
2. POST `connections/downstream/jira/two-way-sync` → `pro_connectors_downstream_two_way_sync`, superuser only:
   `on`/`off`; turning on sets `enable_jira_web_hook=True` and, when no secret is set and the secret is not
   disabled, `jira_webhook_secret = uuid4().hex`. Record a `record_event(source=Source.JIRA,
   operation="two_way_sync", status=Status.SUCCESS, actor=user, ...)`.
3. Card in `downstream_jira_mappings.html`: On/Off segmented control (POST form), Pro's sentence with "Jira", the
   receiver URL in a monospace field with a copy button (superusers) or "A superuser can turn this on and share
   the receiver URL." (others), and the setup steps: "In Jira, create a webhook for 'Issue updated' and 'Comment
   created' events that posts to this URL." "Open Receiver" copies/reveals the URL.
4. Handover to the Rules Engine receiver. "Jira receiver (two-way sync)" in `rules-engine.md` is Pro's real
   mechanism (a Triage Engine webhook receiver, gated by `pro_rules.add_rule`) and adds its own "Turn On Two-Way
   Sync" menu item on the Jira tile. When it exists (`pro_webhook_receiver_add` reverses), this card switches to
   it: if a Jira receiver for this instance exists, the card shows its state and "Open Receiver" links to its
   detail page; otherwise "Turn On Two-Way Sync" links to `reverse("pro_webhook_receiver_add") +
   "?kind=jira&instance=<id>"` for users with `pro_rules.add_rule`. The OSS toggle above stays only as the fallback
   for instances without that receiver; never show both buttons at once.

**Done when.**
- `unittests/pro/test_connectors_two_way_sync.py` passes with `test_superuser_turns_sync_on_and_gets_a_secret`,
  `test_non_superuser_cannot_toggle` (403), `test_receiver_url_hidden_from_non_superusers`,
  `test_get_has_no_writes`, and (once the rules receiver exists) `test_card_links_to_rules_receiver_when_available`
  (one "Turn On Two-Way Sync" button, pointing at `pro_webhook_receiver_add?kind=jira`).
- The card matches Pro's copy in light and dark themes and reflects the System Settings value after a change on
  the OSS System Settings page.

**Watch for.**
- The receiver URL contains the secret: render it only for superusers and never in a GET query string or log.

## Jira push errors

**Pro reference.** Each mapping row has "⚠️ Total Errors"; clicking the count opens the errors table: Finding,
Finding Group, Error Type, Error Code, Message, Timestamp. Errors are visible only for findings the viewer can
view; connection errors tied to no finding are visible to anyone who can open the page. Diagnostics shows failed
attempts across integrations with credentials removed.

**Current state.** OSS reports Jira failures only as notifications: `dojo.jira.helper.log_jira_alert(error, obj)`
and `log_jira_cannot_be_pushed_reason(error, obj)` call `create_notification(event="jira_update", ...)`; error
codes such as `error_not_active_or_verified` and `error_below_minimum_threshold` come from `can_be_pushed_to_jira`.
Nothing queryable records them. `dojo/pro/diagnostics` has `Source.JIRA`, `record_event(...)` and
`queries.get_authorized_events(user)`.

**Build.**
1. New `dojo/pro/connectors/jira_errors.py`: `record_jira_error(error, obj, *, error_type)` resolving the finding or
   finding group, its asset, and its Jira project/instance (`dojo.jira.services.get_project(obj)`), then
   `record_event(source=Source.JIRA, operation="push", status=Status.FAILED, summary=<first line, 500 chars>,
   product=<asset>, related_object=obj, config_id=<instance id>, config_label=<instance name>,
   detail={"finding_id", "finding_group_id", "error_type", "error_code", "jira_project_id", "project_key"})`.
   Never raises.
2. Owner-approved upstream touch, `dojo/jira/helper.py`: first line of `log_jira_alert` and of
   `log_jira_cannot_be_pushed_reason`: `pro_record_jira_error(error, obj, error_type="push_failed" |
   "cannot_be_pushed")  # Pro: record for the Ticket Routing errors view` (one lazy import, also marked).
3. `jira_routing.errors_for(instance, project_key, user)`: `get_authorized_events(user)` filtered to source jira,
   `config_id=instance.id`, `detail__project_key=project_key`, findings restricted to
   `get_authorized_findings(Permissions.Finding_View, user)`; events without a finding are included. Total Errors
   counts the same set over the last `RETENTION_DAYS` (`dojo/pro/diagnostics/constants.py`).
4. GET `connections/downstream/jira/<int:iid>/mapping/<str:key>/errors` → `pro_connectors_downstream_jira_errors`
   (partial for the dialog, paginated 25) with Pro's six columns; the Total Errors cell links to it. Until this
   feature ships, the Total Errors column renders unavailable "—" with the tooltip "Push errors are not recorded in
   this build yet."

**Done when.**
- `unittests/pro/test_connectors_jira_errors.py` passes with `test_failed_push_is_recorded_once`,
  `test_cannot_be_pushed_reason_is_recorded_with_its_code`, `test_errors_are_scoped_to_viewable_findings`,
  `test_connection_error_without_finding_is_visible`, `test_recording_failure_never_breaks_the_push`, and
  `test_total_errors_matches_the_table`.
- `unittests.test_jira_import_and_pushing_api` and `unittests.test_jira_webhook` still pass.
- Credentials never appear in stored events (`record_event` redaction; assert on a token-shaped string).
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- `log_jira_cannot_be_pushed_reason` runs on every push attempt of an ineligible finding; record one event per
  finding and code per hour (look up the latest matching event first) so the table does not flood.

## Ticket template Test Render

**Pro reference.** Mapping form section "Ticket Template": Go-template Summary and Description for Finding and for
Finding Group, a variable reference, and "Test Render" that renders the template against a finding of the mapping.

**Current state.** OSS renders Jira tickets with Django templates chosen by directory
(`JIRA_Instance.issue_template_dir`, `JIRA_Project.issue_template_dir`, choices `dojo.jira.forms.JIRA_TEMPLATE_CHOICES`)
through `dojo.jira.helper.jira_summary(obj)` and `jira_description(obj)`, which only render (no writes, no HTTP).
Nothing previews them.

**Build.**
1. Mapping page "Ticket Template" card: the effective template directory (project value, else instance value,
   else the OSS default) and a variable reference listing the context names the OSS templates use (`finding`,
   `finding_group`, `V3_FEATURE_LOCATIONS`); editable Go templates render disabled with the reason "This edition
   renders Jira tickets with the template directory chosen on the project."
2. POST `connections/downstream/jira/<int:iid>/mapping/<str:key>/test-render` →
   `pro_connectors_downstream_jira_test_render`: body `finding_id` or `finding_group_id`; the object must be in
   `get_authorized_findings(Permissions.Finding_View, user)` (or the finding group of such findings) and belong to
   an asset or engagement assigned to this mapping (else 404); returns `{summary, description}` from the OSS
   helpers. The dialog shows both in monospace with `textContent`, plus a searchable finding picker limited to the
   mapping's assets.

**Done when.**
- `unittests/pro/test_connectors_ticket_render.py` passes with `test_render_uses_the_project_template`,
  `test_finding_outside_mapping_is_404`, `test_unauthorized_finding_is_404`, and `test_render_writes_nothing`
  (assert no `JIRA_Issue` and no finding change).
- The card and dialog match Pro's layout in light and dark themes.

**Watch for.**
- `jira_description` truncates at `JIRA_DESCRIPTION_MAX_LENGTH`; show the rendered length next to the preview.

## Smart Upload and Unassigned Findings

**Pro reference.**
- **`/ui/smart-upload/import`**: card "Smart Upload for Infrastructure Scans". Fields: Scan File*, Scan Date, Scan
  Type* (fixed list: "Nexpose Scan - XML Format", "Nuclei Scan - JSON Format", "Nmap Scan - XML Output (Use -oX)",
  "OpenVAS Parser (and v2) - CSV or XML", "Qualys Scan - CSV or XML (Asset Data Report)", "Tenable Scan - CSV, XML,
  or .nessus", "Qualys Infrastructure Scan (WebGUI XML)"), Tags, Minimum Severity*, Version, Branch Tag, Commit
  Hash, Build ID, Group By, Active, Verified, Close Old Findings, Submit. Toasts: "Smart Import Started — New
  unassigned findings are being imported." then "New Unassigned Findings Added".
- **Routing**: findings are split across assets by the host they were found on (the fully qualified domain name,
  falling back to the IP address). A finding whose host matches an assignment goes to that asset; when a host
  belongs to several assets each gets a copy; anything unmatched goes to Unassigned Findings (the first upload of a
  tool sends everything there, since no assignments exist yet). Once a finding is assigned, later findings on the
  same host go to the same asset. Assigned findings land in an engagement named "Smart Upload", under a test named
  for the scan type (e.g. "Tenable Scan"); later matching uploads reuse that engagement and test.
- **`/ui/smart-upload/findings`, "Unassigned Findings"**: findings selectable by checkbox; bulk actions "Assign to
  New Asset", "Assign to Existing Asset", "Disregard Selected Findings". Unassigned findings appear nowhere else
  (hierarchy, reports, filters, metrics). Disregarded findings are removed, not remembered: uploading the same scan
  again brings them back.

**Current state.** Not built. Sidebar: `NavItem("import.smart_upload", ..., locked=True)` in
`dojo/pro/shell/navigation.py`; no Unassigned Findings item. The OSS scan types are `Nexpose Scan`, `Nuclei Scan`,
`Nmap Scan`, `OpenVAS Parser`, `OpenVAS Parser v2`, `Qualys Scan`, `Tenable Scan` and `Qualys Infrastructure Scan
(WebGUI XML)` (`dojo/tools/*/parser.py`). The importer override (`ParserOverrideMixin`, `IngestImporter`,
`IngestReImporter`) arrives with [Universal Parser](#universal-parser) in `dojo/pro/ingest/importers.py`.

**Build.**
1. `dojo/pro/ingest/models.py`:
   - `SmartUpload`: `uploaded_by`, `scan_type`, `file_name`, `options` (JSON: scan_date, tags, minimum_severity,
     version, branch_tag, commit_hash, build_id, group_by, active, verified, close_old_findings), `status`
     (queued/running/done/failed), `error`, counts (`parsed`, `routed`, `unassigned`), `created`, `finished`.
   - `UnassignedFinding`: `upload` (FK), `scan_type`, `host` (CharField 500, db_index), `title`, `severity`,
     `payload` (JSON: the serialisable Finding fields, endpoints/locations as URIs, vulnerability ids, tags),
     `created`.
   - `HostAssignment`: `host`, `product` (FK `dojo.Product`, CASCADE), `created_by`, `created`;
     `UniqueConstraint(host, product)`.
2. `services.py`:
   - `start_smart_upload(*, user, scan_file, scan_type, options) -> SmartUpload`: stores the file in the request
     (temporary `FileUpload`-free storage under `MEDIA_ROOT/pro_smart_upload/`), dispatches
     `tasks.run_smart_upload(upload_id)` on commit.
   - `run_smart_upload(upload)` (Celery): parse with `dojo.tools.factory.get_parser(scan_type)` and a transient
     unsaved `Test`; compute each finding's host from its first endpoint/location (FQDN, else IP); serialise;
     for findings whose host has assignments, call `route(findings, product, user)` per product; store the rest as
     `UnassignedFinding` rows (bulk). Delete the stored file when done. `record_event(source=Source.IMPORT,
     operation="smart_upload", ...)` with the counts.
   - `route(findings, product, user)`: requires `Permissions.Import_Scan_Result` on the product; engagement
     "Smart Upload" on the product (created when missing, `engagement_type="CI/CD"`); the test titled with the scan
     type in that engagement: `reimport_scan(..., reimporter_class=IngestReImporter, parser=PreParsed(findings),
     close_old_findings=<upload option>)` when it exists, else `import_scan(..., importer_class=IngestImporter,
     parser=PreParsed(findings), test_title=scan_type)`. `PreParsed` is a parser whose `get_findings` returns the
     deserialised unsaved findings.
   - `assign(unassigned_ids, *, product=None, new_asset_name=None, organization=None, user)`: creates the asset
     when asked (`Permissions.Product_Type_Add_Product` on the organization), creates `HostAssignment` rows for
     the selected findings' hosts, routes those findings and deletes the rows; `disregard(ids, user)` deletes rows.
3. Permissions: uploading and the Unassigned Findings page require configuration permission
   (`pro_ingest.add_smartupload`, `pro_ingest.view_unassignedfinding`) because unassigned findings belong to no
   asset yet; assigning additionally requires import permission on the target asset, which the asset select
   enforces (`get_authorized_products(Permissions.Import_Scan_Result, user)`).
4. Views, URLs, templates (`dojo/templates/pro/ingest/`):
   - `smart-upload/import` → `pro_smart_upload` (GET form; POST queues and redirects with "Smart Import Started:
     New unassigned findings are being imported.");
   - `smart-upload/findings` → `pro_unassigned_findings` (GET, paginated 50, filter by scan type and host,
     columns: checkbox, Title, Severity tag, Host, Scan Type, Uploaded; bulk toolbar with the three Pro actions;
     empty state "No unassigned findings.");
   - `smart-upload/findings/assign` → `pro_unassigned_findings_assign` (POST, "Assign to New Asset" opens a dialog
     with asset name and organization, "Assign to Existing Asset" a dialog with the scoped asset select);
   - `smart-upload/findings/disregard` → `pro_unassigned_findings_disregard` (POST with a confirm).
   The Scan Type select shows Pro's descriptive labels mapped to the OSS scan type names above.
5. Navigation: replace the locked `import.smart_upload` item with a live one (`("pro_smart_upload",)`,
   `visible=_admin`) and add `NavItem("import.unassigned", _("Unassigned Findings"), "fa-inbox",
   ("pro_unassigned_findings",), visible=_admin)` right after it.
6. Retention (owner decision): a beat entry `pro-ingest-purge-unassigned` (daily) deleting `UnassignedFinding`
   rows older than a setting (proposal: 90 days), added to the single `CELERY_BEAT_SCHEDULE.update({...})` block.

**Done when.**
- `unittests/pro/test_ingest_smart_upload.py` passes (Nmap and Tenable sample files from `unittests/scans/`):
  `test_first_upload_leaves_everything_unassigned`, `test_assign_to_existing_asset_imports_into_smart_upload_test`,
  `test_later_upload_routes_known_hosts`, `test_host_with_two_assets_is_copied_to_both`,
  `test_assign_to_new_asset_requires_add_product`, `test_assign_refuses_asset_without_import_permission`,
  `test_disregard_deletes_and_reupload_brings_back`, `test_reimport_into_existing_test_respects_close_old_option`,
  `test_unassigned_page_denied_without_configuration_permission`, `test_get_pages_have_no_writes`, and
  `test_unassigned_list_query_count_is_bounded`.
- Unassigned findings never appear in finding lists or metrics (they are not `Finding` rows).
- Both pages match Pro's labels in light and dark themes; nav items appear for staff and superusers only.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- `reimport_scan` defaults to `close_old_findings=True`: pass the upload's option explicitly, or a routed subset
  closes the asset's other Smart Upload findings.
- Serialisation drops parser extras that are not model fields (request/response pairs, attached files); list the
  dropped attributes in the upload's `record_event` detail rather than losing them silently.

## Discovery for Bugcrowd and Edgescan

**Pro reference.** Unmapped Records card: **Discover** button (`fa-magnifying-glass`), tooltip "Fetch assets from
<Tool> that can be mapped to DefectDojo."; toasts "Discovery Started" / "Discovery Unsuccessful". Every Pro finding
connector discovers its projects.

**Current state.** `registry.SUPPORTED` sets `discover` for Black Duck, Cobalt.io and SonarQube only. Bugcrowd,
Edgescan and Vulners records are added by key (`AddRecordForm`), and `upstream_records.html` shows a disabled
Discover button with "The open-source <Tool> client cannot list projects, so records are added by their key."
`BugcrowdAPI` (`dojo/tools/api_bugcrowd/api_client.py`) exposes `session` and `bugcrowd_api_url` and reads
`/programs` in `test_connection`; `EdgescanAPI` only exports vulnerabilities.

**Build.**
1. `registry._discover_bugcrowd(tool_configuration)`: `api = BugcrowdAPI(tool_configuration)`; GET
   `f"{api.bugcrowd_api_url}/programs"` with `page[limit]=100` and `page[offset]`, following `links.next`, at
   most 20 pages, `timeout=settings.REQUESTS_TIMEOUT`; one record per item of `type == "program"`:
   `vendor_id = attributes.code`, `vendor_name = attributes.name or code`. Set `discover=_discover_bugcrowd` on the
   `bugcrowd` spec.
2. `registry._discover_edgescan(tool_configuration)`: GET `f"{api.url}/api/v1/assets.json"` with
   `api.get_headers()`; one record per asset (`vendor_id = str(id)`, `vendor_name = name`). Confirm the endpoint
   and response shape against Edgescan's API documentation and record a fixture before enabling; if it is not
   available, leave Edgescan on add-by-key.
3. Both run inside the operation's egress enforcement once [Connector egress policy](#connector-egress-policy)
   exists; until then they use the clients exactly as `_discover_sonarqube` does.

**Done when.**
- `unittests/pro/test_connectors_upstream.py` gains `test_bugcrowd_discovery_pages_programs` and
  `test_edgescan_discovery_lists_assets` (mocked HTTP), both creating NEW records and flagging vanished GOOD
  records MISSING through the existing `_run_discovery`.
- The Discover button is live for both tools and the add-by-key note no longer shows for them.
- ruff and `manage.py check` are clean.

**Watch for.**
- Vulners stays add-by-key: its importer reads the whole account (`record_key_is_service_key=False`), so there is
  nothing to discover.

## Asset connector: GitHub

**Pro reference.** Catalog "GitHub Connector", asset connector (no findings; code scanning, Dependabot and secret
scanning belong to the separate GitHub Advanced Security connector). Location: `https://api.github.com`
(GitHub.com and Enterprise Cloud only). Secret: a personal access token (fine-grained "Metadata: Read-only" on the
target repositories or organization, or classic `repo` / `public_repo` plus `read:org`; SSO organizations need the
token authorized). No organization or repository list is required. One record per repository the token can access
(including through organization and team membership), named after the repository; each record can become an
asset; repositories owned by an organization go into a DefectDojo organization named after the GitHub
organization's display name (not its login); personal repositories, or organizations without a display name, go
into the default "GitHub Connector" organization. With Auto-Mapping off before the first Discover every repository
becomes a NEW record and no asset is created. Discover lists repositories; Sync updates records and flags deleted or
inaccessible repositories MISSING. Assets are never deleted.

**Current state.** `("github", "GitHub", "assets")` is listed in `registry.PRO_CATALOG` as not available. The
asset-connector plumbing (`ConnectorSpec.asset_sync`, `UpstreamRecord.attributes`, asset-aware `map_record` and
`syncable_records`) arrives with [Asset connector: Backstage](#asset-connector-backstage).

**Build.**
1. `dojo/pro/connectors/github_assets.py`: client on the egress session, headers `Authorization: Bearer <secret>`,
   `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`; `GET /user/repos?per_page=100&
   affiliation=owner,collaborator,organization_member` following the `Link: rel="next"` header (max 50 pages);
   `GET /orgs/{login}` once per organization for its `name`. When `X-RateLimit-Remaining` reaches 0, stop and fail
   the operation with "GitHub rate limit reached; the run resumes at the next schedule."
2. Spec `github`: `connector_type=ASSETS`, `location_default="https://api.github.com"`, `location_fixed=True`,
   secret help with the token scopes above, record key "Repository" (`vendor_id = str(repo["id"])`,
   `vendor_name = repo["name"]`), attributes `REPO_ID, FULL_NAME, DESCRIPTION, HTML_URL, OWNER, OWNER_TYPE,
   VISIBILITY, ARCHIVED`.
3. Auto-mapping for this spec uses the organization rule above instead of `auto_map_organization` (create the
   organization with `user_has_global_permission(user, Permissions.Product_Type_Add)`, else record a warning).
   `_sync_github` updates the asset description from the repository description, adds tags `github:<owner>` and
   `github:archived` when archived, and marks repositories no longer returned MISSING.

**Done when.**
- `unittests/pro/test_connectors_github.py` passes (mocked API): `test_discover_follows_link_pagination`,
  `test_org_repos_go_to_org_display_name`, `test_personal_repos_go_to_github_connector_organization`,
  `test_auto_map_off_creates_no_asset`, `test_sync_flags_missing_repos`, `test_rate_limit_fails_cleanly`.
- The GitHub tile is available under "Asset" with Pro's help text; ruff, check and makemigrations are clean.

**Watch for.**
- Do not send the token to any host but `api.github.com`: the location is fixed for this spec.

## Report-fetch finding connectors

**Pro reference.** 135 finding connectors, each "<Tool> - Connectors Import" scan type with discovery and sync.
Dependency-Track: `custom_attribute_keys` `["PROJECT_ID", "PROJECT_NAME"]`; form as for every connector (Secret,
Location URL, Label, Minimum Severity, schedules, Auto-Mapping).

**Current state.** Only tools with an OSS API importer can pull (`registry.SUPPORTED`); `services._import_record`
always imports through an API Scan Configuration (`scan_file=None`). OSS has file parsers for many of the catalog's
tools, e.g. `Dependency Track Finding Packaging Format (FPF) Export` (`dojo/tools/dependency_track/parser.py`).

**Build.**
1. `registry.ConnectorSpec`: `fetch: Callable[[object, UpstreamRecord], tuple[bytes, str]] | None` (returns the
   report bytes and a file name) and `preflight_fetch` for the record check. A spec with `fetch` sets `scan_type`
   to the OSS file parser's scan type.
2. `services`: `map_record` creates no API Scan Configuration for fetch specs; `syncable_records` for them is GOOD
   records with a product; `_import_record` branches: fetch the report in the task, refuse more than 50 MB, then
   `import_scan`/`reimport_scan` with `scan_file=ContentFile(data, name=file_name)` and the same engagement and
   reuse rules as today.
3. Dependency-Track first (`dojo/pro/connectors/dependency_track.py`): header `X-Api-Key: <secret>`; discover
   `GET {location}/api/v1/project?pageNumber=N&pageSize=100` (stop at `X-Total-Count`), record
   `vendor_id = uuid`, `vendor_name = "<name> <version>"`, attributes `PROJECT_ID`, `PROJECT_NAME`; preflight
   `GET /api/v1/project/{uuid}`; fetch `GET /api/v1/finding/project/{uuid}/export`.
4. Owner decision: the next tools, chosen among catalog entries with an OSS file parser and a documented export
   API; each is one module plus one spec.

**Done when.**
- `unittests/pro/test_connectors_report_fetch.py` passes with `test_dependency_track_discovery_pages_projects`,
  `test_sync_imports_fpf_then_reimports`, `test_oversized_report_fails_the_record`,
  `test_preflight_failure_imports_nothing`, and `test_fetch_runs_only_in_celery`.
- The Dependency-Track tile is available; its operations and tile health read exactly like the API-pull tools.
- ruff, check and makemigrations are clean.

**Watch for.**
- Keep the scan type the OSS parser's own name so OSS deduplication settings for that parser apply; do not invent
  "<Tool> - Connectors Import" types.

## Connector Field Mappings

**Pro reference.** Connect > Field Mappings (maintainer role). Per scan type, a set of mappings changes how a
connector's data becomes finding fields: each row has **Target Field**, **Expression** (`{field_name}`
placeholders over the incoming finding) and optional **Strip Pattern** (a regex removed from the result). Every row
reads the original finding, so order does not matter; two rows cannot target the same field; missing fields become
empty strings; results are truncated at 4,000 characters. Mappings rearrange, combine or normalise values the
connector already sends; they cannot add data it never sent.
- **List**: scan types with mappings, mapping count, fields written, **Revision** and **Identity Generation**.
  **New Field Mapping** picks a scan type with no configuration yet.
- **Editor**: rows Target Field / Expression / Strip Pattern; identity-relevant targets (fields deduplication
  hashes: Title, Severity, Description, `unique_id_from_tool`) are tagged "Identity". Submit leads to **Review
  Impact** (identity-relevant or not, which fields move, how many existing findings are affected); saving happens
  from that step, and identity-relevant edits need acknowledgment. Pro warns against mapping a CVE or rule id
  straight into `unique_id_from_tool` (it collapses separate occurrences); use a composite key.
- Configurations cannot be deleted; emptying the mappings resets one. Revisions are kept.

**Current state.** Not built; Pro's `/ui/connections/upstream/field-mappings` is feature-flagged and answered 404
on the demo, so the spec above comes from Pro's documentation. Connector syncs already run through the importer
facade (`services._import_record`), so a parser wrapper can apply mappings.

**Build.**
1. `models.py` (pro_connectors): `FieldMappingSet` (`scan_type` unique, `revision`, `identity_generation`,
   `updated_by`, `updated`), `FieldMappingRow` (`mapping_set` FK, `target_field` from `UniversalParser`'s
   `SUPPORTED_FIELDS` keys, `expression` TextField, `strip_pattern` CharField 200; `UniqueConstraint(mapping_set,
   target_field)`), `FieldMappingRevision` (snapshot JSON, `identity_change`, `saved_by`, `saved_at`).
2. `field_mappings.py`: `apply(findings, mapping_set)` (copy originals first; format placeholders from the original
   values with a restricted formatter that only accepts `{name}`; strip with the compiled pattern; truncate 4000);
   `MappedFieldsParser(base_parser, mapping_set)` delegating to the OSS parser then applying; `impact(...)` like the
   Universal Parser's.
3. Scope (owner decision): recommended, connector syncs only: `_import_record` passes
   `importer_class=IngestImporter`/`reimporter_class=IngestReImporter` with `parser=MappedFieldsParser(...)` when
   the spec's scan type has a set.
4. Views: `connections/upstream/field-mappings` → `pro_connectors_field_mappings` (list),
   `connections/upstream/field-mappings/new` → `pro_connectors_field_mapping_new`,
   `connections/upstream/field-mappings/<int:mid>` → `pro_connectors_field_mapping` (editor + Review Impact,
   POST to save), all with `CHANGE_PERMISSION` (`VIEW_PERMISSION` for the list).
5. Navigation: `NavItem("field_mappings", _("Field Mappings"), "fa-right-left", ("pro_connectors_field_mappings",),
   visible=_admin)` after Downstream in `_connect()`.

**Done when.**
- `unittests/pro/test_connectors_field_mappings.py` passes with `test_expression_reads_original_values`,
  `test_missing_placeholder_becomes_empty`, `test_strip_pattern_and_truncation`, `test_duplicate_target_refused`,
  `test_identity_edit_requires_acknowledgment_and_bumps_generation`, `test_sync_applies_mappings`,
  `test_invalid_or_oversized_pattern_refused`, and `test_non_configuration_user_denied`.
- List and editor match Pro's labels in light and dark themes; ruff, check and makemigrations are clean.

**Watch for.**
- Use `str.format_map` with a dict subclass that returns "" for missing keys and refuses attribute or index access
  (`{a.b}`, `{a[0]}`); never evaluate expressions.
- Compile strip patterns at save; refuse patterns over 200 characters or with nested quantifiers.
- Pro's transition window that bridges an identity edit is not built; the Review Impact step must say that
  findings imported before the change will not match.

## Messaging Alerts

**Pro reference.** `/ui/connections/downstream/alerts`, "Messaging Alerts": count pill and a "New Alert" button;
the note "Each alert is a Triage Engine rule. Anything this form cannot express can be edited in the rule editor.";
empty state "No messaging alerts yet. Create one to be told in chat when findings arrive."; table columns Name,
Alert (the destination), Severity ("Critical Only", "High and Above", "Medium and Above", "Low and Above", "Every
Severity"), Mode, Enabled, Actions; row actions "Edit Alert", "Send Test Message", "Open in Rule Editor", "Delete
Alert". Messaging connector tiles on the Downstream page carry a "Create Alert" menu item.

**Current state.** The rules app (`dojo/pro/rules/`) has `Rule` (with `template_slug`, `mode`, `enabled`),
`RuleDelivery`, `services.save_rule(*, user, rule=None, name, description, mode, enabled, graph, note)`,
`services.set_enabled`, the condition operator `in`, and the notify nodes `notify.alert`, `notify.email`,
`notify.webhook`; `notify.slack` and `notify.msteams` are listed as unavailable nodes (`nodes.py`). The graph
helper `_chain` in `templates_library.py` is private. The rule editor is `pro_rule`; deliveries are listed at
`pro_rule_deliveries`. `downstream.py` `_messaging` builds the messaging tiles.

**Build.**
1. `dojo/pro/rules/templates_library.py`: expose `chain = _chain` (public name) for other apps.
2. New `dojo/pro/connectors/alerts.py`: `ALERT_SLUG = "messaging-alert"`; `SEVERITY_FLOORS` mapping each Pro label
   to the severities it includes; `build_graph(severity_floor, channel, config)` = `chain(("trigger.finding",
   {"on": "created", "products": [], "conditions": [], "mode": "all"}), ("filter.if", {"conditions": [{"path":
   "finding.severity", "op": "in", "value": [...]}], "mode": "all"}), (<notify node>, config))`;
   `alerts_for(user)` = rules with `template_slug=ALERT_SLUG` the user may control
   (`rules.services.check_control_permission`); `describe(rule)` reads the floor and channel back from the graph
   and returns None when the graph no longer has this shape (then the row shows "Custom (edit in the rule
   editor)").
3. Views (`ui/views.py`), URLs: `connections/downstream/alerts` → `pro_connectors_downstream_alerts` (GET list),
   `.../alerts/new` → `pro_connectors_downstream_alert_new`, `.../alerts/<int:rule_id>/edit` →
   `pro_connectors_downstream_alert_edit` (GET/POST, `save_rule` with `template_slug` set),
   `.../alerts/<int:rule_id>/test` → `pro_connectors_downstream_alert_test` (POST: one `RuleDelivery` with a fixed
   test payload through the rule's notify node, dispatched in Celery like any delivery), `.../alerts/<int:rule_id>/delete`
   → `pro_connectors_downstream_alert_delete` (POST). Permission: the rules app's own checks
   (`check_scope_permission`, `check_control_permission`) plus `VIEW_PERMISSION` of downstream.
4. Form fields: Name, Alert (destination: In-App Alert, Email, Webhook, Slack, Microsoft Teams), destination
   settings (recipients or URL; webhook secrets through the rules app's secret storage; the Slack channel), Severity,
   Mode (Simulate / Live), Enabled. Slack and Microsoft Teams use the `notify.slack` / `notify.msteams` nodes that
   "Slack and Microsoft Teams egress" (`rules-engine.md`) adds; read their availability from
   `rules.nodes.unavailable_nodes()`, so while those nodes are missing or unconfigured the two options render
   disabled with the node's own reason (before that feature ships: "Slack and Teams alerts need the rules engine's
   Slack and Microsoft Teams nodes, which are not built yet.").
5. `downstream.py`: add "Create Alert" (`pro_connectors_downstream_alert_new`) to the messaging tiles' menus and a
   "Messaging Alerts" link in the page actions.

**Done when.**
- `unittests/pro/test_connectors_alerts.py` passes with `test_new_alert_creates_rule_with_expected_graph`,
  `test_edited_rule_outside_the_shape_shows_custom`, `test_send_test_message_creates_one_delivery`,
  `test_delete_requires_control_permission`, `test_unavailable_channels_are_disabled`, and
  `test_list_get_has_no_writes`.
- Alerts appear in the rule list and open in the rule editor; the page matches Pro's copy in light and dark themes.
- ruff, check and makemigrations are clean.

**Watch for.**
- An alert is a rule: never store alert state elsewhere, so edits in the rule editor and on this page stay one
  object.

## Asynchronous Add Findings

**Pro reference.** Add Findings (`/ui/import`), in the checkbox row with "Apply Tags to Findings" and "Apply Tags to
Endpoints": **"Process Findings Asynchronously"**. When checked the page returns at once and the import runs in the
background.

**Current state.** `AddFindingsForm` (`dojo/pro/connectors/ui/forms.py`) has no such field; `views.add_findings`
calls `imports.add_findings` synchronously (`dojo/pro/connectors/imports.py`), which resolves or creates the
organization, asset and engagement (`resolve_engagement`) and imports through `import_scan`.

**Build.**
1. `models.py` (pro_connectors): `QueuedImport` (`user`, `scan_file` FileField `upload_to="pro_queued_imports/"`,
   `scan_type`, `target` JSON (organization, asset, engagement names, SCM URI), `options` JSON (the cleaned form
   values, environment by name, tags as a list), `status` queued/running/done/failed, `error`, `test` FK SET_NULL,
   counts, `created`, `finished`).
2. `ui/forms.py`: `process_async = BooleanField(label=_("Process Findings Asynchronously"), required=False,
   help_text=_("Import in the background; the result appears in Diagnostics and in notifications."))`.
3. `imports.py`: `check_target(user, target)` performing the same permission checks as `resolve_engagement`
   without creating anything; `queue_add_findings(user, target, *, scan_file, scan_type, options) -> QueuedImport`;
   task `tasks.run_queued_import(queued_id)` re-checks permissions as the user (`crum.impersonate`), calls
   `add_findings`, records `record_event(source=Source.IMPORT, operation="add_findings", ...)` with the counts or
   the error, deletes the stored file, and sets the status.
4. `views.add_findings`: when `process_async` is checked, call `check_target` then `queue_add_findings` and flash
   "Import Queued: the findings are processed in the background." with a link to `pro_diagnostics`.
5. Owner decision (storage): file location and retention of failed uploads (proposal: delete on completion; purge
   failed ones after 7 days with a beat entry in the single `CELERY_BEAT_SCHEDULE.update` block).

**Done when.**
- `unittests/pro/test_connectors_async_import.py` passes with `test_async_import_runs_in_task_and_records_event`,
  `test_async_refused_without_permission_before_queueing`, `test_permission_rechecked_in_task`,
  `test_file_deleted_after_run`, and `test_failed_import_leaves_no_half_created_context` (mirrors the synchronous
  test).
- The checkbox renders in Pro's position and wording in light and dark themes; ruff, check and makemigrations are
  clean.

**Watch for.**
- The uploaded file must be saved before the request ends; never pass a `TemporaryUploadedFile` to Celery.

## External Tools page

**Pro reference.** `/ui/external-tools` ("External Tools", the "Universal Importer" sidebar item): one card per tool,
**Universal Importer** (`fa-file-arrow-up`; automates getting vulnerabilities into DefectDojo from CI/CD,
configured by environment variables, CLI options or a config file) and **DefectDojo CLI** (a general utility that
downloads filtered findings as CSV and imports scan files through the API). Each card is an accordion of versions
(tag "Version 0.0.16", "Released on Apr. 21, 2026"; newest expanded) listing eight platform downloads (darwin/amd64,
darwin/arm64, linux/386, linux/amd64, linux/arm64, windows/386, windows/amd64, windows/arm64), saved as
`download.tar.gz`. Contract `GET /api/vue/external_tools/` → `{tools: [{name, description, font_awesome_icon,
priority: int, versions: [{version, release_notes: str|null, release_date: ISO, platforms: [{id: int, platform:
str}]}]}]}`. Empty state: "No external tools available to download." The binaries are proprietary Pro artifacts.

**Current state.** Not built; no sidebar item.

**Build.**
1. `dojo/pro/ingest/ui/views.py` `external_tools` (login required, GET) at `external-tools` →
   `pro_external_tools`; template `pro/ingest/external_tools.html` with Pro's two cards and their descriptions in
   this fork's words. In place of the versions accordion each card shows the info callout "Pro CLI binaries are not
   distributed with the open-source build." and the open-source way to do the same job: curl examples for
   `POST /api/v2/import-scan/` and `/api/v2/reimport-scan/` with `auto_create_context=true`,
   `product_type_name`, `product_name`, `engagement_name`, `scan_type`, `file` (Universal Importer card), and for
   findings export a `GET /api/v2/findings/?...` example (CLI card); links to the user's API key page
   (`api_v2_key`) and the API docs (`swagger-ui_oa3`). Examples use a placeholder token, never the user's key.
2. Owner decision: whether to add a third card listing third-party open-source import clients.
3. Navigation: `NavItem("import.universal_importer", _("Universal Importer"), "fa-file-arrow-up",
   ("pro_external_tools",), keywords=("cli", "ci/cd", "download"))` between Unassigned Findings and Universal Parser.

**Done when.**
- `unittests/pro/test_ingest_external_tools.py` passes with `test_page_renders_for_any_signed_in_user`,
  `test_anonymous_is_redirected`, `test_no_token_is_rendered`, and `test_get_has_no_writes`.
- The page matches Pro's card layout in light and dark themes; ruff and check are clean.

**Watch for.**
- Do not link to or mirror Pro's binaries or their download endpoint.

## Deliberately not planned

| Input item | Reason |
|---|---|
| Per-scan-type subtypes and their minimum severity (Pro's "Scan Types for <Tool>" sub-table) | Not feasible with the tools this build can pull: each OSS API parser imports one scan type into one test, and SonarQube's issues/hotspots split is the global setting `SONARQUBE_API_PARSER_HOTSPOTS` read inside `SonarQubeApiImporter.get_findings` (`dojo/tools/api_sonarqube/importer.py:69`). Revisit when a [report-fetch connector](#report-fetch-finding-connectors) exposes separate report kinds. |
| Remaining catalog tools beyond the six OSS API importers | Each needs its own vendor client; covered one tool at a time by [Report-fetch finding connectors](#report-fetch-finding-connectors) (Dependency-Track first, then the owner's choice). |
| Discovery for Vulners | Nothing to discover: the Vulners importer reads the whole account's audit report and the record key is only a label (`record_key_is_service_key=False`, `dojo/pro/connectors/registry.py:285`). |
| API-pull scan types in Add Findings' Scan Type list | By design: they need an API Scan Configuration, not a file, and run through Upstream Connectors (`AddFindingsForm`, `dojo/pro/connectors/ui/forms.py:312`). Pro's "<Tool> - Connectors Import" types belong to Pro's proprietary connectors service. |
| Messaging delivery health for Slack, Teams and email | Not feasible without instrumenting the OSS notification senders in `dojo/notifications/` at several call sites; webhook status is already shown (`downstream.py:209`), and rule-based alerts record their deliveries through `RuleDelivery` ([Messaging Alerts](#messaging-alerts)). |
| Editable Go-template ticket templates | Not feasible in OSS: Jira tickets are rendered from Django templates chosen by directory (`JIRA_Project.issue_template_dir`); [Ticket template Test Render](#ticket-template-test-render) previews them instead. |
| Classic Jira migration banner | Not needed: the OSS Jira integration (`JIRA_Instance`, `JIRA_Project`, `JIRA_Issue`) is this build's downstream connector, so there is nothing to migrate. |
| "Request Upstream Connector" footer tile | Pro's tile opens DefectDojo Inc.'s Support page; this fork has no support channel to point it at. |
| Pro's Asset Identity matching (tool identifier, container repository) in auto-mapping | A separate Pro feature, off by default in Pro; [Auto-mapping](#auto-mapping-and-asset-creation) matches by name, as Pro does with it off. |
| MCP items: `/api/v2/mcp/` versus Pro's `/mcp`, stateless transport, the token-in-prompt workaround, the five read-only tools and example prompts, and the optional `LOGIN_EXEMPT_URLS` change | Owned by the ai-sensei section of this guide. |
| Requested nav change: MCP item under SENSEI + AI | Already done: `dojo/pro/shell/navigation.py:148`. |
| Requested `CELERY_BEAT_SCHEDULE` entry `pro-connectors-dispatch-due` | Already done: `dojo/settings/settings.dist.py:1185-1188` (every 5 minutes). |
| Requested `.dd-dialog { margin: auto; }` fix | Already done: `components/tailwind.css:2023`. |
| Adversarial review: `dispatch_due`/`request_operation` race | Already fixed: `request_operation` wraps the "already queued" check and the create in `transaction.atomic()` with `UpstreamConnector.objects.select_for_update()` (`dojo/pro/connectors/services.py:219-220`); `dispatch_due` queues only through it. |
| Adversarial review: residual SSRF through redirects in OSS clients | Planned, not dropped: [Connector egress policy](#connector-egress-policy). |
| Dev database artifacts (connector "SonarCloud Demo" with record `demo_project` and test 15, test 17 "Add Findings check", the admin's REST API token) | Operational clean-up of a local database, not a build item; delete them through the UI if unwanted. |
| Operational notes (touched `dojo/settings/settings.py` to reload uwsgi; restarted the celeryworker container) | No code change; nothing to build. |
