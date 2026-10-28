# Home, dashboards, insights and reporting gaps

Pro's analytics surface is the Command Center home (`/ui/`), Dashboards v2 (`/ui/dashboard-v2`: layouts of
widgets, a widget catalog and a TV wall), the five Insights pages (`/ui/metrics/*-insights`) with My Work, and
Universal Reports (`/ui/reporting/*`: themes, blocks, templates, generated files, schedules). This fork has all
four already: `dojo/pro/command_center/` (scene, posture formula, ledger, drills, kiosk), `dojo/pro/dashboards/`
(layouts, 16 widget types, a 5-layout catalog, a layout kiosk), `dojo/pro/insights/` (five pages, My Work,
estimates settings) and `dojo/pro/reporting/` (tabular, detail, chart and stock blocks, themes, async
generation). The features below close the remaining gaps by reusing those apps' query layers: they add widget
and report block types on top of the existing handlers, join the two kiosks into one wall, and turn
"unavailable" numbers live where an honest OSS source exists. Every file, function, model, URL name and test
that a Build step introduces is new; everything named under "Current state" exists today. Migration file names
(`0003_command_center_catalog.py`, `0004_platform_health_catalog.py`) assume index order; when building out of
order, take the app's next free number.

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| [Estimates settings entry](#estimates-settings-entry) | P1 | S | none | no |
| [Insights charts in reports](#insights-charts-in-reports) | P1 | S | none | no |
| [TV wall: scene and layouts in one rotation](#tv-wall-scene-and-layouts-in-one-rotation) | P1 | M | none | no |
| [Widget settings dialog](#widget-settings-dialog) | P1 | M | none | no |
| [Widget report blocks](#widget-report-blocks) | P1 | L | Widget settings dialog | no |
| [Add to Report from a widget](#add-to-report-from-a-widget) | P2 | S | Widget report blocks | no |
| [Command Center widgets: Exec Brief and Ops Triage](#command-center-widgets-exec-brief-and-ops-triage) | P2 | L | none | no |
| [Report variables: finding and vulnerability ID](#report-variables-finding-and-vulnerability-id) | P2 | M | none | no |
| [More report block models](#more-report-block-models) | P2 | M | none | no |
| [Failed imports on Command Center sources](#failed-imports-on-command-center-sources) | P2 | S | Failed imports in Diagnostics (prioritization section; it owns the import-failure hook) | no |
| [Manual triage attribution](#manual-triage-attribution) | P2 | M | none | yes: accept the audit-trail definition of a manual closure |
| [Platform Health layout](#platform-health-layout) | P3 | M | Command Center widgets; Failed imports on Command Center sources | no |
| [Collaborative shared layouts](#collaborative-shared-layouts) | P3 | S | Widget settings dialog | no |
| [Scheduled reports and Schedule Exec Pack](#scheduled-reports-and-schedule-exec-pack) | P3 | L | Widget report blocks; Add to Report from a widget | yes: email delivery of scheduled files, or generation only |
| [Generated report retention](#generated-report-retention) | P3 | S | none | no |
| [Server-rendered PDF](#server-rendered-pdf) | P3 | M | none | yes: add WeasyPrint (Python package and system libraries) to the image |
| [Saved table views](#saved-table-views) | P3 | M | none | no |
| [Reporting editors as dialogs](#reporting-editors-as-dialogs) | P3 | M | Widget settings dialog | no |
| [Searchable object pickers](#searchable-object-pickers) | P3 | S | none | no |
| [Reporting REST API](#reporting-rest-api) | P3 | L | Report variables; Scheduled reports (for `report_schedules`) | no |
| [Drill breadcrumbs and risk-acceptance drills](#drill-breadcrumbs-and-risk-acceptance-drills) | P3 | S | Risk Acceptances list (platform-settings section) | yes: one `Pro:` include in the OSS findings list template |

## Estimates settings entry

**Pro reference.** Program Insights turns noise counts into "Hours Saved" and "Cumulative Cost Savings" with two
instance-wide estimates (analyst minutes and cost saved per suppressed finding, plus a currency symbol). The
settings are reachable from the settings area as well as from the page.

**Current state.** The page exists: `dojo/pro/insights/ui/views.py` `insights_estimates` (URL name
`pro_insights_estimates`, path `metrics/program-insights/estimates`), guarded by
`@user_is_configuration_authorized(ESTIMATES_PERMISSION)` (`pro_insights.change_insightssettings`), model
`InsightsSettings` (`dojo/pro/insights/models.py`). It is linked only from the "Edit Estimates" button on
`pro/insights/program.html`. `_settings()` in `dojo/pro/shell/navigation.py` has no entry for it.

**Build.**
1. In `_settings()` of `dojo/pro/shell/navigation.py`, add to the `configuration` children:
   `NavItem("configuration.insights_estimates", _("Program Insights Estimates"), "fa-sliders", ("pro_insights_estimates",), visible=lambda ctx: ctx.config("pro_insights.change_insightssettings"), keywords=("hours saved", "cost savings", "noise"), description=_("Analyst minutes and cost saved per suppressed finding, used by Program Insights."))`.
2. Add a test to `unittests/pro/test_shell_nav.py`.

**Done when.**
- A superuser sees "Program Insights Estimates" under Settings › Configuration and on All Settings; a user without
  `pro_insights.change_insightssettings` does not, and `GET /metrics/program-insights/estimates` returns 403 for them.
- `test_shell_nav` has `test_insights_estimates_entry_visible_to_configurers` and
  `test_insights_estimates_entry_hidden_from_readers`, both passing.
- The entry highlights when the estimates page is open; ruff, `manage.py check` and `makemigrations --check` clean.

**Watch for.** The nav item appears only once its URL name reverses (it does today); do not add a second route.

## Insights charts in reports

**Pro reference.** Pro's chart catalog for Chart blocks has three keys this fork lacks:
- `noise_reduction_by_category`, "Noise Reduction by Category": ingested findings split into Actionable Finding,
  Duplicate, False Positive and Reimport Automation (Pro draws a donut "Total: 1.36k").
- `noise_reduction_hours_saved`, "Noise Reduction / Hours Saved Over Time": the same categories per period as
  stacked bars (left axis "Findings") plus a yellow "Hours Saved" line (right axis "Hours Saved").
- `average_risk_over_time`, "Average Risk Over Time": mean risk score across open findings, per period.
Insights colours: Actionable `#6B7280`, Duplicate `#EC4899`, False Positive `#1E97A6`, Reimport `#06B6D4`,
Hours line `#EAB308`. Date range defaults to All Time and is measured on the finding's `date`.

**Current state.** `dojo/pro/reporting/charts.py` registers 14 keys in `CHARTS` via `_spec(...)`; its docstring
says noise charts are "not offered". Each builder takes a `ChartContext` (authorized findings narrowed by report
variables and date range) and returns a `ChartData(kind="bar"|"stacked"|"line", categories, series, unit,
x_label, note, unavailable)` drawn by `dojo/pro/reporting/svg.py` `layout()`. The data already exists in
`dojo/pro/insights/queries.py`: `_noise_findings`, `_noise_aggregates` (keys `act`, `dup`, `fp`, `ria`),
`noise_reduction_categories_over_time` (adds `s` hours from `InsightsSettings.load().hours_per_finding`),
`average_risk_over_time` (`Avg("pro_priority__risk_score")` over scored active findings, by finding `date`).

**Build.**
1. In `dojo/pro/insights/queries.py`, split the queryset-level helpers so they accept a plain findings queryset:
   `noise_annotated(findings)` (the `Exists(Test_Import_Finding_Action … IMPORT_CLOSED_FINDING)` annotation),
   and make `_noise_findings(scope)` call it. Keep `_noise_aggregates()` as is. Insights output must not change.
2. In `dojo/pro/reporting/charts.py` add three builders and register them with `_spec`:
   - `noise_reduction_by_category(ctx)`: one aggregate over `noise_annotated(ctx.findings())` → `ChartData(kind="bar",
     categories=[the 4 labels from insights constants NOISE_CATEGORIES], series=[Series("Findings", SINGLE, [...])])`
     with per-category colours via one series per category if `svg.layout` needs it; note
     "Findings by how they were handled: duplicates, false positives and findings closed by reimport are noise."
   - `noise_reduction_hours_saved(ctx)`: `_by_bucket`-style grouping (reuse `_bucket(ctx.date_range)`), stacked series
     Duplicate/False Positive/Reimport Automation plus a line series "Hours Saved" (`hours_per_finding × suppressed`).
     `svg.layout` draws one kind per chart: add a `secondary` list to `ChartData` (line series on a right axis) and
     teach `layout()` to scale it separately, or draw hours as a second chart row in the table output. Put
     "Estimated" in the label and the note: "Hours are estimated at N minutes per suppressed finding (Program
     Insights estimates)."
   - `average_risk_over_time(ctx)`: when `risk_available` is false return `_risk_unavailable(title)`; otherwise
     `Avg("pro_priority__risk_score")` of open scored findings per bucket, `unit="score"`, note "Mean current risk
     score (0-100) of open findings, by when they were found."
3. Update the module docstring of `charts.py` (drop "not offered").
4. Tests in `unittests/pro/test_reporting_generation.py` (or a new `test_reporting_charts.py`).

**Done when.**
- The three keys appear in the Chart block's chart select with Pro's labels; a block preview and an HTML report
  render each one; CSV/JSON/XLSX write their tables.
- Tests: `test_noise_chart_matches_program_insights` (same totals as `noise_totals` for the same user and range),
  `test_hours_saved_uses_estimates`, `test_average_risk_unavailable_without_scoring` (renders the unavailable
  reason, never 0), `test_noise_chart_scoped_to_user` (a user with one asset sees only that asset's findings),
  `test_chart_query_count_bounded` (`assertNumQueries` ≤ 3 per chart). All pass.
- Program Insights pages render unchanged (existing `test_insights_queries` passes).
- Light and dark previews match the Pro colours above; ruff/check/makemigrations clean.

**Watch for.** Hours and cost are estimates: label them as such everywhere. `_noise_findings` already has one
`Exists` subquery; do not add a per-finding loop.

## TV wall: scene and layouts in one rotation

**Pro reference.**
- One wall URL: `/ui/dashboard-v2/kiosk?rotate=30&refresh=300&theme=dark&scene=command-center[&layouts=11,12]`.
  Kiosk page: no sidebar or controls; a thin top bar with the current scene/layout title on the left
  ("Command Center" or the layout name) and "updated 06:42:41 AM" plus a live clock on the right; the scene or
  layout fills the width below. It cycles scene → layouts every `rotate` seconds with a dwell indicator, refreshes
  data every `refresh` seconds, says plainly when the connection is lost, pins for 90 seconds when a new Critical
  arrives, and reloads itself every 8 hours. It shows only what the signed-in (read-only) user may see.
- "Present on TV" dialog (opened from the Command Center header and the Dashboards toolbar `tv` icon):
  `Layouts` multiselect with a help icon (options: `Command Center` first, then the user's saved layouts);
  `Rotation`: No Rotation | Every 20 Seconds | Every 30 Seconds | Every 45 Seconds | Every 2 Minutes (default 30 s);
  `Data Refresh`: Every Minute | Every 5 Minutes | Every 15 Minutes (default 5 min); `Theme`: Dark (Wall) | Light;
  `Wall URL` read-only input; buttons `Copy Link` (secondary) and `Open TV View` (primary).

**Current state.** Two kiosks exist. `dojo/pro/command_center/ui/views.py` `kiosk` (URL `pro_kiosk`, path `kiosk`)
renders the scene only (`pro/command_center/kiosk.html`, `ROTATIONS`/`REFRESHES`/`THEMES` already match Pro).
`dojo/pro/dashboards/ui/views.py` `kiosk` (URL `pro_dashboard_kiosk`, path `dashboard-v2/kiosk`) renders layouts
only (`pro/dashboards/kiosk.html`, `KIOSK_ROTATE = (0, 15, 30, 60, 120, 300)`, `KIOSK_REFRESH = (0, 60, 300, 900,
3600)`, which do not match Pro). `pro/command_center/_tv_dialog.html` offers only a disabled "Command Center"
chip. The scene JSON comes from `pro_home_scene` (GET); layouts mount with
`window.DDDashboards.mount(gridEl, layoutPayload, {dataUrl, widgetTypes, staticTypes})`. A leftover
`.cc-tv { margin: auto; }` sits in `pro/command_center/_scene_css.html:150`; `.dd-dialog` now centres itself
(`components/tailwind.css:2021-2023`).

**Build.**
1. Make `pro_dashboard_kiosk` the wall. In `dashboards/ui/views.py` `kiosk`: accept `scene=command-center`
   (the only allowed scene value) and `layouts=<ids>` (max `KIOSK_MAX_LAYOUTS`, each through
   `services.get_visible_layout`); set `KIOSK_ROTATE = (0, 20, 30, 45, 120)` and `KIOSK_REFRESH = (60, 300, 900)`,
   defaults 30 and 300; with neither scene nor layouts, show the scene. Build the scene slide with
   `dojo.pro.command_center.services.build_scene(user, DEFAULT_WINDOW, today)` and the command_center
   `_page_context` config (move `_page_context` into `command_center/services.py` as `scene_page_context(...)`
   so both apps call it without importing a view module).
2. Template `pro/dashboards/kiosk.html`: one `<section data-slide>` per slide (scene first, then layouts in URL
   order), top bar per Pro, dwell bar (`role="progressbar"`), an `aria-live="polite"` status line ("Connection
   lost, showing data from 06:42"). Load `command_center.js` and `dashboards.js`; extend both with a
   `refresh()` entry point (scene: refetch `pro_home_scene`; layouts: reload every widget).
3. Behaviours in a new `dojo/static/dojo/js/pro/wall.js`: rotation timer (skips when one slide), refresh timer,
   connection-lost banner on fetch failure, `location.reload()` after 8 hours, and the "new Critical" pin: poll a new
   GET endpoint `dashboard-v2/kiosk/pulse` (`pro_dashboard_kiosk_pulse`) returning
   `{"latest_critical_id": int|null, "generated_at": iso}` from `get_authorized_findings(Permissions.Finding_View)`
   filtered to active Critical (one indexed query, cached 30 s per user); when the id grows, stop rotation on the
   scene for 90 s.
4. `pro_kiosk`: replace the view body with a 302 to `reverse("pro_dashboard_kiosk") + "?scene=command-center&" +`
   the whitelisted `rotate/refresh/theme` params, so old wall URLs keep working.
5. One dialog for both pages: move `_tv_dialog.html` to `pro/dashboards/_tv_dialog.html`, render the Layouts
   multiselect from `services.own_layouts(user)` plus `services.shared_layouts(user)` (Command Center first,
   pre-checked on Home; the current layout pre-checked on Dashboards), build the Wall URL from the reverse of
   `pro_dashboard_kiosk`. Wire the Dashboards toolbar `Present on TV` button to it. Delete the `.cc-tv { margin:
   auto; }` line.
6. Tests in `unittests/pro/test_dashboards_views.py` and `test_command_center_scene.py`.

**Done when.**
- `GET /dashboard-v2/kiosk?scene=command-center&layouts=<own id>` returns 200 with two slides; a layout id the user
  cannot view is dropped (not 403, not rendered); anonymous gets the login redirect; `GET /kiosk?rotate=45` returns
  302 to the wall with `rotate=45&scene=command-center`.
- Tests: `test_wall_renders_scene_and_layouts`, `test_wall_drops_invisible_layouts`, `test_wall_rejects_unknown_params`
  (bad rotate/refresh/theme fall back to defaults), `test_old_kiosk_redirects`, `test_pulse_scoped_to_user`,
  `test_wall_get_has_no_writes` (`CaptureQueriesContext`: no INSERT/UPDATE/DELETE), `test_pulse_query_bound`.
- The dialog on Home and on Dashboards lists Command Center plus the user's layouts; Copy Link copies the URL.
- Side by side with the Pro layout above in Dark (Wall) and Light; the scene in the wall is non-interactive
  (no hover cards, no doors), as today's `config.kiosk` mode already does.
- ruff/check/makemigrations clean.

**Watch for.** The wall runs for days: clear timers before re-arming them, and never let one failed widget stop
rotation. Do not put a token in the wall URL; the box signs in as a read-only user.

## Widget settings dialog

**Pro reference.**
- Edit mode: "Edit" makes the grid draggable/resizable and shows "Add Widget"; "Done" exits; switching layouts
  exits. Position and size changes save automatically. Each widget in edit mode has gear (configure), duplicate
  (copy) and trash (remove) icons. A duplicate keeps type, filters, size, title style and refresh interval and gets
  a " (Copy)" suffix (Section Break copies do not).
- The gear opens a settings dialog. Common fields: `Title` (clearing it on a Section Break leaves the bar blank),
  `Model` (Finding, Asset, Engagement, Test where the type allows it), `Filters` (the list-view filter UI),
  `Refresh interval` (Off, 30 seconds, 1, 5 or 15 minutes), then type-specific fields: Graph chart type and group
  by; Gauge warning/OK thresholds; Top-N metric; for Count and Graph on findings a `Measure` select (rows, unique
  CWEs, unique vulnerability IDs).
- "Add Widget" tabs: By Type, From Catalog (pre-configured widgets from shared templates), From Reports (Chart or
  Widget blocks from the Report Builder).
- Pro's widget data endpoints accept an unsaved config (`widget_data/`), so a freshly added widget shows data
  immediately.

**Current state.** `dashboards.js` edit mode adds widgets from the catalog palette (`Dashboard.prototype.addWidget`,
palette from `views._palette()`), but cannot edit a widget's config or title; a new widget shows "Not saved yet"
(`dashboards.js:860`) because `widget_data_view` reads only the stored config. Drag/resize is off below 768 px
(`dashboards.js:992`). Configs are validated only when data is computed (`widgets.widget_data` raises
`filtering.WidgetConfigError`); `services.clean_layout` checks size and `refresh_interval` (0–3600).

**Build.**
1. `dojo/pro/dashboards/widgets.py`: add `validate_config(widget_type, config)` that runs the handler's parsing
   (the `filtering.parse_*` calls each handler makes) without querying, raising `WidgetConfigError`. Call it from
   `services.clean_layout` for every widget so bad configs are refused at save time (400 with the message).
2. New `dojo/pro/dashboards/forms.py`: one schema per widget type, as data (`FIELDS = {"count": [...], ...}`):
   field key, label, input kind (text, select, number, bool, filters, list), choices from `constants.py`
   (`CHART_TYPES`, `TIME_BUCKETS`, `FINDING_GROUP_BY`, `COUNT_COLORS`, `MODEL_UNITS`, ...). Serve it in the page
   JSON (`widgetSchemas`). Add `measure` (`rows` default, `unique_cwes`, `unique_vulnerability_ids`) to `count`
   and `graph` on the finding model: `Count("cwe", distinct=True)`, and distinct `Vulnerability_Id.vulnerability_id`
   values over the same findings (`Vulnerability_Id.objects.filter(finding__in=qs)`, model in
   `dojo/finding/models.py`) in `count_data`/`aggregate_data`.
3. New POST endpoint `dashboard-v2/<layout_id>/widgets/preview` (`pro_dashboard_widget_preview`): body
   `{"type", "config"}`, requires `layout.can_manage(user)` (or collaborative edit, see that feature), CSRF,
   validates, returns `widget_data(...)` for the requesting user. No writes.
4. `dashboards.js`: gear/duplicate/trash icons in edit mode; the settings dialog (`dd-dialog`) renders the schema;
   Save updates the widget in memory and triggers the existing layout save; new and edited widgets load through
   the preview endpoint, so "Not saved yet" disappears. The Filters field reuses the same key/value set the
   handlers accept (`filtering.FINDING_STATUS_Q`, `FINDING_PAST_DAYS`, `FINDING_BOOLEANS`, ...).
5. "Add Widget" dialog tabs By Type (all `WIDGET_TYPES` with their default config), From Catalog (today's palette),
   From Reports (Chart and Widget report blocks the user can view, once Widget report blocks exist: a Chart block
   becomes a `graph` widget only when its chart maps to one; otherwise list only Widget blocks).
6. Tests in `unittests/pro/test_dashboards_layouts.py` and `test_dashboards_widgets.py`.

**Done when.**
- In edit mode every widget has gear, duplicate and trash; the gear dialog edits title, filters, refresh interval
  and type fields; Save persists; duplicate adds " (Copy)" except for Section Break.
- Tests: `test_save_rejects_invalid_widget_config`, `test_preview_returns_data_for_unsaved_config`,
  `test_preview_denied_for_non_owner` (403), `test_preview_requires_post_and_csrf`,
  `test_preview_scoped_to_requesting_user`, `test_measure_unique_cwes`, `test_measure_unique_vulnerability_ids`,
  `test_preview_has_no_writes`. All pass.
- No widget ever shows "Not saved yet"; the existing widget tests still pass.
- Dialog matches the Pro field order and labels in light and dark; ruff/check/makemigrations clean.

**Watch for.** The config JSON is user input: every key goes through `filtering.parse_*`; never pass a raw key
into `.filter(**...)`. Keep `MAX_CONFIG_BYTES`.

## Widget report blocks

**Pro reference.**
- Block Type select: Tabular, Detail, Chart, Stock, Widget. The block list shows a "Widget" badge in BLOCK TYPE.
- "Widget Configuration": a widget select, then a `Configure Widget` button that opens the same settings dialog as
  the dashboard gear icon (filters live in that dialog, not in the block's Filter Entries table), then
  `Variable Filters` below the button (`{{organization.id}}`/`{{asset.id}}`/... tokens narrow the widget to the
  report's scope object). Buttons Submit and Preview.
- Report widgets (exact list and order): Count, MTTR / MTTD, Gauge, Graph, Finding Velocity, Vulnerability
  Aging, Priority Histogram, Portfolio Treemap, Rate by Category, Top-N Leaderboard, Scan Coverage. Excluded
  (person-relative or unsupported): My Work, SLA Burndown, Recent Activity, License Usage, KPI / Trend, Table,
  Markdown, Sankey, Sunburst, Risk Matrix, Activity Heatmap.
- Widget catalogue contract (`widget_options`): `{widgets: [{widget_type, label, description, category:
  "charts"|"numbers"|"lists", render_kind: "chart"|"number"|"table", config_example}]}`.
- Behaviour per type: aging = stacked bars `<30 days` / `30-90 days` / `90-180 days` / `180+ days` split by severity;
  count = one filtered count (model, filters, icon, color); gauge = pass/universe ratio (pass_filters,
  thresholds, invert); graph = bar/line/area/pie/doughnut over model + group_by (aggregation, time_bucket, stacked);
  priority_histogram (bin_count); rate_chart = per-category numerator/denominator (e.g. FP rate by tool);
  scan_coverage = assets scanned within 30/90/180/365 days; top_n = aggregate or records mode; treemap =
  organization → asset, sized by finding count, tinted by severity; velocity = created vs closed per bucket;
  mttr_mttd.

**Current state.** `dojo/pro/reporting/constants.py` `BlockType` has TABULAR, DETAIL, CHART, STOCK only;
`blocks.RENDERERS` maps those four; `ui/forms.py` `ReportBlockForm` cleans per type. The data exists in
`dojo/pro/dashboards/widgets.py` `HANDLERS` (count, graph, top_n, priority_histogram, aging, gauge, velocity,
mttr_mttd, rate_chart, scan_coverage, ...), each `handler(config, QueryContext(user))` with `QueryContext` in
`dojo/pro/dashboards/queries.py`. There is no treemap widget. Insights already has a squarified treemap layout
in JS (`insights.js` `treemapLayout`, `drawTreemapDom`). Reports draw charts server-side with `svg.layout`.

**Build.**
1. `reporting/constants.py`: add `BlockType.WIDGET = "widget", _("Widget")` with `BLOCK_TYPE_TAG`
   (`dd-tag--info`) and `BLOCK_TYPE_ICON` (`fa-solid fa-puzzle-piece`); add `REPORT_WIDGET_TYPES` (the 11 Pro types,
   in Pro's order) with `render_kind` per type. Data migration not needed (choices only), but run
   `makemigrations pro_reporting` for the choices change.
2. Dashboards treemap: add `"treemap": (_("Portfolio Treemap"), "fas fa-table-cells-large")` to
   `WIDGET_TYPES`, a `treemap_data(config, ctx)` handler (one `values(org id, org name, product id, product name,
   severity).annotate(Count)` over `ctx.filtered("finding", filters)`, capped at `MAX_LIMIT` assets) returning
   `{"rows": [{"id", "label", "children": [{"id", "label", "value", "severity"}]}], "total"}`, a `DEFAULT_SIZES`
   entry, and the dashboards JS renderer (move `treemapLayout` from `insights.js` into `core.js` as
   `DDPro.treemapLayout` and use it from both).
3. Scoped data: add `ScopedQueryContext(QueryContext)` in `dojo/pro/dashboards/queries.py` taking extra
   per-model `Q`s; `base(model)` applies them. Reporting builds the `Q`s from `block.variables` and the report
   `Scope` using `registry.MODELS[...].variable_paths` (a missing scope value yields `.none()`, as tabular blocks do).
4. `reporting/blocks.py` `render_widget(block, ctx)`: validate with `dashboards.widgets.validate_config` (from the
   Widget settings dialog feature), call `HANDLERS[type](config, ScopedQueryContext(...))`, then convert:
   number kinds → `RenderedBlock(kind="number", value, unit)`; chart kinds → `charts.ChartData` (graph, velocity,
   aging, priority_histogram, mttr_mttd, rate_chart, scan_coverage) drawn by `svg.layout`; top_n → table rows;
   treemap → new `svg.treemap(rows)` (squarified, same algorithm as `DDPro.treemapLayout`, severity colours from
   `charts.SEVERITY_COLORS`). `WidgetUnavailable` renders its reason as the block's unavailable state.
   Register in `RENDERERS`; add `output/_widget.html`.
5. `ui/forms.py` `ReportBlockForm`: Widget section with the widget select (`REPORT_WIDGET_TYPES`), a hidden
   `widget_config` JSON field filled by the dashboards settings dialog (load `dashboards.js` dialog module on
   `block_form.html`), Variable Filters checkboxes. Store `config = {"widget_type": ..., "config": {...}}`.
6. Writers: number and table widgets write a table like chart blocks do (`ChartData.table()`); keep the existing
   behaviour that tabular output skips blocks with no table.
7. Tests in a new `unittests/pro/test_reporting_widgets.py`.

**Done when.**
- "+ New Report Block" offers Widget; each of the 11 types previews and renders in an HTML report; the block list
  shows the Widget badge.
- Tests: `test_each_report_widget_renders` (all 11), `test_widget_block_scoped_to_report_asset`,
  `test_widget_block_scoped_to_requesting_user` (a one-asset user sees only that asset),
  `test_widget_block_missing_variable_renders_empty`, `test_widget_unavailable_reason_rendered` (e.g. grading off,
  never 0), `test_widget_config_rejected_when_invalid`, `test_treemap_widget_data`,
  `test_widget_block_query_bound`. Existing reporting and dashboards tests pass.
- Treemap widget appears in the dashboards Add Widget dialog and renders in light and dark.
- ruff/check/makemigrations clean.

**Watch for.** Dashboard handlers return drill URLs; strip them from report output (reports are archived files).
Excluded types must not be selectable even through a crafted POST.

## Add to Report from a widget

**Pro reference.** A widget's export icon menu has "Add to Report" (Pro replaces nothing: it sits next to the
other exports). The dialog asks for a block `Name` and optionally a report `Template` to append it to. The block
copies the widget's current type and filters; the copy is not linked (later edits on either side do not affect
the other). The option appears only on widgets a report can draw (the 11 report widget types) and only when the
user can add report blocks.

**Current state.** `dashboards.js` replaces Pro's button with "Download CSV" (`dashboards.js:794`, `exportCsv`).
Reporting has `services.append_block(template, block)` and the `pro_reporting.add_reportblock` permission
(checked through `_perm(user, "add", "reportblock")` in `reporting/ui/views.py`).

**Build.**
1. New POST view in `dojo/pro/reporting/ui/views.py` `block_from_widget` at `reporting/blocks/from-widget`
   (`pro_reporting_block_from_widget`): body `{layout_id, widget_id, name, template_id|null}`; requires
   `pro_reporting.add_reportblock` (and `change_reporttemplate` when a template is given); reads the widget
   from a layout the user can view (`dashboards.services.get_visible_layout`), refuses types outside
   `REPORT_WIDGET_TYPES`, creates a `ReportBlock(block_type=WIDGET, config={"widget_type", "config"})`, appends it
   with `services.append_block`, returns `{ok, block_url}`.
2. `dashboards.js`: an export menu with "Download CSV" and "Add to Report" (the latter only when the page JSON
   says `canAddReportBlocks` and the type is reportable); the dialog lists templates the user can change.
3. Tests in `unittests/pro/test_reporting_views.py`.

**Done when.**
- Tests: `test_add_to_report_creates_unlinked_copy` (editing the widget afterwards leaves the block unchanged),
  `test_add_to_report_appends_to_template`, `test_add_to_report_denied_without_permission` (403),
  `test_add_to_report_rejects_unreportable_type`, `test_add_to_report_requires_visible_layout` (404),
  `test_add_to_report_requires_post_and_csrf`.
- The menu item is absent for non-reportable widgets and for users without the permission; light/dark match.

**Watch for.** Copy the stored config, not the client-sent one: the client sends only ids and the name.

## Command Center widgets: Exec Brief and Ops Triage

**Pro reference.** The Manage Layouts dialog's SHARED TEMPLATES has a **Command Center** group:
- `Exec Brief` (board-facing): posture_hero (score with its why panel), big_kpi(`past_sla_critical_high`),
  risk_acceptance_debt, pipeline_funnel(history, week, 90 d: "From Ingest to Action"), fix_durability,
  team_scorecard (fairness-normalized), mttr_mttd(survival).
- `Ops Triage` (queue-first): my_work, sla_burndown, pipeline_funnel(window 7 d, receipts), recent_activity, aging,
  threat_pulse, top_fixes.
Data contracts (Pro POSTs; ours are the same JSON from GET widget data):
- `big_kpi` → `{metric:"past_sla_critical_high", value:827, window_days:30, delta:null, baseline_period:null,
  delta_unavailable_reason:"No snapshot old enough for this window yet."}`.
- `posture_hero` → the posture score payload: `{score:378, band:"at_risk", delta_30d, availability,
  breakdown:{scale:{min:0,max:1000,bands:[strong ≥800 success, needs_attention ≥600 warning, at_risk danger]},
  components:[{key,label,weight,value,contribution,max_contribution,basis,sentence}]}, levers:[{key,count,delta,
  projected_score}], trend:{periods:[...], scores:[...], markers:[{period, kind:"scanner_onboarded", label:"First
  import from Snyk Scan"}]}}`; clicking opens the "Score Breakdown" drawer (as on Home).
- `pipeline_funnel` (window mode) → `{window:{start,end,days}, stages:[{key:"ingested",value:54,availability,
  null_submitted_rows},{key:"unique",...},{key:"after_triage",...},{key:"prioritized",...},{key:"actionable",...}],
  matched:{closed,reactivated,untouched,deleted}, rules:{closed,duplicate,status_change,availability,
  retention_days}, manual_triage, gap_basis}`. UI: Ingested 54 → "5 matched existing findings" → Unique After Dedupe
  50 → "0 removed by rules, 14 by manual triage (rule ledger keeps 180 days)" → After Rules and Triage 36 →
  Prioritized 2 → Actionable Now 2, plus `Export Receipts`. Each stage links to its findings list.
- `pipeline_funnel` (history mode, "From Ingest to Action") → `{periods:[week starts], series:{submitted,
  unique_created, rules_actions, prioritized_open, actionable_open}, availability:[], markers:[...],
  granularity:"week"}`: multi-line chart.
- `risk_acceptance_debt` → `{horizon_days:30, expiring_soon, overdue_unhandled, never_expires, total_active,
  rows:[]}`; chips `0 Expiring Soon / 0 Overdue Unhandled / 0 Never Expire / 1 active`; empty "Nothing expiring
  within the horizon."
- `fix_durability` → `{cohorts:[{days:30|60|90, closed, reopened, rate|null}], by_group:[], group_by:"product_type",
  truncated}`; empty "no closures old enough to judge yet".
- `team_scorecard` → `{period, rows:[{id, name, products, assessed, burden_density, sla_breached, kev_open,
  mttr_days|null, coverage_pct}], availability}`; columns `ORGANIZATION | ASSETS | BURDEN / ASSESSED ASSET |
  PAST SLA | KEV | MTTR (DAYS) | COVERAGE %`, footnote "as of <date>".
- `mttr_mttd` survival mode → `{marks:[1,2,3,5,7,10,14,21,30,45,60,90], surviving:[0.1667,...], median_days:0.3,
  resolved_total:6, window_days:90}`: "MEDIAN 0.3 DAYS", "6 findings resolved in 90d", step line y 0–100 %, x 1d…90d.
- `threat_pulse` → `{window_days:7, rows:[], total_events}`; empty "No threat landscape changes in the window."
- `top_fixes` → `{rows:[], open_risk_total, availability}`; empty "No correlation clusters yet. Root causes appear
  as the correlation engine links findings."

**Current state.** `dojo/pro/dashboards/catalog.py` `TEMPLATES` has 5 layouts (Default Dashboard, Priority, Mitigation,
Tool, My Work); `ui/views.py` `CATEGORY_ORDER` already starts with "Command Center". The honest sources exist:
`dojo/pro/command_center/services.py` (`build_scene`, `authorized_scope`, `ledger_by_date`, `_SceneBuilder` flow and
gaps), `formula.py` (`compute`, `levers`, `band_for`, `burden_density`, `merge_inputs`), `queries.py`
(`live_inputs_by_product`, `window_counts`, `matched_existing`, `risk_acceptance_counts`), `models.PostureLedgerDay`
(per-asset daily inputs incl. `prioritized_open`, `actionable_open`, `past_sla_critical_high`), the rules provider
(`command_center/automation.py` `rule_actions`), root causes (`dojo/pro/explorer/rootcauses.py` `root_causes`), KEV
dates (`Finding.kev_date`), and the existing `mttr_mttd`, `sla_burndown`, `my_work`, `recent_activity`, `aging`
handlers.

**Build.**
1. New module `dojo/pro/dashboards/command_widgets.py` with one handler per type, registered in
   `widgets.HANDLERS` and `constants.WIDGET_TYPES` (labels: Posture Score, Big KPI, Pipeline Funnel, Risk Acceptance
   Debt, Fix Durability, Team Scorecard, Threat Pulse, Top Fixes) and `DEFAULT_SIZES`:
   - `posture_hero`: scope products via `command_center.services.authorized_scope(user)`, then the same
     computation the scene's score uses (`formula.compute` on merged live inputs), `formula.levers`, and a trend
     from `ledger_by_date` (config `trend_days` 90 default, ≤365); markers = first `Test_Import` per scan type in
     the trend window ("First import from <scan type>").
   - `big_kpi`: config `metric` ∈ the strip/outcome keys the scene computes (`past_sla_critical_high`,
     `actionable_open`, `kev_open`, `sla_breached_total`, `vulnerable_assets`, `scanned_30d`), `window_days`;
     value live, delta from the ledger row `window_days` ago; no row → `delta: null` with Pro's reason.
   - `pipeline_funnel`: `mode` `window` (reuse the scene flow: stages, `matched_existing`, `rules_removed`,
     `manual_triage` exactly as `_SceneBuilder` builds them, including unavailable states) or `history` (weekly:
     `submitted` = findings created that week, `unique_created` = non-duplicate ones, `rules_actions` from
     `automation.rule_actions` per week or unavailable, `prioritized_open`/`actionable_open` from ledger rows on each
     week's last day, `null` where no row). The receipts link reuses `pro_home_drill` kind `receipts`.
   - `risk_acceptance_debt`: active risk acceptances on authorized engagements (`QueryContext.risk_acceptances`
     pattern): expiring within `horizon_days`, past expiration with `expiration_date_handled` null, no expiration
     date; rows (name, asset, owner, expiration, findings count) linking to `view_risk_acceptance`.
   - `fix_durability`: cohorts of closures 30/60/90 days old, reopened = later reactivation. Source: the finding
     audit trail (`FindingEvent` rows where `is_mitigated` turns true, then `active` turns true again) when
     `settings.ENABLE_AUDITLOG` is on; otherwise `WidgetUnavailable("Fix durability needs the audit log …")`.
     `by_group` per organization, `truncated` when capped.
   - `team_scorecard`: per authorized organization, sum `live_inputs_by_product` over its assets; `burden_density`
     via `formula.burden_density`, `coverage_pct = scanned_90d / products_total`, `mttr_days` from
     `mttr_seconds_sum_window / mitigated_in_window` (null when 0 resolved).
   - `threat_pulse`: open authorized findings whose `kev_date` falls in the window, grouped by vulnerability id
     (`{vulnerability_id, kind:"kev_added", date, findings, assets}`); EPSS movement is reported as unavailable
     ("EPSS history is not recorded") rather than omitted silently.
   - `top_fixes`: `rootcauses.root_causes(user)` ordered by explained risk, top `limit` (5), with
     `open_risk_total` = sum of member priorities (unavailable when no finding is scored).
   - `mttr_mttd`: add `mode: "survival"` to the existing handler (Kaplan-Meier style share still open at each mark
     among findings resolved in `window_days`, median from the same data).
2. `catalog.py`: add `Exec Brief` and `Ops Triage` to `TEMPLATES` with category "Command Center", Pro's widget
   order and icons; ship them with a data migration `0003_command_center_catalog.py` calling
   `catalog.sync_catalog` (as `0002_seed_catalog.py` does).
3. `dashboards.js`: renderers for each new type (hero ring and drawer reuse `command_center.js` pieces; funnel as
   horizontal stage bars with gap captions; scorecard as a `dd-table`).
4. Tests in a new `unittests/pro/test_dashboards_command_widgets.py`.

**Done when.**
- Manage Layouts shows the Command Center group with Exec Brief and Ops Triage; "Use Layout" clones them; every
  widget renders on the demo data set and in the wall.
- Tests: one behaviour test per handler (`test_posture_hero_matches_scene_score`, `test_big_kpi_delta_from_ledger`,
  `test_big_kpi_no_baseline_reason`, `test_pipeline_funnel_matches_scene_flow`, `test_funnel_history_weekly`,
  `test_risk_acceptance_debt_buckets`, `test_fix_durability_unavailable_without_auditlog`,
  `test_fix_durability_counts_reopened`, `test_team_scorecard_per_org`, `test_threat_pulse_kev_window`,
  `test_top_fixes_from_root_causes`, `test_mttr_survival_curve`), plus `test_command_widgets_scoped_to_user`,
  `test_command_widgets_get_has_no_writes` and `test_command_widgets_query_bound` (each handler ≤ 15 queries).
- Every number equals the corresponding number on Home for the same user and window; unavailable states carry a
  reason and render "—".
- Light and dark match the Pro copy above; ruff/check/makemigrations clean.

**Watch for.** Reuse the scene's computations; a second implementation of the funnel or score will drift from
Home. Ledger-backed deltas must say "no baseline yet" (or Pro's reason) when the row is missing, never 0.

## Report variables: finding and vulnerability ID

**Pro reference.**
- Variables a block may use: Finding `{{finding.id}}`, `{{finding.title}}`, `{{finding.severity}}`; Asset
  `{{asset.id}}`, `{{asset.name}}`; Vulnerability ID `{{vulnerability_id}}` (text such as a CVE ID).
- `Variable Filters` on Tabular, Detail, Graph/Chart and Widget blocks. For a Finding block the options read
  "Finding is the report's finding", "Asset is the report's asset", "Vulnerability ID is the report's
  vulnerability ID". Only blocks with a ticked variable filter are narrowed.
- Generate dialog: when the template uses variables it first asks what the report covers (a finding, an asset or
  a vulnerability ID), limited to the variables the template uses. A finding also supplies its asset and its
  primary vulnerability ID. A missing, unknown or inaccessible value is refused with a message naming it.
- Preview shows tokens as written and a placeholder for blocks that filter on a variable.

**Current state.** `dojo/pro/reporting/constants.py` `Variable` = organization, asset, engagement, test;
`PLACEHOLDER_ATTRIBUTES` per variable; `services.py` `Scope` (organization/asset/engagement/test objects),
`SPECIFICITY`, `VIEW_PERMISSION`, `SCOPE_MODEL_KEY`, `build_scope`, `scope_queryset`, `resolve_scope`;
`GeneratedReport.scope_type/scope_id/scope_label`; variable paths in `registry` `ModelSpec.variable_paths` and
`charts.FINDING_VARIABLES`/`TEST_VARIABLES`; `GenerateReportForm` in `ui/forms.py`.

**Build.**
1. `constants.py`: add `Variable.FINDING = "finding", _("Finding")` and `Variable.VULNERABILITY_ID =
   "vulnerability_id", _("Vulnerability ID")`; `PLACEHOLDER_ATTRIBUTES[FINDING] = ("id", "title", "severity")`.
   `blocks.PLACEHOLDER` matches `{{a.b}}`; extend it to also match the bare `{{vulnerability_id}}`.
2. `services.py`: `Scope` gains `finding` and `vulnerability_id: str`; `build_scope(FINDING, finding)` fills
   test/engagement/asset/organization from the finding and `vulnerability_id` from its first `Vulnerability_Id` row
   (by id). `SPECIFICITY` becomes (finding, test, engagement, asset, organization, vulnerability_id).
   `VIEW_PERMISSION[FINDING] = Permissions.Finding_View`. A vulnerability ID is validated (≤ 50 chars,
   `^[A-Za-z0-9._:-]+$`) and must match at least one finding in `get_authorized_findings(Permissions.Finding_View,
   user=user)`; otherwise the form error is "Vulnerability ID <x> is unknown or not accessible."
3. Model: add `GeneratedReport.scope_value = CharField(max_length=100, blank=True, default="")` (the vulnerability
   ID; ids stay in `scope_id`) with a `pro_reporting` migration.
4. Variable paths: finding model `FINDING: "id"`, `VULNERABILITY_ID`: `id__in` the ids from
   `dojo.vulnerability.queries.finding_ids_with_vulnerability_ids([value], lookup="exact")`; test/engagement/asset/
   organization models get `FINDING` paths to the finding's parents. Implement vulnerability narrowing as a
   callable path (a `Q` factory) in `ModelSpec.variable_paths` and in `charts.ChartContext._narrow`.
5. `GenerateReportForm` and `_generate_form.html`: a "What does this report cover?" radio limited to the template's
   variables (`services.template_variables`), then the matching picker (finding search, asset select, vulnerability
   ID text input). Preview keeps tokens literal and shows "Filtered by the report's <variable>" placeholders.
6. Tests in `unittests/pro/test_reporting_generation.py` and `test_reporting_views.py`.

**Done when.**
- A template with a Finding block filtered by "Finding is the report's finding" generates for one finding; one
  filtered by vulnerability ID lists every authorized finding with that ID and no other.
- Tests: `test_finding_scope_fills_parents`, `test_vulnerability_scope_lists_matching_findings_only`,
  `test_vulnerability_scope_rejects_inaccessible_id` (an ID present only on another user's asset is refused),
  `test_finding_scope_requires_finding_view` (403/form error), `test_placeholders_for_finding_and_vulnerability`,
  `test_generate_asks_only_used_variables`, `test_generate_get_has_no_writes`.
- The Generated list shows the scope label (finding title or the vulnerability ID).
- ruff/check/makemigrations clean (one new migration).

**Watch for.** Never accept a vulnerability ID that matches nothing the user can see: the refusal must not reveal
whether it exists elsewhere (same message for both cases).

## More report block models

**Pro reference.** Tabular and Detail models: Organization, Asset, Engagement, Test, Finding, Test type, Risk
acceptance, and Location (only when Locations are enabled). A Location block has a switch for what a row
represents: Location (all types), URL, Dependency, or Location per Asset (one row per location-and-asset pairing
with the link status, Active or Mitigated). Changing the model clears the block's filters. API model keys:
`organization`, `asset`, `engagement`, `test`, `finding`, `test_type`, `risk_acceptance`, `location`, `url`,
`dependency`, `location_asset`.

**Current state.** `dojo/pro/reporting/registry.py` defines `ModelSpec`s ORGANIZATION, ASSET, ENGAGEMENT, TEST,
FINDING (`MODELS`, `MODEL_CHOICES`), `base_queryset(model_key, user)` and `options_payload()`. OSS sources:
`Test_Type` (`dojo/test/models.py`), `Risk_Acceptance` (`dojo/risk_acceptance/models.py`,
`get_authorized_risk_acceptances` in `dojo/risk_acceptance/queries.py`), `Location`/`URL`/
`LocationProductReference` (`dojo/location/models.py`, `dojo/url/models.py`, `get_authorized_locations` and
`get_authorized_location_product_reference` in `dojo/location/queries.py`), flag `settings.V3_FEATURE_LOCATIONS`.
OSS has no Dependency location type.

**Build.**
1. `registry.py`: add `TEST_TYPE` (name, active, static tool, dynamic tool, authorized test count, authorized
   active finding count via `_child_count`), `RISK_ACCEPTANCE` (name, recommendation, decision, decision details
   (detail only), accepted by, owner, expiration date, expiration handled, reactivate expired, accepted findings
   count, engagement, asset, organization, created), `LOCATION` (type, value/URL, tags, active/mitigated finding
   counts), `URL` (protocol, host, port, path, query, fragment) and `LOCATION_ASSET` (location, asset, status,
   created). Each spec carries `variable_paths` for asset/organization (and finding where meaningful).
2. `base_queryset`: test types = `Test_Type.objects.all()` with counts restricted to authorized tests; risk
   acceptances = `get_authorized_risk_acceptances(Permissions.Risk_Acceptance)` for the user; locations through
   the location query helpers; hide the location models from `MODEL_CHOICES` when `V3_FEATURE_LOCATIONS` is off.
3. Block form: a "Location" model plus a `location_kind` switch (Location, URL, Location per Asset); show
   "Dependency" disabled with the title "This edition has no dependency locations." Changing the model clears
   filters (JS) and the server ignores filters whose field does not belong to the model (already the case).
4. Tests in `unittests/pro/test_reporting_generation.py`.

**Done when.**
- Each new model renders in tabular and detail blocks with Pro's labels; the Location models disappear when the
  flag is off.
- Tests: `test_test_type_counts_are_scoped`, `test_risk_acceptance_block_scoped` (a one-asset user sees only that
  asset's acceptances), `test_location_per_asset_status`, `test_location_models_hidden_when_flag_off`,
  `test_new_models_query_bound` (no N+1: `assertNumQueries` constant for 1 and 20 rows).
- ruff/check/makemigrations clean.

**Watch for.** Test types are global rows: only the counts are scoped, and a test type with no authorized tests
still lists (its counts are 0, which is true for that user).

## Failed imports on Command Center sources

**Pro reference.** Each TOP SOURCES row has a state: `ok` (solid green dot, "reporting"), `silent` (hollow dashed
circle, "silent for N days"), `warn` (solid amber dot, "failed imports in the window"), and a source whose last run
failed fades in the down colour. The hover card rows are `State`, `Last Import`, `Imports in Window`,
`Failed Imports` (e.g. "0"), `Share of Volume`. Source JSON: `{key, label, kind:"import", volume, share, records,
errors:int, last_seen, state:"ok"|"silent"|"warn", detail, availability, delta, delta_pct, drill}`. The ribbon class
follows the state (`--ok`, `--silent`, `--warn`).

**Current state.** `dojo/pro/command_center/services.py` (around lines 331 and 346) sets `"errors": None` with
`errors_reason` "DefectDojo does not record failed imports per scan type", so `warn` never appears.
`DiagnosticEvent` (`dojo/pro/diagnostics/models.py`) records successful imports only
(`diagnostics/tasks.py` `record_import_event`, fired by the post-import hook). Not built yet: the import-failure
hook and its Diagnostics handler, owned by "Failed imports in Diagnostics" in `prioritization.md`, will record
failed imports as `DiagnosticEvent(source=Source.IMPORT, status=Status.FAILED, provider=<scan type>,
product=<asset or None>)`.

**Build.**
1. After the import-failure hook exists, add `failed_imports(product_ids, start, end, *, include_unscoped)` to
   `dojo/pro/command_center/queries.py`: one grouped query on `DiagnosticEvent` (`source=IMPORT`, failure
   statuses, `created_at` in the window) → `{scan_type: {"errors": n, "last_failed": dt}}`; events with a product
   count when the product is authorized; events without a product count only for superusers (the diagnostics
   visibility rule).
2. In the source rows: `errors = n` (0 is now a real 0), `state = "warn"` when `errors > 0`, `state = "down"` when
   the most recent attempt for that scan type is a failure (later than `last_seen`), `detail` "N failed imports in
   the window" / "last import failed". Remove `errors_reason`. Add `down` styling to `command_center.js` and the
   numbers table.
3. If the hook stores the scan type somewhere other than `provider`, read it from there; do not guess from text.
4. Tests in `unittests/pro/test_command_center_scene.py`.

**Done when.**
- Tests: `test_source_warn_on_failed_import`, `test_source_down_when_last_attempt_failed`,
  `test_failed_imports_scoped_to_user` (a failure on another user's asset is not counted),
  `test_unscoped_failures_superuser_only`, `test_scene_query_bound` still ≤ the current bound
  (`test_command_center_scene.py:289`, 16).
- The hover card shows a number for Failed Imports; the amber dot and ribbon appear on the demo data after a
  failed import; light and dark match.

**Watch for.** Count attempts, not findings. Keep the 60 s scene cache key unchanged in shape.

## Manual triage attribution

**Pro reference.** Below the rings the scene says "↳ 0 removed by rules, the rest unattributed [receipts]"; the
dedupe funnel says "0 removed by rules, 14 by manual triage (rule ledger keeps 180 days)". JSON:
`flow.gaps.manual_triage` is an M envelope with an integer value and `basis:"computed"` (Pro returns
`availability:"unavailable"`, `basis:"sources_disagree"` when its sources disagree, and `"as_of"` on past days).
The AUTOMATION strip card shows "N% auto-handled" with hover rows Rules closed / Rules marked duplicate / Rules
notified / Total by Rules / `Manual Closures`; `automation_health = rule_actions / (rule_actions +
manual_closures)`, 0.5 when idle.

**Current state.** `services.py` (`_SceneBuilder` flow, around line 395) returns `manual_triage` unavailable:
"DefectDojo does not record who closed a finding during triage…". That is no longer true: the finding audit
trail (`FindingEvent`, pghistory) carries `pgh_context.metadata.user`, `url` and `source` for every change
(`dojo/middleware.py` `PgHistoryMiddleware`; sources set in code: `import_api`, `import_vue`, `reimport_api`,
`reimport_vue`, `import`, `reimport`, `bulk_edit`, `pro_rules`, `dupe_delete_task`, `fix_loop_duplicates`,
`dedupe_command`, `jira_reconciliation`, `sonarqube_sync`). `dojo/pro/rules/automation.py` already reads it, and
`dojo/pro/governance/audit.py` filters on `pgh_context__metadata__user`. `manual_closures_window` today counts
every mitigation in the window (`queries.py` around line 172), rule closures included.

**Build.** (Owner decision first: a manual closure is a finding's first transition to closed (mitigated, false
positive, out of scope, risk accepted) whose `FindingEvent` context has a `user` and a `source` that is empty or
`bulk_edit`; every other source is system work. Unavailable when `settings.ENABLE_AUDITLOG` is off.)
1. `dojo/pro/command_center/queries.py`: `manual_closures(product_ids, start, end)`: for findings of those products
   closed in the window, annotate with a `Subquery` of the earliest closed-state `FindingEvent` (ordered by
   `pgh_created_at`) and its context `source` and `user`; count the person-attributed ones. One query.
2. `_SceneBuilder`: `manual_triage = metric(n, basis="computed")` for the window's unique set when the audit log is
   on; keep `"as_of"` unavailable on replayed days. The receipts line becomes "N removed by rules, M by manual
   triage, the rest unattributed".
3. Formula input `manual_closures_window` takes the attributed count; bump `formula.FORMULA_VERSION` to 2 with a
   `SUMMARY` line and a `formula_document()` note; ledger rows keep `formula_version`, and deltas across versions
   read "no baseline yet".
4. Tests in `unittests/pro/test_command_center_formula.py` and `test_command_center_scene.py`.

**Done when.**
- Tests: `test_manual_triage_counts_user_closures`, `test_manual_triage_excludes_rule_and_import_closures`,
  `test_manual_triage_unavailable_without_auditlog`, `test_manual_triage_scoped_to_user`,
  `test_automation_health_uses_attributed_manual_closures`, `test_formula_version_bumped`, and the scene query bound
  test still passes.
- The AUTOMATION hover's Manual Closures equals the receipts' manual triage count for the same window.
- ruff/check/makemigrations clean.

**Watch for.** Reimport closes findings without a user in some paths and with the importer's user in others:
classify by `source`, not by the presence of a user alone.

## Platform Health layout

**Pro reference.** Command Center catalog layout `Platform Health`: "Pipeline funnel at full width, sensors rail,
automation throughput, coverage freshness, and license headroom". Widgets: section_break, pipeline_funnel,
ingest_health, automation_rate, coverage_freshness, usage, shadow_ai, ai_footprint. Coverage Freshness buckets
assets by days since last scan; "Never scanned" is a separate state, never shown as green or zero; an optional
matrix breaks freshness down by scan type. Automation Rate is the share of work handled by rules (the scene's
Automation card over time). Exact JSON for these four was not captured; use the shapes below.

**Current state.** Sources exist: `command_center/queries.py` `source_rows`, `scan_evidence`, `SILENT_AFTER_DAYS`;
`command_center/automation.py` `rule_actions`/`available`; governance usage (`dojo/pro/governance/models.py`
`UsageRecord`, `services.authorized_usage_records`, `usage_summary`). No AI usage data exists.

**Build.**
1. Handlers in `dojo/pro/dashboards/command_widgets.py` (labels Ingest Health, Automation Rate, Coverage Freshness,
   Usage):
   - `ingest_health` → `{window_days, rows:[{scan_type, imports, failed, last_seen, state:"ok"|"silent"|"warn"|"down",
     detail}]}` from `source_rows`/`scan_evidence` plus `failed_imports` (Failed imports feature).
   - `automation_rate` → `{periods:[week starts], rules:[int|null], manual:[int|null], rate:[float|null]}` using
     `rule_actions` per week and the attributed manual closures (Manual triage attribution) when built, else
     mitigations; unavailable with a reason when no provider is registered.
   - `coverage_freshness` → `{buckets:[{key:"0_7",label:"0-7 days",count},{"8_30"},{"31_90"},{"91_180"},{"over_180",
     "180+ days"},{"never","Never scanned"}], total, by_scan_type?:[{scan_type, buckets}]}` (config
     `by_scan_type: bool`); "Never scanned" uses the neutral/danger tone, never green.
   - `usage` → `authorized_usage_records` summarised per week (imports, findings created); `headroom` unavailable:
     "This edition has no license limit."
2. Catalog entry `Platform Health` (category "Command Center") in `catalog.py` without shadow_ai/ai_footprint;
   migration `0004_platform_health_catalog.py` via `sync_catalog`.
3. Tests in `unittests/pro/test_dashboards_command_widgets.py`.

**Done when.**
- Tests: `test_ingest_health_states`, `test_automation_rate_unavailable_without_provider`,
  `test_coverage_freshness_never_scanned_separate`, `test_usage_scoped_to_user`, `test_platform_health_query_bound`.
- The layout clones and renders in the page and on the wall; light/dark match; ruff/check/makemigrations clean.

**Watch for.** A never-scanned asset counted in a "fresh" bucket is the exact mistake Pro warns about.

## Collaborative shared layouts

**Pro reference.** In Manage Layouts the owner can "Make Collaborative" (reversed with "Stop Collaborating") on a
shared layout. A collaborative layout appears in every user's layout picker and anyone can set it as their
default; anyone can add, remove, rearrange and configure its widgets and the changes save to the same layout.
Only the owner can rename, unshare, delete or change the collaborative setting. If it stops being collaborative
or is unshared, users who had it as default fall back to their own layouts. Simultaneous edits can overwrite each
other; the layout re-syncs when you enter edit mode. Layout JSON carries `is_collaborative` and `can_edit`.

**Current state.** `dojo/pro/dashboards/models.py` `DashboardLayout` has `is_shared` ("Visible, read-only, to every
signed-in user"), `can_view`, `can_manage` (owner only). `ui/views.py` `layout_save` uses `_owned_or_403`;
`layout_action` handles `use|duplicate|rename|delete|share|unshare|default|global-default`;
`services.save_layout(..., expected_updated)` already refuses stale saves (409).

**Build.**
1. Model: `is_collaborative = BooleanField(default=False)` + a check constraint (collaborative implies shared);
   method `can_edit(user)` = `can_manage(user)` or (`is_shared` and `is_collaborative` and authenticated).
   Migration in `pro_dashboards`.
2. Views: `layout_save` and the widget preview endpoint use `can_edit`; add actions `collaborate` and
   `stop-collaborating` (owner only, POST, CSRF) to the `pro_dashboard_action` pattern; `unshare` and
   `stop-collaborating` clear other users' `DashboardPreference.default_layout` pointing at it.
3. Payload: `services.layout_payload` adds `is_collaborative`, `can_edit`; `dashboards.js` shows Edit for
   `can_edit`, reloads the layout from the server when entering edit mode, and shows the 409 message on conflict.
4. Tests in `unittests/pro/test_dashboards_layouts.py`.

**Done when.**
- Tests: `test_collaborator_can_save_widgets`, `test_collaborator_cannot_rename_or_delete` (403),
  `test_non_collaborative_shared_is_read_only` (403 on save), `test_stop_collaborating_resets_defaults`,
  `test_stale_collaborative_save_conflicts` (409), `test_collaborate_requires_post_and_csrf`.
- Manage Layouts shows the two actions with Pro's labels; light/dark match; ruff/check/makemigrations clean.

**Watch for.** Widgets render with each viewer's own permissions; a collaborator never sees the owner's data.

## Scheduled reports and Schedule Exec Pack

**Pro reference.** Pro schedules report generation (API `report_schedules/`): create with `template_id`,
`file_format`, optional `name` and `runtime_filters`, and `schedule.trigger_expression` (five-field cron, UTC).
The minimum interval is one hour (a stepped minute such as `*/15` is refused). The `schedule` object returns
`enabled`, `status`, `trigger_expression`, `trigger_expression_readable`, `last_run`, `next_run`. Runs are generated
as the creator and land in Generated Reports; new schedules start enabled; pausing sets `enabled` false; deleting
keeps generated reports; update and delete are limited to the creator or users allowed to delete generated
reports. The Dashboards toolbar has `Schedule Exec Pack` (calendar-check icon) next to Export as PDF and Present on
TV. Pro's schedule UI and Exec Pack dialog were not captured.

**Current state.** `pro/dashboards/dashboard.html:40` renders Schedule Exec Pack disabled ("Scheduled Exec Pack
emails are not available…"). Reporting generates on request only (`services.request_report`, task
`tasks.generate_report_task`). The rules app shows the beat-tick pattern (`rules/tasks.py` `schedule_tick`,
`rules/services.py` `next_run`).

**Build.** (Owner decision first: Pro documents generation only. Build generation into Generated Reports; add
email only if the owner asks.)
1. Model `ReportSchedule` in `dojo/pro/reporting/models.py`: template FK (CASCADE), name, file_format, scope
   (variable/object as in `GeneratedReport`), `trigger_expression` (cron, UTC), `enabled`, `status`
   (`active`/`paused`/`failing`), `last_run`, `next_run`, `last_report` FK, `created_by`. Migration.
2. `services.py`: `parse_cron(expression)` validating five fields with `celery.schedules.crontab` (already a
   dependency) and rejecting a minute field that is not a single number; `next_run(expression, after)`;
   `readable(expression)` ("Every day at 06:00 UTC", "Every Monday at 06:00 UTC", else the expression).
3. Celery: `tasks.schedule_tick` every 15 minutes (beat entry `pro-reporting-schedule-tick`,
   `timedelta(minutes=15)`) books the next slot with a conditional update (as rules does), re-checks that the creator
   is active and still may view the scope, then calls `request_report` as the creator; failures set `status=failing`
   and `record_event(source=Source.SYSTEM, provider="Reporting", operation="scheduled report", status=FAILED, ...)`.
4. UI: `reporting/schedules` (`pro_reporting_schedules`) list (Name, Template, Format, Cadence, Next Run, Last Run,
   Status; row menu Edit, Pause/Resume, Delete), `reporting/schedules/add` and `/<id>/edit` forms with a cadence
   builder (Hourly at minute M, Daily at HH:MM, Weekly on D at HH:MM, or a custom expression), nav item
   "Schedules" under Reporting.
5. Exec Pack: enable the dashboards button; its dialog (Name, Format, Cadence) creates a template from the layout's
   reportable widgets (one Widget block each, reusing the Add to Report service) and a schedule for it.
6. Tests in a new `unittests/pro/test_reporting_schedules.py`.

**Done when.**
- Tests: `test_cron_rejects_stepped_minutes`, `test_next_run_examples` (three pinned expressions),
  `test_tick_generates_as_creator`, `test_tick_books_slot_once` (two ticks, one report),
  `test_tick_skips_creator_without_access`, `test_schedule_edit_denied_to_other_users` (403),
  `test_exec_pack_creates_template_and_schedule`, `test_schedules_list_get_has_no_writes`.
- Generated reports from schedules show in Generated with the creator as Requested By; light/dark match;
  ruff/check/makemigrations clean.

**Watch for.** A schedule must never generate with more access than its creator has at run time.

## Generated report retention

**Pro reference.** Setting `Delete Generated Reports After (Days)` (Settings › System Settings, Application
Settings), default `0` = keep indefinitely. When set, completed and failed reports older than the window are deleted
nightly with their files; reports still generating are never removed; the clock starts when a report finishes.
`GET /api/vue/generated_reports/retention/` → `{retention_days: 0}`.

**Current state.** No setting and no cleanup: reports stay until deleted (`services.delete_report`). `GeneratedReport`
has `status`, `completed_at`, `file`.

**Build.**
1. Singleton `ReportingSettings(retention_days PositiveIntegerField default 0, updated, updated_by)` with `load()`
   (pattern of `InsightsSettings.load`), migration; config permission `pro_reporting.change_reportingsettings`.
2. Page `reporting/settings` (`pro_reporting_settings`, `@user_is_configuration_authorized`), field label
   "Delete Generated Reports After (Days)", help "0 keeps reports indefinitely."; nav entry under Settings › System.
3. Task `tasks.purge_generated_reports` (beat `pro-reporting-purge-daily`, `crontab(hour=3, minute=40)`): batches of
   500 with status completed/failed and `completed_at < now - days`, deleting via `services.delete_report`;
   `record_event` with the count.
4. Generated list: a muted line "Reports are deleted N days after they finish." when N > 0.
5. Tests in `unittests/pro/test_reporting_generation.py`.

**Done when.** Tests `test_purge_respects_retention`, `test_purge_keeps_running_reports`, `test_zero_keeps_forever`,
`test_retention_settings_denied_to_readers` (403), `test_settings_post_requires_csrf` pass; the beat entry exists;
ruff/check/makemigrations clean.

**Watch for.** A rule's Report egress `delete_after` (`rules-engine.md`) can delete a report sooner than this
setting; whichever comes first wins, and both deletions record a Diagnostics event. Delete files through the storage API (`FieldFile.delete`), never by path.

## Server-rendered PDF

**Pro reference.** PDF is the whole template "paginated for print and distribution": page numbers when the theme's
`Show Page Numbers` is on (default on), footer text, header and footer images, theme colours and base font size.

**Current state.** `OutputFormat.PDF` writes print-ready HTML with an `.html` extension
(`writers.write_html(document, print_ready=True)`; `constants.PDF_HELP` explains it); page numbers rely on
`@page` margin boxes (Chrome 131+); the footer image appears once at the end.

**Build.** (Owner decision first: add `weasyprint` to `requirements.txt` and its system libraries (Pango, HarfBuzz,
fonts) to `Dockerfile.django-debian` and `Dockerfile.django-alpine`.)
1. `writers.write_pdf(document)`: render the same HTML, then `weasyprint.HTML(string=html, base_url=None,
   url_fetcher=<refuse every URL>).write_pdf()`; images are already data URIs (`blocks.image_data_uri`).
2. Print CSS: `@page { @bottom-center { content: counter(page) " / " counter(pages) } }` when page numbers are
   on; footer text in `@bottom-left`; header/footer images as running elements (`position: running(header)`)
   so they repeat on every page.
3. `writers.write`: PDF → `write_pdf` when WeasyPrint imports, else today's print-ready HTML and `PDF_HELP`
   (feature-detected once at import). `FORMAT_FILE` gives `.pdf`/`application/pdf`.
4. Tests in `unittests/pro/test_reporting_generation.py` (skip with a reason when WeasyPrint is absent).

**Done when.** `test_pdf_is_real_pdf` (bytes start with `%PDF-`), `test_pdf_fetches_no_urls` (a block with an
external `<img src>` produces no network call), `test_pdf_fallback_without_weasyprint` pass; a generated PDF shows
page numbers and the footer image on every page; ruff/check/makemigrations clean.

**Watch for.** The url_fetcher is the SSRF guard here: it must refuse everything, including `file://`.

## Saved table views

**Pro reference.** Pro data tables share one toolbar: Export ▾, Keyword Search, list/grid toggle, saved view
"Default" ▾, "Columns" ▾, density, clear filters, "+ Add Filter" chip row, "N results", "Sort: Default", and the
pager "Showing 1 to 10 of 10 on this page · 1,334 total". Prioritized Findings - AppSec columns: checkbox, ⋮, SEVERITY,
PRIORITY (760.32), RISK (label + 4-segment meter), FINDING, VULNERABILITY IDS, ASSET, STATUS, DATE ("Oct. 17, 2026"),
AGE ("10 days"), SLA ("-3 days"), FOUND BY, TAGS, ASSET REVENUE ("$357000 annually"), ASSET USER RECORDS, ASSET
BUSINESS CRITICALITY, ASSET INTERNET ACCESSIBLE, ASSET EXTERNAL AUDIENCE, TEST; default sort `-priority`. Reporting
lists (Generated, Templates, Blocks, Themes) have Keyword Search, "Default" saved view, Columns, density and clear
filters.

**Current state.** The AppSec table in `pro/insights/priority.html` is server-paged (`PRIORITY_TABLE_SIZE = 10`,
`queries.prioritized_findings`) with the main columns and an "Open in Findings" link. Reporting lists
(`reporting/ui/views.py` `_listing`) have search, sort, filters and page size. Explorer and remediation keep
columns and density in localStorage (`pro/explorer/_table_tools.html`, `pro/remediation/_action_table.html`).
No per-user saved views exist.

**Build.**
1. The store is shared and has one spec: "Saved table views" in `dojo/pro/guide/remediation-explorer.md` (model
   `TableView` in `dojo/pro/shell/models.py`, the `TABLES` registry in `shell/constants.py`, URL names
   `pro_table_views` / `pro_table_view`, partial `pro/shell/_table_views.html`, tests
   `unittests/pro/test_shell_table_views.py`). Build it from that entry first if it does not exist yet; do not add
   a second model, URL name or test file here. Register this section's tables in `TABLES`: `insights_appsec`
   (`PrioritizedFindingsAppSecTable`) and `reporting_generated`, `reporting_templates`, `reporting_blocks`,
   `reporting_themes`, each with its declared column keys. A view's `state.query` carries sort (`o=`) and filters,
   so it needs no separate `sort`/`filters` keys.
2. Render the picker with the shared partial `pro/shell/_table_views.html` and its `core.js` helper
   `DDPro.tableViews(rootEl, {key, columns, defaults})` (both specified in the remediation-explorer entry): the
   "Default" ▾, Columns ▾ and density controls against `pro_table_views`, applied by a server re-render with
   `columns=` and `o=` query params.
3. Adopt it on the AppSec table (add the asset columns from `Product`: revenue, user_records,
   business_criticality, internet_accessible, external_audience; select only chosen columns) and on the four
   reporting lists.
4. Tests in `unittests/pro/test_insights_views.py` and `unittests/pro/test_reporting_views.py` (the store's own
   tests live in `test_shell_table_views.py`).

**Done when.**
- `unittests/pro/test_shell_table_views.py` (from the remediation-explorer entry) passes with the five new table
  keys registered, plus `test_appsec_table_renders_chosen_columns`, `test_appsec_table_query_bound` (constant
  queries for 10 and 50 rows), `test_appsec_table_rejects_unknown_columns` (an unknown `columns=` key is ignored,
  not queried) and `test_reporting_lists_offer_table_views` (each of the four lists renders the picker).
- `dojo/pro/shell/models.py` holds exactly one `TableView` model; `reverse("pro_table_views", args=["insights_appsec"])`
  resolves.
- The toolbar matches Pro in light and dark; ruff/check/makemigrations clean.

**Watch for.** A saved view stores layout and filter values only; it never widens what the user can query.

## Reporting editors as dialogs

**Pro reference.** Templates, blocks and themes are edited in modal dialogs. "Edit Report Template": Name*,
Description, Theme select ("No Theme (Use Defaults)"), "Template Blocks" list (drag handle, type icon, name,
subtitle e.g. "Detail: Findings", actions Preview this block / Edit this block / Remove from Template), "+ Add
Existing Block", "+ Add New Block", full-width Submit. New block: Name*, Block Type*, Header, Description, then
"<Type> Configuration": Model*, Fields* (chip multiselect), Order By, Order Direction (Ascending/Descending),
Variable Filters, Filter Entries (empty state "No filters applied. This block includes all records." with "Add
Filters"), buttons Submit and Preview. Theme: Name*, Primary/Secondary/Accent/Text/Background Color (hex + picker;
defaults cc3a00/55666a/cc3a00/3d5155/ffffff), Base Font Size (11 px), Header Image and Footer Image ("Choose"),
Footer Text, Show Page Numbers.

**Current state.** Full pages: `template_form.html`, `block_form.html`, `theme_form.html` served by
`template_add/edit`, `block_add/edit`, `theme_add/edit`; Generate opens in the DDPro drawer. The Fields picker is a
native multi-select with a column-order line.

**Build.**
1. Each add/edit view returns its form partial when called with `?partial=1` (same view, same permission checks);
   POST via `fetch` with CSRF returns `{ok, redirect}` or the partial with errors (multipart for theme images).
2. `reporting.js`: open these partials in a `dd-dialog`; the full pages stay as the no-JS fallback.
3. `DDPro.chips(selectEl)` in `core.js`: a chip multiselect that keeps the native select as the source of truth;
   use it for Fields; drag to reorder chips sets column order.
4. Template Blocks rows get the three row actions and drag reorder (posting the order through
   `services.set_template_blocks`).
5. Tests in `unittests/pro/test_reporting_views.py`.

**Done when.** `test_partial_requires_same_permission` (403 for a reader), `test_partial_post_errors_rerender`,
`test_partial_post_requires_csrf`, `test_template_block_reorder` pass; dialogs match the Pro field order and copy in
light and dark; ruff/check/makemigrations clean.

**Watch for.** File inputs do not survive a re-rendered partial: keep the chosen file name visible and ask again.

## Searchable object pickers

**Pro reference.** Insights filter bar: "Select Organizations" and "Select Assets" multiselects that search
(empty state "No results found"); the Generate dialog's scope select (e.g. "Asset*") searches too.

**Current state.** Insights lists at most `OPTION_LIMIT = 1000` organizations and assets with a truncation note
(`insights/ui/views.py` `_filter_bar`, `_multiselect.html`); the reporting scope select lists up to
`SCOPE_SELECT_LIMIT = 2000` (`reporting/ui/forms.py`) and then falls back to an object ID input. A scoped search
endpoint exists: `pro_shell_search` (`shell/search?q=&type=finding|asset|organization|engagement|test`,
`dojo/pro/shell/queries.py` `quick_search`).

**Build.**
1. `DDPro.remoteSelect(inputEl, {type, multiple})` in `core.js` calling `pro_shell_search` (min query length and
   rate limit as that endpoint enforces), rendering chips for multiple selection and "No results found".
2. Use it in `_multiselect.html` when the option count exceeds `OPTION_LIMIT`, and in `_generate_form.html` when it
   exceeds `SCOPE_SELECT_LIMIT` (replacing the ID fallback); the server still validates every submitted id against
   the authorized querysets (unchanged).
3. Tests in `unittests/pro/test_insights_views.py` and `test_reporting_views.py`.

**Done when.** `test_filter_accepts_id_beyond_option_limit`, `test_scope_rejects_unauthorized_id`,
`test_picker_search_scoped_to_user` pass; both pickers work with 1,500 assets; ruff/check/makemigrations clean.

**Watch for.** The search endpoint is rate-limited: debounce keystrokes (300 ms).

## Reporting REST API

**Pro reference.** Base `/api/v2`, token auth, `limit`/`offset` pagination:
- `report_themes/` CRUD (`name`, `primary_color`, `secondary_color`, `accent_color`, `text_color`, `background_color`
  (7-char hex), `footer_text`, `show_page_numbers`; multipart `header_image`, `footer_image`).
- `report_blocks/` CRUD plus `field_options/`, `widget_options/`, `widget_data/` (unsaved config), `preview/`,
  `{id}/preview/`, `{id}/duplicate/`, `{id}/widget_data/`. Fields: `name`, `block_type`, `header`, and one of
  `stock_configuration {stock_type, title, subtitle}`, `tabular_configuration`/`detail_configuration {model_choice,
  fields, ordering ("-" = descending)}`, `chart_configuration {model_choice, chart_key}`, `widget_configuration
  {widget_type, config}`; `filter_entries [{field, value}]` (invalid fields dropped; a PATCH replaces the list).
  `widget_data` takes `runtime_filters` and `variables`; without needed variables it returns `"data": null` and
  `needs_variables`.
- `report_templates/` CRUD plus `{id}/duplicate/`, `{id}/variables/`; write `template_blocks_write [{order,
  block_id}]`, read-only `template_blocks`, `theme_id`.
- `generated_reports/` CRUD plus `{id}/download/` (404 until completed) and `{id}/content/` (plain text for pdf/html:
  `content, truncated, total_bytes, returned_bytes, content_type`; `max_bytes` default 65536, cap 256 KiB, else 400).
  Request: `template_id`, `file_format`, `variables` (`finding`, `asset`, `vulnerability_id`; missing/unknown/
  inaccessible → 400). Status `pending → processing → completed|failed` with `error_message`.
- `report_schedules/` CRUD (Scheduled reports feature).

**Current state.** `dojo/pro/reporting/api/urls.py` `add_urls` registers nothing; routes are wired through
`dojo/pro/urls.py` `add_pro_api_urls`.

**Build.**
1. New `dojo/pro/reporting/api/serializer.py` and `views.py` (DRF viewsets calling `services.py`, never
   duplicating its logic); fill the existing `api/urls.py` `add_urls(router)` with the five routes and Pro's names.
2. Permissions: the same `pro_reporting.<action>_<model>` configuration permissions as the UI; generated reports
   through `services.visible_reports`/`can_access_report`; scope through `services.resolve_scope`.
3. Tests in a new `unittests/pro/test_reporting_api.py`; then run `unittests.test_schema_snapshot` and
   `unittests.test_rest_framework`.

**Done when.**
- `reverse("report_themes-list")`, `reverse("report_blocks-list")`, `reverse("report_templates-list")` and
  `reverse("generated_reports-list")` resolve under `/api/v2/` (and `report_schedules-list` once Scheduled reports
  exists).
- `./run-pro-unittest.sh rapi unittests.pro.test_reporting_api` passes with:
  `test_crud_round_trip_per_resource` (themes, blocks, templates), `test_reader_cannot_write` (403 on POST/PATCH/
  DELETE for each resource), `test_generated_list_only_visible_reports` (a one-asset user sees only their visible
  reports), `test_download_404_until_completed`, `test_content_max_bytes_default_cap_and_400`,
  `test_invalid_variables_400` (missing, unknown and inaccessible `finding`/`asset`/`vulnerability_id`),
  `test_block_filter_entries_patch_replaces_list`, `test_widget_data_needs_variables` (`"data": null` plus
  `needs_variables`), and `test_list_query_bound` (constant queries for 1 and 20 rows on each list).
- `unittests.test_schema_snapshot` (snapshot updated deliberately) and `unittests.test_rest_framework` pass; the
  OpenAPI schema includes the routes; ruff/check/makemigrations clean.

**Watch for.** Adding routes changes the OpenAPI schema: update the schema snapshot the way its test explains,
and keep route names free of collisions with OSS `/api/v2` routes.

## Drill breadcrumbs and risk-acceptance drills

**Pro reference.** A drilled list's title is the door's label and its breadcrumb starts with a "Command Center"
link back to the scene, followed by the door's name and the window spelled out, e.g. "Command Center › New
findings in the last 30 days". Mitigated With Controls and Accepted Risk drill to the risk-acceptance list
(`model:"risk_acceptance"`, filters decision M/A; Expire Within 30 Days `expiration_date_during today__+30`; Past
Expiration, Unhandled `expiration_date_before today`).

**Current state.** `command_center/services.py` `finding_drill(label, params, view)` links to the OSS lists
without the label; Mitigated With Controls and Accepted Risk drill to `accepted_findings`. OSS has no global
risk-acceptance list; the platform-settings section adds one.

**Build.** (Owner decision first: one `{# Pro: drill breadcrumb #}` include in `dojo/templates/dojo/findings_list.html`.)
1. `finding_drill` adds `pro_drill=<token>` where the token is `django.core.signing.dumps({"label", "window",
   "from": "home"}, salt="pro-drill")`.
2. Template tag `{% pro_drill_crumb %}` in `dojo/pro/command_center/templatetags/` (new) that loads the token
   (`max_age` 1 day, bad signature → nothing) and renders "Command Center › <label>" linking to `pro_home` with the
   window; the OSS list's own title stays.
3. When the Risk Acceptances list exists (`pro_risk_acceptances`, "Risk Acceptances list" in
   `platform-settings.md`, built on `dojo/pro/explorer/filtering.py` column conditions), point the outcome drills
   at `reverse("pro_risk_acceptances")` with the GET parameters `filtering.parse_column` reads (one condition per
   column): Mitigated With Controls → `decision=M`; Accepted Risk → `decision=A`; Expire Within 30 Days →
   `expiration=<today + 30 days>&expiration_op=before&expired=false`; Past Expiration, Unhandled →
   `expired=true&expiration_handled=false`. Encode them with `urllib.parse.urlencode`, never by string
   concatenation. If the list's field map lacks one of these keys, add it there (whitelisted in
   `RISK_ACCEPTANCE_FIELDS`), not here. Pass the drill token too, and render the crumb on that page as well.
4. Tests in `unittests/pro/test_command_center_scene.py`.

**Done when.** `test_drill_crumb_rendered_from_signed_token`, `test_drill_crumb_ignores_tampered_token`,
`test_drill_crumb_absent_without_token` (the OSS findings list renders unchanged without the parameter) pass; once
the list exists, `test_risk_acceptance_drills_target_list` (each of the four doors' `drill.url` starts with
`reverse("pro_risk_acceptances")` and, followed by the test client, lists exactly the risk acceptances the door
counted for a one-asset user) passes; ruff/check/makemigrations clean.

**Watch for.** Never render a label straight from the query string: only signed, server-made labels.

## Deliberately not planned

Command Center
- **Rules automation provider (Automation card, "removed by rules", automation_health).** Done:
  `dojo/pro/rules/apps.py:18` registers `rules/automation.py` `rule_actions` with
  `command_center/automation.py` `register_automation_provider`; the neutral 0.5 now applies only when idle, as Pro does.
- **Beat entry `pro-posture-ledger-daily`.** Done: `dojo/settings/settings.dist.py:1165`.
- **`.dd-dialog` centring.** Done: `margin: auto` at `components/tailwind.css:2023`. The redundant
  `.cc-tv { margin: auto; }` (`pro/command_center/_scene_css.html:150`) is removed by the TV wall feature.
- **Navigation: Home → `pro_home`, Classic Dashboard visible.** Done: `dojo/pro/shell/navigation.py:101-102,111,121`;
  the kiosk needs no entry.
- **Review Claimed.** Not feasible: OSS has no review-claim concept; stays unavailable with its reason
  (`command_center/services.py:478`).
- **With a Ticket while Jira is disabled.** Correct behaviour: unavailable only when Jira is off
  (`command_center/services.py:474-475`).
- **EPSS term of exploit_pressure.** A documented assumption (Pro's demo has no EPSS data to verify against);
  published in the formula JSON `assumptions` (`command_center/formula.py:24`, `:382`) and the drawer badges.
- **Approximate reconstructed ledger rows.** Inherent to backfilling from finding dates; rows carry
  `reconstructed=True` (`command_center/models.py`) and live rows accrue nightly from the beat entry.
- **Window and stock delta semantics** ("no baseline yet" without a ledger row). Matches Pro's contract.
- **Asset drills (vulnerable, never scanned, scanned within 30 days) as drawers.** The scoped drawers
  (`command_center/ui/views.py` `drill`, `_asset_rows`) list exactly the counted assets; adding matching filters
  to the OSS product filter would change an upstream class for no data gain.
- **Steady-state scene query count.** Bounded by test (`unittests/pro/test_command_center_scene.py:289`, 16) and
  cached 60 s; no user-visible gap.
- **Kiosk with nothing to rotate / dashboards wall mode request.** Superseded by
  [TV wall: scene and layouts in one rotation](#tv-wall-scene-and-layouts-in-one-rotation).
- **Breadcrumb `Command Center > <label>` and risk-acceptance drills.** Superseded by
  [Drill breadcrumbs and risk-acceptance drills](#drill-breadcrumbs-and-risk-acceptance-drills).
- **Failed imports per source, manual_triage.** Superseded by
  [Failed imports on Command Center sources](#failed-imports-on-command-center-sources) and
  [Manual triage attribution](#manual-triage-attribution).

Dashboards
- **Grade widgets "not available" on the dev DB.** Configuration, not a gap: grading is off in System Settings and
  the widgets say so (`dashboards/filtering.py` `GRADING_OFF`); covered by tests.
- **Priority Distribution empty for closed findings; Insights risk series for mitigated/risk-accepted findings.**
  Correct data: the engine scores active findings only (`prioritization/services.py`
  `recalculate_finding_ids`). These fill on their own if the prioritization section starts scoring closed findings.
- **"Add to Report" replaced by "Download CSV"; Schedule Exec Pack disabled.** Superseded by
  [Add to Report from a widget](#add-to-report-from-a-widget) and
  [Scheduled reports and Schedule Exec Pack](#scheduled-reports-and-schedule-exec-pack).
- **Command Center and PSIRT catalog widgets.** Command Center ones are superseded by
  [Command Center widgets](#command-center-widgets-exec-brief-and-ops-triage) and
  [Platform Health layout](#platform-health-layout). `psirt_*`, the PSIRT layout, `shadow_ai` and `ai_footprint`
  are not feasible: PSIRT is a locked Pro module here and OSS records no AI usage.
- **Engagement counts across all eight statuses.** Matches Pro's catalog config exactly
  (`dashboards/constants.py:53` `ENGAGEMENT_STATUSES`).
- **Read-only shared layouts.** Superseded by [Collaborative shared layouts](#collaborative-shared-layouts).
- **No widget config/title editing; "Not saved yet".** Superseded by [Widget settings dialog](#widget-settings-dialog).
- **Drag and resize off below 768 px** (`dashboards.js:992`). Kept: touch dragging on narrow screens fights page
  scrolling, and positions are 12-column grid units that do not map to a phone width.

Insights
- **Risk band guides approximate for non-default engines.** One axis carries one threshold set; Pro also draws a
  single set. Findings scored by another engine keep their own bands everywhere else.
- **SOC view.** Not feasible: OSS has no SOC findings source; the toggle shows an honest unavailable state.
- **AppSec bulk actions.** Superseded by the "Open in Findings" link (`pro/insights/priority.html:49`), which opens
  the same filtered set in the OSS list with its bulk edit. Saved views and the column picker are in
  [Saved table views](#saved-table-views).
- **Tool table title names the real bucket.** Honest by design (`insights/ui/views.py:181-182`).
- **No drill link where no OSS filter reproduces the number.** Required by the ground rules (honest data).
- **1,000-option filter lists.** Superseded by [Searchable object pickers](#searchable-object-pickers).
- **Multi-id drills narrowing to the last id under string-matching mode.** OSS finding-filter behaviour that Pro
  code cannot change.
- **Radar legend not paginated.** The radars show at most `TOP_N = 10` series (`insights/constants.py:61`), which
  fit one legend row set.
- **PNG instead of SVG download.** Charts render on canvas (Chart.js); SVG would need a second renderer for the
  same content.
- **Header card on Insights pages.** Kept by the shared page frame (`pro/base_pro.html`).
- **Tests Performed / Assets Tested count `Test` rows by `target_start`** (`insights/queries.py:231-234,354`). The
  metric counts tests; a reimport adds a `Test_Import` to an existing test and is visible in the import history.
- **Estimates nav entry.** Planned as [Estimates settings entry](#estimates-settings-entry); no beat entries are
  needed for Insights.

Reporting
- **Widget block type, missing models, finding/vulnerability variables, missing chart keys, PDF, retention,
  saved views/columns/density, modal editing, chip Fields picker, 2,000-object scope select, no public API.**
  Planned: [Widget report blocks](#widget-report-blocks), [More report block models](#more-report-block-models)
  (Dependency stays unavailable: OSS has no dependency location type),
  [Report variables](#report-variables-finding-and-vulnerability-id),
  [Insights charts in reports](#insights-charts-in-reports), [Server-rendered PDF](#server-rendered-pdf),
  [Generated report retention](#generated-report-retention), [Saved table views](#saved-table-views),
  [Reporting editors as dialogs](#reporting-editors-as-dialogs), [Searchable object pickers](#searchable-object-pickers),
  [Reporting REST API](#reporting-rest-api).
- **Generation needs the Celery worker.** By design, as in Pro (asynchronous generation).
- **Hiding Reporting nav items from anonymous users.** Not needed: every reporting view requires login.
