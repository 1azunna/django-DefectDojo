# Platform, settings and remaining Pro pages; housekeeping

In Pro this area is the SETTINGS section of the rail (Feature Flags; System › Email and Appearance; UI Defaults ›
Form Configuration and Layout Defaults; Notifications; Operations › Scan Cadence) plus the record lists Pro has and
OSS lacks (Explore › Tests; Act › Risk Acceptances and the compliance records Targeted Risk Analyses, PCI Scan
Evidence, CRA Article 14 Reports, PSIRT). This fork already has the shell app `dojo/pro/shell/`: the navigation
registry (`navigation.py`: `NavItem`, `NavSection`, `registry()`), permission-filtered nav and the settings hub
(`services.py`: `NavContext`, `build_nav`, `iter_leaves`, `settings_hub`), quick search (`queries.py`: `quick_search`,
`_SEARCHERS`), the Settings hub (`pro_settings_all`) and Appearance P1 (`pro_settings_appearance`) in `ui/views.py`,
templates in `dojo/templates/pro/shell/`, JS `shell.js`, `shell-palette.js`, `shell-settings.js`, and the design tokens
in `components/tailwind.css` (`:root` from line 1431, `html.dojo-dark` from line 1600). List pages reuse the explorer
list machinery: `dojo/pro/explorer/filtering.py` (`Column`, `parse_columns`, `apply_conditions`,
`filter_widget_context`, `query_without`) and the partials `dojo/templates/pro/explorer/_table_tools.html`, `_th.html`,
`_column_filter.html`, `_pager.html`. Every feature below adds a page by adding its route and a `NavItem` (the item
appears once its URL name reverses). Only the shell, the Appearance page and the Settings hub were captured from Pro;
the other Pro pages were specified from Pro's public documentation (docs.defectdojo.com) and Pro's standard chrome
below. Where Pro's exact copy is unknown, the entry says "not captured" and gives the copy to use.

**Pro chrome used by the entries below (captured).**
- *Settings page header*: a card with a 44px icon tile (radius .625rem, primary bg, icon in primary-contrast, 1.25rem),
  an `h4` title (16px/700) over a secondary subtitle, actions on the right. In the fork: `base_pro.html` blocks
  `pro_icon`, `pro_title`, `pro_subtitle`, `pro_actions`. Info banners: `dd-alert dd-alert--info` with
  `fa-circle-info`.
- *Breadcrumb*: house › current page (automatic from `base_pro.html` when the view does not call `add_breadcrumb`).
- *Standard list chrome*: Keyword Search input (magnifier, placeholder "Keyword Search"); "Columns" chooser; density
  toggle (aria "Comfortable Rows"); Clear Filters icon button; pagination above and below the table: "Showing 1 to 10
  of 10 on this page · 1,718 total", previous / five numbered pages / next, rows-per-page select (10, 25, 50, 100;
  default 10); uppercase column headers with sort arrows; a funnel per column opens a filter popover with Clear and
  Apply; multi-select popovers have an Include/Exclude select, select-all, a search box and checkboxes. Row actions
  sit in a leading kebab (`⋮`) column. Empty state "No <records> found." Pro's "Default" saved-view picker is backed by
  table preferences, which this fork does not have yet: leave it out until "Saved table views"
  (`dojo/pro/guide/remediation-explorer.md`, the shared `TableView` store in `dojo/pro/shell`) exists, then register
  the list's table key in `shell/constants.py` `TABLES` and include `pro/shell/_table_views.html` like the explorer
  lists do.

Names in the Build steps that do not exist yet (files, models, functions, URL names, tests) are new: they are
introduced by the step that names them ("add", "new", "create"). Everything cited under **Current state** exists now.

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| Housekeeping: Selenium sidebar tests, Tagulous console error, leftover dev data | P1 | S | none | yes: approve deleting the leftover dev records |
| Nav gating conformance (hidden means denied) | P1 | S | none | no |
| Tests list (`/test/all`) | P1 | M | Nav gating conformance | no |
| Risk Acceptances list (`/risk-acceptance/all`) | P1 | M | Nav gating conformance | no |
| Feature Flags (`/settings/feature-flags`) | P2 | M | Nav gating conformance | yes: whether Pro apps get their own on/off flags (the first slice ships without them) |
| Email settings (`/settings/email`) | P2 | S | none | yes: whether SMTP may be edited in the UI (the first slice is read-only plus a test email) |
| Scan Cadence (`/scan-cadence`) | P2 | L | none | no |
| Command palette: Locations tab | P3 | S | none | no |
| Layout Defaults (`/settings/layout-defaults`) | P3 | M | none | yes: confirm that restricting layout customization is wanted |
| Appearance: instance colours, Legacy preset, Legibility | P3 | M | none | yes: the Legacy preset's palette, and whether to support Pro's Neutral Tint |
| Compliance records: CRA Article 14 Reports, Targeted Risk Analyses, PCI Scan Evidence | P3 | L | Scan Cadence (shares the new `compliance` app) | yes: whether to start a regulatory pack, and which record first |
| Framework Presets (`/settings/framework-presets`) | P6 | M | Scan Cadence, Risk-based SLA | decided (Q3, Q18): preset content from the public framework text in the fork's own wording; superuser-only, no flag |
| EU Evidence Packs: CRA and DORA | P6 | L | Regulatory Profile, CRA Article 14 Reports | decided (Q3, Q18): catalogs from the public regulation text in the fork's own wording; superuser-only, no flag |
| FDA Cyber Device Pack: FD&C Act section 524B | P6 | L | Regulatory Profile, EU Evidence Packs engine | decided (Q3, Q18): catalog from the public statute and FDA guidance in the fork's own wording; superuser-only, no flag; Package Analysis (7.8) not built, so the inventory comes from findings and Dependency records |
| Federal Compliance: FedRAMP POA&M and ConMon | P6 | XL (part A) | Regulatory settings page, 6.5 packs pattern | decided (Q3, Q18): FedRAMP and NIST public templates and models; superuser-only, no flag; CMMC L2 and NIST SP 800-53 coverage are part B |
| Form Configuration (`/settings/form-configuration`) | P3 | L | none | yes: accept wrapping OSS form classes from `AppConfig.ready()` plus one `Pro:` hook in `dojo/templates/dojo/form_fields.html` |
| Customizable Page Layouts (all six object pages) | P3 | L | Layout Defaults | decided 2026-11-20 (PRO-FEATURE-MAP.md Owner answers): arrange existing cards; Finding first (part 2), the other five in part 3 |

## Housekeeping: Selenium sidebar tests, Tagulous console error, leftover dev data

**Pro reference.** None: this is verification work on the shell that already shipped.

**Current state.**
- The Selenium tests in `tests/` were edited for the rail and palette but never run:
  `tests/product_test.py:79-80` opens `[data-key="attack_surface"] > .dd-nav-group`, then clicks
  `#product_component_view`; `tests/search_test.py:10-12` (`open_search_palette`) clicks
  `#dd-sidebar [data-dd-palette-open]` before typing into `#simple_search` and clicking `#simple_search_submit`;
  `tests/notifications_test.py:135-137` opens `[data-key="notifications"] > .dd-nav-group` and clicks "Personal
  Notifications". `tests/user_test.py:237,261` expects `#id_user_menu` (the Users & Permissions group, `dom_id` in
  `navigation.py`) to be absent for a standard user and present once that user holds view_user.
  `tests/base_test_class.py:239-245` explains why link-text lookups can hit the rail instead of the product tab bar.
- The console error `Tagulous.select2 is not a function` on `/finding/open` and `/test/<id>` is thrown by
  `dojo/templates/dojo/filter_js_snippet.html:16-17`. That file is identical to `master`; `base.html` removed no
  `<script>` tag relative to `master`; no file in `dojo/static/dojo/js/pro/` touches jQuery, select2 or Tagulous. The
  evidence points upstream, but it is unproven.
- Records left in the shared dev database by verification: upstream connector "SonarCloud Demo" (fake token) with
  record `demo_project`, tests 15 and 17 ("Add Findings check"), the admin's REST API token, two disabled Triage
  Engine rules with runs and deliveries, one in-app alert, and reporting and dashboard objects.

**Build.**
1. With the dev stack up, run the sidebar-dependent files:
   `./run-integration-test-dev.sh "tests/product_test.py tests/search_test.py tests/notifications_test.py tests/user_test.py tests/notification_webhook_test.py"`
   (the entrypoint splits the value on whitespace: `docker/entrypoint-integration-tests.sh:85-88`). Then run the full
   suite with `./run-integration-tests.sh`.
2. For each failure caused by the rail or palette, change the selector in the test file using the established pattern:
   open a group with `[data-key="<registry key>"] > .dd-nav-group`, or go straight to the page with
   `driver.get(self.base_url + "<path>")`. Change application code only when the shell itself is wrong (for example an
   id that existing tests rely on was dropped; the ids are asserted by
   `unittests/pro/test_shell_nav.py::ShellNavRenderTests.test_rail_keeps_ids_existing_tests_rely_on`).
3. Tagulous: open `/finding/open` and `/test/<id>` in the browser and list the loaded scripts in order
   (`[...document.scripts].map(s => s.src).filter(s => /jquery|select2|tagulous/.test(s))`). If jQuery is loaded twice
   or the select2 adaptor is missing, find which template emits it. When the source is an OSS template or OSS form
   media that this fork did not change (`git diff master -- <file>` is empty), record the finding as upstream with that
   evidence and change nothing. Fix it only when the cause is a Pro file, and then in that Pro file.
4. Dev data: list the records to the owner and wait for approval, then delete each through its own page:
   Upstream connectors (`pro_connectors_upstream`), Triage Engine rules (`pro_rules`), alerts (`alerts`),
   reports (`pro_reporting_generated`, `pro_reporting_templates`) and dashboards (`pro_dashboards`).

**Done when.**
- The five Selenium files of step 1 (`tests/product_test.py`, `tests/search_test.py`, `tests/notifications_test.py`,
  `tests/user_test.py`, `tests/notification_webhook_test.py`) pass under `./run-integration-test-dev.sh`; the full
  `./run-integration-tests.sh` run has no failure caused by the rail or palette (list any other failure with the
  reason it is unrelated).
- `unittests.pro.test_shell_nav` still passes, including
  `ShellNavRenderTests.test_rail_keeps_ids_existing_tests_rely_on`.
- The Tagulous outcome is written in the commit message or PR note with the script list as evidence (upstream, not
  changed; or the Pro file fixed and the error gone on both pages).
- The listed dev records are deleted, or the owner declined.

**Watch for.**
- The rail renders every group collapsed except the one holding the current page, so a test that clicks a rail link
  must open its group first. The palette is a closed `<dialog>`: its input is not interactable until opened.
- Do not "fix" `user_test.py` by making `#id_user_menu` always present: its absence for a standard user is the
  gating the test checks.

## Nav gating conformance (hidden means denied)

**Pro reference.** Pro renders an item only when the account has permission to open the page, the licence includes
it and its feature flag is on (Pro docs, "The Sidebar Menu").

**Current state.** `unittests/pro/test_shell_review.py::ShellNavLinksOpenForEveryRoleTests` proves one direction for
a reader, a staff user and a superuser: every link the rail shows opens (no 4xx, no bounce to login). Nothing proves
the other direction. The `visible=` predicates in `dojo/pro/shell/navigation.py` (`_superuser`, `_admin` = staff or
superuser, `ctx.config("<perm>")`, `_setting("<field>")`) were set as best guesses for pages that did not exist yet,
so an item can be hidden from a user who could open its page.

**Build.**
1. `dojo/pro/shell/services.py`: add (new) `registry_leaves()`, a generator over `navigation.registry()` that yields
   `(section_key, item)` for every non-locked leaf, depth-first, in rail order.
2. New test module `unittests/pro/test_shell_nav_conformance.py`, class `ShellNavHiddenMeansDeniedTests`
   (fixture `dojo_testdata.json`, users as in `ShellNavLinksOpenForEveryRoleTests`). In `setUp`, switch on every
   `System_Settings` field that a `_setting(...)` predicate reads (`enable_calendar`, `enable_questionnaires`,
   `enable_finding_sla`, `enable_jira`, `enable_github`, `enable_webhooks_notifications`), so feature-flag hiding is
   out of the way. For each role: build the nav, collect the shown keys, then for each registry leaf whose first
   `url_names` entry reverses and whose key is not shown, `GET` the URL and require a 403, a 404, or a redirect to the
   login page. One test per role: `test_plain_user_hidden_items_are_denied`, `test_staff_hidden_items_are_denied`,
   `test_superuser_sees_every_reversible_item`.
3. Keep a module-level `HIDDEN_BY_DESIGN = {"<key>": "<reason>"}` for intentional exceptions (for example
   `metrics.dashboard_classic`, hidden while `pro_home` is live). Every entry needs a reason.
4. Fix every mismatch the test reports in `navigation.py` by making `visible=` the exact check the view performs (read
   its decorator, or its `URL_PERMISSIONS` entry in `dojo/authorization/url_permissions.py`). Never widen a view.
5. Extend the module docstring of `navigation.py`: both directions are enforced by `test_shell_review` and
   `test_shell_nav_conformance`.

**Done when.**
- `./run-pro-unittest.sh nav unittests.pro.test_shell_nav_conformance unittests.pro.test_shell_review unittests.pro.test_shell_nav` passes.
- Every Pro page added by the other entries of this section passes both tests without new `HIDDEN_BY_DESIGN` entries.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Some OSS views answer a denied user with a redirect and a message rather than a 403. Accept that only when the
  redirect leaves the page (Location differs from the requested path); a 200 is always a mismatch.
- Leaves that need an object id are never nav targets (`NavContext.url_permitted` returns False for `object`
  checks); do not add any.

## Tests list (`/test/all`)

**Pro reference.** Route `/ui/test/all`. Rail: EXPLORE › **Tests** (`fa-vial-virus`), a top-level leaf between
Engagements and Findings, no tag; the palette lists it under "Explore". Pro's docs: the list has a **New Test** button
at the top, and creating a test requires choosing an existing Engagement. The page body was not captured, so use:
- Breadcrumb house › **All Tests**. Header card: icon `fa-vial-virus`, title "All Tests", subtitle
  "Every test you can see, across all assets." (not captured), action "+ New Test" (primary, `fa-plus`).
- Standard list chrome (see the top of this section).
- Columns, in order (Pro's naming style from its asset and finding lists): `⋮` | **ID** | **TEST** (title, or the
  test type name when the title is blank; links to `view_test`) | **TEST TYPE** | **ENGAGEMENT** (links to
  `view_engagement`) | **ASSET** (links to `view_product`) | **ENVIRONMENT** | **LEAD** | **TARGET START** |
  **TARGET END** | **ACTIVE FINDINGS** (count) | **TAGS**. Hidden by default: **CREATED**, **UPDATED**. Dates render
  as Pro does elsewhere ("Oct. 22, 2026").
- Filters: Test Type (multi, Include/Exclude), Asset (multi over the user's assets), Environment (multi), Lead
  (multi), Engagement (text contains), Target Start and Target End (date: "Date is", "Date is before", "Date is
  after"), Active Findings (number), Tags (text contains). Sort on every column except TAGS. Default order: TARGET
  START descending, then ID descending.
- Row menu: View Test; Edit Test (when the user may edit the test); Delete Test (when the user may delete it; links to
  the OSS confirmation page).
- "+ New Test" opens a dialog titled "New Test" with one field, "Engagement*" (a searchable select of the engagements
  where the user may add tests), and buttons Cancel and Continue. Continue goes to the OSS add-tests form for that
  engagement. The button is hidden when the user may add tests to no engagement.
- Empty state: "No tests found." With filters applied: "No tests match these filters." plus a Clear Filters button.

**Current state.** OSS has no global test list: `dojo/test/ui/urls.py` only has per-test routes (`view_test`,
`edit_test`, `delete_test`, ...), and tests are otherwise listed inside an engagement. Creation is
`add_tests` (`engagement/<eid>/add_tests`, guarded in `dojo/authorization/url_permissions.py:70` by
`("object", Engagement, "add", "eid")`). The scoped queryset is `dojo.test.queries.get_authorized_tests(permission)`
with `Permissions.Test_View`; quick search already uses it (`dojo/pro/shell/queries.py::_search_tests`).

**Build.**
1. `dojo/pro/explorer/queries.py`: add `TEST_FIELDS` (public column key → ORM lookup, the whitelist the filters use)
   and `test_rows(user, *, search="", conditions=(), order=None)`. Base it on
   `get_authorized_tests(Permissions.Test_View)` inside `crum.impersonate(user)` (as `quick_search` does), with
   `select_related("engagement__product", "test_type", "lead", "environment")`, `prefetch_related("tags")` and
   `annotate(active_findings=Count("finding", filter=Q(finding__active=True), distinct=True))`. Keyword search matches
   title, test type name, engagement name and asset name. Return `(queryset, order)` like `vulnerability_rows`.
2. `dojo/pro/explorer/queries.py`: add `test_add_engagements(user, search="", limit=50)` over
   `get_authorized_engagements(Permissions.Test_Add)` (active engagements first, then by name).
3. `dojo/pro/explorer/ui/views.py`: `tests_list` (`@login_required`, `@require_GET`): columns via `filtering.Column`,
   `parse_columns`, `_sort_links`, `_search`, `_int` and `PAGE_SIZES` from `dojo/pro/explorer/constants.py`, a
   `Paginator`, and the row menu flags from two queries per page: the editable ids
   `get_authorized_tests(Permissions.Test_Edit).filter(id__in=page_ids)` and the same with `Permissions.Test_Delete`.
   `tests_engagement_options` (`@login_required`, `@require_GET`, `?q=`) returns JSON
   `{results: [{id, name, asset, url}]}` from `test_add_engagements`, where `url` is `reverse("add_tests", args=[id])`.
4. `dojo/pro/explorer/ui/urls.py`: `path("test/all", views.tests_list, name="pro_tests")` and
   `path("test/all/engagements", views.tests_engagement_options, name="pro_tests_engagement_options")`.
5. New template `dojo/templates/pro/explorer/tests_list.html` extending `pro/base_pro.html`, built from
   `_table_tools.html`, `_th.html`, `_column_filter.html` and `_pager.html`; the New Test dialog is a
   `<dialog class="dd-dialog">` that loads options with `DDPro.fetchJSON`; Continue navigates to the chosen option's `url` (never build the URL from an id
   client-side).
6. Nav: in `navigation.py::_explore()`, add `NavItem("tests", _("Tests"), "fa-vial-virus", ("pro_tests",))` between
   `engagements` and `findings`.
7. Tests: new `unittests/pro/test_explorer_tests_list.py`.

**Done when.**
- `pro_tests` returns 200 for a superuser and for a reader with one asset; the reader sees only that asset's tests;
  `pro_tests_engagement_options` lists only engagements the user may add tests to; an anonymous request redirects to
  login.
- Tests in `test_explorer_tests_list.py` pass: `test_reader_sees_only_authorized_tests`,
  `test_filters_and_sorting`, `test_active_findings_count_is_exact`, `test_new_test_hidden_without_add_permission`,
  `test_engagement_options_are_scoped`, `test_get_only` (POST is 405 and the request writes nothing),
  `test_query_count_is_bounded` (same `assertNumQueries` for 1 and 25 tests).
- ACTIVE FINDINGS equals `Finding.objects.filter(test=t, active=True).count()` for every row.
- The rail shows EXPLORE › Tests for every signed-in user; the conformance tests pass.
- The page matches the layout above in light and dark themes; ruff, check and makemigrations are clean.

**Watch for.**
- `get_authorized_tests` reads the current user from crum; outside a request (tests, the JSON helper) wrap it in
  `impersonate(user)` or it silently returns another user's scope.
- Pro URLs are included before OSS URLs (`dojo/urls.py:174`): `test/all` must stay a literal path, never a pattern
  that could swallow `test/<id>`.

## Risk Acceptances list (`/risk-acceptance/all`)

**Pro reference.** Route `/ui/risk-acceptance/all`. Rail: ACT › **Risk Acceptances** (`fa-circle-check`), a top-level
leaf after Remediation Center. Pro's docs: an "All Risk Acceptances" table of the Full Risk Acceptance records in
chronological order; it is separate from Findings › Risk Accepted (the findings in that state). Captured on Pro's My
Work page (Risk Acceptances tab), the table's columns and row contract are:
- Columns: `⋮` | **ID** | **Risk Acceptance** (name, link) | **Security Recommendation** (the choice label, e.g.
  "Accept: Risk Acknowledged b…", ellipsised) | **Decision** | **Host** | **Owner** | **Assignees** | **Accepted By** |
  **Expiration** | **Accepted Findings** (count) | **Notes** (count).
- Row: `{id, name, recommendation: "A", decision: "A", accepted_findings_count, accepted_by, expiration_date: epoch
  ms, is_expired, owner, assignees: [], workflow_state: "active", finding_hosts}`.
- Expired rows show an **Expired** tag next to the expiration date. The Host column lists each host of the accepted
  findings once; its filter matches a substring, so `example.com` also returns subdomains.
- Toolbar: standard list chrome plus **New Risk Acceptance** (two steps in Pro: the record's data, then choosing
  findings).
- Row menu: **Expire Risk Acceptance** on a live record (findings are reactivated per its settings) and **Reinstate
  Risk Acceptance** on an expired one (findings accepted again; it expires after the "Risk Acceptance Form Default
  Days" setting). Both ask for confirmation and need the same permission as editing. Edit and Delete are on the
  record's own page.
- Use: breadcrumb house › **All Risk Acceptances**; header icon `fa-circle-check`, title "All Risk Acceptances",
  subtitle "Accepted risk with an owner, an expiry and the findings it covers." (not captured). Empty state "No risk
  acceptances found."

**Current state.** OSS has no global list; risk acceptances hang off engagements. Routes (all in
`dojo/engagement/ui/urls.py`): `view_risk_acceptance(eid, raid)`, `add_risk_acceptance(eid)`,
`expire_risk_acceptance(eid, raid)` and `reinstate_risk_acceptance(eid, raid)` (both `@require_POST`, guarded by
`("object", Engagement, "edit", "eid")` in `dojo/authorization/url_permissions.py:78-79`; reinstate also requires
`product.enable_full_risk_acceptance`; both honour `return_url` through `dojo.utils.redirect_to_return_url_or_else`).
Model `dojo/risk_acceptance/models.py::Risk_Acceptance` (`recommendation`, `decision`, `accepted_by`, `owner`,
`expiration_date`, `expiration_date_handled`, `accepted_findings`, `notes`, `created`); scoped query
`dojo.risk_acceptance.queries.get_authorized_risk_acceptances(Permissions.Risk_Acceptance)`. My Work already renders an
owner-only variant: `dojo/pro/insights/ui/views.py::_my_risk_acceptances` and the `risk` tab of
`dojo/templates/pro/insights/my_work.html`.

**Build.**
1. `dojo/pro/explorer/queries.py`: `RISK_ACCEPTANCE_FIELDS` and `risk_acceptance_rows(user, *, search="",
   conditions=(), order=None)` on `get_authorized_risk_acceptances(Permissions.Risk_Acceptance)` (inside
   `impersonate(user)`), `select_related("owner")`, annotations `accepted_count=Count("accepted_findings",
   distinct=True)`, `notes_count=Count("notes", distinct=True)`, `eid=Min("engagement__id")`, and
   `is_expired` as `Q(expiration_date__lte=now)`. Default order: `-created`, then `-id` (chronological, newest first).
   The field map whitelists at least `decision` (multi), `recommendation` (multi), `expiration` (date, →
   `expiration_date`), `expired` (bool, → the `is_expired` annotation), `expiration_handled` (bool, → an `is_handled`
   annotation that is true when `expiration_date_handled` is set), `owner` and `host`; the Command Center outcome drills in
   `analytics.md` ("Drill breadcrumbs and risk-acceptance drills") link here with `decision`, `expiration`,
   `expired` and `expiration_handled` parameters.
2. `risk_acceptance_hosts(ra_ids)`: one query for the page,
   `LocationFindingReference.objects.filter(finding__risk_acceptance__in=ra_ids, location__url__isnull=False)
   .values_list("finding__risk_acceptance", "location__url__host").distinct()`, grouped into `{ra_id: [hosts]}`.
   The Host filter is a subquery on the same path with `icontains`.
3. `dojo/pro/explorer/ui/views.py::risk_acceptances_list` (`@login_required`, `@require_GET`) with the columns above
   except **Assignees** (no OSS data; it belongs to Pro's Risk Acceptances 2.0 review workflow, see "Deliberately not
   planned"). Per row compute `can_edit` from one query: the engagement ids on the page intersected with
   `get_authorized_engagements(Permissions.Engagement_Edit)`.
4. Row menu items are forms that POST to the OSS routes (`expire_risk_acceptance` / `reinstate_risk_acceptance` with
   `eid`, `raid`) with `{% csrf_token %}` and `return_url` set to the current list URL; confirm in a
   `<dialog class="dd-dialog">` (pattern: `dojo/templates/pro/connectors/upstream_records.html:139-168`) ("Expire this risk acceptance? Its findings will be reactivated according to its settings." / "Reinstate this risk
   acceptance? Its findings will be accepted again."). Show Reinstate only when the product has
   `enable_full_risk_acceptance`.
5. **New Risk Acceptance**: the same engagement-picker dialog as New Test, listing
   `get_authorized_engagements(Permissions.Engagement_Edit)` for products with `enable_full_risk_acceptance`, then
   linking to `add_risk_acceptance` for the chosen engagement (OSS's form covers both of Pro's steps). Serve the options
   from `risk_acceptances_engagement_options`.
6. Routes in `dojo/pro/explorer/ui/urls.py`: `path("risk-acceptance/all", ..., name="pro_risk_acceptances")`,
   `path("risk-acceptance/all/engagements", ..., name="pro_risk_acceptances_engagement_options")`.
7. New template `dojo/templates/pro/explorer/risk_acceptances_list.html` (same partials as the Tests list).
   Recommendation and Decision render their choice labels; Expiration renders the date plus the Expired tag
   (`dd-tag--neutral`), or "Never" when null.
8. Nav: in `navigation.py::_act()`, add `NavItem("risk_acceptances", _("Risk Acceptances"), "fa-circle-check",
   ("pro_risk_acceptances",), active_for=("view_risk_acceptance",))` after `remediation`.
9. Point My Work's "My Risk Acceptances" query at the same scoped helper (filtered by `owner=user`) so the two pages
   cannot disagree.

**Done when.**
- `pro_risk_acceptances` returns 200 for a superuser and for a reader with one asset, and the reader sees only that
  asset's risk acceptances; a reader without the Risk_Acceptance permission on an asset does not see its records.
- Tests in new `unittests/pro/test_explorer_risk_acceptances.py` pass: `test_reader_sees_only_authorized_records`,
  `test_hosts_listed_once_and_filter_matches_subdomains`, `test_expired_flag_and_never`, `test_expire_and_reinstate_go_through_oss_routes`
  (POST to the OSS route with `return_url` lands back on the list; a user without edit gets 403 and nothing changes),
  `test_actions_hidden_without_edit`, `test_get_only`, `test_query_count_is_bounded` (1 vs 25 records, with hosts).
- Accepted Findings and Notes counts equal the related counts for every row.
- The rail shows ACT › Risk Acceptances; the conformance tests pass; the page matches the layout above in both themes;
  ruff, check and makemigrations are clean.

**Watch for.**
- A finding is only status-changed through `dojo.risk_acceptance.helper.expire_now` / `reinstate`, which the OSS
  routes call; the list never changes findings itself.
- `Risk_Acceptance` reaches its product through `engagement` (a reverse M2M): annotate `Min("engagement__id")`
  rather than joining per row, as My Work does.

## Feature Flags (`/settings/feature-flags`)

**Owner decision (2026-11-18, PRO-FEATURE-MAP.md Q18): excluded.** The fork builds no Feature Flags page and no
per-feature flags; the Build steps below are not to be done. Where a Pro flag would switch a feature on or off, that
switch is a superuser-only setting on the feature's own settings page (or, for a feature with no settings page, on
System Settings in the Pro shell), with the default the owner answer names. The first such setting is Restrict Triage
Engine Emails to DefectDojo Users, on the Triage Engine Settings page (`pro_rule_settings`).

**Captured on the 3.5.101 demo (2026-11-17, `/tmp/gemini-r4/pro-features/part-b.md`).** The page lists **67 flags in
7 areas**: Findings and Triage 13, Assets and Locations 14, Compliance and Regulatory 11, Connectors and Ingestion 6,
AI and MCP 8, Interface and Workspace 8, System and Support 7. 65 are on; the two off are `inbound_webhooks` and
`supply_chain_package_analysis`. Badges seen: NEW, BETA, Experimental, Potential Data Loss, Cannot Be Disabled, Removes
a Safeguard When Off. Two panels are embedded in the page: Custom Fields "Convert Existing Metadata" and Locations "Data
Migrations". The text below predates the capture.

**Pro reference** (Pro docs; written before the page was captured). Route `/ui/settings/feature-flags`. Rail: SETTINGS ›
**Feature Flags** (`fa-toggle-on`, tag NEW), a top-level leaf directly under All Settings. Settings hub: the first
tile of the System group, "Turn optional features on or off for this instance." Superusers only; nobody else sees the
item or the page.
- Layout: header (title "Feature Flags"); a search box that filters entries by name or description; one entry per
  feature with its name (plus a BETA tag where it applies), a description, a documentation link and a toggle.
- A toggle applies immediately; there is no save button. Other users see the change on their next page load. A
  one-way change asks for confirmation first.
- Badges on an entry: "Restart Recommended" / "Restart Required" (only while a restart is pending), "Managed by
  DefectDojo", "Unavailable on This Deployment", "Cannot Be Disabled" (on and one-way), "Managed by deployment" (set
  through the environment; read-only in the UI).
- Turning a flag off removes the related menu entries and changes no data.
- Read-only API for any signed-in user: `GET /api/v2/defectdojo_information/feature_flags/` returns each flag's state.
- Pro flags with a counterpart in this fork: Calendar (on by default), Celery Status (off by default), Locations
  (one-way: "Cannot Be Disabled" once on), Organization / Asset Relabeling (restart needed for some surfaces),
  Remediation Center (BETA), Root Cause Correlation, Triage Engine (BETA), Dashboards 2.0, Scan Cadence Assurance
  (BETA), PCI DSS (BETA), Regulatory Profile (BETA).

**Current state.** No page. Instance switches live on the OSS System Settings page (`system_settings`, superuser) as
`System_Settings` booleans (`dojo/system_settings/models.py`), and deployment switches are environment settings
(`V3_FEATURE_LOCATIONS`, `ENABLE_V3_ORGANIZATION_ASSET_RELABEL`, `ENABLE_AUDITLOG`, `FEATURE_FINDING_GROUPS` in
`dojo/settings/settings.dist.py`). The rail already hides items by setting through `_setting("<field>")` in
`navigation.py`. Pro apps have no on/off switch.

**Build.**
1. `dojo/pro/shell/flags.py` (new): a declarative list of `Flag(key, label, description, doc_url, kind, field_or_setting,
   tag)`. `kind` is `settings` (a `System_Settings` boolean, toggled here) or `deployment` (a Django setting, read-only,
   badge "Managed by deployment"). First slice:
   - `settings`: Calendar (`enable_calendar`, "Show the engagement and test calendar."), Surveys
     (`enable_questionnaires`, "Questionnaires attached to engagements."), Finding Groups (`enable_finding_groups`,
     "Group related findings and push them to issue trackers together."; shows "Unavailable on This Deployment" when
     `FEATURE_FINDING_GROUPS` is off), Benchmarks (`enable_benchmark`, "Application security verification benchmarks
     per asset."), Checklists (`enable_checklists`, "Checklists on engagements."), Asset Grades
     (`enable_product_grade`, "A letter grade per asset, computed from its findings."), Similar Findings
     (`enable_similar_findings`, "Similar findings on the finding page."), Service Level Agreements
     (`enable_finding_sla`, "Remediation deadlines on findings.").
   - `deployment`: Locations (`V3_FEATURE_LOCATIONS`, env `DD_V3_FEATURE_LOCATIONS`), Organization / Asset Relabeling
     (`ENABLE_V3_ORGANIZATION_ASSET_RELABEL`), Audit Log (`ENABLE_AUDITLOG`). The entry names the environment variable.
   - Integrations with their own validation (Jira needs a webhook secret: `SystemSettingsForm.clean`) stay on the
     System Settings page and are not listed.
2. `dojo/pro/shell/services.py`: `feature_flags()` returns the entries with their current state (one
   `System_Settings` read); `set_feature_flag(key, enabled, user)` refuses `deployment` flags, loads
   `System_Settings.objects.get(no_cache=True)`, sets the field and saves with `update_fields=[field]`.
3. `dojo/pro/shell/ui/views.py`: `feature_flags_page` (`@login_required`, superuser or 403, `@require_GET`) and
   `feature_flag_toggle` (`@login_required`, superuser or 403, `@require_POST`, CSRF; body `enabled=true|false`; JSON
   `{key, enabled}` or a redirect back for the no-JS form). Routes: `re_path(r"^settings/feature-flags$", ...,
   name="pro_feature_flags")`, `re_path(r"^settings/feature-flags/(?P<key>[a-z_]+)$", ..., name="pro_feature_flag_toggle")`.
4. New template `dojo/templates/pro/shell/feature_flags.html`: header (icon `fa-toggle-on`, title "Feature Flags",
   subtitle "Turn optional features on or off for this instance."), a "Search feature flags" input (client-side filter,
   like the settings hub's `shell-settings.js`), one card per group ("Features", "Managed by deployment"), rows with
   name, tag, description, "Documentation" link (only when `doc_url` is set), badge, and a switch (a real
   `<button role="switch" aria-checked>` inside a POST form; move the `.pro-rules-switch` styles from
   `dojo/templates/pro/rules/_styles.html` into a shared `dd-switch` component in `components/tailwind.css` (new) and
   use it in both places; JS upgrades it to a fetch and a toast "Calendar turned
   off."). On success the page reloads the rail (`location.reload()`), because the menu changes.
5. Read-only API in `dojo/pro/shell/api/`: a `ViewSet` with `list` only, `IsAuthenticated`, returning
   `[{key, label, enabled, managed_by: "settings"|"deployment"}]`; register it in `dojo/pro/shell/api/urls.py::add_urls`
   at prefix `defectdojo_information/feature_flags`.
6. Nav: `NavItem("feature_flags", _("Feature Flags"), "fa-toggle-on", ("pro_feature_flags",), tag=TAG_NEW,
   visible=_superuser, description=_("Turn optional features on or off for this instance."), hub_group="system")` as
   the second item of `_settings()`. `settings_hub` skips top-level leaves today; add a `hub_group` field to `NavItem`
   (new) and make `settings_hub` list such a leaf first in that group (Pro's hub shows it as the System group's first
   tile).
7. Owner decision (Pro app flags): if approved, add `kind="pro"` backed by a new side table
   `pro_shell.FeatureFlag(key unique, enabled, updated_by FK Dojo_User null, updated_at)`, a cached
   `NavContext.flag(key)` used by `visible=` predicates, and a `pro_feature_required(key)` view decorator that returns
   404 when the flag is off. Candidates: Remediation Center, Root Cause Correlation, Triage Engine, Dashboards 2.0,
   Scan Cadence Assurance, Celery Status.

**Done when.**
- `pro_feature_flags` returns 200 for a superuser, 403 for staff and readers; `pro_feature_flag_toggle` returns 403 for
  non-superusers, 405 for GET, 403 without a CSRF token, 400 for an unknown key and for a `deployment` flag.
- Tests in new `unittests/pro/test_shell_feature_flags.py` pass: `test_superuser_only`, `test_toggle_writes_the_setting`
  (Calendar off: `System_Settings.enable_calendar` is False and the rail no longer shows Calendar),
  `test_deployment_flags_are_read_only`, `test_get_has_no_writes`, `test_api_lists_flags_for_any_user`,
  `test_toggle_uses_a_fresh_settings_instance` (no "read-through cache" error).
- The API schema snapshot is updated for the new endpoint (`unittests.test_schema_snapshot` passes).
- The rail shows SETTINGS › Feature Flags with the NEW tag for superusers only; the hub lists it first under System.
- The page matches the layout above in both themes; ruff, check and makemigrations are clean.

**Watch for.**
- `System_Settings.objects.get()` returns a cached snapshot that refuses to save
  (`dojo/system_settings/models.py:354-365`): always load with `no_cache=True` before writing.
- The shell's per-request query budget (`test_shell_review.test_shell_state_query_budget`, at most 6) must not grow:
  Pro flags, if added, are read once per request and cached.

## Email settings (`/settings/email`)

**Pro reference** (Pro docs and hub; the page was captured on the 3.5.101 demo on 2026-11-17). Route
`/ui/settings/email`. Rail: SETTINGS › System › **Email** (`fa-envelope`), after Login Banner. Hub tile (System group):
"The SMTP server DefectDojo sends notifications and reports through." The capture shows an editable "Email Settings"
form (Host*, User Name, Password, Port*, Use TLS, Use SSL), a history link, and **Submit** and **Test Connection**, on a
cloud demo; this contradicts the earlier note that Pro shows the page only on on-premise instances.

**Current state.** No page. SMTP is configured by the deployment: `EMAIL_CONFIG = env.email_url("DD_EMAIL_URL", ...)`
in `dojo/settings/settings.dist.py` sets `EMAIL_BACKEND`, `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`,
`EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS`, `EMAIL_USE_SSL`. The from address and the notification switches are
`System_Settings.email_from`, `enable_mail_notifications` and `mail_notifications_to`, edited on the OSS System
Settings page; notification mail is sent by `dojo/notifications/helper.py` (`send_mail_notification`).

**Build** (first slice: honest read-only view plus a test send).
1. `dojo/pro/governance/services.py`: `email_configuration()` returns `{backend, host, port, security ("STARTTLS",
   "SSL/TLS" or "None"), username or None, password_set: bool, from_address, timeout or None, delivers: bool}`, where
   `delivers` is False for the console, locmem, dummy and filebased backends. The password value never leaves the
   function.
2. `dojo/pro/governance/tasks.py`: `send_test_email(user_id)` (Celery) sends one message with
   `django.core.mail.send_mail` to that user's address from `System_Settings.email_from`, and records the outcome with
   `record_event(source=Source.NOTIFICATION, operation="email.test", status=..., summary=..., actor=user,
   detail={"error": str(exc)})` (the summary never carries server credentials; `record_event` redacts `detail`).
3. `dojo/pro/governance/ui/views.py`: `email_settings` (`@login_required`, superuser or 403, `@require_GET`) and
   `email_test` (`@login_required`, superuser or 403, `@require_POST`, CSRF; dispatches the task, then a success
   message "Test email queued. Its result appears in Diagnostics." and a redirect back). Routes:
   `path("settings/email", ..., name="pro_settings_email")`, `path("settings/email/test", ...,
   name="pro_settings_email_test")`.
4. New template `dojo/templates/pro/governance/email_settings.html`: header (icon `fa-envelope`, title "Email", subtitle
   "The SMTP server DefectDojo sends notifications and reports through."). When `delivers` is False, a warning banner
   "Email is not configured to send: messages are written to the log instead." Card **SMTP Server** (read-only rows:
   Backend, Host, Port, Security, Username, Password "Set" / "Not set", Timeout; foot note "Set by the deployment
   through DD_EMAIL_URL."). Card **Sending** (From Address, Email Notifications On/Off, Notification Recipients, and a
   link "Edit in System Settings" to `system_settings`). Card **Test** (recipient = the signed-in user's address,
   button "Send Test Email"; disabled with "Add an email address to your profile to send a test." when the user has
   none; link "View results in Diagnostics" to `pro_diagnostics`).
5. Nav: `NavItem("system.email", _("Email"), "fa-envelope", ("pro_settings_email",), visible=_superuser,
   description=_("The SMTP server DefectDojo sends notifications and reports through."))` after
   `system.login_banner`.
6. Owner decision (UI-managed SMTP): if approved, add `pro_governance.EmailServer` (singleton; host, port, security,
   username, password encrypted with `dojo_crypto_encrypt` and write-only, from address, enabled) and a custom email
   backend `dojo.pro.governance.mail.ProEmailBackend` that uses those values when enabled and falls back to the
   deployment's; switching `EMAIL_BACKEND` to it is one `Pro:` line in `settings.dist.py`.

**Done when.**
- `pro_settings_email` returns 200 for a superuser and 403 for staff and readers; `pro_settings_email_test` returns
  403 for non-superusers, 405 for GET and 403 without CSRF.
- Tests in new `unittests/pro/test_governance_email.py` pass: `test_page_never_renders_the_password`,
  `test_not_sending_backend_shows_the_warning`, `test_test_email_is_dispatched_not_sent_inline`,
  `test_test_email_task_sends_and_records_an_event` (locmem backend: `mail.outbox` has one message; a
  `DiagnosticEvent` exists), `test_get_has_no_writes`, `test_superuser_only`.
- The rail shows SETTINGS › System › Email for superusers; the hub lists it last in System with Pro's copy.
- Layout as above in both themes; ruff, check and makemigrations are clean.

**Watch for.**
- `send_mail` blocks on the SMTP server: only the Celery task sends; the view never does.
- The default `DD_EMAIL_URL` is `smtp://user@:password@localhost:25`: show exactly what is configured, and let the test
  send reveal whether it works.

## Scan Cadence (`/scan-cadence`)

**Pro reference** (Pro docs "Scan Cadence Policies" and the changelog; the page was captured on the 3.5.101 demo on
2026-11-17: "Track whether assets are scanned within their required interval.", a Policies table (Policy, Scope,
Interval (Days), Enabled; New Policy), an Asset Status table (Asset, Status, Last Scan (UTC), Evaluated (UTC); All
Statuses filter) and Download Attestation (xlsx)). Route `/ui/scan-cadence`. Rail: SETTINGS › Operations › **Scan Cadence** (`fa-calendar-check`), after Usage Logs. Hub tile
(Operations group): "Scan cadence policies, asset status and dated attestations." Pro gates it behind the "Scan Cadence
Assurance" (BETA) flag and also offers a dashboard widget.
- **Access**: a global Maintainer or Owner (and superusers) can create and change policies. Everyone else sees the
  statuses and attestation rows for the assets they can view.
- **Policy**: Name; a scope with exactly one selector populated — all assets, one organization, one regulation, one
  business criticality, or one asset; "Only Critical or Important Functions" (narrows the scope to assets marked as
  supporting a critical or important function; when that profile flag is unavailable, High and Very High business
  criticality is the fallback); Test Types (optional; any selected type qualifies; empty means any test qualifies);
  Interval (days); Grace Period (days).
- **Status** per policy and asset: **Compliant** (the last qualifying test is within the interval), **Due** (after the
  interval, within the grace period), **Overdue** (beyond the grace period), **Never Scanned** (no qualifying test;
  separate from overdue and never alerts). A test's time is its target start (creation time if absent); future
  timestamps do not count.
- **Evaluation** runs hourly. When an asset first becomes overdue, one asset-scoped alert is sent; a new qualifying
  test clears the overdue timestamp. Operators can force it with `python manage.py evaluate_scan_cadence`.
- **Attestation**: pick a policy, a start date and an end date, download XLSX or CSV. Dates are inclusive UTC calendar
  days; an end date of today runs to the generation time; future dates are rejected. The header holds the requesting
  user, generation time, exact window boundaries, the full policy definition and the method. One row per in-scope
  asset the user can view, including assets with no scans: policy, interval, asset name, criticality,
  critical-function flag, qualifying test count, first and last qualifying test timestamps, longest gap, whether the
  gap exceeds the interval, current status. It uses the current policy and test records (it cannot reconstruct deleted
  tests or past policy revisions) and is a dated export, not digitally signed.
- Page layout (not captured; use): header (icon `fa-calendar-check`, title "Scan Cadence", subtitle "Scan cadence
  policies, asset status and dated attestations."); a KPI row of four tiles (Compliant, Due, Overdue, Never Scanned;
  counts over the viewer's assets); three tabs: **Status** (standard list: ASSET, ORGANIZATION, POLICY, LAST
  QUALIFYING SCAN, DAYS SINCE, STATUS tag; filters Policy, Organization, Status), **Policies** (list with "+ New
  Policy" for maintainers; columns NAME, SCOPE, TEST TYPES, INTERVAL, GRACE PERIOD, ASSETS IN SCOPE, ENABLED; row menu
  Edit, Disable/Enable, Delete), **Attestations** (form: Policy*, Start Date*, End Date*, Format XLSX | CSV, button
  "Generate Attestation"). Status tags: Compliant green, Due amber, Overdue red, Never Scanned neutral.

**Current state.** Nothing exists. Inputs are all in OSS: `Test.target_start` (non-null in OSS), `Test.test_type`,
`Product.business_criticality` (`"very high"`, `"high"`, ...), `Product.regulations` (M2M `dojo.Regulation`),
`Product.prod_type`. There was no regulatory profile in this fork, so "Only Critical or Important Functions" used
Pro's fallback (High and Very High). Since the Regulatory Profile (2026-11-21, "Compliance records" below), it reads the
profile's critical-function flag while a superuser has profiles enabled, and keeps the fallback while they are off. Building blocks: `create_notification(event="other", ...)` as used by
`dojo/pro/remediation/services.py:667`; `register_post_import` in `dojo/pro/hooks.py`; `record_event` in
`dojo/pro/diagnostics/services.py`; spreadsheet safety helpers in `dojo/utils_spreadsheet.py` (`as_text_cell`,
`store_cells_as_text`); `openpyxl` is a dependency.

**Build.**
1. New app `dojo/pro/compliance/` (label `pro_compliance`, verbose name "Pro: Compliance"), built like
   `dojo/pro/governance/`: `apps.py` (registers the post-import handler in `ready()`), `models.py`, `admin.py`,
   `constants.py`, `queries.py`, `services.py`, `tasks.py`, `migrations/`, `ui/urls.py`, `ui/views.py`,
   `api/urls.py` (`add_urls(router)` returning the router). Add `"dojo.pro.compliance"` to `INSTALLED_APPS` after
   `dojo.pro.reporting` and `"compliance"` to `PRO_APPS` in `dojo/pro/urls.py`.
2. Models:
   - `ScanCadencePolicy`: `name`, `scope` (choices `all`, `organization`, `regulation`, `criticality`, `asset`),
     `product_type` FK `dojo.Product_Type` null, `regulation` FK `dojo.Regulation` null, `business_criticality`
     (Product's choices) blank, `product` FK `dojo.Product` null, `critical_functions_only` bool,
     `test_types` M2M `dojo.Test_Type` blank, `interval_days` (1–3650), `grace_days` (0–3650), `enabled`,
     `created_by` FK `dojo.Dojo_User` null, `created`, `updated`. A `CheckConstraint` per scope value requires its
     selector and forbids the others.
   - `ScanCadenceStatus`: `policy` FK, `product` FK `dojo.Product`, `status` (`compliant`, `due`, `overdue`,
     `never_scanned`), `last_scan_at` null, `overdue_since` null, `alerted_at` null, `evaluated_at`;
     `unique_together (policy, product)`; index on `(product, status)`.
3. `queries.py`: `products_in_scope(policy)` (one queryset per scope; `critical_functions_only` adds
   `business_criticality__in=("very high", "high")`); `last_qualifying_scans(policy, products, now)` — one aggregate
   `Test.objects.filter(engagement__product__in=..., target_start__lte=now[, test_type__in=...])
   .values("engagement__product").annotate(last=Max("target_start"))`; `visible_statuses(user)` joined to
   `get_authorized_products(Permissions.Product_View)`; `status_counts(user)` in one aggregate.
4. `services.py`: `classify(last_scan_at, interval_days, grace_days, now)` (pure function);
   `evaluate_policy(policy, now)` with bulk create/update of `ScanCadenceStatus`, setting `overdue_since` on the first
   transition into overdue and clearing it when a qualifying test appears; first-overdue alert through
   `create_notification(event="other", title=..., description=..., url=<status tab filtered to the asset>,
   product=product)`; `build_attestation(user, policy, start, end, fmt)` returning bytes (CSV via `csv` with
   `as_text_cell`; XLSX via `openpyxl` with `store_cells_as_text`); longest gap computed in Python over the window's
   ordered qualifying timestamps (window start and end count as boundaries).
5. `tasks.py`: `evaluate_scan_cadence()` (all enabled policies; one `record_event(source=Source.SCHEDULING,
   operation="scan_cadence.evaluate", ...)` per run with counts) and `evaluate_scan_cadence_for_product(product_id)`.
   Beat entry in the `CELERY_BEAT_SCHEDULE.update({...})` block: `"pro-scan-cadence-evaluate-hourly": {"task":
   "dojo.pro.compliance.tasks.evaluate_scan_cadence", "schedule": crontab(minute=7)}`. Post-import handler: dispatch
   `evaluate_scan_cadence_for_product` for the imported test's product.
6. New management command `dojo/pro/compliance/management/commands/evaluate_scan_cadence.py` runs the evaluation
   synchronously and prints the counts.
7. Views (`ui/views.py`), all `@login_required`: `scan_cadence` (GET; tabs via `?tab=status|policies|attestations`),
   `scan_cadence_policy_add` / `scan_cadence_policy_edit` / `scan_cadence_policy_toggle` /
   `scan_cadence_policy_delete` (POST for writes; maintainers only: superuser or
   `user_has_global_permission(user, Permissions.Product_Edit)`), `scan_cadence_attestation` (POST; any user, rows
   limited to their assets; the response is a file download, `Content-Disposition` with the policy slug and dates).
   Routes: `scan-cadence` (`pro_scan_cadence`), `scan-cadence/policies/add` (`pro_scan_cadence_policy_add`),
   `scan-cadence/policies/<int:pk>` (`pro_scan_cadence_policy_edit`), `scan-cadence/policies/<int:pk>/toggle`,
   `scan-cadence/policies/<int:pk>/delete`, `scan-cadence/attestation` (`pro_scan_cadence_attestation`).
8. New templates `dojo/templates/pro/compliance/scan_cadence.html` and `_policy_form.html` (policy form in a drawer:
   `DDPro.drawer.open(url)` with an HTML fragment); list partials from `dojo/templates/pro/explorer/`.
9. Nav: `NavItem("operations.scan_cadence", _("Scan Cadence"), "fa-calendar-check", ("pro_scan_cadence",),
   description=_("Scan cadence policies, asset status and dated attestations."))` after `operations.usage_logs`,
   visible to every signed-in user (the page scopes its rows).

**Done when.**
- `pro_scan_cadence` returns 200 for a superuser and for a reader with one asset; the reader's KPIs, status rows and
  attestation rows cover only that asset; policy writes return 403 for a reader, 405 for GET, 403 without CSRF.
- Tests in new `unittests/pro/test_compliance_scan_cadence.py` pass: `test_classify_boundaries` (interval end is
  compliant, grace end is due, after is overdue, none is never scanned), `test_future_tests_do_not_count`,
  `test_scope_selectors_and_constraint`, `test_critical_functions_fallback_uses_high_and_very_high`,
  `test_first_overdue_alerts_once_and_new_scan_clears`, `test_post_import_reevaluates_the_product`,
  `test_attestation_rows_scoped_and_include_never_scanned`, `test_attestation_rejects_future_dates`,
  `test_attestation_cells_are_text` (a formula-like asset name is not a formula), `test_evaluate_query_count_is_bounded`
  (same count for 1 and 30 products), `test_get_has_no_writes`, `test_reader_cannot_write_policies`.
- `python manage.py evaluate_scan_cadence` runs; the beat entry is present; each run leaves one Diagnostics event.
- The rail shows SETTINGS › Operations › Scan Cadence; the hub tile uses Pro's copy; layout as above in both themes;
  ruff, check and `makemigrations --check` (new `pro_compliance` migrations only) are clean.

**Watch for.**
- Scan Cadence times a scan from `Test.target_start`, while the rules engine's "On a Missing Scan" trigger
  (`rules-engine.md`) uses `Test_Import.created`; each follows Pro's docs for its own feature. Keep both bases; ask
  the owner before unifying them.
- Evaluate with aggregates per policy, never per asset; the hourly task must stay fast on thousands of assets.
- Never Scanned is not Overdue: no alert, and its own KPI.
- The evaluator writes statuses for every in-scope asset; the views must still filter by the viewer's assets, because
  the status table itself is not scoped.

**Built as (REST API and dashboard widget, 2026-12-14; PROGRESS "Scan Cadence and Ingestion Health REST APIs and
dashboard widgets").** Pro's API, its shapes read from the Pro demo's public v2 OpenAPI schema (3.6.0):
`/api/v2/scan_cadence_policies/` (list with `name__icontains`, create, retrieve, PUT, PATCH, delete; policy writes
need `can_manage`, the page's rule, with the dialog's one-selector scope rule, and dispatch the policy's evaluation),
`/api/v2/scan_cadence_status/` (list filtered by `policy`, `product`, `product_type`, `regulation`, `status`, worst
first; retrieve) and `/api/v2/scan_cadence_status/attestation/` (GET `policy`, `start`, `end`, `format`), in
`dojo/pro/compliance/api/scan_cadence.py`. They are mounted from `compliance/ui/urls.py` through
`dojo/pro/api_routes.py`, not the v2 router (no delete_preview). Reads are the page's scoped queries; lists hold at
most 100 rows. The `scan_cadence` dashboard widget counts the viewer's status rows of enabled policies per status and
lists the most overdue; it is unavailable while no enabled policy is visible to the viewer.

## Command palette: Locations tab

**Pro reference** (captured). Search mode tabs: All · Findings · Assets · Organizations · Engagements · Tests ·
**Locations**. A location row has the `fa-location-dot` icon, the location value with the match in bold, and the
location kind as the right-aligned subtitle (e.g. "code"); contract type `"location"` in `GET /api/vue/search/`
(`{type, id, title, subtitle, severity: null, tags, meta, updated, rank}`; `meta.by_type.location` counts them).

**Current state.** `dojo/pro/shell/constants.py::SEARCH_TYPES` is `("finding", "asset", "organization", "engagement",
"test")`; `dojo/pro/shell/queries.py::_SEARCHERS` has one searcher per type; `shell-palette.js` hard-codes
`SEARCH_TABS` and the `TYPE_ICONS` map (lines 38-42), and `_palette.html:48-50` carries the tab and type labels. Locations
exist (`dojo/location/models.py::Location`: `location_type`, `location_value`, `tags`) with the scoped query
`dojo.location.queries.get_authorized_locations(permission, queryset=None, user=None)`; URL locations open at
`view_endpoint` (`endpoint/<location_id>`).

**Build.**
1. `constants.py`: add `"location"` to `SEARCH_TYPES`.
2. `queries.py`: `_search_locations(q, per_type)` over `get_authorized_locations(Permissions.Location_View)` filtered
   to locations that have a page (`url__isnull=False`), `location_value__icontains=q`, ranked with `_rank_annotation`
   on `location_value`, `prefetch_related("tags")`; rows `{type: "location", id, title: location_value, subtitle:
   location_type, severity: None, tags, meta: {}, updated, rank, url: reverse("view_endpoint", args=[id])}`. Register
   it in `_SEARCHERS`. Skip the type entirely (count 0, no query) when `dojo.location.feature.locations_enabled()`
   is false (the runtime flag the rail and the Attack Surface pages use) or `view_endpoint` does not reverse (its
   routes are mounted only when `settings.V3_FEATURE_LOCATIONS` was set at start-up). When "Attack Surface:
   Locations and URLs" (`remediation-explorer.md`) has shipped, link every location to
   `reverse("pro_location", args=[id])` instead and drop the `url__isnull=False` restriction, so code and other
   location types are searchable too.
3. `shell-palette.js`: add `location` to `SEARCH_TABS` and `TYPE_ICONS` (`fa-solid fa-location-dot`); `_palette.html`:
   `data-tab-location="{% trans 'Locations' %}"` and `data-type-location="{% trans 'Location' %}"`.

**Done when.**
- New tests in `unittests/pro/test_shell_search.py`: `test_locations_are_scoped` (a reader without access to the
  location's product gets no row), `test_locations_link_to_their_page`, `test_locations_skipped_when_feature_off`, and
  `test_query_budget` still passes with the extra type.
- The palette shows the Locations tab and rows in both themes; ruff and check are clean.

**Watch for.** Until `pro_location` exists, only URL locations have a detail page in this fork; returning other kinds
would give rows that cannot open. `test_locations_skipped_when_feature_off` turns the feature off with
`override_settings(V3_FEATURE_LOCATIONS=False)`, which `locations_enabled()` reads live when no resolver is
registered (`dojo/location/feature.py:62`); if a database-backed resolver is registered, patch it too.

## Layout Defaults (`/settings/layout-defaults`)

**Correction (3.5.101 capture, 2026-11-17).** `/ui/settings/layout-defaults` now redirects to **`/ui/settings/defaults`**
(rail label **Defaults**, `fa-object-group`), which has two tabs. **Instance Defaults**: Restrict Layout Customization
("When on, only superusers can create or change dashboards, page layouts, sidebar presets, and table views."), Instance
Landing Page, the default Dashboard, Page Layouts, Sidebar Presets and Table Views ("Configure a Default").
**Default Profiles** (`/ui/settings/default-profiles` redirects to `?tab=profiles`): profiles ranked by drag handle and
assigned per group and per user (columns Rank, Name, Groups, Users, Layout Customization, Description). The UI Defaults
group has three items: Form Configuration, Sidebar Presets, Defaults. The two-tile description below predates the
capture.

**Pro reference** (Pro docs and hub; written before the page was captured). Route `/ui/settings/layout-defaults`. Rail: SETTINGS
› **UI Defaults** (group, `fa-table-cells`) › **Layout Defaults** (`fa-object-group`). Hub group "UI Defaults" (2
tiles), tile copy "Instance-wide defaults for dashboards, page layouts, and table views, and the switch that restricts
customization to them."
- **Restrict Layout Customization** switch: when on, only superusers can create or change dashboards, page layouts,
  table views and pinned sidebar pages; everyone else sees the designated defaults, or the built-in defaults when none
  is set. Personal layouts are kept and come back when the switch is turned off. In Pro the rail also hides pin
  toggles for non-superusers while it is on (`system_settings.restrict_layout_customization`).
- Defaults are chosen from a dropdown of the layouts administrators have shared.

**Current state.** Dashboards exist (`dojo/pro/dashboards/`): `DashboardLayout.is_shared`, `is_global_default`
(one allowed), `services.shared_layouts`, `set_global_default(layout)`, `create_layout`, `save_layout`, `delete_layout`;
views `pro_dashboard_create`, `pro_dashboard_save`, `pro_dashboard_action`. Shell pins are validated in
`dojo/pro/shell/services.py::validate_prefs_patch`. This fork has no saved page layouts or table views.

**Build.**
1. `dojo/pro/shell/models.py`: `UiDefaults` singleton (`restrict_layout_customization` bool, `updated_by` FK
   `dojo.Dojo_User` null, `updated_at`), first migration of `pro_shell`. `services.ui_defaults()` reads it once per
   request (cache on the request like `shell_state`).
2. Page `layout_defaults` (`@login_required`, superuser or 403; GET renders, POST saves with CSRF), route
   `re_path(r"^settings/layout-defaults$", ..., name="pro_layout_defaults")`, template
   `dojo/templates/pro/shell/layout_defaults.html` (new): header (icon `fa-object-group`, title "Layout Defaults", subtitle
   = the hub copy); card **Customization** with the switch "Restrict Layout Customization" and the help text above;
   card **Defaults** with rows "Dashboard" (select of `shared_layouts` plus "Built-in default"; saving calls
   `set_global_default`), "Page Layouts" and "Table Views" (rendered unavailable: "—" with the reason "This edition
   has no saved page layouts." / "... table views.").
3. Enforcement while the switch is on, for non-superusers: `validate_prefs_patch` rejects a `pins` patch
   (`ShellPrefsError("Layout customization is restricted to administrators.")`) and the rail omits pin toggles; the
   dashboards views that create, save, rename, share or delete layouts return 403; the dashboards page loads the
   global default (or the built-in starter) instead of the user's own. Stored personal pins and layouts are left
   untouched.
4. Nav: a new group `NavItem("ui_defaults", _("UI Defaults"), "fa-table-cells", children=(...))` after `system`, with
   `NavItem("ui_defaults.layout", _("Layout Defaults"), "fa-object-group", ("pro_layout_defaults",),
   visible=_superuser, description=<hub copy>)`.

**Done when.**
- `pro_layout_defaults` returns 200 for a superuser and 403 otherwise; POST without CSRF is 403.
- Tests in new `unittests/pro/test_shell_layout_defaults.py`: `test_restricted_user_cannot_pin`,
  `test_restricted_user_cannot_change_dashboards`, `test_superuser_unaffected`, `test_personal_layouts_return_when_off`,
  `test_default_dashboard_select_sets_global_default`, `test_get_has_no_writes`; `test_shell_state_query_budget`
  still passes.
- The hub shows a "UI Defaults" group; layout as above in both themes; ruff, check, makemigrations clean.

**Watch for.** The flag must be enforced on the server (prefs endpoint and dashboard views); hiding buttons alone is
not a restriction.

## Appearance: instance colours, Legacy preset, Legibility

**Pro reference** (captured, `/ui/settings/appearance`). Single column, top to bottom:
1. Breadcrumb house › **Appearance**; the rail opens SETTINGS › System with Appearance active.
2. Info message (`fa-circle-info`): "Choose a theme preset, then adjust any color the Pro UI uses: the primary accent,
   the interface colors for light and dark mode, and the colors for severities, risk categories, grades, and CVSS
   scores." plus a help icon.
3. Card **Theme**: segmented **System** | Light | Dark; caption "This preference is per browser, unlike the
   instance-wide colors below."
4. Card **Theme Preset**: header button "Reset All Colors" (`fa-rotate-left`); segmented **DefectDojo** | Legacy;
   caption "The current DefectDojo brand: warm Dust surfaces in light mode, Deep Midnight in dark, with the brand
   orange accent."
5. Card **Primary Color**: "Reset Primary Color"; one swatch "Primary" (colour picker, "#" addon, hex input such as
   `ff6b35`, monospace).
6. Heading **Interface Colors** (h4): "Editing **dark mode** colors. Switch the Theme above to Light to edit the other
   mode; each mode keeps its own colors."
7. Card **Neutral Palette** ("Reset Neutral Palette"): Neutral Tint (`5b7473`), caption "Preset".
8. Card **Surfaces** ("Reset Surfaces"): App Frame, Page Background, Cards and Panels, Hover and Raised, Borders (each
   with a help icon and caption "Preset" while unchanged).
9. Card **Text**: Body Text, Secondary Text.
10. Card **Components**: Field Background, Field Border, Menus and Dialogs, Menu Hover, Selection, Selection Text.
11. Card **Operational Status**: Healthy, Degraded, Down.
12. Card **Legibility** (read-only, two columns "Light Mode" and "Dark Mode"): each row is a pass icon
    (`fa-circle-check`, green), the label and a monospace ratio. Checks: Body Text on Cards, Secondary Text on Cards,
    Body Text on the Page Background, Navigation Text on the App Frame, Section Labels on the App Frame, Button Text on
    the Primary Color, Primary Color Against the Page (WCAG contrast ratios, e.g. light 8.38, 6.01, 7.82, 13.47, 4.77,
    4.78, 4.70:1).
13. Card **Severity Colors** ("Reset Severity"): Critical, High, Medium, Low, Info; each swatch has a hex input and a
    live preview tag in that colour.
14. Card **Risk Colors**: Urgent, Needs Action, Medium, Low. 15. Card **Grade Colors**: Grade A–D, Grade F.
16. Card **CVSS Score Colors**: None (0.0), Low (0.1 to 3.9), Medium (4.0 to 6.9), High (7.0 to 8.9), Critical (9.0
    to 10.0).
- Data: `GET /api/vue/system_settings/` carries `ui_color_theme: {}` (empty means preset defaults); colours apply by
  overriding tokens on `:root`; the preset maps to `html[data-colorway]`. Hub copy: "Theme colors for severity, risk,
  grade, CVSS, and the primary accent."

**Current state.** P1 is built: `dojo/pro/shell/ui/views.py::settings_appearance` and
`dojo/templates/pro/shell/settings_appearance.html` (Theme card with System/Light/Dark saved to the account through
`pro_shell_prefs`, plus a Preview card); the first-paint theme script is in `dojo/templates/base.html:19-33`. Missing:
the preset, every colour card, Legibility, and the instance-wide storage. The tokens to override exist in
`components/tailwind.css`: `--dd-accent` (and derived `--dd-accent-2`, `--dd-accent-soft`, `--dd-on-accent`),
`--dd-bg`, `--dd-ground`, `--dd-panel`, `--dd-elev`, `--dd-line`, `--dd-text`, `--dd-muted`, `--dd-field-bg`,
`--dd-field-border`, `--dd-overlay`, `--dd-hover`, `--dd-ok`, `--dd-warn`, `--dd-danger`, `--dojo-severity-*`,
`--dojo-risk-*`, `--dojo-grade-*`, `--dojo-cvss-*`.

**Build.**
1. `dojo/pro/shell/appearance.py` (new): `TOKENS`, the allow-list mapping each Pro swatch to its token(s): Primary →
   `--dd-accent` (hover, soft and on-accent derived in CSS with `color-mix`); App Frame → `--dd-bg`; Page Background →
   `--dd-ground`; Cards and Panels → `--dd-panel`; Hover and Raised → `--dd-elev`; Borders → `--dd-line`; Body Text →
   `--dd-text`; Secondary Text → `--dd-muted`; Field Background → `--dd-field-bg`; Field Border → `--dd-field-border`;
   Menus and Dialogs → `--dd-overlay`; Menu Hover → `--dd-hover`; Selection / Selection Text → new
   `--dd-selection-bg` / `--dd-selection-text` (add to `tailwind.css` with a `::selection` rule); Healthy / Degraded /
   Down → `--dd-ok` / `--dd-warn` / `--dd-danger`; severity, risk, grade and CVSS swatches → the matching `--dojo-*`
   token. Pure functions: `validate(theme)` (keys in `TOKENS`, values `^#[0-9a-fA-F]{6}$`), `contrast(a, b)` (WCAG 2.x
   relative luminance), `legibility(resolved_light, resolved_dark)` (the seven checks above; pass at 4.5:1),
   `css(theme)` (a `:root{...}` block for light and `html.dojo-dark{...}` for dark).
2. `dojo/pro/shell/models.py`: `InstanceTheme` singleton (`preset` `defectdojo`|`legacy`, `light` JSON, `dark` JSON,
   `updated_by`, `updated_at`) in a `pro_shell` migration.
3. Rendering: `shell_state` adds `theme_css` (cached per request, from one cached read) and `colorway`; `base.html`
   gets one `Pro:` line in `<head>` after the stylesheet, `{% if shell.theme_css %}<style id="dd-instance-theme">{{
   shell.theme_css }}</style>{% endif %}`, and `data-colorway="{{ shell.colorway }}"` on `<html>`. Because values
   pass `validate` and the block is built from the allow-list only, nothing user-typed reaches CSS unchecked.
4. Legacy preset: a `html[data-colorway="legacy"]` token block in `tailwind.css` (both modes) using the owner-approved
   palette; rebuild CSS.
5. Page: extend `settings_appearance.html` with the cards above; colour editing is superuser-only (others see the
   Theme card only, plus a read-only Legibility card). Save is `POST settings/appearance/colors`
   (`pro_settings_appearance_colors`, superuser, CSRF, partial `{mode, tokens}` or `{reset: "<card>"}`); the page
   previews changes live by setting the tokens on `document.documentElement` before saving. The mode being edited
   follows the Theme control, as in Pro.
6. Update the hub description of `system.appearance` in `navigation.py` to Pro's copy.

**Done when.**
- `pro_settings_appearance` stays 200 for every signed-in user; `pro_settings_appearance_colors` is 403 for
  non-superusers, 405 for GET, 403 without CSRF, 400 for an unknown token or a non-hex value.
- Tests in new `unittests/pro/test_shell_appearance.py`: `test_validate_rejects_css_injection`
  (`"#fff;}body{display:none"`), `test_contrast_matches_wcag` (black on white is 21.0), `test_legibility_flags_failures`,
  `test_saved_colors_render_in_every_page_head`, `test_reset_card_restores_preset`, `test_non_superuser_cannot_save`,
  `test_get_has_no_writes`; `test_shell_state_query_budget` still passes.
- Side by side with the Pro layout above in both themes; ruff, check, makemigrations clean; CSS rebuilt.

**Watch for.**
- Only the allow-listed tokens are ever emitted; never interpolate a stored key or value into CSS without
  `validate`.
- Pro's Neutral Tint derives the surface ramp from one hue; this fork's surfaces are fixed hexes. Leave the Neutral
  Palette card out unless the owner asks for a derived ramp.

## Compliance records: CRA Article 14 Reports, Targeted Risk Analyses, PCI Scan Evidence

**Pro reference** (Pro docs: "The Sidebar Menu", "Regulatory Profile", changelog 3.3.200; the pages were not
captured). Rail: ACT, after Risk Acceptances: **Targeted Risk Analyses** (`fa-scale-balanced`,
`/ui/regulatory/targeted-risk-analyses`), **PCI Scan Evidence** (`fa-shield-halved`, `/ui/pci/scan-evidence`), **CRA
Article 14 Reports** (`fa-file-shield`, `/ui/regulatory/reports`). Pro groups them with Risk Acceptances as justified
decisions or statutory records with an owner.
- Flags: CRA Article 14 Reports appears when the Regulatory Profile flag (BETA, off by default) is on; Targeted Risk
  Analyses and PCI Scan Evidence appear when the PCI DSS flag (BETA) is on.
- **Regulatory profile** (per asset; editing needs asset edit permission, view-only users see it read-only; the API
  returns 403 "Regulatory profiles are not enabled." when neither flag is on): Supports a Critical or Important
  Function (`supports_critical_or_important_function`, bool, default false; DORA Art. 8(1); read by scan cadence
  policies); CRA Product Class (`cra_product_class`: Not Applicable `not_applicable` (default), Default `default`,
  Important, Class I `important_class_1`, Important, Class II `important_class_2`, Critical `critical`; any value but
  Not Applicable puts the asset in CRA scope); Support Period End; Security Contact; Disclosure Policy URL; SLA Locked;
  Notes; plus PCI DSS scope facts (fields not documented).
- **CRA Article 14 Reports**: tracks the statutory deadlines of each report; a person submits each report to the
  reporting platform. DefectDojo suggests an early warning when an open finding is known exploited (KEV) on an asset
  whose CRA Product Class is not Not Applicable; a suggestion never starts a report. The deadlines are those of
  Regulation (EU) 2024/2847 Art. 14: for an actively exploited vulnerability, early warning within 24 hours of
  awareness, vulnerability notification within 72 hours, final report within 14 days after a corrective or mitigating
  measure is available; for a severe incident, early warning within 24 hours, incident notification within 72 hours,
  final report within one month of the notification.
- **Targeted Risk Analyses** (PCI DSS v4.0.1 Req. 12.3.1) and **PCI Scan Evidence** (quarterly internal scans, Req.
  11.3.1, and quarterly ASV external scans, Req. 11.3.2, plus an evidence workbook): Pro's fields and layout are not
  documented.

**Current state.** None of this exists. OSS has `Regulation` (`dojo/regulations/models.py`) linked to assets through
`Product.regulations`, which is reference data only; KEV status is on findings (`Finding.known_exploited`) and EPSS/KEV
enrichment is in `dojo/pro/prioritization/`.

**Build** (first slice, after the owner picks it; CRA is the one Pro documents best).
1. In `dojo/pro/compliance/` (created by Scan Cadence): `RegulatoryProfile` (one-to-one `dojo.Product`; the fields
   above) and `CraReport` (`product` FK, `kind` `vulnerability`|`incident`, `title`, `finding` FK `dojo.Finding` null,
   `aware_at`, `corrective_measure_at` null, `early_warning_submitted_at`, `notification_submitted_at`,
   `final_report_submitted_at` (all null), `owner` FK `dojo.Dojo_User`, `notes`, `created`, `updated`).
2. `services.deadlines(report)` (pure): due datetimes per stage from the rules above; `stage_status` per stage:
   Submitted, Due (with time left), Overdue, Not yet due (final report waits for the corrective measure).
3. Page `regulatory/reports` (`pro_cra_reports`): header (icon `fa-file-shield`, title "CRA Article 14 Reports");
   standard list with columns ID, REPORT, ASSET, KIND, OWNER, AWARE, EARLY WARNING (24H), NOTIFICATION (72H), FINAL
   REPORT, NEXT DEADLINE; "+ New Report" (asset edit permission); a "Suggested" card listing open KEV findings on
   in-scope assets with "Start Report" (POST, creates a report prefilled from the finding; never automatic). Record
   page with buttons "Mark Early Warning Submitted" etc. (POST, CSRF, asset edit permission). Scope every query with
   `get_authorized_products(Permissions.Product_View)`.
4. Regulatory profile card on a Pro page of its own, `regulatory/profile/<int:product_id>`
   (`pro_regulatory_profile`), linked from the reports page; edit needs `Permissions.Product_Edit` on that asset.
5. Daily beat task `send_cra_deadline_alerts` (alerts 12 hours before each stage deadline, once per stage, through
   `create_notification(event="other", ...)`).
6. Nav: `NavItem("cra_reports", _("CRA Article 14 Reports"), "fa-file-shield", ("pro_cra_reports",))` in `_act()` after
   `risk_acceptances`. Targeted Risk Analyses and PCI Scan Evidence follow the same pattern once the owner supplies
   their record fields.

**Built as (Regulatory Profile, build step 4 and the profile half of step 1; 2026-11-21, PROGRESS "Regulatory
Profile").** Targeted Risk Analyses and PCI Scan Evidence are built in 6.4 (section "PCI DSS: scope, Targeted Risk
Analyses, PCI Scan Evidence"); CRA Article 14 Reports is built (below).
- `pro_compliance.RegulatoryProfile` (migration `0002_regulatory_profile`): one-to-one `dojo.Product`
  (`related_name="pro_regulatory_profile"`), Pro's field names `supports_critical_or_important_function`,
  `cra_product_class` (Pro's five values), `support_period_end`, `security_contact` (an email address or an http(s)
  URL), `cvd_policy_url` (http(s) only; recorded, never fetched), `sla_locked`, `notes`, `created_at`, `updated_at`,
  plus `updated_by`. pghistory-tracked, so every edit is in the Audit Log. Help text written from the regulation text
  (CRA Article 7, Article 13(8), Annexes I, III and IV; DORA Article 8(1)), not from Pro.
- Switch (Q18, no feature flag): `pro_compliance.ComplianceSettings.regulatory_profiles_enabled`, a pghistory-tracked
  singleton, off by default, changed only by superusers on `settings/regulatory-profiles` (`pro_regulatory_settings`;
  nav SETTINGS › Configuration › Regulatory Profiles, superusers only). While it is off: no Asset page card, the
  profile page is a 404, every API route answers 403 `{"detail": "Regulatory profiles are not enabled."}`, Scan
  Cadence uses the business-criticality fallback and SLA Locked has no effect. Stored profiles are kept.
- UI: a "Regulatory Profile" card on the Asset page (one `Pro:` line in `dojo/templates/dojo/view_product_details.html`,
  card key `regulatory_profile` in the Asset page-layout registry) with Edit (asset edit permission) or View; the page
  `regulatory/profile/<int:product_id>` (`pro_regulatory_profile`) shows the form to people with
  `Permissions.Product_Edit` on the asset and the profile read-only to people with view only; 404 for an asset the user
  cannot see; saving is POST + CSRF and 403 without edit permission. GETs write nothing.
- API: `/api/v2/regulatory_profiles/` (Pro's route): list (filter `product`), create, retrieve, update, partial
  update, delete. Listed and read where the asset is viewable (else 404), written where it is editable (else 403);
  `product` is chosen among viewable assets, cannot change after creation, and one profile per asset (400).
- Readers: Scan Cadence's "Only Critical or Important Functions" (scope, policy form help, attestation header and the
  "Critical or Important Function" column) and Criticality to SLA (`sla.products_to_move` skips SLA Locked assets).
- Deviations from Pro: a card on the Asset page plus a page of its own instead of an asset tab (the asset tab bar is
  OSS `base.html`); the PCI DSS fields (`pci_scope`, `pci_component_kind`, `pci_public_facing_web_app`,
  `pci_assessment_anchor`, scope confirmation) and FDA 524B fields (`is_cyber_device`, `device_identifier`,
  `submission_stage`, `patch_cycle_*`) are left to 6.4 and 6.7, with the `confirm_scope`, `history` and `inventory`
  API actions; no `archived_at`/`archive_batch`. In RBAC mode Product_Edit is Maintainer and up, so Writers read the
  profile only. The Pro pages were not captured, so the layout follows the fork's settings and custom-fields cards.

**Built as (CRA Article 14 Reports, build steps 1-3, 5 and 6; 2026-11-21, PROGRESS "CRA Article 14 Reports").**
- `pro_compliance.CraReport` (migration `0003_cra_reports`, pghistory-tracked): the spec's fields, with linked findings as a
  many-to-many `findings` instead of one `finding` FK (a vulnerability can show up as several findings), plus
  `created_by`/`updated_by`. `CraSuggestionDismissal` (one per finding) and `CraDeadlineAlert` (one per report and stage).
- `dojo/pro/compliance/cra.py`: `deadlines(report, tz)` from Regulation (EU) 2024/2847 Art. 14 (text checked on EUR-Lex):
  24 h and 72 h after awareness as elapsed time; the final report 14 days after a corrective or mitigating measure
  (vulnerability) or one month after the incident notification was submitted (incident), counted on the calendar of
  `settings.TIME_ZONE` at the same wall-clock time (a month without that day ends on its last day). The deadline shown
  is that instant, not the end of that day, so it is never later than the statutory one. Stage status: Submitted (Late
  when after the deadline), Overdue, Due Soon (12 h), Due, Not Yet Due (final report waiting for its start).
- Marks (`regulatory/reports/<id>/mark/<stage>`, POST + CSRF + Product_Edit) take an optional submission time (UTC,
  default now) and go in order, once each; a time in the future, before awareness or before the previous stage is
  refused, and so is a vulnerability's final report before a corrective measure is recorded. No undo: a wrong mark is
  corrected in the Django admin where it is enabled, and pghistory keeps both values.
- Pages: list (`pro_cra_reports`) with the spec's columns, paginated, scoped by `get_authorized_products(Product_View)`;
  record page with deadlines, facts, linked findings (only those `get_authorized_findings(Finding_View)` returns) and
  Delete; New/Edit form (asset among the editor's assets; asset and kind fixed after creation; owner among the people
  who can view the asset; linked findings among the asset's findings the editor can see, links the editor cannot see
  kept). All times are shown and entered in UTC. The record page links to the asset's Regulatory Profile.
- Suggested card: open `known_exploited` findings the viewer can see, on live assets whose profile class is not Not
  Applicable, not linked to a report and not dismissed; the 50 newest by KEV date plus the total, in fixed queries. Start
  Report (POST, editors) opens a vulnerability report linked to the finding, owned by the editor, aware now; Dismiss
  (POST, editors) hides the finding for everyone. Nothing starts a report by itself.
- Switch (Q18): the Regulatory Profiles setting from 6.1. While off: the nav item is hidden, every page is a 404 and no
  alert is sent.
- Alerts: `send_cra_deadline_alerts`, hourly beat entry `pro-cra-deadline-alerts-hourly` (the spec says daily, which
  cannot alert 12 hours before a 24-hour deadline), one `create_notification(event="other", product=...)` per report
  stage once its deadline is 12 hours away or past, claimed in `CraDeadlineAlert` and released if sending fails; at most
  200 per run; a Diagnostics event only when something was sent or failed.
- Nav: `cra_reports` in ACT after Risk Acceptances (every signed-in user while the setting is on; the list is scoped).
- Not built: a REST API (the spec names none); Targeted Risk Analyses and PCI Scan Evidence (6.4). The wording is the
  fork's own, from the regulation text; the pages say that DefectDojo records statements and submits nothing.

**Done when.**
- Routes return 200 for authorized users and 404 for a report or profile on an asset the user cannot see; writes are
  POST-only with CSRF and asset edit permission.
- Tests in new `unittests/pro/test_compliance_cra.py`: `test_deadlines_per_kind`, `test_final_report_waits_for_measure`,
  `test_suggestions_only_for_kev_on_in_scope_assets`, `test_suggestion_never_creates_a_report_by_itself`,
  `test_reports_scoped_to_authorized_assets`, `test_get_has_no_writes`, `test_query_count_is_bounded`.
- Deadlines shown equal `services.deadlines`; nav, layout, ruff, check and makemigrations as for the other pages.

**Watch for.** These pages record what people did and when; they never claim a submission happened, and nothing is
sent to any authority from DefectDojo.

## Framework Presets (`/settings/framework-presets`)

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-22, `/ui/settings/framework-presets`, with
`GET /api/vue/framework_presets/` and `GET /api/vue/preset_applications/`; every non-GET request was blocked, so no
preview was recorded on the demo. Pro's public docs have no page for it). Rail: SETTINGS › Finding Workflow ›
**Framework Presets** (BETA tag), after Service Level Agreements. Pro gates it behind the `framework_presets` flag.
- One card per bundled preset (UK Cyber Essentials; Australian Essential Eight), each naming the scheme, its version and
  publisher, a summary, and Details, Use Preset and Export buttons; Import Preset in the header. Details lists what the
  preset installs per section (SLA configuration, scan cadence policy, response policy, checks, tag conventions) with a
  note for each, plus "Check Answers" (counts such as active Critical and High findings older than 14 days).
- Use Preset opens a dialog: a Variant select (Essential Eight: Maturity Level One, Two, Three), then "Preview Plan"
  ("Nothing is written until the exact changes have been reviewed"). The plan lists each item with an action (create,
  update, skip) and a reason, and the current and proposed values.
- History table (Preset, Variant, Scope, Status, Date, By; a ⋮ menu with Details): every preview and every
  application, newest first. Revert restores what an application changed and removes what it created, unless a row was
  edited since. Drift (`drifted`, `drift_detected_at`) is recorded per application.
- Applying "never moves an asset onto a new SLA configuration": it creates a configuration and leaves pointing assets
  at it as a manual step. Pro's scan cadence policies are installed disabled; on the demo the plan skips them ("not
  wired on this release yet").
- Pro's Cyber Essentials preset cites v3.2 (April 2025) and installs a 30-day cadence policy the scheme does not ask
  for. Its Essential Eight preset cites the November 2023 model and installs a fortnightly scan of untrusted-content
  applications at Maturity Level One, where the model says weekly. The fork does not copy Pro's text or numbers; it
  takes both from the published sources below.

**Sources (checked 2026-11-22; cited here, never in the UI as a claim).**
- NCSC, *Cyber Essentials: Requirements for IT Infrastructure v3.3*, April 2026 (current since 27 April 2026;
  https://www.ncsc.gov.uk/cyberessentials/resources), Security Update Management: software must be licensed and
  supported, removed when unsupported, and "updated, including vulnerability fixes, within 14 days of release" where
  the update fixes vulnerabilities the vendor calls critical or high risk, has a CVSS v3 base score of 7 or above, or
  comes with no severity from the vendor. Applying every update within 14 days is recommended, not mandatory. The
  scheme sets no scanning interval.
- ASD, *Essential Eight Maturity Model*, November 2023 (the current edition on cyber.gov.au; read from the Internet
  Archive copy of 2026-10-20, because cyber.gov.au refused the connection), Patch applications and Patch operating
  systems:
  | Asset class | ML1 | ML2 | ML3 |
  |---|---|---|---|
  | Online services; internet-facing servers and network devices | scan daily; 48 hours if vendor-critical or a working exploit exists, otherwise two weeks | same | same |
  | Office suites, browsers and extensions, email clients, PDF software, security products ("untrusted-content applications") | scan weekly; two weeks | scan weekly; two weeks | scan weekly; 48 hours if vendor-critical or exploit, otherwise two weeks |
  | Other applications | no requirement | scan fortnightly; one month | scan fortnightly; one month |
  | Workstations, non-internet-facing servers and network devices (OS); drivers and firmware from ML3 | scan fortnightly; one month | scan fortnightly; one month | scan fortnightly; 48 hours if vendor-critical or exploit, otherwise one month |

**Build (as built in this fork).**
- Registry in code, `dojo/pro/compliance/presets.py`: each preset has a key, its own definition version, the source
  (title, version, publisher, URL), our own summary, its SLA items, cadence items and the requirements this fork cannot
  express ("Not available here", with the reason). Essential Eight has variants `ml1`, `ml2`, `ml3`.
  - **UK Cyber Essentials** (`uk_cyber_essentials`): one SLA configuration "UK Cyber Essentials": Critical 14 and
    High 14, enforced. Medium and Low are not governed: a new configuration takes the default configuration's day
    counts with enforcement off, and an existing one keeps its Medium and Low. No cadence policy (the scheme sets no
    interval).
  - **Australian Essential Eight** (`au_essential_eight`): three SLA configurations per maturity level, one per asset
    class, because an SLA configuration is chosen per asset and the model's windows depend on asset class. Severity
    stands in for the vendor's assessment (Critical = assessed critical; High, Medium and Low = non-critical); "48
    hours" is 2 days, "two weeks" 14, "one month" 30:
    | Configuration | ML1 | ML2 | ML3 |
    |---|---|---|---|
    | Online services | 2 / 14 / 14 / 14 | 2 / 14 / 14 / 14 | 2 / 14 / 14 / 14 |
    | Untrusted-content applications | 14 / 14 / 14 / 14 | 14 / 14 / 14 / 14 | 2 / 14 / 14 / 14 |
    | Other systems (other applications, workstation and internal OS) | 30 / 30 / 30 / 30 | 30 / 30 / 30 / 30 | 2 / 30 / 30 / 30 |
    (Critical / High / Medium / Low days, all enforced.) One scan cadence policy per level, "scan every asset at least
    every 14 days", scope All, installed disabled with alerts off. Not available here: the 48-hour window when a
    working exploit exists (needs exploit-aware deadlines; the risk-based SLA's Cap by KEV due date uses CISA's KEV
    date, not 48 hours, so presets leave it off), the daily and weekly scans by asset class (Scan Cadence cannot scope
    by internet exposure or application type), removal of unsupported software (no support data). Cyber Essentials
    lists the last one too.
- Page `pro_framework_presets` (`settings/framework-presets`): one card per preset (source, version, summary, a
  "Details" disclosure listing every item, the unavailable items and the "aligns, does not certify" note) with a
  Preview button; History table of applications with status, drift and a link to each application.
- Preview `pro_framework_preset_preview` (`settings/framework-presets/<key>`, GET, writes nothing): a variant select
  and, per SLA item, a target select: create the preset's named configuration (default when no configuration has that
  name) or update an existing configuration (default when one has the preset's name). The plan table shows, per item,
  the action, the current and proposed value of each governed field with changed fields marked, and for an existing
  target how many assets use it and whether it is the default. A target the default configuration or one any asset
  uses needs the "I understand" confirm checkbox on Apply. Cadence items show create or skip (a policy with that name
  exists).
- Apply `pro_framework_preset_apply` (POST, CSRF, superuser): re-plans from the posted variant and targets and refuses
  if the plan's fingerprint (current values of every target) differs from the previewed one, if a target is still
  recalculating (`async_updating`), if a new configuration's name is taken, or if confirmation is missing. One
  `transaction.atomic()` under `pghistory.context(source="pro_framework_preset", ...)`: locks the targets, writes the
  `FrameworkPresetApplication` row and one `FrameworkPresetChange` per item (object id, name, the governed values
  before and after), creates cadence policies, then saves SLA configurations through `SLA_Configuration.save()` as the
  OSS and Pro SLA pages do, so OSS sets `async_updating` and dispatches
  `async_update_sla_expiration_dates_sla_config_sync` for the changed severities exactly as on a manual edit. A new
  configuration is never assigned to any asset.
- Revert `pro_framework_preset_revert` (POST, CSRF, superuser), from the application page
  `pro_framework_preset_application`: refused as a whole, naming each item, if any governed value changed since the
  apply, an updated configuration was deleted, a target is recalculating, or a created configuration is used by an
  asset. Otherwise, atomically: updated configurations get their before values through the model save, created
  configurations and cadence policies are deleted, and the application is marked reverted (by, at). A cadence policy's
  Enabled and Alert switches are the user's to change and do not count as drift.
- Drift: computed when the page is read (two queries for all applied applications): an applied item whose governed
  values differ from what was applied, or whose object is gone, is listed with each field's applied and current value.
- Access (Q18): no flag; every route is superuser-only (403 otherwise, RBAC mode on or off), because a preset changes
  instance-wide SLA configurations and cadence policies. Nav item `finding_workflow.framework_presets` after Service
  Level Agreements, visible to superusers.
- Audit: `FrameworkPresetApplication` and `FrameworkPresetChange` are pghistory-tracked; the OSS saves run inside the
  pghistory context above.

**Deviations from Pro.** Content is the fork's own reading of the current sources (CE v3.3, not v3.2; E8 weekly
scans of untrusted-content applications at ML1; three asset-class configurations per Essential Eight level instead of
one, with the vendor-critical 48 hours as a 2-day Critical window), and no 30-day Cyber Essentials cadence policy.
No checks, check answers, response policy, tag conventions, Import or Export, and no instance/organization/asset scope:
a preset targets SLA configurations, which assets then point at. A preview is not recorded (GET writes nothing), so
History lists applications only. A preset may update an existing configuration (Pro only creates), behind a confirm
step when the configuration is the default or used by any asset. Pages are server-rendered (no dialogs).

**Built** (2026-11-22, PROGRESS "Framework Presets"): as above, in `dojo/pro/compliance/preset_registry.py`,
`presets.py` and `ui/preset_views.py`, migration `pro_compliance.0004_framework_presets`. Revert asks in the page's
confirm dialog before it posts. Apply dispatches OSS's recalculation from inside `SLA_Configuration.save()`, within the
apply transaction, as the Pro SLA page's own save does; the saves run last so the commit follows at once.

**Done when.**
- Tests in new `unittests/pro/test_compliance_presets.py`: registry values equal the cited numbers; a preview GET
  writes nothing (captured queries); Apply writes exactly the planned rows in one transaction and nothing on a failure;
  an updated configuration dispatches the same OSS recalculation a manual edit does; the confirm step, the stale-plan,
  recalculating and taken-name refusals; Revert restores the exact before values and deletes what was created; Revert
  after a manual change is refused and changes nothing; drift lists the changed fields; superuser-only with RBAC mode
  on and off; the page's query count does not grow with applications.
- Nav conformance, ruff, check and makemigrations as for the other pages.

**Watch for.** Never say a preset makes an instance compliant or certified: it aligns SLA deadlines and scan cadence
with the scheme's published timeframes. Never point an asset at a configuration, and never change a configuration that
assets use without the confirm step.

## PCI DSS: scope, Targeted Risk Analyses, PCI Scan Evidence (P6 6.4)

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-22; signed in as the demo admin, then every
non-GET request was aborted at the network layer, and no form was submitted. Pro's public docs do not describe these
pages).
- Rail: ACT, after Risk Acceptances: **Targeted Risk Analyses** (`/ui/regulatory/targeted-risk-analyses`), **PCI Scan
  Evidence** (`/ui/pci/scan-evidence`), then CRA Article 14 Reports. Pro shows both behind its PCI DSS flag.
- Targeted Risk Analyses: one list for the instance (not per asset), columns Requirement, Title, Status, Review Due,
  and "New Analysis". The dialog has PCI DSS Requirement (prefilled `6.3.3`), Title, Assets and Threats, Likelihood
  and Impact, Decision. Data: `GET /api/vue/targeted_risk_analyses/` (empty on the demo, so the status values and the
  review rule were not seen).
- PCI Scan Evidence: an Asset picker (any asset) and an Assessment Year select (current year and the four before it),
  then a Quarterly Evidence table (`GET /api/vue/pci_evidence/quarterly/?product=`): the assessment year and its anchor
  ("anchored 2026-01-01"), four quarter columns with dates and the current quarter's days remaining, and one row per
  check with Satisfied, Not Satisfied, Needs Attention or Not Applicable and a summary: Internal scan performed
  (11.3.1), Scans authenticated (11.3.1.2), High and critical resolved (11.3.1.1), Rescan confirmed (11.3.1.1),
  Passing ASV scan (11.3.2), Significant changes covered (11.3.1.3 and 11.3.2.1). An Annual Evidence card
  (`/api/vue/pci_evidence/annual/`) covers penetration tests (11.4.2-11.4.5). Export Workbook button.
- Regulatory Profile fields (from `GET /api/v2/regulatory_profiles/`; the asset's Edit Profile dialog on the demo shows
  no PCI field): `pci_scope` (default `not_assessed`), `pci_component_kind` (default `unspecified`),
  `pci_public_facing_web_app` (null), `pci_assessment_anchor` (null), `pci_scope_confirmed_at` and
  `pci_scope_confirmed_by`, plus read-only `effective_public_facing_web_app` and `effective_assessment_anchor` (January
  1 of the current year when the anchor is empty). Pro also has `pci_significant_changes` and
  `pci_unauthenticated_exceptions` endpoints. The other choice values were not visible.

**Sources (checked 2026-11-22; requirement IDs and short titles only, never quoted as a claim in the UI).** The PCI DSS
v4.0.1 standard (PCI SSC, June 2024) sits behind a licence click-through in the PCI SSC Document Library, which this
fork did not accept; the requirements below were read from the PCI SSC's own public pages and checked against a
secondary quotation:
- PCI SSC FAQ 1597 (May 2025): internal scans (11.3.1, 11.3.1.1) resolve critical and high-risk vulnerabilities and
  address lower-ranked ones as the entity's targeted risk analysis defines; 6.3.3 resolves critical vulnerabilities
  within one month of the patch's release.
- PCI SSC FAQ 1152 (January 2024): internal and external scans at least once every three months, rescans until
  addressed, and passing scans for each of the previous four quarters; a clean external scan has no vulnerability of
  CVSS 4.0 or higher.
- PCI SSC blog, 28 November 2023, Targeted Risk Analysis guidance: a TRA supports each requirement whose frequency the
  entity chooses.
- TrustedSec, "Must I TRA?", 13 August 2024, quoting 12.3.1: the TRA identifies the assets protected and the threats,
  the factors that drive likelihood and impact, and the resulting frequency with its justification; each TRA is
  reviewed at least once every 12 months and redone when the review says so.
- 12.5.2 (scope documented and confirmed at least once every 12 months and on significant change) and 6.4.2
  (public-facing web applications) are cited by ID and title only.

**Build.**
1. Switch (Q18, no flag): `ComplianceSettings.pci_dss_enabled` ("Enable PCI DSS"), off by default, on the existing
   `settings/regulatory-profiles` page (superusers). While it is off: the two nav items are hidden, every PCI page is a
   404, the profile shows and accepts no PCI field, and nothing else changes.
2. Profile (migration `pro_compliance.0005_pci_dss`, same side table): `pci_scope` (Not Assessed, In the Cardholder
   Data Environment, Connected-to or Security-Impacting, Out of Scope; the first two put the asset in PCI scope),
   `pci_component_kind` (Unspecified, Application, Server, Network Device, Cloud Service, Workstation, Other),
   `pci_public_facing_web_app` (Unknown / Yes / No; Unknown follows the asset's OSS "Internet Accessible"),
   `pci_assessment_anchor` (first day of the assessment year; empty means January 1), `pci_scope_confirmed_at` and
   `pci_scope_confirmed_by` (set by "Confirm Scope", POST, asset edit permission; cleared when the scope or component
   kind changes; due again 12 months later, after 12.5.2). The profile page, asset card and
   `/api/v2/regulatory_profiles/` are available while either switch is on; the CRA/DORA fields only while Regulatory
   Profiles is on, the PCI fields only while PCI DSS is on.
3. Targeted Risk Analyses (`TargetedRiskAnalysis`, pghistory-tracked, instance-wide as in Pro): requirement ID
   (default `6.3.3`), title, assets and threats, likelihood and impact factors, decision (frequency and its
   justification), owner, approved by/at, retired. Status, computed on the server: Draft (never approved, or edited
   since the approval), Approved, Review Overdue (12 calendar months after the approval, at the same date; a month
   without that day ends on its last day), Retired. Approve / Record Review (POST) re-approves after a review. Any
   signed-in user reads them; superusers and holders of the global Product_Edit permission write and approve. Pages:
   list, record, new, edit, delete (confirm dialog).
4. PCI Scan Evidence (`pci/scan-evidence?asset=&year=`): assets the viewer can see whose profile puts them in scope.
   Quarters are the four three-month windows from the anchor, bounded at midnight in `settings.TIME_ZONE`. Checks per
   quarter, from OSS rows the viewer may see:
   - Internal scan (11.3.1): imports and reimports (`Test_Import`) into the asset's live Tests in the quarter.
   - High and critical open at quarter end (11.3.1, rescans until resolved): DefectDojo Critical and High findings
     found by the quarter's last day and not mitigated before its end (false positives, out of scope and duplicates
     excluded; a risk acceptance does not resolve one). Any left means a rescan is needed.
   - Resolved without a later scan (11.3.1): Critical and High findings mitigated in the quarter with no import into
     the asset on or after the day they were mitigated.
   - Passing ASV scan (11.3.2): `PciAsvScan` records a person enters (completed on, Approved Scanning Vendor, passing
     yes/no, report reference, notes; asset edit permission).
   - Critical within one month (6.3.3): Critical findings found in the quarter, resolved within one calendar month of
     being found, late, or still within their month.
   A Critical Patch Clock card lists the asset's open Critical findings with due dates. Workbook (xlsx, openpyxl as
   the Scan Cadence attestation): Summary, Quarterly, Internal Scans, Open High and Critical, ASV Scans, Critical
   Clock; GET, built on demand, writes nothing, holds only rows the requester can see.
5. Nav: `targeted_risk_analyses` (`fa-scale-balanced`) and `pci_scan_evidence` (`fa-shield-halved`) in ACT after
   Risk Acceptances, before CRA Article 14 Reports, shown while PCI DSS is on.

**Deviations from Pro.** Statuses are Satisfied, Not Satisfied, Needs Attention, In Progress (current quarter), Not
Yet (future quarter) and Not Applicable. Not built: Scans authenticated (11.3.1.2; DefectDojo does not record whether
a scan was authenticated), Significant changes (11.3.1.3, 11.3.2.1) and the Annual Evidence card (11.4.x), Pro's
significant-change and unauthenticated-exception records, a REST API for analyses and ASV scans, and ASV report files
(a reference field instead of an upload). The scan evidence lists in-scope assets only. The 6.3.3 clock starts when
DefectDojo first found the finding, not when the vendor released the patch; severity stands in for the entity's own
risk ranking (6.3.1). Internal and external scans cannot be told apart in imports, so every import counts as internal
scan evidence. The pages and the workbook record evidence for an assessor; they never say that an asset or the
instance is PCI DSS compliant, that a scan passed unless a person recorded it, or that an assessment passed.

**Built** (2026-11-22, PROGRESS "PCI DSS scope, Targeted Risk Analyses, PCI Scan Evidence"): as above, in
`dojo/pro/compliance/pci.py`, `regulatory.py` and `ui/pci_views.py`, migration `pro_compliance.0005_pci_dss`. The
delete actions ask in a confirm dialog. The API adds read-only `pci_scope_confirmed_at`, `pci_scope_confirmed_by`,
`pci_scope_confirmed_by_username`, `effective_public_facing_web_app` and `effective_assessment_anchor` while PCI DSS is
on; scope is confirmed on the profile page only.

## EU Evidence Packs: CRA and DORA (P6 6.5)

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-22; signed in as the demo admin with the session
the 6.4 capture saved, then every non-GET request was aborted at the network layer (one UI-preference `PATCH
/api/vue/user_state/mine/` was aborted), and no form was submitted. Pro's public docs do not describe these pages).
- Feature Flags page: **EU Evidence Packs** (BETA), "assess product evidence against authored CRA and DORA obligation
  catalogs, preserve assessor overrides, and generate dated evidence packs". Separate from the Regulatory Profile and
  PCI DSS flags.
- No rail item. The page is a tab of the asset's compliance view: `/ui/compliance/<asset>/regulatory/<assessment>`
  ("EU Regulatory Assessment"; the tab is labelled "EU Evidence", beside Profile, POA&M Items, Snapshots, CMMC,
  Coverage and Shared Evidence).
- Banner: evidence states support an assessor and do not determine legal applicability or compliance.
- "Start Assessment" dialog: Catalog, Period Start, Period End, Release Assessed, Notes. An asset can hold several
  assessments, one picked from a select. Buttons: Recompute Evidence, Edit Release.
- Catalogs (`GET /api/vue/control_catalogs/`): "EU CRA Vulnerability Handling" (version `2024/2847`) and "EU DORA ICT
  Vulnerability Management" (version `2024/1774`, the RTS on the ICT risk management framework), each with an EUR-Lex
  source URL and an OSCAL catalog UUID; the same registry holds the ISO 27001, SOC 2, NIS2, PCI DSS, FDA 524B and NIST
  catalogs of other features.
- Assessment (`GET /api/vue/regulatory_assessments/`): catalog, period, status (`draft`), notes, release, and a summary
  with total and counts per state: Satisfied, Partially Satisfied, Not Satisfied, Not Applicable, Unknown, plus the
  legal notice.
- Results (`GET /api/vue/obligation_results/?assessment=`): one row per control, grouped by family with a count. The CRA
  catalog has 32 controls in five families (Article 13 due diligence 1, Annex I Part I 14, Article 14 reporting 7,
  support period 2, Annex I Part II 8). Each row: label, title, citation, status, evidence mode (`manual`, `hybrid`,
  `automated`), `automated_status`, computed facts (JSON), assessor narrative, attachments, and a manual override
  (`manual_override`, `override_reason`, by, at). The Evidence dialog shows the control text, citation, Computed Facts,
  Evidence State, Assessor Narrative and Supporting Files with Submit.
- Evidence Packs card: "Generate Evidence Pack" freezes the review into an Excel workbook and OSCAL 1.0.4 assessment
  results. A snapshot (`GET /api/vue/evidence_pack_snapshots/`) has a status, completed time, metrics (the counts) and
  artifacts (`oscal_ar_json` schema-validated, `eu_evidence_xlsx`), each with SHA-256 and size.
- On the demo every automated status was empty (`automated_status: null`, facts `{}`), so Pro's automatic mapping was
  not seen. Pro's control wording was read for orientation only and is not reused.

**Sources (checked 2026-11-22 on EUR-Lex; cited by article, summaries in our own words, never quoted).**
- Regulation (EU) 2024/2847 (Cyber Resilience Act), OJ L, 20.11.2024, https://eur-lex.europa.eu/eli/reg/2024/2847/oj :
  Annex I Part I points (1) and (2)(a)-(m); Annex I Part II points (1)-(8); Article 13(2), (5), (6), (8), (9);
  Article 14(1)-(4) and (8). Article 71(2): Article 14 applies from 11 September 2026, the rest from 11 December 2027.
- Regulation (EU) 2022/2554 (DORA), OJ L 333, 27.12.2022, https://eur-lex.europa.eu/eli/reg/2022/2554/oj : Articles 5,
  6(1), 8(1), 8(2), 9(4)(f), 10(1), 11(1), 12(1), 13(1), 14(1), 17(1), 18(1), 19(1), 24(1), 24(5), 24(6), 26(1), 28(1),
  28(3), 30(2).
- Commission Delegated Regulation (EU) 2024/1774 (RTS on the ICT risk management framework), OJ L, 25.6.2024,
  https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj : Article 10(1), 10(2)(b) (automated scanning, at least weekly for
  assets supporting critical or important functions), 10(2)(d) (third-party and open-source libraries), 10(2)(e)
  (responsible disclosure), 10(2)(f) (patch prioritisation), 10(2)(g) (remediation monitored), 10(4)(d) (patch
  deadlines).
Later amendments and corrigenda were not checked.

**Build.**
1. Switch (Q18, no flag): `ComplianceSettings.eu_evidence_packs_enabled` ("Enable EU Evidence Packs"), off by default,
   a third card on the superuser-only `settings/regulatory-profiles` page. Pro keeps a separate flag, so this is a
   separate switch rather than the Regulatory Profiles one; but every catalog reads the profile (CRA scope, critical
   or important function, support period, contact, disclosure policy) and the CRA Article 14 reports, which exist
   only while Regulatory Profiles is on, so the switch takes effect only while Regulatory Profiles is on too, and the
   form refuses to turn it on alone. While it is not in effect the nav item is hidden, every page is a 404, and
   nothing else changes; overrides and packs are kept.
2. Catalog registry in code (`dojo/pro/compliance/eu_catalogs.py`), versioned (`catalog_version`), authored from the
   regulation text in our own words: control id, family, article/annex reference, summary, and either an automatic
   evidence rule or none (manual).
   - CRA (`cra`, 30 controls): Annex I Part I (1) and (2)(a)-(m); Annex I Part II (1)-(8); Article 13(2), (5), (6),
     (8), (9); Article 14 vulnerability reports (14(1)-(2)), severe incident reports (14(3)-(4)), informing users
     (14(8)).
   - DORA (`dora`, 27 controls): Articles 5, 6(1), 8(1), 8(2), 9(4)(f), 10(1), 11(1), 12(1), 13(1), 14(1); RTS
     2024/1774 Article 10(1), 10(2)(b), (d), (e), (f), (g), 10(4)(d); Articles 17(1), 18(1), 19(1); 24(1), 24(5),
     24(6), 26(1); 28(1), 28(3), 30(2).
   - Applicability from the Regulatory Profile: CRA for assets whose CRA Product Class is not Not Applicable; DORA
     for assets that support a critical or important function.
3. Automatic status per control: **Evidence Present**, **Gap**, **Not Applicable** or **Manual** (no rule). Each rule
   reads only what the viewer may see (`get_authorized_findings`, `get_authorized_tests`, Scan Cadence status rows of
   visible policies, the asset's profile, CRA reports, SLA configuration), as a fixed number of queries per asset:
   - Scan evidence: live Tests exist (and how many components the findings name).
   - Known exploited open: active findings marked known exploited (KEV); a gap without any scan.
   - Remediation within SLA: active findings past their SLA expiration date (risk-accepted findings counted apart).
   - Regular testing: the Scan Cadence statuses covering the asset (overdue or never scanned is a gap; no policy is a
     gap).
   - Weekly scan / yearly test: the latest live Test started within 7 days / 12 months.
   - Disclosure policy URL, security contact, support period end, recorded on the profile.
   - Patch policy: the asset's SLA configuration enforces critical and high.
   - Asset identified: the asset has a business criticality.
   - Article 14 reports: a report with an overdue or late stage, or an open known-exploited finding the CRA page
     still suggests, is a gap; reports all on time is evidence present; none is not applicable.
4. Assessor overrides (`EuEvidenceOverride`, pghistory-tracked, one per asset, catalog and control): status (Evidence
   Present, Gap, Not Applicable), required justification, optional reference, catalog version, by and when. People with
   edit permission on the asset (`user_has_permission(Product_Edit)`, RBAC on or off) set and clear them (POST). The
   page shows the override beside the automatic status, never instead of it.
5. Dated packs (`EuEvidencePack`, pghistory insert/delete): "Generate Pack" (POST, asset edit permission) freezes the
   catalog and its version, the asset, the facts, every control's automatic status and summary, its override and the
   resulting assessor status, the counts, who and when, as JSON. A pack is never changed after it is saved; deleting
   one needs asset edit permission and a confirm dialog. The pack page is printable HTML; the workbook (xlsx via
   openpyxl with `store_cells_as_text`, as the PCI workbook) has Summary, Controls and Facts sheets built from the
   frozen JSON. Both are GET, write nothing, and open only for people who can view the asset now.
6. Pages: `regulatory/eu-evidence` (the visible assets a catalog applies to, with their latest pack; paged),
   `regulatory/eu-evidence/<asset>/<catalog>` (evidence, overrides, packs), override form, pack page, workbook.
7. Nav: `eu_evidence_packs` ("EU Evidence Packs", `fa-box-archive`) in ACT after CRA Article 14 Reports, shown while
   the switch is in effect.

**Deviations from Pro.** No rail item in Pro (an asset compliance tab); the fork adds one ACT item and an asset list,
because it has no asset compliance view. One live view per asset and catalog instead of named assessments with a
period and release; a pack carries its date instead. States are Evidence Present / Gap / Not Applicable / Manual,
not Pro's five; no narrative, attachments, OSCAL output or SHA-256 artifacts. The catalogs are our own (ids, families,
summaries and which controls get a rule), not Pro's. Nothing claims compliance or conformity: the wording says the
pack collects evidence for an assessor.

**Built** (2026-11-22, PROGRESS "EU Evidence Packs (CRA, DORA)"): as above, in `dojo/pro/compliance/eu_catalogs.py`
(CRA 30 controls, 9 with a rule; DORA 27 controls, 11 with a rule; both version `2026.1`), `eu.py` and
`ui/eu_views.py`, migration `pro_compliance.0006_eu_evidence_packs`. The DORA count above was 26 in the first draft of
this section; the built catalog has 27 (Articles 24(1), 24(5), 24(6) and 26(1) make four testing controls). Scan
Cadence facts are frozen as `met`, `due`, `overdue` and `never_scanned`, so a pack never names a status "compliant".
Pack and override deletes ask in a confirm dialog. Not built: Pro's named assessments with a period and release,
narrative and attachments per control, OSCAL output, SHA-256 artifacts, a REST API.

## Certification Control Catalogs: ISO 27001, SOC 2, NIS2 (P6 6.6)

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-22; signed in as the demo admin with the session
the 6.5 capture saved, every non-GET request aborted at the network layer (none was attempted), no form submitted;
`/tmp/gemini-r4/p6-6/demo/`. Pro's public docs do not describe these pages).
- Feature Flags page: **Certification Control Catalogs** (NEW, BETA), "assess a product against ISO/IEC 27001:2022
  Annex A, the SOC 2 Trust Services Criteria and the NIS2 technical requirements, and see one body of evidence answer
  all three in the cross-framework view". Separate from the Regulatory Profile and EU Evidence Packs flags.
- Catalogs (`GET /api/vue/control_catalogs/`, `GET /api/vue/security_controls/?catalog=`), each with a "wording"
  property saying titles and statements are original paraphrase and the standard's text is not reproduced, and a
  disclaimer that DefectDojo is not a certification body and an assessment is evidence for an auditor:
  - "ISO/IEC 27001:2022 Annex A" (version `2022`, "vulnerability management slice", not the whole of Annex A): 13
    controls, A.5.7, A.5.20, A.5.21, A.5.30, A.8.8, A.8.9, A.8.19, A.8.25, A.8.26, A.8.28, A.8.29, A.8.31, A.8.32, in
    two families (Organizational, Technological).
  - "SOC 2 Trust Services Criteria" (version `2017 (2022 points of focus)`): 9 controls, CC3.2, CC4.1, CC7.1-CC7.5,
    CC8.1, CC9.2, in five families.
  - "NIS2 Technical and Methodological Requirements" (version `2024/2690`): 6 controls, Implementing Regulation (EU)
    2024/2690 Annex points 5.1, 6.5, 6.6, 6.10, 7.1 and Directive Article 21(2)(e).
- No rail item. The catalogs sit in the same registry as 6.5's, and an assessment (`GET
  /api/vue/regulatory_assessments/`) names its catalog; the demo's two assessments are both CRA, so an ISO, SOC 2 or
  NIS2 assessment was not seen.
- **Shared Evidence** tab, `/ui/compliance/<asset>/shared-evidence` (`GET /api/vue/shared_evidence/?product=`):
  "9 checks answering 44 controls across 7 frameworks", a framework filter, and a table Evidence | Status | Controls
  Answered. Each row is one check (key, title, description, one status) and lists the controls it answers as
  "<label> · <catalog>", across ISO, SOC 2, NIS2, CRA, DORA, PCI DSS and FDA 524B. Checks seen: vulnerability
  sources, configuration baseline, exposure ranking, remediation clock, documented exceptions, testing cadence,
  supply chain components, detection monitoring, coordinated disclosure. Statuses on the demo were Not Assessed or
  Unknown, so Pro's automatic evaluation was not seen.
- Pro's catalog wording and check descriptions were read for orientation only and are not reused.

**Sources (checked 2026-11-22; identifiers only for the two copyrighted standards, summaries in our own words).**
- ISO/IEC 27001:2022, Annex A, https://www.iso.org/standard/27001 (copyrighted; only the control identifiers are
  used, no control title or text is reproduced).
- AICPA 2017 Trust Services Criteria (with revised points of focus, 2022), https://www.aicpa-cima.com/ (copyrighted;
  only the criterion identifiers are used).
- Directive (EU) 2022/2555 (NIS2), OJ L 333, 27.12.2022, https://eur-lex.europa.eu/eli/dir/2022/2555/oj : Article
  20(1), Article 21(2)(a)-(j), Article 23(1) and 23(4). Public text; cited by article, never quoted.
Later amendments, corrigenda and the Implementing Regulation (EU) 2024/2690 annex were not used.

**Build.**
1. Switch (Q18, no flag): `ComplianceSettings.certification_catalogs_enabled` ("Enable Certification Catalogs"), off
   by default, a fourth card on the superuser-only `settings/regulatory-profiles` page. It takes effect only while
   Regulatory Profiles is on too, and the form refuses it alone, as EU Evidence Packs does: the disclosure checks read
   the profile's security contact and disclosure policy, and the shared-evidence view lists CRA and DORA controls
   from the profile. While it is not in effect the nav item is hidden, every page is a 404, and overrides and packs
   are kept.
2. Catalog registry in code (`dojo/pro/compliance/cert_catalogs.py`), versioned (`2026.1`), each control an
   identifier, a family, a reference and a short summary of at most 160 characters in our own words, with zero, one
   or more automatic evidence rules. ISO and SOC 2 summaries say what evidence an assessor looks at ("Evidence: ...")
   and never restructure the standard's own sentence for the control:
   - ISO/IEC 27001:2022 Annex A (`iso27001`): the organisational and technological controls that bear on asset
     inventory, supplier and supply-chain security, incident handling, business continuity, independent review,
     logging and monitoring, vulnerability, configuration and change management, and secure development.
   - SOC 2 (`soc2`): the common criteria on communication, risk assessment, monitoring, system operations, change
     management and risk mitigation.
   - NIS2 (`nis2`): Article 20(1), the ten measures of Article 21(2)(a)-(j), Article 23(1) and 23(4).
   - Every catalog applies to every asset the viewer may view (DefectDojo holds no record of whether an organisation
     is certified, audited or an essential or important entity; the assessor picks the catalogs to read).
   - Logging and monitoring of the asset itself (ISO A.8.15, A.8.16; SOC 2 CC7.2) stay Manual: DefectDojo has no such
     records. Vulnerability monitoring (Scan Cadence, scans, KEV, SLA) is automatic.
3. Shared engine: the 6.5 evidence engine (`dojo/pro/compliance/eu.py`: facts, rules, statuses, overrides, packs,
   workbook) evaluates these catalogs too. A control may name several rules; its automatic status is Gap when any is
   a Gap, Evidence Present when any is present and none is a Gap, Not Applicable otherwise, with the rules' summaries
   joined. CRA and DORA controls keep one rule each, so their statuses and pack data are unchanged. New rules:
   business criticality recorded, and risk acceptances recorded (documented exceptions).
4. **Shared Evidence** page per asset: each rule is evaluated once, from one set of facts, and shown as one row with
   its status and summary, and the controls it answers across the catalogs that apply to the asset: ISO, SOC 2 and
   NIS2, plus CRA and DORA when EU Evidence Packs is in effect and the profile puts the asset in their scope. A
   control's assessor override, if any, is shown beside it. A filter narrows the table to one catalog, and the page's
   counts (pieces of evidence, answered controls, manual controls) then describe that catalog only.
5. Overrides and packs reuse `EuEvidenceOverride` and `EuEvidencePack` (catalog choices extended; migration
   `pro_compliance.0007`): asset edit permission to override, generate and delete; a pack is immutable; the workbook
   (Summary, Controls, Facts; `store_cells_as_text`) is built from the frozen JSON; GET pages write nothing. EU pages
   open only EU packs and the certification pages only certification packs.
6. Pages: `regulatory/certification` (the visible assets, paged, with their latest certification pack),
   `regulatory/certification/<asset>` (Shared Evidence), `regulatory/certification/<asset>/<catalog>` (evidence,
   overrides, packs), override form, pack page, workbook.
7. Nav: `certification_catalogs` ("Certification Catalogs", `fa-list-check`) in ACT after EU Evidence Packs, shown
   while the switch is in effect.

**Deviations from Pro.** A rail item and an asset list instead of an asset compliance tab (no asset compliance view in
the fork). Our own catalogs: different slices, identifiers in each standard's own numbering (A.8.8, CC7.1, Article
21(2)(e)), our own summaries; NIS2 from the Directive's Articles 20, 21 and 23 rather than the 2024/2690 annex
points. Shared Evidence rows are DefectDojo's evidence rules, not Pro's nine checks, and they cover ISO, SOC 2, NIS2,
CRA and DORA (no PCI DSS or FDA columns: PCI evidence has its own page and 6.7 is not built). States are Evidence
Present / Gap / Not Applicable / Manual; no narrative, attachments, OSCAL or SHA-256 artifacts. Nothing claims
certification, compliance or audit readiness: the pages show evidence DefectDojo records against the catalogs'
control identifiers, for an assessor.

**Built** (2026-11-22, PROGRESS "Certification Control Catalogs (ISO 27001, SOC 2, NIS2)"): as above, in
`dojo/pro/compliance/cert_catalogs.py` (ISO/IEC 27001 Annex A 18 controls, 5 with rules; SOC 2 13, 6 with rules; NIS2
13, 4 with rules: 21(2)(d), (e), (f) and (i); all version `2026.1`), `certification.py`, `eu.py` (`Control.also`,
`combine`, the catalog group) and `ui/cert_views.py`, migration `pro_compliance.0007_certification_catalogs`. ISO controls: A.5.9, A.5.19, A.5.20,
A.5.21, A.5.24, A.5.26, A.5.30, A.5.35, A.5.36, A.8.8, A.8.9, A.8.15, A.8.16, A.8.19, A.8.25, A.8.28, A.8.29, A.8.32.
SOC 2: CC2.3, CC3.2, CC3.4, CC4.1, CC4.2, CC6.8, CC7.1-CC7.5, CC8.1, CC9.2. A combined summary lists each distinct
sentence once. Not built: Pro's named assessments, narrative and attachments, OSCAL output, PCI DSS and FDA columns in
Shared Evidence, a REST API.

## FDA Cyber Device Pack: FD&C Act section 524B (P6 6.7)

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-22; signed in as the demo admin with the session
the 6.6 capture saved, every non-GET request aborted at the network layer (none was attempted), no form submitted, no
dialog confirmed; `/tmp/gemini-r4/p6-7/demo/`. The demo admin's UI language is Chinese, so English strings come from
the API and the locale bundle's English message ids. Pro's public docs do not describe the pack).
- Feature Flags page: **FDA Cyber Device Pack** (BETA): evaluate cyber devices against a catalog written for FD&C Act
  section 524B and produce an evidence pack with a component inventory, lifecycle metrics and an exported bill of
  materials. Separate from the Regulatory Profile, EU Evidence Packs and Certification Catalogs flags.
- Regulatory Profile (`GET /api/vue/regulatory_profiles/`) carries the FDA fields `is_cyber_device` (boolean),
  `device_identifier` (text), `submission_stage` (choice, default `not_applicable`), `patch_cycle_days` (integer or
  null) and `patch_cycle_rationale` (text). All three demo profiles have `is_cyber_device: false`.
- Catalog (`GET /api/vue/control_catalogs/9/`, `security_controls/?catalog=9`): "FDA Section 524B Cyber Device",
  version `524B`, source the FDA guidance page, a disclaimer (an assessment aid, not a decision on applicability or
  compliance), a wording note (titles and statements paraphrased, statute and guidance text not reproduced), and a
  remark that it follows the final guidance issued February 2026. 13 controls in four families keyed by statute
  subsection: postmarket monitoring (b)(1) 3, updates and patches (b)(2) 3, software bill of materials (b)(3) 4,
  processes and lifecycle (b)(4) 3; each control carries an evidence kind (manual or automated) and a weight.
- No rail item. The catalog is one of the seven in the asset compliance view's "Start Assessment" dialog
  (`/ui/compliance/<asset>/profile`), beside CRA, DORA, ISO 27001, NIS2, PCI DSS and SOC 2. No FDA assessment exists on
  the demo, so an FDA assessment page and pack were not seen; packs elsewhere hold an OSCAL assessment-results JSON and
  a workbook (`evidence_pack_snapshots`).
- Shared Evidence (`GET /api/vue/shared_evidence/?product=23`) maps FDA controls to three checks: remediation clock
  (QS-3), supply chain components (SB-1, SB-3) and coordinated disclosure (PM-2).
- Components and SBOMs belong to Pro's PSIRT Advisory Engine (`/api/vue/psirt/components/` answers 403 "not included in
  your license" on the demo) and its SBOM import; the All Components page (`/ui/component/all`) lists finding
  components with their versions and finding counts. Locale strings show an "Export SBOM and VEX" action offering
  CycloneDX, SPDX (SBOM only) and OpenVEX (VEX only), and per-dependency Support Level and End of Support.
- Pro's catalog wording, control ids and check descriptions were read for orientation only and are not reused.

**Sources (checked 2026-11-22; summarised in our own words, never quoted).**
- FD&C Act section 524B, "Ensuring cybersecurity of devices", 21 U.S.C. 360n-2 (added by Pub. L. 117-328, div. FF,
  title III, sec. 3305(a), 29 December 2022), read at https://www.law.cornell.edu/uscode/text/21/360n-2 (the page
  gives no currency date; the uscode.house.gov prelim URL answered 404): (a) the premarket submissions it applies to;
  (b)(1) a plan to monitor, identify and address postmarket vulnerabilities and exploits in a reasonable time,
  including coordinated vulnerability disclosure; (b)(2) processes and procedures for reasonable assurance that the
  device and related systems are cybersecure, with updates and patches (A) on a reasonably justified regular cycle for
  known unacceptable vulnerabilities and (B) as soon as possible out of cycle for critical vulnerabilities that could
  cause uncontrolled risks; (b)(3) a software bill of materials including commercial, open-source and off-the-shelf
  components; (b)(4) other requirements set by regulation; (c) the three-part definition of a cyber device.
- FDA, "Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket
  Submissions", final guidance issued 3 February 2026 (docket FDA-2021-D-1158; supersedes the edition issued
  27 June 2025),
  https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket
  (PDF `/media/119933/download`): section V.A.4(b) (machine-readable SBOM with the NTIA minimum elements; per
  component, the level of support and the end-of-support date; known vulnerabilities, including CISA KEV entries),
  V.A.6 (measures and metrics: share of vulnerabilities patched, time from identification to patch, time from patch to
  fielded devices), V.C (cybersecurity testing), VI (labeling, end of support) and VII.C.1-3 (documentation for
  section 524B(b)(1)-(3)).
- NTIA, "Framing Software Component Transparency: Establishing a Common Software Bill of Materials (SBOM)", October 2021,
  as the guidance cites it for the minimum elements (supplier, component name, version, other unique identifiers,
  dependency relationship, author of the SBOM data, timestamp). Read through the guidance's summary only.
- CycloneDX 1.6 JSON (https://cyclonedx.org/docs/1.6/json/) for the export's shape.

**Build.**
1. Switch (Q18, no flag): `ComplianceSettings.fda_cyber_device_pack_enabled` ("Enable FDA Cyber Device Pack"), off by
   default, a fifth card on the superuser-only `settings/regulatory-profiles` page. In effect only while Regulatory
   Profiles is on too, and the form refuses it alone (as EU Evidence Packs and Certification Catalogs do): the pack
   reads the profile's cyber device fields, disclosure policy, security contact and support period. While it is not in
   effect the nav item is hidden, every FDA page and the SBOM export are a 404, the FDA profile fields are neither
   shown nor accepted (page, card, API), and overrides, packs and saved profile values are kept.
2. Regulatory Profile fields (migration `pro_compliance.0008`), edited by people who may edit the asset:
   `is_cyber_device` ("Cyber Device", the manufacturer's own determination under section 524B(c)), `device_identifier`
   (a UDI device identifier or model number, up to 100 characters), `submission_stage` (Not Applicable, Preparing a
   Premarket Submission, Premarket Submission Sent, On the Market), `patch_cycle_days` (the routine update interval,
   1-3650) and `patch_cycle_rationale` (why that interval fits the device). DefectDojo records them and decides none.
3. Catalog `fda524b` in code (`dojo/pro/compliance/fda_catalog.py`, group `fda`, version `2026.1`): our own ids and
   summaries, each citing the statute subsection or the guidance section it paraphrases, in families (b)(1)
   postmarket vulnerabilities, (b)(2) processes, updates and patches, (b)(3) software bill of materials, (b)(4) and
   the guidance's premarket documentation. Automatic rules reuse the shared engine's facts (open KEV, SLA breaches,
   Scan Cadence, latest test, disclosure policy and security contact, support period, SLA policy) and add FDA facts:
   the routine patch cycle, critical findings past their SLA date, the component inventory (present, supplier and
   version recorded, support level and end of support recorded, components with active findings) and lifecycle
   metrics from findings (share mitigated, mean days from finding date to mitigation). Delivery to fielded devices,
   threat models, architecture views and labeling stay Manual: DefectDojo has no such records.
4. Applicability: the catalog applies to an asset whose profile marks it a cyber device; the asset list shows the
   viewable live cyber devices.
5. Component inventory per cyber-device asset, from what the viewer may see: the component name and version of the
   viewer's live findings on the asset (`get_authorized_findings`), and the Attack Surface Dependency records of the
   asset's Organization tied to the asset or to one of those findings (supplier, support level, end of support,
   pURL). One row per package URL: a finding's component is `pkg:generic/<name>@<version>` unless exactly one tied or
   asset-tied record of the same name and version names a typed pURL, which then absorbs it. Each row shows its
   source, its active and known-exploited finding counts, and is flagged when an active finding names it. Bounded
   (`MAX_INVENTORY_COMPONENTS`, then "truncated"); a fixed number of queries whatever its size.
6. SBOM export: CycloneDX 1.6 JSON built with the standard `json` module on demand (a GET that writes nothing):
   `metadata` (timestamp, DefectDojo as the tool, the asset as a `device` component with its device identifier),
   one `library` component per inventory row with a unique `bom-ref` (its pURL), name, version, pURL, supplier when
   recorded, and `defectdojo:*` properties for source, support level, end of support and finding counts; a
   `dependencies` entry from the device to every component. Same records and time give the same bytes (sorted
   components, `serialNumber` a UUID derived from the content). Components the viewer cannot see are never included.
7. Evidence, overrides and packs: the 6.5 engine (`eu.evidence`, `EuEvidenceOverride`, `EuEvidencePack`, the
   workbook with `store_cells_as_text`); the frozen pack's Facts hold the profile's FDA fields and the inventory
   counts. Shared Evidence lists the FDA controls beside the others while the pack is in effect and the asset is a
   cyber device. CRA, DORA, ISO, SOC 2 and NIS2 statuses are unchanged.
8. Pages: `regulatory/fda` (the viewable cyber devices, paged, latest pack), `regulatory/fda/<asset>` (evidence,
   overrides, packs, inventory summary), `regulatory/fda/<asset>/inventory` (the inventory table),
   `regulatory/fda/<asset>/sbom.json`, override form, pack page and workbook. Nav: `fda_cyber_device_pack`
   ("FDA Cyber Device Pack") in ACT after Certification Catalogs, shown while the switch is in effect.

**Deviations from Pro.** A rail item and an asset list instead of an assessment in the asset compliance view. Our own
catalog, ids and summaries; Evidence Present / Gap / Not Applicable / Manual, no weights, narrative, attachments or
OSCAL. The inventory is built from findings and Dependency records because Package Analysis (7.8) and Pro's PSIRT
inventory and SBOM import are not built: components a scanner never reported, and dependency relationships between
components, are not known, and the time for an update to reach fielded devices is shown as not recorded. CycloneDX
only (no SPDX, VEX or VDR). Nothing claims FDA clearance, approval, compliance or submission readiness: the pack
collects evidence DefectDojo records, for the manufacturer's submission team or an assessor.

**Built** (2026-11-22, PROGRESS "FDA Cyber Device Pack (FD&C Act section 524B)"): as above, in
`dojo/pro/compliance/fda.py` (switch, applicability, inventory, extra facts, CycloneDX export), `fda_catalog.py` (18
controls, 12 with rules, version `2026.1`: 524B-B1-PLAN, -B1-CVD, -B1-KEV, 524B-B2, -B2A, -B2B, -B2-SUPPORT,
-B2-FIELD, 524B-B3, -B3-ELEMENTS, -B3-SUPPORT, -B3-VULNS, 524B-B4, GD-RISK, GD-ARCH, GD-TEST, GD-METRICS, GD-LABEL),
`eu.py` (seven new rules, the `fda` group, `Catalog.extra_facts`), `certification.py` (Shared Evidence reads FDA for
cyber devices) and `ui/fda_views.py`; migration `pro_compliance.0008_fda_cyber_device_pack`. A finding component
joins a record only on an exact name and version match (`PyYAML` and `pyyaml` stay two rows). Pre-existing, not
changed: the Regulatory Profile page's "Back to <asset>" button overflows a 390 px screen for a long asset name.

## Federal Compliance: FedRAMP POA&M and ConMon (P6 6.8 part A)

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-22; signed in as the demo admin with the public
demo credentials, every non-GET request aborted at the network layer (none was attempted), no form submitted;
`/tmp/gemini-r4/p6-8a/demo/`. Pro's public docs do not describe these pages).
- Feature flag `compliance` (PRO-FEATURE-MAP §1: "FedRAMP POA&M and ConMon, CMMC L2, NIST 800-53 coverage"). No rail
  item: the pages are tabs of the asset compliance view `/ui/compliance/<asset>/...`: Profile, POA&M Items, Snapshots,
  CMMC, EU Evidence (with its own flag), Coverage, Shared Evidence.
- Compliance Profile (`GET /api/vue/compliance_profiles/?product=<id>`), one per asset, so one asset is one system
  boundary: Enabled ("Turn compliance tracking on for this asset"), Automatic Sync ("Keep POA&M items in sync with
  findings"), POA&M ID Prefix (required, at most 10 characters, default `V`), Impact Level (LI-SaaS, Low, Moderate,
  High), Cloud Service Provider, System / Offering Name, FedRAMP System Identifier, Default Point of Contact, Scan Item
  Policy ("Include All Open Items" or "Past-Due Scan Items Only (ConMon Minimum)"), OSCAL SSP Reference, and an OSCAL
  version pin (default `1.0.4`).
- POA&M Items (`GET /api/vue/poam_items/?product=<id>`): table POA&M ID, Weakness, Risk, Status (Open, Closed),
  Scheduled Completion, Point of Contact, Vendor Dependency; an "Edit POA&M Item" form with Scheduled Completion,
  Point of Contact, Resources Required, Remediation Plan, Comments, Adjusted Risk Rating, Risk Adjustment, False
  Positive, Operational Requirement, Deviation Rationale, Vendor Dependency, Vendor Product. Items carry
  `display_id`, `sequence_number`, `weakness_name`, `detector_source`, `original_risk_rating`,
  `original_detection_date`, `status_date`, `aggregation_key` (items are aggregated; hand-entered items have none),
  `is_configuration_item` and `is_cm6_consolidated`. The demo asset has no items.
- Snapshots (`GET /api/vue/poam_snapshots/`): Generate Snapshot (POST `poam_snapshots/generate`), a period (month),
  status (Pending, Processing, Completed, Failed), Open Items, Late Items, Completed and artifacts `fedramp_xlsx`
  ("FedRAMP POA&M workbook (xlsx)") and OSCAL JSON, each with a SHA-256. The one demo snapshot failed OSCAL schema
  validation because `poam-items` was empty (`minItems: 1`).
- Summary (`GET /api/vue/compliance_summary/`): open and overdue POA&M counts ("%(count)s POA&M items past their
  scheduled completion"), latest and missing snapshot period, CMMC score, coverage.
- CMMC (`/ui/compliance/<asset>/cmmc`): a CMMC Level 2 assessment of the 110 NIST SP 800-171 requirements with an SPRS
  score; Coverage (`/coverage`): open findings against NIST SP 800-53 5.2.0 controls by family. Both are part B.
- Pro's labels and field names were read for orientation only.

**Sources (US Government public works; checked 2026-11-22).**
- FedRAMP, "FedRAMP Plan of Action and Milestones (POA&M) Template" (SSP Appendix O), version 3.0 of 2025-11-17
  (Record of Changes: 2.0 2023-08-30, 2.1 2024-03-29 added the Configuration Findings tab, 3.0 "Added Instructions
  Tab, consolidated reporting fields, and simplified input requirements"),
  https://www.fedramp.gov/resources/templates/FedRAMP-POAM-Template.xlsx. Tabs: Instructions, Open POA&M Items,
  Closed POA&M Items, Configuration Findings, PL-2 Findings, Record of Changes. Open tab: a header block (Cloud
  Service Provider, Cloud Service Offering, Impact Level, POA&M Date) and 27 columns B-AB: POAM ID, Controls,
  Weakness Name, Weakness Description, Weakness Detector Source, Weakness Source Identifier, Asset Identifier, Point
  of Contact, Resources Required, Remediation Plan, Original Detection Date, Scheduled Completion Date, Status Date,
  Vendor Dependency, Last Vendor Check-in Date, Vendor Dependent Product Name, Original Risk Rating, Adjusted Risk
  Rating, Risk Adjustment, False Positive, Operational Requirement, Deviation Rationale, Supporting Documents,
  Comments, Binding Operational Directive 22-01 tracking, Binding Operational Directive 22-01 Due Date, CVE. The
  Closed and Configuration Findings tabs have the same columns (A-AA; "Overall Remediation Plan"). Its Scheduled
  Completion Date formula is the Original Detection Date plus 30 (High), 90 (Moderate) or 180 (Low) days, using the
  Adjusted Risk Rating when a Risk Adjustment is "Yes"; its rating lists are Low, Moderate, High (adjusted also
  N/A), and Risk Adjustment, False Positive and Operational Requirement take Yes, No or Pending (Yes means approved;
  an approved false positive moves to the Closed tab). The workbook is read for its column set only and is not
  shipped.
- FedRAMP legacy POA&M playbook page, https://fedramp.gov/legacy/playbook/csp/authorization/poam/ (marked
  reference-only on 2026-06-24 during the transition to FedRAMP's Consolidated Rules for 2026): Critical and High
  risks within 30 days of discovery, Moderate within 90, Low within 180; deviation requests are risk adjustments,
  false positives and operational requirements; vendor dependencies are not deviation requests.
- FedRAMP, "Continuous Monitoring Playbook", version 1.0 of 2025-11-17
  (https://www.fedramp.gov/resources/documents/Continuous_Monitoring_Playbook.pdf): late-remediation triggers count
  POA&M items aged more than 30 days (High) and 90 days (Moderate); the monthly deliverables are the POA&M and the
  Integrated Inventory Workbook; it lists the Continuous Monitoring Strategy Guide v3.2 (2018), Vulnerability
  Scanning Requirements v3.0 (2024) and the Continuous Monitoring Performance Management Guide v3.0 (2023).
- FedRAMP, "Integrated Inventory Workbook Template" (SSP Appendix M), version 3.1 of 2024-12-06,
  https://www.fedramp.gov/resources/templates/SSP-Appendix-M-Integrated-Inventory-Workbook-Template.xlsx: Inventory
  tab, 25 columns B-Z from UNIQUE ASSET IDENTIFIER to End-of-Life.
- NIST OSCAL Plan of Action and Milestones model 1.1.3 (released 2025-11-26; latest OSCAL release 1.2.3 of
  2026-08-07): `oscal_poam_schema.json` from the v1.1.3 GitHub release and
  https://pages.nist.gov/OSCAL-Reference/models/v1.1.3/plan-of-action-and-milestones/json-reference/. Required: root
  `uuid`, `metadata`, `poam-items` (at least one); metadata `title`, `last-modified`, `version`, `oscal-version`;
  observation `uuid`, `description`, `methods`, `collected`; risk `uuid`, `title`, `description`, `statement`,
  `status` (open, investigating, remediating, deviation-requested, deviation-approved, closed); poam-item `title`,
  `description`; date-times carry a time zone; an OSCAL SSP is imported or a `system-id` given.
- Not used: FedRAMP's 2026 Vulnerability Detection and Response rules (FRR-VDR; a December 2026 maintenance date per
  the unreviewed FAQ at https://www.fedramp.gov/vdr-migration/faq/) replace the High/Moderate/Low clocks for
  providers that adopt them. This slice follows the template's 30/90/180 days; the VDR timeframes are an owner
  question. The CSP POA&M Template Completion Guide URL answered 404, and automate.fedramp.gov (FedRAMP's OSCAL
  extension names) did not resolve.

**Build.**
1. Switch (Q18, no flag): `ComplianceSettings.federal_compliance_enabled` ("Enable Federal Compliance"), off by
   default, a sixth card on the superuser-only `settings/regulatory-profiles` page. It does not need Regulatory
   Profiles: Pro keeps the FedRAMP profile separate from the regulatory profile, and nothing here reads it. Off: the
   nav item is hidden, every page and export is a 404, and nothing else changes (profiles, item details and
   snapshots are kept).
2. FedRAMP profile (new side table `FedrampProfile`, one-to-one with the asset; migration `pro_compliance.0009`),
   edited with asset edit permission: Track POA&M (Pro's Enabled), POA&M ID Prefix (1-10 letters, digits, `-` or
   `_`, default `V`), Impact Level (LI-SaaS, Low, Moderate, High), Cloud Service Provider, Cloud Service Offering,
   FedRAMP System Identifier, Default Point of Contact, Scan Item Policy (all open items / past-due items only) and
   OSCAL SSP Reference. One asset is one system boundary, as in Pro. No Automatic Sync or OSCAL version pin: items
   are computed live from findings, and the export is OSCAL 1.1.3.
3. POA&M items, computed on read from the viewer's live findings of a tracked asset
   (`get_authorized_findings(Finding_View)`, not duplicates, severity Critical, High, Medium or Low): Closed when
   mitigated (and not a false positive), Open when not closed and active, a false positive or risk accepted; other
   inactive findings (out of scope, inactive without a reason) are not items. One item per finding, POA&M ID
   `<prefix>-<finding id>` (stable; changing the prefix changes every ID). Columns: Weakness Name = title, Weakness
   Description = description, Weakness Detector Source = test type, Weakness Source Identifier = the tool's
   vulnerability id, Asset Identifier = the finding's locations (or endpoints without Locations), one per line, at
   most 20, else the asset name; Point of Contact = the item's, else the profile default; Original Detection Date =
   the finding date; Original Risk Rating from severity (Critical and High -> High, Medium -> Moderate, Low -> Low;
   Info is not an item; a Critical item's Comments say so); Scheduled Completion Date = detection date + 30 / 90 /
   180 days; Status Date = mitigation date when closed, else the latest of the item's edit, the finding's last status
   update and the detection date; BOD 22-01 tracking = Yes when the finding is known exploited; CVE = its CVE ids.
   Overdue (server-side, also as a query filter): open and today is after the scheduled date. Blank, because
   DefectDojo holds no such data: Controls (part B), Adjusted Risk Rating, Supporting Documents, BOD 22-01 Due Date
   (DefectDojo keeps only the date a CVE joined KEV).
4. Deviation requests, read-only from OSS records: False Positive = Pending for a finding marked false positive;
   Operational Requirement = Pending for a risk-accepted finding, with the acceptance's name and decision details as
   the Deviation Rationale; Risk Adjustment = No. Pending because DefectDojo records the provider's own decision, not
   the agency's approval, so the items stay on the Open tab (the template moves only approved false positives).
5. Item details (new side table `PoamItemDetail`, one-to-one with the finding), edited with asset edit permission:
   Point of Contact, Resources Required, Remediation Plan (with planned milestones), Vendor Dependency, Last Vendor
   Check-in Date, Vendor Dependent Product Name (required with a vendor dependency, empty without) and Comments.
6. ConMon snapshot (new side table `PoamSnapshot`, like 6.5 packs): Generate (POST, asset edit) freezes, for a chosen
   month, the profile header, the Open items (all open, or only overdue ones under the past-due policy), the Closed
   items, an inventory and the counts (open, late, completed in the month) as JSON. A snapshot is never changed
   (`save` refuses) and can be deleted (POST). Its workbook is built on demand with the repo's openpyxl path and
   `store_cells_as_text`: Open POA&M Items (header block, the 27 columns from B), Closed POA&M Items, Configuration
   Findings (headers only: DefectDojo does not classify configuration findings), Inventory (Appendix M columns: unique
   asset identifier, IP address and DNS name or URL from the asset's locations or endpoints, the rest blank) and
   Notes (period, generated by and at, the notice, truncation and the columns left blank). At most 5,000 items per tab
   and 2,000 inventory rows, then "truncated".
7. OSCAL POA&M 1.1.3 JSON with the standard `json` module (no new dependency), for the live items and for each
   snapshot (GET writes nothing): metadata (title, last-modified, version, oscal-version), `import-ssp` with the
   profile's OSCAL SSP Reference or the placeholder `#system-security-plan` (with a remark), `system-id` when
   recorded, one observation, risk and poam-item per item. UUIDs are uuid5 of the asset, kind and finding (the
   document's of its content), so the same records and time give the same bytes. Risk status: closed, or
   deviation-requested for a pending deviation, else open; deadline = scheduled date; a remediation for a recorded
   plan; a risk-log entry for the closure. DefectDojo-specific values are props in the namespace
   `https://www.defectdojo.org/ns/oscal` (POA&M ID, risk ratings, deviations, vendor dependency, asset identifiers).
   With no item the export answers 409: OSCAL needs at least one poam-item.
8. Pages under `regulatory/fedramp`: the tracked assets the viewer may view (open and overdue counts, latest
   snapshot) with a bounded search to open an untracked asset's profile; per asset the POA&M Items tab (Open,
   Overdue, Closed, paged), the item form, Snapshots, Profile and the OSCAL export; snapshot page, workbook, OSCAL and
   delete. CMMC and Coverage show as not yet available (part B). Nav `federal_compliance` ("Federal Compliance") in
   ACT after FDA Cyber Device Pack. Reads need asset view, writes asset edit; RBAC mode and OSS mode both decide.

**Deviations from Pro.** A rail item and an asset list instead of tabs of the asset compliance view. One item per
finding instead of Pro's aggregated items, and no hand-entered items. Deviations are read-only and Pending, not
editable Yes/No/Pending; no Adjusted Risk Rating. Snapshots are built synchronously, with no status, SHA-256 or schema
validation step. OSCAL 1.1.3 with DefectDojo props instead of a pinned 1.0.4 with FedRAMP extensions. No summary
widget. Nothing claims FedRAMP authorization, an ATO, compliance or readiness: DefectDojo prepares POA&M and ConMon
material from its records for the provider's own submission.

**Built** (2026-11-22, PROGRESS "Federal Compliance part A: FedRAMP POA&M, ConMon workbook, OSCAL POA&M"): as above, in
`dojo/pro/compliance/fedramp.py` (switch, profile, item rules, overdue filter, deviations, inventory, snapshot data,
workbook, OSCAL), `ui/fedramp_views.py`, `ui/forms.py` (`FedrampProfileForm`, `PoamItemDetailForm`,
`PoamSnapshotForm`) and the `fedramp_*.html` templates; migration `pro_compliance.0009_federal_compliance`. Generated
OSCAL documents validated with 0 errors against NIST's `oscal_poam_schema.json` v1.1.3 in a one-off check (the schema is
not committed). Owner questions: whether FedRAMP's 2026 VDR timeframes should replace the 30/90/180-day clock for
providers that adopted them; whether agency approval of deviations (Yes) and an Adjusted Risk Rating should be
recordable; whether items should be aggregated per weakness as in Pro.

### Part B: CMMC Level 2 (NIST SP 800-171 Rev. 2) and NIST SP 800-53 coverage (P6 6.8 part B)

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-22 with the session part A saved, every non-GET
request aborted at the network layer (none was attempted), no form submitted; `/tmp/gemini-r4/p6-8b/demo/`).
- CMMC tab (`/ui/compliance/<asset>/cmmc`, "CMMC Level 2 Assessment", a Recompute button): a beta notice that SPRS
  scores and weights are advisory and pending validation against the DoD Assessment Methodology; an SPRS Score card
  ("-203 of 110"), a status (In Progress), Conditional Eligible and POA&M Closeout Due; a paged table of the 110
  requirements with Requirement, Title, Points, Result (Met, Not Met, N/A, Planned), Partial Credit and Evidence.
  `GET /api/vue/cmmc_assessments/?product=<id>` holds `sprs_score`, `total_points` 110, `score_ratio`,
  `conditional_eligible`, `ineligible_planned`, `result_counts` and `closeout_due_date`;
  `cmmc_requirement_results` rows carry `control_label`, `sprs_weight`, `sprs_partial_weight` (3 for 3.13.11 only),
  `has_posture_evidence`, `status` and `partial_credit`. The demo's weights are 44 at 5, 14 at 3, 51 at 1 and 3.12.4
  at 0 (313 in all, so the floor is -203); every demo requirement is Not Met.
- Coverage tab (`/coverage`, "Control Coverage"): "open-weakness posture against NIST SP 800-53 5.2.0", one card per
  800-53 family with "0/147 controls affected" style counts (every control and enhancement), and a table Control,
  Title, Family, Open, Total Mapped, Max Severity, empty on the demo: findings gain control mappings from
  scanner-provided control references or manual mapping (`GET /api/vue/control_coverage/?product=<id>`).
- Shared Evidence is its own tab in Pro (`/ui/compliance/<asset>/shared` answers 404 on the demo).
- Pro's labels, weights table and texts were read for orientation only; the points below come from 32 CFR 170.24.

**Sources (US Government public works; checked 2026-11-22).**
- 32 CFR Part 170, CMMC Program (eCFR, as of 2025-11-01): section 170.2 incorporates NIST SP 800-171 Revision 2,
  February 2020 (includes updates as of January 28, 2021) by reference, so CMMC Level 2 is assessed against Rev. 2,
  not Rev. 3. Section 170.24 (scoring): Met, Not Met or N/A per requirement (N/A counts as Met); the maximum Level 2
  score is the number of requirements (110) and each Not Met requirement subtracts its value, possibly below zero;
  five points for the 42 requirements it lists by name plus IA.L2-3.5.3 and SC.L2-3.13.11 when not implemented at all,
  three points for the 14 it lists, one point for the rest; partial credit (three points) only for 3.5.3 (MFA for
  remote and privileged users only) and 3.13.11 (encryption not FIPS-validated); no up-to-date system security plan
  (3.12.4) means the assessment cannot be completed. Section 170.21(a)(2) (POA&M): a Conditional Level 2 status needs
  a score of at least 0.8 of the maximum, no POA&M requirement worth more than one point (except 3.13.11 at three
  points), and none of 3.1.20, 3.1.22, 3.12.4, 3.10.3, 3.10.4 or 3.10.5 on the POA&M; closeout within 180 days.
- NIST SP 800-171 Rev. 2, https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final: the requirement list
  (`sp800-171r2-security-reqs.xlsx`: 110 requirements, families 3.1-3.14 with 22, 3, 9, 9, 11, 3, 6, 9, 2, 6, 3, 4, 16
  and 7 requirements, each marked basic or derived) and Appendix D (mapping to SP 800-53 Rev. 4 controls, which keep
  their identifiers in Rev. 5 for the controls used here: 3.4.1 CM-8, 3.11.1 RA-3, 3.11.2 and 3.11.3 RA-5, 3.12.1 CA-2,
  3.12.2 CA-5, 3.12.3 CA-7, 3.14.1 SI-2, 3.14.3 SI-5).
- NIST SP 800-53 Rev. 5, September 2020 (includes updates as of 10 December 2020), release 5.2.0 of 27 August 2025,
  https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final: the control identifiers and names of the coverage view.
- The FedRAMP POA&M Template v3.0 (part A's source) gives "RA-5, SC-13, IR-3" as its Controls example, and the
  FedRAMP Continuous Monitoring Playbook v1.0 places the scanning requirements in RA-5.
- Not used: the DoD NIST SP 800-171 Assessment Methodology v1.2.1 (2020), which 32 CFR 170.24 supersedes for CMMC;
  NIST SP 800-171 Rev. 3 (May 2024), which 32 CFR 170 does not incorporate.

**Build.**
1. No new switch (Q18): CMMC and Coverage are part of Federal Compliance (`federal_compliance_enabled`) and need no
   Regulatory Profile. They apply to every live asset the viewer may view, tracked or not (CMMC does not depend on
   FedRAMP tracking); off, every new page and export is a 404.
2. Catalog `cmmc_l2` in code (`dojo/pro/compliance/cmmc_catalog.py`, group `cmmc`, version `2026.1`): the 110
   requirement IDs of SP 800-171 Rev. 2 in its 14 families, each with our own short summary, its basic/derived kind
   and its 32 CFR 170.24 point value. Automatic rules only where DefectDojo holds records: 3.11.2 (Scan Cadence and
   scans), 3.11.3 (SLA breaches, open known-exploited findings, risk acceptances on record), 3.12.2 (POA&M items:
   tracking on, every open item has a remediation plan and none is overdue), 3.12.3 (Scan Cadence and a ConMon
   snapshot generated in the last 31 days), 3.14.1 (SLA breaches and open known-exploited findings), 3.14.3 (open
   known-exploited findings, the CISA KEV advisories). The other 104, the audit family 3.3 included (DefectDojo holds
   no audit records of the asset's own systems), are Manual.
3. Evidence, overrides and packs: the 6.5 engine (`eu.evidence`, `EuEvidenceOverride`, `EuEvidencePack`, the
   workbook with `store_cells_as_text`); migration `pro_compliance.0010` adds the catalog to the catalog choices. Two
   new rules, `poam_plans` and `conmon_snapshot`, read facts only this catalog adds (`cmmc.extra_facts`: tracking,
   open, overdue and plan-less items as the viewer sees them, latest snapshot time). CRA, DORA, ISO, SOC 2, NIS2 and
   FDA statuses are unchanged.
4. Estimated score, computed from the evidence and frozen into each pack: per requirement, the assessor override if
   one is set (Evidence Present = Met, Gap = Not Met, Not Applicable = N/A), else the automatic status (Evidence
   Present = Met, Gap = Not Met); a Manual requirement without an override, or an automatic Not Applicable, is Not
   Assessed. Only an assessor makes a requirement N/A. Estimate = 110 minus the points of every Not Met and every Not
   Assessed requirement (Not Assessed is never counted as Met); the page also shows the score if every Not Assessed
   requirement turned out Met, as the upper end of the range. No partial credit: 3.5.3 and 3.13.11 subtract their
   full five points. When 3.12.4 is not Met, the page says an assessment cannot be completed without a system
   security plan. The 32 CFR 170.21(a)(2) POA&M conditions are evaluated on the estimate and shown with the
   requirements that block them. Wording: an estimate from DefectDojo evidence and assessor overrides, not an
   official SPRS score, a submission, an assessment result or a certification.
5. Coverage (`cmmc.coverage`): NIST SP 800-53 Rev. 5 controls a vulnerability management tool holds evidence for
   (RA-3, RA-5, RA-7, SI-2, SI-5, CA-2, CA-5, CA-7, CA-8, CM-8, SA-11), each with the DefectDojo evidence rules that
   answer it (evaluated once from one set of facts), the CMMC requirements NIST's Appendix D maps to it with their
   assessor status, and the controls of the other catalogs in effect for the asset (CRA and DORA, ISO 27001, SOC 2 and
   NIS2, FDA 524B) that read the same rules, with their assessor status. Controls with no rule say so. The rule
   links are DefectDojo's own (shared evidence), not an official crosswalk; only the CMMC links come from NIST.
6. POA&M Controls column (part A): "RA-5" for an item whose finding came from an imported scan report (its test has
   a scan type), blank for a finding entered by hand, whose control DefectDojo cannot tell. Shown on the item page,
   in the snapshot workbook (older snapshots keep it blank) and noted on the Notes tab; the OSCAL export is unchanged.
7. Shared Evidence lists the CMMC requirements beside the others while Federal Compliance is on (and Certification
   Catalogs is in effect for the page to exist).
8. Pages: the CMMC and Coverage tabs of an asset (`regulatory/fedramp/<asset>/cmmc`, `.../coverage`), the override
   form and clear, Generate Pack (POST), the pack page, its workbook (with a Score sheet) and delete; the tabs replace
   part A's "not yet available" placeholders. Reads need asset view, writes asset edit; RBAC mode and OSS mode both
   decide. Every read is a fixed number of queries.

**Deviations from Pro.** Assessor overrides on the shared engine instead of a separate assessment with Planned
results, assessment dates, closeout tracking and partial credit; the estimate deducts Not Assessed requirements
instead of starting every requirement as Not Met. Coverage is a curated list of vulnerability management controls
with evidence and catalog links, not counts of findings mapped to every 800-53 control through scanner control
references. No SPRS submission, OSCAL assessment results or REST API. Nothing claims CMMC certification, a passing
assessment, an SPRS score or 800-53 compliance: DefectDojo shows the evidence its records hold against the requirement
IDs, for the assessor.

**Built** (2026-11-22, PROGRESS "Federal Compliance part B: CMMC Level 2 (NIST SP 800-171 Rev. 2) and NIST SP 800-53
coverage"): as above, in `dojo/pro/compliance/cmmc_catalog.py` (110 requirements, 6 with rules: 3.11.2, 3.11.3,
3.12.2, 3.12.3, 3.14.1, 3.14.3; version `2026.1`; the 32 CFR 170.24 point table; the 11 coverage controls),
`cmmc.py` (extra facts, score, coverage), `eu.py` (the `cmmc` group, rules `poam_plans` and `conmon_snapshot`,
`Catalog.score` frozen into evidence and packs, the workbook's Score sheet), `eu_catalogs.py` (`Catalog.score`),
`certification.py` (Shared Evidence reads CMMC while Federal Compliance is on), `fedramp.py` (`SCAN_CONTROLS`, the
Controls column and its Notes row) and `ui/cmmc_views.py`; migration `pro_compliance.0010_cmmc_catalog` (catalog
choices only). The Score sheet lists each result by its key (`met`, `not_met`, `not_applicable`, `not_assessed`).
Owner questions: whether partial credit for 3.5.3 and 3.13.11 should be recordable (it needs a field the shared
override does not have); whether Coverage should also count findings per 800-53 control from scanner control
references as Pro does; whether hand-entered findings should take a Controls value.

## Form Configuration (`/settings/form-configuration`)

**Pro reference** (Pro docs; the page was captured on the 3.5.101 demo on 2026-11-17: a list of named form
configurations, columns Name, Forms Customized, Updated, with **New Form Configuration**; the demo has one, "Default").
Route `/ui/settings/form-configuration`. Rail: SETTINGS › UI
Defaults › **Form Configuration** (`fa-list-check`). Hub tile: "Choose which fields the create and edit forms show,
require extra fields, and expand Optional Fields by default." Administrators only; instance-wide.
- Layout: a form selector (the create/edit form to configure, e.g. Finding, Asset); a field list with one row per
  field, a drag handle on the left and a **State** column; the setting "Expand Optional Fields by Default"; buttons
  **Save** and **Reset to Defaults** (each form saves separately).
- States: **Not Configurable** (cannot be moved, hidden or made optional), **Always Required** (stays mandatory; can
  be reordered), **Configurable** (offers Placement "Main" or "Optional" — the collapsible Optional Fields section —,
  **Required**, **Disabled**: removed from the form, which then submits the field's default).
- Drag to reorder (ordering does not change placement). Disabled fields have no in-place editor on the Finding,
  Engagement and Asset pages; required fields cannot be saved empty there. Custom fields appear only for Organizations,
  Assets, Engagements, Tests, Findings and Risk Acceptances; a required custom field is Always Required.

**Current state.** Nothing exists. The forms are OSS classes (e.g. `dojo/finding/ui/forms.py`,
`dojo/product/ui/forms.py`, `dojo/engagement/ui/forms.py`, `dojo/test/ui/forms.py`); most render through
`dojo/templates/dojo/form_fields.html`.

**Build** (only after the owner accepts the two touch points).
1. `dojo/pro/shell/models.py`: `FormConfiguration` (`form_key` unique: `finding`, `asset`, `engagement`, `test`,
   `organization`, `risk_acceptance`; `fields` JSON `[{name, placement: "main"|"optional", required, disabled,
   order}]`; `expand_optional`; `updated_by`, `updated_at`).
2. `dojo/pro/shell/form_config.py` (new): `FORMS = {form_key: (dotted OSS form class, label)}`; `field_states(form_class)`
   (model-required fields are Always Required; primary keys and hidden fields are Not Configurable; the rest are
   Configurable); `apply(form, form_key)` sets `required`, removes disabled fields, orders `form.fields`, and marks
   optional fields with a widget attribute `data-pro-placement="optional"`.
3. In `ShellConfig.ready()`, wrap each listed form class's `__init__` so `apply()` runs after the original (no OSS file
   changes). In `dojo/templates/dojo/form_fields.html`, one `Pro:` block renders fields marked optional inside
   `<details class="dd-optional-fields"{% if expand %} open{% endif %}>` titled "Optional Fields".
4. Page `settings/form-configuration` (`pro_form_configuration`, superuser; GET renders, POST saves the selected form
   with CSRF; "Reset to Defaults" deletes that form's row), template with a sortable list (keyboard-operable up/down
   buttons as well as drag).
5. Nav: `NavItem("ui_defaults.forms", _("Form Configuration"), "fa-list-check", ("pro_form_configuration",),
   visible=_superuser, description=<hub copy>)` in the UI Defaults group, before Layout Defaults.

**Done when.**
- The page is superuser-only; POST needs CSRF; tests in new `unittests/pro/test_shell_form_configuration.py`:
  `test_required_is_enforced_on_submit`, `test_disabled_field_is_absent_and_default_saved`,
  `test_always_required_cannot_be_disabled`, `test_reset_restores_oss_form`, `test_no_configuration_means_no_change`
  (the OSS form behaves exactly as upstream when nothing is saved), plus the upstream form suites closest to the
  wrapped forms (`unittests.test_finding_model`, `unittests.test_rest_framework`) passing.
- Layout as specified in both themes; ruff, check, makemigrations clean.

**Watch for.** A configuration must never make an OSS form accept less than its model requires; Always Required is
computed from the model, not stored.

**R4 (RBAC mode, 2026-11-20): Default Profiles per group.** With `DD_PRO_RBAC_ENABLED` set, a Default Profile may be
assigned to groups as well as users. Resolution order of every default: the user's own choice (unless layout
customization is restricted for them) > the top-ranked profile assigned to the user > the top-ranked profile assigned to
a group the user is a member of > the Instance Defaults > the built-in default. A profile assigned directly always
beats a group's, whatever the ranks. With RBAC mode off, group assignments are ignored and the column stays
unavailable.

## Customizable Page Layouts

**Pro reference** (captured read-only on the 3.5.200 demo on 2026-11-20). Six object pages have layouts:
Organization, Asset, Engagement, Test, Finding and Risk Acceptance (`page_key` `organization`, `asset`, `engagement`,
`test`, `finding`, `risk_acceptance`). Lists and dashboards are not page layouts.
- **Page Layout button** (grid icon, aria-label "Page Layout") in the page header next to Fix and the Actions cog.
  Its popover lists **Default** (bookmark icon, the shipped layout) and the user's layouts with a check on the active
  one, then **New Layout**, **Manage Layouts** and **Edit Layout** (hidden while editing; the button then reads "Page
  Layout (Editing)"). Choosing a layout sends no request: the browser keeps `localStorage` `pageLayout:<page>` =
  `{"activeLayoutId": <id>}`, with `"__shipped__"` for Default.
- **Edit Layout on Default** opens "Create a Personal Layout" ("The **Default** layout is owned by another user.
  Editing creates a personal copy, visible only to its creator.", Layout Name, **Create and Edit**). **Edit mode** is a
  12-column grid: each card has a gear (Configure Widget), a red trash (Remove Widget, confirmed with "Remove the "X"
  widget from this layout?" Cancel / Remove) and a resize handle; the header shows **Add Widget** and **Done
  Editing**, which saves the `widgets` and the `layout` and sends nothing when nothing changed.
- **Add Widget** offers a catalog: Field, Simple Table, Threat Intelligence, Source Ratings, Acceptance History,
  Security Controls, AI Verdict, Data Table, Feed and Tabs. **Configure Widget** sets a Title and Icon, and the
  settings of composite widgets (tabs, fields, groups).
- **Manage Layouts**: Shipped With DefectDojo (Default; Clone), Saved Layouts (Set as My Default, Rename inline,
  Clone, Share, Transfer, Delete) and Shared Templates. **New Layout**: Layout Name and Start From **Blank Layout** or
  **Copy of Default**. **Share With Groups**: Visible To Only Me / Specific Groups / Everyone. **Transfer Ownership**
  moves a layout to a group.
- JSON: `widgets = [{id, type, title, icon, config}]` and `layout = {<widget id>: {x, y, w, h, min_w, min_h, max_w,
  max_h}}`. **Defaults**: the Instance Defaults tab lists shared layouts per page, a Default Profile has a Page
  Layouts card with Add Page rows (Page, Select a Default), and superusers set the instance default from a shared
  layout's own menu.

**Built here (P5 5.5 part 2).** The Finding page, as the owner decided (PRO-FEATURE-MAP.md, Owner answers
2026-11-20).
- Store: `pro_shell.PageLayout` (owner, `shared`, Pro's `widgets` / `layout` JSON plus `hidden`, the cards the layout
  removed) and `PageLayoutDefault` (user, profile or instance, with the same partial unique constraints as
  `TableViewDefault`), both pghistory-tracked. Service `dojo/pro/shell/page_layouts.py`; card registry
  `constants.PAGE_LAYOUT_PAGES`; session JSON endpoints under `shell/page-layouts/<page>` (`pro_page_layouts`,
  `pro_page_layout`, `pro_page_layout_clone`, `pro_page_layout_default`, `pro_page_layout_instance_default`).
- A widget is `{type: "card", config: {card: <key>}}`; every write is checked against the registry (unknown keys,
  cards, types and positions are refused), and every read drops unknown cards and appends the registry cards a
  layout neither shows nor hides, so a card the page gains later never disappears. "Blank" hides every card.
- The page marks each top-level card with `data-pro-card="<key>"` (the four Pro cards carry it in their own
  templates) and includes the button once. With Default, nothing on the page moves. With a layout,
  `page-layouts.js` moves the cards into a 12-column grid; hidden cards stay in the DOM inside a hidden stash. The
  server renders exactly what it rendered before: a layout only reorders, resizes or hides cards the OSS view
  authorized, so a shared layout reveals nothing.
- Sharing (Only Me / Everyone), Set as My Default, instance and profile defaults, and the restriction behave as for
  saved table views (same `can_share`; restricted users cannot create, change, delete or choose a default, and get
  the profile or instance default; instance and profile defaults must be shared, even for their author).

**Built here (P5 5.5 part 3).** The same engine, unchanged, on the other five object pages. Each OSS template has
one `Pro:` line with `{% pro_page_layout "<page>" %}` in its first card's header (next to the Actions menu) and a
`data-pro-card` attribute on each top-level panel; the Pro Custom Fields card carries its own. Card registry:
- Organization (`view_product_type.html`): description, assets, authorized_users, details.
- Asset (`view_product_details.html`): description, metrics, technologies, regulations, benchmarks,
  authorized_users, metadata, custom_fields (Pro), sla, languages, product_metadata, contacts, notifications.
- Engagement (`view_eng.html`): description, presets, tests, risk_acceptances, additional_features (the checklist,
  questionnaires, notes and files stay inside it, as on the page), details, custom_fields (Pro), cicd.
- Test (`view_test.html`): overview, description, import_history, finding_groups (a wrapper around the Groups
  heading and its collapsible table, which are two sibling panels), findings, files, notes (a wrapper around the
  notes include).
- Risk Acceptance (`view_risk_acceptance.html`): expired, overview, decision, accepted_findings, add_findings, proof,
  notes. The button is on the view only; the edit form (same template, `edit_mode`) is left as OSS renders it.
On the two-column pages (Organization, Asset, Engagement) a layout's grid spans the whole row: it is placed where
the cards' closest common ancestor holds the first card. Instance Defaults has a row per page and a Default Profile's
Add Page rows offer all six pages; nothing is listed as coming later.

**Deviations from Pro.**
- Cards, not Pro's widget catalog: no Field, Simple Table, Tabs, Data Table or Feed composition. Add Widget offers the
  cards the layout hides; Configure Widget sets the title only (icons stay the card's own).
- A card's height is a minimum, not a fixed size: OSS cards keep their menus and collapsible sections, so their
  content is never cut off. In edit mode cards are shown at their set height.
- With a layout active, the button moves to a toolbar above the grid, so it stays reachable when the overview card is
  hidden. With Default it sits next to the Actions menu.
- Picking a layout, and the actions in Manage Layouts, reload the page (Pro switches in place).
- Specific Groups and Transfer are shown unavailable while RBAC mode is off. With it on (R4), for page layouts and
  saved table views alike: Specific Groups shares with members of the chosen groups (an author names only groups they
  can see); Transfer Ownership moves the item to a group whose Owners and Maintainers (Group_Edit) then manage it, and
  needs Group_Edit on that group; a viewer never sees groups they cannot see or items shared with groups they are not
  in.
- Widgets with no fork feature (AI Verdict, Source Ratings, Security Controls,
  reachability provenance and call path, runs_in) are out of scope.
- The JSON API is session-based under `shell/`, not `/api/vue/page_layouts/`.

## Deliberately not planned

- **System Notifications and Notification Template as Pro pages.** Both are served by OSS
  (`dojo/notifications/ui/urls.py:7-9`: `system_notifications`, `template_notifications`, superuser-only in
  `SystemNotificationsView.check_user_permissions`) and are already in the rail with Pro's labels, icons and copy
  (`navigation.py`, Notifications group). Pro's layout for them was not captured and Pro's docs do not describe it, so
  there is nothing faithful to rebuild; and Pro's paths (`/notifications/system`, `/notifications/template`) equal the
  OSS paths, so a Pro route would shadow the OSS view because Pro URLs are included first (`dojo/urls.py:174`).
- **PSIRT** (Sources & Inventory: Import SBOM, Advisory Feeds, Components, Feed Rules, Matching Rules; Triage: Feed
  Findings, Cases, Advisories; Configuration: SLA Policies, PSIRT Settings). It is locked in the demo, licensed
  separately in Pro (the PSIRT Advisory Engine), needs Locations plus outbound advisory feeds, and is a programme of
  its own (Pro's API alone has its own `/api/v2/psirt/` tree). The rail already shows it as a locked group with all ten
  children (`navigation.py::_act`, `psirt_locked`). Revisit as a separate plan.
- **Walkthrough bulb and tours.** Pro's "In-App Walkthroughs" script Pro's own UI and copy step by step; there is no
  OSS counterpart and keeping tours in step with these pages costs more than it returns.
- **Risk Acceptances 2.0 lifecycle** (Proposed, Under Review, Approved, Rejected, Active, Expired, a pending-review
  queue, assignees). It changes OSS risk-acceptance semantics and would need state on top of `Risk_Acceptance`; the
  Risk Acceptances list ships without the Assignees column until the owner asks for this.
- **Selenium selector changes for `tests/product_test.py` and `tests/search_test.py`.** Already applied:
  `tests/product_test.py:79-80`, `tests/search_test.py:10-12` (and `tests/notifications_test.py:135-137`). Running them
  is in the Housekeeping feature.
- **CONVENTIONS.md section 5 (test database instruction).** There is no `CONVENTIONS.md`; the approach it asked for
  (unset `DD_DATABASE_URL`, export `DD_DATABASE_*`, private `DD_TEST_DATABASE_NAME`) is implemented in
  `run-pro-unittest.sh:1-27` and documented in `AGENTS.md` ("Tests" bullet of the Pro section).
- **Automatic breadcrumb and drawer-fragment conventions for Pro app owners.** Already documented where they are
  used: `dojo/templates/pro/base_pro.html:15-17` (breadcrumb from the rail when the view calls no `add_breadcrumb`)
  and `dojo/static/dojo/js/pro/core.js:27-29` (`DDPro.drawer.open(url)` loads a server-rendered HTML fragment).
- **Nav gating for not-yet-built pages.** Superseded by "Nav gating conformance", which turns the best guesses into a
  test that fails on any mismatch.
- **Pro items omitted from the rail.** MCP has since shipped (`dojo/pro/connectors/ui/urls.py:23`, `navigation.py`
  item `mcp`); Feature Flags, Tests and Risk Acceptances are features above; MFA Settings, Groups and Roles belong to
  the identity section; the locked Sensei + AI items belong to the AI section.
- **OSS pages with no Pro slot.** Already kept reachable in the rail: the Metrics group in OVERVIEW, Report Builder
  under Reporting, Jira, GitHub, Celery Status and Notification Webhooks under SETTINGS (`navigation.py`: items
  `metrics`, `reporting.builder`, `configuration.jira`, `configuration.github`, `operations.celery`,
  `notifications.webhooks`).
- **Appearance P1.** Done: `settings_appearance` and its template (see the Appearance feature's current state).
- **Shared dev account checks** (pins, collapse, theme). Already restored to defaults; nothing to do.
- **Alert count no longer re-fetched on page load.** Intended and done: the count is rendered from the context and
  polled every 10s only when `ALERT_REFRESH` is on (`dojo/templates/base.html:269-273`).
- **Logout as GET.** The rail's account menu logs out with a POST form (`dojo/templates/base.html:229`); the OSS
  `logout_view` (`dojo/user/ui/views.py:164`) still accepts GET, which is upstream behaviour outside the fork.
