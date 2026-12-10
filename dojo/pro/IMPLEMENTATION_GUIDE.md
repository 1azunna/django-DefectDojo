# Implementation guide: outstanding Pro features

This guide is for the coding agent that builds the **remaining** DefectDojo Pro features in this fork. The
first wave is already built and reviewed on branch `dev`: one Django app per feature under
`dojo/pro/` (shell, prioritization, diagnostics, command_center, dashboards, insights, remediation, explorer,
rules, connectors, governance, reporting). Read the "Fork: Pro feature apps" section of `AGENTS.md` first;
this guide builds on it.

Each feature to build has an entry in one of the section files in [`guide/`](guide/). An entry carries the
Pro reference (what Pro shows and does, including its data contracts), the current state of this fork, the
build steps, a **Done when** checklist and the pitfalls. You will not have access to the Pro demo, so the
entry is your spec: build what it describes.

## How to work

Run these steps for one feature at a time.

1. **Pick.** Take the first feature in the [build order](#build-order-p1) that `dojo/pro/guide/PROGRESS.md` does
   not record as done and whose dependencies are built; after the build order, take P2 then P3 features. A
   feature marked **decision** waits until the [owner decisions](#owner-decisions) table has an answer for it.
   Done when you have exactly one feature.
2. **Read.** Read the feature's entry in full, then the code it names under "Current state": the app's
   `models.py`, `services.py`/`queries.py`, `ui/views.py`, one existing template of that app, and its tests.
   Done when you can list every file you will create or change, and every existing contract you will call.
3. **Branch.** Work on the branch your task names; without one, create `pro/<feature-slug>` from the tip of
   `dev`. Commit only to that branch. `master` mirrors upstream DefectDojo and is never committed to; `dev` and
   `main` carry the reviewed Pro work and are updated only by the owner after review.
4. **Build** the feature as a vertical slice, in the order of its Build steps: model and migration, service
   and query functions, views and URLs, templates and JS, the navigation entry, then tests. Done when every
   Build step is implemented.
5. **Verify.** Run every command in [Verification](#verification), open each new page in the browser as a
   superuser and as a user with access to one asset only, and compare it with the entry's Pro reference in
   the light and dark themes. Done when every item of the entry's **Done when** list holds and every command
   is clean.
6. **Commit** with a message that says what changed and why (`feat(pro): ...`, `fix(pro): ...`). One feature
   per commit, or a few logical commits for a large one.

## Ground rules

These hold for every feature. Each exists because the first attempt at this port broke it; that attempt
was discarded after review found fabricated metrics, endpoints any user could call, plaintext secrets,
heuristics presented as AI, and a hand-rolled SAML login that accepted forged assertions.

- **Honest data.** Every number comes from authorization-scoped querysets (`get_authorized_findings`,
  `get_authorized_products`, ... with the `Permissions` enum). A metric OSS cannot compute is **unavailable**:
  it renders as `—` with a tooltip giving the reason (class `dd-unavailable`); zero appears only when zero is
  true. A feature that needs an external system (an LLM, an IdP, GitHub, Jira, a feed) shows a clear
  "Not configured" state saying what is needed, never simulated output. Heuristics are labelled as
  heuristics.
- **Scoped access.** Every view and endpoint checks login, the permission, and that the object belongs to an
  asset the user can see (try an id from another asset: it must 404 or 403). Instance-wide configuration
  pages require `user_is_configuration_authorized(...)` or superuser. Every state change is a POST with CSRF;
  GET handlers never write. Finding status changes go through the OSS helpers
  (`dojo.finding.helper.close_finding`, the risk-acceptance helpers in `dojo.risk_acceptance.helper`); a
  false positive is not a mitigation.
- **Safe integrations.** Secrets are encrypted with `dojo.utils.dojo_crypto_encrypt` and are write-only in
  forms (blank keeps the stored value; changing the destination URL requires re-entering the secret).
  Outbound HTTP goes through `dojo/utils_ssrf.py` with timeouts, from Celery tasks or explicit admin actions,
  never from page loads. Templates auto-escape; data reaches JS through `|json_script` and is rendered with
  `textContent`.
- **Contained in the fork.** New code lives in the feature's app under `dojo/pro/<app>/` (create a new app
  the same way the others are built when the feature has no home). New data goes in side tables in that app,
  with its own migrations; OSS tables and `dojo/db_migrations/` stay untouched. When an upstream touch point is
  unavoidable, keep it to one call site of a few lines marked with a `Pro:` comment. `dojo/authorization/`
  keeps its upstream semantics.
- **Fast.** One aggregate per block, `select_related`/`prefetch_related`, pagination, no per-row queries.
  Heavy work runs in Celery with bulk writes; import-time work hangs off the post-import hook.
- **Faithful.** Layout, headings, labels, copy and behaviour follow the entry's Pro reference. Pages extend
  `pro/base_pro.html` and use the design system; DefectDojo Inc. assets (logos, images, Pro bundles) are
  never copied.
- **Tested.** Tests in `unittests/pro/test_<app>_*.py` cover the behaviour, the authorization denial, GET
  having no writes, and a query bound for list and overview pages.

## Building blocks

Reuse these instead of writing new ones. Each file's docstring or header documents its API.

| Need | Use |
|---|---|
| Page frame (header card, actions, toolbar) | `dojo/templates/pro/base_pro.html` blocks `pro_icon`, `pro_title`, `pro_tag`, `pro_subtitle`, `pro_actions`, `pro_toolbar`, `pro_content`, `pro_scripts` |
| Components (cards, KPI tiles, tags, buttons, tables, segmented controls, drawers, dialogs, empty and unavailable states) | `dd-*` classes in `components/tailwind.css` (component section); rebuild with `cd components && npm run build:css` and commit `dojo/static/dojo/css/tailwind-out.css` |
| Charts, drawers, fetch with CSRF, formatting, theme changes | `window.DDPro` in `dojo/static/dojo/js/pro/core.js` (loaded on every page) |
| Sidebar entry and its gating | `dojo/pro/shell/navigation.py` (items appear once their URL name reverses) |
| Finding risk (priority, band, score) | `Finding.pro_priority`, `dojo/pro/prioritization/constants.py` (`RiskBand`, `ACTIONABLE_BANDS`), `services.risk_scoring_available()`, template tags `risk_tag`, `risk_gauge`, `pro_prefetch_risk` |
| React to imports | `dojo/pro/hooks.py`: `register_post_import(handler)` in your app's `ready()`; `import_in_progress()` |
| Record background work for the Diagnostics page | `dojo/pro/diagnostics/services.py` `record_event(...)` |
| Periodic jobs | add to the single `CELERY_BEAT_SCHEDULE.update({...})` block in `dojo/settings/settings.dist.py` |
| URL and API wiring | `dojo/pro/urls.py` (add a new app to `PRO_APPS`; each app has `ui/urls.py` and `api/urls.py`) |

## Verification

```bash
./run-pro-unittest.sh <key> unittests.pro.test_<app>_x unittests.pro.test_<app>_y
uvx ruff@0.16.10 check --config ruff.toml dojo/pro unittests/pro
docker compose exec -T uwsgi python manage.py check
docker compose exec -T uwsgi python manage.py makemigrations --check --dry-run
cd components && npm run build:css
```

`run-pro-unittest.sh` runs on a private test database with an in-memory Celery broker (its header explains
why `run-unittest.sh` is not used here). Before finishing a feature that touches OSS files or shared
building blocks, also run `./run-pro-unittest.sh all unittests.pro` and the upstream suites closest to what
you touched (for example `unittests.test_rest_framework`, `unittests.test_import_reimport`,
`unittests.test_apiv2_methods_and_endpoints`, `unittests.test_schema_snapshot`).

## Feature index

### Build order (P1)

The owner's connector focus first, then quick correctness fixes, then the rest by area; every feature's
dependencies come before it. Skip features `PROGRESS.md` already records as done, and features marked **decision**
until the [owner decisions](#owner-decisions) table has an answer for them.

| # | Feature | Area | Size | Decision |
|---|---|---|---|---|
| 1 | [Connector framework: native finding connectors](guide/connectors-import.md#connector-framework-native-finding-connectors) | Connectors and import | L |  |
| 2 | [Partial-failure guard for API pulls](guide/connectors-import.md#partial-failure-guard-for-api-pulls) | Connectors and import | S | **decision** |
| 3 | [Record remap: Move / Start Fresh](guide/connectors-import.md#record-remap-move--start-fresh) | Connectors and import | M |  |
| 4 | [Auto-mapping and asset creation](guide/connectors-import.md#auto-mapping-and-asset-creation) | Connectors and import | M | **decision** |
| 5 | [Connector framework: asset connectors](guide/connectors-import.md#connector-framework-asset-connectors) | Connectors and import | M |  |
| 6 | [Records table parity](guide/connectors-import.md#records-table-parity) | Connectors and import | S |  |
| 7 | [Connector egress policy](guide/connectors-import.md#connector-egress-policy) | Connectors and import | M | **decision** |
| 8 | [SonarQube connector](guide/connectors-import.md#sonarqube-connector) | Connectors and import | S | retired with upstream 3.6.0 (owner question) |
| 9 | [Wiz connector](guide/connectors-import.md#wiz-connector) | Connectors and import | L |  |
| 10 | [Backstage connector](guide/connectors-import.md#backstage-connector) | Connectors and import | L | **decision** |
| 11 | [Google Cloud connectors](guide/connectors-import.md#google-cloud-connectors) | Connectors and import | L |  |
| 12 | [GitHub connectors](guide/connectors-import.md#github-connectors) | Connectors and import | L |  |
| 13 | [GitLab connectors](guide/connectors-import.md#gitlab-connectors) | Connectors and import | M |  |
| 14 | [Cloudflare connector](guide/connectors-import.md#cloudflare-connector) | Connectors and import | M |  |
| 15 | [Housekeeping: Selenium sidebar tests, Tagulous console error, leftover dev data](guide/platform-settings.md#housekeeping-selenium-sidebar-tests-tagulous-console-error-leftover-dev-data) | Platform, settings, remaining pages | S | **decision** |
| 16 | [Nav gating conformance (hidden means denied)](guide/platform-settings.md#nav-gating-conformance-hidden-means-denied) | Platform, settings, remaining pages | S |  |
| 17 | [Tests list (`/test/all`)](guide/platform-settings.md#tests-list-testall) | Platform, settings, remaining pages | M |  |
| 18 | [Risk Acceptances list (`/risk-acceptance/all`)](guide/platform-settings.md#risk-acceptances-list-risk-acceptanceall) | Platform, settings, remaining pages | M |  |
| 19 | [Estimates settings entry](guide/analytics.md#estimates-settings-entry) | Home, dashboards, insights, reporting | S |  |
| 20 | [Insights charts in reports](guide/analytics.md#insights-charts-in-reports) | Home, dashboards, insights, reporting | S |  |
| 21 | [TV wall: scene and layouts in one rotation](guide/analytics.md#tv-wall-scene-and-layouts-in-one-rotation) | Home, dashboards, insights, reporting | M |  |
| 22 | [Widget settings dialog](guide/analytics.md#widget-settings-dialog) | Home, dashboards, insights, reporting | M |  |
| 23 | [Widget report blocks](guide/analytics.md#widget-report-blocks) | Home, dashboards, insights, reporting | L |  |
| 24 | [Delivery sweep and housekeeping](guide/rules-engine.md#delivery-sweep-and-housekeeping) | Rules Engine | S |  |
| 25 | [Slack and Microsoft Teams egress](guide/rules-engine.md#slack-and-microsoft-teams-egress) | Rules Engine | M |  |
| 26 | [Jira egress (Create a JIRA Issue)](guide/rules-engine.md#jira-egress-create-a-jira-issue) | Rules Engine | M |  |
| 27 | [Finding risk fields in the REST API](guide/prioritization.md#finding-risk-fields-in-the-rest-api) | Prioritization and finding workflow | S |  |
| 28 | [Reachability evidence and resolved reachability](guide/prioritization.md#reachability-evidence-and-resolved-reachability) | Prioritization and finding workflow | L | **decision** |
| 29 | [Merge actions, manual membership, hand back](guide/remediation-explorer.md#merge-actions-manual-membership-hand-back) | Remediation Center and Explorer | M |  |
| 30 | [Regroup after a risk recalculation](guide/remediation-explorer.md#regroup-after-a-risk-recalculation) | Remediation Center and Explorer | S |  |
| 31 | [Audit Log: sign-in attribution and deleted-user names](guide/identity.md#audit-log-sign-in-attribution-and-deleted-user-names) | Identity and access | S |  |
| 32 | [Multi-Factor Authentication (TOTP)](guide/identity.md#multi-factor-authentication-totp) | Identity and access | L |  |
| 33 | [Editable Login Settings](guide/identity.md#editable-login-settings) | Identity and access | M | **decision** |
| 34 | [AI Model Settings](guide/ai-sensei.md#ai-model-settings) | Sensei + AI | M |  |
| 35 | [MCP tools for remediation, trends, SLA and scanners](guide/ai-sensei.md#mcp-tools-for-remediation-trends-sla-and-scanners) | Sensei + AI | M |  |
| 36 | [Sensei repository connections (Targets)](guide/ai-sensei.md#sensei-repository-connections-targets) | Sensei + AI | M |  |
| 37 | [Sensei fix agent for dependency upgrades](guide/ai-sensei.md#sensei-fix-agent-for-dependency-upgrades) | Sensei + AI | L |  |

### P2 and P3

After the build order, take P2 before P3, area by area, from each section's own feature index.

| Area | P2 | P3 | Section |
|---|---|---|---|
| Connectors and import | 6 | 7 | [guide/connectors-import.md](guide/connectors-import.md#feature-index) |
| Platform, settings, remaining pages | 3 | 5 | [guide/platform-settings.md](guide/platform-settings.md#feature-index) |
| Home, dashboards, insights, reporting | 6 | 10 | [guide/analytics.md](guide/analytics.md#feature-index) |
| Rules Engine | 8 | 4 | [guide/rules-engine.md](guide/rules-engine.md#feature-index) |
| Prioritization and finding workflow | 8 | 4 | [guide/prioritization.md](guide/prioritization.md#feature-index) |
| Remediation Center and Explorer | 4 | 7 | [guide/remediation-explorer.md](guide/remediation-explorer.md#feature-index) |
| Identity and access | 5 | 3 | [guide/identity.md](guide/identity.md#feature-index) |
| Sensei + AI | 4 | 1 | [guide/ai-sensei.md](guide/ai-sensei.md#feature-index) |

### Owner decisions

These features wait on a decision from the repository owner, who records the answer in the last column. A
feature becomes buildable once its row has an answer; build exactly what the answer says.

| Feature | Priority | Decision needed | Answer |
|---|---|---|---|
| [Partial-failure guard for API pulls](guide/connectors-import.md#partial-failure-guard-for-api-pulls) | P1 | approve two `Pro:` lines in `dojo/tools/api_sonarqube/importer.py`, or take the fork-only fallback | Removed with the upstream 3.6.0 merge (2026-12-08): upstream deleted `dojo/tools/api_sonarqube/`, so the `Pro:` lines and the guard went with it. Earlier answer, Approved (2026-11-03): keep the three `Pro:` lines in `dojo/tools/api_sonarqube/importer.py` as built (the `api_pull_is_strict` import and the two `raise` lines). Review VC8: SonarQube's search APIs return at most 10,000 results, so before importing, the Pro SonarQube connector parser reads `paging.total` with one page-size-1 request each for issues and hotspots. In a strict pull it fails the sync above 10,000, with a message telling the user to select fewer issue types. No other OSS edit. |
| Account menu "Get Pro" item (upstream 3.6.0 "Book a Pro demo") | P1 | keep, replace with upstream's "Book a Pro demo", or remove | Decided 2026-12-08: removed. The OSS account-menu item "Get Pro from $100/mo" (behind `SHOW_PLG_LINK`) is deleted from `dojo/templates/base.html`, upstream 3.6.0's "Book a Pro demo" replacement is not added, and a single `{# Pro: owner decision 2026-12-08, no Get Pro / Book a Pro demo item #}` marker stays in its place so the next upstream merge resolves it the same way. The OSS `support` page was left untouched on 2026-12-08 and removed on 2026-12-09 (row below). |
| OSS Support page (`support` route, view and `dojo/templates/dojo/support.html`) | P1 | keep, or remove from the fork | Decided 2026-12-09: removed entirely. The route (`dojo/home/urls.py`), the view (`dojo/home/views.py`), the template, its only image (`dojo/static/dojo/img/support/pro-command-center.jpg`) and its styles (the `.sp` block in `dojo/static/dojo/css/dojo.css`) are gone; each touched OSS file keeps one `Pro: owner decision 2026-12-09, no OSS Support page` marker line so the next upstream merge resolves it the same way. The Pro sidebar's "License & Support" group (its only item linked the page) is removed. OSS tests that rendered the page went with it: `unittests/test_os_message.py` `TestProDemoLinks` and the Selenium `tests/dashboard_test.py` `test_support_page_loads`. `/support` now 404s. |
| Retired "SonarQube API Import" dedupe line | P1 | keep the `Pro:` line in `settings.dist.py` | Approved 2026-12-09: keep `"SonarQube API Import": DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL` (with its `Pro:` comment) in the Pro dedupe block, so tests imported before upstream 3.6.0 are reimported by the native SonarQube connector by key. No code change. |
| SonarQube Server before 10.2 and before 10.0 | P1 | support older servers or not | Decided 2026-12-09: supported. The native fetcher reads `api/server/version` once per run and, before 10.2, sends `componentKeys` / `projectKey`; before 10.0 the token goes as HTTP Basic user with an empty password; from 10.0 (or an unknown version) bearer first, Basic when bearer is refused. See [SonarQube connector](guide/connectors-import.md#sonarqube-connector). |
| Connectors retired by upstream 3.6.0 (SonarQube, Black Duck, Bugcrowd, Cobalt.io, Edgescan) | P1 | rebuild any of them as native fetchers | Decided 2026-12-08: rebuild all five as native Pro connectors (`Engine.FETCH`, a fetcher and parser under `dojo/pro/connectors/`), never re-adding the removed OSS modules, one slice each, SonarQube first ([SonarQube connector](guide/connectors-import.md#sonarqube-connector)), then Black Duck ([Black Duck connector](guide/connectors-import.md#black-duck-connector)), then Bugcrowd ([Bugcrowd connector](guide/connectors-import.md#bugcrowd-connector)), then Cobalt.io ([Cobalt.io connector](guide/connectors-import.md#cobaltio-connector)), then Edgescan ([Edgescan connector](guide/connectors-import.md#edgescan-connector)): all five are built. Vulners stays dropped. |
| Open questions of the five rebuilt connectors (SonarQube, Black Duck, Bugcrowd, Cobalt.io, Edgescan) | P1 | how each connector answers the questions its slice left open | Decided 2026-12-10: "Just match current capabilities in the Pro version." Each question takes Pro's documented behaviour (docs.defectdojo.com/connectors/toolreference/<tool>/, read 2026-12-10); where Pro's behaviour cannot be determined the fork keeps what it built. Edgescan: no Opened After option (a stored date is ignored, no Any date gate), login proof kept, locations in the description (not determinable). Cobalt.io: Pro's optional Organization Token, a second encrypted write-only secret (`UpstreamConnector.secret_2`, migration `pro_connectors` 0016), replaces the Organization ID; affected targets and the wont_fix / duplicate mapping kept (not determinable). Bugcrowd: Informational / Not Applicable follow Pro's table on import and close only through the reimport once left out of Submission States; Location editable as on Pro; bug URL in the description (not determinable). Black Duck: every remediation status imported (as Pro); first-sync re-creation accepted; a pre-3.6.0 version record is skipped while the project record maps to the same asset. SonarCloud: `componentKeys` / `projectKey`, as SonarCloud's Web API documents. Built: connectors-import.md, each connector's "Built as" section, "Owner decision 2026-12-10"; PRO-FEATURE-MAP.md "Owner answers (2026-12-10)". |
| [Auto-mapping and asset creation](guide/connectors-import.md#auto-mapping-and-asset-creation) | P1 | which organization receives auto-created assets | Keep the per-connector "Organization for New Assets" field as built: required when auto-mapping is on, and scoped to organizations the user may add assets to. An organization the vendor names, or the connector's default organization, still comes first. |
| [Connector egress policy](guide/connectors-import.md#connector-egress-policy) | P1 | private-network allowlist setting, and how OSS client sessions are pinned | A hostname allowlist with optional CIDRs, in one `Pro:` block in `settings.dist.py`. `DD_PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS` takes exact names and `*.suffix` wildcards that match whole labels; `DD_PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS` takes CIDRs for locations given as a bare IP. Both are empty by default. A private address is accepted only when the connection's hostname is listed, or the address is inside a listed network. Loopback, link-local and cloud metadata are always refused. Pinning: option (a), fork-only: `egress.enforce(policy)` patches `HTTPAdapter.init_poolmanager` and `proxy_manager_for` for the duration of each connector Celery task. The form note names the allowed hosts and networks. |
| [Backstage connector](guide/connectors-import.md#backstage-connector) | P1 | may the connector create organizations and groups (global permissions) | Organization creation is a connector option, "Create organizations from Backstage systems", off by default. Off: every asset goes to the connector's Organization for New Assets, and the system becomes a `backstage:system:<name>` tag. On: saving the form fails unless the user has the global Add Organization permission, and a run whose creator no longer has it fails with that reason instead of leaving records NEW. Ownership as proposed: the owning team becomes a `backstage:owner:<group>` tag, an owner user matched by email is added to the asset's authorized users, and Owner Group Role shows as disabled with its reason. Users and groups are never created. |
| [GitLab security reports (fork-only)](guide/connectors-import.md#gitlab-security-reports-fork-only) | P2 | build a fork-only GitLab findings connector (Pro's catalog has none) | |
| [Later connectors](guide/connectors-import.md#later-connectors) | P3 | which catalog entries come next, and in what order | |
| [Universal Parser](guide/connectors-import.md#universal-parser) | P2 | whether the OSS import pages and `/api/v2/import-scan/` also accept Universal Parser scan types | Decided 2026-11-29: no. Universal Parser scan types import only through the Pro Universal Parser page and its Pro API (`/api/v2/pro_universal_parsers/`). They are not registered with the OSS parser factory, the OSS import pages or `/api/v2/import-scan/`, so the only OSS touch is the `dojo.pro.ingest` line in `INSTALLED_APPS`. Smart Upload (9.1) builds on this. Part 1 built in P9 9.2 (connectors-import.md "Universal Parser", "Built as"). |
| [Jira push errors](guide/connectors-import.md#jira-push-errors) | P2 | approve two `Pro:` lines in `dojo/jira/helper.py` | Approved (2026-11-29): two marked `Pro:` lines in `dojo/jira/helper.py`, the first lines of `log_jira_alert` and `log_jira_cannot_be_pushed_reason`, record failed Jira pushes for the Pro error view; OSS behaviour off that path is unchanged. Scope of that approval: Jira push errors only. Ticket Routing via Jira decided 2026-12-02: a read-mostly Pro overview over the existing OSS `JIRA_Project` rows (one row per Jira instance and project key, the assets and engagements mapped to it that the viewer may see with RBAC on or off and archived ones hidden, the stored settings read-only, the open push-error count, Edit links to the existing OSS asset and engagement pages); no second Pro-owned Jira configuration model and no writes. The Two-Way Sync card shows whether the OSS Jira webhook is enabled (System Settings) and links to the OSS settings and help. Built in P9 9.5 part 2 (connectors-import.md "Ticket Routing" and "Two-Way Sync card", "Built as"). Decided 2026-12-08: Jira projects without a project key stay unlisted on Ticket Routing; Ticket Routing replaces the Downstream Jira tile's inline list of up to 25 mappings, and the tile shows summary counts (mappings the viewer can see, open push errors) linking to Ticket Routing; the push-errors page and its counts hide archived Jira projects (`JIRA_Project.archived_at`), an archived project's errors page being the same 404 as an unknown key; project-only errors of a Jira project stored with both an asset and an engagement need `Engagement_View`, as on Ticket Routing (PRO-FEATURE-MAP.md "Owner answers (2026-12-08)"; built, connectors-import.md "Ticket Routing", "Built as"). Built in P9 9.5 (connectors-import.md "Jira push errors", "Built as"). Retention approved 2026-12-02: rows not seen for 30 days (by `timestamp`, which every repeat refreshes) are purged nightly by `pro-connectors-purge-jira-errors` in the single Pro `CELERY_BEAT_SCHEDULE.update` block, in bounded batches, idempotent, skipped in read-only mode. |
| [Smart Upload and Unassigned Findings](guide/connectors-import.md#smart-upload-and-unassigned-findings) | P2 | retention of unrouted findings; whether existing asset endpoints count as assignment rules | Retention decided 2026-11-29: unrouted (unassigned) findings are kept 30 days, then purged by a nightly beat task (`pro-ingest-purge-unassigned`) in the single Pro `CELERY_BEAT_SCHEDULE.update` block, idempotent, in bounded batches, skipped in read-only mode. Endpoints as assignment rules: declined 2026-12-02: an asset's existing endpoints or locations are not routing rules; only explicit host assignments route (as built, and as in Pro). Built in P9 9.1 (connectors-import.md "Built as"). |
| [Connector Field Mappings](guide/connectors-import.md#connector-field-mappings) | P3 | apply to connector syncs only, or to every import of the scan type | |
| [Asynchronous Add Findings](guide/connectors-import.md#asynchronous-add-findings) | P3 | where queued scan files are stored and for how long | |
| [External Tools page](guide/connectors-import.md#external-tools-page) | P3 | whether to list third-party OSS import clients | Decided 2026-11-29: no. The page lists only DefectDojo-maintained, openly available tools (no third-party community import clients), so it never vouches for third-party code, and never Pro's proprietary binaries or downloads. Built in P9 9.3 (connectors-import.md "Built as"). Account-menu link approved 2026-12-02: one `Pro:` line in `dojo/templates/base.html` links External Tools for any signed-in user. |
| [Housekeeping: Selenium sidebar tests, Tagulous console error, leftover dev data](guide/platform-settings.md#housekeeping-selenium-sidebar-tests-tagulous-console-error-leftover-dev-data) | P1 | approve deleting the leftover dev records | Delete the "SonarCloud Demo" upstream connector with its record `demo_project` and tests 15 and 17, and the leftover in-app alert. Keep the reporting and dashboard objects and the admin's REST API token. The two Triage Engine rules were already gone on 2026-11-03. |
| [Feature Flags (`/settings/feature-flags`)](guide/platform-settings.md#feature-flags-settingsfeature-flags) | P2 | whether Pro apps get their own on/off flags (the first slice ships without them) | Excluded 2026-11-18 (PRO-FEATURE-MAP.md Owner answers, Q18): no Feature Flags page and no per-feature flags. Where a feature needs a switch, it is a superuser-only setting on that feature's own settings page. |
| [Email settings (`/settings/email`)](guide/platform-settings.md#email-settings-settingsemail) | P2 | whether SMTP may be edited in the UI (the first slice is read-only plus a test email) | Decided 2026-11-18 (PRO-FEATURE-MAP.md Q22): editable in the UI, as the demo shows. The password is encrypted and write-only, a deployment `DD_EMAIL_URL` overrides the stored values, and the test email is sent from Celery. |
| [Layout Defaults (`/settings/layout-defaults`)](guide/platform-settings.md#layout-defaults-settingslayout-defaults) | P3 | confirm that restricting layout customization is wanted | Decided 2026-11-20 (owner accepted the recommendation): yes, superusers may restrict layout customization and set the instance default landing page (PRO-FEATURE-MAP 5.1/5.2). Per-group Default Profiles wait for the RBAC programme; per-user profiles may ship now. No feature flag. |
| [Appearance: instance colours, Legacy preset, Legibility](guide/platform-settings.md#appearance-instance-colours-legacy-preset-legibility) | P3 | the Legacy preset's palette, and whether to support Pro's Neutral Tint | Owner decision (2026-11-12, recorded in PROGRESS.md "Owner Decisions and Notes", Colour palette): keep Pro's default "DefectDojo" brand preset; the Legacy palette is not adopted. No answer recorded on Neutral Tint. (Filled in from PRO-FEATURE-MAP.md §3 item 17.) |
| [Compliance records: CRA Article 14 Reports, Targeted Risk Analyses, PCI Scan Evidence](guide/platform-settings.md#compliance-records-cra-article-14-reports-targeted-risk-analyses-pci-scan-evidence) | P3 | whether to start a regulatory pack, and which record first | Decided 2026-11-18 (PRO-FEATURE-MAP.md Q3): start the pack after Scan Cadence, in this order: Regulatory Profile, CRA Article 14, Framework Presets, PCI, EU packs, certification catalogs, FDA, FedRAMP/CMMC. Every catalog is written from public regulation text in our own wording; never copy Pro's catalogs or ISO control text. |
| [Form Configuration (`/settings/form-configuration`)](guide/platform-settings.md#form-configuration-settingsform-configuration) | P3 | accept wrapping OSS form classes from `AppConfig.ready()` plus one `Pro:` hook in `dojo/templates/dojo/form_fields.html` | Decided 2026-11-20 (owner accepted the recommendation): approved: wrap OSS form classes from `AppConfig.ready()` plus one `Pro:` hook in `dojo/templates/dojo/form_fields.html`. With no configuration, OSS forms render and validate exactly as before. Superuser-only configuration. No feature flag. |
| [Manual triage attribution](guide/analytics.md#manual-triage-attribution) | P2 | accept the audit-trail definition of a manual closure | |
| [Scheduled reports and Schedule Exec Pack](guide/analytics.md#scheduled-reports-and-schedule-exec-pack) | P3 | email delivery of scheduled files, or generation only | Decided 2026-11-18 (PRO-FEATURE-MAP.md Q23): email delivery of the scheduled files, to DefectDojo users only (the same rule as Triage Engine emails). |
| [Server-rendered PDF](guide/analytics.md#server-rendered-pdf) | P3 | add WeasyPrint (Python package and system libraries) to the image | |
| [Drill breadcrumbs and risk-acceptance drills](guide/analytics.md#drill-breadcrumbs-and-risk-acceptance-drills) | P3 | one `Pro:` include in the OSS findings list template | |
| [Finding-change events and cascades](guide/rules-engine.md#finding-change-events-and-cascades) | P2 | whether hand edits wake rules | Yes, hand edits wake rules (built). Also fix review G5: connect the field-tracking `pre_save_changed` receiver only while at least one enabled On Finding Event rule exists, so instances without such rules pay nothing. Measure Finding list and API load times before and after. |
| [Webhook receivers, On an Inbound Webhook, Find Findings by a Value](guide/rules-engine.md#webhook-receivers-on-an-inbound-webhook-find-findings-by-a-value) | P2 | a public token URL and its login exemption | Approved 2026-11-18 (PRO-FEATURE-MAP.md Q24): one `LOGIN_EXEMPT_URLS` line, an unguessable token per receiver, an optional HMAC check, size and rate limits. Off until a superuser enables receivers on their settings page (no feature flag). |
| [Jira receiver (two-way sync)](guide/rules-engine.md#jira-receiver-two-way-sync) | P3 | coexist with or retire OSS `jira_web_hook` | Decided 2026-12-02: keep OSS `jira_web_hook` as the only receiver. No second (Pro) Jira receiver and no login-exempt path for it; the Pro Two-Way Sync card on Ticket Routing shows whether the OSS webhook is enabled (System Settings) and links to the OSS settings and help (connectors-import.md "Two-Way Sync card", "Built as"). Unchanged by the Ticket Routing decisions of 2026-12-08 (IG:183): the card stays on Ticket Routing, which the Downstream Jira tile now links to with its summary counts. |
| [Asset nodes and On Asset Event](guide/rules-engine.md#asset-nodes-and-on-asset-event) | P3 | which asset nodes and events to ship | |
| [Reachability evidence and resolved reachability](guide/prioritization.md#reachability-evidence-and-resolved-reachability) | P1 | how scanner reachability reaches Pro (parser attribute + two `Pro:` importer lines) | Option A: one `# Pro:` line per listed parser setting `unsaved_reachability`, plus the two marked `record_parser_extras` lines in `default_importer.py` and `default_reimporter.py`. |
| [Risk and threat-intelligence settings on the finding](guide/prioritization.md#risk-and-threat-intelligence-settings-on-the-finding) | P2 | embed the panels in OSS Edit Finding, or keep them on the Pro page | |
| [Risk-based SLA configuration](guide/prioritization.md#risk-based-sla-configuration) | P2 | set `FINDING_SLA_PERIOD_METHOD`, and let Pro rewrite `Finding.sla_expiration_date` after rescoring | Decided 2026-11-18 (owner accepted the recommendation): yes. Pro may set `FINDING_SLA_PERIOD_METHOD` and rewrite `Finding.sla_expiration_date` after rescoring, behind a superuser-only setting on the risk-based SLA settings page, off by default (no feature flag). With the setting off, OSS SLA behaviour is unchanged. Rewrites go through OSS helpers and are recorded in the audit trail. |
| [Custom Fields](guide/prioritization.md#custom-fields) | P3 | which record types get an editor now; whether to convert DojoMeta | Decided 2026-11-19 (owner accepted the recommendation): editors now for Findings, Assets and Engagements, the record types Pro's page offers. DojoMeta is NOT converted; it stays as OSS metadata alongside custom fields (conversion is one-way). Values in Pro side tables; no OSS columns; no feature flag. |
| [Dedupe Pools](guide/prioritization.md#dedupe-pools) | P3 | route OSS deduplication through the `FINDING_DEDUPE_*` settings hooks | Decided 2026-11-19 (owner accepted the recommendation): yes, route OSS deduplication through the `FINDING_DEDUPE_*` settings hooks with one `Pro:` line in `settings.dist.py`. With no pools configured, deduplication behaves exactly as OSS. Superuser-only configuration; no feature flag. |
| [Matching Configuration](guide/prioritization.md#matching-configuration) | P3 | DB-driven hash fields through `FINDING_COMPUTE_HASH_METHOD` | Decided 2026-11-19 (owner accepted the recommendation): yes, DB-driven hash fields through `FINDING_COMPUTE_HASH_METHOD`. Defaults are OSS's current per-scanner fields, so nothing changes until a superuser edits them. After an edit, existing findings are rehashed in bounded background batches, with a preview of how many will change first. No feature flag. |
| [Asset Hierarchy](guide/remediation-explorer.md#asset-hierarchy) | P2 | does the roll-up feed OSS metrics and reports, and which permission edits the tree | Decided 2026-11-15. D1: copy what the Pro demo has (layout, views, interactions); check every UI detail against the demo. D2: Product_Edit on every asset involved; no separate hierarchy permission. D3: leave out assets the user can't see. D4: roll-ups feed Insights only, through an "Include Child Assets" switch, off by default. D5: loop and same-Organization checks in the application, with row locking; nothing enforced in the database. D6/Q1: copy Pro's v2 hierarchy endpoints exactly (`/api/v2/asset_hierarchy/*`, `/api/v2/assets/{id}/remove_parent/`, `/api/v2/assets/bulk_update/`, `/api/v2/hierarchy/*`), mounted from `dojo/pro/urls.py`; no OSS serializer change and no v3 routes (Pro v3 has no hierarchy). D7: children move with an asset to a new Organization (checkbox on the OSS form). D8: every OSS touch point (All Assets columns, filters and sort, the Organization page, the Parent field on the forms). D9: Change Plans and suggestions are built in this work. D10/Q3: model all four Pro link types; only `parent` is created by hand, the others only by connectors and suggestions, as in Pro. Q2: build suggestions from the docs and the v2 schema (they are off on the demo), and record the UI as not checked against a demo. Q4: indirect counts follow `parent` and `contains`. Q5: plan ops `create_organization` (name only), `create_asset`, `set_organization`, `set_parent`, `set_fields` (no `asset_type`); every other op is rejected as `unsupported`. Q6: instance-wide Check Now and suggestion settings are superuser only; per-Organization checks for users with Product_Type edit. Q7: edge (`deploys_to`) suggestions are shown as unavailable until Container Image Locations exist. Pager text (2026-11-17): keep the fork's shared Pro pager wording ("Showing 1 to 10 of 10 on this page · 13 total") rather than Pro's "Showing 1 to 10 of 32."; it is shared by every Pro table. Research: `/tmp/gemini-r4/asset-hierarchy.md`, `/tmp/gemini-r4/asset-hierarchy-api.md`. |
| [Attack Surface: Dependencies, Source Code, Container Images, Cloud Resources, AI Inventory, Asset Discovery](guide/remediation-explorer.md#attack-surface-dependencies-and-source-code) | P2 | dependency model, container image ingestion, launch set of the remaining pages | Decided 2026-11-17 (research: `/tmp/gemini-r4/attack-surface.md`). Dependencies: hybrid. First a read list derived from findings' component name and version (synthesized pURLs, no new table); then a side table for hand-entered dependencies and support metadata, shown as "—" until set. Container images: a side table, created by a `Pro:` importer hook reading the image from Trivy, Grype and Anchore scan targets, and by hand with Pro's "Link Repository" dialog; `runs_in` / `built_from` feed the hierarchy's `deploys_to` / `derived_from` links and turn on its edge suggestions (supersedes the hierarchy's Q7). Cloud Resources, AI Inventory and Asset Discovery (Domains, IPs, Certificates): built and available in the nav, not locked; each page shows the records the fork has and Pro's empty state when it has none, never invented data. URLs/Locations tables have no row checkboxes (Pro has per-row actions only). |
| [Team ownership and Work by Team](guide/remediation-explorer.md#team-ownership-and-work-by-team) | P3 | is a team a DefectDojo group, and how is an action's team derived | |
| [Saved table views](guide/remediation-explorer.md#saved-table-views) | P3 | who may publish Shared views | Decided 2026-11-20 (owner accepted the recommendation): superusers and holders of the configuration permission may publish Shared views; any user keeps personal views. A shared view never reveals rows or columns the viewer cannot see. No feature flag. |
| [Editable Login Settings](guide/identity.md#editable-login-settings) | P1 | who may use the password form via `?force_login_form` when password login is off | Superusers only. With password login off, `/login?force_login_form` shows the form and accepts a superuser's password (break-glass); every other account gets the refusal. Enforced in `LoginSettingsMiddleware`. |
| [SSO core with OIDC and OAuth 2.0 providers](guide/identity.md#sso-core-with-oidc-and-oauth-20-providers) | P2 | new dependencies; IdPs on private networks; rule for linking existing accounts | Confirmed 2026-11-18 as built. Dependencies: `social-auth-app-django` and `django-oauth-toolkit` (the `build(pro)` commit). IdPs on private networks are refused unless allowlisted in `DD_PRO_SSO_ALLOWED_HOSTS` (empty by default). Linking: an SSO identity links to an existing account only by a verified email matching exactly one local account, never by username; accounts that were ever SSO-linked stay out of email linking, and a deleted account's identity never relinks. |
| [SAML 2.0 provider](guide/identity.md#saml-20-provider) | P2 | `djangosaml2` dependency; SP key pair source | Decided 2026-11-20 (owner accepted the recommendation): add the `djangosaml2` dependency. The SP key pair is generated by the fork or uploaded by a superuser, stored encrypted with `DD_CREDENTIAL_AES_256_KEY` and write-only. IdP metadata fetched only from Celery via `utils_ssrf`. Same account-linking rule as SSO core (verified email to exactly one account, never username). No feature flag. |
| [RBAC mode with Roles and Groups pages](guide/identity.md#rbac-mode-with-roles-and-groups-pages) | P3 | whether to change permission semantics at all, and how | Decided 2026-11-18 (PRO-FEATURE-MAP.md Q7): RBAC is its own programme. Decided 2026-11-20 (owner): build it. (1) Start-up setting `DD_PRO_RBAC_ENABLED`, read once; unset = OSS authorization exactly (a deployment setting, not a feature flag). (2) Wire-in by runtime shadow at the end of `ready()` (no OSS lines in `dojo/authorization/`). (3) Roles replace legacy: each `authorized_users` entry becomes an explicit membership on switch-over, then roles are the only source. (4) Custom roles allowed, created and edited by superusers and built-in global Owners; built-ins read-only (clone only). Build plan, with the owner's switch-over answers and the R1-R5 slices: [guide/rbac.md](guide/rbac.md). |
| [LDAP provider (BETA)](guide/identity.md#ldap-provider-beta) | P3 | `python-ldap` and its system libraries | Decided 2026-11-20 (owner accepted the recommendation): add `python-ldap` and its system libraries to the image; the provider is marked BETA as in Pro. Bind password encrypted and write-only; LDAPS/StartTLS required unless a superuser explicitly allows plain LDAP for a private host. No feature flag. |
| [SCIM provisioning (BETA)](guide/identity.md#scim-provisioning-beta) | P3 | library or hand-built endpoints; a login-exempt `scim/v2/` path | Decided 2026-11-20 (owner accepted the recommendation): hand-built SCIM 2.0 endpoints (no library), one `Pro:` login-exempt `scim/v2/` line in LOGIN_EXEMPT_URLS, a hashed bearer token per identity provider (shown once, rotate/revoke), rate limits; marked BETA. No feature flag. |
| [MCP endpoint at /mcp and page parity](guide/ai-sensei.md#mcp-endpoint-at-mcp-and-page-parity) | P2 | approve one `LOGIN_EXEMPT_URLS` line in `dojo/settings/settings.dist.py` | Approved 2026-11-18 as built: `pro_mcp_endpoint` at `/mcp`, with the `# Pro: MCP endpoint` lines in `LOGIN_EXEMPT_URLS` (`dojo/settings/settings.dist.py`); the endpoint authenticates its own requests (API token or MCP OAuth 2.1). |
| [Regulatory Profile card on the OSS asset page](guide/platform-settings.md#compliance-records-cra-article-14-reports-targeted-risk-analyses-pci-scan-evidence) | P3 | approve one `Pro:` line in `dojo/templates/dojo/view_product_details.html` | Approved 2026-12-02: `{% load pro_compliance %}{% regulatory_profile_card prod %}{# Pro: Regulatory Profile card #}` (already on dev since P6 6.1). It renders the card while Regulatory Profiles or PCI DSS is on and the viewer may see the asset, and nothing otherwise; while off it adds no query (the setting is read once per request, shared with the shell's nav). |
| [View As button on the OSS user page](guide/rbac.md) | P3 | approve one `Pro:` line in `dojo/templates/dojo/view_user.html` | Approved 2026-12-02: `{% include "pro/rbac/_view_as_menu_item.html" with target=user %}{# Pro: View As (R5b) #}` in the Actions menu, a CSRF-protected POST to the existing Start route, shown only where Start is allowed (RBAC mode, a superuser, an eligible target). The Access page button is removed: Pro starts View As from the user page, so there is one entry point. |
| [Amazon SNS messaging connector](guide/connectors-import.md#amazon-sns-messaging-connector-and-notifysns-p9-94) | P3 | an allowed list of topic ARNs per connector | Declined 2026-12-02: no allowed-topic list. Rule authors choose the topic; the connection's IAM policy (`sns:Publish` on the intended topic ARNs) is what limits it. |
