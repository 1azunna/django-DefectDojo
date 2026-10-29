# Review: Gemini's Pro work on `gemini/pro-next`

Scope: the 43 commits in `148eaabd1..gemini/pro-next` (152 files, about 24k lines). Five area reviewers read the code. Every finding they reported then went to verification: two independent verifiers checked each blocker and major (one tried to refute it, one judged its real impact), and a single skeptic checked the minors in batches. Two critics then searched for anything missed, and their new findings were verified the same way. The lead reviewer confirmed the blocker in the browser.

Result: **68 confirmed defects (1 blocker, 25 major, 42 minor).** Verification refuted one candidate and split on one; neither is listed.

## Verdict

The breadth is real. Gemini built 21 of the 37 P1 features plus one P2. Every Pro test (858) and the OSS tests that cover the core files it touched (1143) pass, and `manage.py check` and the migrations check are clean.

The depth is not there. Nearly every feature PROGRESS.md marks "done" with "Notes: None" has at least one confirmed defect against its spec. The worst cluster is in the connectors: several separate paths turn a failed or partial vendor pull into an empty report, and the reimport then closes real findings. Many tests pass without exercising the behavior they are named for.

The branch should not merge as it stands. Fix the blocker and the 25 majors first.

## Gates

| Gate | Result |
|---|---|
| Pro tests (`./run-pro-unittest.sh review unittests.pro`) | 858 passed |
| OSS tests covering the touched core files (test_rest_framework, test_import_reimport, api_sonarqube importer/parser, finding model/helper) | 1143 passed, 409 skipped |
| `manage.py check`, `makemigrations --check --dry-run` | clean |
| `ruff` (repo config) on Gemini's changed files | **94 errors in 36 files**; pre-commit and CI lint will fail. Mostly import order and blank lines, plus real ones: `try-except-pass` (`connectors/parsers/wiz.py`), `redefined-loop-name` (`connectors/registry.py`), unused imports and variables in the tests |
| Compiled CSS | **Not rebuilt.** 7 Tailwind classes Gemini used are missing from `tailwind-out.css`: `z-10`, `pl-3`, `border-l-2`, `my-1`, `py-0`, `h-7`, `last:border-b-0`. Affected: connector record menu and subtype panel, remediation merge list. Fix: `cd components && npm run build:css`, then commit the output |
| Dev server | Was returning 500 on every page. The uwsgi auto-reloader caught a half-written state of the cascades commit and never reloaded. Restored with a graceful reload; the current code imports cleanly |

## Blocker

**AN1. TV wall layout slides are always blank.** `dojo/pro/dashboards/ui/views.py:284`, `dojo/static/dojo/js/pro/wall.js:75`
- The view sends slides as `{kind, id: "layout-1", title}` and `layouts` as a list. `wall.js` reads `slide.layoutId` and `cfg.layouts[id]`, so a layout slide shows only the header bar.
- Old dashboard kiosk URLs now redirect to the wall, so they go blank too. Confirmed in the browser: `/dashboard-v2/kiosk?layouts=1` renders 0 widgets.
- Fix: make the payload and the JS agree (send `layoutId` plus a map keyed by id). Add a test that the payload shape matches what `wall.js` reads.

## Major

### Connectors: partial pulls that close real findings

- **VC1. Dependabot treats most GraphQL errors as "no more data".** `connectors/fetchers/github.py:310`
  - Only FORBIDDEN is handled. RATE_LIMITED (GitHub returns HTTP 200 with errors), NOT_FOUND, timeouts and schema errors make the loop `break` and return a partial or empty list.
  - `reimport_scan(close_old_findings=True)` then closes the repo's Dependabot findings, and the next sync reopens them.
  - Fix: raise on any GraphQL error other than FORBIDDEN (which stays FeatureDisabled), and detect rate limiting on 200 responses.
- **VC6 (also CF2). `get_json` returns `{}` instead of raising.** `connectors/fetchers/base.py:120,182,313`
  - The triggers are a non-JSON 2xx (a WAF or SSO page), a 3xx with no `Location`, or redirect exhaustion. `if redirect_idx > 5` can never be true inside `range(6)`.
  - `graphql_pages` also yields nothing when the connection path is missing.
  - A verifier reproduced a header-only Wiz CSV from six such inputs; that CSV closes every Wiz finding on the record.
  - Fix: raise for every one of these cases.
- **VC8. SonarQube stops silently at 10,000 issues or hotspots.** `dojo/tools/api_sonarqube/api_client.py:157,204`
  - The limit is `max_page=100` times the default page size of 100. The client never compares against `paging.total`, so the reimport closes everything past the cap.
  - The spec asks for this pull to run inside the partial-failure guard.
  - Fix: in strict mode, raise when fewer rows were fetched than `paging.total`; raise the page size.
- **VC2. SonarQube discovery changed the record identity.** `connectors/registry.py:493`
  - `vendor_key_2` is now the organization, where it used to be `""`. Existing SonarCloud records flip to MISSING and stop syncing, and duplicate NEW records appear (auto-map creates new tests for them).
  - The spec only asked for the organization in `attributes`. Fix: keep `vendor_key_2=""`.
- **VC3. Editing and saving an upgraded SonarQube connector drops vulnerabilities.** `connectors/ui/forms.py:256`, `connectors/parsers/sonarqube.py:59`
  - Old connectors have empty issue-type extras, which meant "vulnerabilities". The edit form's initial value becomes `["HOTSPOT"]`.
  - Saving stores hotspots only, and the next sync closes every vulnerability.
  - Fix: backfill the options in a data migration, or treat empty as "vulnerabilities".
- **VC4. GitHub secret-scanning alerts fall back to legacy (title, severity) dedupe.** `dojo/settings/settings.dist.py:1310`
  - The settings key `Github Secrets Detection Report` does not match the parser's scan type `... Report Scan`.
  - Same-title leaks collapse into one finding, and a validity change closes the finding and recreates it.
  - The typo is upstream, but the connector now runs this on a schedule. Fix: add the correct key in a Pro `.update()` block.
- **VC5. Code-scanning alerts with `security_severity_level: null` crash the OSS parser.** `dojo/tools/github_sast/parser.py:33`
  - These are non-security rules and third-party SARIF. `None.title()` fails, so that repo's code-scanning subtype fails on every sync.
  - Fix: normalise null in the fetcher before handing the alert to the parser.
- **VC7. The Wiz vulnerability `severity` filter sends values the schema may reject.** `connectors/fetchers/wiz.py:43,494`
  - It sends `INFORMATIONAL`, while public clients use `vendorSeverity` with `NONE..CRITICAL`. The `status: ["OPEN"]` half of the original claim was refuted; that part is fine.
  - The fixtures are hand-written, and the mock ignores the query variables, so no test can catch this.
  - Fix: confirm against the schema, record real fixtures, and assert the variables.

### Connectors framework

- **CF1. "+ Create a new asset" in the Edit Record dialog always fails.** `templates/pro/connectors/upstream_records.html:284`, `connectors/ui/forms.py:413`
  - The dialog posts `product=__new__`, and the form rejects it with "Select a valid choice".
  - No view-level test covers this; the tests call the service directly.
- **CF3. Asset discovery resets IGNORED records to NEW, and auto-map then creates assets for them.** `connectors/services.py:1309,1338`
  - The reset has no state check. Fix: skip IGNORED records.
- **CF4. Remap has no guard against a running sync.** `connectors/services.py:598` against `:963-1076`
  - Start Fresh, or a Move during a long sync, makes the sync import a new test into the old asset, and that test's findings are never closed.
  - Fix: refuse a remap while a sync operation is RUNNING, or lock the record.

### Rules engine

- **G1. The new "Changed Fields" condition crashes every rule that uses it.** `rules/conditions.py:111,397`
  - It is registered with lookup `None`, and `condition_q` compiles it to `Q(None__iexact=...)`. Every run and every preview raises FieldError.
  - The spec's own example rule ("Changed Fields has severity → Slack") cannot work. The only test exercises the Python matcher.
  - Fix: have `condition_q` return `None` for this field so it is evaluated in Python.
- **RU1. Bulk edits fan out one rule run per finding.** `rules/events.py:126`
  - Batching per transaction only works inside `atomic()`. OSS bulk edit saves each finding under autocommit, so `on_commit(flush)` fires immediately for each one.
  - Closing 300 findings with one rule enabled gives about 300 runs and 300 Slack/Teams digests. `claim_run` serialises them and silently drops the overflow after 30 requeues.
  - The test wraps its saves in `atomic()`, so it never exercises this path.
  - Fix: debounce through a short-countdown task keyed in the cache, and check rule scope before fanning out.
- **RU2. The rule builder lost the `users` field type.** `static/dojo/js/pro/rules-builder.js:427`
  - Commit 3766cbc22 replaced `case 'users':` with `case 'connection':` instead of adding the new case.
  - Request Review reviewers and In-App Alert recipients now render "Unsupported field", so a new Request Review node can never be saved.
  - Confirmed in the diff.
- **RU3. The Teams webhook URL (a secret, it carries `sig=`) can leak.** `rules/egress.py:560`, `rules/tasks.py:180`
  - When the endpoint can't be reached, `requests` puts the URL in its exception text. `dispatch_delivery` saves `str(exc)` to `last_error`, and the Deliveries page shows it to anyone with `pro_rules.view_rule`.
  - Fix: store the exception class and host only.
- **RU5. Two Jira deliveries for one finding can each create a ticket.** `rules/egress.py:638`
  - Nothing serialises the `has_issue` check with the create. The second `JIRA_Issue.save()` hits the one-to-one constraint after its ticket already exists, leaving it orphaned.
  - Fix: lock per finding around the check and the create.

### Dashboards, wall and reports

- **AN3. The wall never shows "Connection lost", and it stamps "updated" even when a refresh fails.** `static/dojo/js/pro/wall.js:186`
  - Both refresh paths swallow their errors.
  - Only the active slide refreshes. With 2 slides, rotate=30 and refresh=300, the same slide is active at every tick, so the other is stale for hours.
- **AN4. Several settings-dialog fields are saved but have no effect.** `pro/dashboards/forms.py:86,95,112`, `widgets.py:372,468,500,521`
  - The dialog writes `bucket`, `bins` and top-level `max/warning/ok`. The handlers read `time_bucket`, `bin_count` and `thresholds.{ok,warning}`.
  - Aging and SLA Burndown ignore `window_days`, and MTTR ignores `metric`. `validate_config` checks the wrong keys.
  - Gauge and rate charts can't set `pass_filters`.
- **AN5. The settings dialog's submit listener leaks.** `static/dojo/js/pro/dashboards.js:1246,1294`
  - Every open adds a listener; Cancel, X or Esc leave it attached. Saving widget B later also runs A's stale handler, which overwrites A with B's title and fields.
  - Invalid filters JSON still closes the dialog and saves the old filters.
- **AN6. "Done" leaves edit mode even when the layout save fails.** `static/dojo/js/pro/dashboards.js:1597`
  - Easy to trigger: By Type → Top N adds `config: {}`, and validation then rejects the whole layout with a 400.
  - The unsaved widgets show "Widget not found", and the leave-page guard is off, so the edits are lost.
- **AN7. HTML reports hide why a table widget is unavailable.** `templates/pro/reporting/output/report.html:126`
  - A Top-N block with grading off renders ": 0" and "No records match" instead of the reason, which breaks the house data-honesty rule.
  - The test only checks the dataclass.
- **AN9. The treemap widget covers its own header.** `templates/pro/dashboards/_styles.css.html:188`
  - Its `position:absolute; inset:0` resolves against the card, so a treemap widget can't be configured, duplicated or removed in edit mode.
- **G2. The new "Unique Vulnerability IDs" measure always shows 0 or stale data.** `pro/dashboards/widgets.py:98,163`
  - It reads the retired `Vulnerability_Id` table, which `dojo/finding/models.py:1537` documents as no longer read or written.
  - Fix: count through the Vulnerability entity and its through-table.

### Remediation

- **RM1. Merge and Move candidates are capped at 50, and the search filters only those 50 in the browser.** `static/dojo/js/pro/remediation.js:544,602`, `remediation/ui/views.py:689`
  - Small actions on a busy asset can never be picked. The server already supports `search`; the JS never sends it.
- **RM2. Hard-coded `/remediation-center/...` URLs in the JS.** `static/dojo/js/pro/remediation.js:535,544,581,593,602`
  - Merge, hand back and move all 404 under a URL prefix (`url_prefix` is admin-editable). The same file already uses `{% url %}`-derived URLs elsewhere.

## Minor

Analytics:
- **AN2.** The wall's Command Center scene is interactive (the spec says non-interactive). `config.kiosk` was dropped in a4acb9b67, so a tap navigates the TV off the wall. Downgraded from major.
- **AN8.** The MTTR report widget plots missing periods as 0 days and drops MTTD. `reporting/blocks.py:384`
- **AN10.** Cancel and X do nothing in the report block's Configure Widget dialog. `templates/pro/reporting/block_form.html`
- **AN11.** The Hours Saved line has no right axis, though the spec asks for one. `reporting/svg.py`
- **AN12.** The graph's "Unique CWEs" counts CWE 0. `dashboards/widgets.py:162`
- **AN13.** A Section Break from the catalog can't be retitled (`config.header` wins over the edited title).
- **AN14.** Treemap blocks are missing from CSV, XLSX and JSON exports. `reporting/writers.py`
- **AN15.** Crafted preview input (`{"type": []}`) returns a 500, and preview skips the config size cap. `dashboards/ui/views.py` `widget_preview`

Vendor connectors:
- **VC9.** The GitHub fetch loops skip the report caps. `GitHubApi.request` follows `Link: next` to any host with the Bearer token, bypassing `get_json`'s same-origin rule. `connectors/fetchers/github.py:144`
- **VC10.** For GHE.com data residency, the GraphQL URL falls back to `api.github.com`, sending the tenant token there. `github.py:99`
- **VC11.** Wiz never enforces the row cap; the token POST follows redirects, so a 307/308 re-sends `client_secret`. `wiz.py:440,165`
- **VC12.** The `HAS_ISSUES` attribute is dropped by `clean_attributes`, so its check is dead code. `github.py:259`
- **VC13.** Tests that can't fail or are gaps: the Wiz "secret never logged" check is vacuous; the rate-limit tests patch the code under test; nothing tests Dependabot GraphQL errors; two fixtures are unused.

Connectors framework:
- **CF5.** The FETCH sync's catch-all swallows `SoftTimeLimitExceeded` and `AuthError`, so a 401 retries per record instead of failing the operation. `services.py:1120`
- **CF6.** "Re-map to re-enable" fails across assets. `services.py:623`
- **CF7.** A crafted POST can move tests into another asset's engagement. `ui/forms.py:474`
- **CF8.** A row's minimum severity can end up below the connector's after the connector is raised. `services.py:1053`
- **CF9.** A failed close of a deselected subtype is logged only; the operation still reads Success. `services.py:1039`
- **CF10.** Discovery iterates a generator twice, so auto-map loses the discovered names (affects Wiz). `services.py:1286,1337`
- **CF11.** Auto-map maps both the Wiz tenant record and each project record, importing every issue twice with no warning. `services.py:382`
- **CF12.** Changing only the engagement leaves the old test's findings active forever. `services.py:299`
- **CF13.** `FetchContext` repr includes the decrypted secret (latent; nothing logs it today). `fetchers/base.py:28`
- **CF14.** Failure cleanup matches by engagement and title, so it can delete a same-named record's new test. `services.py:935`
- **CF15.** Six connector tests don't exercise what their names claim, e.g. the migration test never runs the migration and the Move tests never sync afterwards.

Rules:
- **RU4.** Teams lines are not markdown-escaped, so a crafted finding title becomes a link. `egress.py:153,181`
- **RU6.** When OSS `add_jira_issue` fails after creating the issue, the retry marks the delivery skipped with no reference. `egress.py:644`
- **RU7.** The finding pre_save receiver has no exception isolation (a cache outage breaks OSS saves). A failed post-commit dispatch is recorded as a rollback, and its `pending` deliveries are stuck forever. `signals.py:32`, `services.py:343`
- **RU8.** Jira record and preview are N+1: about 2,500 queries for 500 findings inside the run's transaction. `egress.py:297`
- **RU9.** Slack rows claim `exact` fidelity, but the channel is injected at send time. `egress.py:499`
- **G3.** Hand-edit events are dispatched from `pre_save`, before the UPDATE runs, so the worker can read the old row. Events from a rolled-back savepoint still flush. `rules/apps.py:20`, `events.py:127`
- **G4.** `changed_fields` is unioned across all findings in a batch, so "Changed Fields has severity" matches findings whose severity didn't change. `events.py:119`
- **G5.** The `pre_save_changed` hookup adds a post_init hook to every Finding instantiation (lists, exports, dedupe, API), roughly 20-40% slower loads even with no rules configured. The spec says such instances pay nothing. `rules/apps.py:20`
- **G6.** `events.note` deduplicates with a list scan, which is O(n²) inside the run's transaction: 2.5 s at 30k findings. `events.py:117`

Remediation and prioritization:
- **RM3.** Merging into a complete action, or racing another merge, gives a 500 (uncaught `ValueError`). `remediation/ui/views.py:610`
- **RM4.** The risk-recalculated handler dispatches without `force_async`, so regroup can run inline inside the hook's transaction. `remediation/signals.py:36`
- **RM5.** `release_finding` takes its locks in the opposite order to merge and move, so it can deadlock. `remediation/services.py:735`
- **RM6.** Other `FindingSerializer` paths (`?prefetch=`, duplicates, the `generate_report` APIs) do one `findingpriority` query per finding. Fix: add `pro_priority` to the prefetcher's select_related map. `dojo/api_v2/prefetch/prefetcher.py:21`
- **RM7.** Merge deletes the source actions' comments, activity, assignee and ticket URL. `remediation/services.py:655`
- **RM8.** Regroup runs on every engine recalculation even when nothing changed; EPSS and KEV each trigger one; the partial-failure path never fires the hook. `prioritization/tasks.py:103`
- **RM9.** Asset criticality edits, engine delete and finding overrides never trigger a regroup, so action risk is stale for up to a day.
- **G7.** Hand Back from an action's own page redirects to the deleted action, giving a 404 right after a successful operation. `remediation/ui/views.py:635`
- **RM10.** The query-bound test has no before/after baseline; the permission test patches `_can_work` instead of using a real view-only user.

Maintainability note (verifiers split): `ProMultivaluedOrderingFilter.filter()` copies the whole OSS method body instead of overriding `get_ordering_value` as the spec asked. An upstream fix to that method would silently not reach `/api/v2/findings/`. `prioritization/filters.py:28`

## Spec coverage

| Feature | Status |
|---|---|
| Estimates settings entry | Done |
| Insights charts in reports | Mostly done (no Hours Saved right axis) |
| TV wall | Partial (AN1, AN2, AN3) |
| Widget settings dialog | Partial (AN4, AN5, AN6; the "From Reports" tab is a placeholder; filters are a raw JSON box) |
| Widget report blocks | Mostly done (AN7, AN8, AN14) |
| Finding risk fields in the REST API | Done (RM6 aside) |
| Merge, manual membership, hand back | Partial (RM1, RM2, RM3, G7) |
| Regroup after a risk recalculation | Partial (RM8, RM9) |
| Delivery sweep and housekeeping | Done (RU7: orphaned `pending` rows) |
| Slack and Microsoft Teams egress | Partial (RU2, RU3, RU4) |
| Jira egress | Done, with idempotency defects (RU5, RU6, RU8) |
| Finding-change events and cascades (P2) | Partial (G1, RU1, G3, G4) |
| Native finding connectors | Partial (VC6, CF5) |
| Partial-failure guard | Done for SonarQube's two raise sites; VC6 and VC8 defeat it |
| Record remap | Partial (CF1, CF4, CF6) |
| Auto-mapping and asset creation | Done, with gaps (CF10, CF11) |
| Asset connectors | Partial (CF3) |
| Records table parity | Done |
| SonarQube connector | Partial (VC2, VC3, VC8) |
| GitHub connectors | Partial (VC1, VC4, VC5) |
| Wiz connector | Partial (VC6, VC7, VC11) |

## Scope against the build order

- Built: P1 #1-6, #8, #9, #12, #19-27, #29 and #30, plus the P2 "Finding-change events and cascades".
- Gemini worked from its earlier copy of the guide; it never took the finished one from `claude/pro-features`.
- Not built, and needing no decision (11): **Google Cloud, GitLab and Cloudflare connectors** (three of your focus connectors), nav gating conformance, the Tests list, the Risk Acceptances list, the Audit Log fix, MFA, AI Model Settings, the MCP tools, and Sensei targets plus the fix agent.
- Not built, waiting on your decision (5): egress policy, Backstage, housekeeping, reachability, editable login settings.
- **Decisions Gemini took without asking:**
  - It added the two `Pro:` raise lines to the OSS `dojo/tools/api_sonarqube/importer.py`. The guide listed this as yours to approve, with a fork-only fallback.
  - It made the organization for auto-created assets a per-connector setting (`auto_map_organization`).
- PROGRESS.md records every feature as done with "Notes: None", including the ones above with spec gaps.
