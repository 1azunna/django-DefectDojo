# Review: Gemini's fixes on `gemini/pro-fixes`

Scope: the 28 commits in `gemini/pro-next..gemini/pro-fixes` (54 files), checked against the blocker and 25 majors in `REVIEW-gemini-pro-next.md`. Each fix was read against its original finding. The JS fixes were exercised in the browser at localhost:8080, and the suspected regressions were reproduced in the dev shell.

## Verdict

Most of the work is good. 22 of the 26 findings are fixed and hold up, and every gate passes.

Three fixes introduced new defects. One of them is a blocker: the RU1 debounce makes OSS `Finding.save()` raise on any instance with a finding-change rule enabled.

VC8 is correctly parked for an owner decision.

PROGRESS.md is not reliable as written. 20 of the 26 tests it names do not exist under those names, and two fixes it lists as tested have no tests at all.

Fix the blocker and the two majors below before this merges.

## Gates

| Gate | Result |
|---|---|
| ruff 0.16.10 on the 101 Python files changed since `148eaabd1` | clean |
| `manage.py check`, `makemigrations --check --dry-run` | clean ("No changes detected") |
| Compiled CSS | up to date: a fresh `npm run build:css` is byte-identical to the committed file, and the 7 missing classes are present |
| Pro suite (`./run-pro-unittest.sh fixreview unittests.pro`) | 882 passed |
| OSS tests (test_rest_framework, GitHub secrets and SAST parsers) | 903 passed, 377 skipped |
| Dev server `/login` | 200 |
| Note on the runner | `./run-pro-unittest.sh` always exits 0 (its status is `grep`'s), and a bad label still counts as a "test". The results above were read from the output's final OK line, not from the exit code. |
| OSS files touched | lint-only edits to existing `Pro:` lines in `dojo/finding/api/*`, the VC4 `.update()` blocks in `settings.dist.py`, and a quote-style reformat of `pro_reporting/0003` (no schema change) |

## New blocker

**RU1-R. The debounce crashes `Finding.save()`.** `dojo/pro/rules/events.py:163-178`
- In `flush()`, `payload` is only assigned when the cache key is new. When the key already exists but the 2-second task key has lapsed, `cache.add(task_key)` succeeds and `dojo_dispatch_task(..., payload)` reads an unbound name.
- Under autocommit, `on_commit(flush)` runs immediately inside the `pre_save` receiver, which has no exception isolation. So the user's save fails.
- Reproduced in dev: one hand edit, then the task key lapses while the countdown task is still queued, then a second hand edit. `Finding.save()` raised `UnboundLocalError: cannot access local variable 'payload'`.
- Any bulk edit that runs past 2 seconds, or two edits by one user more than 2 seconds apart before the worker drains the key, hits this. It only happens on instances with an enabled "On Finding Event" rule.
- With more than one entry in the buffer, the dispatch can also reuse the previous entry's payload, so one kind's task reads another kind's key.
- The debounce is not safe even when it doesn't crash:
  - With the default per-process `LocMemCache` (`DD_CACHE_URL` unset; the unit-test stack runs this way), the IDs merged in uwsgi never reach the Celery worker. Every finding after the first is silently skipped.
  - The merge is a read-modify-write on the cache with no lock, and the task reads the key before deleting it. IDs merged between those two steps are lost.
- The test only covers saves inside the 2-second window, so it never reaches the failing branch.
- Fix:
  - Keep pending hand-edit events in a DB side table, one row per finding with its own changed fields.
  - Gate the dispatch with a unique DB row per (kind, actor), so only one task is outstanding.
  - The task deletes the gate, claims rows with `select_for_update(skip_locked=True)` and deletes them by the claimed ids. It splits them by field set so G4 does not widen.
  - Add a sweep from `schedule_tick`.
  - Cascades go back to direct dispatch.
  - Isolate both the receiver and `flush()`, with savepoints around DB work (this is also RU7).
  - The fix prompt has the full design and tests.

## New majors

**RU5-R. The Jira lock turns a partial failure into duplicate tickets.** `dojo/pro/rules/egress.py:643-676`
- `_send_jira` now runs inside `transaction.atomic()`. OSS `add_jira_issue` creates the remote ticket and saves `JIRA_Issue`, then can still return False. This happens when the re-fetch `jira.issue()` fails or the epic mapping fails (`dojo/jira/helper.py:1079-1137`).
- The `RuntimeError` then rolls the `JIRA_Issue` row back. The delivery retries, `has_issue` is False, and another ticket is created. With `MAX_ATTEMPTS = 6`, a persistent epic error opens up to 6 tickets per finding.
- Confirmed in dev with a stand-in write inside `push`: it did not survive the failure.
- Fix: keep the lock around check-and-create, and lock the finding group too. After a failed `push`, look the link up again with a fresh database query.
  - Do not use `has_issue` on the locked instance. It has cached `jira_issue=None`, and OSS saves the row through another copy of the finding.
  - If the link was created by this push, record `external_ref` and finish as sent with a warning instead of raising. That also fixes RU6.
  - Updates of an already-linked issue still retry.
  - Some duplicate paths remain (a lost create response, a failed row save, a worker death). They need a remote lookup.

**VC3-R. Editing a hotspots-only SonarQube connector turns vulnerabilities back on.** `dojo/pro/connectors/ui/forms.py:261`
- The guard checks an option key, `hotspots_only`, that nothing ever writes. A hotspots-only connector (`options={"hotspots": True}`, empty extras) now opens with Vulnerabilities checked. Saving writes `extras="VULNERABILITY"`, and the next sync imports vulnerabilities the user excluded.
- Confirmed in the dev shell: legacy, hotspots-only and vulnerabilities-plus-hotspots connectors all show `['VULNERABILITY', 'HOTSPOT']`.
- Fix: default to vulnerabilities only for a legacy connector, using the parser's own rule (`parsers/sonarqube.py:62`): `if not types and "hotspots" not in (connector.options or {})`. Add a test for the hotspots-only shape.

## Status of the original findings

| ID | Status | Notes |
|---|---|---|
| AN1 | fixed | Browser: `/dashboard-v2/kiosk?layouts=1` mounts all 16 widgets |
| AN3 | fixed | Browser: with fetch failing, the wall showed "Connection lost, showing data from 05:40 pm" at the next refresh. All slides refresh. See minors |
| AN4 | fixed | Handlers read the dialog's keys, with the old keys as fallback; Top N now defaults its metric |
| AN5 | fixed | The `close` listener removes the stale submit handler; invalid JSON keeps the dialog open. No test |
| AN6 | fixed | Done keeps edit mode when the save fails. No test |
| AN7 | fixed | The HTML report renders the reason; the test renders the template |
| AN9 | fixed | Browser: treemap sits below the header; all five header buttons are hit-testable |
| G2 | fixed | Counts through `FindingVulnerabilityReference` |
| VC1 | fixed | Any GraphQL error now raises; rate limits on HTTP 200 raise `RateLimited` |
| VC2 | fixed | `vendor_key_2=""` again |
| VC3 | **regressed** | Fixes legacy connectors, breaks hotspots-only ones (VC3-R) |
| VC4 | fixed | Pro `.update()` blocks after the OSS dicts, before the env overrides |
| VC5 | fixed | Maps `rule.severity` (error/warning/note/none); PROGRESS.md wrongly says "low default" |
| VC6 | fixed | Raises on non-JSON 2xx, empty 2xx, a missing Location header, redirect exhaustion and a missing GraphQL path |
| VC7 | fixed, unconfirmed | Sends `vendorSeverity` with NONE..CRITICAL, and the test now asserts the variables. Still not checked against a real Wiz schema (fixtures are hand-written). PROGRESS.md describes a different change (`{asset: {id}}`) |
| VC8 | needs owner decision | Correctly not patched in OSS |
| CF1 | fixed | `__new__` maps to "create"; see minors |
| CF3 | fixed | IGNORED records keep their state |
| CF4 | fixed | Refuses while a SYNC is RUNNING; see minors |
| G1 | fixed | `condition_q` returns None for lookup-less fields; the engine passes `changed_fields` in ctx |
| RU1 | **regressed** | New blocker (RU1-R) |
| RU2 | fixed | Browser: the Request Review node shows the Reviewers multiselect, with no "Unsupported field" |
| RU3 | fixed | Teams and webhook transport errors keep only the exception class and host; `last_error` also strips query strings |
| RU5 | **regressed** | Duplicate tickets on partial failure (RU5-R) |
| RM1 | fixed | Browser: on an asset with 205 open actions, searching "MS17-010" found actions past the first 50 |
| RM2 | fixed | URLs come from `{% url %}` templates on the dialogs; the form action resolved correctly in the browser |

## Minor

- **CF1 + CF4.** "Create a new asset" creates the product before `remap_record` refuses a remap during a running sync, so the refusal leaves an empty orphan asset (`connectors/ui/views.py:291-307`, no atomic request). Run the guard first, or wrap both in one transaction.
- **CF4.** The guard is check-then-act, and nothing reaps a RUNNING operation left by a dead worker. Remaps for that connector then stay blocked, just as syncs already do.
- **AN3.** On a failed refresh, every widget is replaced by an error tile, while the banner says it is "showing data from" the last success. Keep the last render and show only the banner.
- **AN3.** `Widget.load` now rejects, and the dashboard page calls `dash.loadAll()` without a catch (`dashboards.js:1597,1620,1632`). Any widget failure logs an unhandled rejection.
- **AN3.** The wall's initial "updated" label is in server time (it showed 04:40 PM next to a 05:40 PM clock) until the first JS refresh.
- **RM1.** Searches are not sequenced, so a slow earlier response can overwrite a newer one.
- **AN4.** The gauge `max` is validated and returned, but it doesn't affect the value.
- **G1.** The test checks the SQL/Python split and the matcher, but no rule run with `changed_fields`.
- **PROGRESS.md.** The table cannot be trusted as written:
  - 20 of the 26 test references in "Review fixes" name classes or methods that don't exist. For example, `GitHubConnectorTest` is `GitHubConnectorsTest`, and `test_wall_json_slide_shapes` is `test_wall_payload_shape_matches_client_contract`.
  - AN5 and AN6 list tests, but their commits add none.
  - The VC5 and VC7 notes don't match their commits.

## Still waiting on the owner

- VC8: lift SonarQube's 10,000-row cap in the OSS client, or accept it.
- The two `Pro:` raise lines already in `dojo/tools/api_sonarqube/importer.py`.
