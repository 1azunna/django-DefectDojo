# Review: Gemini's second round of fixes (`afa682bab..745b9fc0f`)

Scope: the 5 commits that fix RU1-R, RU5-R and VC3-R and correct PROGRESS.md (13 files). The prompt Gemini was given served as the spec, including its required tests.

How the review was done:
- Five reviewers read the code and tests, each for one area.
- Every blocker or major they found went to two verifiers: one tried to refute it, one judged its impact. Every minor went to one skeptic.
- The lead re-ran the original reproductions on the new code.

## Verdict

The three regressions are fixed, and no new blocker or major behaviour defect was found.
- **RU1-R.** The pending-event table and gate hand every hand edit to exactly one task on PostgreSQL 15+. Pro errors no longer reach `Finding.save()`. G4 is not widened for hand edits.
- **RU5-R.** Partial failures now end SENT with the ticket reference, and updates of a linked issue still retry.
- **VC3-R.** Each connector shape opens with the right issue types.

What remains:
- **Test coverage.** Several required tests are missing or cannot fail on the bug they cover, so the fixes are less protected than the spec asked.
- **One uncommon duplicate-ticket path** (RU5-G1).
- **Two RU1-R robustness gaps:** PostgreSQL 14, and the single `try` in `flush()`.
- **PROGRESS.md.** It still has inaccurate rows, including browser checks that never happened.

This is close to mergeable. Fix the test gaps and the PROGRESS.md rows; the code minors can follow.

## Gates

| Gate | Result |
|---|---|
| ruff 0.16.10 on the changed Python files | clean |
| `manage.py check`, `makemigrations --check --dry-run` | clean; `pro_rules.0005` is applied in dev |
| Pro suite | 899 tests, OK, `_FailedTest` 0 |
| OSS finding/REST suites (test_finding_model, test_finding_helper, test_bulk_edit_validation, test_rest_framework) | 1007 tests, OK (409 skipped) |
| PROGRESS.md test labels (all 29, as separate arguments) | 29 tests, OK, `_FailedTest` 0 |
| `/login` and the Celery worker log | 200, no traceback |

**Note on the label check.** The command in the fix prompt passes `$labels` unquoted. zsh does not word-split that, so the first run ran only 1 test. Use `xargs ./run-pro-unittest.sh <key> < labels.txt` instead.

## Original regressions, re-run on the new code

- **RU1-R.** Two hand edits under autocommit, 3 seconds apart, with the task never run in between. Both saves succeed. The result is 1 dispatch carrying `{kind, actor_user_id}`, 2 pending rows and 1 gate. The review's earlier repro raised `UnboundLocalError` here.
- **VC3-R.** The edit form shows:
  - legacy: `['VULNERABILITY', 'HOTSPOT']`
  - hotspots-only: `['HOTSPOT']` (was `['VULNERABILITY', 'HOTSPOT']`)
  - vulnerabilities plus hotspots: both.
- **RU5-R.** A verifier probe confirmed the grouped partial failure ends SENT. A later create for another member of the group is SKIPPED, with push not called.

## Required tests missing or weaker than specified

The code behind each of these is correct today. The tests would not catch a regression.

- **RU5-T4.** `test_successful_create` passes on the unfixed code (reproduced).
  - Its fake push uses `JIRA_Issue.objects.create(finding=finding, ...)`, which fills the locked instance's reverse cache. The spec forbade exactly this.
  - It also patches `get_issue_url`.
  - Fix: use `finding_id=finding.id` and drop the patch.
- **RU5-T3.** `test_group_lock_order` is not the required group-lock test.
  - It uses one finding, only records the order of `select_for_update` calls, and patches `JIRA_Issue.objects.filter` inside `_send_jira`.
  - It never dispatches the second member, and it still passes if the group lock moves after push.
  - Fix: write spec test 3. Use two findings in a group, assert inside the fake push that the group's `FOR UPDATE` already ran, then check that the other member's create is SKIPPED with no second push.
- **RU5-T1.** `test_partial_failure` and `test_partial_failure_grouped` use `finding=` / `finding_group=` and patch `get_issue_url`. They do not assert:
  - that the Deliveries page shows "Warning" and the text;
  - that the `JIRA_Issue` row exists;
  - that push was called once.

  So the template change is untested.
- **VC3R-T1.** Shape (e) is missing: a SonarCloud hotspots-only connector with `options={}` must open with VULNERABILITY first.
  - A mutant keyed on raw `tool.extras` passes every current assertion, and it breaks legacy SonarCloud connectors.
- **VC3R-T2.** The legacy view round trip (assert `_has_issue_types` True) is missing.
- **VC3R-T3/T4.**
  - The round-trip POST is built from `connector_data(...)`, not from the rendered form.
  - The redirect is checked by status 302 instead of `assertRedirects`.
  - Shapes are compared with `sorted()`, not as exact lists.
  - The SonarCloud shape never asserts the organization.
- **RU1 tests:**
  - `test_g4` lacks the "one task claimed both" assertion.
  - No test runs with a real user, so every test has actor None.
  - The countdown assertion was dropped from `test_bulk_save_autocommit_debounces_to_one_dispatch`.
  - `test_isolation_flush_dispatch_raises_and_sweep` fails on the old code only through an `ImportError`, because the model import is at the top of the test.

## Code minors

- **RU5-G1. A grouped finding with its own ticket in an unticketed group can still get duplicate group tickets** (`egress.py:659-679`, reproduced).
  - `had_link` is True because of the finding's own ticket. OSS then creates the group's ticket, a follow-up step fails, and the atomic block rolls the group row back. Each retry creates another group ticket.
  - Fix: decide the partial-failure path on the push target. When grouped, check the group's link before and after push.
- **RU1R-1. On PostgreSQL 14 the gate's unique constraint is not created at all** (reproduced by simulating the feature flag).
  - Django skips `UniqueConstraint(nulls_distinct=False)` when the database does not support it, with only warning W047.
  - Concurrent flushes then create duplicate gates. Later flushes hit `MultipleObjectsReturned`, which is not caught as `IntegrityError`.
  - Fix: use `UniqueConstraint(fields=["kind", "actor"])` plus a partial `UniqueConstraint(fields=["kind"], condition=Q(actor__isnull=True))`, and treat `MultipleObjectsReturned` as "the gate exists".
- **RU1R-2. One `try` covers the whole of `flush()`** (`events.py:149-220`).
  - A failure on one key's insert or gate skips the remaining keys' rows, which the sweep cannot recover. It also skips every cascade dispatch, and cascades have no sweep.
  - Fix: one `try` per key and per cascade entry.
- **RU1R-3 (pre-existing).** `execute_run` registers `_dispatch_deliveries` with a non-robust `on_commit` before the cascade flush.
  - A broker failure there marks a committed run ERROR/rolled_back and skips the cascade flush.
  - Fix: `robust=True`, or a try/except.

## PROGRESS.md

- **PR2.** AN4 claims "Reviewer checked settings dialog UI and handlers in the browser", and AN5 and AN6 say "Verified in browser". Neither happened: the reviewer did not open those in a browser, and the commits show no browser check.
- **PR1.** The AN1 note still describes `{id, name, type, content: {widgets}}`. The payload is `slides[].layoutId` with `layouts` and `dataUrls` keyed by pk, and that is all the test asserts.
- **PR3.** The RU6 row describes the group lock, not RU6. RU6 was "the retry marks the delivery skipped with no reference", and the partial-failure tests are the ones that cover it.
- **PR4.** The RU1 row lists 1 of the 11 new tests and misstates the claim mechanism. RU5 and RU6 omit `test_successful_create` and `test_update_failure`.
- **PR5.** The RU5 known limits disagree with each other:
  - PROGRESS.md says worker death "after push returns".
  - The commit says "during push".
  - The spec says "after create_issue but before commit".
- **PR6.** The feature table still says RU5 is "Fixed in review cycle", while the Review fixes row says "mitigated".
- **PR7.** The RU2 note says "condition builder". The fix is the `users` field for the Request Review and In-App Alert action nodes. Its test passes without the fix.
- **PR8.** The VC8 note cites `api_client.py:get_findings_project`, which does not exist; the cap is `max_page = 100` in `find_issues` and `find_hotspots`. It also counts "two Pro: lines", but `importer.py` has three: an import and two raises.

## Dev data

- The dev database has no rules left (`Rule` 0, `RuleVersion` 0). Its run history shows "Alert on top Critical findings", from 27 Oct, followed by Gemini's dev-DB runs on 30 Oct: "Interleaved Rule", "Repro RU1-R" and "DevStack Repro RU1-R".
- The review's probes only created and deleted rules with their own names. The rules most likely went during Gemini's session. "Interleaved Rule" also suggests it ran a test scenario against the dev database rather than the test database.
- One review probe saved finding 1's title under autocommit. The title was restored, but pghistory now holds two extra events for finding 1.
- No pending events or gates are left.

## Follow-up fixes (264032a5f, 5d89d2178, 90d5c896c)

These were fixed after this review. Each new or rewritten test was checked by mutation: it fails when its fix is reverted.
- **RU5-G1.** `_send_jira` now decides the partial-failure path on the push target (the group when the finding is grouped). New tests: `test_member_ticket_does_not_hide_new_group_ticket` and `test_group_ticket_is_the_reference_when_member_has_its_own`.
- **RU5-T1, T3 and T4.** These tests now create rows by id, patch only `push` and the dispatch, and assert the Deliveries page warning, the row, push called once and no retry:
  - `test_partial_failure` and `test_partial_failure_grouped`;
  - `test_successful_create`;
  - `test_group_lock_serialises_members`, which replaces `test_group_lock_order` and covers two members, the group's `FOR UPDATE` before push, and the second member SKIPPED.
- **VC3R-T1 to T4.** Shapes (a) to (e) are compared as exact lists under both settings, the organization is asserted, and a hotspots-only and a legacy connector each round-trip through the edit view, built from the rendered form with `assertRedirects`.
- **RU1R-1.** The gate now has two unique constraints, one of them partial for a NULL actor, added in migration `pro_rules.0006`. `flush()` also treats `MultipleObjectsReturned` as "the gate exists".
- **RU1R-2.** Each hand key and each cascade is flushed in its own `try`. New tests: `test_flush_isolates_each_key_and_cascade` and `test_flush_isolates_each_cascade`.
- **RU1 test gaps.** `test_g4` now asserts a single claim, `test_hand_edits_carry_the_user` and `test_cross_kind` run as a real user, the countdown and exact payload are asserted again, and the sweep test fails on the bug rather than on an `ImportError`.
- **PROGRESS.md (PR1-PR8).** The rows are corrected, the browser claims removed, and every test label listed.

Not changed:
- **RU1R-3** (pre-existing): `_dispatch_deliveries` still uses a non-robust `on_commit`.
- **Migration 0006** has no step to remove duplicate gates that a PostgreSQL 14 instance could hold after 0005. 0005 has only ever run in this branch's dev database, which runs PostgreSQL 18.
