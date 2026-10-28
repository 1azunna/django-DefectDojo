# Implementation guide: outstanding Pro features

This guide is for the coding agent that builds the **remaining** DefectDojo Pro features in this fork. The
first wave is already built and reviewed on branch `claude/pro-features`: one Django app per feature under
`dojo/pro/` (shell, prioritization, diagnostics, command_center, dashboards, insights, remediation, explorer,
rules, connectors, governance, reporting). Read the "Fork: Pro feature apps" section of `AGENTS.md` first;
this guide builds on it.

Each feature to build has an entry in one of the section files in [`guide/`](guide/). An entry carries the
Pro reference (what Pro shows and does, including its data contracts), the current state of this fork, the
build steps, a **Done when** checklist and the pitfalls. You will not have access to the Pro demo, so the
entry is your spec: build what it describes.

## How to work

Run these steps for one feature at a time.

1. **Pick.** Take the highest-priority feature in the [feature index](#feature-index) whose dependencies are
   built. Skip any feature marked "owner decision" until the owner has answered it. Done when you have
   exactly one feature.
2. **Read.** Read the feature's entry in full, then the code it names under "Current state": the app's
   `models.py`, `services.py`/`queries.py`, `ui/views.py`, one existing template of that app, and its tests.
   Done when you can list every file you will create or change, and every existing contract you will call.
3. **Branch.** Work on the branch your task names; without one, create `pro/<feature-slug>` from the tip of
   `claude/pro-features`. Commit only to that branch: `claude/pro-features`, `main` and `master` are review
   baselines.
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

<!-- FEATURE_INDEX -->
