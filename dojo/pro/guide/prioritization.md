# Prioritization and finding workflow: reachability, exploit maturity, aliases, risk-based SLA, API exposure, finding workflow settings

Pro scores every active finding with a named **Prioritization Engine** (numeric Priority, a Risk band, a
0–100 risk score), feeds it with EPSS/CISA KEV, exploit maturity, vulnerability aliases and reachability
verdicts, uses Risk for SLA deadlines, and groups the settings that shape findings under **Settings › Finding
Workflow** (Dedupe Pools, Matching Configuration, Finding Enrichment, Service Level Agreements, Prioritization
Engines, Mitigation Policies, AI Governance Policies) and **Settings › Configuration** (Custom Fields,
Platforms, Lifecycles, Origins). This fork already has the engine and its pages in `dojo/pro/prioritization/`
(`PrioritizationEngine`, side tables `ProductPrioritization` and `FindingPriority` = `Finding.pro_priority`,
`FindingEnrichmentSettings`; `services.compute_priority` with floors and ceilings; EPSS/KEV sync in
`enrichment.py` + `tasks.sync_enrichment`; Risk column/filter/sort in the OSS finding lists; Risk and Threat
Intelligence cards on the finding page; a separate priority-override page), the Diagnostics page in
`dojo/pro/diagnostics/` (`DiagnosticEvent`, `services.record_event`), and the post-import hook in
`dojo/pro/hooks.py`. The features below feed the engine the inputs it cannot see yet (reachability, exploit
maturity, aliases), expose its results (REST API, edit panels, risk-based SLA), close two operational gaps,
and add the missing Finding Workflow and Configuration settings pages. The finding-workflow settings pages go in
one new app, `dojo/pro/workflow/` (label `pro_workflow`), and Custom Fields in `dojo/pro/custom_fields/`
(label `pro_custom_fields`); each is built like the existing apps (add to `PRO_APPS` in `dojo/pro/urls.py` and
to `INSTALLED_APPS`). Migration file names below (`0003_reachability`, ...) assume index order; when building out of
order, take the app's next free number (`pro_prioritization` is at `0002_seed_defaults` today).

Sources: engines, enrichment, diagnostics, the findings list and the finding page were captured from the Pro
demo. The demo was unreachable for the settings pages, so Dedupe Pools, Matching Configuration, Mitigation
Policies, Custom Fields, Service Level Agreements (risk type) and Reachability are specified from Pro's public
documentation (docs.defectdojo.com) and the captured navigation copy. Where those entries give list columns or a
page layout, it is a design consistent with the captured Pro pages, not a copy; labels, options, copy and
behaviour come from the docs.

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| Finding risk fields in the REST API | P1 | S | none | no |
| Reachability evidence and resolved reachability | P1 | L | none | yes: how scanner reachability reaches Pro (parser attribute + two `Pro:` importer lines) |
| Exploit maturity | P2 | M | none | no |
| Risk and threat-intelligence settings on the finding | P2 | M | Reachability; Exploit maturity | yes: embed the panels in OSS Edit Finding, or keep them on the Pro page |
| Vulnerability alias lookup (OSV) | P2 | M | none | no |
| Risk-based SLA configuration | P2 | L | none | yes: set `FINDING_SLA_PERIOD_METHOD`, and let Pro rewrite `Finding.sla_expiration_date` after rescoring |
| Prioritization, enrichment and diagnostics REST API | P2 | M | Finding risk fields in the REST API | no |
| Failed imports in Diagnostics | P2 | S | none | no |
| Mitigation Policies | P2 | M | none | no |
| Platforms, Lifecycles and Origins in Settings | P2 | S | none | no |
| Stale recalculation flag recovery | P3 | S | none | no |
| Custom Fields | P3 | L | none | yes: which record types get an editor now; whether to convert DojoMeta |
| Dedupe Pools | P3 | L | none | yes: route OSS deduplication through the `FINDING_DEDUPE_*` settings hooks |
| Matching Configuration | P3 | L | Dedupe Pools | yes: DB-driven hash fields through `FINDING_COMPUTE_HASH_METHOD` |

---

## Finding risk fields in the REST API

**Pro reference.** Every finding row of Pro's finding API carries the scoring result: `priority:float` (e.g.
`760.32`), `risk:str` (`"Urgent" | "Needs Action" | "Medium" | "Low"`), `risk_score:int` 0–100
(`round(100 × priority / urgent_risk_threshold)`, capped at 100), `risk_bands:int[4]` (each threshold as a % of
Urgent, e.g. `[10,47,66,100]`), and on the detail `overridden_priority_risk_calculation:bool`. The list filters
`risk=<band>` (exact, repeatable) and `priority` (Equals), and sorts with `o=-priority`.

**Current state.** `FindingSerializer` (`dojo/finding/api/serializer.py:385`, `Meta.exclude`) exposes none of
these. The API already filters `risk` (`dojo/finding/api/filters.py:167`, `risk_band_filter()` from
`dojo/pro/prioritization/filters.py`). Scores live in `FindingPriority` (`priority`, `risk`, `risk_score`,
`overridden`, `factors["bands"]`). `FindingViewSet.get_queryset` (`dojo/finding/api/views.py:208`) does not join
`pro_priority`. The API ordering filter `o = MultivaluedOrderingFilter(...)` (`filters.py:171`) has no priority.

**Build.**
1. New `dojo/pro/prioritization/api/serializer.py`: `FindingRiskFieldsMixin(serializers.Serializer)` with
   read-only `SerializerMethodField`s `priority`, `risk`, `risk_score`, `risk_bands`,
   `overridden_priority_risk_calculation`. Each reads `getattr(obj, "pro_priority", None)` through a guarded
   accessor (`FindingPriority.DoesNotExist` → unscored): unscored gives `null` for the first four and `false`
   for the flag. `risk_bands` is `factors.get("bands")`. Decorate each with `extend_schema_field` so the schema
   types are `number|null`, `string|null` (enum of `RiskBand`), `integer|null`, `array<integer>|null`, `boolean`.
2. `dojo/finding/api/serializer.py`: `class FindingSerializer(FindingRiskFieldsMixin, serializers.ModelSerializer):  # Pro: risk fields`
   (declared fields are added even with `Meta.exclude`; no other change). The mixin is not a `ModelSerializer`,
   so the prefetcher map is unaffected.
3. `dojo/finding/api/views.py` `FindingViewSet.get_queryset`: append `.select_related("pro_priority")  # Pro` to
   the queryset returned by both branches (one marked line before the return).
4. `dojo/pro/prioritization/filters.py`: add `priority_filter()` returning
   `NumberFilter(field_name="pro_priority__priority", label="Priority")` and `ProMultivaluedOrderingFilter`
   (subclass of the OSS `MultivaluedOrderingFilter`, overriding `get_ordering_value` exactly like
   `ProOrderingFilter` so unscored findings sort last both ways). In `ApiFindingFilter`: `priority = priority_filter()  # Pro`,
   swap `o = MultivaluedOrderingFilter(` for `o = ProMultivaluedOrderingFilter(  # Pro` and add
   `("pro_priority__priority", "priority"),  # Pro` to its fields.
5. Regenerate the OpenAPI snapshot that `unittests/test_schema_snapshot.py` compares against.

**Done when.**
- `GET /api/v2/findings/` and `/api/v2/findings/<id>/` return the five fields for a user with Finding_View;
  unscored findings return `null`s and `false`, never `"Low"`/`0`; a finding on an asset the user cannot see is
  404.
- `?priority=<value>`, `?o=priority`, `?o=-priority` work; unscored findings are last in both directions.
- Tests in `unittests/pro/test_prioritization_api.py`: `test_finding_risk_fields_scored`,
  `test_finding_risk_fields_unscored_are_null`, `test_finding_list_risk_fields_query_bound` (list of 25 findings
  issues the same number of queries as before the change, via `assertNumQueries`),
  `test_priority_filter_and_ordering_nulls_last`, `test_finding_detail_unscoped_404`.
- `unittests.test_rest_framework`, `unittests.test_apiv2_methods_and_endpoints`, `unittests.test_schema_snapshot`
  pass.
- Gates: ruff, `manage.py check`, `makemigrations --check` clean.

**Watch for.** The fields are read-only: writes to priority/risk go through `services.set_override` (Edit panels
feature). Do not add `pro_priority` to the prefetch list (it is a reverse OneToOne: `select_related`).

---

## Reachability evidence and resolved reachability

**Pro reference.**
- Vocabulary (exact labels): **Reachable (Runtime)** (vulnerable code observed executing), **Reachable (Static)**
  (a call path from an entry point exists), **Potentially Reachable** (partial evidence, e.g. the package is used
  but the function is unconfirmed), **Unreachable** (analysis found no path), **Unknown** (no analysis covers the
  finding; the default). Always on, nothing to enable.
- Sources: scan imports (govulncheck "Govulncheck Scanner V2" by reachability level → Static / Potentially;
  Snyk Issue API by reachability value → Static / Potentially / Unreachable; Sysdig "in use" → Runtime /
  Unreachable), connectors, and a **Reachability API** (`POST /api/v2/reachability/verdicts/`). Every verdict
  records its source and a confidence, and shows the analyzed commit where known.
- Resolution: all sources compete; the winner is shown as **Resolved**. A manual verdict competes as one more
  source and is kept until a stronger scanner verdict supersedes it. Verdicts apply across the deduplication
  cluster (a verdict on one scanner's finding covers its duplicates).
- Lifecycle: a reimport into the same test that no longer asserts a verdict for a finding it still contains
  removes that source's verdict; a daily sweep removes verdicts not re-asserted within
  `DD_REACHABILITY_STALENESS_DAYS` (default 30), per source via `DD_REACHABILITY_SOURCE_STALENESS_DAYS` (JSON
  `{"<source name>": days}`). Manual verdicts are never swept or retracted.
- Scoring: Unknown changes nothing; reachable raises priority; Unreachable lowers it in proportion to
  confidence and never closes or hides a finding. The engine's **Reachable Risk Floor** and **Unreachable Risk
  Ceiling** (with minimum confidence, never for actively exploited findings) apply.
- Display: finding detail **Reachability Sources** table (each source, its verdict, its confidence, and which
  one currently applies) plus the resolved badge; findings list **Reachability** filter (multiselect: Reachable
  (Runtime), Reachable (Static), Potentially Reachable, Unreachable, Unknown); API row field
  `reachability:str` (`"unknown"`, `"reachable_runtime"`, `"reachable_static"`, `"potentially_reachable"`,
  `"unreachable"`), detail `reachability_evidence:[]`, `reachability_override:str|null`.

**Current state.** `Reachability` choices and `CONFIRMED_REACHABLE` exist (`dojo/pro/prioritization/constants.py`);
`FindingInputs.reachability`/`reachability_confidence` exist and `compute_priority` already applies the term,
the floor and the confidence-gated ceiling (`services.py:244`). Nothing ever sets them:
`inputs_from_values` (`services.py:411`) never passes reachability, so every finding is Unknown. Parsers carry
reachability only as text: `dojo/tools/govulncheck/parser.py` (`LEVEL_RANK` symbol/package/module),
`dojo/tools/snyk_issue_api/parser.py` (`extract_coordinate_data` collects `reachability` values such as
`reachable`, `no-path-found`, `not-applicable`), `dojo/tools/endorlabs/parser.py` (`REACHABILITY_SUMMARY`
tags), `dojo/tools/qwiet/parser.py` (`is_reachable`), `dojo/tools/netrise/parser.py` (`isReachable`),
`dojo/tools/deepsource/parser.py` (`occurrence["reachability"]`). There is no evidence table, no API, no
detail table, no filter.

**Build.**
1. **Owner decision (recommended option A).** A: each listed parser sets
   `finding.unsaved_reachability = {"verdict": <Reachability value>, "detail": {...}}` (one marked `# Pro:`
   assignment per parser; omit the attribute when the tool says nothing), and the importers hand it to Pro:
   `dojo/importers/default_importer.py` right after `finding = self.store_vulnerability_ids(finding)` (line 306):
   `record_parser_extras(self, finding, finding)  # Pro: scanner reachability`; `dojo/importers/default_reimporter.py`
   `finding_post_processing` right after `finding = self.reconcile_vulnerability_ids(finding)` (line 1468):
   `record_parser_extras(self, finding, finding_from_report)  # Pro`. B (no parser edits): a per-scan-type
   extractor reads the exact strings these parsers already persist (Endor `impact`, Qwiet/NetRise
   `severity_justification`, Snyk `impact` "Reachability: …"); brittle, and breaks silently when a parser's copy
   changes. Build A unless the owner picks B.
2. `dojo/pro/hooks.py`: `record_parser_extras(importer, finding, parsed)` stores
   `parsed.unsaved_reachability` in `importer.__dict__.setdefault("_pro_reachability", {})[finding.id]`;
   `ImportEvent` gains `reachability: dict[int, dict] = field(default_factory=dict)` and `scan_type: str = ""`
   (if not present), filled in `run_post_import` from `getattr(importer, "_pro_reachability", {})`.
3. Parser mapping (the scan type name is the source; anything not listed gives no verdict):

   | Parser | Value | Verdict |
   |---|---|---|
   | govulncheck | level `symbol` | Reachable (Static) |
   | govulncheck | level `package`, `module` | Potentially Reachable |
   | Snyk Issue API | `reachable` / `function` | Reachable (Static) |
   | Snyk Issue API | `package` | Potentially Reachable |
   | Snyk Issue API | `no-path-found` | Unreachable |
   | Endor Labs | `FINDING_TAGS_REACHABLE_FUNCTION` | Reachable (Static) |
   | Endor Labs | `FINDING_TAGS_POTENTIALLY_REACHABLE_FUNCTION`, `FINDING_TAGS_REACHABLE_DEPENDENCY` | Potentially Reachable |
   | Endor Labs | `FINDING_TAGS_UNREACHABLE_FUNCTION`, `FINDING_TAGS_UNREACHABLE_DEPENDENCY` | Unreachable |
   | Qwiet | `is_reachable(row)` true | Reachable (Static) |
   | NetRise | `isReachable` true | Reachable (Static) |
   | DeepSource | `reachability` value per the tool's docs (`reachable` → Static; explicit not-reachable → Unreachable) | as mapped |

   Scanners publish no confidence number: store `confidence=None` for positive verdicts and the constant
   `SCANNER_UNREACHABLE_CONFIDENCE = 0.9` (new, in `constants.py`, documented as this fork's assumption and shown
   as "90% (default for scanner verdicts)") for Unreachable, so the engine's 0.8 ceiling gate can fire.
4. Models in `dojo/pro/prioritization/models.py` (new migration `0003_reachability`):
   - `ReachabilityVerdict`: `finding` FK `dojo.Finding` CASCADE, `source` CharField(100) (scan type, `"Manual"`,
     or the API caller's source), `source_kind` (`scanner|api|manual`), `test` FK `dojo.Test` null SET_NULL
     (scanner rows: retraction scope), `verdict` (Reachability choices without `unknown`), `confidence`
     FloatField null (0–1), `detail` JSONField (redacted with `dojo.pro.diagnostics.services.redact`, capped at
     4 KB), `analyzed_commit` CharField(64) blank, `observed_at`, `created`, `updated`, `created_by` FK user null.
     Unique `(finding, source)`; index `(source_kind, updated)`.
   - `FindingRiskInputs` (side table, `finding` OneToOne PK, `related_name="pro_risk_inputs"`): `reachability`
     (Reachability, default `unknown`), `reachability_confidence` FloatField null, `reachability_source`
     CharField blank, `updated`. Index on `reachability`. (Exploit maturity adds fields here.)
5. New `dojo/pro/prioritization/reachability.py`: `STRENGTH = {runtime: 4, static: 3, potentially: 2, unreachable: 1}`;
   `resolve(verdicts) -> (verdict, confidence, source)`: strongest verdict wins; ties go to the manual verdict,
   then the higher confidence, then the newest. This keeps a manual verdict until a stronger scanner verdict
   arrives, as Pro's copy says. `resolve_for(finding_ids)`: loads verdicts for each finding's dedupe cluster
   (`{id, duplicate_finding_id}` plus findings whose `duplicate_finding_id` is the original), bulk upserts
   `FindingRiskInputs`, returns changed ids. `ingest(test_id, source, evidence, asserted_ids, reimport)`: bulk
   upsert scanner rows; on reimport, delete this source's rows with `test_id=test_id` for findings in the report
   (new ∪ reactivated ∪ untouched) that have no evidence now. `sweep_stale(now)`: delete non-manual rows older
   than the configured window; returns ids to re-resolve.
6. Wiring: `signals.on_import` passes each chunk's slice of `event.reachability` plus `event.test_id`, scan type
   and reimport flag to `tasks.process_import(..., reachability=...)`, which calls `ingest` then `resolve_for`
   before scoring. Add `"pro_risk_inputs__reachability"`, `"pro_risk_inputs__reachability_confidence"` to
   `_FINDING_VALUES` and pass them in `inputs_from_values` (`None` → Unknown). New task
   `tasks.sweep_reachability` (records a `record_event(source=Source.SYSTEM, provider="Reachability",
   operation="sweep", ...)`) and beat entry `"pro-reachability-staleness-daily"` (04:45) in the existing
   `CELERY_BEAT_SCHEDULE.update({...})` block; settings `PRO_REACHABILITY_STALENESS_DAYS`
   (`env("DD_REACHABILITY_STALENESS_DAYS", default=30)`) and `PRO_REACHABILITY_SOURCE_STALENESS_DAYS`
   (`DD_REACHABILITY_SOURCE_STALENESS_DAYS`, JSON dict) in the Pro settings block.
7. API (`dojo/pro/prioritization/api/views.py`, registered in `api/urls.py` `add_urls(router)` as
   `reachability/verdicts`, basename `pro_reachability_verdicts`): `GET ?finding=<id>` lists rows of findings in
   `get_authorized_findings(Permissions.Finding_View, user=...)`; `POST` body
   `{finding:int, source:str(≤100, not "Manual"), verdict:str, confidence:float 0–1 = 1.0, detail:object ≤4 KB,
   analyzed_commit:str?, observed_at:datetime?}` upserts `(finding, source)` with `source_kind="api"`, requires
   `Permissions.Finding_Edit` on that finding (unscoped finding → 404), re-resolves and queues
   `tasks.recalculate_findings([id])`, returns 201 with the row and `resolved`.
8. UI: in `dojo/templates/pro/prioritization/_finding_risk_panel.html` add a **Reachability** row (resolved label
   tag; "Unknown" muted) to the Risk and Priority card, and a card **Reachability Sources** after Threat
   Intelligence: table SOURCE | VERDICT | CONFIDENCE ("—" when none, with tooltip "The source reported no
   confidence") | OBSERVED | APPLIES (check on the resolved row); empty state "No reachability evidence reported
   by scanners." Feed it from `finding_risk_panel` (`templatetags/pro_prioritization.py:205`) with one query.
   Filter: `reachability_filter()` in `filters.py` (method filter: selected values match
   `pro_risk_inputs__reachability__in`; selecting Unknown also matches `pro_risk_inputs__isnull=True`;
   `distinct=False`), added as `reachability = reachability_filter()  # Pro` in `FindingFilterHelper`
   (`dojo/finding/ui/filters.py`) and `ApiFindingFilter`. Serializer mixin gains `reachability` (list) and, on
   detail, `reachability_evidence` and `reachability_override` (the manual row's verdict or `null`).

**Done when.**
- Importing `unittests/scans/govulncheck/` and `unittests/scans/snyk_issue_api/` samples creates verdict rows and
  `FindingRiskInputs` with the mapped values; the reachable finding's priority includes the reachability term,
  and an engine with Reachable Risk Floor "Needs Action" lands it in Needs Action.
- Reimporting a report that drops a finding's reachability removes that source's row; manual rows survive.
- `POST /api/v2/reachability/verdicts/` returns 201 for a Finding_Edit user, 403 for a view-only user, 404 for an
  unscoped finding, 400 for `source="Manual"` or `verdict="unknown"`.
- Finding detail shows the Reachability Sources table and the resolved row; the list filter returns Unknown
  findings without a `FindingRiskInputs` row.
- Tests `unittests/pro/test_prioritization_reachability.py`: `test_parser_mapping_<parser>` (one per parser),
  `test_resolve_strongest_wins_manual_breaks_ties`, `test_manual_kept_until_stronger_scanner_verdict`,
  `test_cluster_shares_verdicts`, `test_reimport_retracts_source_verdict`, `test_sweep_keeps_manual`,
  `test_import_scores_reachability_floor`, `test_ceiling_needs_confidence_and_skips_kev`,
  `test_api_post_authorization`, `test_detail_card_get_has_no_writes`, `test_filter_unknown_includes_rowless`,
  `test_detail_card_query_bound`.
- The parsers' own suites (`unittests.tools.test_govulncheck_parser`, `..._snyk_issue_api_parser`,
  `..._endorlabs_parser`, `..._qwiet_parser`, `..._netrise_parser`, `..._deepsource_parser`) and
  `unittests.test_import_reimport` pass.
- Side-by-side with the Pro reference (labels, order, empty state) in light and dark themes.
- Gates: ruff, `manage.py check`, `makemigrations --check` clean.

**Watch for.**
- The discarded first attempt derived verdicts from finding descriptions, user tags and file paths, walked a
  user-supplied server path, and re-read its own heuristic output as scanner evidence. Verdicts come only from a
  parser's structured output, the API, or a person; a tag named "reachable" is not evidence.
- Absence is not Unreachable: map only explicit negative values.
- `FindingRiskInputs` rows are written by Celery only; the finding page reads them.

---

## Exploit maturity

**Pro reference.** Exploit maturity is an integer ladder with labels: `null` Unknown, `0` **None**, `10`
**PoC** (edit label "Proof-of-Concept"), `20` **Weaponized**, `30` **Active** (edit label "Active in the Wild").
The finding list has an **Exploit Maturity** filter (Active, Weaponized, PoC, None) under THREAT INTEL; the
finding API has `exploit_maturity:int|null` and `threat_intel.maturity_label`. The Threat Intelligence widget on
the finding starts with a tag of the maturity label (Active: red `rgba(229,72,77,.38)`/`#F6BABA` with a fire
icon; Weaponized: orange `rgba(249,115,22,.38)`/`#FFB070`; PoC: yellow `rgba(234,179,8,.38)`/`#F5D97A`).
Active exploitation drives the **Actively-Exploited Risk Floor** (default Needs Action). Pro's ladder also uses
a proprietary feed (Metasploit, Nuclei, PoC counts), which this fork does not have.

**Current state.** No exploit-maturity field. The Threat Intelligence card
(`dojo/templates/pro/prioritization/_finding_risk_panel.html`, built by `_threat_intel` in
`templatetags/pro_prioritization.py:177`) shows an "Active" tag only when `known_exploited`. `compute_priority`
treats only `known_exploited` as actively exploited.

**Build.**
1. Add to `FindingRiskInputs` (migration in the app): `exploit_maturity_manual` PositiveSmallIntegerField null
   (choices `ExploitMaturity` in `constants.py`: NONE 0, POC 10, WEAPONIZED 20, ACTIVE 30), `exploit_maturity`
   (resolved, null), index on `exploit_maturity`.
2. Resolution (`reachability.py` neighbour, `exploit.py`): resolved = ACTIVE when the finding's
   `known_exploited` is true, else the manual value, else `null`. Recompute in `enrichment.project_to_findings`
   for every finding whose KEV value changed, and whenever the manual value changes.
3. `services.py`: add `exploit_maturity` to `FindingInputs` and `_FINDING_VALUES`; actively exploited =
   `known_exploited or exploit_maturity == ACTIVE` (floor and the "never capped" rule); exploitability evidence
   `X = max(1.0 if actively exploited, 0.75 if WEAPONIZED, 0.5 if POC, sqrt(EPSS), 0)`; update the module
   docstring formula and `formula_terms` so the engine view states the rule.
4. Threat Intelligence card: lead with the resolved maturity tag (colours above, `dd-tag--critical`/`--high`/
   `--medium` equivalents) and source text: "From CISA KEV" or "Set by hand"; no tag when Unknown. Filter
   `exploit_maturity_filter()` (MultipleChoice Active/Weaponized/PoC/None on `pro_risk_inputs__exploit_maturity`,
   `distinct=False`) in `FindingFilterHelper` (`dojo/finding/ui/filters.py`) and `ApiFindingFilter` (`# Pro` lines). Serializer mixin gains
   `exploit_maturity` and `threat_intel = {maturity_label, evidence:{cisa_kev, kev_date, kev_ransomware,
   epss_score, epss_percentile}, updated}` built from the finding's own columns and the CVE registry's
   `enrichment_updated` (no threat score, no exploit chips).

**Done when.**
- A KEV-listed finding resolves to Active and gets the floor; a manual Weaponized on a non-KEV finding raises the
  exploitability term; clearing KEV on the next sync drops a feed-derived Active back to the manual value.
- `?exploit_maturity=30` returns exactly Active findings in UI and API (no 500 on any listed value).
- Tests `unittests/pro/test_prioritization_exploit_maturity.py`: `test_kev_resolves_active`,
  `test_manual_value_kept_without_kev`, `test_active_manual_triggers_floor_and_blocks_ceiling`,
  `test_weaponized_scores_between_poc_and_kev`, `test_filter_values`, `test_card_shows_label_and_source`,
  `test_card_get_has_no_writes`.
- Side-by-side with the Pro reference in light and dark themes. Gates clean.

**Watch for.** Never infer maturity from EPSS. No Metasploit/Nuclei/PoC chips and no threat score: OSS has no
source for them.

---

## Risk and threat-intelligence settings on the finding

**Pro reference.** Edit Finding (`/ui/finding/edit/<id>`), under "Optional Fields":
- **Risk and Priority Settings** panel: Risk (select), Priority (number, e.g. 760.32), ☐ **Override
  Priority/Risk Calculation**.
- **Threat Intelligence** panel, help text: "These values are normally maintained by the EPSS/KEV and
  threat-intel syncs, which run nightly, after each import, and on demand from the Vulnerability Explorer. If
  this finding references a CVE, the next sync replaces the EPSS/KEV fields and Exploit Maturity with the feed
  values (and clears the KEV fields when none of its CVEs are in the CISA catalog); findings without a CVE keep
  the values you enter. A manual Reachability verdict is kept until a stronger scanner verdict supersedes it in
  the resolved value." Fields in order: EPSS Score, EPSS Percentile, ☐ Known Exploited (CISA KEV), ☐ Used in
  Ransomware, KEV Date Added, **Exploit Maturity** (Unknown (no Value), None, Proof-of-Concept, Weaponized,
  Active in the Wild), **Reachability (Manual)** (No Manual Override, Reachable (Runtime), Reachable (Static),
  Potentially Reachable, Unreachable) with the hint "Resolved: <label>".

**Current state.** A separate page `pro_prioritization_finding_override`
(`prioritization-engine/finding/<int:finding_id>/override`, view `finding_override`, `PriorityOverrideForm`,
template `finding_override.html`) edits Risk, Priority and the override; it is linked from the finding's Risk
and Priority card. No page edits EPSS/KEV, exploit maturity or the manual reachability verdict. OSS Edit Finding
(`EditFinding`, `dojo/finding/ui/views.py:720`) has no "Optional Fields" section and no EPSS/KEV fields.

**Build.**
1. **Owner decision.** A (default): keep a Pro page, move it to `finding/<int:finding_id>/risk-settings`
   (URL name `pro_finding_risk_settings`; keep the old name as a redirect), and link it from the finding's Risk
   card and Threat Intelligence card. B: embed both panels in OSS Edit Finding: one `{% include %}` marked
   `{# Pro: #}` in `dojo/templates/dojo/edit_finding.html` and one `# Pro:` call in `EditFinding.process_forms`
   that validates and saves the Pro forms with the finding. Build A unless the owner picks B; the forms and
   service below serve both.
2. `ui/forms.py`: keep `PriorityOverrideForm` as panel 1 (labels above). New `ThreatIntelligenceForm`: EPSS Score
   (0–1), EPSS Percentile (0–1), Known Exploited (CISA KEV), Used in Ransomware, KEV Date Added, Exploit
   Maturity (choices above, empty = Unknown), Reachability (Manual) (empty = "No Manual Override"). Show
   "Resolved: <label>" from `FindingRiskInputs`.
3. `services.py` `save_finding_threat_intel(finding, data, user)`: write the five OSS columns on the finding and
   `finding.save()`; write `exploit_maturity_manual`; upsert or delete the `ReachabilityVerdict` row
   `source="Manual", source_kind="manual", confidence=1.0, created_by=user`; re-resolve; queue
   `tasks.recalculate_findings([finding.id])`. Panel 1 keeps calling `services.set_override` /
   `clear_override`.
4. Help copy: use Pro's text, with the exploit-maturity sentence adapted to this fork: "…the next sync replaces
   the EPSS/KEV fields with the feed values (and clears the KEV fields when none of its CVEs are in the CISA
   catalog), and sets Exploit Maturity to Active in the Wild while one of its CVEs is in the CISA catalog;
   otherwise the value you enter is kept." Drop "and on demand from the Vulnerability Explorer" unless that
   button exists in `dojo/pro/explorer`.
5. View: `@user_is_authorized(Finding, Permissions.Finding_Edit, "finding_id")`, GET renders, POST (CSRF) saves
   both panels in one transaction, success message, redirect to the finding.

**Done when.**
- The page returns 200 for a Finding_Edit user, 403 for a view-only user, 404 for an unscoped finding; GET
  writes nothing.
- Saving a manual EPSS on a non-CVE finding persists through the next `sync_enrichment`; on a CVE finding the
  sync replaces it.
- Choosing "No Manual Override" deletes the manual verdict; the hint shows the new resolved value.
- Tests `unittests/pro/test_prioritization_finding_settings.py`: `test_requires_finding_edit`,
  `test_get_has_no_writes`, `test_saves_threat_intel_and_requeues`, `test_manual_reachability_round_trip`,
  `test_sync_overwrites_cve_findings_only`, `test_override_panel_unchanged`, `test_old_url_redirects`.
- Labels and order match the Pro reference in light and dark themes. Gates clean.

**Watch for.** Manual EPSS/KEV values on a CVE finding are overwritten by design; say so in the copy. Validate
EPSS fields to 0–1 (Pro shows percentages elsewhere; store fractions).

---

## Vulnerability alias lookup (OSV)

**Pro reference.** Finding Enrichment Settings (`/ui/settings/finding-enrichment`) has, after the KEV fields:
☐ **Vulnerability Alias Lookup Enabled** ("Specifies if non-CVE identifiers (GHSA, RUSTSEC, PYSEC, GO) are
looked up against OSV to find the CVEs they are aliases of, so those Findings can inherit EPSS and KEV data.
Runs as a nightly background sweep; nothing waits on it.") and **OSV Lookup URL** (empty by default). API
contract adds `alias_lookup_enabled:bool|null`, `osv_url:str|null`. The finding Details show **Linked
Identifiers** (the aliases, e.g. GHSA-…, OSV-…), API `linked_vulnerability_ids:[{vulnerability_id:str,
url:str}]`. EPSS/KEV matching is by CVE only, so a finding with only GHSA-style ids gets no enrichment without
this.

**Current state.** `FindingEnrichmentSettings` has EPSS/KEV switches, URLs and last-run fields only;
`FindingEnrichmentSettingsForm` lists four fields. `enrichment.cve_registry()` reads CVE-shaped
`dojo.vulnerability.models.Vulnerability` rows; `project_to_findings` projects through
`FindingVulnerabilityReference`. The registry's docstring states orphan rows are the enrichment registry.
No alias table exists yet. `remediation-explorer.md` plans a manual "Link as Alias / Unlink" feature whose new
`VulnerabilityAlias` model (in `dojo/pro/explorer/models.py`) is to be the one alias table for both features.

**Build.**
1. Models: `FindingEnrichmentSettings` gains `alias_lookup_enabled` (False),
   `osv_url` (blank, `https_only`; blank means `DEFAULT_OSV_URL = "https://api.osv.dev/v1/vulns/"`, shown as
   placeholder), `alias_last_attempt_at`, `alias_last_success_at`, `alias_last_status`, `alias_last_detail`,
   `alias_last_records` (migration in `pro_prioritization`), and new
   `VulnerabilityAliasCheck(vulnerability OneToOne PK, checked_at, status "found"|"none"|"error")` in
   `dojo/pro/prioritization/models.py`. Alias rows go into the explorer's `VulnerabilityAlias` exactly as specified
   in "Vulnerability aliases (Link as Alias / Unlink)" (`vulnerability`, `alias_of`, `status`, `source`,
   `linked_by`; one row per pair, ordered by id). If that model does not exist yet, create it in
   `dojo/pro/explorer/models.py` with that entry's fields and migration; do not add a second alias table in this
   app. OSV rows use `source="osv"`, `status="linked"`, `linked_by=None`. The CVE side of a pair is the member whose
   `vulnerability_id_type` is `CVE`.
2. `enrichment.py`: `fetch_osv_aliases(base_url, identifier)` → GET `{base}{identifier}` through
   `make_ssrf_safe_session()` (10 s timeout, 1 MB cap), returns the `aliases` entries matching `CVE_REGEX`.
   `alias_sweep(limit=1000)`: non-CVE registry rows with `vulnerability_id_type` in GHSA/RUSTSEC/PYSEC/GO
   (case-insensitive prefix), not checked in 30 days; creates missing CVE registry rows with
   `bulk_create(ignore_conflicts=True)` (`vulnerability_id_type="CVE"`), writes alias rows with
   `bulk_create(ignore_conflicts=True)` (a pair a person already linked or rejected keeps its row: a `rejected` pair
   is never re-linked by OSV), stamps checks; throttle to 5 requests/s; stop on the first 429 and keep the rest for
   the next night.
3. Projection: `project_to_findings` treats a finding's CVE set as its own CVE references plus the CVEs linked
   (`status="linked"`, any source) to its non-CVE references; `findings_referencing` includes findings that
   reference an identifier aliased to a changed CVE. The existing EPSS/KEV sync covers the new CVE rows on its next
   run.
4. Task `tasks.sync_aliases` (no-op unless enabled; records `record_event(source=Source.SYSTEM,
   provider="OSV", operation="alias_sweep", ...)`, then projects the affected findings and queues their
   recalculation); beat entry `"pro-alias-sweep-nightly"` at 01:30 (before the 02:00 EPSS/KEV sync).
5. Settings page (`finding_enrichment.html`, `FindingEnrichmentSettingsForm`): the two fields with Pro's labels
   and help text, the source status row "OSV aliases" like EPSS/KEV, and "Test Configuration" probing the OSV
   URL with a known id.
6. Threat Intelligence card: **Linked Identifiers** row listing the finding's aliases as links (OSV:
   `https://osv.dev/vulnerability/<id>`), with "via OSV" muted; serializer field `linked_vulnerability_ids`.

**Done when.**
- With the switch off, no request is made and the page says "Disabled"; with it on, a mocked OSV response links
  a GHSA-only finding to its CVE and the finding inherits EPSS/KEV after the sync.
- Settings page: 200 for a superuser, 403 for others; saving a non-https URL is refused; GET writes nothing.
- Tests `unittests/pro/test_prioritization_aliases.py`: `test_sweep_disabled_makes_no_requests`,
  `test_sweep_links_and_creates_registry_rows`, `test_projection_inherits_epss_kev`,
  `test_failure_records_event_and_keeps_data`, `test_rate_limit_stops_on_429`, `test_settings_alias_fields`,
  `test_card_linked_identifiers`, `test_rejected_pair_not_relinked_by_osv`. No test reaches the network (pass
  `fetch=`).
- The project has exactly one alias model (`explorer.VulnerabilityAlias`); `unittests/pro/test_explorer_aliases.py`
  still passes.
- Gates clean.

**Watch for.** An OSV failure never clears existing aliases or KEV fields. Respect the run cap; the first night
on a large instance checks only `limit` ids.

---

## Risk-based SLA configuration

**Pro reference.** **Service Level Agreements** (`/ui/sla/all`, nav copy "Remediation deadlines by severity or
risk, assignable per asset."), button "New Service Level Agreement". Form: Name (unique), Description,
**Restart SLA on Finding Reactivation**, **Service Level configuration Type** (Severity | Risk), days per
level and **Enforce <Level> Finding Days** per level (severity: Critical/High/Medium/Low; risk: Urgent, Needs
Action, Medium, Low; Pro defaults `urgent_risk:7, needs_action_risk:30, medium_risk:90, low_risk:120`), **Cap by
KEV due date**. API adds `configuration_type:"Severity"|"Risk"`, `urgent_risk`, `needs_action_risk`,
`medium_risk`, `low_risk`, `enforce_urgent_risk`… `enforce_low_risk`, `cap_by_kev_due_date:bool`.
Behaviour: the deadline is SLA start date + the days of the finding's current Risk; a Risk change (new KEV
listing, EPSS update, rescoring) recalculates the deadline without restarting the clock, so an old finding can
breach immediately. With Cap by KEV due date, the deadline is the earlier of that and CISA's due date for the
finding's KEV CVEs (earliest). Unenforced levels get no deadline. Only superusers or users with the
configuration permission edit SLAs.

**Current state.** OSS `SLA_Configuration` (`dojo/models.py:238`) has severity days only; pages `sla_config`,
`new_sla_config`, `edit_sla_config` (`dojo/sla_config/urls.py`, `SLAConfigForm` in `dojo/forms.py:824`); the nav
item "Service Level Agreements" points at `sla_config`. OSS exposes hooks: `Finding.get_sla_period`
(`dojo/finding/models.py:1168`) calls `get_custom_method("FINDING_SLA_PERIOD_METHOD")`, and the bulk recompute
`async_update_sla_expiration_dates_sla_config_sync` (`dojo/sla_config/helpers.py`) calls
`FINDING_SLA_EXPIRATION_CALCULATION_METHOD`. Neither setting is defined. The registry has
`Vulnerability.kev_due_date` (`dojo/vulnerability/models.py:49`).

**Build.**
1. Model `RiskSLAConfiguration` in `dojo/pro/prioritization/models.py`: `sla_configuration` OneToOne
   `dojo.SLA_Configuration` CASCADE PK, `configuration_type` (`Severity`|`Risk`, default Severity),
   `urgent_risk=7`, `needs_action_risk=30`, `medium_risk=90`, `low_risk=120`, `enforce_*_risk=True`,
   `cap_by_kev_due_date=False`. No row = Severity, no cap.
2. `dojo/pro/prioritization/sla.py`: `finding_sla_period(finding) -> (days, enforce)`: look up the config type
   through a per-process cache keyed by `sla_configuration_id` and a cache version bumped on save; Severity →
   return exactly what the OSS default returns (`getattr(config, severity)`, `enforce_<severity>`); Risk →
   use `finding.pro_priority.risk` (unscored → the severity days, documented as "until the finding is scored");
   `cap_by_kev_due_date` is applied in `apply_kev_cap(finding, date)`, which `sla_expiration_for(finding)` uses.
   **Owner decision:** add `FINDING_SLA_PERIOD_METHOD = "dojo.pro.prioritization.sla.finding_sla_period"` to the
   Pro settings block (every SLA computation then passes through it).
3. Rescoring: in `services._recalculate_chunk`, for findings whose band changed and whose asset's config is Risk
   type, compute `sla_expiration_for` and `Finding.objects.bulk_update(..., ["sla_expiration_date"])` (an
   existing OSS column; no save signals). On saving a `RiskSLAConfiguration`, dispatch the OSS
   `async_update_sla_expiration_dates_sla_config_sync` the way `SLA_Configuration.save` does.
4. Pages `dojo/pro/prioritization/ui/sla_views.py` (decorated with
   `user_is_configuration_authorized("dojo.change_sla_configuration")` / `add_` / `view_`): `sla/all`
   (`pro_sla_list`: card "Service Level Agreements", button "+ New Service Level Agreement", table ID | NAME |
   DESCRIPTION | TYPE | the four day columns of its type | ASSETS (count via `get_authorized_products`)),
   `sla/add` (`pro_sla_add`), `sla/<id>/edit` (`pro_sla_edit`). The form combines `SLAConfigForm` and a
   `RiskSLAConfigurationForm`; a segmented control **Severity | Risk** under "Service Level configuration Type"
   shows one set of day/enforce rows; "Cap by KEV due date" checkbox. Point the nav item at `pro_sla_list`
   (copy "Remediation deadlines by severity or risk, assignable per asset.") and keep `sla_config` reachable.
5. Finding SLA cell copy stays OSS; the risk card shows "SLA follows Risk (<config name>)" when applicable.

**Done when.**
- A Risk-type config gives a Needs Action finding `start + 30` days; a rescore to Urgent moves it to `start + 7`
  without changing the start date; Cap by KEV due date pulls it to the earliest KEV due date.
- Severity-type and unconfigured assets compute exactly the OSS dates (parity test over all severities).
- Pages: 200 for a configuration user, 403 for others; GET writes nothing; POST requires CSRF.
- Tests `unittests/pro/test_prioritization_risk_sla.py`: `test_severity_type_matches_oss`,
  `test_risk_type_uses_band_days`, `test_band_change_rewrites_deadline_without_restart`,
  `test_unscored_falls_back_to_severity_days`, `test_unenforced_band_has_no_deadline`, `test_kev_cap`,
  `test_import_query_bound` (importing 50 findings adds at most a constant number of queries),
  `test_pages_require_configuration_permission`, `test_get_has_no_writes`.
- `unittests.test_finding_model` and the OSS SLA tests pass. Nav item visible only with `enable_finding_sla`.
  Gates clean.

**Watch for.** Do not add SLA presets with invented day counts (Pro ships Default, FedRAMP Rev 5, FedRAMP VDR,
No SLA Enforced, PCI DSS 6.3.3; their numbers were not captured). Keep the hook fast: it runs on every finding
save.

---

## Prioritization, enrichment and diagnostics REST API

**Pro reference.**
- Engines: list `{count,next,previous,results:[{id:int, name:str, description:str, low_risk_threshold:float,
  medium_risk_threshold:float, needs_action_risk_threshold:float, urgent_risk_threshold:float,
  product_count:int}]}`; detail adds `async_updating:bool`, the scalars `finding_severity_scalar`,
  `finding_external_score_scalar`, `finding_endpoints_ratio_scalar`, `finding_reachability_scalar`,
  `product_business_criticality_scalar`, `product_user_records_ratio_scalar`, `product_revenue_ratio_scalar`,
  `product_external_audience_scalar`, `product_internet_accessible_scalar` (floats), `actively_exploited_risk_floor`,
  `reachable_risk_floor`, `unreachable_risk_ceiling` (band or null), `unreachable_ceiling_min_confidence:float`.
  `POST calculate_normalization_thresholds/` (compute only) returns
  `{critical:{min_priority,mid_priority,max_priority}, high:{…}, medium:{…}, low:{…}, info:{…},
  risk_thresholds:{low_risk_threshold, medium_risk_threshold, needs_action_risk_threshold, urgent_risk_threshold}}`.
- Enrichment settings: `{epss_lookup_enabled:bool, epss_url:str, kev_lookup_enabled:bool, kev_url:str,
  alias_lookup_enabled:bool|null, osv_url:str|null}`.
- Diagnostic events: list (filters `failures_only`, `created_at_past_days`, offset/limit) of `{id, source,
  source_display, provider, operation, status, status_display, severity, severity_display, trigger,
  trigger_display, summary, detail_message, detail:object, redaction_applied:bool,
  technical_detail_withheld:bool, actor:int|null, actor_name, remote_ip, product:int|null, product_name,
  object_model, object_id:int|null, object_label, config_label, config_id:int|null, external_reference,
  correlation_id, origin_model, origin_id:int, started_at, finished_at, duration_ms:int, created_at,
  is_failure:bool}`; `summary/?window_days=7&failures_only=true` → `{total, failures, unresolved, window_days,
  by_source:{}, by_status:{}, by_severity:{}}`; `choices/` → `{sources:[{value,label}], statuses, severities,
  triggers, providers:[str], can_view_technical_detail:bool}`.

**Current state.** No Pro app has a REST API: every `dojo/pro/*/api/urls.py` is `add_urls(router): return
router` (wired by `add_pro_api_urls`, `dojo/urls.py:170`). The engine edit form's compute-only JSON is the UI
view `engine_preview` (`pro_prioritization_engine_preview`). Diagnostics scoping exists in
`dojo/pro/diagnostics/queries.py` (`get_authorized_events`, `can_view_instance_events`, `in_window`, `tab_q`,
`summarize`).

**Build.**
1. `dojo/pro/prioritization/api/views.py` + `serializers.py`: `PrioritizationEngineViewSet`
   (`ModelViewSet`, route `prioritization_engines`, basename `pro_prioritization_engines`) with fields above plus
   read-only `is_default`, `async_updating`, `product_count` (annotated count of `assignments`, plus all assets
   without a row for the default engine; asset counts limited to `get_authorized_products`). Permission class:
   `user_has_configuration_permission(user, "pro_prioritization.<action>_prioritizationengine")`. Destroy of the
   default → 400 "The Default prioritization engine cannot be deleted." Actions:
   `calculate_normalization_thresholds` (POST, detail=False, scalars in the body, uses
   `services.normalization_table`/`recommended_thresholds`, writes nothing) and `recalculate` (POST, detail=True,
   reuses `_queue_engine_recalculation` logic from a service function, 202 `{"queued": true}`). Create/update
   validate through `PrioritizationEngine.clean` and queue recalculation only when a scoring field changed (same
   rule as `engine_edit`).
2. `FindingEnrichmentSettingsViewSet` (route `finding_enrichment_settings`): `GET` and `PUT/PATCH` on the
   singleton (superuser only; `FindingEnrichmentSettings.load()`; GET never creates the row), read-only last-run
   fields, `POST sync/` (202 when any lookup is enabled, 409 otherwise) and `POST test_configuration/` (calls
   `enrichment.probe` from this explicit admin action).
3. `dojo/pro/diagnostics/api/views.py`: read-only `DiagnosticEventViewSet` (route `diagnostic_events`) over
   `get_authorized_events(user)`, filters as above plus `source`, `status`, `severity`, `trigger`, `provider`,
   `product`, `search`; `detail` replaced by `{}` and `technical_detail_withheld=true` when
   `can_view_instance_events` is false for an instance-wide event; `summary` and `choices` actions computed with
   one aggregate each.
4. Register in each app's `api/urls.py`; regenerate the schema snapshot.

**Done when.**
- Each route: 200 for an authorized user; engines and enrichment settings 403 for a user without the
  configuration permission / superuser; a diagnostic event of an unscoped asset is 404.
- `calculate_normalization_thresholds` changes no rows (`table_counts()` equal before and after); recalculate
  dispatches exactly one task.
- Tests `unittests/pro/test_prioritization_api.py` (`test_engine_crud_requires_configuration_permission`,
  `test_engine_contract_fields`, `test_default_engine_delete_refused`, `test_thresholds_compute_only`,
  `test_recalculate_queues`, `test_enrichment_settings_superuser_only`, `test_enrichment_get_creates_nothing`) and
  `unittests/pro/test_diagnostics_api.py` (`test_list_scoped_to_user`, `test_failures_only_window`,
  `test_summary_counts_match_list`, `test_technical_detail_withheld`, `test_list_query_bound`).
- `unittests.test_schema_snapshot` and `unittests.test_apiv2_methods_and_endpoints` pass. Gates clean.

**Watch for.** Secrets: none here, but never return `detail` of an instance-wide event to a non-admin. URLs in
settings are https-only on write.

---

## Failed imports in Diagnostics

**Pro reference.** Diagnostics records every import attempt under source **Import / Reimport**; a failed one
is status **Failed** (red tag), severity **Error**, with the summary, provider (scan type), trigger, asset,
duration and `detail.metadata{async|sync, test_id, scan_type, …}` in the View modal. The default view
(`?failures_only=true&created_at_past_days=7`) lists failures first.

**Current state.** Successful imports are recorded from the post-import hook (`dojo/pro/diagnostics/signals.py`
`on_import`, registered in `apps.py`), with `started_at` from `ImportEvent` (`dojo/pro/hooks.py:55`, set at
line 83). A failed import fires nothing: `run_post_import` runs only on success.
`BaseImporter.import_lock_scope` (`dojo/importers/base_importer.py:893`) wraps every `process_scan` and already
has a `Pro:` line.

**Build.** This entry owns the import-failure hook. "Usage Log: failed imports and Show Errors"
(`identity.md`) and "Failed imports on Command Center sources" (`analytics.md`) only register handlers on it or read
the Diagnostics events it writes; whichever of the three is built first builds steps 1-3 here.
1. `dojo/pro/hooks.py`: `register_import_failed(handler)` and `run_import_failed(importer, exc)` (builds an
   `ImportFailedEvent(test_id, product_id, engagement_id, scan_type, reimport, user_id, started_at,
   error_type, error_message)`, runs handlers isolated like `_run_handlers`, never raises). Build the event from
   in-memory attributes only (`importer.engagement.product_id` is a column, no query; `test_id` is None when the
   test was not created yet), because the database transaction may be aborted. `error_type` is
   `type(exc).__name__`; `error_message` is `dojo.pro.diagnostics.services.redact_text(str(exc))[0][:1000]`;
   `reimport` is `isinstance(importer, DefaultReImporter)` (lazy import). Call handlers immediately, not on commit
   (the failing transaction rolls back); handlers only dispatch.
2. `import_lock_scope`: add `except Exception as exc:` before `finally`, call
   `run_import_failed(self, exc)  # Pro: failed imports in Diagnostics` only when `depth == 0`, then `raise`.
3. Diagnostics handler: dispatch a Celery task immediately (not `on_commit`: the import's transaction may roll
   back) that calls `record_event(source=Source.IMPORT, provider=scan_type, operation="import"|"reimport",
   status=Status.FAILED, severity=Severity.ERROR, summary=f"{'Reimport' if reimport else 'Import'} failed:
   {error_type}", detail_message=<redacted, ≤1000 chars>, detail={"metadata": {...}}, product=…,
   actor=…, started_at=…)`.

**Done when.**
- A parser exception during `/api/v2/import-scan/` creates one failed event visible on the Diagnostics page to
  the uploader and superusers, not to a user without access to the asset; the API response is unchanged.
- Tests `unittests/pro/test_diagnostics_import_failures.py`: `test_failed_import_records_event`,
  `test_failed_reimport_records_event`, `test_handler_error_does_not_mask_import_error`,
  `test_nested_scope_records_once`, `test_event_scoped_to_asset`.
- `unittests.test_import_reimport` passes. Gates clean.

**Watch for.** Redact the exception text (`redact_text`): parser errors can echo report content. Never query
inside `run_import_failed`: in an aborted transaction the query raises a second exception that hides the real one.

---

## Mitigation Policies

**Pro reference.** Settings › Finding Workflow › **Mitigation Policies** (`/ui/mitigation-policy/all`, icon
`fa-shield-halved`, nav copy "What counts as mitigated, and the policy applied by default."). A policy is a
named statement of *how* to remediate (SLAs say *when*). Fields: **Title** (shown on findings, list columns and
filters), **Description** (Markdown: steps, stakeholders to inform, notes), **Is Default** (applied to findings
with no policy; only one default, setting a new one clears the previous). A built-in **General Mitigation
Policy** is the default on first install. When a default is set it is applied to findings without a policy,
including newly imported ones. The finding page has an optional **Mitigation Policy** field (dropdown; Finding
Edit permission) and a "Mitigation Policy" tab in the Finding Overview tabs; finding lists have a sortable
Mitigation Policy column and a multi-select filter. Deleting a policy leaves its findings with the field
cleared. Rules can set it ("Set a Mitigation Policy"). Read: any signed-in user; create/edit/delete: Global
Maintainer or "Mitigation Policy: Edit"; changes are audit-logged. API `/api/v2/mitigation_policies/`.

**Current state.** Nothing exists (`grep -r mitigation_polic dojo/` is empty).

**Build.**
1. New app `dojo/pro/workflow/` (label `pro_workflow`; `PRO_APPS`, `INSTALLED_APPS`). Models:
   `MitigationPolicy(title unique ≤200, description TextField, is_default bool, created, updated)` with a
   partial unique constraint on `is_default=True`; `FindingMitigationPolicy(finding OneToOne PK
   related_name="pro_mitigation_policy", policy FK CASCADE, set_by FK user null, updated)`. Track both with
   pghistory the way `dojo/auditlog/services.py:173` does, so `dojo/pro/governance/audit.py` lists their
   changes. Data migration seeds "General Mitigation Policy" (`is_default=True`, neutral original text).
2. `services.py`: `set_default(policy)` (clears the previous default; queues `apply_default_policy` task that
   `bulk_create(ignore_conflicts=True)`s rows for findings without one, chunked); `set_finding_policy(finding,
   policy, user)`; post-import handler (`register_post_import`) and `post_save(created=True)` outside imports
   give new findings the default.
3. Pages (`ui/`): `mitigation-policy/all` (`pro_mitigation_policies`: card "All Mitigation Policies", "+ New
   Mitigation Policy", table ID | TITLE | DESCRIPTION (one line, ellipsis) | DEFAULT (tag) | FINDINGS (count
   over `get_authorized_findings(Permissions.Finding_View)`), row actions Edit / Delete),
   `mitigation-policy/add`, `mitigation-policy/<id>`, `mitigation-policy/<id>/edit`,
   `mitigation-policy/<id>/delete` (confirm page). View pages: login required; writes:
   `user_is_configuration_authorized("pro_workflow.change_mitigationpolicy")` (add/delete equivalents).
4. Finding: a "Mitigation Policy" card (title + rendered Markdown with the OSS markdown filter, a select and
   Save for Finding_Edit users, POST `finding/<id>/mitigation-policy` → `pro_finding_mitigation_policy`),
   included next to the existing Pro includes in `dojo/templates/dojo/view_finding.html:453-456` (one
   `{# Pro: #}` line). Filter `mitigation_policy` (multi, `distinct=False`) in `FindingFilterHelper` and
   `ApiFindingFilter` (`# Pro` lines).
5. Rules: action `finding.set_mitigation_policy` in `dojo/pro/rules/actions.py` (`_PLANS` and `_APPLIES`
   entries, config `{policy_id}`), offered in the rules builder.
6. API `mitigation_policies/` (`ModelViewSet`; read for any signed-in user, writes with the configuration
   permission). Nav: Finding Workflow › Mitigation Policies, `fa-shield-halved`, visible to signed-in users.

**Done when.**
- List/view 200 for any signed-in user; add/edit/delete 403 without the configuration permission; finding card
  POST 403 without Finding_Edit and 404 for an unscoped finding.
- Setting a default fills findings without a policy; an import gives new findings the default; deleting a policy
  clears its findings.
- Tests `unittests/pro/test_workflow_mitigation_policies.py`: `test_single_default`,
  `test_default_applied_to_existing_and_imported`, `test_delete_clears_findings`,
  `test_finding_card_requires_edit`, `test_filter`, `test_rules_action_sets_policy`, `test_api_permissions`,
  `test_list_query_bound`, `test_get_has_no_writes`, `test_changes_audited`.
- Nav item present with the right copy; light/dark check against the reference. Gates clean.

**Watch for.** The policy is guidance; it never changes a finding's status.

---

## Platforms, Lifecycles and Origins in Settings

**Status.** Built as a nav-only change in P1 of PRO-FEATURE-MAP.md (item 1.2; PROGRESS.md row "Platforms, Lifecycles
and Origins nav items"). PRO-FEATURE-MAP.md §3 item 19.

**Pro reference.** Settings › Configuration lists, in order: Custom Fields, Environments, **Platforms**
(`/ui/platform/all`, `fa-layer-group`, "The platform options assets can be tagged with."), **Lifecycles**
(`/ui/lifecycle/all`, `fa-recycle`, "The lifecycle stages assets can be tagged with."), **Origins**
(`/ui/origin/all`, `fa-code-branch`, "The origin options assets can be tagged with."), Regulations, Note Types,
Test Types, CI/CD Infrastructure, Tool Types, Tool Configurations. Asset rows show each option's icon.

**Current state.** Upstream already made these editable lookup tables: `dojo/product_attributes/`
(`Product_Platform`, `Product_Lifecycle`, `Product_Origin` with `value`, `name`, `icon`, `display_order`),
pages `product_platforms`, `add_product_platform`, `edit_product_platform` and the lifecycle/origin equivalents
(`dojo/product_attributes/ui/urls.py`; add/edit check the configuration permission). The Pro nav
(`dojo/pro/shell/navigation.py`, Configuration group) has no entries for them.

**Build.** Add three `NavItem`s to the Configuration group after Environments: `configuration.platforms`
→ `("product_platforms",)`, `configuration.lifecycles` → `("product_lifecycles",)`,
`configuration.origins` → `("product_origins",)`, with the icons and copy above and `active_for` the add/edit
URL names. Visible to signed-in users (the lists are login-only).

**Done when.** The three items render in the Configuration group in Pro order, open the upstream pages, highlight
on add/edit pages; `unittests/pro/test_shell_nav.py` gains `test_configuration_attribute_items`. Gates clean.

**Watch for.** Do not duplicate the upstream tables or pages.

---

## Stale recalculation flag recovery

**Pro reference.** Changing an engine or an asset's engine locks it until the calculation finishes; the list
shows the engine as updating.

**Current state.** `_queue_engine_recalculation` (`dojo/pro/prioritization/ui/views.py:85`) sets
`async_updating=True`; `tasks.recalculate_engine` clears it on success or exception. A worker killed mid-task
(the dev worker restarts on every `.py` change) leaves it set until `tasks.recalculate_all` clears all flags at
03:30. `engine_list.html` shows the updating tag.

**Build.** Add `recalc_queued_at` (DateTimeField null) to `PrioritizationEngine`, set together with
`async_updating`. New task `tasks.clear_stale_recalculations` (beat `"pro-priority-stale-flags"`, every 15 min):
flags older than `PRO_PRIORITY_RECALC_STALE_MINUTES` (default 60) are cleared and recorded with
`record_event(..., status=Status.TIMEOUT, summary="Recalculation of engine '<name>' did not finish")`. Engine
list/view: a stale flag shows the tag "Recalculation did not finish" (amber) with the tooltip "Queued <time>
ago; run Force Prioritization Engine Recalculation again." and the Force action stays enabled.

**Done when.** Tests in `unittests/pro/test_prioritization_recalc.py`: `test_stale_flag_cleared_and_recorded`,
`test_fresh_flag_untouched`, `test_list_shows_stale_state`. Gates clean.

**Watch for.** Clearing the flag does not cancel a task that is still running; the next recalculation is
idempotent.

---

## Custom Fields

**Pro reference.** Settings › Configuration › **Custom Fields** (`/ui/settings/custom-fields`, `fa-list-ul`,
"Define typed custom fields per entity and manage their options."), superuser-managed. A field belongs to one
record type: Organizations, Assets, Engagements, Tests, Findings, Risk Acceptances. Definition: **Label**
(shown on the record, in the editor and as column header), **Name** (key; lowercase letters, digits,
underscores; auto-suggested from the label, editable before saving), **Data type** (Text, Integer, Decimal,
Date, Boolean (Yes/No), Single Select, Multi Select; changing it re-evaluates values, and values that no longer
fit stop displaying as typed), **Required** (always shown on create/edit forms), **Options** (select types).
Values: the record's ⋮ menu → **Custom Fields** editor listing every field of that record type with a typed
input, validated on save ("no fields" message when none); a failed value does not block the record save, and
a message names the fields not saved. List tables: each field an opt-in column; filters by type (ranges,
before/after, Yes/No, contains, option match); parameters use the Name (`o=cost_center`). API
`/api/v2/custom_fields/definitions/?entity_type=` and `/api/v2/custom_fields/values/?asset=|finding=|…`
(paginated; non-integer id or unknown entity_type → 400); reading needs view permission on the object, writing
needs edit permission. Enabling Custom Fields in Pro is one-way and replaces Finding/Asset metadata, with a
"Convert" job that copies metadata into typed fields.

**Current state.** OSS has free-form key/value `DojoMeta` (`dojo/models.py:175`) for products, endpoints and
findings. No typed fields.

**Build.**
1. App `dojo/pro/custom_fields/`: `CustomFieldDefinition(entity_type, label, name, data_type, required,
   options JSONField list, display_order, created, updated)`, unique `(entity_type, name)`, name validator
   `^[a-z0-9_]+$`; `CustomFieldValue(definition FK CASCADE, object_id PositiveBigInteger, value_text,
   value_integer, value_decimal, value_date, value_boolean, value_options JSONField)` unique
   `(definition, object_id)`, index `(definition, object_id)`.
2. `services.py`: `validate_value(definition, raw)`, `save_values(entity, obj, data, user) -> (saved, failed)`;
   `queries.py`: scoping per entity type (`get_authorized_findings`, `get_authorized_products`,
   `get_authorized_product_types`, `get_authorized_engagements`, `get_authorized_tests`; risk acceptances
   through their product).
3. Pages: `settings/custom-fields` (`pro_custom_fields`, superuser): card "Custom Fields", "+ New Custom
   Field", table LABEL | NAME | RECORD TYPE | DATA TYPE | REQUIRED | OPTIONS | VALUES (count), add/edit/delete;
   editor `custom-fields/<entity>/<int:object_id>` (`pro_custom_fields_edit`; view needs the object's view
   permission, POST its edit permission) with Pro's editor behaviour. Finding and Asset show a "Custom Fields"
   card through the existing Pro include points (`view_finding.html:453-456`, `view_product_details.html:404`).
4. **Owner decision:** editors for Organizations, Engagements, Tests and Risk Acceptances need one `Pro:` link
   per OSS page; build Finding and Asset now and the API for all six. Whether to offer a DojoMeta "Convert" job
   (copy, never delete; metadata stays editable in OSS) is the second decision; the Pro one-way switch is not
   built.
5. API `custom_fields/definitions` (superuser writes) and `custom_fields/values` (filters as Pro; object-level
   permission per row).

**Done when.** Routes 200/403/404 as above; invalid values rejected with the field named; required fields shown
first; tests `unittests/pro/test_custom_fields.py`: `test_name_validation`, `test_type_validation_per_type`,
`test_select_options_enforced`, `test_editor_requires_object_permission`, `test_values_api_scoped`,
`test_definition_type_change_hides_unfit_values`, `test_get_has_no_writes`, `test_card_query_bound`. Gates clean.

**Watch for.** List columns and filters depend on the Columns picker ("Saved table views" in
`remediation-explorer.md`); do not add per-field columns to OSS tables in the meantime.

---

## Dedupe Pools

**Pro reference (from Pro's documentation; page not captured).** Settings › Finding Workflow › **Dedupe Pools**
(`/ui/settings/dedupe-pools`, `fa-object-group`, "Which assets share deduplication scope, and where their
originals collect."). A pool is a named group of assets whose findings deduplicate against each other.
- **New Pool** name field + **Create Pool**; a new pool has no members and changes nothing.
- Per pool, choose a **Matching Kind**: **Same Tool** or **Cross Tool** (no reimport kind: a reimport matches
  only within its test). An asset is in at most one pool per kind; adding an asset pooled elsewhere for that
  kind is refused and names the blocking pool.
- **Add Assets** → **Preview Impact** (counts of visible findings that would become comparable, split by hash
  and by vendor ID; an upper bound) → **Add to Pool**. Changes apply to future imports only. Removing an asset
  stops future matching and keeps existing links. **Reset External Links** with **Preview Cleanup** clears only
  links pointing outside the asset's scope (nothing deleted).
- **Original Placement**: **Oldest Finding Wins** (default) or **Designated Asset, Then Oldest** (the designated
  asset must already be a member; the engine's age check still applies). No newest-wins option. Affects new
  matches only.
- **Apply Now**: **Preview Re-run** reports visible findings sharing an identity with a finding in another pool
  asset; **Apply Now** stays disabled until the preview ran and uses its acknowledgement (stale if the pool
  changes); scope is one pool and one kind, non-duplicate findings only; cap 10,000 findings (refused above,
  count reported); if deduplication is disabled instance-wide the report says so and points to System Settings.
- Lists and previews show only readable assets; unreadable members show as placeholders. Pools may span
  organizations. False-positive history in a pool replicates across the pool's assets for same-tool matching.
- Permissions: global only, Dedupe Pool View / Add / Edit (membership, placement, Apply Now) / Delete.

**Current state.** OSS deduplicates within a product (or engagement). It offers the hooks Pro plugs into:
`FINDING_DEDUPE_BATCH_METHOD` (`dedupe_batch_of_findings`, `dojo/finding/deduplication.py`),
`FINDING_DEDUPE_METHOD` (`do_dedupe_finding_task_internal`), `FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD`, and
the `candidate_qs` / `ordering_key` arguments of the `_dedupe_batch_*` functions
(`build_candidate_scope_queryset`, `deduplication_ordering_key`). None is set.

**Build.**
1. Models in `dojo/pro/workflow/`: `DedupePool(name unique, original_placement "oldest"|"designated_then_oldest",
   designated_product FK null, created, updated)`; `DedupePoolMembership(pool FK, product FK dojo.Product
   CASCADE, kind "same_tool"|"cross_tool", from_parent bool, created_by)` unique `(product, kind)`.
2. `dojo/pro/workflow/dedupe.py`: `dedupe_batch(findings, *args, candidate_qs=None, ordering_key=None,
   **kwargs)`: when the test's product is in a Same Tool pool and the engagement does not deduplicate on
   engagement, set `candidate_qs = Finding.objects.filter(test__engagement__product_id__in=<members>,
   test__test_type=<test type>)` and, for designated placement, an `ordering_key` that puts the designated
   asset's candidates first then `deduplication_ordering_key`; then run the same algorithm dispatch as the tail
   of `dedupe_batch_of_findings` (calling `_dedupe_batch_hash_code` / `_unique_id` / `_uid_or_hash` /
   `_legacy`; never `dedupe_batch_of_findings` itself, which would recurse). `dedupe_single(new_finding)` →
   `dedupe_batch([new_finding])`. `fp_history_scope(engagement)` → pool-widened filter kwargs or `None`.
   **Owner decision:** set `FINDING_DEDUPE_BATCH_METHOD`, `FINDING_DEDUPE_METHOD` and
   `FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD` to these in the Pro settings block.
3. Pages `settings/dedupe-pools` (`pro_dedupe_pools`: header card with the nav copy; "New Pool" input +
   "Create Pool"; table NAME | SAME TOOL ASSETS | CROSS TOOL ASSETS | ORIGINAL PLACEMENT) and
   `settings/dedupe-pools/<id>` (`pro_dedupe_pool`: segmented **Same Tool | Cross Tool**; members table ASSET |
   ORGANIZATION | ADDED | FROM PARENT | remove; Add Assets select + Preview Impact + Add to Pool; Original
   Placement select + designated asset; "Apply to Existing Findings" card with Preview Re-run / Apply Now;
   Delete). Cross Tool renders disabled with the reason "Cross-tool matching is not configured on this
   instance." until Matching Configuration offers cross-tool fields. Previews are compute-only POSTs returning a
   signed acknowledgement (`django.core.signing`, payload pool id + kind + membership signature); Apply Now
   queues `tasks.rerun_pool_dedupe(pool_id, kind)` (batches per test, records a Diagnostic event with counts).
4. Permissions: `user_is_configuration_authorized("pro_workflow.view_dedupepool")` (add/change/delete).
   Nav: Finding Workflow › Dedupe Pools.

**Done when.** Two pooled assets deduplicate a re-found finding across assets on the next import; unpooled assets
behave exactly as OSS (run `unittests.test_deduplication_logic` and `unittests.test_import_reimport` with the
hooks set); designated placement points duplicates at the designated asset; Apply Now refuses without a fresh
acknowledgement and above 10,000; pages 403 without the permission; tests
`unittests/pro/test_workflow_dedupe_pools.py`: `test_unpooled_matches_oss`, `test_pool_widens_same_tool_scope`,
`test_engagement_dedupe_not_widened`, `test_designated_placement`, `test_one_pool_per_kind`,
`test_preview_is_compute_only`, `test_apply_requires_fresh_ack`, `test_apply_cap`,
`test_fp_history_widened_in_pool`, `test_members_hidden_from_unreadable_users`. Gates clean.

**Watch for.** The Pro methods call private OSS functions; the parity test is what catches an upstream rename.
Rules-engine "Assign to a Dedupe Pool" waits for asset nodes (`rules-engine.md`).

---

## Matching Configuration

**Pro reference (from Pro's documentation; page not captured).** Settings › Finding Workflow › **Matching
Configuration** (`/ui/settings/matching-configuration`, `fa-sliders`, "How each tool's findings are matched for
deduplication, per matching kind."). One row per tool with cells **Same Tool**, **Cross Tool** ("Disabled"
until enabled), **Reimport**, **Grouping**; each cell shows the algorithm in force, the number of hash fields,
and whether it differs from the shipped default. A **Rehash Progress** card under the header lists each tool and
kind being re-hashed with batches done and states Queued / Running / Completed (kept 1 hour) / Failed (kept 7
days). Editing: select a cell → choose algorithm and/or hash fields → **Review Impact** (findings in scope and
warnings: an algorithm change recomputes nothing and keeps links, and warns when findings have no identity, e.g.
no unique IDs under a unique-ID algorithm; a hash-field change makes the tool's hashes stale and says how many
findings will be recomputed) → confirm → **Save**. Save rules: a vulnerability-IDs field may be used alone; CWE
fields cannot be the only criteria. Same Tool algorithms: Hash Code, Unique ID From Tool, Unique ID From Tool or
Hash Code (plus Pro-only Content Fingerprint and global algorithms). Instance-wide per tool; no per-pool
overrides.

**Current state.** Algorithms and fields come from settings (`DEDUPLICATION_ALGORITHM_PER_PARSER`,
`HASHCODE_FIELDS_PER_SCANNER`, `HASHCODE_ALLOWED_FIELDS`) through `Test.deduplication_algorithm` and
`Test.hash_code_fields` (`dojo/test/models.py`). `Finding.compute_hash_code` calls
`get_custom_method("FINDING_COMPUTE_HASH_METHOD")` first (`dojo/finding/models.py:842`, commented "Allow Pro to
overwrite compute hash_code which gets dedupe settings from a database").

**Build.**
1. Model `MatchingOverride(test_type FK dojo.Test_Type unique, algorithm, hash_fields JSONField, updated_by,
   updated)` and `RehashRun(test_type, kind, status, batches_done, batches_total, error, created, finished)`.
2. `dojo/pro/workflow/matching.py`: `algorithm_for(test)` and `hash_fields_for(test)` (override else settings);
   `compute_hash_code(finding)` = the OSS field loop with `hash_fields_for` (copied, with a parity test against
   OSS for every scanner when no override exists). The batch dispatch in `dedupe.py` uses `algorithm_for`.
   **Owner decision:** set `FINDING_COMPUTE_HASH_METHOD` in the Pro settings block.
3. Page `settings/matching-configuration` (`pro_matching_configuration`, configuration permission): table TOOL
   | SAME TOOL (algorithm, "N fields", "Customized" tag) | CROSS TOOL / REIMPORT / GROUPING as unavailable cells
   ("—", tooltip "Not configurable on this instance; reimport follows the Same Tool settings file values") |
   Rehash Progress card. Edit drawer (`DDPro` drawer) with algorithm select, hash-field checkboxes from
   `HASHCODE_ALLOWED_FIELDS`, Review Impact (compute-only POST: counts and warnings) and Save (POST with the
   review's signed acknowledgement). Saving fields queues `tasks.rehash_tool(test_type_id)` (chunked
   `bulk_update(["hash_code"])`, progress rows, Diagnostic event).
4. Nav: Finding Workflow › Matching Configuration.

**Done when.** With no overrides every hash equals OSS (parity test over the scanner sample files); an override
changes new hashes and the rehash updates existing ones; CWE-only saves are refused; Review Impact writes
nothing; pages 403 without the permission; tests `unittests/pro/test_workflow_matching.py`:
`test_hash_parity_without_override`, `test_override_fields_used`, `test_cwe_only_refused`,
`test_review_is_compute_only`, `test_save_requires_ack`, `test_rehash_progress_states`,
`test_unique_id_warning_counts`. `unittests.test_deduplication_logic` passes with the hook set. Gates clean.

**Watch for.** Reimport matching reads `Test.deduplication_algorithm` directly (no hook), so the Reimport cell
stays read-only. Set-based fields (`vulnerability_ids_partial`, `cwes_subset`, …) are not hashes and are not
offered.

---

## Deliberately not planned

- **`DD_TEST_DATABASE_NAME` ignored / shared stale test DB / real broker and cache in tests.** Done:
  `run-pro-unittest.sh` unsets `DD_DATABASE_URL` and sets a private `DD_TEST_DATABASE_NAME`, an in-memory
  broker and an empty cache URL (lines 23–27, reasons in its header lines 1–8).
- **Real EPSS/KEV downloads from tests (default argument bound at definition).** Done: `sync_epss` /
  `sync_kev` take `fetch=None` (`dojo/pro/prioritization/enrichment.py:394`, `:407`).
- **Pro's formula is proprietary; numbers differ.** By design: structure copied, formula documented in
  `services.py` and stated on the engine page (`engine_view.html:139`).
- **Threat score, Metasploit/Nuclei/PoC chips, VulnCheck KEV, threat actors.** Not feasible: they come from
  Pro's proprietary feed; OSS has no source. Exploit maturity is planned from KEV and manual input only.
- **Correlation multiplier.** Not feasible: Pro's docs do not define it and the fork records no cross-tool
  correlation data; the segment stays disabled with its reason (`engine_form.html:64`).
- **Engine edit form "Recommended … / Use recommended" instead of Pro's silent pre-fill.** Kept on purpose:
  pre-filling would change stored thresholds on every save (`engine_form.html:80-84`,
  `prioritization-engine.js` `applyRecommendation`).
- **Import events without start time or duration; hooks.py `started_at`.** Done: `ImportEvent.started_at`
  (`dojo/pro/hooks.py:55`) filled from `importer.now` (line 83).
- **Beat entries for enrichment sync, nightly recalculation and diagnostics purge.** Done:
  `dojo/settings/settings.dist.py:1151-1163`.
- **Risk column on the Test page (`view_test.html`).** Done: `dojo/templates/dojo/view_test.html:9`, `:1003`,
  `:1164`.
- **Finding API `risk` filter.** Done: `dojo/finding/api/filters.py:167`.
- **Per-user table features (saved views, Columns, density).** Superseded by "Saved table views" in
  `dojo/pro/guide/remediation-explorer.md`.
- **Import-path read amplification (finding-save signal rescoring during imports) and the contextvar marker.**
  Done: `dojo/pro/hooks.py:26-38` (`mark_import_in_progress`, `import_in_progress`), set in
  `BaseImporter.import_lock_scope` (`dojo/importers/base_importer.py:903`), checked in `finding_saved`
  (`dojo/pro/prioritization/signals.py:57`).
- **`risk_band_filter()` DISTINCT.** Done: `distinct=False` (`dojo/pro/prioritization/filters.py:25`).
- **`_product_id_for_test` lru_cache going stale.** Done: uncached in both
  `dojo/pro/prioritization/signals.py:37` and `dojo/pro/remediation/signals.py:23`.
- **AI Governance Policies (`/ui/settings/ai-governance-policies`).** Not built. Pro evaluates policies against
  its AI Inventory (MCP servers, models, skills and AI packages discovered in onboarded repositories) and, on
  3.5.101, groups the page under the AGENT SHIELD section. The fork now has an AI Inventory, but for AI packages only
  (Attack Surface part 4, PROGRESS.md), so there is still no evaluator for six of Pro's seven component kinds and
  those verdicts would be fabricated. Restated rationale (PRO-FEATURE-MAP.md §3 item 12, owner answer Q2): a policy
  page may cover AI packages only, and lists the other component kinds as unavailable.
- **Dedupe Pools: Reset External Links, the asset-page "Dedupe Pool" panel, "Pool this asset and everything
  under it", Rules "Assign to a Dedupe Pool".** Later: they need asset hierarchy (`remediation-explorer.md`
  "Asset Hierarchy") and rules asset nodes (`rules-engine.md`); the pool page covers membership directly.
- **Matching Configuration: Cross Tool, Reimport, Grouping, Content Fingerprint, set-based hash fields, global
  algorithms.** Not feasible without changes to OSS matching beyond the existing hooks (reimport reads
  `Test.deduplication_algorithm` directly; set-based matching is not a hash); shown as unavailable cells.
