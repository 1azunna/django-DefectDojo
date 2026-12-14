# Connectors and import: connector framework, SonarQube, Wiz, Backstage, Google Cloud, GitHub, GitLab and Cloudflare connectors, downstream Jira parity, Universal Parser, Smart Upload

Pro's **Connect** area pulls data in (Upstream: a catalog of 145 tools, 135 finding connectors and 10 asset
connectors, each with scheduled Discover and Sync runs that produce Records mapped to assets), pushes data out
(Downstream: 18 ticketing, incident and messaging services, with Jira mappings, assignments, two-way sync, ticket
templates and errors) and imports files (Import: Add Findings, Smart Upload, Unassigned Findings, Universal
Importer, Universal Parser). This fork already has `dojo/pro/connectors/` (label `pro_connectors`): models
`UpstreamConnector`, `UpstreamRecord`, `UpstreamOperation`, `UpstreamOperationImport` (`models.py`); the catalog
`registry.PRO_CATALOG` plus the pullable tools in `registry.SUPPORTED` (native fetchers; the six OSS `dojo/tools/api_*` importers the first version pulled through were removed by upstream 3.6.0);
`services.py` (save/delete connector, `map_record`, `add_record`, `request_operation`, `execute_operation`,
`dispatch_due`), which syncs through `dojo.importers.services.import_scan`/`reimport_scan`; Celery tasks
`tasks.run_operation` and `tasks.dispatch_due_connectors` (beat entry `pro-connectors-dispatch-due` in
`dojo/settings/settings.dist.py`); the read-only downstream tiles in `downstream.py`; the global Add Findings
service in `imports.py`; views in `ui/views.py` (URL names `pro_connectors_upstream*`, `pro_connectors_downstream`,
`pro_add_findings`); templates in `dojo/templates/pro/connectors/`; JS in `dojo/static/dojo/js/pro/connectors.js`;
tests in `unittests/pro/test_connectors_*.py`.

**Owner's direction and order.** Build the scaffolding every connector plugs into, then SonarQube, Wiz,
Backstage, every Google Cloud connector, every GitHub connector, GitLab and Cloudflare. Every other catalog entry is
added later on the same scaffolding, as one registry entry plus one fetcher. The entries follow that order:
1. **Connector scaffolding (P1):** [native finding connectors](#connector-framework-native-finding-connectors) and
   [asset connectors](#connector-framework-asset-connectors) (engines, specs, fetchers, subtypes, record kinds and
   attributes), then the record services every connector shares:
   [partial-failure guard](#partial-failure-guard-for-api-pulls), [remap](#record-remap-move--start-fresh),
   [auto-mapping](#auto-mapping-and-asset-creation), [records table parity](#records-table-parity) and
   [egress policy](#connector-egress-policy).
2. **Target connectors (P1):** [SonarQube](#sonarqube-connector), [Wiz](#wiz-connector),
   [Backstage](#backstage-connector), [Google Cloud](#google-cloud-connectors) (SCC, Artifact Analysis, Google
   Cloud assets), [GitHub](#github-connectors) (Advanced Security, GitHub assets), [GitLab](#gitlab-connectors)
   (assets; plus the P2 fork-only [security reports](#gitlab-security-reports-fork-only), since Pro's catalog has
   no GitLab findings connector), [Cloudflare](#cloudflare-connector).
3. **[Later connectors](#later-connectors) (P3):** the rest of Pro's catalog, including
   [Discovery for Bugcrowd and Edgescan](#discovery-for-bugcrowd-and-edgescan).
4. **Import and downstream features (P2/P3):** Universal Parser, Ticket Routing, Two-Way Sync card, Jira push
   errors, Smart Upload and Unassigned Findings, Connector Field Mappings, ticket template Test Render, Messaging
   Alerts, Asynchronous Add Findings, External Tools page.

New import features live in a new app `dojo/pro/ingest/` (label `pro_ingest`) for Universal Parser, Smart Upload and
External Tools. Every import, connector syncs included, plugs into the importer facade through its
`importer_class`/`reimporter_class` parameters, so it keeps OSS deduplication, Test_Import history, notifications
and the `dojo/pro/hooks.py` post-import hook. Migration file names below (`0002_connector_framework`,
`0003_auto_mapping`, `0004_record_finalized`) assume index order (`pro_connectors` is at `0001_initial` today);
when building out of order, take the next free number and keep the suffix.

**Sources.** The Pro demo could not be opened for this revision (the browser pane refused to navigate), so the Pro
reference for the target connectors comes from the earlier demo capture (the catalog of 145 entries, the SonarQube
and Backstage forms, the `custom_attribute_keys` of `sonarqube`, `dependency-track` and `backstage`) and from
DefectDojo's public documentation (`https://docs.defectdojo.com/connectors/toolreference/<tool>/`,
`https://docs.defectdojo.com/connectors/upstream/about/`, the Pro changelog). Pro's `custom_attribute_keys` and
`tool_specific_fields` for Wiz, GitHub, GitLab, Google and Cloudflare were not captured: the field labels below are
the documentation's, the attribute keys and option names are this build's, in Pro's style. Vendor endpoints come
from the vendors' public API references; each fetcher is checked against a recorded response before it ships
(see the framework's Watch for).

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| [Connector framework: native finding connectors](#connector-framework-native-finding-connectors) | P1 | L | — | no |
| [Connector framework: asset connectors](#connector-framework-asset-connectors) | P1 | M | Connector framework: native finding connectors; Auto-mapping and asset creation | no |
| [Partial-failure guard for API pulls](#partial-failure-guard-for-api-pulls) | P1 | S | — | yes: approve two `Pro:` lines in `dojo/tools/api_sonarqube/importer.py`, or take the fork-only fallback |
| [Record remap: Move / Start Fresh](#record-remap-move--start-fresh) | P1 | M | Connector framework: native finding connectors | no |
| [Auto-mapping and asset creation](#auto-mapping-and-asset-creation) | P1 | M | Record remap | yes: which organization receives auto-created assets |
| [Records table parity](#records-table-parity) | P1 | S | Auto-mapping | no |
| [Connector egress policy](#connector-egress-policy) | P1 | M | — | yes: private-network allowlist setting, and how OSS client sessions are pinned |
| [SonarQube connector](#sonarqube-connector) | P1 | S | Partial-failure guard; Connector framework: native finding connectors | no |
| [Wiz connector](#wiz-connector) | P1 | L | Connector framework: native finding connectors | no |
| [Backstage connector](#backstage-connector) | P1 | L | Connector framework: asset connectors | yes: may the connector create organizations and groups (global permissions) |
| [Google Cloud connectors](#google-cloud-connectors) | P1 | L | Connector framework: native finding connectors; Connector framework: asset connectors | no |
| [GitHub connectors](#github-connectors) | P1 | L | Connector framework: native finding connectors; Connector framework: asset connectors | no |
| [GitLab connectors](#gitlab-connectors) | P1 | M | Connector framework: asset connectors | no |
| [GitLab security reports (fork-only)](#gitlab-security-reports-fork-only) | P2 | M | GitLab connectors; Connector framework: native finding connectors | yes: build a fork-only GitLab findings connector (Pro's catalog has none) |
| [Cloudflare connector](#cloudflare-connector) | P1 | M | Connector framework: native finding connectors | no |
| [Connector Location Inventory (P8 8.5)](#connector-location-inventory-p8-85) | P8 | M | Wiz connector; Cloud Resources (`remediation-explorer.md`) | no (Q18: no flag) |
| [Later connectors](#later-connectors) | P3 | L | Connector framework: native finding connectors; Connector framework: asset connectors | yes: which catalog entries come next, and in what order |
| [Discovery for Bugcrowd and Edgescan](#discovery-for-bugcrowd-and-edgescan) | P3 | S | — | no |
| [Universal Parser](#universal-parser) | P2 | L | Connector framework: native finding connectors (`ParserOverrideMixin`) | yes: whether the OSS import pages and `/api/v2/import-scan/` also accept Universal Parser scan types |
| [Ticket Routing: Jira connectors, mappings and assignments](#ticket-routing-jira-connectors-mappings-and-assignments) | P2 | L | — | answered 2026-12-02: a read-mostly overview over OSS `JIRA_Project`, no Pro Jira model, no writes (built) |
| [Two-Way Sync card](#two-way-sync-card) | P2 | S | Ticket Routing | answered 2026-12-02: OSS `jira_web_hook` stays the only receiver; the card shows its state (built) |
| [Jira push errors](#jira-push-errors) | P2 | M | Ticket Routing | yes: approve two `Pro:` lines in `dojo/jira/helper.py` |
| [Smart Upload and Unassigned Findings](#smart-upload-and-unassigned-findings) | P2 | L | Universal Parser | answered: retention of unrouted findings 30 days (2026-11-29); existing asset endpoints are not assignment rules (2026-12-02) |
| [Connector Field Mappings](#connector-field-mappings) | P3 | L | Universal Parser | yes: apply to connector syncs only, or to every import of the scan type |
| [Ticket template Test Render](#ticket-template-test-render) | P3 | M | Ticket Routing | no |
| [Amazon SNS messaging connector and `notify.sns` (P9 9.4)](#amazon-sns-messaging-connector-and-notifysns-p9-94) | P9 | M | Connector framework (downstream integrators); Triage Engine egress | no (Q14, Q18) |
| [Messaging Alerts](#messaging-alerts) | P3 | M | `dojo/pro/rules`; Slack and Teams destinations need "Slack and Microsoft Teams egress" (`rules-engine.md`, P1, no owner decision) | no |
| [Asynchronous Add Findings](#asynchronous-add-findings) | P3 | M | — | yes: where queued scan files are stored and for how long |
| [External Tools page](#external-tools-page) | P3 | S | — | answered 2026-11-29: DefectDojo-maintained tools only |

Shared vocabulary used below: **connector user** = `op.requested_by or connector.created_by` (scheduled runs act
as the creator, exactly as `services._run_sync` does today); **configuration permission** = the model permissions
in `dojo/pro/connectors/constants.py` (`VIEW_PERMISSION`, `ADD_PERMISSION`, `CHANGE_PERMISSION`,
`DELETE_PERMISSION`) checked with `user_is_configuration_authorized`; **engine** = how a spec pulls
(`Engine.OSS_API`, `Engine.FETCH`, `Engine.ASSETS`, defined by the framework); **fetcher** = the fork class that
talks to a vendor API for a FETCH or ASSETS spec; **subtype** = one data class of a finding connector (Pro's
sub-scan-type), imported into its own test; **complete-or-raise** = a fetcher returns the whole report for a
record and subtype, or raises: it never returns part of one.

## Connector framework: native finding connectors

**Pro reference.**
- **Catalog contract** (`GET /api/vue/connector_configs/all_configs/`, `available[]`): `{name, display_name,
  scan_type, connector_type: "findings"|"assets", custom_attribute_keys: [str], tool_specific_fields: {secret: "",
  ...tool keys}}`; 145 entries, 135 findings and 10 assets. Captured examples: `sonarqube` has `scan_type`
  `"SonarQube - Connectors Import"` and keys `["COMPONENT_KEY", "ORGANIZATION_KEY", "COMPONENT_NAME"]`;
  `dependency-track` has `["PROJECT_ID", "PROJECT_NAME"]`; `backstage` has 15 keys `ENTITY_UID` ... `ANNOTATIONS`.
- **Form** (`/ui/connections/upstream/new/:type`, every connector): Authentication Configuration (Secret*, help
  "The secret key or token used to authenticate a user with the tool."; some tools relabel it or add a credential
  field, e.g. Google's "Service Account Key" and Wiz's "Client ID"); Access Configuration (Location URL*, help "An
  accessible URL for the tool."; Label*; for a tool with one fixed API host the Location is prefilled); Import
  Configuration (the tool's fields, Minimum Severity); Discovery Configuration (Frequency, Time, Enable
  Auto-Mapping); Synchronization Configuration (Frequency, Time).
- **Runs**: Discover lists the vendor's containers (projects, repositories, zones, tenants) as Records; Sync imports
  every mapped record's findings into its asset. Each tool imports under its own Test_Type
  `<Tool> - Connectors Import`, with sub-scan-types `<Tool>:<Subtype> - Connectors Import` (the Import page lists
  `Snyk:SAST - Connectors Import`). A records-table row expands into "Scan Types for <Tool>: <name>" (Scan Type |
  Enabled | Minimum Severity, "Inherit (Connector Default)"; empty text "This connector has no per-scan-type
  configuration."; disabled toggle tooltip "The underlying test was deleted. Re-map this record to re-enable.").
- **Behaviour** (Pro documentation and changelog): a data class the vendor reports as disabled is skipped, not
  resolved (GitHub Advanced Security 403/404 count as "feature disabled", not token errors); deselecting a data
  class closes its existing findings on the next sync; a tool-reported finding status survives a sync; Discover and
  Sync say why a run was refused; a connector that authenticates but sees nothing shows a data-visibility warning.
- **OSS mirrors Pro connectors**: some OSS parsers carry Pro's connector scan type and parse what Pro's connector
  produces (`dojo/tools/googlescc/parser.py`: `"Google Cloud SCC - Connectors Import"`, "Mirrors
  pkg/tools/googlescc/connector/converter.go field for field"), with their dedupe entries copied from Pro's settings
  into `HASHCODE_FIELDS_PER_SCANNER` (`dojo/settings/settings.dist.py`, block starting "Copied verbatim from the
  Socket and Lacework blocks"), so a file import and a connector sync deduplicate against each other.

**Current state.**
- `registry.ConnectorSpec` (`dojo/pro/connectors/registry.py`) describes OSS API-pull tools only: `available` is
  `scan_type is not None`, `SUPPORTED` holds the six specs backed by `dojo/tools/api_*`, and every other
  `PRO_CATALOG` entry renders as not available. `DiscoveredRecord` has `vendor_id`, `vendor_name`, `vendor_key_2`.
- `services._import_record` imports with `scan_file=None` through the record's `Product_API_Scan_Configuration`;
  `map_record` always creates one; `syncable_records` requires it; `UpstreamRecord.effective_state` reads STALE
  without it. A record has one test (`UpstreamRecord.test`).
- Tool options live in `Tool_Configuration.extras` (CharField 255; `UpstreamConnectorForm.clean` refuses longer).
  The form's secret is a `PasswordInput` with `max_length=900`; `UpstreamConnectorForm._import_field` renders the
  kinds `text`, `date` and `multichoice`. The secret is encrypted on `UpstreamConnector.secret` (TextField) and
  decrypted only inside the task (`services._runtime_tool_configuration`).
- `services._run_discovery` upserts records and flags vanished GOOD records MISSING; `_record_diagnostic` writes one
  `record_event(source=Source.CONNECTOR, ...)` per operation; `dispatch_due` schedules both runs; an operation older
  than `STALLED_AFTER` (2 hours, `constants.py`) reads "Sync Stalled".
- The importer facade passes `importer_class`/`reimporter_class` and `**extra` to the importer constructor
  (`dojo/importers/services.py`, `import_scan`, `reimport_scan`); `BaseImporter.get_parser()`
  (`dojo/importers/base_importer.py:357`) is the single parser lookup; `BaseImporter.get_or_create_test_type`
  creates the Test_Type by name, so a scan type needs no factory registration to import.

**Build.**
1. `constants.py`:
   - `class Engine(models.TextChoices)`: `OSS_API = "oss_api"` (an OSS `dojo/tools/api_*` importer through
     `Product_API_Scan_Configuration`, as today), `FETCH = "fetch"` (a fetcher returns one report per record and
     subtype, imported with a parser), `ASSETS = "assets"` (a fetcher returns asset data; see
     [asset connectors](#connector-framework-asset-connectors)).
   - `class RecordKind(models.TextChoices)`: `PROJECT = "project", _("Project")` (a vendor container whose findings
     go to one asset: a SonarQube project, Wiz project, repository, GCP project, Cloudflare zone),
     `TENANT = "tenant", _("Tenant")` (the account-wide record: Wiz tenant, Cloudflare account, SCC findings outside
     any project), `ASSET = "asset", _("Asset")` (a record of an asset connector).
   - `MAX_REPORT_BYTES = 50 * 1024 * 1024`, `MAX_FINDINGS_PER_REPORT = 250_000`,
     `OPERATION_BUDGET = timedelta(minutes=100)` (below `STALLED_AFTER`), `ATTRIBUTE_VALUE_MAX = 1000`,
     `ATTRIBUTES_MAX_BYTES = 16384`.
2. `registry.py`:
   - `FieldSpec`: new `kind` values `textarea`, `int` (with `min_value`, `max_value`), `bool`, `choice`, `json`; new
     attributes `default`, `immutable` (disabled on the Edit page), `disabled_reason` (rendered disabled with that
     reason, for a Pro option this build cannot honour), `disabled_choices: dict[str, str]` (choice value → reason:
     the choice is listed but cannot be picked, e.g. Google SCC's Asset Grouping) and `validate` (dotted path of a
     `callable(value) -> None` that raises `ValidationError`, run in the form's `clean_<name>`).
   - `SecretSpec(label=_("Secret"), help_text="", widget="password", max_length=900, validate=None)`: `widget` is
     `"password"` or `"textarea"`; `validate` is the dotted path of a `callable(str) -> None` that raises
     `ValidationError`. A spec that sets no `secret` gets `SecretSpec(help_text=spec.secret_help)`: the existing
     `secret_help` field stays the shorthand, and "secret help" in the vendor entries means it.
   - `SubtypeSpec(key, label, scan_type, parser=None, option=None, option_value=None, attribute=None,
     attribute_value=None, empty_report=b"[]", file_name="report.json")`: `parser` is the dotted path of a parser
     class run through `ConnectorImporter` (None: the OSS factory parser of `scan_type`); `option`/`option_value`
     name the import field that turns the subtype on for the whole connector (`import_types` contains `"issues"`;
     `option_value=None` means "the option is not empty", e.g. GitHub's Issue Labels; no option: always on), read
     by `subtype_on(subtype, options) -> bool`; `attribute`/`attribute_value` limit the subtype to records whose
     `attributes[attribute]` equals that value (`map_record` creates no row for other records; GitLab security
     reports); `empty_report` is what that parser reads as "no findings" (used to close a deselected subtype).
   - `ConnectorSpec` gains `engine` (default `Engine.OSS_API`), `fetcher` (dotted path of a `Fetcher` subclass,
     resolved with `django.utils.module_loading.import_string` inside the task so the registry stays import-light),
     `subtypes: tuple[SubtypeSpec, ...]`, `custom_attribute_keys: tuple[str, ...]`, `secret: SecretSpec | None`,
     `location_hosts: tuple[str, ...]` (allowed host names, or `.suffix` entries; empty means any public host),
     `normalize_location: Callable[[str], str] | None`, `missing_grace: timedelta = timedelta(0)`,
     `immutable_fields: tuple[str, ...]` (base form fields locked on Edit, e.g. Pro's Wiz `"minimum_severity"`),
     `build_options`/`parse_options` (callables, OSS_API specs only: options the OSS client does not read, stored in
     `UpstreamConnector.options` next to `build_extras`/`parse_extras`, e.g. SonarQube's hotspot choice),
     `validate_form` (dotted path of a `callable(cleaned: dict, user) -> None` raising `ValidationError`, run at the end of
     the form's `clean` for a rule that spans fields, e.g. SonarCloud needs an organization),
     `dynamic_attribute_keys` (dotted path of a `callable(options: dict) -> tuple[str, ...]`: attribute names the
     connector's own options add, e.g. Backstage's Annotation Mappings), `tenant_covers_projects: bool = False`
     (True when the TENANT record also imports every PROJECT record's findings, as Wiz's does), and the property
     `effective_subtypes` (`subtypes`, or one `SubtypeSpec("default", display_name, scan_type)` for an OSS_API
     spec). `available` is true for an OSS_API spec with a `scan_type` and for any spec with a `fetcher`;
     `supports_discovery` is true for every FETCH and ASSETS spec.
   - `DiscoveredRecord` gains `kind: str = RecordKind.PROJECT` and `attributes: dict = field(default_factory=dict)`
     (asset fields arrive with the asset framework).
   - `ConnectorSpec.options_for(cleaned) -> dict` and `initial_from_options(options) -> dict` for FETCH and ASSETS
     specs (JSON values of `import_fields`); OSS_API specs keep `build_extras`/`parse_extras`.
3. Models, migration `0002_connector_framework` (`dojo/pro/connectors/migrations/`):
   - `UpstreamConnector.options = JSONField(default=dict, blank=True)`: the tool options of FETCH and ASSETS specs
     (never a secret).
   - `UpstreamRecord`: `kind` (CharField 16, `RecordKind`, default `PROJECT`), `attributes` (JSONField, default
     dict), `last_synced_at` (DateTime, null).
   - New `UpstreamRecordTest`: `record` (FK CASCADE, `related_name="tests"`), `subtype` (CharField 64), `test` (FK
     `dojo.Test`, SET_NULL, `related_name="+"`), `enabled` (default True), `minimum_severity` (CharField 16, blank
     means inherit the connector's), `imported_at` (DateTime, null); `UniqueConstraint(record, subtype)`. In the same
     migration, a `RunPython` step creates one `subtype="default"` row per record whose `test` is set (copy
     `test_id`, `imported_at = mapped_at`), then `RemoveField` drops `UpstreamRecord.test`. Add the property
     `UpstreamRecord.primary_test` (the test of the row for the spec's first subtype) and move every reader of
     `record.test` to it or to `record.tests` (`grep -rn "\.test\b\|test_id\|\"test\"\|test__" dojo/pro/connectors
     dojo/templates/pro/connectors unittests/pro/test_connectors_*.py`; this includes
     `queries.connector_records`, whose `select_related(..., "test__test_type")` becomes
     `prefetch_related("tests__test__test_type")`).
   - `UpstreamOperation`: `warnings` (JSONField list) and `summary` (JSONField dict: `visible`, `deferred`,
     `skipped`, per-subtype counts). `UpstreamOperationImport`: `subtype` (CharField 64, blank), `skipped_reason`
     (CharField 200, blank).
4. New `dojo/pro/connectors/fetchers/__init__.py` (empty) and `fetchers/base.py`, the fetcher contract:
   ```python
   @dataclass(frozen=True)
   class FetchContext:
       connector_id: int
       label: str
       location: str           # normalised Location URL
       secret: str             # decrypted, in memory only
       options: dict           # UpstreamConnector.options
       minimum_severity: str
       session: requests.Session  # egress-checked; see step 7
       deadline: float         # time.monotonic() value at which the operation budget ends

   @dataclass(frozen=True)
   class RecordView:           # what a fetcher sees of a record; never an ORM object
       vendor_id: str
       vendor_key_2: str
       vendor_name: str
       kind: str
       attributes: dict

   @dataclass(frozen=True)
   class CheckResult:
       visible: int            # containers the credentials can see
       warnings: tuple[str, ...] = ()

   @dataclass(frozen=True)
   class Report:
       content: bytes          # the parser's input
       file_name: str
       count: int | None = None

   class FetchError(Exception):          # message safe to show to admins, never containing the secret
       def __init__(self, message, *, status: int | None = None, payload: dict | None = None): ...
       # status: the HTTP status; payload: the parsed JSON error body, kept in memory so a fetcher can classify
       # a 403/404 (stored nowhere, shown nowhere)
   class AuthError(FetchError): ...      # credentials refused: the operation fails
   class RateLimited(FetchError): ...    # quota exhausted: this record fails, the run stops, the rest is deferred
   class FeatureDisabled(FetchError): ...  # the vendor reports this data class off: subtype skipped, nothing closed
   class RecordGone(FetchError): ...     # the record's container no longer exists: record MISSING, nothing closed

   class Fetcher:
       def __init__(self, ctx: FetchContext): ...
       def check(self) -> CheckResult: ...                    # authenticate and count what is visible
       def discover(self) -> Iterable[DiscoveredRecord]: ...
       def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report: ...  # FETCH engines only
   ```
   Helpers in the same module, used by every fetcher: `get_json(ctx, url, *, params=None, headers=None,
   method="GET", json=None)` (timeout `settings.REQUESTS_TIMEOUT`; always `allow_redirects=False`: it follows at
   most 5 redirects itself, only to the same scheme and host, and raises `FetchError` on any other, so a custom
   auth header such as `PRIVATE-TOKEN` or `X-Api-Key` never leaves the host; 401 raises `AuthError`; 429, or a 403
   or 429 with `X-RateLimit-Remaining: 0` or `RateLimit-Remaining: 0`, raises `RateLimited` with the
   `Retry-After` value in the message; any other status of 400 or more raises `FetchError(status=..., payload=...)`
   with the status and the first 200 characters of the body passed through
   `dojo.pro.diagnostics.services.redact_text`). Every helper below calls `get_json`: `paginate_link(ctx, url,
   params, *, max_pages)` (RFC 8288 `Link: <...>; rel="next"`); `paginate_token(ctx, url, params, *, items_field,
   max_pages)` (Google `pageToken`/`nextPageToken`); `paginate_page(ctx, url, params, *, items_path, max_pages)`
   (Cloudflare `page`/`per_page`: stops at `result_info.total_pages` when the response has it, otherwise once the
   items seen reach the total count the endpoint reports or a page comes back short);
   `graphql_pages(ctx, url, query, variables, *, connection_path, headers, max_pages)`
   (Relay `pageInfo { hasNextPage endCursor }`; a response with `errors` raises
   `FetchError(payload={"errors": [...]})`, so a fetcher can turn a `FORBIDDEN` error into `FeatureDisabled`);
   `ReportBuffer`
   (collects JSON items or CSV rows in a `tempfile.SpooledTemporaryFile(max_size=5 * 1024 * 1024)` and raises
   `FetchError(_("The report for %(record)s is larger than 50 MB. Narrow it with Minimum Severity or the
   connector's import options."))` past `MAX_REPORT_BYTES` or `MAX_FINDINGS_PER_REPORT`). Every helper checks
   `ctx.deadline` between pages and raises `FetchError(_("The run used its time budget before this record
   finished."))`; reaching `max_pages` with more pages left raises too (complete-or-raise).
5. New `dojo/pro/connectors/importers.py`: `ParserOverrideMixin` (pops a `parser` keyword in `__init__` and returns
   it from `get_parser()`, falling back to `super().get_parser()`), `ConnectorImporter(ParserOverrideMixin,
   DefaultImporter)`, `ConnectorReImporter(ParserOverrideMixin, DefaultReImporter)`, and
   `EnrichingParser(base, enrich)` (delegates `get_findings`, then calls `enrich(finding)` on each; for tags or
   fields the OSS parser does not set). The parser reaches the importer through the facade's `**extra`. Universal
   Parser and Smart Upload reuse `ParserOverrideMixin` from here.
6. Scan types. New package `dojo/pro/connectors/parsers/` (empty `__init__.py`) holds fork parsers. Choose a
   subtype's scan type in this order:
   - an OSS parser that reads what the vendor API returns, or that mirrors Pro's connector: use its scan type, and
     the fetcher writes exactly that parser's input format;
   - otherwise a fork parser in `dojo/pro/connectors/parsers/`, named with Pro's scan type
     (`<Tool>[:<Subtype>] - Connectors Import`), never registered in `dojo.tools.factory.PARSERS` (it runs through
     `ConnectorImporter`), with its dedupe entry in `dojo/settings/settings.dist.py` as two `Pro:` lines of literal
     dicts (settings never import app code): `HASHCODE_FIELDS_PER_SCANNER.update({...})` immediately before
     `if len(env("DD_HASHCODE_FIELDS_PER_SCANNER")) > 0:` and `DEDUPLICATION_ALGORITHM_PER_PARSER.update({...})`
     immediately before `if len(env("DD_DEDUPLICATION_ALGORITHM_PER_PARSER")) > 0:`, so both environment overrides
     still apply to the fork's entries. The first connector that needs one adds both lines. When upstream
     later ships a parser with the same scan type, delete the fork parser and its block entries; the Test_Type and
     its findings carry on.
7. `services.py` (dispatch on `spec.engine`; the OSS_API paths stay as they are):
   - `fetch_context(connector, spec) -> FetchContext` (task only): decrypted secret (`prepare_for_view`), options,
     `session = dojo.utils_ssrf.make_ssrf_safe_session()` until [Connector egress policy](#connector-egress-policy)
     replaces it with `egress.session(policy)`, `deadline = time.monotonic() + OPERATION_BUDGET.total_seconds()`.
   - `save_connector`: Tool_Type name `spec.tool_type_name or f"{spec.display_name} Connector"`; FETCH and ASSETS
     specs store `connector.options = spec.options_for(data)` and leave `tool.extras = None`; an OSS_API spec with
     `build_options` stores its result in `connector.options` next to `tool.extras`; `immutable` fields and
     `immutable_fields` keep their stored value on edit.
   - `map_record`: a FETCH spec creates no API Scan Configuration; it creates the record's `UpstreamRecordTest` rows
     (one per subtype whose `attribute` rule matches the record, `enabled=True`) and clears `imported_at` on rows
     whose test was deleted.
   - `syncable_records`: OSS_API as today; FETCH: GOOD records with a product.
   - `UpstreamRecord.effective_state`: for a FETCH spec, STALE when GOOD and `product_id` is null (one
     `get_spec(self.connector.connector_key)` lookup; records read through `connector.records` already carry
     `record.connector` without a query).
   - `clean_attributes(spec, attributes, options) -> dict`: keeps only `spec.custom_attribute_keys`, the names
     `spec.dynamic_attribute_keys(options)` returns when set, and keys starting with `_` (written only by the
     framework, see the asset framework); truncates strings to `ATTRIBUTE_VALUE_MAX`, and returns `{}` with an
     operation warning when the JSON exceeds `ATTRIBUTES_MAX_BYTES`.
   - One fetcher instance per operation (`import_string(spec.fetcher)(fetch_context(...))`), so a fetcher may list
     once and serve every record its slice (SCC, Cloudflare).
   - `_run_discovery` (every engine) stores `kind` and `clean_attributes(...)` of each discovered record; FETCH and
     ASSETS call `fetcher.check()` first (store `visible` and its warnings on the operation), then `discover()`; a
     vanished GOOD record becomes MISSING only once `last_seen < now - spec.missing_grace`. OSS_API discovery
     functions keep their signature and may now return attributes.
   - `_run_sync` for FETCH: records ordered by `last_synced_at` (nulls first); per record, as the connector user and
     only with `Import_Scan_Result` on the asset (as today), per `UpstreamRecordTest` row (a row is **enabled** when
     `row.enabled` and `subtype_on(subtype, connector.options)`):
     - **enabled**: `report = fetcher.fetch(view, subtype)`, then `import_scan` (first time) or
       `reimport_scan(test=row.test, close_old_findings=True, ...)` with
       `scan_file=ContentFile(report.content, name=report.file_name)`, `scan_type=subtype.scan_type`,
       `minimum_severity=row.minimum_severity or connector.minimum_severity`, and, when `subtype.parser` is set,
       `importer_class=ConnectorImporter`/`reimporter_class=ConnectorReImporter` with
       `parser=import_string(subtype.parser)(options=connector.options)` (fork parsers take the connector's options;
       the OSS_API `_import_record` honours `subtype.parser` the same way); test title `record.display_name[:255]`
       for a single-subtype spec, `f"{record.display_name} ({subtype.label})"[:255]` otherwise; then set `row.test`
       and `row.imported_at`.
     - **disabled, with a test**: reimport `subtype.empty_report`, so OSS closes that test's findings through its
       own close-old path; disabled without a test: nothing.
     - **imported once, test deleted**: skipped with "The underlying test was deleted. Re-map this record to
       re-enable."
     - `FeatureDisabled`: skipped with its message; `RecordGone`: record MISSING; `RateLimited`: this record fails
       and the run stops, the records not reached are deferred; any other error fails that subtype only.
     - When `OPERATION_BUDGET` is spent, the records not reached go to `op.summary["deferred"]` with the warning
       "%(count)s record(s) deferred to the next run.".
     - One `UpstreamOperationImport` per record and subtype (with `subtype` and `skipped_reason`); then set
       `record.last_synced_at`.
     - `row.minimum_severity` may only raise the connector's minimum (the Records table's select offers the levels
       at or above it, Pro's "Inherit (Minimum: <X>)"), so a fetcher that filters at `ctx.minimum_severity` on the
       vendor side (Wiz, Google Cloud SCC) never drops a finding the import would keep.
   - `_record_diagnostic`: the summary adds "; %(n)s skipped" and "; %(n)s deferred" when non-zero; `detail` gains
     `visible`, `subtypes`, `skipped`, `deferred` and `warnings[:20]`. Pro-style refusal reasons stay the
     `ConnectorError` messages `request_operation` already raises.
8. `ui/forms.py`:
   - `UpstreamConnectorForm`: the secret field from `spec.secret` (label, help, widget, `max_length`, `validate`);
     the new field kinds; each field's `validate` in `clean_<name>` and `spec.validate_form` at the end of `clean`;
     `immutable` fields and `immutable_fields` disabled on Edit; fields with `disabled_reason` rendered disabled and
     `disabled_choices` options listed but refused on submit; `clean_location` applies `spec.normalize_location` and
     refuses hosts outside `spec.location_hosts` with "This connector only sends its credentials to %(hosts)s."; the
     255-character extras check applies to OSS_API specs only, and FETCH/ASSETS options must serialise to at most
     16 KB of JSON.
   - `RecordForm`: when `spec.tenant_covers_projects` and the user maps a TENANT record while a PROJECT record of
     the same connector is mapped, or the reverse, add the non-blocking warning "The tenant record also imports the
     findings of every project; mapping both imports them twice."
   - FETCH and ASSETS records come from Discover only (fetchers read `attributes`, which only discovery writes):
     `upstream_record_add` returns 404 for those specs, and `upstream_records.html` offers neither the Add Record
     form nor its empty-state sentence for them; `spec.record_key` only labels the record column there.
9. Templates: `upstream_form.html` renders the textarea, int, bool, choice and json kinds, disabled-with-reason
   fields and choices (`dd-unavailable` tooltip); the Edit Record dialog in `upstream_records.html` lists the
   record's attributes read-only under "<Tool> Data" (the keys `clean_attributes` keeps, without the `_`-prefixed
   ones, rendered with `textContent`).
10. Rewrite the `registry.py` module docstring to describe the three engines, the fetcher contract and the
    scan-type rule.

**Done when.**
- `unittests/pro/test_connectors_framework.py` passes with a fake FETCH spec and fake fetcher patched into
  `registry.SUPPORTED` (two subtypes: one on the OSS `Cloudflare Insights` parser fed from
  `unittests/scans/cloudflare_insights/many_findings.json`, one on a test-only fork parser):
  `test_discovery_stores_kind_and_attributes`, `test_unknown_attribute_keys_are_dropped`,
  `test_sync_imports_each_subtype_into_its_own_test`, `test_second_sync_reimports_without_duplicates`,
  `test_deselected_subtype_closes_its_findings`, `test_feature_disabled_skips_and_closes_nothing`,
  `test_failure_mid_pagination_fails_record_and_closes_nothing`, `test_oversized_report_fails_record`,
  `test_budget_defers_remaining_records`, `test_missing_grace_delays_missing`,
  `test_deleted_test_skips_until_remap`, `test_fork_parser_runs_through_connector_importer`,
  `test_options_round_trip_and_secret_never_rendered`, `test_secret_validator_rejects_bad_value`,
  `test_location_outside_allowed_hosts_is_refused`, `test_record_test_setter_writes_the_default_row`,
  `test_subtype_option_and_attribute_rules` (`option_value=None` follows a non-empty option; `attribute` limits
  the rows `map_record` creates), `test_field_and_form_validators_run`, `test_tenant_and_project_mapping_warns`
  (only for a spec with `tenant_covers_projects`), `test_cross_host_redirect_is_refused` (a custom auth header
  never reaches the redirect target), `test_add_record_by_key_is_refused_for_fetch_specs` (POST
  `pro_connectors_upstream_record_add` returns 404), and `test_views_never_call_a_fetcher` (fetchers run only in
  `tasks.run_operation`).
- GET `pro_connectors_upstream_new` with the fake spec's key returns 200 for a staff user and 403 for a user
  without `ADD_PERMISSION`, and renders every new field kind.
- `unittests/pro/test_connectors_upstream.py`, `unittests/pro/test_connectors_review.py` and
  `unittests.test_import_reimport` still pass; the six OSS_API connectors sync exactly as before.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Every sync is a full pull: reimport closes what a report omits, so a fetcher never fetches incrementally and is
  complete-or-raise. Pro streams page by page and keeps incremental cursors; this build trades that for
  `MAX_REPORT_BYTES` and `MAX_FINDINGS_PER_REPORT`, and says so in the error.
- 403 and 404 mean different things per vendor: classify them in the fetcher (a 403 with a quota header at zero is
  `RateLimited`, never `FeatureDisabled`).
- Credentials go only to the connector's location and the vendor's own fixed hosts named in its entry (token
  endpoints, Google's Resource Manager). `requests` drops
  `Authorization` on a cross-host redirect but keeps custom headers (`PRIVATE-TOKEN`, `X-Api-Key`), which is why
  `get_json` never lets `requests` follow a redirect; a fetcher never calls `ctx.session` directly.
- Access tokens (Wiz, Google) live in memory for one task; nothing derived from the secret is stored or logged.
- Before a fetcher's spec is registered, record a sanitized response for each endpoint it calls under
  `unittests/scans/pro/<tool>/` and test against it; the endpoint lists in this section come from public API
  references and may need adjusting to what the vendor actually returns.

## Connector framework: asset connectors

**Pro reference.** Ten catalog entries are asset connectors (`azure`, `azuredevops`, `backstage`, `bitbucket`,
`github`, `gitlab`, `google-cloud`, `jsmassets`, `runzero`, `servicenowcmdb`), shown with the `fa-boxes-stacked`
badge (tooltip "Asset Connector") and filtered under "Asset". They import inventory, not findings: Discover lists
the vendor's items as NEW records; a mapped record (by hand or by Auto-Mapping) becomes an asset, grouped under an
organization derived from the tool (a GitLab namespace, a GitHub organization, a Google Cloud folder, a Backstage
system). A record whose item was deleted upstream is flagged MISSING on the next Sync; "DefectDojo never silently
deletes an Asset". Asset connectors never enter STALE. Pro also sets an asset's type from the vendor data
(changelog 3.4.200).

**Current state.** None: `ConnectorType.ASSETS` exists (`constants.py`) and `registry.PRO_CATALOG` lists the ten
entries as not available. Asset creation by name arrives with [Record remap](#record-remap-move--start-fresh)
(`services.create_asset`), and name matching with [Auto-mapping](#auto-mapping-and-asset-creation). Authorization
in this OSS base is legacy membership (`dojo/authorization/roles_permissions.py`, `Action` docstring): there are no
roles, and `Dojo_Group` (`dojo/authorization/models.py`) is an unmanaged shell; `Product.authorized_users` is the
membership list.

**Build.**
1. `registry.py`: `DiscoveredRecord` gains the asset fields `asset_name: str = ""` (default `vendor_name`),
   `fallback_asset_name: str = ""` (a name that stays unique across the vendor, such as a repository's
   `owner/name`; used when `asset_name` belongs to another record, see step 3), `description: str = ""`,
   `organization_name: str = ""`, `tags: tuple[str, ...] = ()`, `lifecycle: str = ""` (one of `"construction"`,
   `"production"`, `"retirement"`, or empty), `member_emails: tuple[str, ...] = ()`.
   `ConnectorSpec` gains `default_organization: str = ""` (e.g. "GitHub Connector", "Backstage / Uncategorized"),
   `refresh_assets: bool = True` (False: a mapped asset's metadata is never updated, as Pro's Google Cloud
   connector), `prune_vanished_new: bool = False` (True: `_run_discovery` deletes a NEW record that was never
   mapped, `mapped_at` null, once discovery no longer returns it, as Pro's GitLab records list does) and
   `asset_sync_help` (the Sync button tooltip, default "Update the mapped assets from %(tool)s.").
   ASSETS specs have no subtypes and no Minimum Severity (the form hides it).
2. `services.py`:
   - `map_record` for ASSETS: no API Scan Configuration and no record tests; record GOOD with the chosen product.
   - `syncable_records` for ASSETS: GOOD records with a product; `effective_state` reads NEW (not STALE) for an
     asset record whose asset was deleted, and the record maps again on the next Discover when Auto-Mapping is on.
   - `organization_for(...)` ([Auto-mapping](#auto-mapping-and-asset-creation)) gains `spec.default_organization`
     as the name to use when the discovered record carries none, before the connector's `auto_map_organization`.
   - `apply_asset_record(record, discovered, *, user, op)` (Celery, as the connector user, requires
     `Permissions.Product_Edit` on the asset): when `spec.refresh_assets`, rename the asset to `asset_name` unless
     another asset has that name (then to `fallback_asset_name` when set and free, else keep the old name with a
     warning), set the description, add tags (lower-cased, prefixed by the spec, e.g. `backstage:` or `github:`,
     truncated to fit the tag field), set the lifecycle through the `Product_Lifecycle` row whose `value` is
     `construction`, `production` or `retirement` (`dojo/product_attributes/models.py`: `value` is the immutable
     machine string, `name` the admin-editable label; no such row: skip with a warning) only when the asset's
     lifecycle is empty or equals the value this connector last wrote (kept in `record.attributes["_lifecycle"]`;
     `clean_attributes` keeps keys starting with `_`, which only the framework writes),
     and add users whose email matches `member_emails` to `Product.authorized_users` (users are never created).
     Counts go to `op.summary` (`assets_created`, `assets_updated`, `renames_skipped`, `members_added`).
   - `_run_sync` for ASSETS = `_run_asset_sync(op, connector, spec)`: one `discover()` pass, then
     `apply_asset_record` for each GOOD record found, MISSING for GOOD records not found, GOOD again for MISSING
     records found again; assets are never deleted and no finding is created.
   - `_run_discovery` with `spec.prune_vanished_new`: after the bulk writes, delete the records that are NEW,
     never mapped and not returned by this discovery (they own no test, configuration or asset).
3. Auto-mapping for ASSETS specs matches and creates by `discovered.asset_name`, in the organization
   `organization_for(...)` returns (the connector's `auto_map_organization` is the last fallback, not the rule),
   with `create_asset(...)` from [Record remap](#record-remap-move--start-fresh). An asset already mapped by another
   record of the same connector is not a match: the record then uses `discovered.fallback_asset_name` (match or
   create) when it has one, and otherwise stays NEW with the warning "%(record)s: the asset %(name)s is already
   mapped to another record".
4. Upstream page: asset tiles keep "%(count)s of %(total)s Records Mapped"; the Sync button tooltip is
   `spec.asset_sync_help`; the records table shows "Asset" for the DefectDojo column as for finding connectors.

**Done when.**
- `unittests/pro/test_connectors_assets.py` passes with a fake ASSETS spec and fetcher:
  `test_mapping_creates_no_api_configuration_or_tests`, `test_sync_updates_name_description_tags_and_lifecycle`,
  `test_rename_collision_keeps_name_with_warning`, `test_manual_lifecycle_is_not_overwritten`,
  `test_member_emails_add_existing_users_only`, `test_vanished_item_becomes_missing_and_returns`,
  `test_deleted_asset_reads_new_not_stale`, `test_organization_not_created_without_global_permission`,
  `test_refresh_assets_false_never_updates_metadata`, `test_same_name_uses_fallback_asset_name` (and stays NEW
  with the warning when there is none), `test_prune_vanished_new_deletes_only_unmapped_new_records`,
  `test_lifecycle_is_found_by_value_not_label` (a renamed `Product_Lifecycle` row is still used), and
  `test_asset_sync_creates_no_findings`.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Product names are unique across the instance: two vendor items with the same name collide. Use the vendor's
  unique path as `fallback_asset_name` (step 3); without one, keep the second record unmapped with a warning rather
  than inventing a suffix.
- Tags are lower-cased by `TagField(force_lowercase=True)` and limited in length: normalise and truncate before
  saving.
- Pro's asset types and asset hierarchy (parent assets) have no OSS model; see "Deliberately not planned".
- Organizations created from `spec.default_organization` ("GitHub Connector", "Backstage / Uncategorized",
  "Google Cloud") are what Pro calls the organization a connector created by default. `remediation-explorer.md`
  lists Pro's "Unplaced" reason as not feasible because connectors never created one; once this framework ships,
  that reason can be computed from these names.

## Partial-failure guard for API pulls

**Retired with the upstream 3.6.0 merge (2026-12-08).** Upstream removed the OSS API importers (`dojo/tools/api_*`), `Tool_Configuration` and `Product_API_Scan_Configuration` this was built on; the fork does not re-add them. The Black Duck, Bugcrowd, Cobalt.io, Edgescan and SonarQube connectors are catalog entries again (not available in this edition) and Vulners, offered only for its OSS importer, is gone. Owner decision 2026-12-08: all five come back as native fetchers (`Engine.FETCH`), which need no guard (they complete or raise before the import); all five are built (see [SonarQube connector](#sonarqube-connector), [Black Duck connector](#black-duck-connector), [Bugcrowd connector](#bugcrowd-connector), [Cobalt.io connector](#cobaltio-connector) and [Edgescan connector](#edgescan-connector), "Built as (native, after upstream 3.6.0)"). The guard's hook (`strict_api_pull`) and the three `Pro:` lines in `dojo/tools/api_sonarqube/importer.py` went with them.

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
mitigated and the operation reads Success. The same applies when the [SonarQube connector](#sonarqube-connector)'s
`SonarQubeConnectorParser` calls `import_issues` and `import_hotspots` directly. Native fetchers (FETCH and ASSETS
engines) need no guard: the framework makes them complete-or-raise.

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
4. First-import cleanup: when the failing record had no test yet (`UpstreamRecord.test`, or its
   `UpstreamRecordTest` row once the framework is built), delete the empty test the importer created before parsing
   (filter the connector engagement for a test titled as the framework titles it, created after the operation's
   `start_time`, with no findings) inside the same `except` path, so a retry starts clean.
   The same cleanup applies to a FETCH subtype whose first import fails after the test was created.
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
and asset holds the record's tests: one test today (`UpstreamRecord.test`), one per subtype once the
[connector framework](#connector-framework-native-finding-connectors) replaces that field with `record.tests`
(`UpstreamRecordTest`). Only OSS_API records own a `Product_API_Scan_Configuration`; ASSETS records own no test.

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
     Unmapped or same-asset records, and every ASSETS record (no findings to carry), delegate to `map_record`.
     Otherwise, with `tests` = the record's tests that exist (`record.tests`, one per subtype):
     - **Move**: let `old = record.product`. For an OSS_API record, create the new API Scan Configuration on
       `product` (as `map_record` does), point each test's `api_scan_configuration` at it, then delete the old one
       with `_detach_configuration` (no test references it any more); FETCH records have no configuration. Move the
       tests together: if their engagement holds no other test and the new asset has no connector engagement, set
       `engagement.product = product`, save, and call
       `dojo.engagement.services.reassign_engagement_product_endpoints(engagement, old, product)`. Otherwise
       create a staging engagement on `old`, move the tests into it (same asset), move the staging engagement to
       `product` with the same OSS helper, then move the tests into the new asset's connector engagement if one
       exists and delete the empty staging engagement (or rename the staging engagement to the connector
       engagement name). Risk acceptances live on `Engagement.risk_acceptance`: move each acceptance whose
       `accepted_findings` all belong to the moved tests to the target engagement; when an acceptance mixes
       findings of the moved tests and other tests, refuse with `ConnectorError(_("A risk acceptance covers
       findings of other records. Split it first, or use Start Fresh."))`. Delete the old connector engagement
       when it is now empty and has no notes, files or risk acceptances.
     - **Start Fresh**: collect the ids of the active findings of every test of the record, detach the old API
       Scan Configuration (OSS_API), clear each subtype row's `test` and `imported_at` (or `record.test` before the
       framework), map to `product`, and on commit dispatch `tasks.close_remapped_findings(finding_ids, user.id,
       record.id)`.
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
  the same test, no duplicates), `test_move_carries_every_subtype_test` (a FETCH record with two subtypes),
  `test_remap_of_asset_record_only_changes_the_asset`, `test_move_into_existing_connector_engagement`,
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
   on_delete=SET_NULL, related_name="+")`. Warnings go to `UpstreamOperation.warnings` (added by the connector
   framework). Migration `0003_auto_mapping` in `dojo/pro/connectors/migrations/`: existing connectors keep
   `False`, so an upgrade never starts creating assets by itself; the New form's initial is `True` (Pro's default).
2. `ui/forms.py` `UpstreamConnectorForm`: add `auto_map` (Pro label and help) and, pending the owner decision,
   `auto_map_organization` labelled "Organization for New Assets" (help "Assets created by auto-mapping are added
   to this organization."), required when `auto_map` is checked, queryset
   `get_authorized_product_types(Permissions.Product_Type_Add_Product)`. Render both in the Discovery
   Configuration fieldset of `upstream_form.html`; `connectors.js` shows the organization select only while the
   checkbox is checked. Hide both for specs without discovery (`spec.supports_discovery` is False).
3. `services.py`: `auto_map_record(record, *, user, discovered=None) -> str` returning one of `"matched"`,
   `"created"`, `"skipped"`. Order: exact case-insensitive name match of the asset name (`discovered.asset_name` for
   asset connectors, else `record.vendor_name`, falling back to `display_name`) within
   `get_authorized_products(Permissions.Product_Edit, user)`; else `create_asset(...)` in `organization_for(record,
   discovered, *, user, connector) -> Product_Type | None`; TENANT records follow the same rule; then
   `map_record(...)` (no finalization, see [Records table parity](#records-table-parity)). When an asset with that
   name exists but the user cannot edit it, or no organization is found, leave the record NEW and append to
   `op.warnings` "<record>: an asset named <name> exists but <user> cannot edit it" or "<record>: no organization is
   set for new assets". `organization_for` returns, in order: the organization named by the discovered record's
   `organization_name` (asset connectors, Google Cloud SCC's Organization Placement; the [asset
   framework](#connector-framework-asset-connectors) adds `spec.default_organization` as the next name), then
   `connector.auto_map_organization`. A named organization is used when one with that exact name exists, and created
   only when `user_has_global_permission(user, Permissions.Product_Type_Add)`; otherwise the record gets the warning
   "%(record)s: %(user)s cannot create the organization %(name)s" and stays NEW.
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
  `test_discovery_creates_asset_in_configured_organization`,
  `test_existing_name_not_editable_is_left_new_with_a_warning`,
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

## Records table parity

**Pro reference.** Records page (`/ui/connections/upstream/:cid/records`): a full-width segmented control
"Records From <Tool> - <label>" | "Operations From <Tool> - <label>". Records view: two cards, "Mapped Records"
(`fa-object-group`, Sync button `fa-rotate`) and "Unmapped Records" (`fa-object-ungroup`, Discover button
`fa-magnifying-glass`). Each table has column groups "<Tool> Data" and "DefectDojo Data" and the columns: row menu,
State (tag coloured NEW blue, GOOD green, IGNORED gray, STALE yellow, MISSING orange, ERROR red, with the state
description as tooltip; the column filters by state, several states selectable), vendor-equivalent name (searchable
"Search by vendor equivalent asset"), Asset (`product.name`, or "Does Not Exist"), First Seen, Last Seen,
**Finalized** (the time the record mapping was finalized by a user). Empty states: "No mapped records found." /
"No unmapped records found." with "Clear Filters". A row expands ("Expand subtypes" / "Collapse subtypes") into the
nested table "Scan Types for <Tool>: <name>": Scan Type | Enabled (toggle; disabled with the tooltip "The
underlying test was deleted. Re-map this record to re-enable.") | Minimum Severity (select, "Inherit (Connector
Default)" or "Inherit (Minimum: <X>)"); empty text "This connector has no per-scan-type configuration."

**Current state.** `upstream_records.html` renders both cards with column groups (3 tool, 4 DefectDojo), the
vendor search, State, record key, Asset, an extra **Test** column, First Seen and Last Seen; there is no Finalized
column, no state filter and no subtype table. `UpstreamRecord` has `mapped_at` (set by every `map_record`,
including future auto-mapping) but no finalization fields. `views.upstream_records` pages both tables
(`_record_rows`). Per-subtype rows (`UpstreamRecordTest`: `enabled`, `minimum_severity`, `test`, `imported_at`)
arrive with the [connector framework](#connector-framework-native-finding-connectors).

**Build.**
1. `models.py` `UpstreamRecord`: `finalized_at` (DateTime, null) and `finalized_by` (FK `dojo.Dojo_User`,
   SET_NULL, null). Migration `0004_record_finalized` (pro_connectors).
2. `services.py`: `finalize(record, user)` sets both; call it from the Edit Record and Add Record views after a
   successful map/remap and from `set_record_state` when a user ignores or restores a record. Auto-mapping and
   discovery never finalize.
3. `queries.connector_records(connector, *, mapped, search, states=())`: filter `state__in=states` when given
   (validated against `RecordState`).
4. `upstream_records.html`: columns exactly menu | State | <record key label> | Asset | First Seen | Last Seen |
   Finalized, groups "<Tool> Data" (menu, State, name) and "DefectDojo Data" (Asset, First Seen, Last Seen,
   Finalized). Move the Test link into the row menu as "View Test" (`view_test`; one "View Test: <subtype>" item
   per subtype test). Finalized renders `M. d, Y` with title "Finalized by <user>", or muted "Not Finalized". Add a
   multi-select state filter (checkbox menu in the State header, GET `?state=NEW&state=GOOD`) that keeps the search
   term and is cleared by "Clear Filters".
5. Subtype table: finding-connector rows expand (`<details>`, no JS needed) into "Scan Types for <Tool>: <name>"
   with one line per `UpstreamRecordTest` (the subtype label as Scan Type, the scan type in its tooltip), an
   Enabled toggle and a Minimum Severity select ("Inherit (Minimum: <connector's level>)" plus only the levels at
   or above it, as the framework's sync requires; a lower posted value is a form error), each a POST form to
   `connections/upstream/<int:cid>/records/<int:rid>/subtypes/<slug:subtype>` →
   `pro_connectors_upstream_record_subtype` (`CHANGE_PERMISSION` plus `Permissions.Product_Edit` on the record's
   asset; 404 for a subtype the spec does not have). The toggle is disabled with Pro's tooltip when the test was
   deleted after an import; single-subtype specs show Pro's empty text; asset records have no expansion. The rows
   come from one `prefetch_related("tests")` on the page's records.

**Done when.**
- `unittests/pro/test_connectors_records_parity.py` passes with `test_manual_mapping_finalizes_record`,
  `test_auto_mapping_does_not_finalize`, `test_state_filter_accepts_several_states`,
  `test_unknown_state_is_ignored`, `test_subtype_toggle_and_severity_override`,
  `test_subtype_change_requires_edit_on_asset`, and the existing
  `test_records_and_operations_pages_do_not_query_per_row`
  (`unittests/pro/test_connectors_upstream.py`) still passes with the new column (`finalized_by` is
  `select_related`).
- The records page matches Pro's column order, group headers and empty states in light and dark themes.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- "Not Finalized" is a real state, not a missing metric: do not render it as the unavailable "—".

## Connector egress policy

**Pro reference.** The connector form asks for "Location URL*", help "An accessible URL for the tool."; Pro pulls
from on-premises tools (SonarQube Server, Dependency-Track, Backstage, GitHub Enterprise Server, self-managed
GitLab) as readily as from SaaS ones. A refused location is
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
`prepare_client`). Native fetchers of the [connector framework](#connector-framework-native-finding-connectors)
get `dojo.utils_ssrf.make_ssrf_safe_session()` from `services.fetch_context`, which is pinned but refuses every
private address, so self-managed targets (SonarQube Server, Backstage, GitHub Enterprise Server, self-managed
GitLab) are unreachable until this feature ships.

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
   `execute_operation` runs discovery and sync inside `with egress.enforce(policy):`, and `services.fetch_context`
   builds `session = egress.session(policy)` (a `requests.Session` with this module's pinned adapter mounted for
   http and https) in place of `make_ssrf_safe_session()`. A redirect to a refused address then fails the operation
   with "The location was refused: <reason>".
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
- With `HTTPS_PROXY` set, `requests` connects through `HTTPAdapter.proxy_manager_for`, which the pinned adapter
  must cover too; otherwise the address check applies to the proxy, not to the vendor.

## SonarQube connector

**Retired with the upstream 3.6.0 merge (2026-12-08), rebuilt natively the same day (owner decision 2026-12-08).** Upstream removed the OSS API importers (`dojo/tools/api_*`), `Tool_Configuration` and `Product_API_Scan_Configuration` the first build used; the fork does not re-add them. The owner decided to rebuild SonarQube, Black Duck, Bugcrowd, Cobalt.io and Edgescan as native connectors, SonarQube first; the other four stay not available until their slices. Vulners stays dropped. The "Current state", "Build" and "Done when" text below describes the pre-3.6.0 OSS_API build and is kept for history; what exists now is "Built as (native, after upstream 3.6.0)" at the end of this section.

**Pro reference.** Catalog `sonarqube` (finding connector), `scan_type` "SonarQube - Connectors Import",
`custom_attribute_keys` `["COMPONENT_KEY", "ORGANIZATION_KEY", "COMPONENT_NAME"]`. Form: Secret*, Location URL*,
Label*; Import Configuration: **Minimum Severity*** (select, default Info) and **Security Issue Types***
(multiselect, default "Security Vulnerabilities, Security Hotspots"); Discovery and Synchronization Configuration.
Documentation: the Location is the server root, `https://sonarcloud.io/` for SonarCloud or e.g.
`https://my.sonarqube.com/` for SonarQube Server (no `/api`); the Secret is an API key, a User token on SonarQube
Server (My Account > Security > Generate Token), with access to the projects, their vulnerabilities and hotspots.
Records are projects.

**Current state.** `registry.SUPPORTED["sonarqube"]` (OSS_API engine): scan type `SonarQube API Import`,
`tool_type_name="SonarQube"`, location help "The SonarQube Web API URL, including /api, for example
https://sonarcloud.io/api.", import fields `issue_types` (VULNERABILITY, BUG, CODE_SMELL) and `organization`, stored
by `_sonarqube_extras` as `"<TYPES>|OrgID=<org>"` in `Tool_Configuration.extras`; record key Project Key, key 2
Organization; `_discover_sonarqube` pages `api/components/search?qualifiers=TRK` (500 per page, at most 20 pages)
with the OSS client's session; hotspots follow the instance-wide `SONARQUBE_API_PARSER_HOTSPOTS` (the spec's
`notes`). OSS pieces it drives: `SonarQubeAPI` (`dojo/tools/api_sonarqube/api_client.py`; `Tool_Configuration.url`
is used as `sonar_api_url`, so it must end in `/api`; extras entries other than `OrgID=` must be valid issue types or
the constructor raises "Detected unsupported issue type!"), `SonarQubeApiImporter` (`importer.py`: `import_issues`,
`import_hotspots`, and `get_findings`, which reads the global setting), `ApiSonarQubeParser` (`parser.py`). Missing:
Pro's Location format, Security Issue Types with hotspots as a choice, record attributes, and the
[partial-failure guard](#partial-failure-guard-for-api-pulls).

**Build.**
1. sonarqube spec (engine stays OSS_API; it uses the framework's `build_options`/`parse_options`, `validate_form`,
   `custom_attribute_keys` and `subtypes`):
   - `normalize_location`: strip spaces and the trailing `/`, append `/api` unless the path already ends with
     `/api`. Location help: "The SonarQube server URL, for example https://sonarcloud.io/ or
     https://sonarqube.example.com/. /api is added when missing." Stored URLs that end in `/api` are unchanged.
   - Replace the Issue Types field with Pro's **Security Issue Types** (name `issue_types`, multichoice, required):
     `VULNERABILITY` "Security Vulnerabilities", `HOTSPOT` "Security Hotspots", then this build's `BUG` "Bugs" and
     `CODE_SMELL` "Code Smells"; initial VULNERABILITY and HOTSPOT. `_sonarqube_extras` writes only the OSS issue
     types into extras; `build_options` stores `{"hotspots": "HOTSPOT" in issue_types}`; `parse_options` reads it
     back, and a connector created before this change (no `hotspots` key) reads
     `settings.SONARQUBE_API_PARSER_HOTSPOTS`, so its behaviour does not change.
   - Secret help: "A SonarQube user token (My Account > Security > Generate Token) that can browse the projects,
     their issues and their security hotspots." Drop the hotspot sentence from `notes`.
   - `custom_attribute_keys=("COMPONENT_KEY", "ORGANIZATION_KEY", "COMPONENT_NAME")`; `_discover_sonarqube` returns
     them in `DiscoveredRecord.attributes` (`key`, the organization used, `name`).
   - `subtypes=(SubtypeSpec("default", _("SonarQube"), "SonarQube API Import", parser=
     "dojo.pro.connectors.parsers.sonarqube.SonarQubeConnectorParser"),)`: the key stays `"default"`, the subtype
     the framework migration gives every existing record, so existing tests keep being reimported.
   - `validate_form`: when the location host is `sonarcloud.io`, Organization is required ("SonarCloud needs the
     organization key.").
2. New `dojo/pro/connectors/parsers/sonarqube.py` `SonarQubeConnectorParser(options)`: the `ApiSonarQubeParser`
   scan-type methods, and `get_findings(file, test)` that calls `SonarQubeApiImporter().import_issues(test)` only
   when at least one of VULNERABILITY, BUG, CODE_SMELL is selected (the OSS client imports vulnerabilities when no
   type is given, so skip the call instead), then `import_hotspots(test)` when
   `options.get("hotspots", settings.SONARQUBE_API_PARSER_HOTSPOTS)` (the parser receives the raw
   `connector.options`, so it applies the same fallback as `parse_options`). The OSS_API `_import_record` passes it
   through `ConnectorImporter`/`ConnectorReImporter` (framework step 7), inside the partial-failure guard's
   `strict_api_pull()`.

**Done when.**
- `unittests/pro/test_connectors_sonarqube.py` passes: `test_location_without_api_is_normalised`,
  `test_location_ending_in_api_is_unchanged`, `test_hotspots_only_skips_the_issue_call`,
  `test_vulnerabilities_only_skips_the_hotspot_call`, `test_existing_connector_follows_global_hotspot_setting`,
  `test_extras_never_contain_hotspot` (the OSS `SonarQubeAPI` constructor accepts the stored extras),
  `test_discovery_sets_component_attributes`, `test_sonarcloud_requires_organization`, and
  `test_existing_record_keeps_its_test_after_migration` (the `"default"` row's test is reimported, no new test).
- `pro_connectors_upstream_new` (`connections/upstream/new/sonarqube`) shows Minimum Severity and Security Issue
  Types with Pro's defaults in light and dark themes, and `pro_connectors_upstream_edit` shows a stored `/api`
  location unchanged; `unittests/pro/test_connectors_upstream.py` still passes.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- `SonarQubeAPI` raises on any unknown extras entry: `HOTSPOT` must never reach `Tool_Configuration.extras`.
- Issues and hotspots stay in one test per record under `SonarQube API Import`, the scan type the OSS dedupe settings
  cover; Pro's own "SonarQube - Connectors Import" type is not used.

**Built as (native, after upstream 3.6.0).** Commit `feat(pro): SonarQube is a native Pro connector again (owner decision 2026-12-08)`.
- Spec `registry.SUPPORTED["sonarqube"]`: `Engine.FETCH`, fetcher `dojo.pro.connectors.fetchers.sonarqube.SonarQubeFetcher`,
  one subtype keyed `"default"` (the key the pre-3.6.0 rows carry) with scan type "SonarQube - Connectors Import"
  (Pro's) and parser `dojo.pro.connectors.parsers.sonarqube.SonarQubeConnectorParser`. Location is the server root as
  Pro documents it (`normalize_sonarqube_location` strips a trailing `/` and `/api`); `validate_sonarqube_form` refuses
  anything but an https URL without user info, query or fragment, and requires Organization on `sonarcloud.io`
  ("SonarCloud needs the organization key."). Import fields: **Security Issue Types** (`issue_types`, required;
  Security Vulnerabilities, Security Hotspots, Bugs, Code Smells; default Vulnerabilities + Hotspots) and
  **Organization**. Minimum Severity is the framework's (default Info). Record key Project Key; key 2 Organization
  (SonarCloud only, overrides the connector's). Attributes `COMPONENT_KEY`, `ORGANIZATION_KEY`, `COMPONENT_NAME`.
  The secret is a user token, encrypted and write-only like every connector secret.
- API (bearer token on every request, through `base.get_json`, so it never follows a redirect off the host):
  `GET api/users/current` (the credential check of every Discover and sync: anything but `isLoggedIn: true` is an
  AuthError; it replaced `api/authentication/validate` in the 2026-12-09 review fix below),
  `GET api/components/search` (projects as records, with `qualifiers=TRK` on SonarQube Server and `organization` with no
  `qualifiers` on SonarCloud, since c953eb61c; check reuses its first page for the visible count),
  `GET api/issues/search?components=<key>&types=<selected>&resolved=false`, `GET api/hotspots/search?project=<key>&status=TO_REVIEW`,
  each paged with `p`/`ps` (500) until `paging.total`, plus `organization` when set. Sources (accessed 2026-12-08):
  https://docs.sonarsource.com/sonarqube-server/latest/extension-guide/web-api/ (bearer scheme),
  https://docs.sonarsource.com/sonarqube-cloud/advanced-setup/web-api/ (bearer, 429 rate limit), and the web service
  definitions in https://github.com/SonarSource/sonarqube (`server/sonar-webserver-webapi`, issue/ws and hotspot/ws
  `SearchAction`: `components` replaced `componentKeys` in 10.2, `project` replaced `projectKey`). Not verified
  against a live SonarQube; fixtures are doc-derived (`unittests/scans/pro/sonarqube/README.md`).
- Older SonarQube Server (owner decision 2026-12-09: 9.9 LTS, 10.0 and 10.1 are supported). Once per run (one
  fetcher per operation), before any credentialed request, the fetcher reads `GET api/server/version` (plain text,
  public: no Authorization header is sent and no redirect is followed; streamed and read to at most 64 bytes, a longer
  body being no version; a 429 is retried within the run's budget or defers the run like every other call; any other
  non-200 or a non-version answer leaves the version unknown; SonarQube Cloud is not probed). A version is read from
  its leading ASCII numbers, so a suffix (`9.9.4-SNAPSHOT`, `9.9.4.87374-LTS`, `9.9+build.7`) is accepted. Then:
  - **Before 10.0** the token goes only as HTTP Basic user name with an empty password (`Authorization: Basic
    base64("<token>:")`), SonarQube's documented legacy token scheme; the bearer scheme is not tried (9.9 ignores
    it). **10.0 and later, or an unknown version**: bearer first, then Basic. A scheme counts only when
    `GET api/users/current` answers `isLoggedIn: true` (a 401 or `isLoggedIn` false refuses it); both refused is
    "SonarQube did not accept the token..." (AuthError: the sync imports and closes nothing, Discover writes no record
    and marks none missing). Review fix (Antigravity, blocking, 2026-12-09): the first build trusted
    `api/authentication/validate`, which answers `valid: true` to an anonymous caller when the server does not force
    authentication; on a 9.9 whose version read failed (404, 401/403, redirect, 5xx), bearer was ignored, the sync ran
    anonymously, read empty lists and the reimport closed every finding. The sync runs this check too (before:
    Discover only).
  - **Before 10.2** the searches send `componentKeys=<key>` (issues) and `projectKey=<key>` (hotspots); from 10.2
    (and for an unknown version) `components` / `project`. A first page answering 400 to the current name is asked
    again with the legacy name, which the run keeps for that search.
  - An issue or hotspot whose `project` is not the record's key (another key, missing or null) fails the record before the import ("SonarQube
    returned an issue of another project (...) for ..."): a server that ignored the project parameter would answer
    with every project's findings, which would land in this record's asset.
  Neither the token nor either Authorization value is logged or shown in errors. Sources (accessed 2026-12-09):
  https://docs.sonarsource.com/sonarqube/9.9/extension-guide/web-api/ (token as Basic user, empty password; no
  bearer scheme documented), https://docs.sonarsource.com/sonarqube-server/10.0/extension-guide/web-api/ (bearer and
  Basic), https://docs.sonarsource.com/sonarqube-server/10.2/extension-guide/web-api/, and SonarQube's own warning
  "'componentKeys' parameter is deprecated since 10.2" (https://community.sonarsource.com/t/sonarlint-sync-with-sonarqube-2026-1-fails-due-to-deprecated-api-parameters/180735). Fake-transport
  tests: `unittests.pro.test_connectors_sonarqube.SonarQubeServerVersionTest`, `SonarQubeAnonymousAccessTest` and
  `SonarQubeVersionProbeTest` (same module). `api/users/current` (`isLoggedIn`) is in the Web API reference of 9.9,
  10.x, 2025.x and SonarQube Cloud. Not verified against a live server.
- Partial failure, as for every native connector: a page that fails, is not JSON or lacks its list, an auth error, a
  search over 10,000 results (owner answer VC8: "Select fewer Security Issue Types, or split the project.") or no
  stored Security Issue Types raises before the import, so the record's test is not reimported and nothing is closed or
  mitigated. A 429 whose Retry-After is at most 60 s is retried up to twice inside the run's budget; otherwise
  RateLimited fails the record and defers the rest of the run. Reports go through `ReportBuffer` (50 MB / finding caps).
- Findings: issue severity BLOCKER/CRITICAL/MAJOR/MINOR/INFO -> Critical/High/Medium/Low/Info, hotspot
  `vulnerabilityProbability` CRITICAL/HIGH/MEDIUM/LOW -> same, else Info (the removed OSS importer's mapping);
  `unique_id_from_tool` is the issue key and `hotspot:<key>` (as that importer set them), `vuln_id_from_tool` the rule,
  `file_path` the component path after `<project>:`, permalinks in References. Dedupe: the Pro block in
  `settings.dist.py` gives "SonarQube - Connectors Import" `unique_id_from_tool` (hash fields `unique_id_from_tool`)
  and also gives the retired "SonarQube API Import" scan type `unique_id_from_tool`, so a pre-3.6.0 test is reimported
  by its keys. Resolved issues and reviewed hotspots drop out of the listing and are mitigated by the reimport.
- Connectors saved before 3.6.0 (`pro_connectors` 0015 kept label, location and secret; `issue_types` and
  `organization` lived in the dropped `Tool_Configuration.extras`): edit and sync work again. The edit form leaves a
  required option the connector never stored unselected, with "Not set for this connector yet: choose a value."
  (generic in `UpstreamConnectorForm`); a sync before it is chosen fails each record with "Choose the Security Issue
  Types on the connector's edit page before it can sync." and contacts nobody; a stored `.../api` location works and
  is saved as the root. The first native sync reimports into the record's existing "SonarQube API Import" test.
- Not built: rule descriptions (`api/rules/show`, one request per rule; the description carries the message, rule,
  type, status, impacts and tags instead), branches and pull requests (main branch only), and a separate "Test
  Connection" button (upstream connectors have none; Discover's credential check runs in Celery).
- Owner decision 2026-12-10 ("match current capabilities in the Pro version"), commit `fix(pro): SonarCloud
  searches with componentKeys / projectKey, its documented parameter names (owner decision 2026-12-10)`. Pro's page
  (https://docs.defectdojo.com/connectors/toolreference/sonarqube/, read 2026-12-10) names no API parameters, so
  SonarCloud's own Web API decides: https://sonarcloud.io/api/webservices/list (read 2026-12-10) lists
  `componentKeys` and `organization` on `api/issues/search` (no `components`) and `projectKey` on
  `api/hotspots/search` (no `project`, no `organization`). SonarCloud (never version-probed) used the SonarQube 10.2+
  names; it now sends `componentKeys` + `organization` for issues and `projectKey` alone for hotspots. SonarQube
  Server is unchanged. SonarCloud's `api/components/search` lists `organization`, `p`, `ps` and `q` but no
  `qualifiers`: since c953eb61c (2026-12-14) check and Discover send SonarCloud the organization and no `qualifiers`
  (SonarQube Server still gets `qualifiers=TRK`). Pro demo: not captured (its sign-in is a POST, which a read-only capture aborts).
- Tests: `unittests/pro/test_connectors_sonarqube.py` (52 test methods) and the changed retired-keys check in
  `unittests/pro/test_connectors_upstream.py`.

## Wiz connector

**Pro reference** (DefectDojo docs, `connectors/toolreference/wiz/`, and changelog; the demo form was not
captured). Catalog `wiz` (finding connector).
- **Service account**: a Wiz service account of type Custom Integration (GraphQL API) with scopes `read:projects`
  (needed even with no Projects, because discovery always asks for the Project list), `read:issues` and
  `read:vulnerabilities`, scoped to every Project to import (or to all). An account missing one of these
  authenticates and imports nothing.
- **Fields**: **Client ID**, **Secret** (the client secret), **Import Finding Types** (Issues, Vulnerability
  Findings; both selected by default), **Minimum Severity** (cannot be changed after the connector is created).
- **Records**: one per Wiz Project, plus one tenant-level record named after the tenant (example "Wiz Tenant abc12")
  that covers the whole tenant, including resources no Project covers. A tenant without Projects uses the tenant
  record alone. Mapping a Project record and the tenant record imports that Project's findings into two assets.
- **Issues**: a Wiz Control fired on a resource. Each Issue is tagged with the NIST 800-53, PCI DSS and CIS
  requirements its Control maps to (example tag `nist_sp_800-53_revision_5:ac-6(3)`); other frameworks appear in the
  description only.
- **Vulnerability Findings**: one CVE on one package on one asset; a tenant with a few thousand assets can hold
  millions. Deselecting Vulnerability Findings skips that query; changing the selection triggers one full resync;
  deselecting a class closes its findings on the next sync.
- **Asset Exposure** (Pro only): network exposure and vulnerable-asset exposure recorded as asset evidence, never as
  findings, ageing out after 30 days; runtime reachability verdict (changelog 3.4.300).

**Current state.** `("wiz", "Wiz", "findings")` is in `registry.PRO_CATALOG`, not available. OSS:
`dojo/tools/wiz/parser.py` `WizParser` (scan type `Wiz Scan`) reads Wiz's two CSV exports: the Issues report
(header "Title", `WizParserByTitle`, `unique_id_from_tool` = "Issue ID") and the Vulnerability Findings report
(headers "Name" and "DetailedName", `WizParserByDetailedName`, `unique_id_from_tool` = "ID"); dedupe settings `Wiz
Scan`: hash fields title, description, severity, algorithm `DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE`. Status
comes from `WizcliParsers.convert_status` (`dojo/tools/wizcli_common_parsers/parsers.py`: OPEN and IN_PROGRESS
active, RESOLVED mitigated, IGNORED out of scope). `dojo/tools/wizcli_dir`, `wizcli_iac` and `wizcli_img` parse Wiz
CLI scans, not API data. OSS has no Wiz API client.

**Build.**
1. New `dojo/pro/connectors/fetchers/wiz.py` `WizFetcher`:
   - Token: `POST https://auth.app.wiz.io/oauth/token`, form-encoded `grant_type=client_credentials`,
     `audience=wiz-api`, `client_id=<options.client_id>`, `client_secret=<secret>`; keep `access_token` in memory
     (it lasts about 24 hours); 400/401 raise `AuthError(_("Wiz refused the client ID and secret."))`.
   - GraphQL: `POST <location>` with `Authorization: Bearer <token>` and `{"query", "variables"}`, through
     `graphql_pages` (`first: 500`, at most 2,000 pages per record).
   - `check()`: `projects(first: 1) { totalCount }`; `visible = totalCount + 1` (the tenant record); a zero count
     adds the warning "The service account sees no Wiz projects; only the tenant record is available."
   - `discover()`: `projects(first: $first, after: $after, filterBy: {includeArchived: false}) { nodes { id name
     slug } pageInfo { hasNextPage endCursor } }`, one PROJECT record per node (`vendor_id = id`,
     `vendor_name = name`, attributes `PROJECT_ID`, `PROJECT_NAME`, `PROJECT_SLUG`, `SCOPE = "project"`), plus one
     TENANT record (`vendor_id = "tenant"`, `vendor_name = f"Wiz Tenant {client_id[:5]}"`, `SCOPE = "tenant"`).
   - `fetch(record, issues)`: `issuesV2(first, after, filterBy: {status: [OPEN, IN_PROGRESS], project: [<id>]})`
     (no `project` filter for the tenant record) selecting `id status severity createdAt updatedAt resolvedAt dueAt
     sourceRule { id name ... on Control { description resolutionRecommendation securitySubCategories { externalId
     category { framework { name } } } } } entitySnapshot { id type name externalId region cloudPlatform status
     subscriptionExternalId subscriptionName tags } projects { id name }`. Write one CSV row per issue with the
     `WizParserByTitle` headers: Title (`sourceRule.name`), Issue ID, Severity, Status, Created At, Updated At, Due
     At, Resolved Time, Description, Remediation Recommendation, Control ID, Resource Name, Resource Type, Resource
     external ID, Resource Region, Resource Platform, Resource Status, Resource Tags (JSON), Subscription ID,
     Subscription Name, Project IDs, Project Names, Wiz URL (`https://app.wiz.io/issues#~(issue~'<id>)`), plus this
     build's column `Framework Tags` (JSON list, see step 3).
   - `fetch(record, vulnerabilities)`: `vulnerabilityFindings(first, after, filterBy: {projectId: [<id>], status:
     [OPEN]})` selecting `id portalUrl name CVEDescription severity vendorSeverity status firstDetectedAt
     lastDetectedAt remediation detailedName version fixedVersion detectionMethod link locationPath hasExploit
     hasCisaKevExploit projects { name } vulnerableAsset { ... on VulnerableAssetBase { id type name region
     providerUniqueId cloudProviderURL cloudPlatform subscriptionExternalId subscriptionId subscriptionName tags } }`.
     Write `WizParserByDetailedName` headers: ID, Name, DetailedName, Version, FixedVersion, VendorSeverity
     (`vendorSeverity` or `severity`), FindingStatus, FirstDetected, LastDetected, Remediation, LocationPath,
     DetectionMethod, Link, WizURL, HasExploit, HasCisaKevExploit, Projects, AssetID, AssetName, AssetRegion,
     ProviderUniqueId, CloudProviderURL, CloudPlatform, SubscriptionExternalId, SubscriptionId, SubscriptionName,
     Tags (a JSON object).
   - Both queries add a `severity` filter at or above the connector's Minimum Severity to cut volume; both stream
     rows into `ReportBuffer`.
2. Spec `wiz` (engine FETCH, `fetcher="dojo.pro.connectors.fetchers.wiz.WizFetcher"`):
   - Location: label stays "Location URL", help "Your tenant's API endpoint (Wiz: User Settings > Tenant), for
     example https://api.us17.app.wiz.io/graphql.", `normalize_location` appends `/graphql` when missing,
     `location_hosts=(".app.wiz.io",)`.
   - Secret help: "The client secret of a Wiz service account of type Custom Integration (GraphQL API) with the
     scopes read:projects, read:issues and read:vulnerabilities, scoped to the projects to import."
   - Fields: `client_id` "Client ID" (text, required); `import_types` "Import Finding Types" (multichoice, required,
     `issues` "Issues", `vulnerabilities` "Vulnerability Findings", initial both, help "Vulnerability Findings can
     number in the millions; deselect them to import Issues only."); `immutable_fields=("minimum_severity",)` (Pro:
     Minimum Severity cannot be changed after the connector is created).
   - `custom_attribute_keys=("PROJECT_ID", "PROJECT_NAME", "PROJECT_SLUG", "SCOPE")`, `tenant_covers_projects=True`
     (the framework's `RecordForm` then warns when the tenant record and a project record are both mapped).
   - Subtypes: `SubtypeSpec("issues", _("Issues"), "Wiz Scan", parser=WIZ_ISSUES_PARSER, option="import_types",
     option_value="issues", empty_report=<the Issues header row>, file_name="wiz-issues.csv")`, where
     `WIZ_ISSUES_PARSER = "dojo.pro.connectors.parsers.wiz.WizIssuesParser"`, and `SubtypeSpec("vulnerabilities",
     _("Vulnerability Findings"), "Wiz Scan",
     option="import_types", option_value="vulnerabilities", empty_report=<the vulnerability header row>,
     file_name="wiz-vulnerability-findings.csv")` (OSS parser).
3. New `dojo/pro/connectors/parsers/wiz.py` `WizIssuesParser(options)`: reads the CSV once with `csv.DictReader` for
   `{Issue ID: Framework Tags}`, rewinds, delegates to `WizParser().get_findings`, and sets `finding.unsaved_tags`
   from the map. Tags are built from `securitySubCategories` whose framework is NIST SP 800-53, PCI DSS or CIS:
   `<framework name lower-cased, spaces to "_">:<externalId lower-cased>` (Pro's example
   `nist_sp_800-53_revision_5:ac-6(3)`), truncated to the tag field's length; other frameworks are listed in the
   description.

**Done when.**
- `unittests/pro/test_connectors_wiz.py` passes against recorded fixtures in `unittests/scans/pro/wiz/` (token,
  projects, two pages of `issuesV2`, two pages of `vulnerabilityFindings`):
  `test_token_uses_client_credentials_and_secret_is_never_logged`, `test_discovery_lists_projects_and_tenant`,
  `test_tenant_without_projects_has_only_the_tenant_record`,
  `test_issues_import_through_oss_wiz_parser_with_framework_tags` (unique id = Issue ID),
  `test_vulnerabilities_import_through_oss_wiz_parser`, `test_deselecting_vulnerabilities_closes_them`,
  `test_graphql_error_mid_pagination_closes_nothing`, `test_location_outside_wiz_is_refused`,
  `test_minimum_severity_is_immutable_on_edit`, and `test_mapping_tenant_and_project_warns`.
- The Wiz tile on `pro_connectors_upstream` is available under "Finding"; `pro_connectors_upstream_new`
  (`connections/upstream/new/wiz`) shows Client ID, Secret, Import Finding Types and Minimum Severity, and
  `pro_connectors_upstream_edit` shows Minimum Severity disabled, in light and dark themes.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- `WizParserByDetailedName._parse_tags` calls `.items()` on the parsed Tags value and `FirstDetected` is parsed
  unconditionally: always write Tags as a JSON object (`"{}"` when empty) and fall back to `lastDetectedAt` when
  `firstDetectedAt` is missing.
- Wiz's GraphQL schema documentation needs a Wiz login: confirm every field above against the tenant (record the
  fixtures from a real response) and drop fields the schema refuses rather than guessing.
- Wiz for Government (`auth.gov.wiz.io`) and older tenants that authenticate at `https://auth.wiz.io/oauth/token` with
  audience `beyond-api` are refused by `location_hosts` until one is tested; say so in the location help.
- Mapping the tenant record and Project records is allowed (Pro allows it) but doubles findings; the warning is the
  only guard.

## Backstage connector

**Pro reference.** Catalog row "Backstage Connector" with the `fa-boxes-stacked` badge (tooltip "Asset Connector");
`connector_type: "assets"`, 15 `custom_attribute_keys` from `ENTITY_UID` to `ANNOTATIONS` (the middle keys were not
captured). It imports the Backstage Software Catalog to build organizations, assets and ownership; it imports no
findings.
- **Form** (`/ui/connections/upstream/new/backstage`): Authentication Configuration: Secret* (the static external
  access token, configured in Backstage under `backend.auth.externalAccess` with type `static`; the docs recommend
  restricting it to the catalog plugin). Access Configuration: Location URL* (backend root, e.g.
  `https://backstage.example.com`; the connector appends `/api/catalog`; use the backend URL, not the web UI),
  Label*. Import Configuration, all optional text inputs with placeholder and help tooltip (blank uses the default):
  - Namespaces: "e.g. default,payments (leave blank for all namespaces)"
  - Component Types: "e.g. service ..." (`spec.type` values such as `service,website`; blank imports all)
  - Page Size: "e.g. 250" (1–500, default 250)
  - TLS Verification: "true (default) or false" (false only for certificates DefectDojo cannot verify)
  - Uncategorized Organization: placeholder "Backstage / Uncategorized"
  - Owner Group Role: "e.g. Maintainer" (the role granted to the owning team on mapped assets)
  - Annotation Mappings: `{"github.com/project-slug": "GITHUB_PROJECT"}` (annotation key to record attribute name,
    or to `"tag"` for an asset tag)
  Then Discovery and Synchronization Configuration as for every connector, with "Enable Auto-Mapping" (one Discover
  plus Sync builds the whole organization, asset and ownership structure).
- **Mapping**: System → organization (components without a system go to the Uncategorized organization);
  Component → asset named from `metadata.title`, falling back to `metadata.name`, with the catalog description;
  owning group (`spec.owner`/`ownedBy`) → a group linked to the asset with the Owner Group Role (the group
  description follows `metadata.description` unless an administrator wrote one); owner email → existing user added
  as asset member (users are never created); `metadata.tags`, type, lifecycle, namespace and domain → asset tags
  prefixed `backstage:`; lifecycle experimental → Construction, production → Production, deprecated → Retirement
  (other values skipped; a manually set lifecycle is never overwritten); annotations stored on the record (bounded
  size). Records are keyed by `metadata.uid`, so renames do not duplicate.
- **Runs**: Discover finds components (NEW records, or mapped at once with Auto-Mapping); Sync updates mapped
  assets in place (asset names follow the catalog unless the name collides, so a rename made in DefectDojo is reset),
  moves ownership, and marks components that left the catalog or carry the `backstage.io/orphan` annotation MISSING.
  Assets are never deleted. Group membership is not synced; only components become assets (APIs, Resources and
  Domains are not imported; domains are tags).

**Current state.** `registry.PRO_CATALOG` lists `("backstage", "Backstage", "assets")`, rendered as not available.
The engine, record attributes, `apply_asset_record` and MISSING handling arrive with
[Connector framework: asset connectors](#connector-framework-asset-connectors), and `organization_for` with
[Auto-mapping](#auto-mapping-and-asset-creation); groups and the Owner Group Role cannot be represented in this OSS
base (legacy membership authorization, no roles, `Dojo_Group` unmanaged).

**Build.**
1. Spec `backstage` (engine ASSETS, `fetcher="dojo.pro.connectors.fetchers.backstage.BackstageFetcher"`,
   `tool_type_name="Backstage"`, `default_organization="Backstage / Uncategorized"`, `refresh_assets=True`):
   secret help "The static external access token defined under backend.auth.externalAccess."; location help "The
   Backstage backend root URL, for example https://backstage.example.com. /api/catalog is appended."; import
   fields with Pro's placeholders: `namespaces` (text), `component_types` (text), `page_size` (int 1–500, default
   250), `tls_verify` (bool, default True; help "Turn off only for a certificate DefectDojo cannot verify, such as
   an internal CA."), `uncategorized_organization` (text), `owner_group_role` (text, `disabled_reason` per step 4),
   `annotation_mappings` (json, `validate`: an object whose keys and values are strings, values matching
   `^[A-Z][A-Z0-9_]{0,63}$` or equal to `"tag"`).
   `custom_attribute_keys`: this build's 15 keys `ENTITY_UID, ENTITY_REF, NAMESPACE, NAME, TITLE, DESCRIPTION, TYPE,
   LIFECYCLE, OWNER, SYSTEM, DOMAIN, TAGS, LINKS, OWNER_EMAIL, ANNOTATIONS`; `dynamic_attribute_keys` returns the
   Annotation Mappings values other than `"tag"`, so `clean_attributes` keeps them.
2. New `dojo/pro/connectors/fetchers/backstage.py` `BackstageFetcher` (sets `ctx.session.verify` from TLS
   Verification; `Authorization: Bearer <secret>` on each `get_json` call):
   - `check()`: `GET {location}/api/catalog/entities/by-query?filter=kind=component&limit=1`, `visible` =
     `totalItems`.
   - `discover()`: `GET {location}/api/catalog/entities/by-query` with `filter=kind=component[,metadata.namespace=
     <ns>][,spec.type=<t>]` (one `filter` parameter per namespace × type combination), `limit=<page size>` and
     `cursor` from `pageInfo.nextCursor`, at most 100 pages; then `POST {location}/api/catalog/entities/by-refs` with
     `{"entityRefs": [...]}` for the referenced systems and owners (system title; owner user `spec.profile.email`).
     One ASSET record per component: `vendor_id = metadata.uid`, `vendor_name` and `asset_name` = `metadata.title`
     or `metadata.name`, `fallback_asset_name` = the entity ref (`component:<namespace>/<name>`), `description`,
     `organization_name` = the system's title (no system: the connector's Uncategorized Organization option, or
     empty so the framework uses `default_organization`), tags `backstage:<tag>`, `backstage:type:<t>`,
     `backstage:namespace:<ns>`, `backstage:domain:<d>`, `backstage:owner:<group>` plus annotations mapped to
     `"tag"`, `lifecycle` from `spec.lifecycle` (`experimental` → `"construction"`, `production` → `"production"`,
     `deprecated` → `"retirement"`, anything else empty), `member_emails` = the owner user's email. A component
     annotated `backstage.io/orphan` is left out, so the framework marks its record MISSING.
3. Organization creation needs `user_has_global_permission(user, Permissions.Product_Type_Add)` (the
   `organization_for` rule);
   the owner decision below decides whether that is acceptable for this connector.
4. Owner decision (ownership): this build cannot create groups or grant roles. Proposal: show Owner Group Role as a
   disabled field with the reason "This edition's authorization has no roles; owners are added as authorized users
   of the asset.", record the owning team as the `backstage:owner:<group>` tag, and add owner users found by email
   to `authorized_users`. Alternative: also add the Backstage group's members (resolved by email through `by-refs`)
   as authorized users. If the owner later approves "RBAC mode with Roles and Groups pages" (`identity.md`, P3,
   behind `DD_PRO_RBAC_ENABLED`), Owner Group Role becomes buildable there: enable the field only while RBAC mode
   is on.

**Done when.**
- `unittests/pro/test_connectors_backstage.py` passes (HTTP mocked with recorded catalog fixtures under
  `unittests/scans/pro/backstage/`): `test_discover_pages_with_cursor_and_filters`,
  `test_auto_map_builds_organizations_and_assets`, `test_component_without_system_goes_to_uncategorized`,
  `test_sync_renames_retags_and_sets_lifecycle_once`, `test_manual_lifecycle_is_not_overwritten`,
  `test_owner_email_adds_existing_user_only`, `test_orphan_and_removed_components_become_missing`,
  `test_sync_refuses_assets_the_user_cannot_edit`, `test_asset_record_is_never_stale`,
  `test_annotation_mappings_become_attributes_and_tags`, and `test_secret_never_rendered`.
- The Backstage tile on `pro_connectors_upstream` is available, filtered under "Asset", and
  `pro_connectors_upstream_new` (`connections/upstream/new/backstage`) matches Pro's placeholders, with Owner Group
  Role disabled with its reason, in light and dark themes.
- No finding is created by the connector; no asset is deleted by any run.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Backstage instances usually sit on a private network: without the [egress allowlist](#connector-egress-policy)
  the location is refused, and the error says so.
- Annotations can be large: keep `ANNOTATIONS` within `ATTRIBUTES_MAX_BYTES` (truncate values, never drop the
  record).

## Google Cloud connectors

Pro has three Google Cloud catalog entries; they share the service-account authentication and one client module,
so they are built together: **Google Cloud SCC** (`google-scc`, findings), **Google Artifact Analysis**
(`gcp-artifact-analysis`, findings) and **Google Cloud** (`google-cloud`, assets).

**Pro reference** (DefectDojo docs `connectors/toolreference/google_cloud_scc/`, `google_artifact_analysis/`,
`google_cloud/`; changelog 3.4.0).
- **Shared**: the credential field is labelled **Service Account Key** (not Secret): the entire contents of a
  service account's JSON key file; a dedicated service account is recommended; neither the key nor the token
  derived from it is logged. Location defaults to the Google API host and changes only for a non-standard
  endpoint.
- **Google Cloud SCC**: Location default `https://securitycenter.googleapis.com`; **Parent Resource**
  (`organizations/{id}`, `folders/{id}` or `projects/{id}`); Minimum Severity (optional); **Asset Grouping** (under
  Import Filters; Project (default), Resource Type, Resource); **Organization Placement** (connector's default
  organization (default), One per Project, One per Folder; applies to assets created afterwards). Prerequisites:
  Security Command Center activated (Standard tier is free); role Security Center Findings Viewer
  (`roles/securitycenter.findingsViewer`) at the parent's scope. Uses the SCC v2 API; imports only ACTIVE, un-muted
  findings, so findings deactivated or muted in SCC are mitigated on the next sync. Records: one per project with
  open findings at or above Minimum Severity; findings not tied to a project (organization-level policies) go to a
  separate asset. A resource whose last finding goes inactive keeps its record 14 days, then becomes MISSING. SCC
  findings carry no resource labels, so no asset tags are synced.
- **Google Artifact Analysis**: imports container image vulnerability occurrences. Role Container Analysis
  Occurrences Viewer; fields Location (default host), Service Account Key, **Parent** (optional; narrows to
  `organizations/{id}`, `folders/{id}` or `projects/{id}`; blank covers every project the account can list),
  Minimum Severity. Records: one per active project the account can list (not per image or repository).
- **Google Cloud** (asset connector, no findings): Location default `https://cloudresourcemanager.googleapis.com`;
  **Parent Resource** `organizations/{id}` or `folders/{id}` (`projects/{id}` is refused: use SCC for a single
  project; blank when there is no organization imports every readable project as a flat list). Role Browser
  (`roles/browser`: `resourcemanager.folders.list`, `resourcemanager.projects.list`; custom roles also need
  `resourcemanager.folders.get` and `resourcemanager.organizations.get`, or the top level is named by its id) granted
  at the top of the scope, and the Cloud Resource Manager API enabled on the service account's project. Every ACTIVE
  folder and project becomes a record; projects are named by project ID; a project's organization is the folder it
  sits in (or the Google Cloud organization). A folder that cannot be read fails the sync. `DELETE_REQUESTED`
  projects and deleted folders become MISSING. Once mapped, metadata is never refreshed (renames and moves do not
  follow). Both connectors name assets after the project ID, so SCC findings land on the Google Cloud connector's
  assets whichever runs first.

**Current state.** `PRO_CATALOG` lists `("gcp-artifact-analysis", "Google Artifact Analysis", "findings")`,
`("google-cloud", "Google Cloud", "assets")` and `("google-scc", "Google Cloud SCC", "findings")`, not available.
OSS: `dojo/tools/googlescc/parser.py` `GoogleSCCParser`, scan type `Google Cloud SCC - Connectors Import` (Pro's own
scan type), reads the ListFindings response (`listFindingsResults[]` of `{finding, resource}`), `unique_id_from_tool`
= the finding's full resource name, dedupe `["unique_id_from_tool"]` with `DEDUPE_ALGO_HASH_CODE`;
`dojo/tools/gcloud_artifact_scan/parser.py` `GCloudArtifactScanParser`, scan type `Google Cloud Artifact
Vulnerability Scan`, reads `package_vulnerability_summary.vulnerabilities.<SEVERITY>[]` (Container Analysis
occurrences: `noteName`, `resourceUri`, `vulnerability.packageIssue[0]`, `shortDescription`, `relatedUrls`,
`cvssScore`, `fixAvailable`), no dedupe entry (legacy algorithm). `requirements.txt` has `PyJWT` and `cryptography`
(enough to sign a service-account assertion); there is no Google client library.

**Build.**
1. New `dojo/pro/connectors/fetchers/google.py`:
   - `validate_service_account_key(value)` (the `SecretSpec.validate` of all three specs): JSON object, at most
     16 KB, `type == "service_account"`, `client_email`, `private_key` (PEM), `private_key_id`, and `token_uri ==
     "https://oauth2.googleapis.com/token"` (any other token URI is refused: the signed assertion would go there).
   - `GoogleAuth(ctx)`: `jwt.encode({"iss": client_email, "scope": "https://www.googleapis.com/auth/cloud-platform",
     "aud": token_uri, "iat": now - 30, "exp": now + 3570}, private_key, algorithm="RS256", headers={"kid":
     private_key_id})`, then `POST https://oauth2.googleapis.com/token` with
     `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<jwt>`; the access token stays in memory
     (renewed after 55 minutes); `invalid_grant` raises `AuthError(_("Google refused the service account key."))`.
     Google API errors map `403` with reason `SERVICE_DISABLED` or `accessNotConfigured` to `FeatureDisabled` (the
     API is not enabled), other 403s to `FetchError` naming the missing role.
   - `walk_projects(parent) -> list[ProjectNode]` on `https://cloudresourcemanager.googleapis.com` (allowed in
     addition to the location for these specs): `GET /v3/folders?parent=<x>&pageSize=1000` and `GET
     /v3/projects?parent=<x>&pageSize=1000` recursively (`paginate_token`), ACTIVE only, each node keeping its
     nearest folder's display name; blank parent: `GET /v3/projects:search?query=state:ACTIVE&pageSize=500`;
     `projects/{id}`: `GET /v3/projects/{id}` alone. An unreadable folder raises (complete-or-raise).
   - `SCC_PARENT_RE = r"^(organizations|folders|projects)/[A-Za-z0-9_-]+$"` and the Google Cloud variant without
     `projects`, wrapped as the `FieldSpec.validate` callables `validate_parent` (SCC, Artifact Analysis) and
     `validate_folder_parent` (Google Cloud: a `projects/...` value raises "For a single project, use the Google
     Cloud SCC connector.").
   - The 403 classification reads `FetchError.payload` (`error.details[].reason` or `error.errors[].reason`).
2. **Google Cloud SCC** (`google-scc`, engine FETCH, `SccFetcher`):
   - Location default `https://securitycenter.googleapis.com`, `location_hosts=("securitycenter.googleapis.com",
     ".rep.googleapis.com")` (regional endpoints); secret `SecretSpec(label=_("Service Account Key"),
     widget="textarea", max_length=16384, validate=GOOGLE_KEY_VALIDATOR, help_text=_("Paste the entire contents of
     the service account's JSON key file. The account needs Security Center Findings Viewer at the parent's
     scope."))`, where `GOOGLE_KEY_VALIDATOR = "dojo.pro.connectors.fetchers.google.validate_service_account_key"`.
   - Fields: `parent` "Parent Resource" (text, required, `validate=validate_parent`), `asset_grouping` "Asset
     Grouping" (choice Project, Resource Type, Resource, default Project; `disabled_choices` gives Resource Type and
     Resource the reason "This edition has no parent assets; findings are grouped by project."),
     `organization_placement` "Organization Placement" (choice
     `default` "Connector Default Organization", `per_project` "One per Project", `per_folder` "One per Folder").
   - `custom_attribute_keys=("PROJECT_RESOURCE", "PROJECT_ID", "FOLDER_NAMES", "ORGANIZATION", "SCOPE")`,
     `missing_grace=timedelta(days=14)`; one subtype, scan type `Google Cloud SCC - Connectors Import` (OSS
     parser), `file_name="scc-findings.json"`, `empty_report=b'{"listFindingsResults": []}'`.
   - One listing per operation, cached on the fetcher instance:
     `GET {location}/v2/{parent}/sources/-/locations/global/findings` with `filter=state="ACTIVE" AND mute!="MUTED"`
     plus `AND (severity="CRITICAL" OR ...)` down to
     Minimum Severity, `pageSize=1000`, `pageToken` (`paginate_token`, items `listFindingsResults`). Results are
     partitioned by `resource.gcpMetadata.project` (falling back to `resource.projectName`): `discover()` yields one
     PROJECT record per project (`vendor_id` = the project's full resource name, `vendor_name` =
     `resource.gcpMetadata.projectDisplayName`, the project ID, so it matches the Google Cloud connector's asset
     name) and one TENANT record `vendor_id="outside-projects"`, `vendor_name=f"{label} (outside projects)"` when
     some findings have no project; `fetch()` serves each record its slice as `{"listFindingsResults": [...]}`.
   - Organization Placement feeds `DiscoveredRecord.organization_name` (One per Project: the project ID; One per
     Folder: `gcpMetadata.folders[0].resourceFolderDisplayName`, the nearest folder, or the project ID for a project
     directly under the organization); auto-mapping uses `organization_for(...)` when the record carries a name.
3. **Google Artifact Analysis** (`gcp-artifact-analysis`, engine FETCH, `ArtifactAnalysisFetcher`): Location default
   `https://containeranalysis.googleapis.com`, `location_hosts=("containeranalysis.googleapis.com",)`; the same
   secret spec (help names the Container Analysis Occurrences Viewer role); fields `parent` "Parent" (optional,
   `validate=validate_parent`), Minimum Severity. Records: `walk_projects(parent)`, one PROJECT record per project
   (`vendor_id` and `vendor_name` = project ID, so auto-mapping lands on the same asset as the other two Google
   connectors; attributes `PROJECT_ID`, `PROJECT_NUMBER`, `PROJECT_NAME`). One subtype, scan type `Google Cloud
   Artifact Vulnerability Scan` (OSS parser), `file_name="artifact-analysis.json"`, `empty_report=
   b'{"package_vulnerability_summary": {"vulnerabilities": {}}}'`. `fetch()`: `GET {location}/v1/projects/
   {project}/occurrences?filter=kind="VULNERABILITY"&pageSize=1000` (`paginate_token`, items `occurrences`), drop
   occurrences without `vulnerability.packageIssue`, and group the rest under
   `vulnerability.effectiveSeverity` (else `vulnerability.severity`) as
   `{"package_vulnerability_summary": {"vulnerabilities": {"<SEVERITY>": [occurrence, ...]}}}`.
4. **Google Cloud** (`google-cloud`, engine ASSETS, `GoogleCloudFetcher`): Location default
   `https://cloudresourcemanager.googleapis.com`, `location_hosts=("cloudresourcemanager.googleapis.com",)`;
   secret spec as above (help names `roles/browser`); field `parent` "Parent Resource" (optional,
   `validate=validate_folder_parent`). `discover()` = `walk_projects(parent)`
   plus, for an organization parent, `GET /v3/organizations/{id}` for its display name; one ASSET record per project
   (`vendor_id = "projects/<number>"`, `vendor_name` and `asset_name` = project ID, `organization_name` = nearest
   folder's display name, else the organization's display name, else `default_organization="Google Cloud"`;
   attributes `PROJECT_ID, PROJECT_NUMBER, DISPLAY_NAME, PARENT, FOLDER_NAME, STATE, LABELS`).
   `refresh_assets=False`: Sync only flags MISSING and restores GOOD.

**Done when.**
- `unittests/pro/test_connectors_google.py` passes against fixtures in `unittests/scans/pro/google/` and a test RSA
  key generated in the test: `test_key_validator_refuses_non_service_account_and_foreign_token_uri`,
  `test_assertion_is_signed_and_key_never_logged`, `test_scc_one_listing_is_partitioned_by_project`,
  `test_scc_outside_project_findings_get_tenant_record`, `test_scc_filter_excludes_inactive_and_muted`,
  `test_scc_record_missing_only_after_14_days`, `test_scc_organization_placement_per_project_and_folder`,
  `test_artifact_occurrences_import_through_oss_parser`, `test_artifact_occurrence_without_package_issue_is_skipped`,
  `test_artifact_api_not_enabled_is_feature_disabled`, `test_google_cloud_walk_maps_folders_to_organizations`,
  `test_google_cloud_refuses_project_parent`, `test_unreadable_folder_fails_the_run`,
  `test_delete_requested_project_becomes_missing`, `test_google_cloud_never_refreshes_metadata`, and
  `test_scc_and_google_cloud_share_the_asset_by_project_id`.
- Three tiles on `pro_connectors_upstream` are available (two under "Finding", one under "Asset");
  `pro_connectors_upstream_new` for `google-scc`, `gcp-artifact-analysis` and `google-cloud` shows the Service
  Account Key textarea, and the SCC form lists Resource Type and Resource as disabled Asset Grouping choices, in
  light and dark themes.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- The service account key is a secret like any other: encrypted, write-only, never echoed back in the textarea.
- `GCloudArtifactScanParser` indexes `packageIssue[0]` without a guard and has no dedupe entry: each image digest's
  occurrence is its own finding (the description includes `resourceUri`), so expect volume on busy registries.
- Pro's folder assets, asset hierarchy and SCC Resource Type/Resource grouping are not built (no parent assets in
  OSS); folders become organizations.

## GitHub connectors

Pro has two GitHub catalog entries; they share personal-access-token authentication and one REST/GraphQL client, so
they are built together: **GitHub Advanced Security** (`github-security`, findings) and **GitHub** (`github`,
assets). They can run side by side.

**Pro reference** (DefectDojo docs `connectors/toolreference/github_advanced_security/` and `github/`; changelog).
- **GitHub Advanced Security**: Location `https://api.github.com`, or `https://<host>/api/v3` for GitHub Enterprise
  Server; **Organization** (the organization login); Secret: a personal access token (fine-grained: read-only Code
  scanning alerts, Dependabot alerts and Secret scanning alerts on the organization's repositories, plus read-only
  Issues for issue import; classic: `repo` and `security_events`); **Minimum Severity**; **Issue Labels**
  (comma-separated, an issue must carry every listed label; no issue is imported while it is blank); **Issue
  Severity Labels** (`Severity=label1,label2; ...`, e.g. `Critical=sev-1,blocker; High=sev-2,p1; Medium=sev-3;
  Low=sev-4; Info=chore`; case-insensitive; the higher severity wins; blank matches the labels critical, high,
  medium, low, info as-is; an unknown severity or a label under two severities is refused on save); **Default Issue
  Severity** (default Medium, for qualifying issues with no recognised label). Records: each non-archived
  repository of the organization. Imports open alerts as sub-scan-types `GitHub:CodeScanning`,
  `GitHub:Dependabot`, `GitHub:SecretScanning` and, when Issue Labels is set, `GitHub:Issues`. A family not
  enabled on a repository is skipped, not resolved (403/404 count as feature disabled, changelog 3.3.100). Issues:
  pull requests excluded; closing an issue resolves its finding on the next sync and reopening reopens the same
  finding; body as description with repository, number, author and labels; labels become tags; no CWE, CVE,
  component or file path; a repository with issues disabled is skipped. GHAS must be enabled for alerts, not for
  issues.
- **GitHub** (asset connector, no findings): Location `https://api.github.com` (GitHub.com and Enterprise Cloud
  only; Enterprise Server is not supported); Secret: a personal access token (fine-grained "Metadata: Read-only" on
  the repositories or the organization; classic `repo`, or `public_repo` for public only, plus `read:org`; SSO
  organizations need the token authorized). No other field. One record per repository the token can access,
  including through team membership, named after the repository; repositories of an organization go to a DefectDojo
  organization named after the GitHub organization's display name (not its login); personal repositories, or
  organizations without a display name, go to the default "GitHub Connector" organization. With Auto-Mapping off
  before the first Discover every repository becomes a NEW record and no asset is created. A deleted or
  inaccessible repository becomes MISSING on the next Sync. Repositories are resolved by URL and owner/name, not
  display name (changelog 3.4.300).

**Current state.** `PRO_CATALOG` lists `("github", "GitHub", "assets")` and `("github-security", "GitHub Advanced
Security", "findings")`, not available. OSS parsers: `dojo/tools/github_sast/parser.py` (`Github SAST Scan`, a JSON
list of code-scanning alerts as the REST API returns them; dedupe `vuln_id_from_tool, severity, file_path, line`,
`DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE`), `dojo/tools/github_vulnerability/parser.py` (`Github Vulnerability
Scan`, the GraphQL `repository { vulnerabilityAlerts }` response; `unique_id_from_tool` = the alert's node id;
dedupe `title, severity, component_name, vulnerability_ids, file_path`, `DEDUPE_ALGO_HASH_CODE`),
`dojo/tools/github_secrets_detection_report/parser.py` (`Github Secrets Detection Report Scan`, a JSON list of
secret-scanning alerts). No OSS parser reads GitHub issues. `dojo/github/` holds the OSS issue-push integration
(`GITHUB_Conf`), unrelated to pulling. `ai-sensei.md` ("Sensei repository connections") plans a separate
write-capable SCM client with its own per-repository token; both GitHub connectors' tokens are read-only and are
never reused there. Sensei's repository form may offer the GitHub asset connector's discovered repositories
(`FULL_NAME`) as a picker; the access token is still entered on the Sensei form.

**Build.**
1. New `dojo/pro/connectors/fetchers/github.py`:
   - `GitHubApi(ctx)`: REST base = the location; GraphQL URL `https://api.github.com/graphql`, or
     `https://<host>/api/graphql` for a `/api/v3` location; headers `Authorization: Bearer <token>`,
     `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`; `per_page=100` with
     `paginate_link`. `X-RateLimit-Remaining: 0` (403 or 429), or a secondary-limit 403 carrying `Retry-After`,
     raises `RateLimited(_("GitHub rate limit reached; the run resumes at the next schedule."))`; only then is a 403
     a rate limit.
2. **GitHub Advanced Security** (`github-security`, engine FETCH, `GitHubSecurityFetcher`):
   - Location default `https://api.github.com` (editable; help "https://api.github.com, or https://<host>/api/v3 for
     GitHub Enterprise Server."); secret help with the token permissions above; fields `organization`
     "Organization" (text, required), `issue_labels` "Issue Labels" (text), `issue_severity_labels` "Issue Severity
     Labels" (text, `validate` refuses an unknown severity and a label under two severities, as above),
     `default_issue_severity` "Default Issue Severity" (choice, default Medium).
   - `check()`: `GET /orgs/{organization}` (404: "The organization was not found or the token cannot see it."),
     `visible` = repositories counted by `discover()`'s first page.
   - `discover()`: `GET /orgs/{organization}/repos?type=all&per_page=100`, skipping `archived`; PROJECT record per
     repository: `vendor_id = str(id)`, `vendor_name = name`, attributes `REPO_ID, FULL_NAME, HTML_URL,
     DEFAULT_BRANCH, VISIBILITY, ORGANIZATION`. API calls use `FULL_NAME` refreshed by each discovery (renames).
   - Subtypes (scan types of the OSS parsers, so file uploads and syncs deduplicate):
     - `code_scanning` "Code Scanning" → `Github SAST Scan`: `GET /repos/{full_name}/code-scanning/alerts?
       state=open&per_page=100`; 403/404 (not rate limits) raise `FeatureDisabled(_("Code scanning is not enabled
       for %(repo)s."))`; `empty_report=b"[]"`.
     - `dependabot` "Dependabot" → `Github Vulnerability Scan`: GraphQL `query($owner: String!, $name: String!,
       $after: String) { repository(owner: $owner, name: $name) { url vulnerabilityAlerts(first: 100, after:
       $after, states: [OPEN]) { pageInfo { hasNextPage endCursor } nodes { id number state createdAt
       vulnerableManifestPath vulnerableRequirements dependabotUpdate { pullRequest { permalink } }
       securityVulnerability { severity package { name ecosystem } vulnerableVersionRange firstPatchedVersion {
       identifier } advisory { ghsaId summary description identifiers { type value } references { url }
       cvssSeverities { cvssV3 { score vectorString } } cwes(first: 10) { nodes { cweId } } epss { percentage
       percentile } } } } } } }`; all pages are written as one
       `{"data": {"repository": {"url": ..., "vulnerabilityAlerts": {"nodes": [...]}}}}`; a `FORBIDDEN` GraphQL error
       raises `FeatureDisabled`;
       `empty_report=b'{"data": {"repository": {"url": "", "vulnerabilityAlerts": {"nodes": []}}}}'`.
     - `secret_scanning` "Secret Scanning" → `Github Secrets Detection Report Scan`:
       `GET /repos/{full_name}/secret-scanning/alerts?state=open&hide_secret=true&per_page=100`, adding `"repository":
       {"full_name": ...}` to
       each alert (the per-repository endpoint omits it); 404 raises `FeatureDisabled`; `empty_report=b"[]"`.
     - `issues` "Issues" → fork parser `dojo/pro/connectors/parsers/github_issues.py` `GitHubIssuesParser`, scan
       type `GitHub:Issues - Connectors Import` (Pro's sub-scan-type), `option="issue_labels"` with no
       `option_value`, so it is on only while Issue Labels is set:
       `GET /repos/{full_name}/issues?state=open&labels=<issue_labels>&per_page=100` (GitHub applies every listed
       label), dropping items that have `pull_request`; a repository with `has_issues` false raises
       `FeatureDisabled`. The parser builds title, description (body, then repository, number, author, labels),
       severity (label map, highest wins, else Default Issue Severity), `date` = `created_at`, `url` = `html_url`,
       `unique_id_from_tool` = `node_id`, tags = the labels; no CWE, CVE, component or file path.
       `empty_report=b"[]"`.
   - Add the framework's `Pro:` dedupe block to `dojo/settings/settings.dist.py` with
     `"GitHub:Issues - Connectors Import": ["unique_id_from_tool"]` and
     `DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL`.
   - `custom_attribute_keys` as above.
3. **GitHub** (`github`, engine ASSETS, `GitHubRepositoriesFetcher` in the same module): location fixed
   `https://api.github.com`, `location_hosts=("api.github.com",)`, `default_organization="GitHub Connector"`,
   secret help with the token scopes above, record key label "Repository".
   - `discover()`: `GET /user/repos?per_page=100&affiliation=owner,collaborator,organization_member` (team
     repositories included), at most 50 pages; `GET /orgs/{login}` once per organization for its `name`. One ASSET
     record per repository: `vendor_id = str(id)`, `vendor_name` and `asset_name` = `name`,
     `fallback_asset_name` = `full_name` (two organizations' repositories of the same name), `description`,
     `organization_name` = the organization's `name` (empty for personal repositories or an organization without a
     display name, which then fall back to `default_organization`), tags `github:<owner login>` and
     `github:archived` when archived; attributes `REPO_ID, FULL_NAME, DESCRIPTION, HTML_URL, OWNER, OWNER_TYPE,
     VISIBILITY, ARCHIVED`.
   - `refresh_assets=True` (description and tags follow the repository).

**Done when.**
- `unittests/pro/test_connectors_github.py` passes against fixtures in `unittests/scans/pro/github/`:
  `test_ghas_discovery_skips_archived_repositories`, `test_code_scanning_imports_through_github_sast`,
  `test_dependabot_pages_graphql_into_github_vulnerability`, `test_secret_scanning_requests_hide_secret`,
  `test_disabled_family_is_skipped_not_resolved` (403/404), `test_rate_limit_is_not_feature_disabled`,
  `test_issues_need_issue_labels_and_exclude_pull_requests`, `test_issue_severity_labels_validation` (unknown
  severity and duplicate label refused), `test_closed_issue_resolves_and_reopened_issue_reopens_same_finding`,
  `test_ghes_location_uses_api_graphql`, `test_asset_discovery_follows_link_pagination`,
  `test_org_repos_go_to_org_display_name`, `test_same_named_repositories_map_by_full_name`,
  `test_personal_repos_go_to_github_connector_organization`,
  `test_auto_map_off_creates_no_asset`, `test_asset_sync_flags_missing_repos`, and `test_rate_limit_fails_cleanly`
  (the operation fails with the rate-limit message and nothing is marked MISSING or closed).
- Two tiles on `pro_connectors_upstream` are available (one under "Finding", one under "Asset");
  `pro_connectors_upstream_new` for `github-security` and `github` shows Pro's fields and help text in light and
  dark themes (the `github` form has a fixed location and no import field); `manage.py check` reports no
  `dojo/checks.py` error or warning for the new dedupe entry.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Never send the token to any host but the location: the GitHub asset spec's location is fixed; the GHAS location is
  editable for Enterprise Server, so changing it requires re-entering the secret (existing form rule).
- The OSS settings key `"Github Secrets Detection Report"` does not match the parser's scan type `Github Secrets
  Detection Report Scan`, so that scan type deduplicates with the legacy algorithm in OSS too; do not "fix" it in
  the fork block, which would change file-import behaviour.
- Dependabot alerts come from GraphQL because the OSS parser reads that shape; keep the selection set above in
  step with what `GithubVulnerabilityParser` reads.

## GitLab connectors

**Pro reference** (DefectDojo docs `connectors/toolreference/gitlab/#upstream-connector`; changelog 3.3.300).
Pro's catalog has one GitLab entry, `gitlab`, an asset connector; it imports no findings. Location:
`https://gitlab.com` or the base URL of a self-managed instance. Secret: a personal access token with the
`read_api` scope (a dedicated service account is recommended; the connector lists the projects that account is a
member of). Import Configuration: **Exclude Archived Projects** (off by default, editable later). Each project becomes
a record named after the project; projects pending deletion are left out; records are grouped into organizations by
GitLab namespace (a group or a user). With Exclude Archived Projects on, archived projects are left out of Discover
and Sync: a project mapped before it was archived becomes MISSING (its mapping and data kept), and a never-mapped
archived project disappears from the records list; turning it off returns MISSING records to GOOD and never-mapped
projects to NEW on the next Discover. A deleted project becomes MISSING rather than leaving a renamed asset.

**Current state.** `PRO_CATALOG` lists `("gitlab", "GitLab", "assets")`, not available. OSS has GitLab report
parsers (`dojo/tools/gitlab_sast`, `gitlab_dep_scan`, `gitlab_container_scan`, `gitlab_secret_detection_report`,
`gitlab_dast`, `gitlab_api_fuzzing`) used by the fork-only sub-part below, and no GitLab API client. GitLab
sign-in is not in this base (upstream removed its SSO stack); `identity.md` ("SSO core with OIDC and OAuth 2.0
providers") plans it, unrelated to this connector's token. `ai-sensei.md` ("Sensei repository connections") plans
its own write-capable `GitLabClient` with its own per-repository token; this connector's `read_api` token is never
reused there.

**Build.**
1. New `dojo/pro/connectors/fetchers/gitlab.py`: `GitLabApi(ctx)`: API base `<location>/api/v4`; header
   `PRIVATE-TOKEN: <token>` on every `get_json` call (a custom header survives a `requests` redirect, which is why
   the framework's `get_json` follows same-host redirects only); `paginate_link` over keyset pagination
   (`pagination=keyset&order_by=id&sort=asc`), at most 100 pages; `get_json` already maps 401 to `AuthError` and
   429 or `RateLimit-Remaining: 0` to `RateLimited`.
2. Spec `gitlab` (engine ASSETS, `GitLabProjectsFetcher`): location default `https://gitlab.com`,
   `normalize_location` strips a trailing `/` and a trailing `/api/v4`; secret help "A personal access token with
   the read_api scope. The connector lists the projects this account is a member of."; field `exclude_archived`
   "Exclude Archived Projects" (bool, default False).
   - `check()`: `GET /api/v4/user`; `visible` from the first projects page.
   - `discover()`: `GET /api/v4/projects?membership=true&per_page=100` (+ `archived=false` when excluded), leaving
     out projects with `marked_for_deletion_at` (or `marked_for_deletion_on`) set. One ASSET record per project:
     `vendor_id = str(id)`, `vendor_name = name`, `asset_name` = `name`, `fallback_asset_name` =
     `path_with_namespace` (the asset framework uses it when an asset named `name` is already mapped to another
     record; the fetcher never looks at assets); `organization_name = namespace.full_path`; description; tags
     `gitlab:<topic>` per topic; attributes `PROJECT_ID, PATH_WITH_NAMESPACE, NAMESPACE, NAMESPACE_KIND, WEB_URL,
     DESCRIPTION, DEFAULT_BRANCH, ARCHIVED, TOPICS`.
   - `prune_vanished_new=True` (the asset framework's flag): a never-mapped NEW record that discovery no longer
     returns is deleted, as Pro's records list does for archived projects; `_run_discovery` already turns a MISSING
     record found again back to GOOD.

**Done when.**
- `unittests/pro/test_connectors_gitlab.py` passes against fixtures in `unittests/scans/pro/gitlab/`:
  `test_discovery_follows_keyset_pagination`, `test_pending_deletion_projects_are_left_out`,
  `test_namespace_becomes_organization`, `test_exclude_archived_marks_mapped_missing_and_prunes_unmapped`,
  `test_turning_exclude_off_restores_good_and_new`, `test_deleted_project_becomes_missing`,
  `test_name_collision_falls_back_to_path_with_namespace`, and `test_private_token_not_sent_on_redirect`.
- The GitLab tile on `pro_connectors_upstream` is available under "Asset", and `pro_connectors_upstream_new`
  (`connections/upstream/new/gitlab`) shows the Exclude Archived Projects toggle in light and dark themes.
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- Self-managed GitLab is usually private: the [egress allowlist](#connector-egress-policy) decides whether it is
  reachable. `identity.md`'s SSO core asks the same question for GitLab sign-in with its own setting
  (`DD_PRO_SSO_ALLOWED_HOSTS`, an owner decision); neither setting widens the other.
- Sensei's GitLab `api_base_url` includes `/api/v4` (`https://gitlab.com/api/v4`); this connector's location does
  not. Strip or add the suffix if Sensei's repository form ever reuses this connector's records.

### GitLab security reports (fork-only)

**Pro reference.** None: Pro's catalog has no GitLab findings connector. This fork-only sub-part (like Vulners,
`oss_only=True`) imports the security reports GitLab CI already produces, through the OSS GitLab parsers. Build it
only when the owner confirms.

**Current state.** The OSS parsers read GitLab's security report JSON: `GitLab SAST Report` (`gitlab_sast`, which
implements `get_tests`, so its test type follows the report's scanner), `GitLab Dependency Scanning Report`
(`gitlab_dep_scan`), `GitLab Container Scan` (`gitlab_container_scan`), `GitLab Secret Detection Report`
(`gitlab_secret_detection_report`), `GitLab DAST Report` (`gitlab_dast`), `GitLab API Fuzzing Report Scan`
(`gitlab_api_fuzzing`).

**Build.**
1. Spec `gitlab-security` (display "GitLab Security Reports", engine FETCH, `oss_only=True`, same client and token;
   the token's user needs the Developer role to read reports published with `access: developer`); fields
   `exclude_archived`, `ref` "Branch" (blank: each project's default branch).
2. Records are project × security job: `discover()` finds each project's latest successful pipeline on the branch
   (`GET /api/v4/projects/{id}/pipelines?ref=<ref>&status=success&order_by=id&sort=desc&per_page=1`), lists its jobs
   (`GET /api/v4/projects/{id}/pipelines/{pipeline_id}/jobs?per_page=100`), and yields one PROJECT record per job
   whose `artifacts[]` has a `file_type` among `sast`, `dependency_scanning`, `container_scanning`,
   `secret_detection`, `dast`, `api_fuzzing` (`vendor_id = str(project id)`, `vendor_key_2 = job name`,
   `vendor_name = f"{path_with_namespace} / {job name}"`, attributes `PROJECT_ID, PATH_WITH_NAMESPACE, JOB_NAME,
   REPORT_TYPE`). Several records of one project map to the same asset.
3. Six subtypes, one per report type, with the OSS scan types above, each with the framework's
   `attribute="REPORT_TYPE"` and `attribute_value=<report type>`, so `map_record` creates only the subtype row that
   matches the record. `empty_report` is `{"version": "15.0.0", "vulnerabilities": []}`.
4. `fetch()`: the latest successful pipeline on the branch, the job with the record's name, then
   `GET /api/v4/projects/{id}/jobs/{job_id}/artifacts?file_type=<report type>` (the job-ID download with
   `file_type`, the documented way to reach report artifacts; confirm it against the target GitLab version and
   record a fixture). No such job, or an expired artifact, raises `FeatureDisabled` with the reason, so nothing is
   closed; discovery flags the record MISSING once the job stops appearing.

**Done when.**
- `unittests/pro/test_connectors_gitlab_security.py` passes: `test_discovery_yields_one_record_per_security_job`,
  `test_sast_report_imports_through_oss_parser`, `test_dependency_report_reimport_has_no_duplicates`,
  `test_expired_artifact_is_skipped_not_resolved`, and `test_only_the_matching_subtype_row_is_created`.
- The tile on `pro_connectors_upstream` shows "GitLab Security Reports" with an "Open-source build" note (like
  Vulners), and `pro_connectors_upstream_new` (`connections/upstream/new/gitlab-security`) shows Exclude Archived
  Projects and Branch; ruff, check and makemigrations are clean.

**Watch for.**
- `gitlab_sast` derives the test type from the report's scanner and the reimporter refuses a mismatched test type:
  one SAST job per record keeps one scanner per test.

## Cloudflare connector

**Pro reference** (DefectDojo docs `connectors/toolreference/cloudflare/`). Catalog `cloudflare` (finding
connector). Imports Security Center insights, the posture issues Cloudflare reports for an account and its zones
(e.g. a missing DMARC record, DNSSEC not enabled, a certificate problem). Location
`https://api.cloudflare.com/client/v4`. Secret: a Cloudflare API token (not the legacy Global API Key), created under
My Profile > API Tokens > Create Token; quickest with the "Read all resources" template, least privilege Zone > Zone >
Read on all zones plus account-level read access to Security Center. Minimum Severity optional; no Account ID needed:
accounts and zones are discovered from the token. Records: one per zone (domain) with open insights, plus one
account-level record for insights not tied to a zone. Only open (active, not dismissed) insights are imported;
insights resolved or dismissed in Cloudflare are mitigated on the next sync.

**Current state.** `PRO_CATALOG` lists `("cloudflare", "Cloudflare", "findings")` with the
`fa-brands fa-cloudflare` icon (`BRAND_ICONS`), not available. OSS: `dojo/tools/cloudflare_insights/parser.py`
`CloudflareInsightsParser`, scan type `Cloudflare Insights`, reads a JSON list of insight objects exactly as the
API returns them (`severity`, `issue_class`, `issue_type`, `subject`, `dismissed`, `resolve_text`, `payload`;
Moderate → Medium) or a CSV export; no dedupe entry (legacy algorithm). Fixtures in
`unittests/scans/cloudflare_insights/`.

**Build.**
1. New `dojo/pro/connectors/fetchers/cloudflare.py` `CloudflareFetcher`: header `Authorization: Bearer <token>`;
   `paginate_page` (`result_info.total_pages` on `/accounts` and `/zones`; the insights listing reports a total
   `result.count` instead, which the helper also handles); a response with `success: false` raises `FetchError`
   with the first `errors[].message`; 401/403 on `GET /user/tokens/verify` raise `AuthError`.
   - `check()`: `GET {location}/user/tokens/verify`, then `GET {location}/accounts?per_page=50`; `visible` = the
     number of accounts.
   - One listing per account per operation, cached on the fetcher:
     `GET {location}/accounts/{account_id}/security-center/insights?dismissed=false&per_page=1000&page=N`, items
     `result.issues`, keeping
     `status != "resolved"`; zones from `GET {location}/zones?account.id=<id>&per_page=50` for names.
   - `discover()`: one PROJECT record per zone that has insights (`vendor_id = f"zone:{zone_id}"`, `vendor_name` =
     zone name, attributes `ACCOUNT_ID, ACCOUNT_NAME, ZONE_ID, ZONE_NAME, SCOPE`), matched through
     `payload.zone_tag`; one TENANT record per account with insights that have no zone (`vendor_id =
     f"account:{account_id}"`, `vendor_name = f"{account name} (account)"`).
   - `fetch()`: the record's slice of the cached listing as a JSON list (the OSS parser's JSON branch).
2. Spec `cloudflare` (engine FETCH): location fixed `https://api.cloudflare.com/client/v4`,
   `location_hosts=("api.cloudflare.com",)`; secret help "A Cloudflare API token (not the Global API Key) with
   Zone > Zone > Read on all zones and read access to Security Center, or the Read all resources template.";
   Minimum Severity; one subtype, scan type `Cloudflare Insights` (OSS parser),
   `file_name="cloudflare-insights.json"`, `empty_report=b"[]"`; `custom_attribute_keys` as above;
   `missing_grace=timedelta(days=14)`
   (a zone whose insights are all resolved keeps its record, as for SCC).

**Done when.**
- `unittests/pro/test_connectors_cloudflare.py` passes against fixtures in `unittests/scans/pro/cloudflare/`:
  `test_discovery_creates_zone_and_account_records`, `test_listing_pages_until_the_reported_total`,
  `test_dismissed_and_resolved_insights_are_not_imported`, `test_resolved_insight_is_mitigated_next_sync`,
  `test_success_false_fails_the_record_and_closes_nothing`, and `test_global_api_key_style_secret_is_refused`
  (the verify call answers 401).
- The Cloudflare tile on `pro_connectors_upstream` is available under "Finding", and `pro_connectors_upstream_new`
  (`connections/upstream/new/cloudflare`) shows the fixed location, Secret with Pro's help text and Minimum
  Severity; ruff, check and makemigrations are clean.

**Watch for.**
- The OSS parser's legacy dedupe hashes title and description: keep the JSON objects exactly as the API returns
  them so a file upload of the same insights matches.
- Insights carry a `user_classification` (`false_positive`, `accept_risk`); the OSS parser ignores it, and this
  build does not map it either (status changes go through OSS helpers only).
- Account-owned API tokens verify at `/accounts/{account_id}/tokens/verify`, not `/user/tokens/verify`; confirm
  against a recorded response which call a token of each kind answers before treating a 401 as refused
  credentials.

## Connector Location Inventory (P8 8.5)

**Pro reference.** Captured read-only from the Pro demo (3.5.200-Pro, 2026-11-29, admin; every non-GET aborted, the
sign-in excepted) and from Pro's public docs:
- Feature Flags lists **Connector Location Inventory** (BETA, Experimental, on in the demo): "Let asset connectors
  populate Location inventory directly on their mapped asset, so cloud resources appear as Locations without waiting
  for a finding to reference them. Locations that disappear vendor-side are mitigated, never deleted."
- `https://docs.defectdojo.com/connectors/upstream/location_inventory/`: a cloud **asset** connector maps its
  account, project or subscription to an asset, and the instances, buckets, functions and databases inside it appear
  as Locations on that asset with an Active reference. Each sync carries the complete inventory: a resource that
  disappears vendor-side has its reference set to Mitigated (never deleted), a resource that comes back returns to
  Active, and a connector only ever transitions the references it created itself. No mapping triage per Location:
  the record's asset mapping is the only one. Volume protection: at most 10,000 locations per record
  (`DD_CONNECTORS_MAX_LOCATIONS_PER_RECORD`); a record over the ceiling fails its location sync loudly and the rest
  of the sync continues. Off by default (`DD_CONNECTORS_ASSET_LOCATIONS`), behind the flag and Locations (V3).
- `.../asset_modelling/locations/pro__locations_overview/`: cloud provider resource IDs (AWS ARN, Azure Resource ID,
  GCP Full Resource Name) arrive as Cloud Resource locations from cloud posture scans, and from asset connectors when
  Connector Location Inventory is on. Pro's route description for `/ui/location/cloud`: "Cloud resource locations:
  the cloud accounts and services findings were reported against."
- Connector settings: the demo's `connector_configs/all_configs` lists no location-inventory field for `wiz`
  (`client_id`, `client_secret`, `include_finding_types`, `tag_keys`), `github` (`secret`) or `gitlab` (`secret`,
  `exclude_archived`): there is no per-connector opt-in. The demo's Cloud Resources list is empty
  (`/api/vue/locations/?location_type=cloud` count 0), so no populated row or source column was seen.
- The Wiz, GitHub and GitLab tool references (`.../connectors/toolreference/{wiz,github,gitlab}/`) say nothing about
  location inventory. Wiz is a findings connector in Pro (one record per Wiz project plus a tenant record); GitHub
  and GitLab are asset connectors whose records are repositories and projects, and their docs list only repository
  metadata.

**What each connector records (fork).**
- **Wiz: built.** The cloud resources Wiz reported the record's open findings against, from data the sync already
  fetches: each Issue's `entitySnapshot` (`externalId`, `type`, `name`, `region`, `cloudPlatform`,
  `subscriptionExternalId`) and each Vulnerability Finding's `vulnerableAsset` (`providerUniqueId`, `type`, `name`,
  `region`, `cloudPlatform`, `subscriptionExternalId`). The value is the provider resource ID (`externalId` /
  `providerUniqueId`); a resource without one is not recorded. No extra request and no new scope (the existing
  `read:projects`, `read:issues`, `read:vulnerabilities`). Wiz's own inventory (`cloudResources` / Graph Search,
  which would list resources without findings) needs a resource-read scope beyond those three, so it is left out
  until the owner approves the extra scope.
- **GitHub, GitLab: nothing.** Pro records no locations for them (their records are repositories and projects, not
  cloud resources, and Pro's docs describe no inventory for them); recording a repository as a cloud resource would
  invent a location type. Their records keep appearing only as assets.
- **Google Cloud, Google Cloud SCC, GCP Artifact Analysis: unchanged.** Their projects keep coming from the records
  themselves (the fork's Cloud Resource Manager connector sees projects, not the resources inside them).

**Owner answers.** Q18: no feature flag. Pro's `DD_CONNECTORS_ASSET_LOCATIONS` deployment switch and per-flag opt-in
are not ported and there is no per-connector setting (Pro has none): a Wiz sync records its resources whenever it
runs; the Cloud Resources page shows them while Locations are on (`locations_enabled()`).

**Build (app `pro_connectors`, one migration).**
1. Model `ConnectorLocation` (side table, no OSS column): `record` (FK `UpstreamRecord`, CASCADE, the attribution:
   its connector is the source), `value` (provider resource ID, at most 2,048 characters), `value_hash` (sha256 of
   the value; unique with `record`), `name`, `resource_type`, `provider`, `region`, `account`, `status` (`active` /
   `mitigated`), `first_seen`, `last_seen`, `mitigated_at`. The asset is the record's current mapping, so a remap
   moves the record's locations with it, as it moves its Google Cloud project row.
2. Fetcher contract: `fetchers.base.DiscoveredLocation` and `Fetcher.locations(record) -> list | None` (None: the
   connector reports no inventory). `base.LocationInventory` collects per record while the fetch runs, keeping at
   most `MAX_LOCATIONS_PER_RECORD + 1` entries (`constants.MAX_LOCATIONS_PER_RECORD = 10_000`, read through
   `fetchers.base` so a test can patch it). Vendor strings are untrusted (P8 8.5 review): `base.location_value`
   refuses a value that is not a string, holds a NUL byte (PostgreSQL rejects it) or is longer than
   `LOCATION_VALUE_MAX`, and the inventory counts it as skipped; `base.location_text` keeps metadata only when it is a
   string, removes NUL bytes and cuts it to `LOCATION_METADATA_MAX` (the model's lengths). `WizFetcher` reads
   `entitySnapshot` / `vulnerableAsset` only when they are objects, and adds each Issue / Vulnerability Finding
   resource as it writes the row, through the existing `graphql_pages` (bounded pages, `WIZ_MAX_PAGES`; rate limits raise
   `RateLimited`, which defers the remaining records as before).
3. `services._run_fetch_sync`, after a record's subtypes: when no subtype of the record failed, `locations.reconcile(
   record, items, complete=...)`. A record whose fetch or import failed in any subtype (malformed page, rate limit,
   auth error, a parser or importer error after a complete fetch) changes nothing: it records nothing it read and
   mitigates nothing. A subtype turned off, or that the vendor reports disabled, is not a failure: what was read is
   recorded and nothing is mitigated. `complete` is True only when every enabled subtype of the record was fetched in
   this run. Reconcile cleans every item again (defence in depth), then, in one transaction, locks the record's row
   first (`SELECT ... FOR UPDATE`) so concurrent reconciles of one record run in turn, and records nothing (all
   counts 0) when the record was deleted meanwhile.
   Reconcile upserts each item (new: Active, `first_seen = last_seen = now`; seen again: Active, `last_seen = now`,
   `mitigated_at` cleared, metadata refreshed) and, only when `complete`, sets the record's other Active rows to
   Mitigated (`mitigated_at = now`). Nothing is ever deleted (only a record's deletion cascades). Over the ceiling:
   nothing changes for that record, `op.errors` gets "<record>: reported more than <max> cloud resources; its
   locations were left unchanged." and the sync goes on with the next record. `_run_asset_sync` calls the same
   reconcile (`complete=True`, discovery listed everything) for each mapped record found, when the fetcher reports an
   inventory; no asset fetcher does yet. Any other error writing a record's locations becomes the operation error
   "<record>: its cloud resources could not be recorded; they were left unchanged." and the sync goes on with the
   next record. Queries per record are a fixed number plus one per 1,000 new rows and per 500 changed rows.
   `op.summary["locations"]` counts added, seen, mitigated, reactivated and skipped.
4. Cloud Resources (`pro_cloud_resources`): the Google project rows as before, plus one row per connector location
   value on the viewer's assets (`record.product` in `get_authorized_products(Location_View)`, live), unioned into
   the one paginated, sortable, filterable list. A location row's Provider is the vendor's cloud platform, its
   Resource Type the vendor's type, its Sources the connectors that reported it (label "Wiz"), Assets the viewer's
   assets it is on, Active / Total Assets from the references' status, First / Last Seen from the references, and
   Overall Status Active while one of the viewer's references is Active. Its finding counts are shown as
   unavailable: the fork does not tie a finding to the resource it was reported against.

**Done when.** `unittests/pro/test_connectors_locations.py`, every HTTP call faked at `requests.Session.request` as a
table of expected requests (method, URL, auth header, body): Wiz Issue and Vulnerability resources recorded on the
record's asset with source attribution; a re-run adds nothing; a resource missing from a complete sync is Mitigated
and comes back Active; a sync with a subtype not fetched mitigates nothing; empty pages mitigate everything the
record had; rate limit, auth error, malformed GraphQL (with a new resource on the page read) and an import failure
after a complete fetch change nothing; NUL bytes and overlong values are dropped and metadata is cleaned, in the
inventory and in reconcile; a failed location write and the ceiling each fail only that record; reconcile locks the
record first and records nothing for a deleted record; non-object resources are ignored; Cloud Resources shows the
rows only to viewers of the asset (RBAC off and on, archived and deleted assets hidden, a remap followed) with counts
unavailable and vendor strings escaped; the page's query count does not grow with the number of locations; GitHub and
GitLab syncs record nothing.

**Not built.** Pro's inventory of resources without findings (Wiz `cloudResources`, needs a new scope); location
inventory for GitHub, GitLab and Google Cloud (see above); Pro's per-reference Location rows in the OSS Locations
tables, the Location Map's Cloud Resources region, and finding counts per resource.

## Black Duck connector

**Pro reference.** https://docs.defectdojo.com/connectors/toolreference/black_duck/ (read 2026-12-09): "Enter your
Black Duck hub URL in the **Location** field", "Enter the API token in the **Secret** field", "Optionally, set a
**Minimum Severity**"; no other options. The token is exchanged "for a short-lived bearer on each sync". "Each Black
Duck project becomes a Record." "By default the connector imports the project's **released** version (falling back to
its first version)", and "each vulnerable BOM component of that version becomes a finding, titled
`{vulnerability} in {component}:{version}`". The token is created under My Access Tokens > Create New Token with at
least read access. No severity mapping or rate limit is documented. Pro demo: not compared (no capture in this slice).

**Retired with the upstream 3.6.0 merge (2026-12-08), rebuilt natively (owner decision 2026-12-08, part 2).** The
pre-3.6.0 connector pulled through the OSS `dojo/tools/api_blackduck` importer (`blackduck.Client`), which upstream
removed with `Tool_Configuration` (6156006d0, #17149); one record per project version (record key Project Name, key 2
Version Name), scan type "BlackDuck API", `unique_id_from_tool` the advisory name alone. Reference for behaviour only;
nothing is re-added.

**Built as (native, after upstream 3.6.0).** Commit `feat(pro): Black Duck is a native Pro connector again (owner decision 2026-12-08)`.
- Spec `registry.SUPPORTED["blackduck"]`: `Engine.FETCH`, fetcher `dojo.pro.connectors.fetchers.blackduck.BlackDuckFetcher`,
  one subtype keyed `"default"` (the key pre-3.6.0 rows carry) with scan type "Black Duck - Connectors Import" and
  parser `dojo.pro.connectors.parsers.blackduck.BlackDuckConnectorParser`. Location is the server root
  (`normalize_blackduck_location`: trailing `/` and `/api` stripped, scheme lower-cased); `validate_blackduck_form`
  runs `base.https_root`: https only, a host and a valid port, no user info, query, fragment, backslash, whitespace or
  control character. No import fields (Pro has none); Minimum Severity is the framework's. Record key Project Name; key
  2 Version Name (optional; only pre-3.6.0 rows set it). Attributes `PROJECT_ID`, `PROJECT_NAME`. The secret is the API
  token, encrypted and write-only like every connector secret.
- API, all through `base.get_json` to the configured server only (no redirect off the host): `POST api/tokens/authenticate`
  with `Authorization: token <API token>` -> `bearerToken` (an answer without a `bearerToken` of 1-8,192 visible ASCII
  characters 0x21-0x7E (review follow-up 2026-12-09), or a 401, is an AuthError: "Black Duck did not accept the API token. Create a new API token and save it on the
  connector."); every other request sends `Authorization: Bearer <bearerToken>`. `GET api/projects` (Discover; check
  reuses its first page for the visible count), `GET api/projects?q=name:<name>` (the sync's lookup, exact name match),
  `GET api/projects/<id>/versions`, `GET api/projects/<id>/versions/<id>/vulnerable-bom-components` with
  `Accept: application/vnd.blackducksoftware.bill-of-materials-6+json`; each paged with `limit` (100) / `offset` up to
  `totalCount`. A `_meta.href` only supplies a project or version ID (read from its path; its host is never contacted;
  a version href must name the same project). Sources (accessed 2026-12-09): the Pro page above;
  https://github.com/blackducksoftware/hub-rest-api-python (`blackduck/Authentication.py`: the token exchange,
  `bearerToken`, `expiresInMilliseconds`; `blackduck/Client.py`: limit/offset paging, the bill-of-materials media type);
  the response shape of the removed OSS fixture `unittests/scans/api_blackduck/many_vulns.json` (6156006d0^). Black
  Duck's own REST API pages (documentation.blackduck.com) redirected to the site root and could not be read, so the
  endpoint paths, `q=name:` and the `-6` media type are taken from the client and the old importer, not the vendor
  reference. Not verified against a live Black Duck; fixtures are doc-derived (`unittests/scans/pro/blackduck/README.md`).
- Version: the record's Version Name when set; otherwise the first version listed with `phase` RELEASED, else the first
  version listed (Pro's rule; listing order is the API's, no `sort` is sent). No such project, no such version, or a
  project without versions raises RecordGone: the record goes MISSING and nothing is closed.
- Partial failure, as for every native connector: a page that fails, is not JSON, is not an object, lacks `items`,
  holds a non-object item, has a `totalCount` that is not a non-negative integer (or a bool), or comes back empty
  before `totalCount` is reached; an auth error; more than 10,000 vulnerable components ("...; the connector imports at
  most 10,000. Split the project version."), 1,000 versions or 10,000 projects (each cap counts the items actually
  returned as well as `totalCount`, so a page whose `totalCount` lies cannot carry more; review follow-up
  2026-12-09); or a component without a usable key
  raises before the import, so the record's test is not reimported and nothing is closed. A 429 whose Retry-After is a
  finite 0-60 s is retried up to twice inside the run's budget (`base.retry_after_seconds`); NaN, inf, negative, over
  60 s or an HTTP date re-raise RateLimited, which fails the record and defers the rest of the run. Reports go through
  `ReportBuffer` (50 MB / finding caps).
- Findings (every vendor value validated before the importer runs): title `<vulnerability> in <component>:<version>`
  (cut to 511 with "..."), severity CRITICAL/HIGH/MEDIUM/LOW -> Critical/High/Medium/Low, else Info;
  `unique_id_from_tool` = `<vulnerability>|<component id>/<component version id>[|<origin id>]`, refused (record
  fails) when the vulnerability name is empty or holds `|`, the `componentVersion` path has no readable IDs, or the key
  is over 500 characters, never truncated. The removed importer used the vulnerability name alone, so one advisory in
  two components collided into one finding. `component_name` (500) and `component_version` (100) cut to their columns;
  NUL bytes stripped; non-strings read as ""; `cwe` only from `CWE-<n>` with n in 1..2^31-1; vulnerability ids the
  advisory name and the related vulnerability's ID (each `[A-Za-z0-9][A-Za-z0-9._:-]{0,49}`); `publish_date` only from a
  string of at most 64 characters; Base/Overall Score in the description only when finite numbers a float can hold (an
  integer such as 10**400 is dropped, not an OverflowError; review follow-up 2026-12-09); remediation status,
  origin and source in the description. Every remediation status is imported (Pro's page and the old importer import
  every vulnerable component; REMEDIATION_COMPLETE / PATCHED / MITIGATED / IGNORED components are imported too, owner
  decision 2026-12-10 below). Dedupe: the Pro block in `settings.dist.py` gives "Black Duck - Connectors Import" `unique_id_from_tool`
  (hash fields `unique_id_from_tool`). A component that leaves the list is mitigated by the reimport.
- Connectors saved before 3.6.0 (`pro_connectors` 0015 kept label, location and secret; the dropped
  `Tool_Configuration` held only the authentication type "API", which the native connector does not need, so no option
  is asked for on edit): edit and sync work again; a location ending in `/` or `/api` is stored as the root on the next
  save; moving to another host needs the secret again (the framework's rule). Their records keep their Version Name, so
  each still syncs its version, and Discover (which lists projects with no version) keeps a version-pinned record
  present while its project is listed (`ConnectorSpec.key_2_pins_within_key_1`, read in `services._run_discovery`).
  The first native sync reimports into the record's existing "BlackDuck API" test: its old keys cannot match the new
  ones, so the Pro block gives the retired scan type `legacy` (title + severity, the titles are unchanged), which keeps
  the old findings that still exist and mitigates the rest. A finding whose severity changed in Black Duck is matched as
  new once (old one mitigated).
- Not built: bearer renewal inside one run (the token is exchanged once per operation; the client renews 5 minutes
  before `expiresInMilliseconds`, and an expired bearer fails the record with an auth error), the matched-files and
  upgrade guidance links, and a separate Test Connection button (Discover's token exchange runs in Celery).
- Owner decision 2026-12-10 ("match current capabilities in the Pro version"), commit `feat(pro): Black Duck version
  records yield to the project record of the same asset (owner decision 2026-12-10)`. Pro's page (above, read again
  2026-12-10) has one Record per project, imports "each vulnerable BOM component of that version" with no status
  filter, and has no version-pinned records and no migration note.
  - Remediated components (REMEDIATION_COMPLETE, PATCHED, MITIGATED, IGNORED): imported, as Pro imports every
    vulnerable BOM component. No code change.
  - First native sync of a pre-3.6.0 record: a finding whose severity changed in Black Duck is re-created once (the
    old one mitigated) by the legacy title+severity match. Accepted; Pro documents no migration.
  - Double import under auto-map: a pre-3.6.0 version record and the project record Discover adds, both mapped to one
    asset, would import the project twice. Pro has no version records, so a sync skips the version record (nothing
    fetched or imported; its old test, findings and state stay; `op.summary["skipped"]` and a warning "skipped: the
    project's own record imports into the same asset ...") while a record of the same project with no version maps
    to the same asset; mapped elsewhere it still syncs. `ConnectorSpec.key_2_yields_to_key_1` (Black Duck only), read
    in `services._run_fetch_sync`. Pro demo: not captured (its sign-in is a POST, which a read-only capture aborts).
- Tests: `unittests/pro/test_connectors_blackduck.py` (40 test methods) and the changed retired-keys check in
  `unittests/pro/test_connectors_upstream.py`.

## Bugcrowd connector

**Pro reference.** https://docs.defectdojo.com/connectors/toolreference/bugcrowd/ (read 2026-12-09): "Enter
`https://api.bugcrowd.com` in the **Location** field", "Enter your Bugcrowd API token in the **Secret** field. It is sent
as an `Authorization: Token` header"; options Minimum Severity, **Submission States** (all selected by default) and
**Skip Blocked Submissions** (off by default). "Each Bugcrowd **program** becomes a Record, and its submissions are
imported as findings with the Bugcrowd severity preserved." "Duplicate submissions are excluded." State mapping: New
active, not verified; Triaged active, verified; Unresolved ("To fix") active, verified; Resolved ("Fixed") inactive,
mitigated; Informational inactive; Not Applicable inactive, severity Info; Not Reproducible inactive, false positive;
Out of Scope inactive, out of scope; "Triaging" submissions are never imported. The page names the token's place as
"Organization settings > API credentials"; Bugcrowd's own page opens API Credentials from the profile menu
(https://tracker.bugcrowd.com/user/api_credentials). Pro demo: not compared (no capture in this slice).

**Retired with the upstream 3.6.0 merge (2026-12-08), rebuilt natively (owner decision 2026-12-08, part 3).** The
pre-3.6.0 connector pulled through the OSS `dojo/tools/api_bugcrowd` importer (`BugcrowdAPI`), which upstream removed
with `Tool_Configuration` (6156006d0, #17149): location fixed at https://api.bugcrowd.com, record key Program Code, key
2 Target (optional), scan type "Bugcrowd API Import", `unique_id_from_tool` the submission ID. Reference for behaviour
only; nothing is re-added.

**Built as (native, after upstream 3.6.0).** Commit `feat(pro): Bugcrowd is a native Pro connector again (owner decision 2026-12-08)`.
- Spec `registry.SUPPORTED["bugcrowd"]`: `Engine.FETCH`, fetcher `dojo.pro.connectors.fetchers.bugcrowd.BugcrowdFetcher`,
  one subtype keyed `"default"` (the key pre-3.6.0 rows carry) with scan type "Bugcrowd - Connectors Import" and parser
  `dojo.pro.connectors.parsers.bugcrowd.BugcrowdConnectorParser`. Location defaults to https://api.bugcrowd.com and is
  editable, as on Pro (`normalize_bugcrowd_location`: trailing `/` stripped, scheme lower-cased; `validate_bugcrowd_form`
  runs `base.https_root`: https only, a host and a valid port, no user info, query, fragment, backslash, whitespace or
  control character). Import fields: Submission States (`submission_states`, multichoice of the eight states, required,
  all by default) and Skip Blocked Submissions (`skip_blocked`, off). Record key Program Code; key 2 Target (optional,
  the target's name, as the old importer's `filter[target]`). Attributes `PROGRAM_ID`, `PROGRAM_CODE`, `PROGRAM_NAME`.
  The secret is the API token `<username>:<password>`, encrypted and write-only like every connector secret; the form
  (`validate_bugcrowd_token`) and the fetcher (`token_ok`, before anything is sent) accept only visible ASCII 0x21-0x7E,
  both parts non-empty, at most 900 characters, so a value never smuggles a header. `ConnectorSpec.parser_sets_status`
  (new, read in `services._run_fetch_sync`): the first import passes `active=None, verified=None` so the parser's
  state mapping stands (every other connector still imports with both forced on).
- Authentication is proven before anything is listed: `GET /organizations` must return at least one object of type
  `organization` with a Bugcrowd ID. A 401, a 403 (also Bugcrowd's answer to an address not on the token's allowlist),
  or an answer without one (as a server answering a caller it does not know with empty lists would give) is an
  AuthError: "Bugcrowd did not accept the API token, or this server's address is not on the token's allowlist. Create a
  new API token, in the form username:password, and save it on the connector." Nothing is then pulled, nothing closed, and Discover
  marks nothing missing.
- API, all through `base.get_json` to the configured server only (no redirect off the host), each request with exactly
  `Authorization: Token <username>:<password>` and `Accept: application/vnd.bugcrowd+json` (no `Bugcrowd-Version`: the
  token's pinned version applies, as Bugcrowd's versioning page now allows): `GET /organizations`, `GET /programs`
  (Discover; check reuses its first page for the visible count; the sync's lookup by exact `attributes.code`, stopping at
  the page that holds it), `GET /submissions` with `filter[program]=<code>`, `filter[duplicate]=false`,
  `include=target`, `sort=submitted-asc` (oldest first, so a submission arriving mid-run lands after the pages already
  read), plus `filter[target]=<name>` for a target-pinned record and `filter[blocked_by]=none` with Skip Blocked
  Submissions. Paged by the connector's own `page[limit]` (100) / `page[offset]` up to `meta.total_hits`; `links.next`
  and every other link in a response are never followed. Sources (accessed 2026-12-09): the Pro page above;
  https://docs.bugcrowd.com/api/getting-started/ (Token scheme, 60 requests a minute per IP, IP allowlists),
  https://docs.bugcrowd.com/api/headers/ (the required Accept header), https://docs.bugcrowd.com/api/usage/
  (`page[limit]` 0-100, `page[offset]` at most 9,900 before API version 2025-04-23, `links.next`, `include`,
  `filter[duplicate]`, `filter[blocked_by]`, relationship `meta.total_hits`), https://docs.bugcrowd.com/api/versioning/;
  the removed OSS importer (6156006d0^: `filter[program]` with the code, `filter[target]` with the name, the submission
  attributes). Bugcrowd's API reference, errors, pagination and rate-limit pages answered 404, so `GET /organizations`,
  `meta.total_hits` on a root listing, the 401/403/429 bodies and `sort=submitted-asc` follow the JSON:API conventions
  the readable pages describe and are not confirmed against a live server. Fixtures are doc-derived
  (`unittests/scans/pro/bugcrowd/README.md`).
- Each submission must be of the record's program (`relationships.program.data` = the program ID the lookup found)
  and, for a target-pinned record, of that target (`relationships.target.data`, resolved by type and ID through
  `included`, its `attributes.name` equal to the record's Target); a missing, null or malformed relationship fails the
  record before the import ("Bugcrowd returned a submission of another program/target for ...").
- Partial failure, as for every native connector: a page that fails, is not JSON, is not an object, lacks a `data`
  list, holds a non-object item or a non-list / non-object `included`, has a `meta.total_hits` that is not a
  non-negative integer (or a bool), or comes back empty before the total; an auth error; more than 10,000 submissions
  ("...; the connector imports at most 10,000. Pin the record to a target or narrow the Submission States.") or 10,000
  programs, counting the items actually returned as well as the total; a submission without a usable ID (type
  `submission`, ID `[A-Za-z0-9][A-Za-z0-9-]{0,63}`, attributes an object); or a state the connector does not know
  raises before the import, so nothing is closed. A 429 whose Retry-After is a finite 0-60 s is retried up to twice
  inside the run's budget; otherwise RateLimited fails the record and defers the rest. Reports go through
  `ReportBuffer`; the report keeps only the ID, the read attributes, the target name and the program code.
- Findings (every vendor value validated before the importer runs): title as on Bugcrowd (whitespace collapsed, cut to
  511 with "...", "Bugcrowd submission <id>" when empty); severity P1-P5 -> Critical/High/Medium/Low/Info from an
  integer 1-5 only (a bool, a huge or another value is Info); description = the submission's description, then
  Severity, State, Target, VRT, Bug URL and the tracker link
  (`https://tracker.bugcrowd.com/<program code>/submissions/<id>`, built here, also in `references`); mitigation the
  remediation advice; steps to reproduce the description, as the old importer; date from `submitted_at` only when a
  string of at most 64 characters; text fields NUL-stripped, non-strings "", description and advice cut to 10,000
  characters, the bug URL to 2,000; dynamic finding; `unique_id_from_tool` the submission ID. States as Pro's table;
  DefectDojo itself closes a false positive or out-of-scope finding (mitigated, not verified; `finding/helper.py`),
  as it did for the old importer. Triaging submissions and ones whose `duplicate` is true are left out; Submission
  States leave the others out. A submission that leaves the list or turns Resolved, Not Reproducible or Out of Scope is
  closed by the reimport; one that turns Informational or Not Applicable after it was imported open stays open (the OSS
  reimporter only closes on mitigated, false positive, out of scope or risk accepted; owner decision 2026-12-10 below). Dedupe: the Pro
  block in `settings.dist.py` gives "Bugcrowd - Connectors Import" `unique_id_from_tool` (hash fields
  `unique_id_from_tool`).
- Connectors saved before 3.6.0 (`pro_connectors` 0015 kept label, location and secret; options are empty): the edit
  form asks for Submission States (never assumed) and a sync is refused until they are saved ("Choose the Submission
  States on the connector's edit page before it can sync.", nothing sent); a location 0015 copied blank, or a move to
  another host, needs the secret again (the framework's rule). Their records keep their Target, and Discover (which
  lists programs only) keeps a target-pinned record present while its program is listed
  (`key_2_pins_within_key_1`). The first native sync reimports into the record's existing "Bugcrowd API Import" test:
  its keys are the same submission IDs, so a Pro line gives the retired scan type `unique_id_from_tool` and the old
  findings continue; the ones no longer listed are mitigated.
- Not built: Bug URL endpoints/locations (the old importer added the bug URL as an endpoint; here it is in the
  description only), monetary rewards and external issues, the `Bugcrowd-Version` pin, and a separate Test Connection
  button (Discover's token proof runs in Celery).
- Owner decision 2026-12-10 ("match current capabilities in the Pro version"), commit `test(pro): Bugcrowd
  Informational / Not Applicable follow Pro's documented mapping, closing only via reimport (owner decision
  2026-12-10)`. Pro's page (above, read again 2026-12-10):
  - Informational / Not Applicable: Pro's table (Informational inactive; Not Applicable inactive, severity Info) is
    what the first import does (`test_submission_states_map_as_pro_documents`). Pro documents "When a submission moves
    to a state outside the selection, the next sync closes its finding" and nothing for a submission imported open
    that later turns Informational or Not Applicable (Pro behaviour not determinable): kept, closing only via the
    reimport. It stays open until the state is left out of Submission States, when the reimport closes it
    (`test_informational_or_not_applicable_after_import_stays_open_until_deselected`). No code change.
  - Location: Pro says "Enter `https://api.bugcrowd.com` in the Location field", so it is editable, as built.
  - Bug URL as an endpoint or location: Pro documents none (not determinable); kept in the description. Pro demo: not captured (its sign-in is a POST, which a read-only capture aborts).
- Tests: `unittests/pro/test_connectors_bugcrowd.py` (50 test methods) and the changed retired-keys check in
  `unittests/pro/test_connectors_upstream.py`.

## Cobalt.io connector

**Pro reference.** https://docs.defectdojo.com/connectors/toolreference/cobalt_io/ (read 2026-12-09): "The Cobalt.io
connector uses the Cobalt.io API (v2)"; Location "https://api.cobalt.io (or your regional host, for example
https://api.us.cobalt.io)"; the Secret is a personal API token (Settings > API Tokens in Cobalt.io); "Optionally, enter
an Organization Token to pin the sync to a single organization", otherwise the connector "discovers every organization
your API token can access"; a separate Record for each asset. The page names the states valid_fix, wont_fix and
invalid as driving DefectDojo's status; no full state table, severity mapping or rate limit is given. The
`/toolreference/cobalt/` and `/cobaltio/` paths answered 404. Pro demo: not compared (no capture in this slice).

**Retired with the upstream 3.6.0 merge (2026-12-08), rebuilt natively (owner decision 2026-12-08, part 4).** The
pre-3.6.0 connector pulled through the OSS `dojo/tools/api_cobalt` importer (`CobaltAPI`), which upstream removed with
`Tool_Configuration` (6156006d0, #17149): location fixed at https://api.cobalt.io, a required Organization Token kept
in the `Tool_Configuration`'s `extras` (`registry._cobalt_build`), record key Asset ID, discovery of `GET /assets`,
scan type "Cobalt.io API Import", `Accept: application/vnd.cobalt.v1+json`, `GET /findings?limit=1000&asset=<id>` (one
page, no paging), `unique_id_from_tool` the finding ID. Reference for behaviour only; nothing is re-added.

**Built as (native, after upstream 3.6.0).** Commit `feat(pro): Cobalt.io is a native Pro connector again (owner decision 2026-12-08)`.
- Spec `registry.SUPPORTED["cobalt"]`: `Engine.FETCH`, fetcher `dojo.pro.connectors.fetchers.cobalt.CobaltFetcher`,
  one subtype keyed `"default"` (the key pre-3.6.0 rows carry) with scan type "Cobalt.io - Connectors Import" and parser
  `dojo.pro.connectors.parsers.cobalt.CobaltConnectorParser`. Location defaults to https://api.cobalt.io and is
  editable, as on Pro (`normalize_cobalt_location`: trailing `/` stripped, scheme lower-cased; `validate_cobalt_form`
  runs `base.https_root`: https only, a host and a valid port, no user info, query, fragment, backslash, whitespace or
  control character). The secret is the personal API token, encrypted and write-only like every connector secret; the
  form (`validate_cobalt_token`) and the fetcher (`token_ok`, before anything is sent) accept only visible ASCII
  0x21-0x7E, at most 900 characters, so a value never smuggles a header. No import fields: the organization pin is Pro's Organization Token, a second secret (owner
  decision 2026-12-10, below; the Organization ID field this section first described is gone). Record key
  Asset ID. Attributes `ASSET_ID`, `ASSET_TITLE`, `ORG_ID`, `ORG_NAME`. `parser_sets_status` (the first import keeps
  the parser's state mapping).
- **Organization Token (owner decision 2026-12-10).** As on Pro, the form asks for an optional Organization Token,
  stored as the connector's second secret (below); every organization's token is still read from `GET /orgs` on each
  run, in memory only, and goes only into the `X-Org-Token` header of that organization's `/assets` and `/findings`
  requests.
- Authentication is proven before anything is listed: `GET /orgs` (API token only, no `X-Org-Token`) must name at
  least one organization with a Cobalt.io ID and a token of 1-512 visible ASCII characters (organization tokens are
  given only to members). A 401, a 403, a malformed answer or one with none (as a server answering a caller it does
  not know with empty lists would give) is an AuthError: "Cobalt.io did not accept the API token. Create a new
  personal API token (Settings > API Tokens in Cobalt.io) and save it on the connector." Nothing is then pulled,
  nothing closed, and Discover marks nothing missing. A rate-limited 403 (`X-RateLimit-Remaining: 0`) defers the run
  instead. A pinned organization the token cannot see fails the run ("The API token cannot access the Cobalt.io
  organization <id>.") before anything is listed or marked missing.
- API, all through `base.get_json` to the configured server only (no redirect off the host), each request with exactly
  `Authorization: Bearer <token>`, `Accept: application/vnd.cobalt.v2+json` and, for an organization's data,
  `X-Org-Token`: `GET /orgs` (the proof), `GET /assets` (Discover, every organization or the pinned one; the sync's
  lookup by exact `resource.id`, stopping at the page that holds it), `GET /findings?asset=<id>`. Each listing sends
  `limit` (100) and is cursor-paged: the connector reads only the `cursor` query value of `pagination.next_page`,
  which must name the same listing and hold exactly one cursor of 1-512 visible ASCII characters not used before in
  that listing, and sends it with its own request; the host or other parameters in `next_page` and every `links` URL
  are never followed. Sources (accessed 2026-12-09): the Pro page above; https://github.com/cobalthq/cobalt-product-public-docs
  (`content/en/Cobalt-API/_index.md`: the personal API token, `X-Org-Token`; `get-organization-token.md`: `GET /orgs`,
  `data[].resource` {id, name, token}; `get-findings.md`: `GET /findings`, the v2 `Accept` header, the finding fields,
  `pagination.next_page` `/findings?cursor=...`); the removed OSS importer (6156006d0^: `GET /assets`, the `asset`
  and `limit` parameters, the states). https://docs.cobalt.io/api/ answered 429 and its generated v2 reference
  (`Documentation/v2.md` is a shortcode) could not be read, so `GET /assets` on v2, the `asset` and `limit`
  parameters on v2, the maximum `limit`, the error bodies, 429 and Retry-After are not confirmed against Cobalt's
  reference or a live server. Fixtures are doc-derived (`unittests/scans/pro/cobalt/README.md`).
- Records: Discover lists the assets of every organization the token can access (or the pinned one), one record per
  asset ID (an asset in two organizations is kept once), named by its title (NUL stripped, at most 200 characters, the
  ID when empty); an item whose resource is not an object or whose ID is not a Cobalt.io ID is skipped. A sync uses
  the record's `ORG_ID` (set by Discover), else the pinned organization, else searches every organization's assets
  (records saved before 3.6.0 have no attributes); a record whose `ORG_ID` is not the pinned organization fails ("...
  belongs to another Cobalt.io organization than the connector's Organization ID."), an asset no longer listed is
  RecordGone ("Cobalt.io has no asset <id> in <organization>."): the record goes MISSING and nothing is closed. A
  record whose key is blank or not a Cobalt.io ID is RecordGone at once, with no request.
- Each finding must be of the record's asset (`resource.asset_id` equal to the record key); a missing, null or other
  value fails the record before the import ("Cobalt.io returned a finding of another asset for ...").
- Partial failure, as for every native connector: a page that fails, is not JSON, is not an object, lacks a `data`
  list or a `pagination` object, holds a non-object item, has a `next_page` that is not a string or null, names
  another listing, has no cursor, two cursors, an odd or a repeated cursor, or comes back empty with a next page; an
  auth error; more than 10,000 findings ("Cobalt.io lists more than 10,000 findings for <record>; the connector
  imports at most 10,000."), 10,000 assets or 1,000 organizations, counted on the items actually returned (Cobalt.io
  reports no total, so the total-based rules of the other connectors (negative, bool or shrinking totals, an empty
  page before the total) have no counterpart here); a finding without a usable ID (resource an object, ID
  `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`); or a state the connector does not know raises before the import, so nothing is
  closed. A 429 whose Retry-After is a finite 0-60 s is retried up to twice inside the run's budget; otherwise
  RateLimited fails the record and defers the rest. Reports go through `ReportBuffer`; the report keeps only the ID,
  the read fields and the link. Every error leaves the fetcher as fixed text ("Cobalt.io answered <path> with HTTP
  <status>.", "Cobalt.io returned an unusable response from <path>.", "Authentication failed (<status>).", "Rate limit
  exceeded at Cobalt.io."), with no vendor body, header or redirect target and no chained exception.
- Findings (every vendor value validated before the importer runs): title as on Cobalt.io (whitespace collapsed, cut
  to 511 with "...", "Cobalt.io finding <id>" when empty); severity informational / low / medium / high / critical ->
  Info / Low / Medium / High / Critical from those lower-case strings only (anything else, a bool included, is Info);
  description = the finding's description, then State, Impact and Likelihood (integers 0-1,000 only, not bools; a
  huge number is dropped), Tag, Type, Pentest, Affected targets (strings only, at most 50, each 2,000), Severity
  justification and the Cobalt.io link; mitigation the suggested fix; steps to reproduce the proof of concept; text
  fields NUL-stripped, non-strings "", description, fix and proof cut to 10,000 characters; date from `created_at`
  only when a string of at most 64 characters; dynamic finding; `unique_id_from_tool` the finding ID. The link
  (`links.ui.url`, also in `references`) is kept only when it is an https URL of at most 2,000 visible ASCII
  characters on the configured server; it is shown, never requested. States as the removed importer: every state
  but valid_fix, invalid and out_of_scope active; new and triaging not verified; valid_fix mitigated, invalid false
  positive, out_of_scope out of scope, wont_fix risk accepted, duplicate marked duplicate. DefectDojo itself closes a
  false positive or out-of-scope finding (mitigated, not verified; `finding/helper.py`), as it did for the old
  importer. A finding that leaves the list or turns valid_fix, invalid or out_of_scope is closed by the reimport.
  Dedupe: the Pro block in `settings.dist.py` gives "Cobalt.io - Connectors Import" `unique_id_from_tool` (hash fields
  `unique_id_from_tool`).
- Diagnostics redaction (`dojo/pro/diagnostics/services.py`): a bearer value of any visible ASCII (before the narrower
  bearer rule, which stops at the first other character), an `X-Org-Token` header value, and a JSON `"...token":
  "..."` pair (an echoed `GET /orgs` answer).
- Connectors saved before 3.6.0 (`pro_connectors` 0015 kept label, location and secret; their Organization Token was
  in the dropped `Tool_Configuration` and is gone; options are empty): sync and Discover are refused until the
  organization is chosen ("Set the Organization ID on the connector's edit page (or tick All organizations for
  every organization the API token can access) and save it before the connector can run.", nothing sent); the edit form asks
  for it ("Not set for this connector yet: choose a value.", through the new `FieldSpec.ask_if_missing`, read in
  `UpstreamConnectorForm`); since the review follow-ups (2026-12-09) a blank Organization ID is saved only with the "All organizations" box ticked (`FieldSpec.blank_choice_label`; an ID with the box is refused too), so saving the form for another reason never chooses every organization. A location 0015 copied blank, or a move to
  another host, needs the secret again (the framework's rule). Their records have no `ORG_ID`, so a sync finds the
  asset in the pinned organization or searches every organization; Discover then sets the attributes. The first native
  sync reimports into the record's existing "Cobalt.io API Import" test: its keys are the same finding IDs, so a Pro
  line gives the retired scan type `unique_id_from_tool` and the old findings continue; the ones no longer listed are
  mitigated.
- Not built: endpoints or locations from `affected_targets` (the old importer added them; here they are in the
  description only), `last_status_update` from the log, labels, attachments, pentests as records, and a separate Test
  Connection button (Discover's token proof runs in Celery).
- Owner decision 2026-12-10 ("match current capabilities in the Pro version"), commit `feat(pro): Cobalt.io asks for
  Pro's Organization Token, a second encrypted write-only secret (owner decision 2026-12-10)`. Pro's page (above, read
  again 2026-12-10): "Optionally, enter an Organization Token to pin the sync to a single organization. When left
  blank, DefectDojo syncs every organization the personal API token can access."
  - Form: the Organization ID field is gone; an optional Organization Token (password input, never rendered back, at
    most 512 visible ASCII characters, `registry.validate_cobalt_org_token`) takes its place.
  - Storage: `UpstreamConnector.secret_2` (encrypted with `dojo_crypto_encrypt`, `editable=False`, excluded from the
    admin), migration `pro_connectors` `0016_connector_secret_2` (rollback: `migrate pro_connectors
    0015_connector_label_location_off_tool_configuration`). Framework: `ConnectorSpec.secret_2`,
    `secret_2_blank_choice_label`, `secret_2_blank_option`, `secret_2_blank_chosen`, `SecretSpec.stored_help`,
    `FetchContext.secret_2` (decrypted in memory only), `UpstreamConnectorForm` fields `secret_2` and `secret_2__all`,
    `services._save_secret_2`. Blank keeps a stored token; the "All organizations" box removes it (a token and the box
    together are refused); a new connector saved blank syncs every organization (`options["all_organizations"]`), as
    on Pro; moving to another host needs the API token and the Organization Token again.
  - Run: `GET /orgs` still proves the API token first; the pin is the one organization whose listed token equals the
    stored one (`hmac.compare_digest`); none, or more than one, fails the run before anything is listed or marked
    missing ("The API token cannot access the Cobalt.io organization of the Organization Token."). A record of another
    organization than the pinned one fails before any asset or finding is read ("... than the connector's
    Organization Token.").
  - Connectors with no choice (saved before 3.6.0) are still refused until the edit form saves a token or ticks All
    organizations ("Set the Organization Token on the connector's edit page (or tick All organizations ...)"). Ones
    this fork saved with a blank Organization ID keep syncing every organization; ones pinned by an Organization ID
    must choose again (their pin has no token).
  - Affected targets as endpoints or locations: Pro documents none (not determinable); kept in the description.
  - States: Pro names valid_fix, wont_fix and invalid as driving the status but gives no table (not determinable for
    wont_fix and duplicate); kept: wont_fix risk accepted, duplicate a duplicate, both set on the parsed finding and
    applied only by the OSS importer and reimporter (no direct status write). Pro demo: not captured (its sign-in is a POST, which a read-only capture aborts).
- Tests: `unittests/pro/test_connectors_cobalt.py` (56 test methods, with `CobaltReviewFollowupsTest` and
  `CobaltOrganizationTokenTest`) and the changed retired-keys check in `unittests/pro/test_connectors_upstream.py`.

## Edgescan connector

**Pro reference.** https://docs.defectdojo.com/connectors/toolreference/edgescan/ (read 2026-12-09, page labelled
3.6.0): "The Edgescan connector uses the Edgescan REST API to import open vulnerabilities across your whole Edgescan
account. DefectDojo enumerates every Edgescan **asset** and creates a Record for each one, then imports that asset's
open vulnerabilities as findings — there is no per-asset configuration." Location `https://live.edgescan.com` "for the
standard hosted platform, or your tenant's host"; the Secret is an API token (Account settings > API tokens, shown
only once) "sent as the `X-API-TOKEN` header"; the only option is Minimum Severity; severity "mapped from Edgescan's
numeric scale (1–5) to DefectDojo's Info–Critical"; "CVE references, the CWE, and a CVSS v3 vector are included where
Edgescan provides them". The page gives no dedupe key, status mapping, endpoints, paging or rate limit. Pro demo: not
compared (no capture in this slice).

**Retired with the upstream 3.6.0 merge (2026-12-08), rebuilt natively (owner decision 2026-12-08, part 5).** The
pre-3.6.0 connector pulled through the OSS `dojo/tools/api_edgescan` importer (`EdgescanAPI`), which upstream removed
with `Tool_Configuration` (6156006d0, #17149): location default https://live.edgescan.com, the API key as
`X-API-TOKEN`, an optional Opened After date kept in the `Tool_Configuration`'s `extras` (`{"date": ...}`, sent as
`c[date_opened_after]`), record key "Asset IDs" (one asset ID or several separated by commas, sent as
`c[asset_id_in]`), no discovery, scan type "Edgescan Scan", one unpaged `GET /api/v1/vulnerabilities/export.json?...
&c[status]=open`, severity 1-5 -> Info..Critical, `unique_id_from_tool` the vulnerability ID, CWEs, CVEs, the CVSS v3
vector, endpoints from `location`, tags from `asset_tags`. Reference for behaviour only; nothing is re-added.

**Built as (native, after upstream 3.6.0).** Commit `feat(pro): Edgescan is a native Pro connector again (owner decision 2026-12-08)`.
- Spec `registry.SUPPORTED["edgescan"]`: `Engine.FETCH`, fetcher `dojo.pro.connectors.fetchers.edgescan.EdgescanFetcher`,
  one subtype keyed `"default"` (the key pre-3.6.0 rows carry) with scan type "Edgescan - Connectors Import" and parser
  `dojo.pro.connectors.parsers.edgescan.EdgescanConnectorParser`. Location defaults to https://live.edgescan.com and
  is editable, as on Pro (`normalize_edgescan_location`: trailing `/` stripped, scheme lower-cased;
  `validate_edgescan_form` runs `base.https_root`: https only, a host and a valid port, no user info, query, fragment,
  backslash, whitespace or control character; a trailing `/api` is dropped by the fetcher). The secret is the API
  token, encrypted and write-only like every connector secret; the form (`validate_edgescan_token`) and the fetcher
  (`token_ok`, before anything is sent) accept only visible ASCII 0x21-0x7E, at most 900 characters, so a value never
  smuggles a header. No import fields: Pro's only option is Minimum Severity (the Opened After field this section first
  described was removed by the owner decision 2026-12-10, below). Record key Asset ID. Attributes `ASSET_ID`, `ASSET_NAME`.
- Authentication is proven before anything is listed or written. Edgescan's guides document no endpoint that names
  the caller (`api/v1/users.json`, which the XSOAR integration calls, is an account user listing whose permission is
  not documented), so the proof is the asset listing itself: the first `GET /api/v1/assets.json` page of the run must
  be a well-formed listing (an object with an `assets` list of objects and a non-negative integer `total`) holding at
  least one asset with an Edgescan ID (an integer 1..10^12 - 1, not a bool). A 401, a 403 (Edgescan answers every
  unauthorized action with 403), a malformed first page or one with no usable asset (as a server answering a caller
  it does not know with empty lists would give) is an AuthError: "Edgescan did not accept the API token. Create a new
  API token (Account settings > API tokens in Edgescan) and save it on the connector." Nothing is then pulled,
  nothing closed, and Discover marks nothing missing. A rate-limited 403 (`X-RateLimit-Remaining: 0`) defers the run
  instead. Consequence: an account with no asset at all cannot run the connector (it would have nothing to import).
- API, all through `base.get_json` to the configured server only (no redirect off the host), each request with exactly
  `X-API-TOKEN: <token>` and `Accept: application/json`: `GET /api/v1/assets.json` (the proof, Discover, and the
  sync's lookup by exact ID, stopping once every asset the record names is seen) and
  `GET /api/v1/vulnerabilities.json?c[asset_id]=<id>&c[status]=open` (`c[asset_id_in]=<id>,<id>` for a record of
  several assets). Every listing sends `l` (100), `o` (the
  offset) and `s[id]=asc` (a stable order) and pages up to the listing's `total`; no link or URL in a response is
  followed. Sources (accessed 2026-12-09): Edgescan API Guide v1.3
  (https://live-cdn.edgescan.com/docs/api-guide-latest.pdf, PDF created 2019-09-17: the API root, `X-API-TOKEN`
  (HTTP Basic with the token as the password is the guide's preferred method; Pro and the removed importer use the
  header), 403 "Unauthorized", the endpoint table, `{"total", "count", "assets" | "vulnerabilities"}`, integer IDs,
  `c[asset_id]`, `c[asset_id_in]`, `c[status]`, `c[date_opened_after]`, `limit`); Edgescan Advanced API Guide v1.8
  (https://s3-eu-west-1.amazonaws.com/live-cdn-content/docs/advanced-api-guide-latest.pdf, created 2019-09-17: `l`,
  `o` and `s[<field>]` on index endpoints, "Total is the total number of events which match your request regardless
  of the number returned if limiting or offsetting the request"); the Pro page above; the XSOAR integration
  (github.com/demisto/content `Packs/Edgescan/Integrations/Edgescan/Edgescan.py` at 7e3db051b: `X-API-TOKEN`, `l`/`o`
  paging with `total`); the removed OSS importer (6156006d0^). Not confirmed against Edgescan's reference or a live
  server: the maximum page size, `s[id]` as a sort key, rate limits, 429 and Retry-After, and whether the index (as
  opposed to `vulnerabilities/export.json`, which the removed importer read unpaged) carries `description`,
  `remediation`, `cwes` and `cves` (the guide's index examples omit them; the parser reads them when present).
  Fixtures are doc-derived (`unittests/scans/pro/edgescan/README.md`).
- Records: Discover lists every asset the token can see, one record per asset ID, named by its name (NUL stripped, at
  most 200 characters, the ID when empty); an asset whose ID is not an Edgescan ID is skipped. A sync looks each asset
  the record names up by exact ID; one no longer listed is RecordGone ("Edgescan has no asset <id>."): the record
  goes MISSING and nothing is closed. A record key that is blank, not digits, longer than 12 digits, names more than
  50 assets, or has an empty part ("60,") is RecordGone at once, with no request.
- Each vulnerability must be of one of the record's assets (`asset_id` an Edgescan ID equal to one the record names)
  and open (`status == "open"`); a missing, null, other or non-integer `asset_id`, or another status, fails the
  record before the import ("Edgescan returned a vulnerability of another asset for ...", "... that is not open for
  ..."). The status check also catches a server that ignored the `c[status]` filter.
- Partial failure, as for every native connector: a page that fails, is not JSON, is not an object, lacks its list,
  holds a non-object item, has no `total` or a negative, bool or non-integer one, comes back empty before the first
  page's total, or reports a total below what was already read; an auth error; more than 10,000 vulnerabilities
  ("Edgescan reports <n> open vulnerabilities for <record>; the connector imports at most 10,000.") or 10,000 assets,
  counted on the total and on the items actually returned; a vulnerability without a usable ID: each raises before
  the import, so nothing is closed. A 429 whose Retry-After is a finite 0-60 s is retried up to twice inside the run's
  budget; otherwise RateLimited fails the record and defers the rest. Reports go through `ReportBuffer`; the report
  keeps only the ID, the asset and the read fields. Every error leaves the fetcher as fixed text ("Edgescan answered
  <path> with HTTP <status>.", "Edgescan returned an unusable response from <path>.", "Edgescan returned an
  unexpected response from <path>.", "Authentication failed (<status>).", "Rate limit exceeded at Edgescan."), with
  no vendor body, header or redirect target and no chained exception.
- Findings (every vendor value validated before the importer runs): title the vulnerability name (whitespace
  collapsed, cut to 511 with "...", "Edgescan vulnerability <id>" when empty); severity 1-5 -> Info / Low / Medium /
  High / Critical from those integers only (anything else, a bool included, is Info); description = Edgescan's
  description, then Status, Location (2,000), Layer, Label (500 each), Risk and Threat (integers 0-1,000 only, not
  bools; a huge number is dropped), CVSS score (a finite 0-10); mitigation the remediation; text fields NUL-stripped,
  non-strings "", description and remediation cut to 10,000 characters; CWE the first `CWE-<n>` string of `cwes`
  (`unsaved_cwes` all of them, at most 50 read), CVEs the `CVE-YYYY-N` strings of `cves` (at most 50), the CVSS v3
  vector only when `cvss_version` is 3 and the `cvss` library parses it (cleaned, at most 117 characters); date from
  `date_opened` only when a string of at most 64 characters; active dynamic finding, verified as every non-status
  connector import; `unique_id_from_tool` the vulnerability ID as text. A vulnerability that closes leaves the open
  listing, so the reimport mitigates its finding. Dedupe: the Pro block in `settings.dist.py` gives "Edgescan -
  Connectors Import" `unique_id_from_tool` (hash fields `unique_id_from_tool`).
- Diagnostics redaction (`dojo/pro/diagnostics/services.py`): an `X-API-TOKEN` header value of any visible ASCII
  (the generic key=value rule stops at a quote, comma or semicolon); a JSON `"X-API-TOKEN": "..."` pair is covered by
  the existing `"...token": "..."` rule.
- Connectors saved before 3.6.0 (`pro_connectors` 0015 kept label, location and secret; their Opened After date was
  in the dropped `Tool_Configuration` and is gone; options are empty): since the owner decision 2026-12-10 (below)
  they sync and discover as they are; the edit form asks for nothing. (Until then a sync was refused until an Opened
  After date or an "Any date" box was saved.) A location 0015
  copied blank, or a move to another host, needs the secret again (the framework's rule). Their records keep their
  key: one asset ID, or several separated by commas (synced together into the record's one test, each looked up,
  `c[asset_id_in]`); records have no attributes until Discover. The first native sync reimports into the record's
  existing "Edgescan Scan" test: its keys are the same vulnerability IDs, so a Pro line gives the retired scan type
  `unique_id_from_tool` (it lost its OSS dedupe line in 3.6.0) and the old findings continue; the ones no longer
  open are mitigated.
- Not built: endpoints or locations from `location` (the old importer added them; here it is in the description),
  tags from `asset_tags`, `date_closed`, annotations, the vulnerability detail and definition endpoints, HTTP Basic
  authentication, and a separate Test Connection button (Discover's token proof runs in Celery).
- Tests: `unittests/pro/test_connectors_edgescan.py` (54 test methods since 2026-12-10) and the rewritten
  retired-catalog check in `unittests/pro/test_connectors_upstream.py`.
- Review follow-ups (2026-12-09), commit `fix(pro): Edgescan lists assets once per run, refuses a token revoked
  mid-run, keeps multi-asset records present (review follow-ups)`:
  - The proof holds for every asset listing, not only the run's first: each listing's first page must name a usable
    asset, or the run fails with the token message (never RecordGone, so no record goes MISSING because a revoked
    token is answered with an empty list). A 403 that is not rate-limited on any later request (an asset page or a
    record's vulnerabilities) is the token message too, an AuthError that ends the run.
  - A sync lists the assets once: the listing is read only as far as the records need (a record whose assets were
    already named makes no asset request) and the IDs it named are kept for the run, so a run costs at most one pass
    over the listing instead of one per record; each record is still checked against it (RecordGone when the whole
    listing does not name one of its assets). A listing that fails is dropped and read again from its first page,
    which proves the token again, by the next record that needs an asset not yet named.
  - Discover: a record keyed by several assets ("60,61", saved before 3.6.0) is present while Discover lists each of
    them; it is never marked MISSING then, and one already MISSING comes back GOOD. Framework hook
    `ConnectorSpec.vendor_id_parts_separator` (Edgescan sets `","`; read by `services._all_parts_listed` in Discover,
    the counterpart of `key_2_pins_within_key_1`); a record with a part Discover does not list goes MISSING as before.
  - IDs: `parsers.edgescan.ID_MAX` is 10^12 - 1 and the fetcher's `ID_DIGITS` is derived from it (12), so Discover
    never creates a record (an asset ID of 10^12) that the sync would refuse as unusable.
  - CWE: `CWE-0` (any number of zeros) is no CWE and is left out; the finding's CWE is the first `CWE-<n>` with n > 0.
- Owner decision 2026-12-10 ("match current capabilities in the Pro version"), commit `feat(pro): Edgescan matches
  Pro: no Opened After option; review tidy-ups (owner decision 2026-12-10)`. Pro's page (above, read again
  2026-12-10): Location, Secret and Minimum Severity only; "every open vulnerability on that asset is imported as a
  finding"; no status, date or location mapping.
  - Opened After: removed from the form and the spec (`import_fields=()`); no "Any date" gate. A date a connector
    stored earlier (in `options["opened_after"]`) is ignored, never sent as `c[date_opened_after]`, and dropped by
    the connector's next save.
  - Login proof: kept (the first page of every asset listing must name a usable asset); Pro documents no other.
  - Vulnerability locations as endpoints or locations: Pro documents none (not determinable); kept in the description.
  - Review tidy-ups: a listing that fails part-way also forgets the asset IDs it named, so the next record lists again
    from the first page (which proves the token again); a 401 after the proof is the token message, as a 403 is
    (no longer "Authentication failed (401)."); a record with a non-empty second key is RecordGone with no request
    (Edgescan records have none); regression tests for the keys "60,", "60,,61", "," and a second key (sync sends
    nothing and the record goes MISSING; Discover never keeps them present). Pro demo: not captured (its sign-in is
    a POST, which a read-only capture aborts).

## Later connectors

**Pro reference.** The rest of Pro's catalog (`registry.PRO_CATALOG`; setup per tool at
`https://docs.defectdojo.com/connectors/toolreference/<tool>/`). Each is added later on the
[connector framework](#connector-framework-native-finding-connectors) as one registry spec plus one fetcher (and a
fork parser only when no OSS parser fits), with the same Pro reference / Done when discipline as the target
connectors.

**Current state.** Grouped by how much of the work OSS already holds:
- **Pullable today through the OSS API importers** (engine OSS_API, `registry.SUPPORTED`): Black Duck (`blackduck`),
  Bugcrowd (`bugcrowd`), Cobalt.io (`cobalt`), Edgescan (`edgescan`), plus the fork-only Vulners (`vulners`). Open
  work: [Discovery for Bugcrowd and Edgescan](#discovery-for-bugcrowd-and-edgescan). Since the upstream 3.6.0 merge
  (2026-12-08) this group no longer exists: SonarQube, Black Duck, Bugcrowd and Cobalt.io are native connectors
  again ([Black Duck connector](#black-duck-connector), [Bugcrowd connector](#bugcrowd-connector),
  [Cobalt.io connector](#cobaltio-connector), [Edgescan connector](#edgescan-connector)); Vulners is gone.
- **OSS already has a parser that mirrors Pro's connector** (its scan type, or a comment in the parser, says so;
  the fetcher only has to produce that parser's input): 42Crunch (`fortytwocrunch`), AccuKnox (`accuknox`), Action1
  (`action1`), Akto (`akto`), Automox (`automox`), Beagle Security (`beagle`), BigID (`bigid`), Bright Security
  (`bright`), Calico Cloud (`calicocloud`), Codacy (`codacy`), CrowdStrike Falcon (`crowdstrike_spotlight`), Datadog
  (`datadog`), DeepSource (`deepsource`), Microsoft Defender for Cloud (`defender_for_cloud`), Detectify
  (`detectify`), Dragos (`dragos`), Elastic Security (`elastic_security_cnvm`, `elastic_security_detections`,
  `elastic_security_posture`), Endor Labs (`endorlabs`), Escape (`escape`), Fairwinds Insights (`fairwinds`), Finite
  State (`finitestate`), Fleet (`fleet_policies`, `fleet_vulnerabilities`), FOSSA (`fossa`), GitGuardian
  (`gitguardian`), Group-IB ASM (`groupib`), HackerOne (`hackerone`), Halo Security (`halosecurity`), HiddenLayer
  (`hiddenlayer`), Holm Security (`holm_security`), Rapid7 InsightAppSec (`insightappsec`), Intigriti
  (`intigriti`), Intruder (`intruder`), Klocwork (`klocwork`), Lacework / FortiCNAPP (`lacework`), NetRise
  (`netrise`), Nightfall AI (`nightfall`), NowSecure (`nowsecure`), Nozomi Networks (`nozomi`), Ostorlab
  (`ostorlab`), Parasoft DTP (`parasoft`), Probely (`probely`), Quay (`quay`), Qwiet AI (`qwiet`), Socket
  (`socket`), SOOS (`soos`), Uptycs (`uptycs`), Vanta (`vanta`), CyberArk Certificate Manager (`venafi`),
  Vulnerability Manager Plus (`vmanplus`), Wallarm (`wallarm`), YesWeHack (`yeswehack`), Zimperium (`zimperium`)
  (parser directories under `dojo/tools/`).
- **Other finding connectors** (check `ls dojo/tools` for a file parser of the tool's export first): Acunetix 360,
  Aikido Security, Akamai, Alert Logic, Anchore Enterprise, AppCheck, Aqua Security, Aqua Supply Chain, Black Duck
  Continuous Dynamic, Burp Suite Enterprise, Censys, Checkmarx One, Chef Automate, CI Fuzz, Contrast, Palo Alto
  Cortex Cloud, Palo Alto Cortex XDR, Palo Alto Cortex XSIAM, Palo Alto Cortex XSOAR, Coverity, Cyberwatch, Cycode,
  CyCognito, Data Theorem, Deepfence ThreatMapper, Microsoft Defender, Dependency-Track, Docker Scout, Fortify,
  Harbor, HCL AppScan, Have I Been Pwned, ImmuniWeb, InsightCloudSec, IriusRisk, JFrog XRay, Jit, Kenna Security
  (Cisco Vulnerability Management), Kubescape, Mayhem, Mend, MobSF, NeuVector, Nuclei (ProjectDiscovery Cloud),
  OpenVAS / Greenbone, Orca Security, Picus Security, PingCastle, Promptfoo, Prowler, Qualys, Qualys TotalAppSec,
  Rapid7 InsightVM, Rapid7 InsightVM - Cloud Instance, Red Hat Satellite, Scantist, Security Hub, Semgrep, Shodan,
  Snyk, Sonatype IQ, ReversingLabs Spectra Assure, StackHawk, Sysdig Secure, Tenable Vulnerability Management,
  Tenable Web App Scanning, Trivy Operator, TruffleHog, Trustwave Fusion, Veracode, Wazuh, WebInspect Enterprise,
  Zora.
- **Other asset connectors** (engine ASSETS): Microsoft Azure (`azure`), Azure DevOps (`azuredevops`), Bitbucket
  (`bitbucket`), JSM Assets (`jsmassets`), runZero (`runzero`; Pro can also import its vulnerabilities as
  findings), ServiceNow CMDB (`servicenowcmdb`).

**Build.** Per connector, in the order the owner chooses:
1. Read the tool's documentation page and the vendor's API reference; record sanitized responses under
   `unittests/scans/pro/<tool>/`.
2. Pick the scan type by the framework's rule (an OSS parser first; a mirroring parser above means the fetcher
   writes exactly what that parser reads).
3. Add the spec to `registry.SUPPORTED` (engine, location, secret spec, fields, `custom_attribute_keys`, subtypes)
   and the fetcher in `dojo/pro/connectors/fetchers/<tool>.py`; tests in `unittests/pro/test_connectors_<tool>.py`
   covering discovery, first import, reimport without duplicates, a disabled or failing subtype closing nothing,
   and the secret never rendered.
4. Worked example of a report-fetch connector, Dependency-Track (`dependency-track`; Pro `custom_attribute_keys`
   `["PROJECT_ID", "PROJECT_NAME"]`): header `X-Api-Key: <secret>` (custom header: no redirects); `check()` and
   `discover()` page `GET {location}/api/v1/project?pageNumber=N&pageSize=100` up to `X-Total-Count` (record
   `vendor_id = uuid`, `vendor_name = "<name> <version>"`); a 404 on `GET /api/v1/project/{uuid}` raises
   `RecordGone`; `fetch()` = `GET /api/v1/finding/project/{uuid}/export`
   (the Finding Packaging Format), imported as `Dependency Track Finding Packaging Format (FPF) Export`
   (`dojo/tools/dependency_track/parser.py`); tests `test_dependency_track_discovery_pages_projects`,
   `test_sync_imports_fpf_then_reimports`, `test_oversized_report_fails_the_record`,
   `test_preflight_failure_imports_nothing` (the 404 case).

**Done when.** Per connector: its tile is available, its tests pass, and its operations and tile health read
exactly like the target connectors'. ruff, check and makemigrations are clean.

**Watch for.**
- Keep a mirroring parser's scan type byte-identical; its dedupe settings were copied from Pro's and must keep
  matching.

### Discovery for Bugcrowd and Edgescan

**Retired with the upstream 3.6.0 merge (2026-12-08).** Upstream removed the OSS API importers (`dojo/tools/api_*`), `Tool_Configuration` and `Product_API_Scan_Configuration` this was built on; the fork does not re-add them. The Black Duck, Bugcrowd, Cobalt.io, Edgescan and SonarQube connectors are catalog entries again (not available in this edition) and Vulners, offered only for its OSS importer, is gone. Owner decision 2026-12-08: all five come back as native fetchers (`Engine.FETCH`), which need no guard (they complete or raise before the import); all five are built (see [SonarQube connector](#sonarqube-connector), [Black Duck connector](#black-duck-connector), [Bugcrowd connector](#bugcrowd-connector), [Cobalt.io connector](#cobaltio-connector) and [Edgescan connector](#edgescan-connector), "Built as (native, after upstream 3.6.0)").

**Pro reference.** Unmapped Records card: **Discover** button (`fa-magnifying-glass`), tooltip "Fetch assets from
<Tool> that can be mapped to DefectDojo."; toasts "Discovery Started" / "Discovery Unsuccessful". Every Pro finding
connector discovers its projects.

**Bugcrowd: built natively (owner decision 2026-12-08, part 3).** Bugcrowd discovers its programs through the native fetcher ([Bugcrowd connector](#bugcrowd-connector)); the `registry._discover_bugcrowd` plan below, written for the removed OSS client, is history.

**Edgescan: built natively (owner decision 2026-12-08, part 5).** Edgescan discovers its assets through the native fetcher ([Edgescan connector](#edgescan-connector)): `GET /api/v1/assets.json`, one record per asset ID, as step 2 below planned (confirmed against Edgescan's API Guide v1.3; the fixtures are doc-derived, not recorded). The `registry._discover_edgescan` plan, written for the removed OSS client, is history.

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

**Current state.** Part 1 built (P9 9.2, 2026-11-29); see "Built as" at the end of this section. Before it: the sidebar item existed as a locked entry (`dojo/pro/shell/navigation.py`,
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
4. `importers.py`: `IngestImporter(ParserOverrideMixin, DefaultImporter)` and
   `IngestReImporter(ParserOverrideMixin, DefaultReImporter)`, with `ParserOverrideMixin` imported from
   `dojo/pro/connectors/importers.py` (built by the connector framework; it pops a `parser` keyword in `__init__`
   and returns it from `get_parser()`, falling back to `super().get_parser()`). Pass the parser through the facade's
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
    _("Universal Parser"), "fa-globe", ("pro_universal_parsers",),
    visible=lambda ctx: ctx.config("pro_ingest.view_universalparser"), active_for=("pro_universal_parser_new",
    "pro_universal_parser"), keywords=("csv", "json", "custom parser"))` (the list view's own check, as
    `platform-settings.md` "Nav gating conformance" requires); update `unittests/pro/test_shell_nav.py`.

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

**Built as (P9 9.2 part 1, 2026-11-29).** Owner decision 2026-11-29 (IMPLEMENTATION_GUIDE.md row "Universal Parser";
PRO-FEATURE-MAP.md "Owner answers (2026-11-29)"): Universal Parser scan types import only through the Pro Universal
Parser page and its Pro API. They are not registered with `dojo.tools.factory`, the OSS import pages or
`/api/v2/import-scan/` (which refuses them as an unknown scan type), so Build step 7 is not built and Build step 6
(Add Findings) is left to Smart Upload (9.1), which depends on this.
- **Pro reference** (captured read-only on 2026-11-29 in the demo's Spanish locale; every non-GET request was
  aborted, only the sign-in POST was sent): `/ui/universal-parser/all` card "All Universal Parsers" with "+ New
  Universal Parser", Keyword Search, a saved-view select, Columns, density and clear-filters, 10 per page, columns ID,
  LABEL, ACTIVE, FILE TYPE, SCAN TYPE, CREATED, row kebab "Edit Field Mappings" / "Deactivate Universal Parser";
  `/ui/universal-parser/new` stepper "File Upload & Inspection", "Field Mapping", "Import Preview" (Scan File*, Parser
  Name*, Static Tool, Dynamic Tool, SOC Alerts); `/ui/universal-parser/<id>/edit` stepper "Sample File", "Field
  Mapping", "Review Impact", whose step 1 says nothing of the creating file is kept, so a current sample rebuilds the
  choices. API: `universal_parser_configs` (as in the list contract above; a JSON parser's `query_path` is absolute,
  e.g. `findings[*].name`, and several inputs are joined by ", "), `universal_parser/<id>` (`mappings[].queries`,
  `revision`, `identity_revision`), `universal_parser/supported_fields` (the contract above, with `kwargs` such as
  `default_value`, `min_value`/`max_value`, `csv_max_length: 25`). The demo shows the primary buttons in blue
  because of its theme.
- **App** `dojo/pro/ingest/` (label `pro_ingest`, migration `0001_initial`): `UniversalParser`,
  `UniversalParserMapping`, `UniversalParserRevision` as in Build step 2, with `file_type` CSV, JSON **or XML**.
  **OSS touch, the only line:** `"dojo.pro.ingest",  # Pro: Universal Parser (pro_ingest side tables, P9 9.2)` in
  `INSTALLED_APPS` (`dojo/settings/settings.dist.py`), after `dojo.pro.reporting`.
- **Mapping engine** (`parsing.py`): Pro's supported-fields contract in Pro's order; `unsaved_fix_available_date` and
  `unsaved_exposure` render disabled with "OSS findings have no field for this value."; `unsaved_reachability` is
  available, because this fork's `record_parser_extras` hook (#28) reads it. Query paths are relative to the records
  path and are plain key walks: `a.b`, `tags[]` for a list's elements, `@id` for an XML attribute, a CSV header
  verbatim; nothing is evaluated, and a path never reaches attributes of a value. XML is read through defusedxml
  with DTDs, entities and external references forbidden, then turned into nested dictionaries (attributes `@name`,
  repeated children as lists, `#text`), parsed incrementally so depth, element count and attributes per element
  (256) are checked as each element starts. Limits: a 2 MB sample for inspection and preview ("The sample file is larger
  than 2 MB."); an import file up to the smaller of `DD_SCAN_FILE_MAX_SIZE` and 50 MB; nesting depth 64 (JSON checked
  by a bracket pre-scan before `json.loads`); 2,000,000 XML elements; 1000 CSV columns (excel dialect, strict, no
  sniffing; data rows no wider, column names up to 1000 characters, 10,000,000 cells, only mapped columns kept for
  preview and import); 131,072 characters per CSV field; 100,000 records (a records path reads all of them); 100 values per path; 100,000 characters per text
  value, model `max_length` for the others. Rules: severity is any case of Critical/High/Medium/Low/Info, otherwise
  Info; a multi field with several inputs heads each value with `### <scan_file_field>`; `cwe` takes the first
  number ("CWE-79" gives 79); CVSS vectors are kept only when `parse_cvss_data` reads the matching version;
  endpoints go through `Endpoint.from_uri`, or `LocationData.url` when Locations are on.
- **Import** (`services.import_file`): the target is an engagement (new test) or an existing test of the parser's
  Test_Type (reimport, Close Old Findings on by default). It re-checks `Import_Scan_Result` on the target, refuses an
  inactive parser, and parses the file before the importer runs, so a broken file leaves no test. It then calls
  `import_scan` / `reimport_scan` with `importer_class=IngestImporter` / `reimporter_class=IngestReImporter` and
  `parser=MappedParser(...)` (`ParserOverrideMixin`). When the definition maps `unique_id_from_tool`, the importers
  match on `unique_id_from_tool_or_hash_code` through `determine_deduplication_algorithm`, as Supply Chain Security
  does; without it, the scan type keeps the OSS legacy algorithm. No OSS setting changes.
- **Definitions** (`services`): `create_parser` (Test_Type `get_or_create`, flags, revision 1, case-insensitive
  unique label, imports nothing), `update_mappings` (identity fields: title, severity, description,
  unique_id_from_tool, cwe, line and file_path, a superset of the spec's list because the legacy hash also reads cwe,
  line and file path; an identity edit needs acknowledgment, bumps `identity_generation` and warns "Findings
  imported before this change will not match on reimport."), `impact` (count from `get_authorized_findings`),
  `set_active` (also `Test_Type.active`), `preview` (first 25 and the total).
- **Pages** (`ui/`, `pro_ingest` configuration permissions): `universal-parser/all` (view; `?q=` on label and
  file type, `?o=` sort, 10 per page, a constant number of queries), `/new` (add; 3-step wizard; JSON submit returns
  201), `/<id>` (change; the edit wizard with "Sample File", "Field Mapping", "Review Impact" and a Revisions card;
  without a sample the stored paths are offered as they are), `/inspect` and `/preview` (view; POST, write nothing,
  the file is not stored), `/<id>/impact` and `/<id>/toggle` (change, POST), `/<id>/import` (view, plus the import
  permission on the target: the engagement and test lists come from `get_authorized_engagements` /
  `get_authorized_tests(Import_Scan_Result)` and the service checks again). `PermissionDenied` renders with OSS's
  status 400 (`custom_unauthorized_view`), not 403. The wizard is `dojo/static/dojo/js/pro/ingest.js` (DDPro
  fetch with CSRF, values rendered with `textContent`, chip multi-selects from `DDPro.select`, "Abandon Universal
  Parser Progress" dialog). Nav: Import › Universal Parser, unlocked, `visible` on `pro_ingest.view_universalparser`.
- **Review fixes (P9 9.2 review):** linear JSON depth scan and string-list splitting (each value scanned up to 20,000
  characters); a records path no longer stops at 100 records; an inactive parser is refused before the API looks up
  the target and the import permission is checked first, so hidden and missing ids answer alike; archived targets
  are refused after the permission check and left out of the import form and the impact count; NUL refused in paths;
  deep JSON request bodies return 400; a pre-existing Test_Type with the parser's scan type name is refused, never
  taken over; `unsaved_cwes` stop at 9,999,999; admin shows `active` and the tool flags read-only.
- **Pro API** `/api/v2/pro_universal_parsers/`: list and retrieve (Pro's config contract plus `records_path`),
  create, `supported_fields`, `preview` (multipart), `{id}/mappings` (409 for an unacknowledged identity edit),
  `{id}/import` (multipart; a target the user cannot import into returns the same 403 whether or not it exists).
- **Remaining parts (not built):** Add Findings integration (Build step 6; goes to Smart Upload 9.1); Pro's
  Columns picker, density toggle and saved views on the list; Pro's tree select with type icons (step 2 uses this
  fork's chip multi-select over flat paths); Markdown rendering in the preview's View Details (plain text); a
  revisions endpoint (`/{id}/revisions`) and a revision diff view; editing the label, file type or records path
  (immutable here); Pro's per-Test_Type hash editing and identity transition window (as Watch for says).
- **Tests:** `unittests/pro/test_ingest_universal_parser.py` (52 tests); the spec's
  `test_import_through_add_findings_dedupes_on_reimport` is replaced by
  `test_import_through_the_parser_dedupes_on_reimport`, because the owner decision keeps these scan types out of
  Add Findings. Browser check: light and dark on the dev stack, with one throwaway parser deleted afterwards.

## Ticket Routing: Jira connectors, mappings and assignments

**Status (2026-12-02): decided and built, read-only.** Owner decision 2026-12-02 (PRO-FEATURE-MAP.md "Owner answers
(2026-12-02)", IG:189): a read-mostly Pro overview over the existing OSS `JIRA_Project` rows, one row per Jira
instance and project key, with no second Pro-owned Jira configuration model and no writes. It replaces the Build
below (no assignment edit form, no Pro mapping form); see "Built as" at the end of this section.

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

**Built as (P9 9.5 part 2, owner decision 2026-12-02).** Read-only; no model, no migration, no OSS line.
- `dojo/pro/connectors/jira_routing.py` (queries only): `projects(user)` is the scope, `jira_errors.visible_projects`
  (the assignments whose live asset the viewer may see with `Product_View`, or whose live engagement with
  `Engagement_View`, RBAC on or off; the same scope as the errors page gate) without `JIRA_Project` rows stamped
  `archived_at` and without rows that have no project key. `mapping_rows` groups them by instance and project key
  (Total Assignments, Assets Assigned, Engagements Assigned); `decorate` adds, for one page of rows, the instance, the
  first three assets or engagements (a `RowNumber` window), the viewer's push error count
  (`jira_errors.counts_by_project`) and the links, in a fixed number of queries. `assignment_rows` adds each
  assignment's stored settings and its Edit link: `edit_product` where the viewer holds `Product_Edit` on the asset,
  `edit_engagement` where it holds `Engagement_Edit` on the engagement (the OSS pages that edit their Jira
  settings; two queries per page).
- `GET connections/downstream/jira/all` -> `pro_connectors_downstream_jira_routing` (`dojo.view_jira_instance`, the
  Downstream page's own check), Pro's "Ticket Routing: All Mappings & Assignments": the Two-Way Sync card, then one
  row per Jira instance and project key (Issue Tracker Mapping Label = the project key, Jira Connector, Total
  Assignments, Assets Assigned, Engagements Assigned, Assigned To with the first three and "and N more", Total
  Errors linking to the errors page), 25 per page. `?instance=<id>` narrows it to one instance; a value that is not
  a known instance id is a 404. The Jira tile's first menu item (Pro's "Manage Configuration" button) is "Manage
  Mappings and Assignments", linking here with `?instance=`.
- `GET connections/downstream/jira/<iid>/mapping/<key>` -> `pro_connectors_downstream_jira_mapping`, Pro's "All Issue
  Tracker Assignments for <key>": a card with the instance's stored settings (severity mapping on `priority`, Close
  and Reopen Transition IDs, Automatically Sync Findings With Jira, the inbound Risk Accepted and False Positive
  resolutions as "Coming Back From Jira"), its Total Errors and, for holders of `dojo.change_jira_instance`, "Edit
  Configuration" (OSS `edit_jira`); then the assignments, 25 per page, assets first: Assignment, Configuration
  ("Automatically Link New and Update Existing Link on Finding Edit" when `push_all_issues`, else "Only Explicitly
  Publish Changes to Target"), Component, Push Notes as Comments, Create an Epic for Each Engagement, Close / Reopen
  Fields (the stored `close_transition_fields` / `reopen_transition_fields` JSON, else "Transition only"), Enabled,
  and Edit. An unknown instance, a key over 200 characters, an unknown key and a key the viewer sees no assignment
  of all answer the same 404.
- Both pages keep Downstream current in the rail (`active_for`); the rail item is shown exactly to the users the
  pages let in. GET only (405 otherwise); they write nothing.
- Tests: `unittests/pro/test_connectors_jira_routing.py` (TicketRoutingPagesTest, TwoWaySyncCardTest,
  TicketRoutingRbacTest).
- Deviations from Pro: no "New Connector", "New Issue Tracker Mapping" or assignment forms (OSS asset, engagement
  and Jira instance pages stay the only editors); no Minimum Severity or Active Findings Only columns (OSS has only
  the global `jira_minimum_severity` and pushes active, and verified when enforced, findings); no Custom Fields or
  Ticket Template views; no keyword search, saved views or Columns picker; one page across instances instead of
  Pro's per-connector list (`?instance=` narrows it). Rows without a project key are not listed (confirmed by the
  owner 2026-12-08).
- **Owner decisions 2026-12-08** (IG:189; PRO-FEATURE-MAP.md "Owner answers (2026-12-08)"):
  - The Downstream Jira tile no longer lists up to `MAPPINGS_SHOWN = 25` mappings (the constant, the windowed
    `JIRA_Project` query and the inline table are removed). Under "N Project Configurations" and "N Linked Tickets" it
    shows "N Issue Tracker Mappings" (distinct project keys of `jira_routing.projects(user)` on that instance, one
    grouped query for all instances) and "N Errors" (`jira_errors.counts_by_project`, always shown, danger tone above
    0), both linking to `connections/downstream/jira/all?instance=<id>` (`downstream.Line` gained `url` and `key`,
    rendered as a link and `data-pro-line`). The page's query count is unchanged (25 for an OSS reader, 22 for a
    superuser, measured before and after on the same fixture) and no `JIRA_Project` row is loaded.
  - `jira_errors.authorized_projects` (the errors page gate) requires `archived_at` unset, so an archived project's
    errors page is the unknown-key 404; `authorized_errors` drops rows whose `jira_project` is archived (rows of a
    deleted project, `jira_project` NULL, are still decided by the superuser rule), so `errors_for`,
    `counts_by_project`, the tile, Ticket Routing's Total Errors and the mapping page's count all hide them.
  - Project-only rows in `authorized_errors` use `Q(jira_project__engagement__isnull=True,
    jira_project__product__in=...) | Q(jira_project__engagement__in=...)`, the `visible_projects` scope: a project
    stored with both an asset and an engagement is the engagement's.
  - Tests: `unittests/pro/test_connectors_jira_routing.py` TicketRoutingDecisionsTest and three more in
    TicketRoutingRbacTest; the Downstream tile assertions in `test_connectors_jira_errors.py` and
    `test_connectors_review.py` were rewritten for the summary counts (PROGRESS.md).

## Two-Way Sync card

**Status (2026-12-02): decided and built as a status card.** Owner decision 2026-12-02 (IG:207): OSS
`jira_web_hook` stays the only receiver. The card shows whether the OSS webhook is enabled and links to the OSS
settings and help; there is no toggle, no second receiver and no login-exempt path, so Build steps 2 and 4 below do
not apply. See "Built as" at the end of this section.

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

**Built as (P9 9.5 part 2, owner decision 2026-12-02).** `jira_routing.two_way_sync(user)` reads System Settings
(`no_cache`) and returns `enabled` (`enable_jira_web_hook`), `jira_enabled`, the OSS `system_settings` URL for
superusers only (the OSS page is superuser-only) and the OSS Jira guide's webhook section. The card on the Ticket
Routing page (`data-pro-two-way-sync`) has Pro's title "Two-Way Sync", an On/Off tag, Pro's sentence with "Jira",
one line saying whether DefectDojo's Jira webhook is enabled in System Settings (for others: "A superuser turns it on
or off and shares its URL."), a "System Settings" button (superusers) and "Documentation". It never shows the
receiver URL or the secret, has no form, and changes nothing; a change on the OSS System Settings page shows on the
next load. Tests: `unittests/pro/test_connectors_jira_routing.py` TwoWaySyncCardTest. Deviations from Pro: no "Turn
On Two-Way Sync" and no "Open Receiver" (Pro's receiver is a Triage Engine webhook receiver; here OSS `jira_web_hook`
is the receiver, by decision).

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

**Built as (P9 9.5, 2026-11-29).** Owner decision 2026-11-29 (IMPLEMENTATION_GUIDE.md row "Jira push errors";
PRO-FEATURE-MAP.md "Owner answers (2026-11-29)"): the two `Pro:` lines are approved; Ticket Routing via Jira and the
Jira receiver (two-way sync) are not part of it and stay unbuilt.
- **Pro reference** (captured read-only on 2026-11-29; every non-GET request was aborted, only the sign-in POST was
  sent): the demo has no Jira connector (`downstream/connectors/?integration_type=Jira` and
  `downstream/issue_tracker_mappings/?integration=1` return `count: 0`), so the errors table was read from Pro's
  bundle (`IntegratorErrorsList` in `AllIntegrationInstanceChildren-*.js`): dialog "%(name)s Issue Tracker Mapping
  Errors" opened from a yellow `fa-triangle-exclamation` in the mapping's Total Errors cell (shown when the count is
  above 0); columns Finding, Finding Group, Error Type, Error Code, Message, Timestamp; endpoint `downstream/errors`
  (fields `finding`, `finding_group`, `error_type`, `code`, `user_message`, `original_message`, `timestamp`); error
  types Broker, DefectDojo, Internal, Vendor, Empty; column filters per field; empty text "No integrator errors
  found."; no retry action.
- **OSS touch (the only two lines):** the first line of `log_jira_alert` and of `log_jira_cannot_be_pushed_reason` in
  `dojo/jira/helper.py`: `importlib.import_module("dojo.pro.hooks").jira_push_failed(error, obj, kind="push_failed" |
  "cannot_be_pushed")  # Pro: Jira push errors view` (the import is on the same line; `importlib` was already
  imported). `dojo.pro.hooks.jira_push_failed` returns at once when no handler is registered, runs each handler in its
  own savepoint, logs a failure without the exception's text and never raises, so the helper's return values,
  exceptions and notifications are unchanged.
- **Storage:** a side table instead of Diagnostics events: `pro_connectors.JiraPushError` (migration
  `pro_connectors.0012_jira_push_errors`) with `finding` / `finding_group` / `engagement` (CASCADE), `jira_instance`
  (CASCADE), `jira_project` (SET_NULL), `project_key`, `operation` (create, update, epic, push), `error_type` (Pro's
  five), `code`, `user_message` (first line, at most 500 characters), `original_message` (at most 4,000),
  `attempts`, `first_seen`, `timestamp`. A repeat of the same target, instance, project key, operation, type and code
  adds an attempt and refreshes the message and timestamp instead of a row (this replaces "one event per finding
  and code per hour"). When the OSS helper saves a `JIRA_Issue` (after Jira created or updated the issue), a
  `post_save` receiver deletes the rows of its finding, finding group or engagement.
- **Classification:** `cannot_be_pushed` is DefectDojo with the `can_be_pushed_to_jira` code (or
  `error_in_finding_group` for the bulk edit's "already pushed as part of Finding Group"); a push failure is Vendor
  with the HTTP status from `JiraError HTTP <status>`, else the code of a known OSS message
  (`error_no_jira_configuration`, `error_no_jira_instance`, `error_connection`, `error_template`), else Empty.
- **Sanitizing:** the jira client's `request headers =` / `response headers =` lines are dropped, the instance's
  password and its Basic `user:password` value are replaced, and Diagnostics' `redact_text` masks the rest, before
  truncation.
- **Pages:** the Jira tile on Downstream Connectors gets an "N Errors" line and a Total Errors column on its mapping
  rows (per instance and project key, the yellow triangle and the count link to the errors page, 0 otherwise; since
  the owner decision of 2026-12-08 the tile has no mapping rows: its "N Errors" line links to Ticket Routing, whose
  Total Errors opens the errors page, and archived Jira projects' errors are hidden, see "Ticket Routing", "Built
  as"); GET
  `connections/downstream/jira/<int:iid>/mapping/<str:key>/errors` (`pro_connectors_downstream_jira_errors`,
  `dojo.view_jira_instance` as the Downstream page) titled "<key> Issue Tracker Mapping Errors", Pro's six columns,
  25 per page, a message search and Error Type chips. Rows are those of findings (`Finding_View`), finding groups
  (`Finding_Group_View`) and engagements (asset `Product_View`) the viewer may see, plus rows tied to no target;
  Total Errors counts the same set in one query. The rail keeps Downstream current on the errors page.
- **Deviations:** a full page instead of Pro's dialog; open errors only (a success deletes them) instead of every
  event within `RETENTION_DAYS`, and Diagnostics does not list them; attempts and first failure shown under the
  timestamp; filters are a message search and Error Type chips instead of per-column menus; mapping rows are OSS
  `JIRA_Project` rows (one per asset or engagement), so rows that share a project key show the same total; a
  `log_jira_alert` from `get_jira_issue_from_jira` (a status read, not a push) and from attachments is recorded
  too, since the hook sees only `(error, obj)`; epic failures (`add_epic` / `update_epic` use
  `log_jira_generic_alert`) are not recorded; any `JIRA_Issue` save, including a webhook update, clears the target's
  rows. No retry action (Pro has none).
- **Tests:** `unittests/pro/test_connectors_jira_errors.py` (the six named tests and the extras listed in PROGRESS.md).
- **Review fixes (2026-11-29):** rows tied only to a Jira project are visible to who may view that project's asset
  (`Product_View`) or engagement (`Engagement_View`), and to superusers once the project is deleted; the errors page
  answers 404 unless the viewer may see a live `JIRA_Project` of that instance and key. Engagement rows need
  `Engagement_View`, finding groups `Finding_Group_View`; archived targets are hidden (`dojo.pro.archived`). The rail's
  Downstream item follows `dojo.view_jira_instance`. Sanitizing also strips NUL and redacts Authorization /
  Proxy-Authorization / Cookie / Set-Cookie values, session cookies, credential-named keys quoted or not, any URL
  userinfo and `settings.ADDITIONAL_HEADERS` values, with or without an instance. Clearing rule: a `JIRA_Issue` save
  clears its target's rows unless it was made while handling the inbound Jira webhook (pghistory context url, else the
  current request) or is a reassignment (`update_fields` within finding, finding_group, engagement); a manual link
  still clears. Failures without an instance or project key are not stored; `pro_conn_jira_err_unique` (nulls equal,
  migration `pro_connectors.0013_jira_push_error_unique`) keeps one row per target and error under concurrency; the
  model is in the Pro admin, read-only. Retention (owner answer 2026-12-02): rows not seen for 30 days (by
  `timestamp`, refreshed on every repeat) are purged nightly by `dojo.pro.connectors.tasks.purge_jira_push_errors`
  (beat `pro-connectors-purge-jira-errors`, 03:00), in bounded batches, idempotent, skipped in read-only mode; index
  `pro_conn_jira_err_seen_idx` on `timestamp` (migration `pro_connectors.0014_jira_push_error_seen_index`).
- **Second review fixes (2026-11-29):** unquoted header values are redacted to the end of the line and quoted ones to
  their closing quote; session cookies accept quoted values; URL userinfo never spans quotes or angle brackets. A
  `JIRA_Issue` save counts as webhook-sourced when the pghistory context source is `jira_webhook` (set by
  `dojo/jira/views.py`), else its url resolves to a webhook route, else the request's `path_info` does (sub-path
  mounts). The `jira_status_reconciliation` command saves outside a webhook context and clears errors in every mode,
  including `import_status_from_jira`. Migration 0013 first merges duplicate rows (newest kept, attempts summed,
  earliest first_seen) and deletes rows without an instance or key, then adds the constraint.
- **Deployment requirement:** `pro_conn_jira_err_unique` uses `nulls_distinct=False`, which needs PostgreSQL 15 or
  later. On PostgreSQL 14 Django reports `models.W047` and creates no constraint, so two workers recording the same
  error at the same moment can leave two rows; sequential repeats still merge (the recorder updates first).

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

**Current state.** Built (P9 9.1, 2026-11-29); see "Built as" below.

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
   `visible=lambda ctx: ctx.config("pro_ingest.add_smartupload")`) and add `NavItem("import.unassigned",
   _("Unassigned Findings"), "fa-inbox", ("pro_unassigned_findings",),
   visible=lambda ctx: ctx.config("pro_ingest.view_unassignedfinding"))` right after it (each the view's own
   check, per `platform-settings.md` "Nav gating conformance").
6. Retention (owner decision): a beat entry `pro-ingest-purge-unassigned` (daily) deleting `UnassignedFinding`
   rows older than a setting (proposal: 90 days), added to the single `CELERY_BEAT_SCHEDULE.update({...})` block.
7. Routing seed (owner decision): whether hosts already recorded as endpoints or locations of an asset count as
   assignments. Proposal: no, as in Pro, where the first upload of a tool sends everything to Unassigned Findings;
   the alternative seeds `HostAssignment` lookups from the asset's endpoint/location hosts the user can import into.

**Done when.**
- `unittests/pro/test_ingest_smart_upload.py` passes (Nmap and Tenable sample files from `unittests/scans/`):
  `test_first_upload_leaves_everything_unassigned`, `test_assign_to_existing_asset_imports_into_smart_upload_test`,
  `test_later_upload_routes_known_hosts`, `test_host_with_two_assets_is_copied_to_both`,
  `test_assign_to_new_asset_requires_add_product`, `test_assign_refuses_asset_without_import_permission`,
  `test_disregard_deletes_and_reupload_brings_back`, `test_reimport_into_existing_test_respects_close_old_option`,
  `test_unassigned_page_denied_without_configuration_permission`, `test_get_pages_have_no_writes`, and
  `test_unassigned_list_query_count_is_bounded`.
- Unassigned findings never appear in finding lists or metrics (they are not `Finding` rows).
- Both pages match Pro's labels in light and dark themes; each nav item appears exactly for users its view admits
  (staff, superusers, or an explicit grant of the permission).
- ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.**
- `reimport_scan` defaults to `close_old_findings=True`: pass the upload's option explicitly, or a routed subset
  closes the asset's other Smart Upload findings.
- Serialisation drops parser extras that are not model fields (request/response pairs, attached files); list the
  dropped attributes in the upload's `record_event` detail rather than losing them silently.


**Owner decision (2026-11-29).** Unrouted (unassigned) findings are kept 30 days, then purged by a nightly beat task in
the single Pro `CELERY_BEAT_SCHEDULE.update` block (idempotent, bounded batches, skipped in read-only mode). This
replaces Build step 6's 90-day proposal. Build step 7 (do existing asset endpoints or locations count as assignments?)
has no owner answer: the conservative option is built (explicit assignments only, the spec's proposal and Pro's
behaviour) and the question stays open.

**Pro reference, captured read-only on 2026-11-29** (Pro demo 3.5.200, `/ui/smart-upload/import` and
`/ui/smart-upload/findings`; every non-GET request aborted except the sign-in POST; the demo admin's language was
Spanish): the import page is one card, "Smart Upload for Infrastructure Scans", with Scan File*, Scan Date, Scan Type*
("Select a scan type"), Tags, Minimum Severity* (Info), Version, Branch Tag, Commit Hash, Build ID, Group By ("Select
grouping"), Active and Verified (checked), Close Old Findings (unchecked) and a full-width Submit. Unassigned Findings
is a table (keyword search, saved views, Columns, 10 per page) with columns ID, Severity, Unassigned Finding, Date,
Reporter, File, Test Type, Endpoints, Status, Description, fed by `GET /api/vue/unassigned_findings/` (fields id,
title, description, date, severity, reporter, file, test_type, endpoints[{endpoint}], status). Selecting rows shows
"N selected" with Assign to a new Asset, Assign to an existing Asset and Disregard selected findings. The rail item
"Unassigned Findings" has a list icon and sits between Smart Upload and Universal Importer.

**Built as (P9 9.1).**
- App: the existing `pro_ingest` (migration `0002_smart_upload`), no new `INSTALLED_APPS` line. Models
  `SmartUpload`, `UnassignedFinding` (adds `severity_order` and a unique `fingerprint`), `HostAssignment` as in Build
  step 1. The business logic is `dojo/pro/ingest/smart_upload.py` (kept apart from the Universal Parser's
  `services.py`), the tasks `dojo/pro/ingest/tasks.py`.
- Upload: `start_smart_upload` needs `pro_ingest.add_smartupload` and accepts Pro's eight OSS scan types or an active
  Universal Parser definition (Pro-only, owner decision 9.2). It refuses a file over the import limit (the smaller of
  `DD_SCAN_FILE_MAX_SIZE` and 50 MB), an empty file and any NUL byte (text reports only, so UTF-16 files are refused),
  stores the file under `pro_smart_upload/` with a random name (the user's file name is kept as text; the Tenable
  parser reads its extension), and dispatches `run_smart_upload(id, force_async=True)` on commit.
- Task (ProTask): claims a queued upload once under a row lock (a re-delivered task does nothing), re-checks that the
  uploader is active and still holds `add_smartupload`, re-reads the file with the same caps, parses it with the OSS
  parser and a transient unsaved Test (or the Universal Parser's `MappedParser` and its caps), refuses more than
  100,000 findings, drops findings below Minimum Severity, and deletes the stored file in every outcome.
- Host and splitting: a finding's host is the host of its URL locations or endpoints (the name the parser chose,
  else its IP address), lower-cased, without a trailing dot or IPv6 brackets. A finding found on several hosts (Nmap
  merges one open port across hosts) is split into one part per host, each with that host's locations; parts with no
  host travel with every copy, or alone with host "".
- Routing: every asset with a `HostAssignment` for the host gets a copy. Per asset, inside its own transaction,
  `route` re-checks the uploader's `Import_Scan_Result`, refuses an archived asset, Smart Upload engagement or test
  (after the permission check), finds or creates the engagement "Smart Upload" through
  `AutoCreateContextManager.get_or_create_engagement` (CI/CD, locked per product), and reimports into the newest test
  titled with the scan type (`reimport_scan(..., reimporter_class=IngestReImporter, close_old_findings=<the upload's
  option>)`) or imports a new one (`import_scan(..., importer_class=IngestImporter, test_title=scan_type)`), with the
  findings rebuilt from their payload through a `PreParsed` parser that otherwise behaves as the scan type's own.
  A finding no asset took (unmatched, or refused or failed everywhere) is stored as `UnassignedFinding` rows (bulk
  upsert on a per-uploader fingerprint, which excludes the finding date: the same user uploading the same scan again
  stores nothing new, moves the rows to their newest upload and restarts their retention).
- Event: one `record_event(source=import, operation="smart_upload")` per upload with the parsed, routed and
  unassigned counts, the number of refused targets and the names of parser attributes serialisation dropped
  (`unsaved_files`, request/response pairs); it names no asset.
- Assign: `assign(ids, user, product=... | new_asset_name=..., organization=...)` needs
  `pro_ingest.change_unassignedfinding` (since the review), at most 500 ids of the user's own rows, and is all or
  nothing. An existing asset needs import
  permission (missing and hidden assets get one answer; archived is reported only once authorized); a new asset needs
  `Product_Type_Add_Product` on a live organization and a free name, and the import permission is re-checked on it.
  It records the selected hosts as rules of the asset where the user may (see "Review fixes" below), imports per scan
  type and upload with that upload's options and `close_old_findings=False` (a selection is not a whole scan) and
  deletes the rows. Disregard needs
  `pro_ingest.delete_unassignedfinding`.
- Retention: `purge_unassigned_findings` (ProTask, beat `pro-ingest-purge-unassigned` at 03:15) deletes rows older
  than 30 days in batches of 1000, then uploads older than 30 days that no row refers to (with any file a failed run
  left).
- Pages: `smart-upload/import` (`pro_smart_upload`), `smart-upload/findings` (`pro_unassigned_findings`, 50 per
  page, keyword, test type and host filters, Pro's columns with Host in place of Endpoints, the selection toolbar and
  the three dialogs), `smart-upload/findings/assign` and `smart-upload/findings/disregard` (POST only). The asset and
  organization choices come from `get_authorized_products(Import_Scan_Result)` and
  `get_authorized_product_types(Product_Type_Add_Product)`, live only, so a hidden asset is never named. Templates
  `pro/ingest/smart_upload.html` and `pro/ingest/unassigned_findings.html`, script `dojo/js/pro/smart_upload.js`.
- Navigation: `import.smart_upload` unlocked (gated on `pro_ingest.add_smartupload`) and `import.unassigned`
  ("Unassigned Findings", `fa-list-ul`, Pro's list icon rather than the spec's `fa-inbox`, gated on
  `pro_ingest.view_unassignedfinding`) right after it.
- Tests: `unittests/pro/test_ingest_smart_upload.py`, the eleven Done-when tests plus routing and precedence,
  splitting, per-target permission and archive re-checks, idempotency, caps, the task's own checks, purge, views,
  navigation and RBAC mode.
- Deviations: Smart Upload has no API (the spec asks for none); Pro's saved views, Columns picker and 10/25/50 page
  sizes are not built; Status shows the finding's Active flag; the Host column replaces Pro's Endpoints list; the
  spec's Add Findings integration that 9.2 deferred is not part of this section and is not built. Compared with the
  Pro captures (light and dark) by eye only: same card, fields, columns, toolbar actions and rail position; Pro's Info
  tag is a grey pill, here the fork's `severity_css` style shared with the other Pro tables.
- Review fixes (P9 9.1 review, Antigravity REQUEST CHANGES, 2026-11-29):
  - Host rules: a rule decides where everyone's later scans of a host go, so recording one needs
    `pro_ingest.add_hostassignment` and Product_Edit on the asset (built-in roles: Maintainer and Owner, not Writer or
    API_Importer); a host another asset already holds is bound again only when the user may edit that asset too.
    Without that, assigning imports the findings once and records no rule, and the page says how many hosts were not
    recorded, without saying why. Rules are kept by pghistory (insert, delete; migration `0003_host_assignment_history`),
    read-only in the admin, and listed and removed on `smart-upload/assignments` (`pro_host_assignments`,
    `pro_host_assignment_remove`) for the assets the user may edit.
  - Unassigned rows are the uploader's own (`visible_unassigned`): the list, its test-type filter, assign and disregard
    see only them; superusers see everyone's. Another user's ids are answered as missing. The fingerprint includes the
    uploader.
  - Splitting: only Nmap's merged findings are split, because its text is one block per location, in location order;
    each copy keeps only its own blocks, and a mismatch refuses the split. Tenable (plugin output appended per host),
    Nexpose and OpenVAS v2 (merged across hosts) and Universal Parser records naming several hosts keep a multi-host
    finding whole, with host "", unassigned (counted as `unsplit` in the event). The finding cap and a 200 MB JSON
    payload budget are checked while items are built.
  - Hosts: IP literals first (ipaddress, compressed IPv6, brackets and zone dropped, a bare IPv6 literal in a URL
    included), then names lower-cased, without the trailing dot and IDNA-encoded (UTS #46); whitespace or control
    characters give no host.
  - Concurrency: routing locks the asset row before it finds or creates the Smart Upload engagement and test; assign
    locks its rows, so a double assign or an assign and a disregard of the same rows import once.
  - A copy refused by one asset is no longer stored when another asset imported the finding (the row would reveal a
    hidden rule); it is kept only when no asset took it, which looks like an unmatched host. Ids are bounded, NUL in
    options, names or filters is refused or dropped and removed from parsed values, the purge fails uploads stuck for 6
    hours and deletes their file, and parsers with `get_tests` are refused (none of the eight types has one).
  - Third review (2026-11-29): splitting is linear in the locations (one grouping pass per finding) and gets the
    finding count and payload bytes the upload has left: more hosts than remain raise before a copy is built, and the
    copies stop as soon as they pass the byte budget. Users without a primary key see no unassigned rows (never those
    whose uploader was deleted). The host rules page deliberately lets a rule of an archived asset be removed.
  - Known limits: IDNA (UTS #46) refuses host names with an underscore (allowed in some internal DNS), so findings
    on such hosts get no host and stay unassigned, and they cannot be bound to an asset. Two privileged users who
    record rules for the same new host at the same moment can both succeed (each sees no other asset holding it when
    it checks), leaving the host bound to both assets; both needed the rule permission and Edit on their own asset,
    the double binding shows on the host rules page, and either can remove it.
  - Close Old Findings when a host moves: rules are per host, not per asset. A host moved from asset A to asset B
    (rule removed from A, recorded for B) stops feeding A's Smart Upload test; A's findings for that host stay active
    until someone closes them, because a later upload's Close Old Findings applies only to the tests it imports into.
- Owner question (answered 2026-12-02: no): should hosts an asset already has as endpoints or locations count as
  assignments? They do not; only explicit host assignments route. The declined alternative would have seeded
  `HostAssignment` lookups from the asset's endpoint and location hosts the uploader can import into.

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
facade (`services._import_record`), and the [connector framework](#connector-framework-native-finding-connectors)
passes parsers through `ConnectorImporter`, so a parser wrapper can apply mappings.

**Build.**
1. `models.py` (pro_connectors): `FieldMappingSet` (`scan_type` unique, `revision`, `identity_generation`,
   `updated_by`, `updated`), `FieldMappingRow` (`mapping_set` FK, `target_field` from `UniversalParser`'s
   `SUPPORTED_FIELDS` keys, `expression` TextField, `strip_pattern` CharField 200; `UniqueConstraint(mapping_set,
   target_field)`), `FieldMappingRevision` (snapshot JSON, `identity_change`, `saved_by`, `saved_at`).
2. `field_mappings.py`: `apply(findings, mapping_set)` (copy originals first; format placeholders from the original
   values with a restricted formatter that only accepts `{name}`; strip with the compiled pattern; truncate 4000);
   `MappedFieldsParser(base_parser, mapping_set)` delegating to the OSS parser then applying; `impact(...)` like the
   Universal Parser's.
3. Scope (owner decision): recommended, connector syncs only: the framework's sync (`_import_record` and the FETCH
   branch of `_run_sync`) passes `importer_class=ConnectorImporter`/`reimporter_class=ConnectorReImporter` with
   `parser=MappedFieldsParser(<the subtype's parser>, mapping_set)` when the subtype's scan type has a set (the
   base parser is the subtype's fork parser, or the OSS factory parser for its scan type).
4. Views: `connections/upstream/field-mappings` → `pro_connectors_field_mappings` (list),
   `connections/upstream/field-mappings/new` → `pro_connectors_field_mapping_new`,
   `connections/upstream/field-mappings/<int:mid>` → `pro_connectors_field_mapping` (editor + Review Impact,
   POST to save), all with `CHANGE_PERMISSION` (`VIEW_PERMISSION` for the list).
5. Navigation: `NavItem("field_mappings", _("Field Mappings"), "fa-right-left", ("pro_connectors_field_mappings",),
   visible=lambda ctx: ctx.config("pro_connectors.view_upstreamconnector"))` after Downstream in `_connect()`
   (`VIEW_PERMISSION`, the list view's own check,
   per `platform-settings.md` "Nav gating conformance").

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

## Amazon SNS messaging connector and `notify.sns` (P9 9.4)

**Pro reference** (captured read-only on 2026-11-29, demo 3.5.200; every non-GET request aborted, only the admin
sign-in sent). Downstream catalog, Messaging: **Amazon SNS** (`integrationType: "AmazonSNS"`, route type
`amazon-sns`, `payloadKinds: ["message"]`). `/ui/connections/downstream/amazon-sns/new`, "New Amazon SNS
Connector": Owned By, Connector Type (Amazon SNS), Instance Label, Location, **Access Key ID** (placeholder
`AKIAIOSFODNN7EXAMPLE`, hint "That does not look like an access key ID. It is uppercase letters and digits, and it is
not the secret half." unless it matches `^[A-Z0-9]{16,128}$`; help "The access key ID of an IAM user or role allowed
to publish to the target topics. It looks like AKIAIOSFODNN7EXAMPLE."), **Secret Access Key** (password field,
required only when none is stored; help "The secret access key shown when that access key was created. AWS does not
show it again, so create a new key if it was not saved." plus "Leave blank to keep the stored secret access key."),
and the info note "The key needs **sns:Publish** on each target topic. The region is taken from the topic ARN, so one
connection can publish to topics in more than one region." The destination is per message (`AmazonSNSDestinationFields`):
**Topic ARN** (`topic_arn`, placeholder `arn:aws:sns:us-east-1:123456789012:security-alerts`, valid only when it
matches `^arn:aws[\w-]*:sns:[a-z0-9-]+:\d{12}:[^:]+$`, "That does not look like a topic ARN", and "FIFO topics are
not supported" for a `.fifo` name; help "Open the topic in the SNS console and copy its ARN from the top of the page.
The credential needs sns:Publish on this topic. Publishes to <region>, taken from the ARN."). Triage Engine node
`notify.sns` "Publish to an SNS Topic" (Egress; "Publishes one message about the batch, or one per item, to an Amazon
SNS topic, which fans it out to whatever is subscribed."; family permission `Rule_Node_Messaging`), config:
`connection` ("Which configured Amazon SNS connection to publish over."), `destination` (`{topic_arn}`, "Which topic
to publish to, as its ARN."), `per_item` ("One Message per Item"), `message_template` (default
`{{finding.severity}}: {{finding.title}} ({{product.name}})`), `digest_top_n` ("Items Listed in the Digest",
default 10, shown when `per_item` is off). Pro's node has no subject.

**AWS reference** (read 2026-11-29): SNS `Publish` (https://docs.aws.amazon.com/sns/latest/api/API_Publish.html):
Query API, `Action=Publish&Version=2010-03-31&TopicArn=...&Message=...[&Subject=...]`; Message UTF-8, at most
262,144 bytes by default; Subject UTF-8 "with no line breaks or control characters, and less than 100 characters";
"You can publish messages only to topics and endpoints in the same AWS Region"; answer
`<PublishResponse><PublishResult><MessageId>`; errors `AuthorizationError` 403, `InvalidSecurity` 403, `NotFound`
404, `InvalidParameter` 400, `InternalError` 500, and the common errors
(https://docs.aws.amazon.com/sns/latest/api/CommonErrors.html): `ThrottlingException` 400, `ServiceUnavailable`
503, `InternalFailure` 500, `UnrecognizedClientException` 403, `NotAuthorized` 401, `RequestExpired` 400. Endpoints
`sns.<region>.amazonaws.com` (https://docs.aws.amazon.com/general/latest/gr/sns.html). STS `GetCallerIdentity`
(https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) needs no permission. Signature
Version 4 (https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html) and the published test
vectors `get-vanilla` and `post-x-www-form-urlencoded` of the AWS signing test suite
(https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4).

**Current state.** Built (P9 9.4; PROGRESS.md row "Amazon SNS messaging connector and notify.sns"). Before it,
`downstream.CATALOG` listed Amazon SNS as not available and `nodes.UNAVAILABLE_CATALOGUE` greyed out `notify.sns`.
Opsgenie and PagerDuty stay not available (owner answer Q14: later, on demand).

**Build (owner answer Q14: credentials encrypted and write-only, sent from Celery; Q18: no flag).**
1. `downstream_registry.AMAZON_SNS`: key `amazon-sns`, integration type `AmazonSNS`, category Messaging,
   `payload_kinds=("message",)`, client `integrators.sns.SNSClient`; `message_integrators()`. The catalog entry
   becomes available (`pro_connectors_downstream_new`, `amazon-sns`). Rows are `DownstreamConnector`s (no new table,
   no OSS column): `secret` holds the secret access key encrypted with `dojo_crypto_encrypt`, `vendor_details`
   holds `access_key_id` (an identifier, shown back in the form as Pro does). **Location** is the AWS region Test
   Connection checks the key in (for example `us-east-1`), validated as a region; publishing always uses the region
   of each topic ARN. Only access keys: no instance profile or role credentials (the metadata address is refused by
   the egress rules, and the fork has no IAM role configuration).
2. `integrators/sns.py`: Signature Version 4 by hand (no boto3: it is only a transitive dependency of
   `celery[sqs]`), `parse_topic_arn` (Pro's pattern, partition `aws`, `aws-us-gov` or `aws-cn` matching the region,
   region `^(?:[a-z]{2}|us-gov)-[a-z]+-\d{1,2}$`, no `.fifo`), endpoint `https://sns.<region>.amazonaws.com`
   (`.amazonaws.com.cn` for `cn-` regions) built only from the validated region, so no host comes from user input.
   `SNSClient.publish(topic_arn, message, subject)` POSTs the form body through the connectors' egress session
   (see step 7; `dojo/utils_ssrf.SSRFError` on a refused address), timeout (10, 30), redirects not followed. Message cut to 262,144 UTF-8 bytes on a
   character boundary; Subject stripped of control characters and cut to 99 characters. Answers: 2xx with a
   MessageId is sent; HTTP 429, 5xx and the throttling codes are `RetryLater`; 401/403 and the credential codes are
   a permanent `VendorError(code="auth")`; any other 4xx is a permanent `VendorError`; a 2xx without a MessageId is
   a permanent `VendorError(code="malformed")` (a retry could publish twice). `caller_identity(region)` signs STS
   `GetCallerIdentity` for Test Connection.
3. Pages: `DownstreamConnectorForm` stays GitHub's; `SNSConnectorForm` has Instance Label, Location (region), Access
   Key ID and Secret Access Key (never rendered; blank keeps the stored one unless the Access Key ID changed).
   The connector page shows the region, the access key ID, Test Connection and its last result, without mappings
   or assignments. Permissions are those of every downstream connector (`DOWNSTREAM_*_PERMISSION`).
4. Test Connection: `tasks.test_downstream_connection` calls `caller_identity(location)` and stores
   `{"ok", "login": <caller ARN>}` or the error on `vendor_details.last_test`.
5. Triage Engine: `Channel.SNS = "sns"` (migration `pro_rules` AlterField); `notify.sns` moves from
   `UNAVAILABLE_CATALOGUE` to `NODE_TYPES` with `connection` (an enabled Amazon SNS connector), `topic_arn`
   (string, Pro's `destination.topic_arn`), `per_item`, `subject` (template, default `Triage Engine:
   {{ ctx.rule_name }}`; the brief asks for one, SNS uses it as the email subject), `message` (Pro's default) and
   `digest_count` (1..`MAX_DIGEST_ITEMS`). Validation at save: connection, topic ARN, digest range, and in batch
   mode a subject with ctx tokens only. `unavailable_nodes`: Downstream Connectors off, or no enabled Amazon SNS
   connector. `egress.record` writes exact rows (`payload = {topic_arn, subject, message}`), one per finding with
   One Message per Item (up to `MAX_ITEM_DELIVERIES`), else one digest. `egress.send` publishes from
   `tasks.dispatch_delivery` (Celery): connector deleted or disabled, or Downstream Connectors off, is Skipped;
   `VendorError` is Dead with a `record_event(source=INTEGRATOR, operation="sns_publish")`; `RetryLater` is a
   retried failure with the same event. Read-only mode skips the task (`ProTask`). The email recipient
   restriction applies to email only, so nothing restricts SNS topics beyond the connector the rule owner picks.
6. Secrets: never in a response, a form value, a log line, a delivery row or a diagnostic event.
7. Review fixes (P9 9.4 review): a connection publishes only to topics in the AWS partition (`aws`, `aws-us-gov`,
   `aws-cn`) of its Location's region (`sns.check_same_partition`), checked when a rule is saved (against the chosen
   connector), when a delivery is sent (a connector moved to another partition after the save makes the delivery
   Dead, with no request) and in `SNSClient.publish`; the form asks for the secret again when the Location moves to
   another partition. Regions and topic ARNs are ASCII-only with bounded segments; `endpoint()` builds only `sns`
   and `sts` hosts. Requests use the connectors' egress session (`egress.session(EgressPolicy.from_settings())`,
   `trust_env` off) rather than `make_ssrf_safe_session`, so environment proxies cannot bypass the address pinning.
   A Location change clears the last connection test. Push to Connector is offered only when a ticketing connector
   exists. The form recommends granting `sns:Publish` only on the specific topic ARNs the connection may use, since
   rule authors choose the topic; an allowed list of topic ARNs per connector was declined by the owner
   (answered 2026-12-02: no allowed-topic list; the IAM policy limits the topics).

**Done when.** `unittests/pro/test_connectors_sns.py` and `unittests/pro/test_rules_sns.py` pass: the SigV4 vectors;
the Publish request shape under a fixed clock; success, throttling (retried), auth error (permanent), malformed
answer; region/ARN validation and no host injection; the secret write-only and encrypted at rest; node save
validation; deliveries recorded and sent; the read-only skip; downstream permissions with RBAC off and on; Opsgenie
and PagerDuty still not available. ruff, `manage.py check` and `makemigrations --check` are clean.

**Watch for.** Every HTTP call is faked at `requests.Session.request`; no test needs the network or a real AWS
account. A fetched page that answers 200 without a MessageId may have published: never retry it.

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

**Current state.** Built (P9 9.3, 2026-11-29); see "Built as" below.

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

**Owner decision (2026-11-29).** The page lists only tools DefectDojo itself maintains and that are openly available,
so it never vouches for third-party code: no third-party community import clients (Build step 2 is answered "no"),
and never Pro's proprietary binaries or downloads.

**Pro reference, captured read-only on 2026-11-29** (`/ui/external-tools` on the Pro demo, 3.5.200; every non-GET
request aborted except the sign-in POST): breadcrumb "External Tools"; two cards, Universal Importer
(`fa-file-arrow-up`) and DefectDojo CLI (terminal icon), each with its description and a versions accordion (0.0.16
"Released on Apr. 21, 2026" open, eight platform links; 0.0.15 back to 0.0.9 collapsed); sidebar Import › Universal
Importer between Unassigned Findings and Universal Parser. This repository's own docs
(`docs/content/import_data/pro/specialized_import/external_tools.md`) say both binaries are Pro-only and work only
against a Pro-licensed instance, so neither is offered here.

**Tools checked (2026-11-29, against the public GitHub organization `DefectDojo` and each repository):**

| Tool | Source | Listed | Why |
|---|---|---|---|
| REST API import/export (this application) | https://github.com/DefectDojo/django-DefectDojo (BSD-3-Clause); docs https://docs.defectdojo.com/automation/api/api-v2-docs/ | yes | The open-source way to do the Universal Importer's and CLI's jobs (Build step 1). |
| DefectDojo GitHub Action | https://github.com/DefectDojo/defectdojo-action (BSD-3-Clause; release v1.0.0 published 2026-10-26, tag `v1.0.0` → commit `19cdb2252df096dde1757c6c4e13158dda922311`) | yes | README: "The official GitHub Action for DefectDojo", works with Pro or Community Edition. |
| DefectDojo MCP Server | https://github.com/DefectDojo/defectdojo-mcp (BSD-3-Clause; release v0.1.0 published 2026-11-11; PyPI package `defectdojo-mcp-server`, author DefectDojo Inc) | yes | README: "official open-source MCP server", works with open-source DefectDojo 2.x and 3.x. |
| Universal Importer, DefectDojo CLI | Pro downloads | no | Proprietary Pro binaries (see above). |
| `DefectDojo/agent-skills` | GitHub | no | "Requires DefectDojo Pro". |
| `DefectDojo/defectdojo_api` | GitHub (MIT) | no | Not maintained: last push 2023-02-24. |
| `DefectDojo/defectdojo-java-client` | GitHub | no | No licence; last push 2021-08-30. |
| `DefectDojo/Burp-Plugin` | GitHub | no | Archived. |
| `DefectDojo/godojo`, `DefectDojo/earlylight`, `DefectDojo/homebrew-tap` | GitHub | no | An installer and a detector engine (and its Homebrew tap), not clients for getting findings in or out. |

**Built as (P9 9.3).**
- Registry: `dojo/pro/connectors/external_tools.py`, a static tuple (`TOOLS`) checked by `validate_tools` on every
  render: maintainer must be DefectDojo, the repository must be `https://github.com/DefectDojo/<repo>`, and every link
  plain https with no credentials; anything else raises. No outbound request and no release lookup: versions are not
  shown.
- View: `external_tools` in `dojo/pro/connectors/ui/views.py` (login required, GET only) at `external-tools` →
  `pro_external_tools`, template `pro/connectors/external_tools.html`. It lives in the connectors app (next to Add
  Findings) instead of a new `dojo/pro/ingest` app, which would need an `INSTALLED_APPS` line in an OSS file.
- Page: an info callout that the examples use the placeholders `YOUR_API_KEY` and `https://defectdojo.example.com`,
  with links to the user's API key page (`api_v2_key`, omitted while API tokens are disabled) and the API docs
  (`swagger-ui_oa3`); then one card per tool with Pro's card header (icon and name), our own description, Maintained
  by DefectDojo, licence, what it works with, Repository and Documentation links, and an accordion of setup snippets
  (first open) in place of Pro's versions accordion. The REST API card carries the callout "Pro CLI binaries are not
  distributed with the open-source build." and the import, reimport and findings-export curl examples. The user's
  token is never rendered.
- Navigation: `NavItem("import.external_tools", _("External Tools"), "fa-file-arrow-up", ("pro_external_tools",))`
  after Smart Upload and Unassigned Findings (since P9 9.1) and before Universal Parser. Deviation: the item is
  labelled "External Tools", the page's own title, not Pro's "Universal Importer", because the Universal Importer is
  not on the page; "universal importer" is a palette keyword. Pro's account-menu link is added by one `Pro:` line
  in the account menu of OSS `base.html` (owner answer 2026-12-02), shown to any signed-in user.
- Tests: `unittests/pro/test_ingest_external_tools.py` (the four named tests plus POST refused, https-only links, the
  registry's DefectDojo-only rule and its refusals, escaping, the nav item, and a query count that does not grow with
  data).

## Deliberately not planned

| Input item | Reason |
|---|---|
| Per-scan-type subtypes for the OSS API-pull tools (Pro's "Scan Types for <Tool>" sub-table on Black Duck, Bugcrowd, Cobalt.io, Edgescan, SonarQube) | Not feasible for these tools: each OSS API parser imports one scan type into one test. Native connectors do get subtypes ([connector framework](#connector-framework-native-finding-connectors) and the sub-table in [Records table parity](#records-table-parity)); SonarQube's issues and hotspots stay in one test, and [Security Issue Types](#sonarqube-connector) chooses what is pulled. |
| Building every catalog connector now | The owner's direction: scaffolding plus the target connectors first; every other catalog entry is listed under [Later connectors](#later-connectors) and added one spec and fetcher at a time. |
| Pro's incremental cursors and page-by-page streaming (Wiz, Microsoft Defender for Cloud, CrowdStrike; changelog 3.2.400) | Not compatible with this build's import path: every sync reimports a complete report with `close_old_findings=True`, so a partial or incremental report would close findings. Fetchers do full pulls bounded by `MAX_REPORT_BYTES` and `MAX_FINDINGS_PER_REPORT`. |
| Wiz Asset Exposure (network exposure, vulnerable-asset exposure, 30-day ageing) and the runtime reachability verdict | OSS has no asset-exposure model; Pro records these as asset evidence, never as findings. Revisit with an exposure feature outside this section. |
| Mapping Wiz framework tags to Pro's Control Coverage | No control catalog exists in this fork; the NIST 800-53, PCI DSS and CIS tags are still added to findings ([Wiz connector](#wiz-connector)). |
| Pro's asset types set from vendor data (changelog 3.4.200) | OSS `Product` has no asset-type field to set. |
| Pro's asset hierarchy: Google Cloud folder assets, SCC Asset Grouping by Resource Type or Resource (parent assets with child resource assets) | OSS has no parent assets: folders become organizations and findings are grouped by project; the two other grouping options render disabled with their reason ([Google Cloud connectors](#google-cloud-connectors)). |
| GitHub App or OAuth authentication for the GitHub connectors | Pro's forms take a personal access token; the connectors follow them. |
| Discovery for Vulners | Nothing to discover: the Vulners importer reads the whole account's audit report and the record key is only a label (`record_key_is_service_key=False`, `dojo/pro/connectors/registry.py:285`). |
| API-pull and connector scan types in Add Findings' Scan Type list | By design: they need an API Scan Configuration or a connector, not a file, and run through Upstream Connectors (`AddFindingsForm`, `dojo/pro/connectors/ui/forms.py:311`). Fork connector parsers (`dojo/pro/connectors/parsers/`) are never registered in `dojo.tools.factory`, so they never appear there either; scan types of OSS parsers that connectors reuse (`Wiz Scan`, `Github SAST Scan`, `Cloudflare Insights`, ...) stay available for file uploads as before. |
| Messaging delivery health for Slack, Teams and email | Not feasible without instrumenting the OSS notification senders in `dojo/notifications/` at several call sites; webhook status is already shown (`downstream.py:209`), and rule-based alerts record their deliveries through `RuleDelivery` ([Messaging Alerts](#messaging-alerts)). |
| Editable Go-template ticket templates | Not feasible in OSS: Jira tickets are rendered from Django templates chosen by directory (`JIRA_Project.issue_template_dir`); [Ticket template Test Render](#ticket-template-test-render) previews them instead. |
| Classic Jira migration banner | Not needed: the OSS Jira integration (`JIRA_Instance`, `JIRA_Project`, `JIRA_Issue`) is this build's downstream connector, so there is nothing to migrate. |
| "Request Upstream Connector" footer tile | Pro's tile opens DefectDojo Inc.'s Support page (Pro Cloud only); this fork has no support channel to point it at. |
| Pro's Asset Identity matching (tool identifier, container repository) in auto-mapping | A separate Pro feature, off by default in Pro; [Auto-mapping](#auto-mapping-and-asset-creation) matches by name, as Pro does with it off. |
| MCP items: `/api/v2/mcp/` versus Pro's `/mcp`, stateless transport, the token-in-prompt workaround, the five read-only tools and example prompts, and the optional `LOGIN_EXEMPT_URLS` change | Owned by the ai-sensei section of this guide. |
| Requested nav change: MCP item under SENSEI + AI | Already done: `dojo/pro/shell/navigation.py:148`. |
| Requested `CELERY_BEAT_SCHEDULE` entry `pro-connectors-dispatch-due` | Already done: `dojo/settings/settings.dist.py:1185-1188` (every 5 minutes). |
| Requested `.dd-dialog { margin: auto; }` fix | Already done: `components/tailwind.css:2023`. |
| Adversarial review: `dispatch_due`/`request_operation` race | Already fixed: `request_operation` wraps the "already queued" check and the create in `transaction.atomic()` with `UpstreamConnector.objects.select_for_update()` (`dojo/pro/connectors/services.py:219-220`); `dispatch_due` queues only through it. |
| Adversarial review: residual SSRF through redirects in OSS clients | Planned, not dropped: [Connector egress policy](#connector-egress-policy). Native fetchers use `make_ssrf_safe_session()` from the start. |
| Dev database artifacts (connector "SonarCloud Demo" with record `demo_project` and test 15, test 17 "Add Findings check", the admin's REST API token) | Owned by `platform-settings.md` "Housekeeping: Selenium sidebar tests, Tagulous console error, leftover dev data" (step 4: list the records to the owner, delete each through its own page on approval). That list names all of them. |
| Operational notes (touched `dojo/settings/settings.py` to reload uwsgi; restarted the celeryworker container) | No code change; nothing to build. |
