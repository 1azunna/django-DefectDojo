# Rules Engine gaps: canvas, egress nodes, webhook receivers, triggers

Pro's Triage Engine (Rules Engine v2, sidebar Act > Triage Engine `BETA`: Rules, Runs, Deliveries, Webhook
Receivers) runs graph rules: one trigger node, then logic, finding/asset change nodes and egress nodes, edited on
a drag-and-drop canvas, executed atomically as the rule owner, with every outbound side effect written to a
Deliveries ledger before it is sent. This fork already ships the engine in `dojo/pro/rules/` (label
`pro_rules`): models `Rule`, `RuleVersion`, `RuleRun`, `RuleRunNode`, `RuleDelivery`, `RuleSecret`
(`models.py`); the node catalogue and its Pro-shaped `catalogue()` payload (`nodes.py`); graph validation
(`graph.py:validate_graph`); the executor (`engine.py:Executor`); finding change nodes through OSS helpers
(`actions.py`); In-App Alert, Email and Webhook egress (`egress.py`); Celery tasks `run_rule_task`,
`run_rules_for_import`, `schedule_tick`, `dispatch_delivery`, `prune_rule_history` (`tasks.py`, beat entries in
`dojo/settings/settings.dist.py`); pages Rules, builder, Runs, Deliveries, Rule History, Export OpenVEX
(`ui/views.py`, `dojo/templates/pro/rules/`, `dojo/static/dojo/js/pro/rules-builder.js` and `rules.js`); tests
`unittests/pro/test_rules_*.py`. The builder is form mode (one linear chain). The features below add the
missing node types, triggers, inbound webhooks and the canvas by extending these same modules: new node types go
into `nodes.NODE_TYPES` (and leave `nodes.UNAVAILABLE_CATALOGUE`), run-time behaviour into `Executor._dispatch`,
egress into `egress.record` / `egress.send`, and every new page follows the ground rules.

## Feature index

| Feature | Priority | Size | Depends on | Owner decision needed |
|---|---|---|---|---|
| Delivery sweep and housekeeping | P1 | S | none | no |
| Slack and Microsoft Teams egress | P1 | M | none | no |
| Jira egress (Create a JIRA Issue) | P1 | M | none | no |
| Accept Risk: add to an existing acceptance | P2 | S | none | no |
| Preview carries planned tags and notes | P2 | S | none | no |
| Report egress (Generate a Report) | P2 | M | `dojo/pro/reporting` (built); Slack and Microsoft Teams egress for announcements | no |
| Visual canvas builder | P2 | L | none | no |
| Finding-change events and cascades | P2 | M | none | yes: whether hand edits wake rules |
| Engine item kinds (asset and payload items) | P2 | M | none | no |
| On a Missing Scan trigger | P2 | M | Engine item kinds | no |
| Webhook receivers, On an Inbound Webhook, Find Findings by a Value | P2 | L | Engine item kinds | yes: a public token URL and its login exemption |
| Jira receiver (two-way sync) | P3 | M | Webhook receivers | answered 2026-12-02: OSS `jira_web_hook` stays the only receiver; not built |
| When a Group of Scans Has Landed trigger | P3 | L | Engine item kinds | no |
| Asset nodes and On Asset Event | P3 | L | Engine item kinds; Finding-change events and cascades | yes: which asset nodes and events to ship |
| Rules Engine REST API | P3 | M | none | no |

Shared vocabulary for every feature below: a delivery row is written before any send (`egress.record`), simulate
mode writes `simulated` rows and never sends, preview (`services.preview`) writes nothing and records nothing,
and an egress channel this instance cannot use is reported through `nodes.unavailable_nodes()` (palette greyed
with the reason; saving an enabled rule with it is refused by `validate_graph(..., unavailable=...)`; a queued
send becomes `skipped` with the reason via `egress.PermanentError(..., skip=True)`).

## Delivery sweep and housekeeping

**Pro reference.** Deliveries statuses: `simulated`, `skipped` (amber), `pending`, `dispatched`, `sent`
(green), `failed`, `dead` (red). Live sends get six attempts with backoff ("Attempt n of 6" in the expanded
row). "A dispatched row with no callback in 6 h becomes `dead`." `Replay` on failed or dead rows needs Rule
Edit. The Rules sidebar item stays highlighted on every rule sub-page (edit, history).

**Current state.** `tasks.dispatch_delivery` (`dojo/pro/rules/tasks.py:119`) sets `DISPATCHED`, bumps
`attempts`, then sends synchronously; a worker killed between the two leaves the row `dispatched` forever, and
`RuleDelivery` has no dispatch timestamp to age it by. `RuleDelivery.can_replay` (`models.py:211`) already
allows `dead`. The nav item `triage.rules` (`dojo/pro/shell/navigation.py:200`) has
`active_for=("pro_rule", "pro_rule_add")`, so it is not highlighted on `pro_rule_history`.

**Build.**
1. `models.py` `RuleDelivery`: add `dispatched_at = models.DateTimeField(null=True, blank=True)`. Migration
   `dojo/pro/rules/migrations/0002_ruledelivery_dispatched_at.py` (new).
2. `constants.py`: `DISPATCH_STALL_HOURS = 6` (new).
3. `tasks.dispatch_delivery`: set `dispatched_at = timezone.now()` together with `status` and `attempts`
   (add it to `update_fields`).
4. `tasks.py`: new task `sweep_stalled_deliveries()`: one `UPDATE` of rows with `status=dispatched` and
   `dispatched_at < now - 6h` (rows with `dispatched_at IS NULL` use `created_at`) to `status=dead`,
   `last_error=_("No confirmation within 6 hours: the send was interrupted. Replay it to try again.")`. When it
   updated rows, call `record_event(source=Source.RULES, operation="delivery_sweep", status=Status.FAILED,
   summary=...)` (`dojo/pro/diagnostics/services.py:138`). Return the count.
5. `dojo/settings/settings.dist.py`, inside the existing `CELERY_BEAT_SCHEDULE.update({...})` block next to
   `pro-rules-prune-history`: `"pro-rules-sweep-deliveries": {"task":
   "dojo.pro.rules.tasks.sweep_stalled_deliveries", "schedule": timedelta(minutes=30)}`.
6. `dojo/pro/shell/navigation.py`: `triage.rules` `active_for=("pro_rule", "pro_rule_add", "pro_rule_history")`.

**Done when.**
- `unittests/pro/test_rules_egress.py` gains `DeliverySweepTest` with `test_stalled_dispatched_becomes_dead`,
  `test_recent_dispatched_untouched`, `test_sent_and_simulated_untouched`, `test_legacy_row_without_timestamp_swept`,
  `test_swept_row_is_replayable` (through `services.replay_delivery`), all passing.
- `dispatch_delivery` stores `dispatched_at` (assert in an existing `EgressTest` send test).
- On `pro_rule_history` the Rules nav item renders active (view test in `test_rules_views.py`).
- Ruff, `manage.py check`, `makemigrations --check` clean.

**Watch for.** The sweep must never touch `simulated` or `pending` rows, and must not re-queue a send: a row
whose send may have reached the destination is only made replayable, never retried automatically.

## Slack and Microsoft Teams egress

**Pro reference.** Palette (Egress, purple): `notify.slack` "Send a Slack Message" and `notify.msteams` "Send a
Microsoft Teams Message". Fields, in order:
- `Connection` (type `connection`, required): a Messaging Connector; Slack's carries the bot token, Teams' the
  workflow URL. No instance-wide fallback.
- `Destination` (Slack: the channel).
- `One Message per Finding` (boolean, default off = one digest message per run).
- `Message` (template, default `{{finding.severity}}: {{finding.title}} ({{product.name}})`): one line per
  finding.
- `Findings Listed in the Digest` (number, default `10`).
- `Card Facts` (comma-separated keys shown as facts on the card).
Deliveries: CHANNEL chip `Slack` / `Microsoft Teams`, TARGET the channel or host, MODE, FIDELITY `exact` (the
stored payload is the body sent). An unavailable channel is skipped with a reason, not failed.

**Current state.** Both types sit in `nodes.UNAVAILABLE_CATALOGUE` (`dojo/pro/rules/nodes.py:190`) with "Not
available in this build." `constants.Channel` has `alert`, `email`, `webhook`; `egress.record` maps only those
three node types; `egress.send` routes only those three. OSS keeps one Slack workspace (`System_Settings`
`enable_slack_notifications`, `slack_token`, `slack_channel`) and one Teams incoming webhook
(`enable_msteams_notifications`, `msteams_url`), which `dojo/pro/connectors/downstream.py:_messaging` already
shows as the configured messaging connectors.

**Build.**
1. `constants.py`: `Channel.SLACK = "slack", _("Slack")`, `Channel.MSTEAMS = "msteams", _("Microsoft Teams")`;
   add both to `CHANNEL_FOR_NODE`; `MAX_DIGEST_ITEMS = 50`. A new migration in `dojo/pro/rules/migrations/`
   (AlterField on `RuleDelivery.channel` choices; the app is at `0001_initial` today, so this is `0002_...` unless
   another rules feature landed first: take the next free number).
2. `nodes.py`: remove both from `UNAVAILABLE_CATALOGUE` and add `("ticket.downstream", _("Create a Downstream
   Ticket"), "Egress")` and `("notify.sns", _("Publish to an SNS Topic"), "Egress")` there (palette order in
   `PALETTE_ORDER`); add two `_node(...)` entries with config:
   `connection` (new field type `connection`, default `"system"`), `destination` (`string`, Slack only, default
   `""`, help "A channel such as #security. Leave empty for the instance's default channel."), `per_item`
   (`boolean`, False, label "One Message per Finding"), `message` (`template`, Pro default), `digest_count`
   (`number`, 10, 1..`MAX_DIGEST_ITEMS`), `facts` (`chip_list`, values limited to `conditions.TEMPLATE_TOKENS`
   keys, unknown keys are a validation error). Teach `_clean_value` the `connection` kind (value must be one of
   the connection ids for that node type).
3. `nodes.unavailable_nodes`: Slack unavailable when `not enable_slack_notifications` ("Slack notifications are
   switched off for this instance. Turn them on under System Settings.") or no `slack_token` ("No Slack token is
   set in System Settings."); Teams when `not enable_msteams_notifications` or no `msteams_url` (same wording).
4. `ui/views.py:_builder_context`: add `options.connections = {"notify.slack": [{"value": "system", "label":
   "Slack - <slack_channel or Workspace>"}], "notify.msteams": [{"value": "system", "label": "Microsoft Teams -
   <host>"}]}` (empty lists when unavailable). `rules-builder.js:renderField`: `case 'connection'` renders a
   select from `data.options.connections[step.type]`.
5. `egress.record`: use `CHANNEL_FOR_NODE[type_]`; per item when `config["per_item"]` (cap
   `MAX_ITEM_DELIVERIES`, as the webhook does) else one digest row; `destination = {"channel": ...}` (Slack) or
   `{}` (Teams; the URL is read at send time, never stored); `target` = channel or Teams host. Payload builders
   `_slack_payload(lines, facts, ctx)` -> `{"channel", "text", "blocks": [header, section per listed finding with
   link, "and N more" context, facts fields]}` and `_teams_payload(...)` -> an Adaptive Card message
   `{"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content":
   {...}}]}`. Lines come from `render_template(config["message"], token_values(finding, ctx))`; the digest lists
   `digest_count` findings plus a count line. Fidelity `exact`.
6. `egress.send`: route `SLACK` to `_send_slack(delivery, system_settings)`: re-check enabled + token (skip
   otherwise), POST `https://slack.com/api/chat.postMessage` with `Authorization: Bearer <slack_token>` through
   `make_ssrf_safe_session()`; HTTP 429/5xx -> retry (`RuntimeError`); JSON `ok: false` with `error` in
   `invalid_auth`, `account_inactive`, `token_revoked`, `channel_not_found`, `not_in_channel` ->
   `PermanentError`; other `ok: false` -> retry. Store `{"status_code", "ts"}` in `response` and
   `external_ref = ts`. `MSTEAMS` to `_send_msteams`: re-check, `validate_url_for_ssrf(msteams_url)`, POST through
   `make_ssrf_safe_session()` with `allow_redirects=False` and `webhooks_notifications_timeout`; same 2xx/4xx/5xx
   handling as `_send_webhook`.
7. `engine.Executor.node_egress`: preview summary `would_record` = findings count when `per_item`, else 1 (extend
   the existing `per_item` check to these types).

**Done when.**
- `test_rules_egress.py` gains `SlackTeamsEgressTest`: `test_simulate_records_slack_digest_without_sending`,
  `test_per_item_writes_one_row_per_finding`, `test_slack_send_posts_through_ssrf_session` (patch
  `make_ssrf_safe_session`), `test_slack_invalid_auth_is_dead`, `test_slack_ratelimit_retries`,
  `test_teams_blocked_url_is_dead`, `test_disabled_channel_skipped_with_reason`,
  `test_token_never_in_payload_or_response`, `test_unavailable_node_refused_on_enabled_save`.
- `nodes.catalogue()` lists both types without an `unavailable` entry when configured; palette shows them active.
- Deliveries page filter offers Slack and Microsoft Teams; rows show the right chip and target.
- Side-by-side with Pro's field order and labels in the inspector, light and dark.
- Ruff, check, `makemigrations --check` clean.

**Watch for.** The Slack token and Teams URL are read from `System_Settings` at send time and never copied into
`destination`, `payload` or `response`. Message text is rendered through `render_template` only (whitelisted
tokens); Slack `mrkdwn` special characters (`<`, `>`, `&`) in finding titles must be escaped.

## Jira egress (Create a JIRA Issue)

**Pro reference.** `ticket.jira` "Create a JIRA Issue" (Egress). Fields: `Skip Findings That Already Have an
Issue` (boolean, default on); `Update an Existing Issue` (boolean, default off, visible when skip is off).
Summary, description and priority come from the asset's Jira configuration. One delivery per finding: CHANNEL
`Jira`, TARGET the Jira project key, TITLE the finding title, STATUS `skipped` with REASON when the finding cannot
be pushed (Pro example: "no downstream issue tracker is assigned to this engagement or product"), FIDELITY
`dojo request` (the payload is DefectDojo's request, not the Jira body), REFERENCE the issue key linking to the
issue (`external_ref`, `external_url`). Node summary keys: `recorded`, `skipped_already_ticketed`,
`skipped_no_project`.

**Current state.** `ticket.jira` is in `nodes.UNAVAILABLE_CATALOGUE`. OSS Jira API used by this app:
`dojo/jira/services.py` `push(obj, *args, **kwargs)` (wraps `jira_helper.push_to_jira`; pass `force_sync=True`
to get `(success, message)`), `push_succeeded(result)`, `has_issue(obj)`, `get_issue(obj)`, `get_url(obj)`,
`get_project(obj)`, `is_enabled()`, `can_be_pushed(obj)` (returns `(bool, message, code)`, codes such as
`error_no_jira_project`, `error_below_minimum_threshold`, `error_not_active_or_verified`).

**Build.**
1. `constants.py`: `Channel.JIRA = "jira", _("Jira")`; `Fidelity.DOJO_REQUEST = "dojo_request", _("dojo
   request")`; `CHANNEL_FOR_NODE["ticket.jira"]`. Migration (choices).
2. `nodes.py`: move `ticket.jira` into `NODE_TYPES` with `skip_existing` (`boolean`, True) and `update_existing`
   (`boolean`, False, `visible_when: {"field": "skip_existing", "equals": False}`). `unavailable_nodes`: "Jira is
   switched off for this instance. Turn it on under System Settings." when `not jira_services.is_enabled()`.
3. `egress.record` for `ticket.jira`: one row per finding (cap `MAX_ITEM_DELIVERIES`). Per finding, in this
   order: has an issue and `skip_existing` -> no row, count `skipped_already_ticketed`; has an issue and not
   `update_existing` -> same; no Jira project (`get_project(finding)` is None) -> a `skipped` row with
   `last_error` "No Jira project is configured for this asset or engagement." and count `skipped_no_project`;
   otherwise a row (`simulated` or `pending`) with `payload = {"finding_id", "operation": "create"|"update",
   "jira_project": key, "summary": finding.title}`, `target` = project key, fidelity `dojo_request`. A finding in
   a finding group stands for its group (OSS pushes the group): record one row per group and count the other
   members as `skipped_already_ticketed`.
4. `egress.send` -> `_send_jira(delivery)`: reload the finding (skip "The finding was deleted." when gone);
   `can_be_pushed(finding)` false -> `PermanentError(message, skip=True)`; an issue appeared since recording and
   the operation is `create` -> `PermanentError(_("The finding already has a Jira issue."), skip=True)`;
   `result = jira_services.push(finding, force_sync=True)`; `push_succeeded(result)` false -> `RuntimeError`
   with the helper's message (retried with the existing backoff). On success set `external_ref =
   get_issue(finding).jira_key`, `external_url = get_url(finding)`, `response = {"operation": ...}`.
5. Preview (`Executor.node_egress`): compute the same skip counts without any Jira call; `would_record` =
   rows that would be written.
6. Deliveries page: REFERENCE already links `external_url` (`dojo/templates/pro/rules/delivery_list.html:66`);
   no template change beyond the new channel in the filter (it reads `Channel.choices`).

**Done when.**
- `test_rules_egress.py` gains `JiraEgressTest` (patch `dojo.jira.services.push`):
  `test_simulate_writes_rows_and_never_pushes`, `test_live_push_sets_reference`,
  `test_no_project_is_skipped_row_with_reason`, `test_existing_issue_counted_not_recorded`,
  `test_update_existing_pushes_update`, `test_push_failure_retries_then_dead`,
  `test_finding_group_recorded_once`, `test_jira_disabled_makes_node_unavailable`.
- A run trace shows `skipped_no_project` / `skipped_already_ticketed` chips on the Runs page.
- Ruff, check, `makemigrations --check` clean.

**Watch for.** The push runs inside `dispatch_delivery` (a Celery task) with `force_sync=True`; without it the
helper returns an `AsyncResult` and the row would be marked `sent` before anything was pushed. The HTTP call is
the OSS Jira client's: the node never builds Jira URLs or bodies itself. OSS push gating (minimum severity,
active/verified) is honoured through `can_be_pushed`, so the skip reason shown is the helper's own message.

## Accept Risk: add to an existing acceptance

**Pro reference.** `finding.risk_accept` "Accept Risk" fields: `How` select `simple` (default) | `acceptance`;
`Accepted` (boolean, default on, visible for `simple`; off un-accepts); `Risk Acceptance` (`select_endpoint`,
visible for `acceptance`: findings are added to that risk acceptance record); `Accept Without Review Up To`
(severity select, default `No limit`: the most severe finding the rule may accept on its own). Findings above
the limit are not accepted (Pro's Risk Acceptances 2.0 queues them for review; without it they are left alone).
An unrecognized finding severity counts as above the limit. Preview creates nothing.

**Current state.** `nodes.py:146` config has only `max_severity` (default `Low`, no "No limit");
`actions._plan_risk_accept` (`actions.py:130`) needs `enable_simple_risk_acceptance`; `_apply_risk_accept`
(`actions.py:286`) calls `ra_helper.simple_risk_accept`. Un-accepting and the `acceptance` mode are missing.
OSS helpers: `dojo/risk_acceptance/helper.py` `add_findings_to_risk_acceptance(user, risk_acceptance, findings)`,
`simple_risk_accept(user, finding)`, `risk_unaccept(user, finding)`; `Engagement.risk_acceptance` is the M2M
(reverse query name `engagement`).

**Build.**
1. `nodes.py` `finding.risk_accept` config, in Pro order: `how` (`select`, `simple`|`acceptance`, labels
   "Simple Risk Acceptance" / "Add to a Risk Acceptance"), `accepted` (`boolean`, True, `visible_when how
   equals simple`), `risk_acceptance` (new kind `risk_acceptance`, `visible_when how equals acceptance`),
   `max_severity` (options `""` "No limit" first, then `conditions.SEVERITIES`; default `""` for new nodes;
   saved graphs keep their stored value). Description: "Risk-accepts each finding, or adds it to a risk
   acceptance."
2. `nodes._clean_value` kind `risk_acceptance`: an int id of an existing `Risk_Acceptance`; required when `how`
   is `acceptance`. `services._check_references` (`services.py:184`): the saving user must have
   `Permissions.Risk_Acceptance` on that acceptance's product (`user_has_permission(user, ra.engagement.product,
   Permissions.Risk_Acceptance)`; `Risk_Acceptance.engagement` is a property, `risk_acceptance/models.py:96`), else
   `PermissionDenied`.
3. `ui/views.py:_builder_context`: `options.risk_acceptances` = `Risk_Acceptance.objects.filter(engagement__product
   __in=get_authorized_products(Permissions.Product_Edit, user)).distinct().order_by("-created")
   .values("id", "name")[:500]` with label `"<name> (#id)"`; `rules-builder.js` `case 'risk_acceptance'`
   renders a select.
4. `actions._plan_risk_accept`: severity gate first (unknown severity or above the cap -> `Skip(GATED)`; `""`
   means no cap). `simple` + accepted: today's plan. `simple` + not accepted: plan an un-accept only for
   `risk_accepted` findings (`{"risk_accepted": False, "fields": {"risk_accepted": False}}`), else unchanged.
   `acceptance`: skip `NOT_ELIGIBLE` unless the finding's engagement holds that acceptance
   (`finding.test.engagement.risk_acceptance.filter(id=...)`) and the product has
   `enable_full_risk_acceptance`; unchanged when already in `accepted_findings`.
5. `actions._apply_risk_accept`: route to `simple_risk_accept`, `risk_unaccept(user, finding, source=...)` or
   `add_findings_to_risk_acceptance(user, ra, [finding])`. Load the acceptance once per node (cache on `ctx`).

**Done when.**
- `test_rules_actions.py` `FindingActionTest` gains `test_add_to_acceptance_uses_helper` (patch the helper,
  assert called), `test_acceptance_on_other_engagement_not_eligible`, `test_unaccept_simple`,
  `test_no_limit_accepts_critical`, `test_unknown_severity_is_gated`, `test_preview_creates_no_acceptance_rows`.
- `test_rules_views.py` gains `test_save_refuses_acceptance_outside_users_products` (403 JSON).
- The inspector shows/hides `Accepted` and `Risk Acceptance` with `How`, labels as Pro.

**Watch for.** Never create `Risk_Acceptance` rows or set `accepted_findings` by hand; the helpers write the
notes, endpoint statuses and Jira comments that make the change auditable.

## Preview carries planned tags and notes

**Pro reference.** Preview "uses the real engine, but nothing is written, no run is recorded, egress is forced to
simulate, and everything is rolled back"; its per-node trace shows items in, items out per handle, and what each
node would change. A later node must see what earlier nodes would have done.

**Current state.** `actions.preview_apply` (`actions.py:172`) mirrors only `change["fields"]` on the in-memory
finding. Planned tags and notes live in M2M/related rows, so in preview a later `filter.if` on `finding.tags`
(`conditions.field_value`, `conditions.py:471`) and a second `finding.add_tags` / `finding.add_note`
(`_plan_add_tags`, `_plan_add_note`) do not see them. `Executor.node_filter` already switches to Python
evaluation for findings in `self._modified` (`engine.py:171`).

**Build.**
1. `actions.preview_apply`: also record `change.get("tags")` in `finding._pro_planned_tags` (a set, lowercase) and
   `change.get("note")` in `finding._pro_planned_notes` (a list).
2. `conditions.field_value("finding.tags")`: return stored tag names plus `getattr(finding,
   "_pro_planned_tags", ())`.
3. `actions._plan_add_tags` / `_plan_add_note`: treat planned tags / notes as present (so the second node reports
   `unchanged`).
4. Mark the finding in `self._modified` for tag and note changes too (already done for every planned change;
   keep it).

**Done when.** `test_rules_actions.py` `RunModesTest` gains `test_preview_tag_visible_to_later_filter` (add tag
-> If `finding.tags has x` routes `true`), `test_preview_second_add_note_unchanged`, and
`test_preview_writes_nothing` (`test_rules_actions.py:151`) still passes, extended to assert the finding's tags
and `Notes` are unchanged after the preview.

**Watch for.** The planned attributes exist only on preview's cached instances (`Executor._cache`); live runs
re-load findings from the database and must never read them.

## Report egress (Generate a Report)

**Pro reference.** `report.generate` "Generate a Report" (Egress). Fields, in order:
- `Report Template` (required).
- `Format`: `pdf` (default), `html`, `csv`, `xlsx`, `json`. Data formats carry only Tabular and Detail blocks;
  a template with neither makes the delivery fail and creates no report.
- `Findings Included`: `batch_findings` (default), `template_default`, `trigger_tests` "Findings of the
  Triggering Imports", `each_finding` "One Report per Finding", `each_asset` "One Report per Asset".
- `Announce Over` (optional messaging connection); `Announce To` once a connection is chosen; `Announcement`
  (template, default `Report ready: {{ctx.report_url}}`; also `{{ctx.import_summary}}`, `{{ctx.finding_title}}`,
  `{{ctx.asset_name}}`).
- `Delete Generated Reports After (Days)`.
Per-item scopes respect a per-node ceiling (default 1000); the excess produces one `skipped` delivery. A template
variable the scope cannot fill is refused at save time. The announcement is a separate delivery (channel of the
connection) from the report delivery (channel `report`).

**Current state.** `report.generate` is in `nodes.UNAVAILABLE_CATALOGUE`. `dojo/pro/reporting/services.py`
offers `request_report(*, template, user, file_format, scope, name="")` (creates a pending `GeneratedReport`,
queues `generate_report_task` on commit), `build_scope(variable, obj)`, `template_blocks(template)`,
`template_variables(blocks)`, `scope_variable(variables)`, `delete_report(report)`; formats
`reporting.constants.OutputFormat`; block types `BlockType.TABULAR`/`DETAIL`; scopes are
`Variable.ORGANIZATION|ASSET|ENGAGEMENT|TEST` only (no finding-list scope); download URL name
`pro_reporting_generated_download`. `GeneratedReport` has no retention field.

**Build.**
1. `constants.py`: `Channel.REPORT = "report", _("Report")`; `MAX_REPORTS_PER_NODE = 1000`. Migration (choices +
   the table below).
2. `models.py` (new) `RuleReport`: `delivery` OneToOne `RuleDelivery` (CASCADE), `report` FK
   `pro_reporting.GeneratedReport` (SET_NULL, null), `delete_after` DateField null. Side table: reporting's model
   stays untouched.
3. `nodes.py` `report.generate` config: `template` (new kind `report_template`, required), `format` (select from
   `OutputFormat`, default `pdf`), `findings` (select: `template_default` "The Template's Own Scope",
   `trigger_tests` "Findings of the Triggering Imports", `each_asset` "One Report per Asset"; default
   `each_asset`), `announce_over` (`connection`, optional, Slack/Teams ids from the Slack and Teams feature, or
   `""`), `announce_to` (`string`, `visible_when announce_over not_in [""]`), `announcement` (`template`, Pro
   default), `delete_after_days` (`number`, default 0 = keep). Validation: the template's
   `scope_variable(template_variables(template_blocks(template)))` must be fillable by `findings`
   (`template_default` only when it is `""`; `each_asset` when it is `""`, `asset` or `organization`;
   `trigger_tests` for any, and only under `trigger.import` / `trigger.finding`), else "This template needs a
   <variable> that this choice cannot supply."; data formats need a Tabular or Detail block.
4. `_builder_context`: `options.report_templates` = `ReportTemplate.objects.order_by("name").values("id",
   "name")` (templates are shared configuration, as on `pro_reporting_templates`), `[{value, label}]`.
   `rules-builder.js` `case 'report_template'`.
5. `egress.record` for `report.generate`: one `RuleDelivery` per report to produce (per distinct asset or
   triggering test; one for `template_default`), `channel=report`, `target` = scope label, `title` = template
   name, payload `{"template_id", "format", "scope_type", "scope_id"}`, fidelity `summary`; past
   `MAX_REPORTS_PER_NODE` write one `skipped` row "Report ceiling reached: N more not generated.". Create the
   `RuleReport` rows with `delete_after`.
6. `egress.send` -> `_send_report(delivery)`: resolve the scope object (gone -> skip with reason), call
   `request_report(template=..., user=rule owner, file_format=..., scope=build_scope(...), name=f"{rule} run
   #{run}")`, store `report.id` on `RuleReport` and `external_ref = f"report #{id}"`, `external_url` = absolute
   `pro_reporting_generated_download`. Then, when `announce_over` is set, create the announcement delivery (a
   Slack/Teams row whose message renders `ctx.report_url`, `ctx.asset_name`, `ctx.import_summary`) and queue it.
   `ctx.report_url`, `ctx.asset_name`, `ctx.import_summary`, `ctx.finding_title` join
   `conditions.TEMPLATE_TOKENS`.
7. Show `batch_findings` and `each_finding` in the `findings` select as disabled options with the reason "Not
   available in this build: reports are scoped to an organization, asset, engagement or test, not to a list of
   findings." (`config_schema` option entries carry `disabled` and `help`; teach `renderField` to render them).
8. `tasks.prune_rule_history`: delete reports whose `RuleReport.delete_after` has passed via
   `reporting.services.delete_report`.

**Done when.**
- `test_rules_egress.py` gains `ReportEgressTest`: `test_simulate_records_without_requesting`,
  `test_live_requests_one_report_per_asset` (patch `request_report`), `test_owner_scope_only` (an asset the owner
  cannot view yields no report), `test_unfillable_template_refused_on_save`, `test_data_format_needs_table_block`,
  `test_ceiling_writes_one_skipped_row`, `test_announcement_is_separate_delivery`,
  `test_prune_deletes_expired_reports`.
- A generated report opens from the delivery's REFERENCE link for the rule owner; Generated Reports page lists it.

**Watch for.** Reports are requested as the rule owner, never as the user who pressed Run Now; the scope object
must come from the owner's `get_authorized_*` querysets.

## Visual canvas builder

**Pro reference.** `/ui/rules-engine-v2/edit/<id>`, top to bottom:
1. Breadcrumb Home > Rules > `<rule name>`.
2. Editable rule name (large, pencil icon) and "Enter a rule description" (small, pencil).
3. Toolbar: `Enabled` checkbox; segmented `Simulate | Live`; `Preview` with a number input (`25`, the preview
   item cap); `Validate`; `Run Now`; save-state button on the right (orange, reads `Saved` when clean).
4. Three panes:
   - Left palette (about 260 px, scrolls): "Drag a node onto the canvas, or click to add it." then groups
     TRIGGERS (green), LOGIC (violet), FINDINGS (orange), ASSETS (teal), EGRESS (purple); each item a coloured dot
     plus label; unavailable items greyed with the reason as tooltip; items that do not apply to the rule's
     trigger dimmed with a tooltip saying why.
   - Centre canvas: dotted grid, pan and zoom, controls `−`, `+` and fit at the bottom-left. Node card: dark
     surface, 1 px border in the category colour, small uppercase category caption with icon, bold label, node
     type in monospace (`trigger.finding`), stats strip from the selected run (`0 in, 500 out`; `500 in, 500 out,
     unchanged 500`; `skipped_no_project 500`). Input dot on the left, output dots on the right; If / Filter has
     labelled `true` / `false` handles (Find Findings by a Value `found` / `not_found`, group trigger `complete` /
     `incomplete`). Edges are orthogonal lines. Top-centre floating chip `Run #3 · Success · finding.created · ×`
     overlays the last run's counts on the nodes (× clears the overlay).
   - Right inspector (about 340 px). Nothing selected: "Rule Basics" numbered list: "A trigger decides when the
     rule runs, what it considers, and what kind of item (findings or assets) flows through the graph." /
     "Drag from a node's dot to wire it to the next one. Hover a connection to remove it, or select it and
     press Delete." / "Logic nodes route and trim what flows on." / "The entity sections change their own kind
     of item, and Egress nodes ticket, notify and report." then "Select a node to configure it. Every egress
     node starts in simulate mode, which records exactly what would be sent and sends nothing." Node selected:
     category caption, label and type, `×` close, description, the fields from `config_schema`, red-outlined
     `Delete Node` at the bottom.
Behaviour: a node with several incoming edges receives their outputs concatenated; a node with nothing wired
into it is legal and runs with an empty input; a connection that would mix finding and asset nodes does not
complete; Run Now saves first.

**Current state.** `dojo/templates/pro/rules/rule_builder.html` + `dojo/static/dojo/js/pro/rules-builder.js`
render form mode: `renderCanvas()` draws a vertical step list, `serialise()` writes positions `{x: 0, y:
i*140}` and a linear chain (`true` after If). Graphs that fail `graph.is_linear` open read-only
(`readOnly = !data.can_save || !data.linear`, `rules-builder.js:30`), although the engine runs them
(`Executor.execute` concatenates incoming edges). `validate_graph` refuses nodes unreachable from the trigger
(`graph.py:96-101`). Palette, inspector (`renderInspector`, `renderField`), toolbar, preview, save, and the
`pro-rules-cat-*` colour classes (`_styles.html`) are reusable. JS strings are English literals.

**Build.**
1. `dojo/static/dojo/js/pro/rules-canvas.js` (new, vanilla, no new dependency): `window.DDProRulesCanvas
   .mount(el, {graph, types, trace, readOnly, strings, onChange, onSelect})`. A transformed layer holds absolutely
   positioned node cards (HTML, focusable `tabindex=0`) over one SVG for edges and the drag-preview edge.
   Interactions: drag background to pan; wheel/pinch and `−` `+` buttons to zoom (0.25 to 2); fit button frames
   all nodes; drag a card to move it (snap 8 px); drag from an output dot to an input dot to connect (refuse
   into triggers, duplicates, cycles, entity mismatch; flash the target red); click an edge to select it, hover
   shows a × to remove; `Delete`/`Backspace` removes the selected edge or node; arrow keys move the selected node
   10 px. Orthogonal edge paths with a handle label on If-style outputs.
2. `rules-builder.js`: replace the step list with the canvas; the state becomes `{nodes, edges}` (positions
   kept); palette drag (HTML5 `dragstart` with the node type, drop at the pointer) and click (place right of the
   selected node and wire from its first free output); `readOnly = !data.can_save`; `payload()` always sends the
   canvas graph; inspector adds an "Outputs" section listing each output handle with a "Connect to…" select of
   other nodes (keyboard path for wiring) and the `Delete Node` button; the save button reads `Save` when dirty
   and `Saved` when clean; `beforeunload` warns while dirty. Graphs whose positions are all equal get an
   automatic layered layout (column = longest path from the trigger, 280 px apart; rows 140 px).
3. Strings: every user-visible JS string comes from `builder.strings`, a dict of `gettext` values built in
   `_builder_context` (`ui/views.py:137`) and read through `json_script`; same for the preview drawer. This
   closes "JS strings English only" for the builder and drawer.
4. `rule_builder.html`: palette help "Drag a node onto the canvas, or click to add it."; canvas container with
   the zoom controls and the run chip; remove the form-mode read-only notice for non-linear graphs.
5. `ui/views.py:_builder_context`: drop `linear`; add `strings`. `graph.py`: keep `is_linear` only if another
   caller remains (grep), else delete it with its test.
6. `graph.validate_graph`: unreachable nodes stop being an error; expose them through a new
   `graph.unreachable_nodes(graph)`; `rule_validate` returns `{"errors": [...], "warnings": ["These nodes are not
   connected to the trigger and will not run: ..."]}` and the builder shows warnings in an amber alert.
7. CSS in `dojo/templates/pro/rules/_styles.html` (dotted grid via `background-image: radial-gradient`, card and
   handle styles using the existing `pro-rules-cat-*` colours, dark mode under `html.dojo-dark`).

**Done when.**
- `test_rules_views.py` gains `test_branching_graph_opens_editable` (builder context `can_save` true, no `linear`
  key), `test_save_false_branch_graph_round_trips_positions`, `test_validate_returns_unreachable_as_warning`,
  `test_builder_strings_translated` (keys present); in `test_rules_graph.py`, `test_cycle_and_orphan` (line 42)
  keeps the cycle error and asserts orphans are no longer errors, and `test_unreachable_nodes_listed` is added.
- Manual check in the browser (light and dark): build "If / Filter" with both branches wired to different
  egress nodes, save, reload: layout, wiring and handle labels persist; Preview shows counts on both branches;
  palette drag and click both add nodes; keyboard-only wiring works through the inspector.
- Side-by-side with Pro's layout and copy above. Ruff clean; no new npm dependency.

**Watch for.** The server remains the authority: the canvas's client checks are convenience only, every save
goes through `services.save_rule` -> `validate_graph`. The earlier form mode silently rewired graphs to a single
chain on save (`serialise()` drops every non-`true` edge); the canvas must save exactly the edges on screen.

## Finding-change events and cascades

**Pro reference.** On Finding Event `Event`: `created` (default), `updated`, `closed`, `reopened`, `any`;
help "Which finding change wakes this rule." Scope is checked before items enter the graph. Changes made by rules
cascade: a rule's write wakes other rules (as `updated`, `closed` or `reopened`), up to depth 3, and a rule never
runs twice in one chain. On updates `ctx.changed_fields` lists the changed field names. Run event fields: `type`,
`depth`, `source`, `rule_path`, `finding_ids`, `changed_fields`, `source_run_id`, `source_rule_id`,
`actor_user_id`, `hand_started`, `occurred_at`; run `stats.cascaded_events`; Runs page column CASCADE DEPTH shows
`root` or the depth.

**Current state.** Events come only from imports: `signals.on_import` -> `tasks.run_rules_for_import`
(`dojo/pro/rules/signals.py`, `tasks.py:75`). `constants.FINDING_EVENTS = ("created", "closed", "reopened",
"any")` (no `updated`); the event help says hand edits and rule edits do not wake rules. `tasks.run_rule_task`
does not pass the event's depth to `services.claim_run(..., depth=0)`; `RuleRun.depth` and `source_run` exist
but stay root; `engine.Result.stats` always writes `"cascaded_events": []`. OSS already tracks status-field
changes without extra reads through `fieldsignals.pre_save_changed` (`dojo/finding/helper.py:103`).

**Owner decision.** Pro wakes rules on hand edits too. Doing so adds one receiver on every finding save. Default
in this guide: hand edits of the tracked fields wake rules (Pro behaviour), gated by a cached "any rule listens"
flag so instances without such rules pay nothing; the alternative is rule-made changes only.

**Build.**
1. `constants.py`: `FINDING_EVENTS = ("created", "updated", "closed", "reopened", "any")`; `MAX_CASCADE_DEPTH =
   3`; `TRACKED_FIELDS = ("active", "verified", "false_p", "is_mitigated", "out_of_scope", "risk_accepted",
   "under_review", "severity", "title", "component_name", "component_version", "mitigation", "impact")`;
   `LISTENER_CACHE_SECONDS = 60`. `nodes.py` `trigger.finding`: add `updated` "Updated" option; event help
   "Which finding change wakes this rule."; node description "Wakes when findings are created, updated, closed
   or reopened, by an import, by hand or by another rule."
2. `dojo/pro/rules/events.py` (new):
   - `classify(changed_fields) -> str`: `reopened` when `active` turns true, `closed` when `is_mitigated`,
     `false_p`, `out_of_scope` or `risk_accepted` turns true / `active` turns false, else `updated`.
   - `note(finding_id, kind, changed_fields, *, source, depth=0, rule_path=(), source_run_id=None,
     source_rule_id=None)`: buffer per transaction (a `contextvars` dict keyed by `(kind, depth, tuple(rule_path))`)
     and register one `transaction.on_commit(flush)` per transaction.
   - `flush()`: one `dojo_dispatch_task(run_rules_for_changes, payload, force_async=True)` per buffer key.
   - `listening(kind) -> bool`: cached (Django cache, `LISTENER_CACHE_SECONDS`) `Rule.objects.filter(enabled=True,
     trigger_type=FINDING_TRIGGER, trigger_event__in=(kind, "any")).exists()`; `services.save_rule`,
     `set_enabled` and delete clear the cache key.
   - A `contextvars.ContextVar` `rule_run_active` set by `services.execute_run` around the executor.
3. `signals.py`: `on_finding_fields_changed(sender, instance, changed_fields, **kwargs)` connected in
   `apps.py:ready()` with `pre_save_changed.connect(..., sender=Finding, fields=TRACKED_FIELDS)`. Return at once
   when `hooks.import_in_progress()` (imports are covered by `on_import`), when `rule_run_active` is set (the
   executor reports its own changes, with depth), when `instance.pk` is None, or when `not
   events.listening(kind)`. Otherwise `events.note(instance.pk, classify(...), sorted(changed_fields),
   source="hand", actor=crum.get_current_user())`.
4. Executor: record per changed finding the field names the action touched (`change["fields"]` keys, plus `tags`,
   `notes`) in `Result.changed_fields: dict[int, set]`. After a successful live or simulate run,
   `services.execute_run` emits, when `run.depth + 1 <= MAX_CASCADE_DEPTH`, `events.note(...)` per finding with
   `depth=run.depth + 1`, `rule_path=[*event.rule_path, rule.id]`, `source_run_id=run.id`,
   `source_rule_id=rule.id`, `source="rule"`; `stats["cascaded_events"] = [{"type", "count"}]`. Preview emits
   nothing.
5. `tasks.py`: `run_rules_for_changes(payload)` fans out like `run_rules_for_import`: enabled rules with
   `trigger_type=FINDING_TRIGGER`, `trigger_event in (kind, "any")`, `id not in rule_path`; event
   `{"type": f"finding.{kind}", "source", "finding_ids", "changed_fields", "depth", "rule_path",
   "source_run_id", "source_rule_id", "actor_user_id", "hand_started": False, "occurred_at"}`. `run_rule_task`
   passes `depth=event.get("depth", 0)` to `claim_run`, and `claim_run` sets `source_run_id`.
6. `conditions.TEMPLATE_TOKENS` / vocabulary: `ctx.changed_fields` (joined with commas) and a path
   `ctx.changed_fields` (list type, operators `has` / `not_has`) for If / Filter.
7. Runs page (`run_list.html`): CASCADE DEPTH already renders `root` or n; add the source run link "from run
   #<source_run>" in the expanded row when set.

**Done when.**
- `unittests/pro/test_rules_triggers.py` gains `FindingChangeEventTest`: `test_hand_close_wakes_closed_rule`
  (one Celery dispatch after commit, payload kind `closed`), `test_import_save_emits_nothing` (inside
  `mark_import_in_progress`), `test_no_listener_no_dispatch` (no rule: zero dispatches, zero extra queries
  beyond the cached check), `test_rule_change_cascades_with_depth`, `test_cascade_stops_at_depth_3`,
  `test_rule_never_runs_twice_in_chain`, `test_preview_emits_nothing`, `test_bulk_save_one_dispatch_per_transaction`.
- A run woken by another rule shows its depth in CASCADE DEPTH and links its source run.
- Query bound: saving 100 findings in one transaction issues at most one listener query (cache) and one
  dispatch.

**Watch for.** Never dispatch from inside the save: always `transaction.on_commit`, or a rolled-back edit wakes
rules. The executor's own saves pass through the same signal; `rule_run_active` must be set for the whole
`transaction.atomic()` block or every rule write is reported twice (once as `hand`, once with depth).

## Engine item kinds (asset and payload items)

**Pro reference.** A trigger decides "what kind of item (findings or assets) flows through the graph". Node types
carry `entity`: `finding`, `asset`, `any` (logic and egress) or `dynamic` (Find Findings by a Value turns
payload items into findings). Finding nodes do nothing to non-finding items; a connection that would mix
finding and asset nodes does not complete; palette items that do not apply to the trigger are dimmed with a
tooltip. Asset-rule webhook bodies carry `"entity": "asset"` and an `assets` list, with `findings` present but
empty. Run `stats.entity` names the kind.

**Current state.** Items are finding ids end to end: `Executor.scope_ids` returns ids from
`get_authorized_findings(Permissions.Finding_Edit, user=owner)`; `node_filter`, `node_limit`, `node_dedupe`,
`node_action`, `node_egress` all take finding id lists (`engine.py:163-262`); `nodes._node` stamps every type
`"entity": "finding"`; `Result.stats` hard-codes `"entity": "finding"`; `egress.record` builds `finding_entry`
rows only.

**Build.**
1. `engine.py`: an `Item` record for non-finding kinds: `{"key": str, "entity": "asset"|"payload", "product_id":
   int|None, "values": {path: value}, "ctx": {...}}` held in `Executor.items[key]`; handlers keep receiving key
   lists. `Executor.entity` comes from the trigger node's `entity`. `node_filter` evaluates non-finding items in
   Python only (`conditions.evaluate` over `item["values"]`, falling back to `ctx`); `node_limit` slices;
   `node_dedupe` keys on a chosen path; `node_action` is never reached for non-finding items (validation below).
2. `conditions.py`: `item_value(path, item)` used by `evaluate` when the subject is an item; `asset_fields`
   vocabulary (`product.name`, `product.tags`, `product.business_criticality`, `product.platform`,
   `product.lifecycle`, `product.origin`, `product.internet_accessible`, `product.external_audience`,
   `product_type.name`) and `asset_template_tokens`; `vocabulary()` returns both plus `entities`.
3. `nodes.py`: `_node(..., entity=...)`: triggers name their kind, logic and egress `any`, Findings nodes
   `finding`. `graph.validate_graph`: walk edges from the trigger; a `finding` node downstream of a non-finding
   kind is an error "<label> changes findings; this rule's trigger emits <assets|webhook items>." The builder
   dims those palette items with that sentence as tooltip.
4. `egress.record`: an `asset_entry(item)` shape `{"id", "name", "url", ...values}`; payloads for non-finding
   rules carry `"entity"`, `"assets"` (or `"items"` for payload items) and `"findings": []`; templates render with
   `token_values(None, {**ctx, **item_ctx})` plus item values. Delivery `product` FK from `item["product_id"]`.
5. `Result.stats["entity"]` = `Executor.entity`; the Runs page labels already read "Items Changed / Items Left
   Alone".

**Done when.** `test_rules_graph.py` gains `test_finding_node_after_asset_trigger_refused`;
`test_rules_conditions.py` gains `test_item_values_evaluate` (every operator class on an item);
`test_rules_egress.py` gains `test_asset_items_payload_shape`. All existing finding tests pass unchanged (the
finding path must not change behaviour or query count: assert the `CaptureQueriesContext` count of an existing
run test before and after).

**Watch for.** Keep finding items on the existing SQL pushdown path (`conditions.conditions_q`); only non-finding
items go through Python evaluation. Item sets are bounded by their trigger (each trigger feature states its cap).

## On a Missing Scan trigger

**Pro reference.** `trigger.scan_absence` "On a Missing Scan" (Triggers, green). Scheduled (`schedule_required`),
takes no scope, emits assets. Fields: `Expected within (days)` (number, default `3`: assets whose last import of
a scan type is older are reported); `Scan types` (chip list; empty checks only types already received, so it
cannot catch a scanner that was never configured); `Assets` (empty = all). One item per asset and scan type;
never-imported pairs are reported and sort above dated breaches. Items have no finding; `product.name` and
`test.scan_type` are set; context `ctx.scan_type`, `ctx.last_import`, `ctx.days_overdue`,
`ctx.expected_interval_days`, `ctx.never_imported`. Template (category "FedRAMP Class C"): "FedRAMP Class C:
machine-based scan cadence", chain "No scan in 4 days" -> "Alert the compliance owner", with a Required Setup
list.

**Current state.** In `nodes.UNAVAILABLE_CATALOGUE`. Scheduling exists for `trigger.schedule` only:
`services._schedule_from` (`services.py:96`) and `tasks.schedule_tick` filter on `SCHEDULE_TRIGGER`. Import
history: `dojo/test/models.py:Test_Import` (`test` FK, `created` from `TimeStampedModel`, `type`). Templates:
`dojo/pro/rules/templates_library.py` `TEMPLATES` / `BY_SLUG`.

**Build.**
1. `constants.py`: `SCAN_ABSENCE_TRIGGER = "trigger.scan_absence"`; `SCHEDULED_TRIGGERS = (SCHEDULE_TRIGGER,
   SCAN_ABSENCE_TRIGGER)`; `MAX_SCAN_ABSENCE_ITEMS = 5000`.
2. `nodes.py`: move the type into `NODE_TYPES` with `entity="asset"`, config: the schedule fields of
   `trigger.schedule` (reuse the same dicts), `expected_days` (number, default 3, 1..365, label "Expected within
   (days)"), `scan_types` (chip_list), `products` (`assets`, label "Assets", help "Leave empty to check every
   asset the rule owner can edit."). Description "Reports each asset whose latest import of a scan type is older
   than expected."
3. `services._schedule_from` and `tasks.schedule_tick`: use `SCHEDULED_TRIGGERS`.
4. `engine.Executor.scope_items_scan_absence(node)`: products =
   `get_authorized_products(Permissions.Product_Edit, user=owner)` narrowed by `products`; one aggregate query
   `Test_Import.objects.filter(test__engagement__product__in=products).values("test__engagement__product_id",
   "test__test_type__name").annotate(last=Max("created"))`, filtered to `scan_types` (case-insensitive) when
   given; when `scan_types` is given, add never-imported pairs for every product x listed type. Breach when
   `last < now - expected_days`. Order never-imported first, then by `days_overdue` desc; cap
   `MAX_SCAN_ABSENCE_ITEMS` (set `stats.truncated`). Item values: `product.*`, `test.scan_type`; ctx keys as Pro.
5. `templates_library.py`: add slug `fedramp-class-c-machine-cadence`, category "FedRAMP Class C", name as Pro,
   graph `trigger.scan_absence` (expected_days 4, daily) -> `notify.alert` (title "No scan in {{
   ctx.expected_interval_days }} days: {{ product.name }}"), setup ["List the scan types your machines must
   report.", "Pick the alert recipients."].

**Done when.**
- `test_rules_triggers.py` gains `ScanAbsenceTest`: `test_overdue_pair_emitted`, `test_recent_import_not_emitted`,
  `test_never_imported_listed_type_emitted_first`, `test_empty_scan_types_checks_received_only`,
  `test_owner_cannot_see_asset_not_emitted`, `test_schedule_tick_starts_scan_absence_rule`,
  `test_query_count_bounded` (`assertNumQueries` independent of asset count).
- A rule from the new template previews with asset items and alert `would_record`.

**Watch for.** "Last import" is the newest `Test_Import.created` for the pair, not `Test.updated` (a test edit
is not a scan). Finding nodes cannot follow this trigger (Engine item kinds validation).

## Webhook receivers, On an Inbound Webhook, Find Findings by a Value

**Pro reference.**
- List `/ui/rules-engine-v2/webhook-receivers` (sidebar Triage Engine > Webhook Receivers, after Deliveries).
  - Header "Webhook Receivers", then a line "Webhook Gateway" with a status chip (`Healthy` green in Pro).
  - Toolbar: orange `+ New Webhook Receiver`, Keyword Search, saved view, Columns.
  - Columns: RECEIVER | TYPE | CONNECTION | ENABLED | LAST RECEIVED | RECEIPTS | GATEWAY.
  - Empty state: "No webhook receivers yet."
- `New Webhook Receiver` opens a modal with two cards:
  - **Jira**: "Close, reopen and annotate Findings from their Jira tickets. Status changes and comments made in
    Jira land on the linked Finding, with no Jira write access needed by anyone in DefectDojo." (next feature)
  - **Custom Webhook**: "Receive JSON from any sender, and build the rule that reads it in the editor."
- Custom form "New Custom Webhook Receiver": `← Back`; `Name*` (placeholder "Jira Cloud"); `Enabled` checkbox
  (default on, help icon); `Authentication` select: `URL Token Only`, `Shared Secret Header`, `HMAC-SHA256
  Signature`, `HTTP Basic`, `Vendor Scheme`; full-width orange `Submit`.
- Authentication: URL Token Only = the token alone; Shared Secret Header = a fixed secret in a named header;
  HMAC-SHA256 Signature = the body signed with a shared secret in a named header (Jira Cloud: `X-Hub-Signature`,
  prefix `sha256=`); HTTP Basic = username and password; Vendor Scheme = the supported webhook's own
  verification. Secrets are encrypted and never shown again after saving.
- URL `https://<host>/api/webhooks/in/<receiver>/<token>/`, a random 256-bit token; mismatch or unknown -> 404.
  `Rotate Token` issues a new URL; the old one stops at once. Deleting a receiver retires its URL; the name in
  the URL is never reused.
- Detail tabs:
  - **Setup**: the URL to give the sender.
  - **Sample Payload**: submit a sample; lists every `webhook.payload.*` path with example values.
  - **Receipts**: each delivery and its status.
  - **Rules**: rules linked to the receiver.
  - **Gateway**: recent deliveries, retry state, "Dead Letters" with Replay.
- Receipt statuses:
  - `Received`: recorded, about to go to rules.
  - `Dispatched`: accepted, at least one enabled rule woken.
  - `No Listeners`: accepted, no enabled rule listens.
  - `Dispatch Failed`: the task queue refused it; retried every 15 minutes a limited number of times.
  - `Rejected`: authentication failed, body too large, not JSON or unsupported content type; only size and digest
    kept.
  - `Replayed`: sent back into the rules by a person.
- Replay re-sends an accepted receipt as a new receipt; refused while the receiver is off; rejected receipts
  cannot be replayed.
- Duplicates (no gateway): remembered for `DD_RULES_V2_WEBHOOK_DEDUPE_WINDOW_SECONDS` (one day; `0` disables),
  keyed on the dedupe header plus a body hash.
- Permissions: view Rule View; create Rule Add; change, rotate, replay Rule Edit; delete Rule Delete. Receivers
  belong to their creator; superusers see all. Receipts retained 180 days.
- `trigger.webhook` "On an Inbound Webhook":
  - `Webhook Receiver` (required).
  - `Items From`: dot path to an object or list; empty = the whole payload is one item; a list yields one item
    per element.
  - `Fields`: rows `name`, path or template, optional transform, type (`string`, `int`, `float`, `bool`,
    `datetime`, `string_list`, `severity`), default, required flag; read into `webhook.fields.<name>`.
  - `Drop Items Missing a Required Field` (default off).
  - Item paths `webhook.payload`, `webhook.root`, `webhook.fields`, `webhook.headers`, `webhook.receiver`;
    context `ctx.receipt_id`, `ctx.item_index`. A value that does not fit its type becomes empty and is counted
    in the trace, never failing the run.
- `lookup.finding` "Find Findings by a Value" (Logic), outputs `found` / `not_found`: resolves a webhook item to
  findings, after which finding nodes apply.
- API shapes: `webhook_receivers/` `{count, results}`; `webhook_gateway/status/` `{mode, healthy, schema_ready,
  dead_letters, dead_letters_truncated, unsynced}`; `webhook_receivers/templates/` (Jira template, next feature).

**Current state.** Nothing exists: no models, no page, no nav item; `trigger.webhook` and `lookup.finding` are in
`nodes.UNAVAILABLE_CATALOGUE`. Building blocks: `dojo_crypto_encrypt` / `prepare_for_view` (`dojo/utils.py`,
used by `egress.store_secret`), `RuleSecret` pattern, `nodes.SCOPE_HELP`, `dojo/settings/settings.dist.py`
`LOGIN_EXEMPT_URLS` (line 617), OSS Jira inbound endpoint `dojo/jira/urls.py:8` as the model of a token URL.

**Owner decision.** This adds a login-exempt, CSRF-exempt URL that accepts JSON from the internet (token and
receiver id in the path, optional HMAC/header/basic verification, 1 MB body cap, dedupe window from
`DD_RULES_V2_WEBHOOK_DEDUPE_WINDOW_SECONDS`). Confirm the cap and that the instance may expose it. Pro's separate
Webhook Gateway service is not built: the page states that honestly.

**Build.**
1. `constants.py`: `class AuthMode(TextChoices)`: `token` "URL Token Only", `header` "Shared Secret Header",
   `hmac_sha256` "HMAC-SHA256 Signature", `basic` "HTTP Basic", `vendor` "Vendor Scheme"; `class
   ReceiptStatus(TextChoices)`: `received` "Received", `dispatched` "Dispatched", `no_listeners` "No Listeners",
   `dispatch_failed` "Dispatch Failed", `rejected` "Rejected", `replayed` "Replayed"; `WEBHOOK_TRIGGER =
   "trigger.webhook"`; `MAX_WEBHOOK_BODY = 1_048_576`; `MAX_WEBHOOK_ITEMS = 1000`; `RECEIPT_RETRY_LIMIT = 16`.
2. `models.py` (new):
   - `WebhookReceiver`: `public_id` UUIDField unique default `uuid4`; `name` CharField(255) unique; `kind`
     (`custom`|`jira`); `owner` FK `dojo.Dojo_User` SET_NULL; `enabled` bool; `auth_mode`; `token` TextField
     (encrypted with `dojo_crypto_encrypt`); `token_digest` CharField(64) (sha256 hex, compared with
     `hmac.compare_digest`); `secret` TextField (encrypted, write-only); `secret_header`, `signature_header`
     (default `X-Hub-Signature`), `signature_prefix` (default `sha256=`), `basic_username`, `dedupe_header`
     CharFields; `behavior` JSON; `sample_payload` JSON; `last_received` DateTime null; `receipt_count`
     PositiveInteger; `created`, `updated`.
   - `WebhookReceipt`: `receiver` FK CASCADE; `status`; `received_at` (indexed with receiver); `headers` JSON
     (allowlist: `content-type`, `user-agent`, the dedupe header; never auth headers); `body` JSON null (null
     when rejected); `body_size`; `body_digest` CharField(64); `dedupe_key` CharField(255, indexed); `reason`;
     `rules_dispatched` JSON list; `dispatch_attempts`; `replayed_from` FK self null; `replayed_by` FK user null.
   - `Rule.managed_by_receiver` FK `WebhookReceiver` null (Pro's rule field; used by the Jira receiver).
   - Migration `000N_webhook_receivers.py`.
3. `dojo/pro/rules/webhooks.py` (new service module): `create_receiver(user, *, name, kind, enabled, auth_mode,
   secret, ...)` (generates `secrets.token_urlsafe(32)`), `rotate_token(receiver)`, `verify(receiver, request,
   body) -> reason|None` per mode (HMAC: `hmac.new(secret, body, sha256)` vs header minus prefix, constant-time;
   header: constant-time equality; basic: parse `Authorization: Basic`, constant-time on both parts; vendor: only
   for `kind="jira"`), `accept(receiver, request) -> (status_code, body)`, `replay(receipt, user)`,
   `sample_paths(payload) -> [(path, example)]` (depth 6, 500 paths max).
4. Public endpoint `ui/views.py:webhook_receive(request, public_id, token)` (`csrf_exempt`, `require_POST`, no
   login), route `re_path(r"^api/webhooks/in/(?P<public_id>[0-9a-f-]{36})/(?P<token>[\w-]{20,100})/$",
   name="pro_webhook_receive")`:
   - unknown id or token mismatch -> 404 (identical body);
   - receiver off -> 403 + `rejected` receipt "The receiver is turned off.";
   - body over `MAX_WEBHOOK_BODY` -> 413; content type not JSON -> 415; invalid JSON -> 400; verification
     failure -> 401 (each a `rejected` receipt keeping only size, digest and reason);
   - duplicate within the window -> 200 `{"duplicate": true}`, no receipt;
   - otherwise a `received` receipt, `last_received`/`receipt_count` updated, `transaction.on_commit` dispatch
     of `run_rules_for_receipt`, response 202 `{"receipt": <id>}`;
   - when queueing raises, mark `dispatch_failed` and still answer 202.
   - `dojo/settings/settings.dist.py`: one `Pro:` line in `LOGIN_EXEMPT_URLS`, `rf"^{URL_PREFIX}api/webhooks/in/"`,
     and the env setting `DD_RULES_V2_WEBHOOK_DEDUPE_WINDOW_SECONDS` (default 86400) read as
     `RULES_V2_WEBHOOK_DEDUPE_WINDOW_SECONDS`.
5. Tasks (`tasks.py`): `run_rules_for_receipt(receipt_id)` -> enabled rules with `trigger_type=WEBHOOK_TRIGGER`
   whose trigger `receiver` is this one; `dispatched` with `rules_dispatched`, or `no_listeners`;
   `retry_dispatch_failed()` beat entry `pro-rules-retry-receipts` every 15 minutes, up to
   `RECEIPT_RETRY_LIMIT`; `prune_rule_history` also deletes receipts older than `RETENTION_DAYS`. Rejected
   receipts and exhausted retries call `record_event(source=Source.RULES, operation="webhook_receipt",
   status=Status.FAILED, ...)`.
6. Nodes:
   - `trigger.webhook` (entity `payload`): config `receiver` (new kind `webhook_receiver`, options = receivers the
     user may view), `items_from` (`string`), `fields` (new kind `mappings`; row `{name, path, transform, type,
     default, required}`; types as Pro; transforms from a new `conditions.TRANSFORMS` with Pro's set `int` "whole
     number", `float`, `str` "text", `first` "first entry", `list`, `join` "joined with commas", `upper`,
     `lower`, `strip`, `cwe_int` "CWE number", `severity` "normalized severity", `numerical_severity` "sortable
     severity code", also returned by `vocabulary()` as `transforms`), `drop_missing` (`boolean`).
   - `Executor` builds items from the receipt (`event["receipt_id"]`) per Engine item kinds, capping at
     `MAX_WEBHOOK_ITEMS`, and counts `type_mismatch` / `dropped_missing` in the trigger trace.
   - `lookup.finding` (entity `dynamic`, outputs `found`/`not_found`). Its field set was not captured from Pro;
     ship `match_on` (select: `finding.id`, `finding.unique_id_from_tool`, `finding.hash_code`,
     `finding.vulnerability_ids`, `jira.key` via `JIRA_Issue.jira_key`), `value` (template, e.g. `{{
     webhook.fields.issue_key }}`), `max_matches` (number, default 10). It searches
     `get_authorized_findings(Permissions.Finding_Edit, user=owner)` only; matched findings continue on `found`
     as finding items carrying the webhook item's values in `ctx`.
   - Until the canvas lands, `graph.is_linear` and `rules-builder.js serialise()` continue a chain on the node
     type's first output (`outputs[0]`) instead of hard-coding `true`.
7. Pages (`ui/views.py`, templates in `dojo/templates/pro/rules/`, routes in `ui/urls.py`):
   - `rules-engine-v2/webhook-receivers` -> `webhook_receiver_list`, name `pro_webhook_receivers`, template
     `webhook_receiver_list.html`. Header line "Webhook Gateway" with chip `Not available in this build` (tooltip
     "Receipts are taken directly by DefectDojo; a refused dispatch is retried every 15 minutes."). GATEWAY
     column `—`; CONNECTION is the Jira instance for Jira receivers, else `—`.
   - Modal and custom form as Pro (a `<dialog>` with the two cards; the form POSTs to
     `rules-engine-v2/webhook-receivers/add`, `pro_webhook_receiver_add`).
   - Detail `rules-engine-v2/webhook-receivers/<id>` (`pro_webhook_receiver`) with the five tabs. Setup: URL with
     copy button; `Rotate Token` (POST `.../<id>/rotate`, `pro_webhook_receiver_rotate`, confirm dialog); auth
     summary with a "Secret is set" badge; Edit (POST `.../<id>/edit`, `pro_webhook_receiver_edit`; a blank
     secret keeps the stored one).
   - Sample Payload: textarea + `Save Sample` (POST, stored in `sample_payload`) + `Use Last Receipt`; table PATH |
     EXAMPLE.
   - Receipts: paged table ID | STATUS | RECEIVED | SIZE | RULES WOKEN | REASON, expandable headers/body
     `<pre>`, `Replay` (POST `.../receipts/<rid>/replay`, `pro_webhook_receipt_replay`).
   - Rules: rules whose trigger uses this receiver, plus `New Rule From This Receiver` (creates a disabled
     simulate rule with `trigger.webhook` preset).
   - Gateway: the unavailable state.
   - Delete: POST `.../<id>/delete`, `pro_webhook_receiver_delete`.
   - Authorization: `_require(request, "view"|"add"|"change"|"delete")`; non-superusers see and act only on
     receivers they own (`get_object_or_404(..., owner=request.user)` unless superuser).
8. Nav (`dojo/pro/shell/navigation.py`, Triage Engine group, after Deliveries): `NavItem("triage.webhook_receivers",
   _("Webhook Receivers"), "fa-tower-broadcast", ("pro_webhook_receivers",), active_for=("pro_webhook_receiver",
   "pro_webhook_receiver_add"), visible=lambda ctx: ctx.config("pro_rules.view_rule"))`.

**Done when.**
- `unittests/pro/test_rules_webhooks.py` (new) passes:
  - `ReceiveTest`: `test_unknown_id_and_bad_token_both_404`, `test_hmac_valid_accepted_202`,
    `test_hmac_invalid_rejected_401_body_not_stored`, `test_header_and_basic_modes`, `test_oversized_413`,
    `test_non_json_415`, `test_disabled_receiver_rejected`, `test_duplicate_within_window_ignored`,
    `test_dispatch_on_commit_only`, `test_no_listeners_status`, `test_dispatch_failed_then_retried`.
  - `ReceiverPagesTest`: list/detail/add 200 for a Rule View/Add user; 403 for a user without the configuration
    permission; 404 for another user's receiver; `test_secret_never_rendered`, `test_rotate_invalidates_old_url`,
    `test_get_has_no_writes` (pattern `unittests/pro/test_command_center_scene.py:269`), `test_replay_creates_new_receipt`,
    `test_rejected_receipt_not_replayable`.
  - `WebhookRuleTest`: `test_items_from_list_yields_items`, `test_field_types_and_mismatch_counted`,
    `test_lookup_finds_only_owner_findings`, `test_lookup_found_then_set_status_applies`.
- Nav item visible only with `pro_rules.view_rule`; the page matches Pro's header, toolbar, columns, empty state
  and modal copy in light and dark.
- Ruff, check, `makemigrations --check` clean.

**Watch for.** Read the raw body once (`request.body`) and verify the signature over those exact bytes before
parsing. Never log or store the `Authorization`, secret or signature headers. The 404 for a wrong token must not
differ in body or timing class from an unknown receiver (look up by `public_id`, then compare digests in constant
time either way).

## Jira receiver (two-way sync)

**Pro reference.** Jira card copy as in the previous feature. Created from the Jira connection ("Turn On Two-Way
Sync"), starts disabled; the user enters the secret and reviews behaviours. Template `kind: "jira"`,
`integration_type: "Jira"`, `auth_defaults: {auth_mode: "hmac_sha256", signature_header: "X-Hub-Signature",
signature_prefix: "sha256=", dedupe_header: "X-Atlassian-Webhook-Identifier", secret_header: ""}`, events
`jira:issue_updated`, `comment_created`. Behaviour keys: `correlate_via`, `close_on_done`, `reopen_on_undone`,
`reopen_finding_groups`, `sync_comments`, `ignore_comments_from`, `note_template`, `alert_on_unlinked`. Closing
follows the issue's status category: by default `done` closes, `new` and `indeterminate` reopen
(`inbound_status_defaults: {closed_states: "done", open_states: "new, indeterminate"}`).

**Current state.** OSS already syncs Jira inbound: `dojo/jira/views.py:webhook` (URL names `jira_web_hook`,
`jira_web_hook_secret`) closes/reopens linked findings through `jira_helper.process_resolution_from_jira`
(wrapped as `dojo/jira/services.py:process_resolution_from_jira`) and imports comments through
`check_for_and_create_comment` (`dojo/jira/views.py:191`), gated by `System_Settings.enable_jira_web_hook`, one
shared `jira_webhook_secret` (or `disable_jira_webhook_secret`). It has no receipts, no per-receiver auth, no
replay. The Pro connectors page lists Jira connections in `dojo/pro/connectors/downstream.py:_jira`.

**Owner decision.** Default: the Jira receiver coexists with the OSS endpoint and reuses its processing
functions; the setup tab tells the admin to point Jira at the new URL and turn off `enable_jira_web_hook` once
it works. Alternative: retire the OSS endpoint (an upstream behaviour change, not recommended).

**Decided 2026-12-02 (IG:201): neither; OSS `jira_web_hook` stays the only receiver.** No Pro Jira receiver, no
second webhook URL and no login-exempt path for one; the Build below is not to be done. Built as: the Two-Way Sync
card on Ticket Routing (connectors-import.md "Two-Way Sync card", "Built as") shows whether the OSS webhook is
enabled in System Settings and links to the OSS settings and help.

**Build.**
1. `webhooks.py`: `JIRA_TEMPLATE` (the Pro template above, with `behavior_schema` rendered as form fields:
   `correlate_via` select `issue_id` "Jira Issue ID" (default) | `issue_key` "Jira Issue Key"; `close_on_done`
   bool (on); `reopen_on_undone` bool (on); `reopen_finding_groups` bool (on); `sync_comments` bool (on);
   `ignore_comments_from` chip list (default: the Jira instance's username); `note_template` template
   (default `{{ comment.author }} commented in Jira: {{ comment.body }}`); `alert_on_unlinked` bool (off)).
   Defaults other than Pro's status categories are this fork's choice.
2. `dojo/pro/rules/jira_sync.py` (new): `apply(receipt)`: event `jira:issue_updated` -> find `JIRA_Issue` by
   `jira_id`/`jira_key`; linked finding or finding group (groups only when `reopen_finding_groups`); call
   `jira_services.process_resolution_from_jira(...)` exactly as the OSS view does, honouring `close_on_done` /
   `reopen_on_undone` by skipping the call for the disabled direction; `comment_created` with `sync_comments`
   -> reuse `check_for_and_create_comment` (import it lazily from `dojo.jira.views`) after filtering
   `ignore_comments_from`; unlinked issue -> receipt `no_listeners` with reason, plus an In-App Alert to the
   owner when `alert_on_unlinked`. Runs in `run_rules_for_receipt` when `receiver.kind == "jira"`, under
   `crum.impersonate(receiver.owner)`; status `dispatched` when applied.
3. Creation: `dojo/pro/connectors/downstream.py:_jira` adds a `MenuItem(_("Turn On Two-Way Sync"), reverse(
   "pro_webhook_receiver_add") + "?kind=jira&instance=<id>", "fa-solid fa-right-left")` for users with
   `pro_rules.add_rule`; the add view preselects the Jira template, `enabled=False`, auth `hmac_sha256`. If the
   connectors section's "Two-Way Sync card" (`connectors-import.md`) is already on the Jira mappings page, switch
   its button and "Open Receiver" link to this receiver as its step 4 describes; the card and the tile menu must
   offer the same single action.
4. Detail Setup tab for Jira: the URL, then numbered steps "In Jira, open System > WebHooks > Create a WebHook",
   "Paste this URL", "Set the secret to the one you saved here", "Select Issue: updated and Comment: created".
5. List row: TYPE `Jira`, CONNECTION the Jira instance name.

**Done when.** `test_rules_webhooks.py` gains `JiraReceiverTest`: `test_done_closes_linked_finding` (patch
`process_resolution_from_jira`, assert called with the OSS arguments), `test_reopen_disabled_skips`,
`test_comment_synced_and_ignored_author_skipped`, `test_unlinked_issue_no_listeners_and_alert`,
`test_signature_verified_with_jira_defaults`, `test_two_way_sync_menu_item_requires_add_permission`.

**Watch for.** Finding status changes only through the OSS functions above; never set `active` or `is_mitigated`
from the payload.

## When a Group of Scans Has Landed trigger

**Pro reference.** `trigger.import_group`, outputs `complete` and `incomplete`. Fields:
- `Scope`; `Engagements`.
- `Expected Scans`: `The scan types listed below` (default) | `Every scan type seen recently`.
- `Scan Types`: names; a member may be optional (`"required": false`) or carry its own `on_failure`.
- `Lookback (days)`: default `30`.
- `Group Imports By`: `Arrival time only` (default) | `Build ID` | `Commit hash` | `Branch or tag` | `A test tag`;
  `Tag Prefix` for `A test tag`.
- `Gives Up`: `After the maximum wait` (default) | `At each tick of this rule's schedule`.
- `Maximum Wait (minutes)`: default `1440`. `Settle (minutes)`: default `2` (quiet period before firing).
- `When a Scan Fails`: `Keep waiting for the deadline` (default) | `Fire incomplete immediately` | `Count it as
  arrived`.
Behaviour: the first arrival opens a cycle; later scans of the same type replace earlier ones; the cycle closes
`complete` once required scans arrived and settled, or `incomplete` at the deadline or schedule tick; Run Now
closes open cycles. One item per expected scan type; context `ctx.cycle_status`, `ctx.import_summary`,
`ctx.missing_members`, `ctx.failed_members`, `ctx.member_status`, and counts. Pro template: "Report when a group
of scans has landed".

**Current state.** In `nodes.UNAVAILABLE_CATALOGUE`. `signals.on_import` receives every import
(`hooks.ImportEvent`: `test_id`, `product_id`, `test_import_id`, `reimport`, finding id lists);
`Test_Import` carries `build_id`, `commit_hash`, `branch_tag`. OSS records no failed imports, so "When a Scan
Fails" cannot be honoured.

**Build.**
1. `models.py` (new) `ImportGroupCycle`: `rule` FK CASCADE, `group_key` CharField(255), `product` FK
   `dojo.Product`, `status` (`open`|`complete`|`incomplete`), `opened_at`, `last_arrival_at`, `deadline`,
   `members` JSON `{scan_type: {"test_import_id", "test_id", "arrived_at"}}`, `closed_at`; unique open cycle per
   `(rule, product, group_key)` (conditional `UniqueConstraint`).
2. `nodes.py`: type with `outputs=("complete", "incomplete")`, `entity="scan"` (an item kind of Engine item kinds,
   one per expected scan type), config as Pro with `on_failure` shown as a disabled select "Not available in this
   build: failed imports are not recorded." and `Gives Up` tick mode requiring the rule's schedule fields.
3. `signals.on_import` -> also dispatch `tasks.feed_import_groups(payload)`: for each enabled group rule whose
   scope and engagements match, upsert the open cycle (group key from the chosen `Test_Import` attribute or test
   tag prefix; `Arrival time only` uses `""`), replace the member for that scan type, extend `last_arrival_at`.
4. `tasks.schedule_tick` (or a dedicated `close_import_groups` beat entry every 5 minutes): close cycles whose
   required members arrived and `last_arrival_at + settle <= now` as `complete`, those past `deadline` (or at
   the rule's tick in tick mode) as `incomplete`; each closure dispatches `run_rule_task` with event
   `{"type": "import_group.closed", "cycle_id", "status"}`. `rule_run_now` on such a rule closes its open
   cycles first.
5. `Executor`: the trigger returns `{"complete": keys}` or `{"incomplete": keys}` (trigger handlers return a
   handle map instead of the fixed `{"out": ids}` in `Executor.execute`); items carry `test.scan_type`,
   `product.name`, member status and the ctx keys above; `ctx.import_summary` = "3 of 4 scans landed: ...".
6. `templates_library.py`: slug `scan-group-landed`, "Report when a group of scans has landed" ->
   `notify.alert` on `complete`.

**Done when.** `test_rules_triggers.py` gains `ImportGroupTest`: `test_first_arrival_opens_cycle`,
`test_same_type_replaces_member`, `test_complete_after_settle`, `test_incomplete_at_deadline`,
`test_group_by_build_id_separates_cycles`, `test_run_now_closes_open_cycles`, `test_out_of_scope_import_ignored`;
the trace shows `complete`/`incomplete` counts.

**Watch for.** `feed_import_groups` runs in Celery after commit (never in the import request) and locks the
cycle row (`select_for_update`) because parallel imports of one build arrive together.

## Asset nodes and On Asset Event

**Pro reference.** Triggers: `trigger.asset` "On Asset Event", `Event` `created` (default) | `updated` | `any`
(tag changes count as updates; `ctx.changed_fields` lists changed names), `Scope` from the Assets list filters
(empty = all visible assets). Assets palette (teal):
- `asset.set_field` "Set a Field": `Field` (`description`, `business_criticality`, `platform`, `lifecycle`,
  `origin`, `user_records`, `revenue`, `external_audience`, `internet_accessible`, `asset_type`), `Value`.
- `asset.set_organization` "Set Organization": `Destination` (`A Fixed Organization` | `Computed From Each
  Asset`), `Organization`, `Computed Destination`; needs edit on the asset and add-asset on the destination.
- `asset.add_tags` "Add Tags" / `asset.remove_tags` "Remove Tags": `Tags` (comma-separated, placeholders
  allowed).
- `asset.set_sla_configuration` "Set SLA Configuration": `Destination` (`A Fixed SLA Configuration` | `Computed
  From Each Asset`), `SLA Configuration`; never creates one; assets mid-recalculation are skipped and reported.
- Also `asset.add_membership`, `asset.set_parent`, `asset.set_custom_field`, `asset.clear_custom_field`,
  `asset.set_risk_priority`, `asset.assign_dedupe_pool`.
- Computed destinations: `Read the Value From` (`Tag`, `Field`, `Custom Field`, `Connector Attribute`, `Name
  Segment`), `Tag Key`, `Split On`, `Keep Segment`, `Value Mapping`, `Values Not in the Table` (`Use the Value` |
  `Skip`), `Letter Case`, `Prefix`, `Suffix`; unresolvable assets skipped with `no_value`, `ambiguous_value`,
  `unmapped`, `not_found`.
- Preview of asset rules lists assets that would change with before/after values.

**Current state.** `asset.add_tags` and `asset.set_sla_configuration` are in `nodes.UNAVAILABLE_CATALOGUE`; the
others are absent. OSS `Product` has `description`, `business_criticality`, `platform`, `lifecycle`, `origin`,
`user_records`, `revenue`, `external_audience`, `internet_accessible`, `tags`, `prod_type`,
`sla_configuration` (`dojo/product/models.py`); no asset type, parent, memberships, custom fields, risk priority
or dedupe pools.

**Owner decision.** Default scope: `trigger.asset`, `asset.set_field` (OSS fields only), `asset.set_organization`
(fixed destination), `asset.add_tags`, `asset.remove_tags`, `asset.set_sla_configuration` (fixed destination).
Parent, memberships, custom fields, risk priority, dedupe pools and computed destinations stay greyed "Not
available in this build: <reason>".

**Build.**
1. `nodes.py`: the six types with `entity="asset"`; asset trigger scope = `products` + asset conditions
   (`conditions` `asset_fields`).
2. `dojo/pro/rules/asset_actions.py` (new) mirroring `actions.py` (`plan` / `apply` / `preview_apply`, `Skip`):
   changes through model saves the OSS views use: `product.save()` for fields and SLA (OSS recomputes finding
   SLA dates on `sla_configuration` change; skip with `skipped_recalculating` while
   `product.async_updating` is set), `product.tags.add/remove` for tags (OSS tag inheritance propagates), and
   `prod_type` change only when the owner has `Permissions.Product_Edit` on the asset and
   `Permissions.Product_Type_Add_Product` on the destination (else `skipped_unauthorized`).
3. Scope: `get_authorized_products(Permissions.Product_Edit, user=owner)`.
4. Events: `trigger.asset` uses the Finding-change events machinery with a `pre_save_changed` receiver on
   `Product` (fields above) and an `m2m_changed` receiver on `Product.tags.through`; kinds `created`, `updated`.
5. Builder: Assets palette group active; preview trace lists before/after per sampled asset.

**Done when.** `unittests/pro/test_rules_assets.py` (new): one behaviour test per node, `test_unauthorized_org_move_skipped`,
`test_sla_change_through_save`, `test_tag_change_wakes_asset_rule`, `test_preview_writes_nothing`,
`test_asset_scope_owner_only`.

**Watch for.** The mid-recalculation flag is `Product.async_updating` (`dojo/product/models.py:131`); OSS sets it
while SLA dates are recomputed, so an SLA or field change on such an asset is skipped and counted, never
queued behind it.

## Rules Engine REST API

**Pro reference.** `/api/vue/rules_engine_v2/` (DRF limit/offset `{count, next, previous, results}`):
- `rules/` list; each rule: `id`, `name`, `description`, `enabled`, `mode`, `trigger_type`, `trigger_event`,
  `version`, `node_count`, `owner {id, username}`, `is_converted`, `created`, `updated`, `last_run` (run or
  null), `next_run`, `overdue`, `editable`, `deletable`, `meta`, `managed_by_receiver`.
- `rules/<id>/` adds `graph {nodes: [{id, type, config, position}], edges: [{id, source, target,
  sourceHandle}]}`.
- `rules/templates/`; `node_types/` (`{node_types, vocabularies, categories}`).
- `runs/` (`id`, `rule_id`, `rule_name`, `status` R/S/E, `trigger`, `depth`, `error`, `started`, `finished`,
  `triggered_by`, `stats`); `runs/<id>/` adds `event`, `node_runs`, `retention_days`, `retention_expires`.
- `deliveries/` (`id`, `channel`, `target`, `title`, `status`, `mode`, `payload_fidelity`, `attempts`,
  `max_attempts`, `external_ref`, `external_url`, `last_error`, `finding`, `finding_title`, `product`,
  `asset_name`, `rule_run`, `rule_name`, `node_id`, `created_at`, `sent_at`); `deliveries/<id>/` adds `payload`.
- Writes per docs: validate, preview, run, enable/disable, restore version, replay.

**Current state.** `dojo/pro/rules/api/urls.py:add_urls(router)` registers nothing; the builder uses the
internal JSON views `pro_rule_preview`, `pro_rule_validate`, and JSON POST to `pro_rule` / `pro_rule_add`.
`dojo/authorization/api_permissions.py:UserHasConfigurationPermissionStaff` maps HTTP methods to
`<app_label>.<action>_<model>`.

**Build.**
1. `dojo/pro/rules/api/serializer.py` (new): `RuleSerializer` (Pro list fields; `editable`/`deletable` from
   `user_has_configuration_permission` and `services.check_control_permission`), `RuleDetailSerializer` (+
   `graph`, secrets stripped: only `secret_set`), `RuleRunSerializer`, `RuleRunDetailSerializer`,
   `RuleDeliverySerializer`, `RuleDeliveryDetailSerializer` (+ `payload`; never `signing_secret`).
2. `dojo/pro/rules/api/views.py` (new): `RuleViewSet` (list, retrieve, create, update, destroy through
   `services.save_rule` / delete; actions `validate`, `preview`, `run`, `enable`, `disable`, `versions`,
   `restore`), `RuleRunViewSet` and `RuleDeliveryViewSet` (read-only; `replay` action), `NodeTypesView`,
   `RuleTemplatesView`. Permission: `UserHasConfigurationPermissionStaff` with `queryset = Rule.objects` for
   rules; a small `RulePermission` in `api/permissions.py` mapping runs/deliveries/node types to
   `pro_rules.view_rule` (GET) and `change_rule` (replay). Control actions call
   `services.check_control_permission`.
3. `api/urls.py:add_urls`: `router.register("rules_engine_v2/rules", RuleViewSet, "pro_rules_rule")`, runs,
   deliveries; node types and templates as router-registered `ViewSet`s.
4. Schema: `extend_schema` on custom actions so `/api/v2/oa3/schema/` stays valid.

**Done when.** `unittests/pro/test_rules_api.py` (new): list/detail 200 with Pro field names for a Rule View
user, 403 without; create/update need add/change; `test_secret_not_in_detail`, `test_signing_secret_not_in_delivery`,
`test_run_action_requires_control_permission`, `test_preview_writes_nothing`, `test_list_query_count_bounded`
(`assertNumQueries` constant in rule count); OpenAPI schema generation test passes.

**Watch for.** Reuse `services` for every write; the API must not grow a second save path that skips
`validate_graph`, secret extraction or `check_scope_permission`.

## Deliberately not planned

- **Beat entries for `schedule_tick` and `prune_rule_history`**: already done,
  `dojo/settings/settings.dist.py:1177-1184` (prune runs at 04:30 instead of the requested 04:15, after the 04:00
  remediation regroup; no change needed).
- **Nav: Export OpenVEX item and Rule View gating of Rules, Runs, Deliveries**: already done,
  `dojo/pro/shell/navigation.py:199-207` (`ctx.config("pro_rules.view_rule")` on the three, OpenVEX ungated). The
  optional `pro_rule_history` highlight is part of Delivery sweep and housekeeping.
- **OSS change: false positive implies mitigated** (`dojo/finding/helper.py:173-179`,
  `update_finding_status`): an upstream semantic change to OSS status handling, outside the Pro apps; the rules
  tests correctly assert the helper call and `false_p`/`active`, not `is_mitigated`. Raise it upstream if wanted.
- **OSS refactor: reopen helper**: upstream refactor; `dojo/pro/rules/actions.py:219` (`_reopen`) mirrors
  `dojo/finding/ui/views.py:1363` (`reopen_finding`) and stays until upstream offers a helper.
- **Builder and drawer JS strings in English only**: covered by Visual canvas builder step 3.
- **Dev database verification rows** (2 rules, runs #1-#2, deliveries #1-#2, one Alert): environment state, not
  code; nothing to build.
- **Classic Rules (`/ui/rules-engine/all`, LEGACY)**: Pro marks it legacy and converts classic rules to v2
  (filter -> trigger scope, schedule -> On a Schedule, actions -> chained nodes); this fork has no classic engine
  (`dojo/rules/` does not exist), so there is nothing to convert. Not built.
- **`ticket.downstream`, `notify.sns`**: superseded or not feasible. OSS's only downstream issue tracker is Jira
  (covered by Jira egress); SNS needs AWS credentials and a messaging connector type OSS lacks. *Update
  (PRO-FEATURE-MAP.md §3 item 14):* `ticket.downstream` has since been built over the fork's downstream connectors,
  and Pro now has Messaging Connectors (`downstream_messaging`) with SNS in the Downstream catalog; the fork lists SNS
  as not available (`dojo/pro/connectors/downstream.py`). Owner answer Q14 approves building SNS (credentials encrypted
  and write-only, sent from Celery), which also enables `notify.sns` (plan item 9.4). *Update (P9 9.4):* `notify.sns` is built over the Amazon SNS messaging
  connector; see connectors-import.md "Amazon SNS messaging connector and `notify.sns` (P9 9.4)". Both are absent
  from the palette today; Slack and Microsoft Teams egress step 2 lists them greyed in
  `nodes.UNAVAILABLE_CATALOGUE`, as Pro shows them.
