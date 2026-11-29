"""
The node catalogue: every node type this build can run, in Pro's ``node_types`` shape.

Each entry describes a node for the builder (label, category, description, inputs, outputs, config schema)
and for validation (``validate_config``). What a node does at run time lives in ``engine.py`` (logic and
egress) and ``actions.py`` (finding changes). Pro node types this build cannot run are listed in
``UNAVAILABLE`` with the reason, so the palette shows them greyed out instead of hiding them.
"""
from __future__ import annotations

from django.utils.translation import gettext_lazy as _

from dojo.pro.rules import conditions
from dojo.pro.rules.constants import (
    ENTITY_ASSET,
    ENTITY_FINDING,
    ENTITY_PAYLOAD,
    ENTITY_SCAN,
    FINDING_EVENTS,
    IMPORT_GROUP_TRIGGER,
    LOOKUP_NODE,
    MAX_CONDITIONS,
    MAX_DIGEST_ITEMS,
    MAX_GROUP_MEMBERS,
    MAX_GROUP_SETTLE_MINUTES,
    MAX_GROUP_WAIT_MINUTES,
    MAX_LIMIT_COUNT,
    MAX_LOOKUP_MATCHES,
    MAX_REPORT_KEEP_DAYS,
    REPORT_NODE,
    SCAN_ABSENCE_TRIGGER,
    SCHEDULE_MINUTES,
    WEBHOOK_TRIGGER,
    Frequency,
)

CATEGORIES = ("Triggers", "Logic", "Findings", "Assets", "Egress")
SCOPE_HELP = _("Leave empty to consider every finding the rule owner can edit. Add filters to narrow it.")
STATUS_CHOICES = (
    ("verified", _("Verified")), ("unverified", _("Unverified")), ("false_positive", _("False Positive")),
    ("out_of_scope", _("Out of Scope")), ("mitigated", _("Mitigated")), ("inactive", _("Inactive")),
    ("reopen", _("Reopen")),
)
SET_FIELDS = (
    ("title", _("Title")), ("description", _("Description")), ("mitigation", _("Mitigation")),
    ("impact", _("Impact")), ("references", _("References")), ("component_name", _("Component Name")),
    ("component_version", _("Component Version")), ("service", _("Service")),
)
DEDUPE_KEYS = (
    ("hash_code", _("Hash Code")), ("title", _("Title")), ("component", _("Component Name and Version")),
    ("vulnerability_id", _("Primary Vulnerability ID")),
)
WEEKDAYS = (("0", _("Monday")), ("1", _("Tuesday")), ("2", _("Wednesday")), ("3", _("Thursday")),
            ("4", _("Friday")), ("5", _("Saturday")), ("6", _("Sunday")))


def _opts(pairs):
    return [{"value": str(v), "label": str(label)} for v, label in pairs]


def _scope_fields():
    return [
        {"key": "products", "label": _("Assets"), "type": "assets", "default": [],
         "help": _("Only findings of these assets. You need edit access to every asset you pick.")},
        {"key": "conditions", "label": _("Scope"), "type": "conditions", "default": [], "help": SCOPE_HELP},
        {"key": "mode", "label": _("Match"), "type": "select", "default": "all",
         "options": _opts((("all", _("All of Them")), ("any", _("Any of Them")))),
         "help": _("Whether every scope filter has to hold, or just one of them.")},
    ]


def _schedule_fields():
    return [
        {"key": "frequency", "label": _("Every"), "type": "select", "default": Frequency.DAILY,
         "options": _opts(Frequency.choices), "help": _("How often the sweep runs.")},
        {"key": "minute", "label": _("Minute"), "type": "select", "default": "0",
         "options": _opts((str(m), f":{m:02d}") for m in SCHEDULE_MINUTES),
         "help": _("Runs start on the quarter hour.")},
        {"key": "hour", "label": _("Hour (server time)"), "type": "select", "default": "6",
         "options": _opts((str(h), f"{h:02d}:00") for h in range(24)),
         "visible_when": {"field": "frequency", "not_in": ["hourly"]}},
        {"key": "weekday", "label": _("Day"), "type": "select", "default": "0", "options": _opts(WEEKDAYS),
         "visible_when": {"field": "frequency", "in": ["weekly"]}},
    ]


def _node(type_, label, category, description, *, inputs=1, outputs=("out",), output_labels=None, config=(),
          entity=ENTITY_FINDING):
    return {
        "type": type_, "label": label, "category": category, "description": description, "inputs": inputs,
        "outputs": list(outputs), "output_labels": output_labels or {}, "config_schema": list(config),
        "entity": entity,
    }


LOOKUP_MATCH_BY = (
    ("downstream_ticket", _("Downstream Connector Ticket")), ("jira_issue", _("Classic Jira Issue (ID or Key)")),
    ("finding_id", _("Finding ID")), ("unique_id_from_tool", _("Unique ID From Tool")), ("hash_code", _("Hash Code")),
    ("tag", _("Tag")),
)


NODE_TYPES = {n["type"]: n for n in (
    # Triggers --------------------------------------------------------------------------------------
    _node("trigger.manual", _("Manual Run"), "Triggers",
          _("Runs only when someone presses Run Now. Sweeps every finding in scope."), inputs=0,
          config=_scope_fields()),
    _node("trigger.schedule", _("On a Schedule"), "Triggers",
          _("Sweeps the findings in scope on a schedule, at a quarter-hour minute."), inputs=0,
          config=[*_schedule_fields(), *_scope_fields()]),
    _node("trigger.finding", _("On Finding Event"), "Triggers",
          _("Wakes when findings are created, updated, closed or reopened, by an import, by hand or by another rule."),
          inputs=0, config=[
              {"key": "on", "label": _("Event"), "type": "select", "default": "created",
               "options": _opts((("created", _("Created")), ("updated", _("Updated")), ("closed", _("Closed")),
                                 ("reopened", _("Reopened")), ("any", _("Any of These")))),
               "help": _("Which finding change wakes this rule.")},
              *_scope_fields(),
          ]),
    _node("trigger.import", _("When a Scan Has Landed"), "Triggers",
          _("Runs once per import or reimport, over the findings that scan reported."), inputs=0, config=[
              {"key": "scan_types", "label": _("Scan Types"), "type": "chip_list", "default": [],
               "help": _("Only these scan types (exact names, e.g. Trivy Scan). Leave empty for every scan.")},
              {"key": "findings", "label": _("Findings"), "type": "select", "default": "all",
               "options": _opts((("all", _("Everything the scan reported")), ("new", _("Only new findings")))),
               "help": _("Everything the scan reported includes new, reactivated and unchanged findings.")},
              *_scope_fields(),
          ]),
    _node(SCAN_ABSENCE_TRIGGER, _("On a Missing Scan"), "Triggers",
          _("Runs on a schedule and reports assets whose expected scan has not arrived within an interval. Emits one "
            "item per asset and scan type, not per finding."), inputs=0, entity=ENTITY_ASSET, config=[
              *_schedule_fields(),
              {"key": "interval_days", "label": _("Expected within (days)"), "type": "number", "default": 3,
               "help": _("An asset whose latest scan of the scan type is older than this is reported. Allow headroom "
                         "above the cadence you are guarding: a scanner running exactly every 3 days sits a fraction "
                         "over a 3-day interval on every cycle, so guard a 3-day cadence with 4.")},
              {"key": "scan_types", "label": _("Scan types"), "type": "chip_list", "default": [],
               "help": _("Scan types to expect (exact names, e.g. Trivy Scan). Leave empty to check every scan type an "
                         "asset has already received, which finds scanners that stopped but cannot find one that was "
                         "never wired up.")},
              {"key": "products", "label": _("Assets"), "type": "assets", "default": [],
               "help": _("Leave empty to check every asset the rule owner can edit.")},
          ]),
    _node(IMPORT_GROUP_TRIGGER, _("When a Group of Scans Has Landed"), "Triggers",
          _("Waits for a set of scan types to finish importing into an asset, then fires once: down complete when they "
            "all arrived, down incomplete when the deadline passed first."), inputs=0,
          outputs=("complete", "incomplete"), output_labels={"complete": _("complete"), "incomplete": _("incomplete")},
          entity=ENTITY_SCAN, config=[
              {"key": "products", "label": _("Scope"), "type": "assets", "default": [],
               "help": _("Which assets this rule watches imports on. Leave empty for every asset the rule owner can "
                         "see.")},
              {"key": "membership_mode", "label": _("Expected Scans"), "type": "select", "default": "explicit",
               "options": _opts((("explicit", _("The scan types listed below")),
                                 ("learned", _("Every scan type seen recently")))),
               "help": _("Listed: the group is exactly the scan types below. Seen recently: the group is every scan "
                         "type the asset has received within the lookback, which finds scanners that stopped but "
                         "cannot find one that was never wired up.")},
              {"key": "members", "label": _("Scan Types"), "type": "chip_list", "default": [],
               "visible_when": {"field": "membership_mode", "equals": "explicit"},
               "help": _("Scan type names, for example Trivy Scan, ZAP Scan. Every listed type is required.")},
              {"key": "lookback_days", "label": _("Lookback (days)"), "type": "number", "default": 30,
               "visible_when": {"field": "membership_mode", "equals": "learned"},
               "help": _("How far back to look for the scan types the asset receives.")},
              {"key": "correlate_by", "label": _("Group Imports By"), "type": "select", "default": "none",
               "options": _opts((("none", _("Arrival time only")), ("build_id", _("Build ID")),
                                 ("commit_hash", _("Commit hash")), ("branch_tag", _("Branch or tag")),
                                 ("test_tag", _("A test tag")))),
               "help": _("With a key, imports sharing the same build id, commit, branch or tag wait together and "
                         "different keys wait separately. Without one, the first arrival opens the group and later "
                         "arrivals of missing scan types join it.")},
              {"key": "tag_prefix", "label": _("Tag Prefix"), "type": "string", "default": "",
               "visible_when": {"field": "correlate_by", "equals": "test_tag"},
               "help": _("Only test tags starting with this correlate, for example pipeline:. Leave empty to use the "
                         "first tag.")},
              {"key": "cycle_mode", "label": _("Gives Up"), "type": "select", "default": "rolling",
               "options": [{"value": "rolling", "label": _("After the maximum wait")},
                           {"value": "anchored", "label": _("At each tick of this rule's schedule"), "disabled": True,
                            "help": _("Not available in this build: this trigger has no schedule of its own.")}],
               "help": _("How a group that never completes is closed.")},
              {"key": "max_wait_minutes", "label": _("Maximum Wait (minutes)"), "type": "number", "default": 1440,
               "help": _("How long after the first arrival the group waits for the rest before firing incomplete.")},
              {"key": "settle_minutes", "label": _("Settle (minutes)"), "type": "number", "default": 2,
               "help": _("A quiet period after the last expected scan lands before the rule fires, so a report is not "
                         "built while that import is still being deduplicated. Zero fires at the next check.")},
              {"key": "on_failure", "label": _("When a Scan Fails"), "type": "select", "default": "wait_for_deadline",
               "options": [{"value": "wait_for_deadline", "label": _("Keep waiting for the deadline")},
                           *({"value": v, "label": label, "disabled": True,
                              "help": _("Not available in this build: failed imports are not recorded.")}
                             for v, label in (("fail_fast", _("Fire incomplete immediately")),
                                              ("count_as_arrived", _("Count it as arrived"))))],
               "help": _("DefectDojo records no failed imports, so a failed scan simply never arrives.")},
          ]),
    _node(WEBHOOK_TRIGGER, _("On an Inbound Webhook"), "Triggers",
          _("Runs when a webhook receiver records a delivery. Each payload object becomes an item."), inputs=0,
          entity=ENTITY_PAYLOAD, config=[
              {"key": "receiver", "label": _("Webhook Receiver"), "type": "webhook_receiver", "default": None,
               "help": _("The receiver whose deliveries wake this rule.")},
              {"key": "items_from", "label": _("Items From"), "type": "item_path", "default": "",
               "help": _("Dot path to the object, or list of objects, that become items, for example issues or "
                         "data.alerts. Leave empty to make the whole payload one item.")},
              {"key": "fields", "label": _("Fields"), "type": "mappings", "default": [],
               "help": _("Named values read from each item into webhook.fields.<name>, optionally typed. Paths start "
                         "with webhook.payload.")},
              {"key": "drop_missing", "label": _("Drop Items Missing a Required Field"), "type": "boolean",
               "default": False,
               "help": _("Skip an item when a field marked required has no value, instead of passing it on.")},
          ]),
    # Logic -----------------------------------------------------------------------------------------
    _node("filter.if", _("If / Filter"), "Logic",
          _("Routes each item down the true or the false branch."), outputs=("true", "false"),
          output_labels={"true": _("true"), "false": _("false")}, config=[
              {"key": "conditions", "label": _("Conditions"), "type": "conditions", "default": [],
               "help": _("Each row is a path, an operator, and a value.")},
              {"key": "mode", "label": _("Match"), "type": "select", "default": "all",
               "options": _opts((("all", _("All of Them")), ("any", _("Any of Them")))),
               "help": _("Whether every condition has to hold, or just one of them.")},
          ]),
    _node("flow.limit", _("Limit"), "Logic",
          _("Lets only the first items through. Items flow most severe first."), config=[
              {"key": "count", "label": _("Keep First"), "type": "number", "default": 100,
               "help": _("How many items continue past this node.")},
          ]),
    _node("flow.dedupe_batch", _("De-duplicate Within Run"), "Logic",
          _("Keeps the first item for each value of the key; items without a value pass through."), config=[
              {"key": "key", "label": _("Key"), "type": "select", "default": "hash_code", "options": _opts(DEDUPE_KEYS)},
          ]),
    _node(LOOKUP_NODE, _("Find Findings by a Value"), "Logic",
          _("Looks up the Findings a value names (a ticket key, a Finding id, a tag) and passes them on."),
          outputs=("found", "not_found"), output_labels={"found": _("found"), "not_found": _("not found")},
          entity=ENTITY_PAYLOAD, config=[
              {"key": "match_by", "label": _("Match By"), "type": "select", "default": "finding_id",
               "options": _opts(LOOKUP_MATCH_BY), "help": _("What the value identifies.")},
              {"key": "value", "label": _("Value"), "type": "template", "default": "",
               "help": _("The value to look up, for example {{webhook.fields.issue_key}}.")},
              {"key": "fallback_value", "label": _("Fallback Value"), "type": "template", "default": "",
               "help": _("Looked up instead when Value renders empty or finds nothing, for example "
                         "{{webhook.fields.issue_id}}.")},
              {"key": "include_group_members", "label": _("Include Finding Group Members"), "type": "boolean",
               "default": True,
               "help": _("A ticket or classic Jira issue for a Finding Group finds every Finding in the group.")},
              {"key": "limit", "label": _("Limit"), "type": "number", "default": MAX_LOOKUP_MATCHES,
               "help": _("The most Findings one run may find. Items past it leave on Not Found.")},
          ]),
    # Findings --------------------------------------------------------------------------------------
    _node("finding.set_severity", _("Set Severity"), "Findings",
          _("Sets the severity, and recomputes the SLA date with it. Leaves a note on the finding."), config=[
              {"key": "severity", "label": _("Severity"), "type": "select", "default": "High",
               "options": _opts((s, s) for s in conditions.SEVERITIES)},
          ]),
    _node("finding.set_status", _("Set Status"), "Findings",
          _("Changes the status the way the finding page does: closing, verifying and reopening use the same "
            "code, so Jira sync, notes and notifications behave as they do by hand."), config=[
              {"key": "status", "label": _("Status"), "type": "select", "default": "verified",
               "options": _opts(STATUS_CHOICES)},
              {"key": "note", "label": _("Note"), "type": "template", "default": "",
               "help": _("Optional note left on each changed finding.")},
          ]),
    _node("finding.add_tags", _("Add Tags"), "Findings", _("Adds tags to each finding."), config=[
        {"key": "tags", "label": _("Tags"), "type": "chip_list", "default": []},
    ]),
    _node("finding.add_note", _("Add a Note"), "Findings", _("Adds a note to each finding."), config=[
        {"key": "note", "label": _("Note"), "type": "template", "default": "",
         "help": _("Use tokens such as {{ finding.title }}.")},
    ]),
    _node("finding.set_reviewers", _("Request Review"), "Findings",
          _("Puts each active finding under review and asks these users to review it."), config=[
              {"key": "reviewers", "label": _("Reviewers"), "type": "users", "default": []},
              {"key": "note", "label": _("Note"), "type": "template", "default": "Review requested by rule {{ ctx.rule_name }}"},
          ]),
    _node("finding.risk_accept", _("Accept Risk"), "Findings",
          _("Risk-accepts each finding with simple risk acceptance, on assets that allow it."), config=[
              {"key": "max_severity", "label": _("Accept Without Review Up To"), "type": "select", "default": "Low",
               "options": _opts((s, s) for s in conditions.SEVERITIES),
               "help": _("Findings more severe than this are left alone.")},
          ]),
    _node("finding.set_field", _("Set Field"), "Findings", _("Sets, appends to or prepends to a text field."), config=[
        {"key": "field", "label": _("Field"), "type": "select", "default": "mitigation", "options": _opts(SET_FIELDS)},
        {"key": "mode", "label": _("Mode"), "type": "select", "default": "set",
         "options": _opts((("set", _("Set")), ("append", _("Append")), ("prepend", _("Prepend"))))},
        {"key": "value", "label": _("Value"), "type": "template", "default": ""},
    ]),
    _node("finding.set_mitigation_policy", _("Set a Mitigation Policy"), "Findings",
          _("Sets each finding's mitigation policy: guidance on how to remediate it. The finding's status does not "
            "change."), config=[
              {"key": "policy", "label": _("Mitigation Policy"), "type": "select", "default": "",
               "options": [], "options_source": "mitigation_policies"},
          ]),
    # Egress ----------------------------------------------------------------------------------------
    _node("notify.alert", _("Raise an In-App Alert"), "Egress",
          _("Raises one in-app alert per run for the recipients."), config=[
              {"key": "title", "label": _("Title"), "type": "template", "default": "Triage Engine: {{ ctx.rule_name }}"},
              {"key": "description", "label": _("Description"), "type": "template",
               "default": "{{ ctx.count }} finding(s) matched the rule {{ ctx.rule_name }}."},
              {"key": "recipients", "label": _("Recipients"), "type": "users", "default": [],
               "help": _("Leave empty to alert every superuser.")},
          ]),
    _node("notify.email", _("Send an Email"), "Egress",
          _("Sends one email per run through the mail settings of this instance."), config=[
              {"key": "recipients", "label": _("Recipients"), "type": "chip_list", "default": [],
               "help": _("Email addresses of active DefectDojo users, unless a superuser turned that restriction "
                         "off under Triage Engine Settings. Leave empty to email the rule owner.")},
              {"key": "subject", "label": _("Subject"), "type": "template", "default": "Triage Engine: {{ ctx.rule_name }}"},
              {"key": "body", "label": _("Body"), "type": "template",
               "default": "{{ ctx.count }} finding(s) matched the rule {{ ctx.rule_name }}."},
          ]),
    _node("notify.webhook", _("Call a Webhook"), "Egress",
          _("Posts JSON to a notification webhook or a URL. Signs the body when a secret is set."), config=[
              {"key": "endpoint", "label": _("Endpoint"), "type": "webhook_endpoint", "default": None,
               "help": _("A webhook from Notification Webhooks, or leave empty and give a URL.")},
              {"key": "url", "label": _("URL"), "type": "string", "default": "",
               "visible_when": {"field": "endpoint", "equals": None}},
              {"key": "secret", "label": _("Signing Secret"), "type": "secret", "default": "",
               "help": _("Write-only. Sent as X-DefectDojo-Signature: sha256=<HMAC of the body>.")},
              {"key": "per_item", "label": _("One Message per Item"), "type": "boolean", "default": False},
          ]),
    _node("notify.slack", _("Send a Slack Message"), "Egress",
          _("Sends a message or digest to a Slack channel."), config=[
              {"key": "connection", "label": _("Connection"), "type": "connection", "default": "system",
               "help": _("The messaging connector to send through.")},
              {"key": "destination", "label": _("Destination"), "type": "string", "default": "",
               "help": _("A channel such as #security. Leave empty for the instance's default channel.")},
              {"key": "per_item", "label": _("One Message per Finding"), "type": "boolean", "default": False},
              {"key": "message", "label": _("Message"), "type": "template",
               "default": "{{finding.severity}}: {{finding.title}} ({{product.name}})",
               "help": _("Template for each finding line.")},
              {"key": "digest_count", "label": _("Findings Listed in the Digest"), "type": "number", "default": 10,
               "help": _("At most %(n)s findings.") % {"n": MAX_DIGEST_ITEMS}},
              {"key": "facts", "label": _("Card Facts"), "type": "chip_list", "default": [],
               "help": _("Keys from template tokens shown as facts on the card.")},
          ]),
    _node("notify.msteams", _("Send a Microsoft Teams Message"), "Egress",
          _("Sends an Adaptive Card to a Microsoft Teams incoming webhook."), config=[
              {"key": "connection", "label": _("Connection"), "type": "connection", "default": "system",
               "help": _("The messaging connector to send through.")},
              {"key": "per_item", "label": _("One Message per Finding"), "type": "boolean", "default": False},
              {"key": "message", "label": _("Message"), "type": "template",
               "default": "{{finding.severity}}: {{finding.title}} ({{product.name}})",
               "help": _("Template for each finding line.")},
              {"key": "digest_count", "label": _("Findings Listed in the Digest"), "type": "number", "default": 10,
               "help": _("At most %(n)s findings.") % {"n": MAX_DIGEST_ITEMS}},
              {"key": "facts", "label": _("Card Facts"), "type": "chip_list", "default": [],
               "help": _("Keys from template tokens shown as facts on the card.")},
          ]),
    # Amazon SNS (P9 9.4, owner answer Q14): Pro's fields, with the topic as a plain ARN field (Pro's
    # destination.topic_arn) and a subject (SNS uses it for email subscriptions; Pro's node has none)
    _node("notify.sns", _("Publish to an SNS Topic"), "Egress",
          _("Publishes one message about the batch, or one per item, to an Amazon SNS topic, which fans it out to "
            "whatever is subscribed."), config=[
              {"key": "connection", "label": _("Connection"), "type": "connection", "default": "",
               "messaging": True, "help": _("Which configured Amazon SNS connection to publish over.")},
              {"key": "topic_arn", "label": _("Topic ARN"), "type": "string", "default": "",
               "help": _("Which topic to publish to, as its ARN, for example "
                         "arn:aws:sns:us-east-1:123456789012:security-alerts. Open the topic in the SNS console and "
                         "copy its ARN from the top of the page. The credential needs sns:Publish on this topic.")},
              {"key": "per_item", "label": _("One Message per Item"), "type": "boolean", "default": False,
               "help": _("Off sends one message about the whole batch. On sends one message per item.")},
              {"key": "subject", "label": _("Subject"), "type": "template", "default": "Triage Engine: {{ ctx.rule_name }}",
               "help": _("The subject email subscribers see; at most 99 characters, on one line. With One Message per "
                         "Item off it can use only ctx tokens.")},
              {"key": "message", "label": _("Message"), "type": "template",
               "default": "{{finding.severity}}: {{finding.title}} ({{product.name}})",
               "help": _("Rendered per item.")},
              {"key": "digest_count", "label": _("Items Listed in the Digest"), "type": "number", "default": 10,
               "visible_when": {"field": "per_item", "equals": False},
               "help": _("How many items a batch message lists before it says how many more there were (at most "
                         "%(n)s).") % {"n": MAX_DIGEST_ITEMS}},
          ]),
    _node("ticket.jira", _("Create a JIRA Issue"), "Egress",
          _("Creates or updates a Jira issue for each finding using the asset's Jira configuration."), config=[
              {"key": "skip_existing", "label": _("Skip Findings That Already Have an Issue"), "type": "boolean", "default": True},
              {"key": "update_existing", "label": _("Update an Existing Issue"), "type": "boolean", "default": False,
               "visible_when": {"field": "skip_existing", "equals": False}},
          ]),
    # One generic step for every ticketing integrator (owner decision D1.5; Pro's connectionsAcceptingKind("ticket"))
    _node("ticket.downstream", _("Create a Downstream Ticket"), "Egress",
          _("Creates or updates a ticket for each finding through a downstream connector, using the issue tracker "
            "mapping assigned to the finding's engagement or asset."), config=[
              {"key": "connection", "label": _("Connection"), "type": "connection", "default": "",
               "downstream": True, "help": _("The ticketing connector to send through.")},
              {"key": "skip_existing", "label": _("Skip Findings That Already Have a Ticket"), "type": "boolean",
               "default": True},
              {"key": "update_existing", "label": _("Update an Existing Ticket"), "type": "boolean", "default": False,
               "visible_when": {"field": "skip_existing", "equals": False}},
          ]),
)}

_REPORT_FINDINGS_UNAVAILABLE = _("Not available in this build: reports are scoped to an organization, asset, "
                                 "engagement or test, not to a list of findings.")
REPORT_SCOPES = (
    {"value": "batch_findings", "label": _("Findings in This Batch"), "disabled": True,
     "help": _REPORT_FINDINGS_UNAVAILABLE},
    {"value": "template_default", "label": _("Whatever the Template Selects")},
    {"value": "trigger_tests", "label": _("Findings of the Triggering Imports")},
    {"value": "each_finding", "label": _("One Report per Finding"), "disabled": True,
     "help": _REPORT_FINDINGS_UNAVAILABLE},
    {"value": "each_asset", "label": _("One Report per Asset")},
)
NODE_TYPES[REPORT_NODE] = _node(
    REPORT_NODE, _("Generate a Report"), "Egress",
    _("Generates a report from a template, as the rule owner, once for the run or once per asset or triggering "
      "import, and can email the recipients that it is ready."), config=[
        {"key": "template", "label": _("Report Template"), "type": "report_template", "default": None,
         "help": _("Which report template to generate from.")},
        {"key": "file_format", "label": _("Format"), "type": "select", "default": "pdf",
         "options": [], "options_source": "report_formats",
         "help": _("The file the report is generated as. CSV, Excel and JSON carry only the table and detail blocks of "
                   "the template: cover pages, charts and widgets are left out.")},
        {"key": "scope", "label": _("Findings Included"), "type": "select", "default": "each_asset",
         "options": [{"value": o["value"], "label": o["label"], **({"disabled": True, "help": o["help"]}
                                                                    if o.get("disabled") else {})}
                     for o in REPORT_SCOPES],
         "help": _("The template uses its own filters, the triggering imports' tests, or one report per asset that "
                   "reached this node.")},
        {"key": "announce_to", "label": _("Announce To"), "type": "chip_list", "default": [],
         "help": _("Email addresses of active DefectDojo users to tell when the report is ready. Each must be able to "
                   "see everything the report covers, or nothing is sent. Leave empty to only generate.")},
        {"key": "notify_message_template", "label": _("Announcement"), "type": "template",
         "default": "Report ready: {{ctx.report_url}}",
         "help": _("{{ctx.report_url}} is the download link, {{ctx.template_name}} the report template and "
                   "{{ctx.asset_name}} the asset of a one-per-asset report.")},
        {"key": "delete_after_days", "label": _("Delete Generated Reports After (Days)"), "type": "number",
         "default": 0, "help": _("0 keeps them.")},
    ])

# Pro node types that are not available in this build, shown greyed with the reason.
_NEEDS = _("Not available in this build.")
UNAVAILABLE_CATALOGUE = (
    ("trigger.asset", _("On Asset Event"), "Triggers"),
    ("asset.add_tags", _("Add Asset Tags"), "Assets"),
    ("asset.set_sla_configuration", _("Set SLA Configuration"), "Assets"),
)
TRIGGERS = frozenset(t for t, n in NODE_TYPES.items() if n["category"] == "Triggers")
# Egress nodes that can carry non-finding items (webhook payload items, asset items); the rest need findings.
ITEM_EGRESS = frozenset({"notify.alert", "notify.email", "notify.webhook", REPORT_NODE})
ACTIONS = frozenset(t for t, n in NODE_TYPES.items() if n["category"] == "Findings")
EGRESS = frozenset(t for t, n in NODE_TYPES.items() if n["category"] == "Egress")


def unavailable_nodes(system_settings=None):
    """{node type: reason} for runnable node types that this instance's settings switch off."""
    if system_settings is None:
        from dojo.models import System_Settings  # noqa: PLC0415 -- app registry

        system_settings = System_Settings.objects.get()
    reasons = {}
    if not system_settings.enable_webhooks_notifications:
        reasons["notify.webhook"] = str(_("Outbound webhooks are switched off for this instance. "
                                          "Turn them on under System Settings."))
    if not system_settings.enable_mail_notifications:
        reasons["notify.email"] = str(_("Email notifications are switched off for this instance. "
                                        "Turn them on under System Settings."))
    if not system_settings.enable_slack_notifications:
        reasons["notify.slack"] = str(_("Slack notifications are switched off for this instance. "
                                        "Turn them on under System Settings."))
    elif not system_settings.slack_token:
        reasons["notify.slack"] = str(_("No Slack token is set in System Settings."))

    if not system_settings.enable_msteams_notifications:
        reasons["notify.msteams"] = str(_("Microsoft Teams notifications are switched off for this instance. "
                                          "Turn them on under System Settings."))
    elif not system_settings.msteams_url:
        reasons["notify.msteams"] = str(_("No Microsoft Teams webhook URL is set in System Settings."))

    from dojo.pro.rules.models import TriageEngineSettings  # noqa: PLC0415 -- models import this module's callers

    if not TriageEngineSettings.load().webhook_receivers_enabled:
        reasons[WEBHOOK_TRIGGER] = str(_("Inbound webhooks are turned off. A superuser turns them on under Triage "
                                         "Engine Settings."))

    from dojo.jira import services as jira_services  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not jira_services.is_enabled():
        reasons["ticket.jira"] = str(_("Jira is switched off for this instance. Turn it on under System Settings."))

    from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not services_downstream.downstream_enabled():
        reasons["ticket.downstream"] = str(_("Downstream Connectors are turned off, so nothing is sent."))
        reasons["notify.sns"] = reasons["ticket.downstream"]
    else:
        if not services_downstream.ticket_connectors().exists():
            reasons["ticket.downstream"] = str(_("No ticketing connector is configured. Add one under Downstream "
                                                 "Connectors."))
        if not services_downstream.message_connectors().exists():
            reasons["notify.sns"] = str(_("No Amazon SNS connector is configured and enabled. Add one under "
                                          "Downstream Connectors."))

    return reasons


# Palette order within each category, as Pro lists it (unavailable types interleaved where Pro has them).
PALETTE_ORDER = (
    "trigger.finding", "trigger.asset", "trigger.schedule", "trigger.manual", "trigger.scan_absence",
    "trigger.import", "trigger.import_group", "trigger.webhook",
    "filter.if", "flow.limit", "flow.dedupe_batch", "lookup.finding",
    "finding.set_field", "finding.set_severity", "finding.set_status", "finding.add_tags", "finding.add_note",
    "finding.set_reviewers", "finding.risk_accept", "finding.set_mitigation_policy",
    "asset.add_tags", "asset.set_sla_configuration",
    "ticket.jira", "ticket.downstream", "notify.slack", "notify.msteams", "notify.sns", "notify.email", "notify.webhook", "notify.alert",
    "report.generate",
)


def catalogue(system_settings=None):
    """Pro's ``node_types`` payload: {node_types, vocabularies, categories, unavailable}."""
    types = []
    for node in NODE_TYPES.values():
        entry = dict(node)
        entry["label"] = str(node["label"])
        entry["description"] = str(node["description"])
        entry["output_labels"] = {k: str(v) for k, v in node["output_labels"].items()}
        entry["config_schema"] = [_jsonable(field) for field in node["config_schema"]]
        types.append(entry)
    unavailable = unavailable_nodes(system_settings)
    for type_, label, category in UNAVAILABLE_CATALOGUE:
        types.append({"type": type_, "label": str(label), "category": category, "description": "", "inputs": 1,
                      "outputs": [], "output_labels": {}, "config_schema": [], "entity": "finding"})
        unavailable[type_] = str(_NEEDS)
    rank = {t: i for i, t in enumerate(PALETTE_ORDER)}
    types.sort(key=lambda t: rank.get(t["type"], len(rank)))
    return {"node_types": types, "vocabularies": conditions.vocabulary(), "categories": list(CATEGORIES),
            "unavailable": unavailable}


def _options(field):
    """A select's options; a field with ``options_source`` reads them when asked (records created after start-up)."""
    if field.get("options_source") == "mitigation_policies":
        from dojo.pro.workflow.models import MitigationPolicy  # noqa: PLC0415 -- lazy import, avoids circular dependency

        return _opts(MitigationPolicy.objects.order_by("title").values_list("id", "title")[:500])
    if field.get("options_source") == "report_formats":
        from dojo.pro.reporting.constants import OutputFormat  # noqa: PLC0415 -- lazy import, avoids circular dependency

        return _opts(OutputFormat.choices)
    return field.get("options", [])


def _jsonable(field):
    out = {}
    for key, value in field.items():
        if key in {"label", "help"}:
            out[key] = str(value)
        elif key == "options":
            out[key] = [{k: str(v) if k in {"label", "help"} else v for k, v in o.items()} for o in _options(field)]
        elif key != "options_source":
            out[key] = value
    return out


def defaults(type_):
    return {f["key"]: f["default"] for f in NODE_TYPES[type_]["config_schema"]}


def validate_config(type_, config):
    """Return (clean config, [errors]) for one node; the config keeps only keys of the node's schema."""
    errors = []
    schema = {f["key"]: f for f in NODE_TYPES[type_]["config_schema"]}
    config = config if isinstance(config, dict) else {}
    clean = {}
    for key, field in schema.items():
        value = config.get(key, field["default"])
        kind = field["type"]
        try:
            clean[key] = _clean_value(kind, value, field)
        except conditions.ConditionError as exc:
            errors.append(f"{field['label']}: {exc}")
            clean[key] = field["default"]
    if type_ == "flow.limit" and not errors and not 1 <= clean["count"] <= MAX_LIMIT_COUNT:
        errors.append(str(_("Keep First must be between 1 and %(n)s.") % {"n": MAX_LIMIT_COUNT}))
    if type_ == "finding.add_tags" and not clean["tags"]:
        errors.append(str(_("Add at least one tag.")))
    if type_ == "finding.add_note" and not clean["note"].strip():
        errors.append(str(_("The note text is required.")))
    if type_ == "finding.set_reviewers" and not clean["reviewers"]:
        errors.append(str(_("Pick at least one reviewer.")))
    if type_ == "finding.set_field" and clean["field"] == "title" and not clean["value"].strip():
        errors.append(str(_("A title cannot be empty.")))
    if type_ == IMPORT_GROUP_TRIGGER and not errors:
        if clean["membership_mode"] == "explicit" and not clean["members"]:
            errors.append(str(_("List the scan types the group waits for.")))
        if len(clean["members"]) > MAX_GROUP_MEMBERS:
            errors.append(str(_("At most %(n)s scan types.") % {"n": MAX_GROUP_MEMBERS}))
        if not 1 <= clean["lookback_days"] <= 365:
            errors.append(str(_("Lookback must be between 1 and 365 days.")))
        if not 1 <= clean["max_wait_minutes"] <= MAX_GROUP_WAIT_MINUTES:
            errors.append(str(_("Maximum Wait must be between 1 and %(n)s minutes.") % {"n": MAX_GROUP_WAIT_MINUTES}))
        if not 0 <= clean["settle_minutes"] <= MAX_GROUP_SETTLE_MINUTES:
            errors.append(str(_("Settle must be between 0 and %(n)s minutes.") % {"n": MAX_GROUP_SETTLE_MINUTES}))
    if type_ == SCAN_ABSENCE_TRIGGER and not errors and not 1 <= clean["interval_days"] <= 365:
        errors.append(str(_("Expected within (days) must be between 1 and 365.")))
    if type_ == REPORT_NODE:
        if not clean.get("template"):
            errors.append(str(_("Pick a report template.")))
        if not 0 <= clean.get("delete_after_days", 0) <= MAX_REPORT_KEEP_DAYS:
            errors.append(str(_("Delete Generated Reports After must be between 0 and %(n)s days.")
                              % {"n": MAX_REPORT_KEEP_DAYS}))
        bad = [a for a in clean.get("announce_to") or [] if "@" not in a]
        if bad:
            errors.append(str(_("Announce To: not an email address: %(a)s") % {"a": ", ".join(bad)}))
    if type_ == WEBHOOK_TRIGGER and not clean.get("receiver"):
        errors.append(str(_("Pick a webhook receiver.")))
    if type_ == LOOKUP_NODE:
        if not clean["value"].strip():
            errors.append(str(_("Value: give the value to look up.")))
        if not errors and not 1 <= clean["limit"] <= MAX_LOOKUP_MATCHES:
            errors.append(str(_("Limit must be between 1 and %(n)s.") % {"n": MAX_LOOKUP_MATCHES}))
    if type_ == "notify.webhook" and not clean.get("endpoint") and not clean.get("url"):
        errors.append(str(_("Pick an endpoint or give a URL.")))
    if type_ == "notify.sns":
        from dojo.pro.connectors.integrators.base import VendorError  # noqa: PLC0415 -- lazy import
        from dojo.pro.connectors.integrators.sns import (  # noqa: PLC0415 -- requests, on use
            check_same_partition,
            parse_topic_arn,
        )
        from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415 -- lazy import

        try:
            topic = parse_topic_arn(clean.get("topic_arn"))
            location = DownstreamConnector.objects.filter(id=clean.get("connection") or None).values_list(
                "location", flat=True).first() if str(clean.get("connection") or "").isdigit() else None
            if location is not None:
                # the chosen connector's key is sent only to its own partition (aws, aws-us-gov, aws-cn)
                check_same_partition(topic, location)
        except VendorError as exc:
            errors.append(f"{schema['topic_arn']['label']}: {exc.message}")
        if not 1 <= clean.get("digest_count", 10) <= MAX_DIGEST_ITEMS:
            errors.append(str(_("Items Listed in the Digest must be between 1 and %(n)s.") % {"n": MAX_DIGEST_ITEMS}))
        if not clean.get("per_item"):
            try:
                conditions.check_template(clean.get("subject", ""), allow_finding=False)
            except conditions.ConditionError as exc:
                errors.append(f"{schema['subject']['label']}: {exc}")
    if type_ in {"notify.slack", "notify.msteams"}:
        if not 1 <= clean.get("digest_count", 10) <= MAX_DIGEST_ITEMS:
            errors.append(str(_("Findings Listed in the Digest must be between 1 and %(n)s.") % {"n": MAX_DIGEST_ITEMS}))
        unknown_facts = [f for f in clean.get("facts", []) if f not in conditions.TEMPLATE_TOKENS]
        if unknown_facts:
            errors.append(str(_("Unknown card fact token: %(tokens)s") % {"tokens": ", ".join(unknown_facts)}))
    if type_ in {"notify.alert", "notify.email"} or (type_ == "notify.webhook" and not clean.get("per_item")):
        for key in ("title", "description", "subject", "body"):
            if key in clean:
                try:
                    conditions.check_template(clean[key], allow_finding=False)
                except conditions.ConditionError as exc:
                    errors.append(f"{schema[key]['label']}: {exc}")
    return clean, errors


def _clean_value(kind, value, field):
    if kind == "connection":
        val = str(value).strip() if value is not None else ""
        if field.get("downstream") or field.get("messaging"):
            from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- lazy import, avoids circular dependency

            connectors = (services_downstream.message_connectors() if field.get("messaging")
                          else services_downstream.ticket_connectors())
            allowed = {str(pk) for pk in connectors.values_list("id", flat=True)}
        else:
            allowed = {o["value"] for o in field.get("options", ())} or {"system"}
        if not val or val not in allowed:
            raise conditions.ConditionError(_("Pick a connection."))
        return val
    if kind == "select":

        allowed = {o["value"] for o in _options(field) if not o.get("disabled")}
        value = str(value)
        if value not in allowed:
            raise conditions.ConditionError(_("Pick one of the options."))
        return value
    if kind == "number":
        return int(conditions._as_number(value))
    if kind == "boolean":
        return bool(value) if isinstance(value, bool) else conditions._as_bool(value)
    if kind in {"template", "string"}:
        text = "" if value is None else str(value)
        if kind == "template":
            conditions.check_template(text)
        elif len(text) > 1000:
            raise conditions.ConditionError(_("Values are limited to 1000 characters."))
        return text.strip() if kind == "string" else text
    if kind == "chip_list":
        items = value if isinstance(value, list) else conditions._as_list(value)
        items = [str(v).strip()[:100] for v in items if str(v).strip()]
        if len(items) > 50:
            raise conditions.ConditionError(_("At most 50 entries."))
        return list(dict.fromkeys(items))
    if kind in {"assets", "users"}:
        items = value if isinstance(value, list) else []
        try:
            ids = [int(v) for v in items]
        except (TypeError, ValueError) as exc:
            raise conditions.ConditionError(_("Invalid selection.")) from exc
        return list(dict.fromkeys(ids))
    if kind == "item_path":
        from dojo.pro.rules import webhooks  # noqa: PLC0415 -- webhooks imports the models, which import nothing here

        return webhooks.clean_item_path(value)
    if kind == "mappings":
        from dojo.pro.rules import webhooks  # noqa: PLC0415 -- see above

        return webhooks.clean_mappings(value)
    if kind in {"webhook_endpoint", "webhook_receiver", "report_template"}:
        if value in {None, ""}:
            return None
        try:
            return int(value)
        except (TypeError, ValueError) as exc:
            raise conditions.ConditionError(_("Invalid selection.")) from exc
    if kind == "secret":
        # Never stored in the graph: services.save_rule moves it to RuleSecret and leaves secret_set.
        return ""
    if kind == "conditions":
        rows = value if isinstance(value, list) else []
        if len(rows) > MAX_CONDITIONS:
            raise conditions.ConditionError(_("At most %(n)s conditions.") % {"n": MAX_CONDITIONS})
        normalized = [conditions.normalize(row) for row in rows]
        # Keep the JSON-friendly form (dates as ISO strings).
        return [{**row, "value": row["value"].isoformat() if hasattr(row["value"], "isoformat") else row["value"]}
                for row in normalized]
    msg = f"unknown config type {kind}"
    raise conditions.ConditionError(msg)


def trigger_event(type_, config):
    if type_ == "trigger.finding":
        return config.get("on", "created") if config.get("on") in FINDING_EVENTS else "created"
    if type_ == "trigger.import":
        return "landed"
    if type_ == WEBHOOK_TRIGGER:
        # The receiver id, so a receipt finds its listening rules with one indexed query.
        return str(config.get("receiver") or "")
    return ""
