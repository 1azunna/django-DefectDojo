"""
Triage Engine services: save (validate + version), enable, schedule, run, preview, restore, templates, replay.

No request objects here. Authorization is the caller's job except for ``check_scope_permission``, which every
save path calls: a rule scoped to assets may only be saved by a user who can edit each of those assets.
"""
from __future__ import annotations

import ipaddress
import logging
from datetime import timedelta
from urllib.parse import urlparse

from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product
from dojo.pro.archived import live
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.rbac import ownership
from dojo.pro.rules import egress, nodes, recipients
from dojo.pro.rules.constants import (
    PREVIEW_DEFAULT_LIMIT,
    PREVIEW_MAX_LIMIT,
    REPORT_NODE,
    SCHEDULE_MINUTES,
    SCHEDULED_TRIGGERS,
    STALL_MINUTES,
    WEBHOOK_TRIGGER,
    CycleStatus,
    DeliveryStatus,
    Frequency,
    Mode,
    RunStatus,
)
from dojo.pro.rules.engine import Executor, RunError
from dojo.pro.rules.graph import scoped_product_ids, trigger_node, validate_graph
from dojo.pro.rules.models import (
    ImportGroupCycle,
    Rule,
    RuleDelivery,
    RuleRun,
    RuleRunNode,
    RuleVersion,
    TriageEngineSettings,
)
from dojo.product.queries import get_authorized_products

logger = logging.getLogger(__name__)


class RuleValidationError(ValueError):

    def __init__(self, errors):
        super().__init__("; ".join(errors))
        self.errors = errors


# --------------------------------------------------------------------------------------------------
# Save / version
# --------------------------------------------------------------------------------------------------

def check_scope_permission(user, graph):
    """Raise PermissionDenied unless ``user`` may edit every asset the rule is scoped to."""
    product_ids = scoped_product_ids(graph)
    if not product_ids:
        return
    products = list(Product.objects.filter(id__in=product_ids))
    if len(products) != len(set(product_ids)):
        raise PermissionDenied
    for product in products:
        if not user_has_permission(user, product, Permissions.Product_Edit):
            raise PermissionDenied


def check_control_permission(user, rule):
    """
    Raise PermissionDenied unless ``user`` may switch ``rule`` on or off, run it by hand or delete it.

    A rule acts with its owner's authority, so this needs what saving it would need: edit access to every asset
    it is scoped to, or, for an unscoped rule someone else owns, to every asset that owner can edit. A rule
    transferred to a group is controlled only by the group's Owners and Maintainers (RBAC R5a, ``ownership``).
    """
    ownership.check_manage(user, "rule", rule)
    if scoped_product_ids(rule.graph or {}):
        check_scope_permission(user, rule.graph)
        return
    if user.is_superuser or rule.owner_id in {None, user.id}:
        return
    reachable = live(get_authorized_products(Permissions.Product_Edit, user)).order_by().values("id")
    if live(get_authorized_products(Permissions.Product_Edit, rule.owner)).exclude(id__in=reachable).exists():
        raise PermissionDenied


def _extract_secrets(graph):
    """Pull write-only secrets out of the raw graph: returns {node_id: secret} (non-empty values only)."""
    secrets = {}
    for node in (graph or {}).get("nodes") or []:
        config = node.get("config") if isinstance(node, dict) else None
        if isinstance(config, dict) and config.get("secret"):
            secrets[str(node.get("id"))] = str(config["secret"])[:500]
            config["secret_set"] = True
    return secrets


def _schedule_from(graph):
    trigger = trigger_node(graph)
    if not trigger or trigger["type"] not in SCHEDULED_TRIGGERS:
        return {}
    config = trigger["config"]
    return {"frequency": config["frequency"], "minute": int(config["minute"]), "hour": int(config.get("hour", 0)),
            "weekday": int(config.get("weekday", 0))}


def next_run(schedule, after=None):
    """The next quarter-hour slot of ``schedule`` strictly after ``after`` (server time)."""
    if not schedule:
        return None
    after = timezone.localtime(after or timezone.now())
    minute = int(schedule.get("minute", 0))
    minute = minute if minute in SCHEDULE_MINUTES else 0
    frequency = schedule.get("frequency", Frequency.DAILY)
    candidate = after.replace(minute=minute, second=0, microsecond=0)
    if frequency == Frequency.HOURLY:
        step = timedelta(hours=1)
    else:
        candidate = candidate.replace(hour=int(schedule.get("hour", 0)) % 24)
        step = timedelta(days=1)
        if frequency == Frequency.WEEKLY:
            candidate += timedelta(days=(int(schedule.get("weekday", 0)) - candidate.weekday()) % 7)
            step = timedelta(days=7)
    while candidate <= after:
        candidate += step
    return candidate


def save_rule(*, user, rule=None, name, description="", mode=Mode.SIMULATE, enabled=None, graph, note=""):
    """
    Validate and save a rule, snapshotting a RuleVersion when anything but ``enabled`` changed.

    The saver becomes the owner: a rule always acts with the authority of whoever last decided what it does.
    A rule transferred to a group is saved only by the group's Owners and Maintainers (``ownership``).
    Raises RuleValidationError (with every message) or PermissionDenied.
    """
    if rule is not None:
        ownership.check_manage(user, "rule", rule)
    errors = []
    name = (name or "").strip()
    if not name:
        errors.append(_("Give the rule a name."))
    elif len(name) > 255:
        errors.append(_("Rule names are limited to 255 characters."))
    elif Rule.objects.filter(name__iexact=name).exclude(id=getattr(rule, "id", None)).exists():
        errors.append(_("Another rule already has this name."))
    if mode not in Mode.values:
        errors.append(_("Pick Simulate or Live."))
    secrets = _extract_secrets(graph)
    will_be_enabled = bool(enabled) if enabled is not None else bool(rule and rule.enabled)
    # A channel switched off in System Settings blocks enabling a rule that uses it, not drafting one (a
    # template arrives disabled with its "Required Setup" still to do).
    clean, graph_errors = validate_graph(graph, unavailable=nodes.unavailable_nodes() if will_be_enabled else None)
    errors.extend(graph_errors)
    errors.extend(_check_references(clean, secrets, rule, user))
    if errors:
        raise RuleValidationError(errors)
    check_scope_permission(user, clean)
    trigger = trigger_node(clean)
    schedule = _schedule_from(clean)
    description = (description or "").strip()[:4000]
    with transaction.atomic():
        creating = rule is None
        if creating:
            rule = Rule(enabled=bool(enabled))
        elif enabled is not None:
            rule.enabled = bool(enabled)
        changed = creating or any((rule.name != name, rule.description != description, rule.mode != mode,
                                   rule.graph != clean, rule.schedule != schedule)) or bool(secrets)
        rule.name, rule.description, rule.mode, rule.graph, rule.schedule = name, description, mode, clean, schedule
        rule.trigger_type = trigger["type"]
        rule.trigger_event = nodes.trigger_event(trigger["type"], trigger["config"])
        rule.node_count = len(clean["nodes"])
        rule.owner = user
        if changed and not creating:
            rule.version += 1
        rule.next_run_at = next_run(schedule) if rule.enabled and schedule else None
        rule.save()
        for node_id, secret in secrets.items():
            egress.store_secret(rule, node_id, secret)
        live_ids = {n["id"] for n in clean["nodes"]}
        rule.secrets.exclude(node_id__in=live_ids).delete()
        if changed:
            RuleVersion.objects.create(rule=rule, version=rule.version, name=name, description=description, mode=mode,
                                       graph=clean, schedule=schedule, saved_by=user, note=note[:255])
        from dojo.pro.rules import events, signals  # noqa: PLC0415
        events.clear_listener_cache()
        signals.sync_finding_listener(force=True)
    return rule


def _check_references(graph, secrets, rule, user):
    """Referenced users, webhook endpoints, URLs and email recipients must exist / be acceptable."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- app registry
    from dojo.notifications.models import Notification_Webhooks  # noqa: PLC0415

    errors = []
    for node in graph["nodes"]:
        config = node["config"]
        label = str(nodes.NODE_TYPES[node["type"]]["label"])
        user_ids = config.get("reviewers") or config.get("recipients") if node["type"] != "notify.email" else []
        if user_ids and Dojo_User.objects.filter(id__in=user_ids, is_active=True).count() != len(set(user_ids)):
            errors.append(f"{label}: {_('a selected user does not exist or is inactive.')}")
        if node["type"] == "notify.webhook":
            if config.get("endpoint") and not Notification_Webhooks.objects.filter(id=config["endpoint"]).exists():
                errors.append(f"{label}: {_('the webhook endpoint does not exist.')}")
            elif not config.get("endpoint") and (problem := url_problem(config.get("url", ""))):
                errors.append(f"{label}: {problem}")
            if config.get("secret_set") and node["id"] not in secrets and not (
                    rule is not None and rule.secrets.filter(node_id=node["id"]).exists()):
                config.pop("secret_set", None)
        if node["type"] == WEBHOOK_TRIGGER and config.get("receiver"):
            from dojo.pro.rules import webhooks  # noqa: PLC0415 -- webhooks imports the dispatcher

            # The same words for a receiver that does not exist and one the author may not see.
            if not webhooks.visible_receivers(user).filter(id=config["receiver"]).exists():
                errors.append(f"{label}: {_('pick a webhook receiver you can see.')}")
        if node["type"] == REPORT_NODE:
            errors.extend(f"{label}: {e}" for e in _report_problems(config, graph, user))
        if node["type"] == "notify.email":
            bad = [a for a in config.get("recipients") or [] if "@" not in a]
            if bad:
                errors.append(f"{label}: {_('not an email address: %(a)s') % {'a': ', '.join(bad)}}")
            elif recipients.restricted() and (outside := recipients.unknown_addresses(config.get("recipients") or [], user)):
                # The same words whether or not someone the author cannot see has the address.
                errors.append(f"{label}: " + _("Triage Engine emails go only to DefectDojo users, and %(a)s is not "
                                               "the email address of an active user you can see. A superuser can "
                                               "turn this restriction off under Triage Engine Settings.")
                              % {"a": ", ".join(outside)})
    return errors


def _report_problems(config, graph, user):
    """Generate a Report: the template exists and the chosen scope can fill it; recipients pass the save rule."""
    from dojo.pro.reporting import schedules  # noqa: PLC0415 -- lazy import, avoids loading reporting with rules
    from dojo.pro.reporting import services as reporting  # noqa: PLC0415 -- see above
    from dojo.pro.reporting.constants import BlockType, OutputFormat, Variable  # noqa: PLC0415 -- see above
    from dojo.pro.reporting.models import ReportTemplate  # noqa: PLC0415 -- see above

    problems = []
    template = ReportTemplate.objects.filter(id=config.get("template")).first() if config.get("template") else None
    if config.get("template") and template is None:
        return [_("the report template does not exist.")]
    if template is not None:
        blocks = reporting.template_blocks(template)
        variable = reporting.scope_variable(reporting.template_variables(blocks))
        fillable = {"template_default": {""}, "each_asset": {"", Variable.ASSET, Variable.ORGANIZATION},
                    "trigger_tests": {"", *Variable.values}}.get(config.get("scope"), set())
        if variable not in fillable:
            label = Variable(variable).label.lower()
            problems.append(_("This template needs %(article)s %(variable)s that this choice cannot supply.")
                            % {"article": "an" if label[:1] in "aeiou" else "a", "variable": label})
        if config.get("file_format") in {OutputFormat.CSV, OutputFormat.XLSX, OutputFormat.JSON} and not any(
                b.block_type in {BlockType.TABULAR, BlockType.DETAIL} for b in blocks):
            problems.append(_("CSV, Excel and JSON reports need a Tabular or Detail block in the template."))
    trigger = trigger_node(graph)
    if config.get("scope") == "trigger_tests" and (trigger or {}).get("type") not in {"trigger.import",
                                                                                     "trigger.finding"}:
        problems.append(_("Findings of the Triggering Imports needs a When a Scan Has Landed or On Finding Event "
                          "trigger."))
    # Report Schedules' recipient rule (owner answer Q23, the Triage Engine email rule), whatever the email setting.
    if outside := schedules.unknown_recipients(config.get("announce_to") or [], user):
        problems.append(_("Announcements go only to DefectDojo users, and %(a)s is not the email address of an active "
                          "user you can see.") % {"a": ", ".join(outside)})
    return problems


def url_problem(url):
    """
    Offline checks of a webhook URL at save time: http(s), a host, and no private IP literal.

    Name resolution and the full SSRF policy run when the delivery is sent (dojo.utils_ssrf), so a save
    never waits on DNS.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return _("the URL is malformed.")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return _("give an http or https URL.")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        return "" if parsed.hostname.lower() not in {"localhost", "localhost.localdomain"} else \
            _("internal destinations are not allowed.")
    return "" if address.is_global else _("internal destinations are not allowed.")


def update_settings(*, restrict_email_to_users, user, webhook_receivers_enabled=None):
    """Save the Triage Engine Settings singleton (pk=1). Superusers only: the caller checks, pghistory audits."""
    with transaction.atomic():
        row = TriageEngineSettings.objects.select_for_update().filter(pk=1).first() or TriageEngineSettings(pk=1)
        row.restrict_email_to_users = bool(restrict_email_to_users)
        if webhook_receivers_enabled is not None:
            row.webhook_receivers_enabled = bool(webhook_receivers_enabled)
        row.updated_by = user
        row.save()
    return row


def set_enabled(rule, enabled):
    """Enable or disable a rule. Raises RuleValidationError when it uses a channel that is switched off."""
    if enabled:
        unavailable = nodes.unavailable_nodes()
        blocked = sorted({unavailable[n["type"]] for n in (rule.graph or {}).get("nodes", []) if n["type"] in unavailable})
        if blocked:
            raise RuleValidationError(blocked)
    rule.enabled = bool(enabled)
    rule.next_run_at = next_run(rule.schedule) if rule.enabled and rule.schedule else None
    rule.save(update_fields=["enabled", "next_run_at", "updated"])
    from dojo.pro.rules import events, signals  # noqa: PLC0415
    events.clear_listener_cache()
    signals.sync_finding_listener(force=True)
    return rule


def restore_version(rule, version, user):
    snapshot = RuleVersion.objects.get(rule=rule, version=version)
    return save_rule(user=user, rule=rule, name=snapshot.name, description=snapshot.description, mode=snapshot.mode,
                     graph=snapshot.graph, note=_("Restored from version %(v)s") % {"v": version})


def create_from_template(template, user):
    """A template arrives as a new rule, disabled and in simulate mode (Pro's behaviour)."""
    base = str(template["name"])
    name, counter = base, 2
    while Rule.objects.filter(name__iexact=name).exists():
        name = f"{base} ({counter})"
        counter += 1
    rule = save_rule(user=user, name=name, description=str(template["description"]), mode=Mode.SIMULATE,
                     enabled=False, graph=template["graph"], note=_("Created from a template"))
    Rule.objects.filter(id=rule.id).update(template_slug=template["slug"])
    return rule


# --------------------------------------------------------------------------------------------------
# Runs
# --------------------------------------------------------------------------------------------------

def preview(*, graph, user, name, mode=Mode.SIMULATE, limit=PREVIEW_DEFAULT_LIMIT, event=None):
    """
    Dry-run a graph as ``user`` over at most ``limit`` items. Writes nothing and records nothing.

    Event rules have no event to replay, so they are previewed over the findings in their scope, most severe
    first, as if those findings had just been reported.

    Returns {"errors": [...]} for an invalid graph, else {"nodes": [trace], "truncated", "scanned", "changed"}.
    """
    _extract_secrets(graph)
    clean, errors = validate_graph(graph)
    if errors:
        return {"errors": errors}
    check_scope_permission(user, clean)
    limit = max(1, min(int(limit or PREVIEW_DEFAULT_LIMIT), PREVIEW_MAX_LIMIT))
    executor = Executor(graph=clean, owner=user, rule_name=name or _("Unsaved rule"), mode=mode,
                        event=event or {"type": "preview", "sweep": True}, preview=True,
                        preview_limit=limit)
    # Belt and braces: preview never writes, and any write that slipped through is rolled back.
    try:
        with transaction.atomic():
            try:
                result = executor.execute()
            finally:
                transaction.set_rollback(True)
    except RunError as exc:
        result = exc.result
    return {"errors": [], "nodes": [t.as_dict() for t in result.traces], "truncated": result.truncated,
            "scanned": result.scanned, "changed": len(result.changed_ids), "error": result.error}


def claim_run(rule_id, *, trigger, event, triggered_by_id=None, depth=0, source_run_id=None):
    """
    Start a run unless the rule already has one in progress (returns None: the caller queues and retries).

    A run left Running for STALL_MINUTES is marked Error first, so a crashed worker cannot block a rule.
    """
    with transaction.atomic():
        rule = Rule.objects.select_for_update(of=("self",)).select_related("owner").filter(id=rule_id).first()
        if rule is None:
            return None, None
        # A scan group's run only once its close has committed: a run task delivered before that (or for a cycle
        # that was deleted) records nothing, and the post-commit dispatch or the close tick's redelivery delivers it.
        if event.get("cycle_id") and not ImportGroupCycle.objects.filter(id=event["cycle_id"]).exclude(
                status=CycleStatus.OPEN).exists():
            return None, None
        stalled_before = timezone.now() - timedelta(minutes=STALL_MINUTES)
        RuleRun.objects.filter(rule=rule, status=RunStatus.RUNNING, started__lt=stalled_before).update(
            status=RunStatus.ERROR, finished=timezone.now(),
            error=_("Marked as errored: no progress for %(n)s minutes.") % {"n": STALL_MINUTES})
        if RuleRun.objects.filter(rule=rule, status=RunStatus.RUNNING).exists():
            return rule, None
        # A webhook receipt or a closed scan group runs each rule once, however often its run task is delivered.
        for key in ("receipt_id", "cycle_id"):
            if event.get(key) and RuleRun.objects.filter(rule=rule, **{f"event__{key}": event[key]}).exists():
                return None, None
        run = RuleRun.objects.create(rule=rule, rule_name=rule.name, rule_version=rule.version, mode=rule.mode,
                                     trigger=trigger, event=event, triggered_by_id=triggered_by_id, depth=depth,
                                     source_run_id=source_run_id)
    return rule, run


def execute_run(rule, run):
    """Execute a claimed run atomically, store its trace, and dispatch live deliveries after commit."""
    from crum import impersonate  # noqa: PLC0415 -- attribute helper side effects to the owner

    from dojo.pro.rules import events  # noqa: PLC0415
    from dojo.pro.rules.constants import MAX_CASCADE_DEPTH  # noqa: PLC0415

    owner = rule.owner
    result = None
    cascaded_counts = {}
    token = events.rule_run_active.set(True)
    try:
        if owner is None or not owner.is_active:
            msg = _("The rule owner no longer exists or is inactive. Save the rule to take ownership.")
            raise RuntimeError(msg)
        executor = Executor(graph=rule.graph, owner=owner, rule_name=rule.name, mode=rule.mode, event=run.event,
                            rule=rule, run=run)
        with impersonate(owner), transaction.atomic():
            result = executor.execute()
            pending = list(RuleDelivery.objects.filter(run=run, status=DeliveryStatus.PENDING).values_list("id", flat=True))
            if pending:
                transaction.on_commit(lambda: _dispatch_deliveries(pending), robust=True)

            current_depth = run.depth
            if current_depth + 1 <= MAX_CASCADE_DEPTH and result.changed_fields:
                event_data = run.event or {}
                current_path = list(event_data.get("rule_path") or [])
                next_path = [*current_path, rule.id]
                for finding_id, fields in result.changed_fields.items():
                    field_vals = result.changed_field_values.get(finding_id, {})
                    kind = events.classify(field_vals)
                    events.note(
                        finding_id,
                        kind,
                        sorted(fields),
                        source="rule",
                        depth=current_depth + 1,
                        rule_path=next_path,
                        source_run_id=run.id,
                        source_rule_id=rule.id,
                        actor=owner,
                    )
                    cascaded_counts[f"finding.{kind}"] = cascaded_counts.get(f"finding.{kind}", 0) + 1
        status, error = RunStatus.SUCCESS, ""
    except RunError as exc:
        result, status, error = exc.result, RunStatus.ERROR, str(exc)
    except Exception as exc:
        logger.exception("Triage Engine run %s failed", run.id)
        status, error = RunStatus.ERROR, str(exc)[:2000] or exc.__class__.__name__
    finally:
        events.rule_run_active.reset(token)

    if result is None:
        from dojo.pro.rules.engine import Result  # noqa: PLC0415

        result = Result()
    stats = result.stats
    if cascaded_counts and status == RunStatus.SUCCESS:
        stats["cascaded_events"] = [{"type": k, "count": v} for k, v in sorted(cascaded_counts.items())]
    if status == RunStatus.ERROR:
        # Everything the run did was rolled back.
        stats = {**stats, "changed": 0, "left_alone": stats["scanned"], "changed_ids": [], "cascaded_events": [], "rolled_back": True}
    RuleRunNode.objects.bulk_create([
        RuleRunNode(run=run, order=t.order, node_id=t.node_id, node_type=t.node_type, label=t.label[:255],
                    status=t.status, input_count=t.input_count, output_counts=t.output_counts,
                    summary=t.summary, error=t.error)
        for t in result.traces
    ])
    RuleRun.objects.filter(id=run.id).update(status=status, finished=timezone.now(), error=error[:4000], stats=stats)
    Rule.objects.filter(id=rule.id).update(last_run=run)
    run.refresh_from_db()
    record_event(
        source=Source.RULES, operation="run", status=Status.SUCCESS if status == RunStatus.SUCCESS else Status.FAILED,
        summary=_('Rule "%(rule)s" run #%(run)s: %(changed)s changed, %(left)s left alone') % {
            "rule": rule.name, "run": run.id, "changed": stats["changed"], "left": stats["left_alone"]},
        provider=rule.name, trigger=Trigger.SCHEDULED if run.trigger == "schedule" else
        Trigger.UI if run.trigger == "manual" else Trigger.AUTO,
        detail={"rule_id": rule.id, "run_id": run.id, "mode": run.mode, "trigger": run.trigger},
        detail_message=error, actor=run.triggered_by_id, related_object=rule, started_at=run.started,
        finished_at=run.finished,
    )
    return run


def _dispatch_deliveries(delivery_ids):
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- celery app import order
    from dojo.pro.rules.tasks import dispatch_delivery  # noqa: PLC0415

    # One try per id: a refused dispatch leaves its row PENDING for redispatch_pending_deliveries, and must not
    # stop the other deliveries or the on_commit callbacks registered after this one (the cascade flush).
    for delivery_id in delivery_ids:
        try:
            dojo_dispatch_task(dispatch_delivery, delivery_id, force_async=True)
        except Exception:
            logger.exception("Failed to dispatch Triage Engine delivery %s", delivery_id)


def replay_delivery(delivery, user):
    if not delivery.can_replay:
        msg = "only failed or dead live deliveries can be replayed"
        raise ValueError(msg)
    RuleDelivery.objects.filter(id=delivery.id).update(status=DeliveryStatus.PENDING, attempts=0, last_error="",
                                                       replayed_by=user, replayed_at=timezone.now())
    transaction.on_commit(lambda: _dispatch_deliveries([delivery.id]), robust=True)
