"""
AI Guardrails and Prompt Activity (P7 7.2; spec: dojo/pro/guide/ai-sensei.md "AI Guardrails and Prompt Activity").

The hook is driven over HTTP exactly as Claude Code's http hook sends it (https://code.claude.com/docs/en/hooks, read
2026-11-23): a JSON POST with the user's API token, answered with the hook JSON output.
"""
import hashlib
import json
import logging
import time
from datetime import timedelta
from unittest.mock import patch

from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import salted_hmac
from rest_framework.authtoken.models import Token

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, System_Settings
from dojo.pro.ai_guardrails import tasks
from dojo.pro.ai_guardrails.constants import HASH_SALT, Action, Kind, Target
from dojo.pro.ai_guardrails.models import GuardrailPolicy, GuardrailSettings, PromptEvent
from dojo.pro.ai_guardrails.ui.forms import PolicyForm
from dojo.pro.identity import service_users
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_read_only_mcp import set_read_only_mode

HOOK = "/api/v2/ai_guardrails/claude_code/hook/"
GITHUB_TOKEN = "ghp_" + "Zx9" * 12  # the GitHub detector's shape; not a real token
ASSIGNED_SECRET = "Q7mS2vLp9TxW4nBz6RkY3hJd8FcG5aEu1oNi"  # a value after "token="; not a real secret


def prompt_event(text, session="sess-1"):
    return {"session_id": session, "transcript_path": "/home/dev/.claude/t.jsonl", "cwd": "/home/dev/app",
            "permission_mode": "default", "hook_event_name": "UserPromptSubmit", "prompt": text}


def pre_tool(tool, tool_input):
    return {"session_id": "sess-1", "cwd": "/home/dev/app", "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": tool_input, "tool_use_id": "toolu_01"}


def post_tool(tool, tool_input, tool_response):
    return {"session_id": "sess-1", "cwd": "/home/dev/app", "hook_event_name": "PostToolUse", "tool_name": tool,
            "tool_input": tool_input, "tool_response": tool_response, "tool_use_id": "toolu_01", "duration_ms": 3}


class GuardrailWorld(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="ag-admin", is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username="ag-staff", is_staff=True)
        cls.alice = Dojo_User.objects.create(username="ag-alice")
        cls.bob = Dojo_User.objects.create(username="ag-bob")
        cls.alice_token = Token.objects.create(user=cls.alice).key
        cls.bob_token = Token.objects.create(user=cls.bob).key
        cls.admin_token = Token.objects.create(user=cls.admin).key

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(read_only_mode=False)
        cache.clear()
        reset_l1_cache()

    @staticmethod
    def policy(name, *, kind=Kind.PATTERN, pattern="", detectors=(), commands=(), targets=(Target.PROMPT,),
               action=Action.BLOCK, message="", order=100, enabled=True, users=()):
        policy = GuardrailPolicy.objects.create(name=name, kind=kind, pattern=pattern, detectors=list(detectors),
                                                commands=list(commands), targets=list(targets), action=action,
                                                message=message, order=order, enabled=enabled)
        policy.users.set(users)
        return policy

    @staticmethod
    def hook(body=None, *, token=None, raw=None):
        headers = {"HTTP_AUTHORIZATION": f"Token {token}"} if token else {}
        data = raw if raw is not None else json.dumps(body)
        return Client().post(HOOK, data=data, content_type="application/json", **headers)

    def decide(self, body, token=None):
        response = self.hook(body, token=token or self.alice_token)
        self.assertEqual(200, response.status_code, response.content[:300])
        return response.json()


class HookAuthenticationTest(GuardrailWorld):

    def setUp(self):
        super().setUp()
        self.policy("No deploys", pattern=r"\bdeploy\b", message="Deploys go through CI.")

    def test_no_token_is_401(self):
        response = self.hook(prompt_event("deploy now"))
        self.assertEqual(401, response.status_code)
        self.assertFalse(PromptEvent.objects.exists())

    def test_bad_token_is_401(self):
        response = self.hook(prompt_event("deploy now"), token="0" * 40)
        self.assertEqual(401, response.status_code)
        self.assertFalse(PromptEvent.objects.exists())

    def test_session_sign_in_is_not_accepted(self):
        client = Client()
        client.force_login(self.admin)
        response = client.post(HOOK, data=json.dumps(prompt_event("deploy now")), content_type="application/json")
        self.assertEqual(401, response.status_code)

    def test_api_tokens_disabled_refuses_the_user_token(self):
        with override_settings(API_TOKENS_ENABLED=False):
            self.assertEqual(401, self.hook(prompt_event("deploy now"), token=self.alice_token).status_code)

    @override_settings(RATE_LIMITER_BLOCK=False)
    def test_service_user_token_is_accepted(self):
        service_user, token = service_users.create(label="Agent fleet", username="svc-agents", acting_user=self.admin)
        output = self.decide(prompt_event("deploy now"), token=token)
        self.assertEqual({"decision": "block", "reason": "Deploys go through CI."}, output)
        self.assertEqual(service_user.user_id, PromptEvent.objects.get().user_id)


class HookRequestLimitsTest(GuardrailWorld):

    def setUp(self):
        super().setUp()
        self.policy("No deploys", pattern=r"\bdeploy\b", action=Action.LOG)

    def test_body_over_one_mebibyte_is_413_and_records_nothing(self):
        text = "deploy " + "x" * (1024 * 1024)
        response = self.hook(prompt_event(text), token=self.alice_token)
        self.assertEqual(413, response.status_code)
        self.assertFalse(PromptEvent.objects.exists())

    def test_non_integer_content_length_is_400(self):
        body = json.dumps(prompt_event("deploy now"))
        for value in ("abc", "1e3", "12.5", " "):
            with self.subTest(content_length=value):
                response = Client().post(HOOK, data=body, content_type="application/json",
                                         HTTP_AUTHORIZATION=f"Token {self.alice_token}", CONTENT_LENGTH=value)
                self.assertEqual(400, response.status_code)
                self.assertEqual("Content-Length must be an integer.", response.json()["detail"])
        self.assertFalse(PromptEvent.objects.exists())

    def test_negative_content_length_is_400(self):
        # RFC 9110 section 8.6: Content-Length is a non-negative decimal integer.
        body = json.dumps(prompt_event("deploy now"))
        for value in ("-1", "-5000"):
            with self.subTest(content_length=value):
                response = Client().post(HOOK, data=body, content_type="application/json",
                                         HTTP_AUTHORIZATION=f"Token {self.alice_token}", CONTENT_LENGTH=value)
                self.assertEqual(400, response.status_code)
                self.assertEqual("Content-Length must not be negative.", response.json()["detail"])
        self.assertFalse(PromptEvent.objects.exists())

    def test_schema_errors_name_the_field_never_the_value(self):
        cases = {
            "not json": ("{deploy " + GITHUB_TOKEN, None),
            "array": (json.dumps([prompt_event("deploy")]), None),
            "missing event": (json.dumps({"prompt": GITHUB_TOKEN}), "hook_event_name"),
            "unsupported event": (json.dumps({"hook_event_name": "Stop", "prompt": GITHUB_TOKEN}), "hook_event_name"),
            "prompt not a string": (json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": [GITHUB_TOKEN]}),
                                    "prompt"),
            "tool_input not an object": (json.dumps(pre_tool("Bash", GITHUB_TOKEN)), "tool_input"),
            "tool_name too long": (json.dumps(pre_tool("B" * 201, {"command": GITHUB_TOKEN})), "tool_name"),
            "session_id too long": (json.dumps({**prompt_event(GITHUB_TOKEN), "session_id": "s" * 201}),
                                    "session_id"),
        }
        for label, (raw, field) in cases.items():
            with self.subTest(label):
                response = self.hook(raw=raw, token=self.alice_token)
                self.assertEqual(400, response.status_code, response.content[:300])
                body = response.content.decode()
                self.assertNotIn(GITHUB_TOKEN, body)
                if field:
                    self.assertIn(field, response.json()["detail"])
        missing_response = post_tool("Read", {"file_path": "a"}, "x")
        del missing_response["tool_response"]
        self.assertEqual(400, self.hook(missing_response, token=self.alice_token).status_code)
        self.assertFalse(PromptEvent.objects.exists())

    def test_extra_input_fields_are_ignored(self):
        body = {**prompt_event("deploy"), "effort": {"level": "high"}, "prompt_id": "550e8400", "new_field": [1]}
        self.assertEqual({}, self.decide(body))
        self.assertEqual(1, PromptEvent.objects.count())


class HookDecisionTest(GuardrailWorld):

    def test_user_prompt_block_answers_decision_block_with_reason(self):
        self.policy("No deploys", pattern=r"\bdeploy\b", message="Deploys go through CI.")
        self.assertEqual({"decision": "block", "reason": "Deploys go through CI."},
                         self.decide(prompt_event("please deploy to prod")))
        self.assertEqual(Action.BLOCK, PromptEvent.objects.get().decision)

    def test_block_without_message_names_the_policy(self):
        self.policy("No deploys", pattern=r"\bdeploy\b")
        output = self.decide(prompt_event("deploy"))
        self.assertEqual("block", output["decision"])
        self.assertIn("No deploys", output["reason"])

    def test_pre_tool_use_block_answers_permission_deny(self):
        self.policy("No force push", kind=Kind.COMMANDS, commands=["git push * --force*"], targets=[],
                    message="Force pushes are blocked.")
        output = self.decide(pre_tool("Bash", {"command": "git push origin main --force", "description": "push"}))
        self.assertEqual({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": "Force pushes are blocked."}}, output)

    def test_post_tool_use_block_answers_decision_block(self):
        self.policy("Secrets in output", kind=Kind.SECRETS, detectors=["github_token"], targets=[Target.TOOL_OUTPUT],
                    message="The output held a secret.")
        output = self.decide(post_tool("Read", {"file_path": ".env"}, {"content": f"GH={GITHUB_TOKEN}"}))
        self.assertEqual({"decision": "block", "reason": "The output held a secret."}, output)

    def test_warn_answers_system_message_without_a_decision(self):
        self.policy("Mentions prod", pattern="prod", action=Action.WARN, message="Careful: production.",
                    targets=[Target.PROMPT, Target.COMMAND])
        self.assertEqual({"systemMessage": "Careful: production."}, self.decide(prompt_event("check prod logs")))
        self.assertEqual({"systemMessage": "Careful: production."},
                         self.decide(pre_tool("Bash", {"command": "kubectl -n prod get pods"})))
        self.assertEqual([Action.WARN, Action.WARN], list(PromptEvent.objects.values_list("decision", flat=True)))

    def test_log_answers_empty_object_and_is_recorded(self):
        self.policy("Mentions prod", pattern="prod", action=Action.LOG)
        self.assertEqual({}, self.decide(prompt_event("check prod logs")))
        event = PromptEvent.objects.get()
        self.assertEqual((Action.LOG, "Mentions prod"), (event.decision, event.policy_name))

    def test_no_match_answers_empty_object_and_records_nothing(self):
        self.policy("Mentions prod", pattern="prod")
        self.assertEqual({}, self.decide(prompt_event("check staging logs")))
        self.assertFalse(PromptEvent.objects.exists())

    def test_first_block_in_order_decides_and_is_recorded(self):
        self.policy("Warn early", pattern="deploy", action=Action.WARN, order=1, message="warned")
        self.policy("Block later", pattern="deploy", order=30, message="later")
        self.policy("Block sooner", pattern="deploy", order=20, message="sooner")
        self.assertEqual({"decision": "block", "reason": "sooner"}, self.decide(prompt_event("deploy")))
        self.assertEqual("Block sooner", PromptEvent.objects.get().policy_name)

    def test_warn_beats_log_and_the_earliest_warn_is_recorded(self):
        self.policy("Log first", pattern="deploy", action=Action.LOG, order=1)
        self.policy("Warn late", pattern="deploy", action=Action.WARN, order=9, message="late")
        self.policy("Warn early", pattern="deploy", action=Action.WARN, order=5, message="early")
        self.assertEqual({"systemMessage": "early"}, self.decide(prompt_event("deploy")))
        self.assertEqual(["Warn early"], list(PromptEvent.objects.values_list("policy_name", flat=True)))

    def test_disabled_policy_is_skipped(self):
        self.policy("Off", pattern="deploy", enabled=False)
        self.assertEqual({}, self.decide(prompt_event("deploy")))

    def test_a_policy_scoped_to_users_never_applies_to_another_user(self):
        self.policy("Alice only", pattern="deploy", users=[self.alice], message="alice")
        self.assertEqual({}, self.decide(prompt_event("deploy"), token=self.bob_token))
        self.assertFalse(PromptEvent.objects.filter(user=self.bob).exists())
        self.assertEqual({"decision": "block", "reason": "alice"}, self.decide(prompt_event("deploy")))

    def test_command_blocklist_checks_each_command_of_a_bash_line(self):
        self.policy("No force push", kind=Kind.COMMANDS, commands=["git push * --force*", "rm -rf /"], targets=[])
        blocked = ["cd repo && git push origin main --force", "ls; rm -rf /", "git push origin main --force-with-lease"]
        allowed = ["git push origin main", "rm -rf ./build", "echo git push x --force"]
        for command in blocked:
            with self.subTest(command=command):
                self.assertEqual("deny", self.decide(pre_tool("Bash", {"command": command}))["hookSpecificOutput"][
                    "permissionDecision"])
        for command in allowed:
            with self.subTest(command=command):
                self.assertEqual({}, self.decide(pre_tool("Bash", {"command": command})))
        self.assertEqual({}, self.decide(prompt_event("git push origin main --force")))

    def test_command_blocklist_checks_substitutions_and_subshells(self):
        self.policy("No force push", kind=Kind.COMMANDS, commands=["git push * --force*", "terraform destroy*"],
                    targets=[])
        blocked = ["echo $(terraform destroy)", "echo `terraform destroy -auto-approve`", "(cd infra && terraform destroy)",
                   "x=$(git push origin main --force)", 'echo "$(cd repo; git push origin main --force)"',
                   "out=`ls`; (terraform destroy)"]
        allowed = ["echo $(ls -la)", "echo `date`", "(cd infra && terraform plan)", "echo terraform destroy"]
        for command in blocked:
            with self.subTest(command=command):
                self.assertEqual("deny", self.decide(pre_tool("Bash", {"command": command}))["hookSpecificOutput"][
                    "permissionDecision"])
        for command in allowed:
            with self.subTest(command=command):
                self.assertEqual({}, self.decide(pre_tool("Bash", {"command": command})))
        start = time.monotonic()
        self.decide(pre_tool("Bash", {"command": "$(`(" * 10_000 + "terraform plan"}))
        self.assertLess(time.monotonic() - start, 2)

    def test_targets_choose_the_text_checked(self):
        self.policy("Prod in tool input", pattern="prod-db", targets=[Target.TOOL_INPUT], message="input")
        self.policy("Prod in commands", pattern="prod-db", targets=[Target.COMMAND], message="command")
        self.assertEqual({}, self.decide(prompt_event("connect to prod-db")))
        output = self.decide(pre_tool("Bash", {"command": "psql prod-db", "description": "x"}))
        self.assertEqual("command", output["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertEqual({}, self.decide(pre_tool("Bash", {"command": "psql staging", "description": "prod-db"})))
        output = self.decide(pre_tool("Write", {"file_path": "cfg.yml", "content": "host: prod-db"}))
        self.assertEqual("input", output["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertEqual({}, self.decide(post_tool("Read", {"file_path": "a"}, "host: prod-db")))

    def test_secret_detectors_policy_matches_only_its_detectors(self):
        self.policy("GitHub tokens", kind=Kind.SECRETS, detectors=["github_token"], message="token")
        self.assertEqual({"decision": "block", "reason": "token"},
                         self.decide(prompt_event(f"use {GITHUB_TOKEN} for the API")))
        self.assertEqual({}, self.decide(prompt_event("key AKIAABCDEFGHIJKLMNOP for aws")))


class HookStorageTest(GuardrailWorld):

    def test_event_row_keeps_the_keyed_hash_and_the_context(self):
        self.policy("Mentions prod", pattern="prod", action=Action.LOG)
        text = "check prod logs"
        self.decide(prompt_event(text, session="sess-42"))
        event = PromptEvent.objects.get()
        self.assertEqual(salted_hmac(HASH_SALT, text, algorithm="sha256").hexdigest(), event.content_hash)
        self.assertNotEqual(hashlib.sha256(text.encode()).hexdigest(), event.content_hash)
        self.assertEqual((self.alice.id, "claude_code", "UserPromptSubmit", Target.PROMPT, "", "sess-42"),
                         (event.user_id, event.agent, event.event, event.target, event.tool_name, event.session_id))
        self.assertEqual(text, event.excerpt)
        self.assertLess(abs((timezone.now() - event.occurred_at).total_seconds()), 60)

    def test_tool_input_is_hashed_as_compact_sorted_json(self):
        self.policy("Prod in tool input", pattern="prod-db", targets=[Target.TOOL_INPUT], action=Action.LOG)
        tool_input = {"file_path": "cfg.yml", "content": "host: prod-db"}
        self.decide(pre_tool("Write", tool_input))
        text = json.dumps(tool_input, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        event = PromptEvent.objects.get()
        self.assertEqual(salted_hmac(HASH_SALT, text, algorithm="sha256").hexdigest(), event.content_hash)
        self.assertEqual(("Write", Target.TOOL_INPUT), (event.tool_name, event.target))

    def test_excerpt_is_redacted_before_it_is_cut_to_500(self):
        self.policy("Anything", pattern="start", action=Action.LOG)
        github = "start " + "x" * 488 + " " + GITHUB_TOKEN + " end"  # the token spans character 500
        assigned = "start " + "y" * 478 + " token=" + ASSIGNED_SECRET + " end"
        for text in (github, assigned):
            self.decide(prompt_event(text))
        excerpts = list(PromptEvent.objects.order_by("id").values_list("excerpt", flat=True))
        for excerpt in excerpts:
            self.assertLessEqual(len(excerpt), 500)
            self.assertIn("[REDACTED]"[:5], excerpt)
            for fragment in ("ghp_", "Zx9", ASSIGNED_SECRET[:6]):
                self.assertNotIn(fragment, excerpt)
        self.assertEqual(github.split(GITHUB_TOKEN)[0], excerpts[0][:495])

    def test_full_text_is_never_stored_or_logged(self):
        self.policy("Anything", pattern="start", action=Action.BLOCK, message="no")
        tail = "UNIQUE-TAIL-SENTENCE-7f3a"
        text = "start " + "z" * 700 + " " + GITHUB_TOKEN + " " + tail
        logged = []
        original = logging.Logger._log

        def record(logger, level, msg, args, *rest, **kwargs):
            try:
                logged.append(str(msg) % args if args else str(msg))
            except (TypeError, ValueError):
                logged.append(f"{msg} {args}")
            return original(logger, level, msg, args, *rest, **kwargs)

        with patch.object(logging.Logger, "isEnabledFor", return_value=True), \
                patch.object(logging.Logger, "_log", record):
            self.decide(prompt_event(text))
            self.hook(raw="{" + text, token=self.alice_token)
        event = PromptEvent.objects.get()
        stored = " ".join(str(getattr(event, field.attname)) for field in PromptEvent._meta.concrete_fields)
        for secret in (tail, GITHUB_TOKEN, "z" * 600):
            self.assertNotIn(secret, stored)
            self.assertFalse([line for line in logged if secret in line], secret)

    def test_record_excerpts_off_keeps_no_excerpt(self):
        GuardrailSettings.objects.create(record_excerpts=False)
        self.policy("Mentions prod", pattern="prod", action=Action.LOG)
        self.decide(prompt_event("check prod logs"))
        event = PromptEvent.objects.get()
        self.assertEqual("", event.excerpt)
        self.assertEqual(64, len(event.content_hash))

    def test_deleted_policy_keeps_its_name_on_the_event(self):
        policy = self.policy("Mentions prod", pattern="prod", action=Action.LOG)
        self.decide(prompt_event("prod"))
        policy.delete()
        event = PromptEvent.objects.get()
        self.assertEqual((None, "Mentions prod"), (event.policy_id, event.policy_name))


class HookSafetyTest(PinnedMfaClockMixin, GuardrailWorld):

    def test_worst_case_patterns_and_detectors_stay_fast(self):
        self.policy("Every detector", kind=Kind.SECRETS, detectors=[
            "private_key", "aws_access_key", "aws_secret_key", "github_token", "gitlab_token", "slack_token",
            "anthropic_api_key", "openai_api_key", "google_api_key", "stripe_key", "jwt",
            "connection_string_password", "secret_assignment"], targets=list(Target.values), action=Action.LOG)
        self.policy("Costly pattern", pattern="a[^z]*z", targets=list(Target.values), action=Action.LOG)
        self.policy("Matches", pattern="a", targets=list(Target.values), action=Action.LOG)
        payloads = ["a" * 600_000, "eyJ" * 200_000, "-----BEGIN PRIVATE KEY-----" * 30_000,
                    "token=" * 100_000, "sk-" * 200_000, "a://b:" * 100_000]
        for payload in payloads:
            with self.subTest(payload=payload[:12]):
                started = time.perf_counter()
                self.decide(prompt_event(payload))
                self.decide(pre_tool("Write", {"content": payload}))
                elapsed = time.perf_counter() - started
                self.assertLess(elapsed, 2.0)

    def test_text_past_the_scan_limit_is_not_checked(self):
        self.policy("GitHub tokens", kind=Kind.SECRETS, detectors=["github_token"], message="token")
        self.policy("Late pattern", pattern="needle", message="needle")
        self.assertEqual({}, self.decide(prompt_event("x " * 20_000 + GITHUB_TOKEN)))
        self.assertEqual({}, self.decide(prompt_event("x" * 6_000 + " needle")))
        self.assertEqual("needle", self.decide(prompt_event("x" * 4_000 + " needle"))["reason"])

    def test_form_refuses_unsafe_and_invalid_patterns(self):
        base = {"name": "P", "enabled": "on", "order": 1, "kind": Kind.PATTERN, "targets": [Target.PROMPT],
                "action": Action.BLOCK, "message": "", "commands": ""}
        refused = {"(a+)+$": "exponential", r"(\w)\1": "Backreferences", "(": "Invalid pattern", "a" * 201: "200",
                   "a.*b.*c": "too long", "": "required"}
        for pattern, message in refused.items():
            with self.subTest(pattern=pattern[:20]):
                form = PolicyForm({**base, "pattern": pattern})
                self.assertFalse(form.is_valid())
                self.assertIn(message, " ".join(form.errors["pattern"]))
        self.assertTrue(PolicyForm({**base, "pattern": r"\bdeploy\b"}).is_valid())


class ReadOnlyModeTest(GuardrailWorld):

    def test_read_only_mode_still_answers_and_writes_nothing(self):
        self.policy("No deploys", pattern="deploy", message="Deploys go through CI.")
        set_read_only_mode(enabled=True)
        self.addCleanup(set_read_only_mode, enabled=False)
        reset_l1_cache()
        response = self.hook(prompt_event("deploy"), token=self.alice_token)
        self.assertEqual(200, response.status_code, response.content[:300])
        self.assertEqual({"decision": "block", "reason": "Deploys go through CI."}, response.json())
        self.assertFalse(PromptEvent.objects.exists())


class PurgeTest(PinnedRulesListenerMixin, GuardrailWorld):

    def make_event(self, occurred_at):
        return PromptEvent.objects.create(occurred_at=occurred_at, user=self.alice, event="UserPromptSubmit",
                                          target=Target.PROMPT, decision=Action.LOG, policy_name="P",
                                          content_hash="0" * 64)

    def test_purge_deletes_events_older_than_30_days_once(self):
        now = timezone.now()
        old = [self.make_event(now - timedelta(days=30, minutes=5)) for _ in range(3)]
        kept = [self.make_event(now - timedelta(days=29, hours=23, minutes=55)), self.make_event(now)]
        self.assertEqual(3, tasks.purge_prompt_events())
        self.assertEqual({event.id for event in kept}, set(PromptEvent.objects.values_list("id", flat=True)))
        self.assertFalse(PromptEvent.objects.filter(id__in=[event.id for event in old]).exists())
        self.assertEqual(0, tasks.purge_prompt_events())
        self.assertEqual(2, PromptEvent.objects.count())

    def test_purge_deletes_in_bounded_batches(self):
        for _ in range(5):
            self.make_event(timezone.now() - timedelta(days=40))
        with patch.object(tasks, "PURGE_BATCH", 2), CaptureQueriesContext(connection) as queries:
            self.assertEqual(5, tasks.purge_prompt_events())
        deletes = [q["sql"] for q in queries.captured_queries if q["sql"].startswith("DELETE")]
        self.assertEqual(3, len(deletes))

    def test_purge_runs_daily_from_the_pro_beat_block(self):
        entry = settings.CELERY_BEAT_SCHEDULE["pro-ai-guardrails-purge-daily"]
        self.assertEqual("dojo.pro.ai_guardrails.tasks.purge_prompt_events", entry["task"])
        self.assertEqual(entry["task"], tasks.purge_prompt_events.name)

    def test_purge_is_skipped_in_read_only_mode(self):
        event = self.make_event(timezone.now() - timedelta(days=40))
        set_read_only_mode(enabled=True)
        self.addCleanup(set_read_only_mode, enabled=False)
        reset_l1_cache()
        self.assertIsNone(tasks.purge_prompt_events())
        self.assertTrue(PromptEvent.objects.filter(id=event.id).exists())


class PagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, GuardrailWorld):

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def nav_keys(self, user):
        return {node["key"] for _s, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}

    def test_pages_are_superuser_only_with_rbac_on_and_off(self):
        policy = self.policy("P", pattern="x")
        gets = [reverse("pro_ai_guardrails_activity"), reverse("pro_ai_guardrails"),
                reverse("pro_ai_guardrails_tab", args=["setup"]), reverse("pro_ai_guardrails_tab", args=["settings"]),
                reverse("pro_ai_guardrails_policy_add"), reverse("pro_ai_guardrails_policy_edit", args=[policy.id])]
        posts = [reverse("pro_ai_guardrails_policy_add"), reverse("pro_ai_guardrails_policy_edit", args=[policy.id]),
                 reverse("pro_ai_guardrails_policy_delete", args=[policy.id]),
                 reverse("pro_ai_guardrails_tab", args=["settings"])]
        # Both items moved to the AGENT SHIELD section in P7 7.3 (unittests.pro.test_agent_shield).
        keys = {"agent_shield.prompt_activity", "agent_shield.ai_guardrails"}
        for rbac in (False, True):
            with override_settings(PRO_RBAC_ENABLED=rbac):
                for user in (self.staff, self.alice):
                    with self.subTest(rbac=rbac, user=user.username):
                        self.client.force_login(user)
                        for url in gets:
                            assert_denied(self, self.client.get(url), url)
                        for url in posts:
                            assert_denied(self, self.client.post(url, {"name": "changed", "record_excerpts": ""}),
                                          url)
                        self.assertFalse(keys & self.nav_keys(user))
                self.client.force_login(self.admin)
                for url in gets:
                    self.assertEqual(200, self.client.get(url).status_code, url)
                self.assertEqual(keys, keys & self.nav_keys(self.admin))
        policy.refresh_from_db()
        self.assertEqual("P", policy.name)
        self.assertFalse(GuardrailSettings.objects.exists())

    def test_policy_add_edit_delete(self):
        url = reverse("pro_ai_guardrails_policy_add")
        response = self.client.post(url, {"name": "No force push", "enabled": "on", "order": 5,
                                          "kind": Kind.COMMANDS, "commands": "git push * --force*\n\n rm -rf / \n",
                                          "action": Action.BLOCK, "message": "No.", "users": [self.alice.id]})
        self.assertEqual(302, response.status_code, response.content[:500])
        policy = GuardrailPolicy.objects.get()
        self.assertEqual((["git push * --force*", "rm -rf /"], [], self.admin.id, [self.alice.id]),
                         (policy.commands, policy.targets, policy.created_by_id,
                          list(policy.users.values_list("id", flat=True))))
        edit = reverse("pro_ai_guardrails_policy_edit", args=[policy.id])
        response = self.client.post(edit, {"name": "Secrets", "enabled": "", "order": 7, "kind": Kind.SECRETS,
                                           "detectors": ["github_token", "jwt"], "targets": [Target.PROMPT],
                                           "action": Action.WARN, "message": "", "commands": ""})
        self.assertEqual(302, response.status_code, response.content[:500])
        policy.refresh_from_db()
        self.assertEqual(("Secrets", False, ["github_token", "jwt"], [], Action.WARN),
                         (policy.name, policy.enabled, policy.detectors, policy.commands, policy.action))
        self.assertEqual(405, self.client.get(reverse("pro_ai_guardrails_policy_delete", args=[policy.id])).status_code)
        self.client.post(reverse("pro_ai_guardrails_policy_delete", args=[policy.id]))
        self.assertFalse(GuardrailPolicy.objects.exists())

    def test_policy_form_checks_detectors_commands_targets_and_the_cap(self):
        base = {"name": "P", "enabled": "on", "order": 1, "action": Action.BLOCK, "message": "", "commands": ""}
        cases = [
            ({"kind": Kind.SECRETS, "detectors": ["nope"], "targets": [Target.PROMPT]}, "detectors"),
            ({"kind": Kind.SECRETS, "detectors": [], "targets": [Target.PROMPT]}, "detectors"),
            ({"kind": Kind.COMMANDS, "commands": " \n "}, "commands"),
            ({"kind": Kind.COMMANDS, "commands": "x" * 201}, "commands"),
            ({"kind": Kind.PATTERN, "pattern": "deploy", "targets": []}, "targets"),
        ]
        for data, field in cases:
            with self.subTest(field=field, data=data):
                form = PolicyForm({**base, **data})
                self.assertFalse(form.is_valid())
                self.assertIn(field, form.errors)
        form = PolicyForm({**base, "kind": Kind.COMMANDS, "commands": "rm -rf /", "targets": [Target.PROMPT]})
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual([], form.cleaned_data["targets"])
        GuardrailPolicy.objects.bulk_create(GuardrailPolicy(name=f"P{i}", pattern="x", targets=["prompt"])
                                            for i in range(50))
        form = PolicyForm({**base, "kind": Kind.PATTERN, "pattern": "x", "targets": [Target.PROMPT]})
        self.assertFalse(form.is_valid())
        self.assertIn("50", " ".join(form.non_field_errors()))

    def test_settings_tab_saves_record_excerpts(self):
        url = reverse("pro_ai_guardrails_tab", args=["settings"])
        self.assertContains(self.client.get(url), "30")
        self.assertFalse(GuardrailSettings.objects.exists())
        self.assertEqual(302, self.client.post(url, {"record_excerpts": ""}).status_code)
        self.assertFalse(GuardrailSettings.objects.get().record_excerpts)

    def test_setup_tab_shows_the_hook_url_and_never_a_token(self):
        response = self.client.get(reverse("pro_ai_guardrails_tab", args=["setup"]))
        self.assertContains(response, "http://testserver/api/v2/ai_guardrails/claude_code/hook/")
        self.assertContains(response, "$DEFECTDOJO_API_TOKEN")
        self.assertNotContains(response, self.admin_token)

    def test_setup_tab_fail_closed_option_adds_on_failure_block(self):
        url = reverse("pro_ai_guardrails_tab", args=["setup"])
        events = ("UserPromptSubmit", "PreToolUse", "PostToolUse")
        default = self.client.get(url)
        hooks = json.loads(default.context["hook_json"])["hooks"]
        self.assertEqual(set(events), set(hooks))
        for event in events:
            self.assertNotIn("onFailure", hooks[event][0]["hooks"][0], event)
        closed = self.client.get(url, {"fail_closed": "1"})
        hooks = json.loads(closed.context["hook_json"])["hooks"]
        for event in events:
            self.assertEqual("block", hooks[event][0]["hooks"][0]["onFailure"], event)
            self.assertEqual("Token $DEFECTDOJO_API_TOKEN", hooks[event][0]["hooks"][0]["headers"]["Authorization"])
        self.assertEqual((False, True), (default.context["fail_closed"], closed.context["fail_closed"]))
        self.assertNotContains(closed, self.admin_token)

    def test_activity_user_filter_lists_each_user_once_from_a_distinct_subquery(self):
        self.policy("Mentions prod", pattern="prod", action=Action.LOG)
        for _ in range(3):
            self.decide(prompt_event("prod"))
        self.decide(prompt_event("prod"), token=self.bob_token)
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("pro_ai_guardrails_activity"))
        self.assertEqual([self.alice.id, self.bob.id], [user.id for user in response.context["users"]])
        users_sql = [q["sql"] for q in queries.captured_queries
                     if 'FROM "auth_user"' in q["sql"] and "pro_ai_guardrails_promptevent" in q["sql"]]
        self.assertEqual(1, len(users_sql), users_sql)
        self.assertIn('IN (SELECT DISTINCT U0."user_id"', users_sql[0])

    def test_activity_lists_events_and_filters(self):
        prod = self.policy("Mentions prod", pattern="prod", action=Action.LOG)
        self.policy("No deploys", pattern="deploy", message="no")
        self.decide(prompt_event("prod"))
        self.decide(prompt_event("deploy"), token=self.bob_token)
        self.decide(prompt_event("prod again"))
        url = reverse("pro_ai_guardrails_activity")

        def rows(**query):
            return [(row.policy_name, row.user_id) for row in self.client.get(url, query).context["page"]]

        self.assertEqual(3, len(rows()))
        self.assertEqual([("No deploys", self.bob.id)], rows(decision=Action.BLOCK))
        self.assertEqual([("No deploys", self.bob.id)], rows(user=self.bob.id))
        self.assertEqual(2, len(rows(policy=prod.id)))
        self.assertEqual(3, len(rows(event="UserPromptSubmit")))
        self.assertEqual(0, len(rows(event="PreToolUse")))
        response = self.client.get(url)
        self.assertEqual({"block": 1, "warn": 0, "log": 2}, response.context["counts"])


class QueryCountTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, GuardrailWorld):

    def count(self, call):
        with CaptureQueriesContext(connection) as queries:
            call()
        return len(queries.captured_queries)

    def test_hook_query_count_does_not_grow_with_policies(self):
        self.policy("P0", pattern="deploy", action=Action.LOG)
        self.decide(prompt_event("warm up deploy"))
        one = self.count(lambda: self.decide(prompt_event("deploy")))
        for index in range(1, 12):
            self.policy(f"P{index}", pattern="deploy", action=Action.LOG, users=[self.alice, self.bob])
        many = self.count(lambda: self.decide(prompt_event("deploy")))
        self.assertEqual(one, many)
        self.assertLessEqual(many, 8)

    def test_activity_query_count_does_not_grow_with_events(self):
        policy = self.policy("P", pattern="deploy", action=Action.LOG)
        self.client.force_login(self.admin)
        url = reverse("pro_ai_guardrails_activity")

        def add(n):
            PromptEvent.objects.bulk_create(PromptEvent(occurred_at=timezone.now(), user=self.alice, policy=policy,
                                                        policy_name="P", event="UserPromptSubmit",
                                                        target=Target.PROMPT, decision=Action.LOG,
                                                        content_hash="0" * 64) for _ in range(n))

        add(2)
        self.client.get(url)
        few = self.count(lambda: self.client.get(url))
        add(40)
        self.assertEqual(few, self.count(lambda: self.client.get(url)))
