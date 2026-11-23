"""AI Guardrails vocabulary, the built-in secret detectors and the bounds the hook keeps to (spec: ai-sensei.md, 7.2)."""
import re

from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.rules.constants import REGEX_MAX_SUBJECT

DOCUMENTATION_URL = "https://code.claude.com/docs/en/hooks"
AGENT_CLAUDE_CODE = "claude_code"
AGENT_LABELS = {AGENT_CLAUDE_CODE: "Claude Code"}

BODY_MAX_BYTES = 1024 * 1024  # a larger hook body is refused with 413
SCAN_MAX_CHARS = 32_768  # built-in detectors and command lists read this much of the checked text
PATTERN_MAX_CHARS = REGEX_MAX_SUBJECT  # custom patterns read this much (check_regex's subject limit)
EXCERPT_MAX_CHARS = 500  # Q1: the stored excerpt, after redaction
NAME_MAX_LENGTH = 200  # tool_name and session_id
RETENTION_DAYS = 30  # Q1: events are purged after this many days
PURGE_BATCH = 5000
MAX_POLICIES = 50
MAX_COMMANDS = 50
COMMAND_MAX_LENGTH = 200
MESSAGE_MAX_LENGTH = 500
ACTIVITY_PAGE_SIZE = 25
OVERVIEW_WINDOW_DAYS = 7  # the Agent Shield overview counts the ledger over this many days, as Pro does
REDACTED = "[REDACTED]"
HASH_SALT = "dojo.pro.ai_guardrails.content"
BASH_TOOL = "Bash"


class Kind(models.TextChoices):
    PATTERN = "pattern", _("Custom Pattern")
    SECRETS = "secrets", _("Built-in Secret Detectors")
    COMMANDS = "commands", _("Command Blocklist")


class Target(models.TextChoices):
    PROMPT = "prompt", _("Prompts")
    COMMAND = "command", _("Shell Commands")
    TOOL_INPUT = "tool_input", _("Other Tool Input")
    TOOL_OUTPUT = "tool_output", _("Tool Output")


class Action(models.TextChoices):
    BLOCK = "block", _("Block")
    WARN = "warn", _("Warn")
    LOG = "log", _("Log Only")


# Strongest first: a block decides, a warning beats a log entry.
ACTION_RANK = {Action.BLOCK: 3, Action.WARN: 2, Action.LOG: 1}


class Event(models.TextChoices):
    USER_PROMPT_SUBMIT = "UserPromptSubmit", _("Prompt Submitted")
    PRE_TOOL_USE = "PreToolUse", _("Before Tool Use")
    POST_TOOL_USE = "PostToolUse", _("After Tool Use")


# Every repeat is bounded and every detector starts at a literal or a word boundary, so a search is linear in the
# text it reads (unittests.pro.test_ai_guardrails checks the worst case). Keys follow Pro's catalogue.
DETECTORS = {
    "private_key": (_("Private key"), (r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[A-Za-z0-9+/=\s]{0,8000}"
                                       r"(?:-----END [A-Z ]{0,30}PRIVATE KEY-----)?")),
    "aws_access_key": (_("AWS access key"), r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "aws_secret_key": (_("AWS secret access key"),
                       r"(?i)\baws_?secret_?(?:access_?)?key\b[\"']?\s{0,5}[:=]\s{0,5}[\"']?[A-Za-z0-9/+=]{40}"),
    "github_token": (_("GitHub token"), r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})"),
    "gitlab_token": (_("GitLab token"), r"\bglpat-[A-Za-z0-9_-]{20,64}"),
    "slack_token": (_("Slack token"), r"\bxox[abposr]-[A-Za-z0-9-]{10,250}"),
    "anthropic_api_key": (_("Anthropic API key"), r"\bsk-ant-[A-Za-z0-9_-]{20,250}"),
    "openai_api_key": (_("OpenAI API key"), r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,250}"),
    "google_api_key": (_("Google API key"), r"\bAIza[0-9A-Za-z_-]{35}"),
    "stripe_key": (_("Stripe key"), r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,250}"),
    "jwt": (_("JSON Web Token"), r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,2000}"),
    "connection_string_password": (_("Password in a connection string"),
                                   r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,100}:[^\s/@]{1,200}@"),
    "secret_assignment": (_("Secret assigned to a variable"),
                          (r"(?i)\b(?:password|passwd|pwd|secret|token|api_?key|access_?key|client_?secret)\b"
                           r"[\"']?\s{0,5}[:=]\s{0,5}[\"']?[^\s\"']{8,200}")),
}
DETECTOR_CHOICES = [(key, label) for key, (label, _pattern) in DETECTORS.items()]
COMPILED_DETECTORS = {key: re.compile(pattern) for key, (_label, pattern) in DETECTORS.items()}
