"""
Policy evaluation for one Claude Code hook event, in the request (no Celery: the hook is in the developer's loop).

Every check reads a bounded prefix of the text: the built-in detectors and command lists SCAN_MAX_CHARS, custom
patterns PATTERN_MAX_CHARS (check_regex's subject limit, because a pattern it accepts can still be quadratic in the
text it reads). Patterns are compiled once per pattern string. Nothing here logs the text it checks.
"""
import json
import re
from dataclasses import dataclass
from functools import lru_cache

from django.utils.crypto import salted_hmac
from django.utils.translation import gettext as _

from dojo.pro.ai_guardrails.constants import (
    ACTION_RANK,
    BASH_TOOL,
    COMPILED_DETECTORS,
    EXCERPT_MAX_CHARS,
    HASH_SALT,
    PATTERN_MAX_CHARS,
    REDACTED,
    SCAN_MAX_CHARS,
    Action,
    Event,
    Kind,
    Target,
)
from dojo.pro.rules.conditions import check_regex

# A Bash line is checked command by command: split on ;, &, |, newlines and the && / || operators, and on the
# delimiters of command substitutions and subshells ($( ), backticks, ( )), so a command inside one is checked on its
# own. One character class under one repeat: linear, no backtracking.
_COMMAND_SEPARATORS = re.compile(r"[;&|\n()`]+")


@dataclass(frozen=True)
class Subject:

    """The text one event is checked on: its target and its full text (hashed whole, checked in prefixes)."""

    target: str
    text: str


@dataclass(frozen=True)
class Decision:
    action: str
    policy: object  # GuardrailPolicy


def compact_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def subject_of(payload):
    """The target and the text of a validated hook payload."""
    event = payload["hook_event_name"]
    if event == Event.USER_PROMPT_SUBMIT:
        return Subject(Target.PROMPT, payload["prompt"])
    if event == Event.POST_TOOL_USE:
        response = payload["tool_response"]
        return Subject(Target.TOOL_OUTPUT, response if isinstance(response, str) else compact_json(response))
    tool_input = payload["tool_input"]
    if payload["tool_name"] == BASH_TOOL and isinstance(tool_input.get("command"), str):
        return Subject(Target.COMMAND, tool_input["command"])
    return Subject(Target.TOOL_INPUT, compact_json(tool_input))


@lru_cache(maxsize=256)
def compiled(pattern):
    return check_regex(pattern)


def _glob(entry):
    """A command-list entry as literal pieces between * wildcards (matched by str.find: linear, no regex)."""
    return entry.split("*")


def _glob_matches(pieces, command):
    if len(pieces) == 1:
        return command == pieces[0]
    if not command.startswith(pieces[0]):
        return False
    position = len(pieces[0])
    for piece in pieces[1:-1]:
        found = command.find(piece, position)
        if found < 0:
            return False
        position = found + len(piece)
    last = pieces[-1]
    return len(command) - len(last) >= position and command.endswith(last)


def _commands_match(entries, text):
    commands = [" ".join(part.split()) for part in _COMMAND_SEPARATORS.split(text[:SCAN_MAX_CHARS])]
    globs = [_glob(" ".join(entry.split())) for entry in entries]
    return any(_glob_matches(pieces, command) for command in commands if command for pieces in globs)


def matches(policy, subject):
    if policy.kind == Kind.COMMANDS:
        return subject.target == Target.COMMAND and _commands_match(policy.commands, subject.text)
    if subject.target not in policy.targets:
        return False
    if policy.kind == Kind.SECRETS:
        scanned = subject.text[:SCAN_MAX_CHARS]
        return any(COMPILED_DETECTORS[key].search(scanned) for key in policy.detectors if key in COMPILED_DETECTORS)
    return compiled(policy.pattern).search(subject.text[:PATTERN_MAX_CHARS]) is not None


def evaluate(policies, subject):
    """
    The decision for ``subject`` over ``policies`` (already in order): the first Block stops and decides; otherwise
    the strongest action wins and the earliest policy with it is the one recorded. None when nothing matches.
    """
    best = None
    for policy in policies:
        if best is not None and ACTION_RANK[policy.action] <= ACTION_RANK[best.action]:
            continue
        if matches(policy, subject):
            best = Decision(policy.action, policy)
            if policy.action == Action.BLOCK:
                break
    return best


def redact(text):
    for detector in COMPILED_DETECTORS.values():
        text = detector.sub(REDACTED, text)
    return text


def make_excerpt(text):
    """Secrets are replaced first, then the text is cut, so a secret spanning the cut is never kept in part."""
    return redact(text[:SCAN_MAX_CHARS])[:EXCERPT_MAX_CHARS]


def content_hash(text):
    """HMAC-SHA256 keyed from SECRET_KEY: repeats share a hash, but a short prompt cannot be guessed from the database."""
    return salted_hmac(HASH_SALT, text, algorithm="sha256").hexdigest()


def reason_for(decision):
    if decision.policy.message:
        return decision.policy.message
    if decision.action == Action.BLOCK:
        return _('Blocked by the DefectDojo AI Guardrails policy "%(name)s".') % {"name": decision.policy.name}
    return _('Matched the DefectDojo AI Guardrails policy "%(name)s".') % {"name": decision.policy.name}


def hook_output(event, decision):
    """The answer in Claude Code's hook output format (https://code.claude.com/docs/en/hooks)."""
    if decision is None or decision.action == Action.LOG:
        return {}
    reason = reason_for(decision)
    if decision.action == Action.WARN:
        return {"systemMessage": reason}
    if event == Event.PRE_TOOL_USE:
        return {"hookSpecificOutput": {"hookEventName": Event.PRE_TOOL_USE.value, "permissionDecision": "deny",
                                       "permissionDecisionReason": reason}}
    return {"decision": "block", "reason": reason}
