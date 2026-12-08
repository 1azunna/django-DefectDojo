"""
The Claude Code hook endpoint: POST /api/v2/ai_guardrails/claude_code/hook/ (spec: ai-sensei.md, 7.2).

Claude Code's ``http`` hook posts the event's JSON input and reads the answer as hook JSON output
(https://code.claude.com/docs/en/hooks, read 2026-11-23). Authentication is a user API token or a service user token
only: no session, so no CSRF and no cookie. The decision is made in the request; a matched event writes one
PromptEvent (a keyed hash and a redacted excerpt), except in read-only mode, where the decision is still returned and
nothing is written. Nothing here logs the request body.
"""
import json

from django.core.exceptions import RequestDataTooBig
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext as _
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView

from dojo.middleware import get_cached_system_settings
from dojo.pro.ai_guardrails import engine
from dojo.pro.ai_guardrails.constants import AGENT_CLAUDE_CODE, BODY_MAX_BYTES, NAME_MAX_LENGTH, Event
from dojo.pro.ai_guardrails.models import GuardrailPolicy, GuardrailSettings, PromptEvent
from dojo.pro.identity.authentication import ServiceUserTokenAuthentication
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.user.authentication import ExpiringTokenAuthentication


class InvalidHookInputError(ValueError):
    pass


def _bounded_name(payload, field, *, required):
    value = payload.get(field, None if required else "")
    if not isinstance(value, str) or (required and not value) or len(value) > NAME_MAX_LENGTH:
        raise InvalidHookInputError(_("%(field)s must be a string of at most %(n)s characters.")
                               % {"field": field, "n": NAME_MAX_LENGTH})
    return value


def validated(raw):
    """The payload when it is a hook input this endpoint answers; InvalidHookInputError names the field, never its value."""
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise InvalidHookInputError(_("The body is not valid JSON.")) from None
    if not isinstance(payload, dict):
        raise InvalidHookInputError(_("The body must be a JSON object."))
    if payload.get("hook_event_name") not in Event.values:
        raise InvalidHookInputError(_("hook_event_name must be one of %(events)s.") % {"events": ", ".join(Event.values)})
    _bounded_name(payload, "session_id", required=False)
    if payload["hook_event_name"] == Event.USER_PROMPT_SUBMIT:
        if not isinstance(payload.get("prompt"), str):
            raise InvalidHookInputError(_("prompt must be a string."))
        return payload
    _bounded_name(payload, "tool_name", required=True)
    if not isinstance(payload.get("tool_input"), dict):
        raise InvalidHookInputError(_("tool_input must be an object."))
    if payload["hook_event_name"] == Event.POST_TOOL_USE and payload.get("tool_response") is None:
        raise InvalidHookInputError(_("tool_response is required."))
    return payload


def policies_for(user):
    """The enabled policies that apply to ``user``, in order, in one query."""
    return list(GuardrailPolicy.objects.filter(enabled=True).filter(Q(users__isnull=True) | Q(users=user))
                .distinct().order_by("order", "id"))


def record(user, payload, subject, decision):
    PromptEvent.objects.create(
        occurred_at=timezone.now(), user=user, agent=AGENT_CLAUDE_CODE, event=payload["hook_event_name"],
        target=subject.target, tool_name=payload.get("tool_name", ""), session_id=payload.get("session_id", ""),
        decision=decision.action, policy=decision.policy, policy_name=decision.policy.name,
        content_hash=engine.content_hash(subject.text),
        excerpt=engine.make_excerpt(subject.text) if GuardrailSettings.load().record_excerpts else "",
    )


class ClaudeCodeHook(APIView):
    permission_classes = (IsAuthenticated,)
    renderer_classes = (JSONRenderer,)
    parser_classes = ()  # the body is read and checked below
    schema = None  # not part of the REST API schema
    http_method_names = ["post", "options"]

    def get_authenticators(self):
        # A user's API token (only while API tokens are on in System Settings) or a service user's token; never the
        # session.
        authenticators = [ServiceUserTokenAuthentication()]
        if get_behaviour_setting("API_TOKENS_ENABLED"):
            authenticators.append(ExpiringTokenAuthentication())
        return authenticators

    def get_authenticate_header(self, request):
        return "Token"  # a missing or refused token is a 401, as the http hook expects

    def post(self, request, *args, **kwargs):
        too_big = Response({"detail": _("The body is larger than %(n)s bytes.") % {"n": BODY_MAX_BYTES}},
                           status=413)
        try:
            length = int(request.headers.get("Content-Length") or 0)
        except ValueError:
            return Response({"detail": _("Content-Length must be an integer.")}, status=400)
        if length < 0:  # RFC 9110 section 8.6
            return Response({"detail": _("Content-Length must not be negative.")}, status=400)
        if length > BODY_MAX_BYTES:
            return too_big
        try:
            raw = request.body
        except RequestDataTooBig:
            return too_big
        if len(raw) > BODY_MAX_BYTES:
            return too_big
        try:
            payload = validated(raw)
        except InvalidHookInputError as error:
            return Response({"detail": str(error)}, status=400)
        subject = engine.subject_of(payload)
        decision = engine.evaluate(policies_for(request.user), subject)
        if decision is not None and not get_cached_system_settings().read_only_mode:
            record(request.user, payload, subject, decision)
        return Response(engine.hook_output(payload["hook_event_name"], decision))
