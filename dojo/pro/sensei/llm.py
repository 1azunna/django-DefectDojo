"""
The LLM contract every Sensei feature uses: build the client from AIModelSettings, the common request parameters,
response checks and fixed error messages.

Egress. The anthropic SDK sends over httpx2, which the connector egress policy (a requests ``HTTPAdapter`` patch)
does not cover, so this module guards it itself:

- ``_ssrf_check`` (an httpx2 request event hook, so it runs on every request, redirects included) refuses any URL
  that is not https or that resolves to a non-public address (``dojo.utils_ssrf.validate_url_for_ssrf``);
- ``_PinnedBackend`` (the httpcore2 network backend of the client's transport) resolves the host once, checks every
  address it returns and connects to the checked address, so a DNS answer that changes after the hook ran cannot
  move the connection. TLS keeps the hostname for SNI and the certificate check.
- The client ignores proxy environment variables (``trust_env=False``): a proxy would resolve the name itself.
- Redirects are not followed (the SDK's client would follow them); each SDK retry is a new request, so the hook and
  the pinned connection check it again.

Provider-owned HTTP. Two providers make requests of their own, outside httpx2:

- Vertex: google-auth refreshes the access token over requests. ``_GuardedCredentials`` refreshes it through
  ``_GoogleTokenRequest`` only: a connector egress session with no allowlist (so public addresses only, pinned to the
  checked address), proxy variables ignored, redirects off, and Google's token endpoint as the only URL. Without a
  stored key file the client is refused: Application Default Credentials would probe the metadata server.
- Bedrock: botocore only signs here (the call itself goes over the guarded client), but its default credential chain
  reads instance and container metadata and STS. Only the stored keys are used: without them the client is refused.
  The region must be an AWS region name and the endpoint is always ``https://bedrock-mantle.<region>.api.aws``; a
  custom API Base URL (or the SDK's endpoint environment variable) is never used.

Only Celery tasks call ``build_client``; a web request never does. Task arguments never carry secrets: each task
loads the settings row and the secrets are decrypted here only.
"""
import json
import logging
import re
from dataclasses import dataclass

import anthropic
import httpcore2
import httpx2
import requests
from anthropic import DefaultHttpxClient
from django.utils.translation import gettext as _

from dojo.pro.connectors import egress
from dojo.pro.sensei.constants import GOOGLE_TOKEN_URI, Provider
from dojo.utils import prepare_for_view
from dojo.utils_ssrf import SSRFError, validate_url_for_ssrf
from dojo.utils_ssrf import _resolve_and_check as resolve_and_check

logger = logging.getLogger(__name__)

MODEL_DEFAULT = "claude-opus-5-5"
BEDROCK_MODEL_DEFAULT = "anthropic.claude-opus-5-5"
MAX_TOKENS = 64000
TASK_BUDGET_BETA = "task-budgets-2026-03-13"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
TIMEOUT = httpx2.Timeout(600.0, connect=10.0)
VERTEX_SCOPES = ("https://www.googleapis.com/auth/cloud-platform",)

NOT_CONFIGURED = "No AI provider is configured."
KEY_FOR_OTHER_BASE_URL = "Re-enter the API key: the saved key belongs to a different API Base URL."
AWS_SECRET_FOR_OTHER_BASE_URL = "Re-enter the AWS Secret Access Key: the saved key belongs to a different API Base URL."  # noqa: S105 -- a message, not a secret
BEDROCK_KEYS_REQUIRED = ("Enter an AWS access key ID and secret access key: Sensei does not use the engine's IAM role "
                         "or instance credentials.")
BEDROCK_BASE_URL_REFUSED = "Clear the API Base URL: Bedrock is reached at its AWS regional endpoint only."
BAD_AWS_REGION = "Enter an AWS region name, for example us-east-1."
VERTEX_KEY_REQUIRED = ("Enter the service account key (JSON): Sensei does not use Application Default "
                       "Credentials.")
BAD_VERTEX_REGION = "Enter a Vertex region, for example us-east5, or global."
AWS_REGION = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$")
VERTEX_REGION = re.compile(r"^(?:global|us|eu|[a-z]+-[a-z]+\d{1,2})$")
GOOGLE_TOKEN_TIMEOUT = (10, 30)


class LlmError(Exception):

    """A failure with a fixed, user-safe message (never the raw provider error)."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


class Refused(LlmError):  # noqa: N818 -- the name the spec gives
    def __init__(self, category):
        self.category = category or "unspecified"
        super().__init__(_("The model declined this request (category: %(c)s).") % {"c": self.category})


class Truncated(LlmError):  # noqa: N818 -- the name the spec gives
    def __init__(self):
        super().__init__(_("The model's answer was cut off at the output token limit."))


@dataclass
class LlmClient:
    client: object
    model: str
    provider: str
    server_fallbacks: bool


# ---------------------------------------------------------------------------
# Egress guard
# ---------------------------------------------------------------------------

def _ssrf_check(request) -> None:
    url = str(request.url)
    if request.url.scheme != "https":
        msg = f"Only https URLs may be used for the AI provider, not {request.url.scheme!r}."
        raise SSRFError(msg)
    validate_url_for_ssrf(url)


class _PinnedBackend(httpcore2.SyncBackend):
    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        address = resolve_and_check(host, port)
        return super().connect_tcp(address, port, timeout=timeout, local_address=local_address,
                                   socket_options=socket_options)


def _guarded_http_client() -> DefaultHttpxClient:
    transport = httpx2.HTTPTransport(trust_env=False)
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        # An SDK upgrade changed the transport: refuse rather than send unpinned
        msg = "The AI provider transport cannot be pinned; refusing to connect."
        raise SSRFError(msg)
    pool._network_backend = _PinnedBackend()
    return DefaultHttpxClient(transport=transport, trust_env=False, timeout=TIMEOUT, follow_redirects=False,
                              event_hooks={"request": [_ssrf_check]})


def _google_session() -> requests.Session:
    session = egress.session(egress.EgressPolicy())
    session.trust_env = False
    return session


def _google_token_request():
    from google.auth import exceptions as google_exceptions  # noqa: PLC0415 -- optional provider dependency
    from google.auth.transport import requests as google_requests  # noqa: PLC0415

    class _GoogleTokenRequest(google_requests.Request):

        """google-auth's transport, limited to Google's token endpoint over the pinned session (no mTLS adapter)."""

        def __call__(self, url, method="GET", body=None, headers=None, timeout=None, **kwargs):
            if url != GOOGLE_TOKEN_URI:
                msg = "Only Google's token endpoint may be used to refresh Vertex credentials."
                raise SSRFError(msg)
            try:
                response = self.session.request(method, url, data=body, headers=headers,
                                                timeout=GOOGLE_TOKEN_TIMEOUT, allow_redirects=False)
            except requests.RequestException as exc:
                raise google_exceptions.TransportError(exc) from exc
            return google_requests._Response(response)

    return _GoogleTokenRequest(session=_google_session())


def check_base_url(url: str) -> None:
    """Save-time check of an API Base URL: https and publicly routable. Raises SSRFError."""
    if not url.lower().startswith("https://"):
        msg = "The API Base URL must use https."
        raise SSRFError(msg)
    validate_url_for_ssrf(url)


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

def _secret(value: str) -> str:
    return prepare_for_view(value) if value else ""


def _tied_to_base_url(saved_for: str, base_url: str) -> bool:
    """A secret may go to the base URL it was saved for, or to the provider default (blank)."""
    return not base_url or base_url == (saved_for or "")


def vertex_credentials(service_account_json: str):
    """Service-account credentials from the key file; the token endpoint is always Google's."""
    from google.oauth2 import service_account  # noqa: PLC0415 -- optional provider dependency

    class _GuardedCredentials(service_account.Credentials):
        def refresh(self, request):
            # The SDK passes google-auth's own transport; the refresh always goes through the guarded one
            super().refresh(_google_token_request())

    info = json.loads(service_account_json)
    info["token_uri"] = GOOGLE_TOKEN_URI
    return _GuardedCredentials.from_service_account_info(info, scopes=list(VERTEX_SCOPES))


def build_client(ai_settings) -> LlmClient:
    """The SDK client for the saved settings. Raises LlmError when they cannot be used."""
    if not ai_settings.is_configured:
        raise LlmError(_(NOT_CONFIGURED))
    base_url = ai_settings.base_url or None
    common = {"base_url": base_url, "http_client": _guarded_http_client(), "max_retries": 2}
    if ai_settings.provider == Provider.ANTHROPIC:
        if not _tied_to_base_url(ai_settings.api_key_base_url, ai_settings.base_url):
            raise LlmError(_(KEY_FOR_OTHER_BASE_URL))
        client = anthropic.Anthropic(api_key=_secret(ai_settings.api_key), **common)
        return LlmClient(client, ai_settings.model or MODEL_DEFAULT, Provider.ANTHROPIC, server_fallbacks=True)
    if ai_settings.provider == Provider.BEDROCK:
        # Only the stored keys: the default credential chain would read instance or container metadata and STS
        if not ai_settings.has_static_aws_keys:
            raise LlmError(_(BEDROCK_KEYS_REQUIRED))
        if ai_settings.base_url:
            raise LlmError(_(BEDROCK_BASE_URL_REFUSED))
        if not AWS_REGION.match(ai_settings.aws_region or ""):
            raise LlmError(_(BAD_AWS_REGION))
        keys = {"aws_access_key": _secret(ai_settings.aws_access_key_id),
                "aws_secret_key": _secret(ai_settings.aws_secret_access_key),
                "aws_session_token": _secret(ai_settings.aws_session_token) or None}
        common["base_url"] = f"https://bedrock-mantle.{ai_settings.aws_region}.api.aws/anthropic"
        client = anthropic.AnthropicBedrockMantle(aws_region=ai_settings.aws_region, **keys, **common)
        return LlmClient(client, ai_settings.model or BEDROCK_MODEL_DEFAULT, Provider.BEDROCK, server_fallbacks=False)
    # Only the stored key file: Application Default Credentials would probe the metadata server
    if not ai_settings.vertex_service_account_json:
        raise LlmError(_(VERTEX_KEY_REQUIRED))
    region = ai_settings.vertex_region or "global"
    if not VERTEX_REGION.match(region):
        raise LlmError(_(BAD_VERTEX_REGION))
    try:
        credentials = vertex_credentials(_secret(ai_settings.vertex_service_account_json))
    except (ValueError, KeyError) as exc:
        raise LlmError(_("The saved Vertex service account key could not be read.")) from exc
    client = anthropic.AnthropicVertex(project_id=ai_settings.vertex_project_id, region=region,
                                       credentials=credentials, **common)
    return LlmClient(client, ai_settings.model or MODEL_DEFAULT, Provider.VERTEX, server_fallbacks=False)


# ---------------------------------------------------------------------------
# Requests and responses
# ---------------------------------------------------------------------------

def system_blocks(text: str) -> list[dict]:
    """A constant system prompt as a cached block. Per-run data goes into user messages, never here."""
    return [{"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}]


def request_params(llm: LlmClient, *, effort: str = "high", task_budget: int | None = None) -> dict:
    """
    The kwargs every Sensei call shares. Thinking is left at the model default (always on), tool_choice at auto.

    ``effort`` defaults to medium on the model, so it is always sent.
    """
    output_config = {"effort": effort}
    betas = []
    if task_budget:
        output_config["task_budget"] = {"type": "tokens", "total": int(task_budget)}
        betas.append(TASK_BUDGET_BETA)
    params = {"model": llm.model, "max_tokens": MAX_TOKENS, "output_config": output_config}
    if llm.server_fallbacks:
        params["fallbacks"] = "default"
        betas.append(FALLBACK_BETA)
    if betas:
        params["betas"] = betas
    return params


def record_usage(run, message) -> None:
    """Add a response's usage to the run (summed across the turns of a tool loop)."""
    if run is None:
        return
    usage = getattr(message, "usage", None)
    for field, attr in (("input_tokens", "input_tokens"), ("output_tokens", "output_tokens"),
                        ("cache_read_tokens", "cache_read_input_tokens"),
                        ("cache_creation_tokens", "cache_creation_input_tokens")):
        value = getattr(usage, attr, None) if usage is not None else None
        if value is not None:
            setattr(run, field, (getattr(run, field) or 0) + int(value))
    run.stop_reason = str(getattr(message, "stop_reason", "") or "")[:64]
    if getattr(message, "model", None):
        run.model = str(message.model)[:255]


def check_response(message, run=None) -> None:
    """Copy usage onto the run; raise Refused or Truncated for those stop reasons."""
    record_usage(run, message)
    if message.stop_reason == "refusal":
        category = getattr(getattr(message, "stop_details", None), "category", None)
        if run is not None:
            run.refusal_category = str(category or "unspecified")[:64]
        raise Refused(category)
    if message.stop_reason == "max_tokens":
        raise Truncated


def _caused_by(exc, kind) -> bool:
    seen = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, kind):
            return True
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return False


def error_message(exc) -> str:
    """A fixed message for an SDK or transport error. The raw exception and its headers are never echoed."""
    if isinstance(exc, LlmError):
        return exc.message
    if isinstance(exc, anthropic.AuthenticationError):
        return _("The provider rejected the API key.")
    if isinstance(exc, anthropic.PermissionDeniedError):
        return _("The provider refused access with these credentials.")
    if isinstance(exc, anthropic.NotFoundError):
        return _("The model was not found or this key cannot use it.")
    if isinstance(exc, anthropic.RateLimitError):
        return _("The provider is rate limiting requests. Try again later.")
    if isinstance(exc, anthropic.APIStatusError):
        return _("The provider returned an error (HTTP %(status)s).") % {"status": exc.status_code}
    if _caused_by(exc, SSRFError):
        return _("The API Base URL is not allowed: it must use https and resolve to a public address.")
    if isinstance(exc, anthropic.APIConnectionError):
        return _("Could not reach the provider.")
    if isinstance(exc, anthropic.CredentialsError):
        return _("The provider credentials could not be loaded.")
    return _("The call to the AI provider failed.")
