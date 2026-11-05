"""
The platform's own credentials for Bedrock and Vertex ("Use the platform's credentials"), and the only HTTP their
lookups may make.

Credential lookups talk to cloud metadata services, which every other outbound path refuses (the AI provider call,
an API Base URL and the connector egress policy never reach a link-local or metadata address). The exception lives
here only: ``send`` is the one transport the botocore credential providers (``_BotocoreHttp``) and google-auth
(``google_request``) are given, and it accepts a request only when it matches an entry of ``AWS_ENDPOINTS`` or
``GOOGLE_ENDPOINTS`` by scheme, exact host, port, method, path and, where listed, a required header:

- a URL with a fragment, or with a query an entry does not list exactly (names and values), is refused: only the two
  metadata-server requests google-auth makes carry one (``recursive=true`` and ``scopes=<the Vertex scope>``);
- a link-local endpoint is reached at its fixed address (``metadata.google.internal`` at 169.254.169.254 without a
  DNS lookup), over a session pinned to that one address;
- a public endpoint (STS, Google's token, STS and IAM credentials endpoints) goes through the connector egress
  session with no allowlist: public addresses only, resolved once and pinned to the checked address;
- proxy variables are ignored and redirects are never followed.

Which sources are tried is fixed here as well: for AWS the environment variables, a web identity token (EKS IRSA),
the container endpoint (ECS task role, EKS Pod Identity) and IMDSv2, in that order; profiles, SSO and
``credential_process`` are not used. For Google a ``GOOGLE_APPLICATION_CREDENTIALS`` file, then gcloud's
application default credentials file, then the metadata server (GKE Workload Identity, GCE). A credentials file is
checked before it is used: every URL it names must be one of the Google endpoints below, and executable, AWS and
certificate sources are refused.
"""
import functools
import ipaddress
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import requests

from dojo.pro.connectors import egress
from dojo.pro.sensei.constants import GOOGLE_TOKEN_URI
from dojo.utils_ssrf import SSRFError

METADATA_TIMEOUT = (2, 5)
PUBLIC_TIMEOUT = (10, 30)
GOOGLE_UNIVERSE = "googleapis.com"
GOOGLE_STS_URL = "https://sts.googleapis.com/v1/token"
# The only scope Sensei requests (llm.VERTEX_SCOPES); the metadata token request carries exactly this
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
# The service botocore signs Bedrock Mantle requests for (anthropic.lib.bedrock._mantle.DEFAULT_SERVICE_NAME)
BEDROCK_SIGNING_NAME = "bedrock-mantle"

AWS_ENV = "AWS environment variables"
AWS_WEB_IDENTITY = "EKS IRSA (web identity token and STS)"
AWS_ECS = "ECS task role"
AWS_POD_IDENTITY = "EKS Pod Identity"
AWS_IMDS = "EC2 instance role (IMDSv2)"
GOOGLE_FILE = "GOOGLE_APPLICATION_CREDENTIALS file"
GOOGLE_GCLOUD = "gcloud application default credentials"
GOOGLE_METADATA = "GCE metadata server (GKE Workload Identity or the instance service account)"

NO_AWS_CREDENTIALS = ("No platform AWS credentials were found: set the AWS environment variables, or run Sensei with "
                      "an IRSA or Pod Identity service account, an ECS task role or an EC2 instance role.")
AWS_CREDENTIALS_FAILED = "The platform AWS credentials could not be loaded."
NO_GOOGLE_CREDENTIALS = "The platform Google credentials could not be loaded."
GOOGLE_FILE_REFUSED = ("The Google credentials file is not supported: it may name only Google's token, STS and IAM "
                       "credentials endpoints and the metadata server, and executable, AWS and certificate sources "
                       "are not used.")


class CredentialEndpointError(SSRFError):

    """A credential lookup to a URL that is not a listed credential endpoint."""


class PlatformCredentialsError(Exception):

    """The platform credentials could not be used; the message is fixed and names no credential value."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class Endpoint:

    """
    One credential endpoint. ``path`` is matched in full. A link-local endpoint lists ``addresses`` (host -> the
    fixed address it is reached at); a public one gives ``public_host`` (matched in full) and passes the egress check.
    ``query`` is the exact set of query parameters the request must carry; empty means no query at all.
    ``json_body`` (field -> pattern each string value must match in full) makes the request carry exactly that JSON
    object, sent as ``content_type``; without it the body is not inspected.
    """

    source: str
    scheme: str
    port: int
    path: str
    methods: tuple[str, ...]
    addresses: tuple[tuple[str, str], ...] = ()
    public_host: str = ""
    header: str = ""
    header_value: str = ""
    query: tuple[tuple[str, str], ...] = ()
    content_type: str = ""
    json_body: tuple[tuple[str, str], ...] = ()


_NAME = r"[A-Za-z0-9_+=,@-][A-Za-z0-9_+=,.@-]*"
_IMDS = (("169.254.169.254", "169.254.169.254"), ("fd00:ec2::254", "fd00:ec2::254"))
_GCE = (("169.254.169.254", "169.254.169.254"), ("metadata.google.internal", "169.254.169.254"))
_AWS_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d{1,2}"
# google-auth's certificate chain: each PEM block stripped, joined by newlines, with a trailing newline
_PEM_CHAIN = r"(?:-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\n)+"
MAX_JSON_BODY = 64 * 1024

AWS_ENDPOINTS = (
    Endpoint("EC2 instance metadata (IMDSv2 token)", "http", 80, r"/latest/api/token", ("PUT",), addresses=_IMDS,
             header="x-aws-ec2-metadata-token-ttl-seconds"),
    Endpoint("EC2 instance metadata (role credentials)", "http", 80,
             rf"/latest/meta-data/iam/security-credentials/(?:{_NAME})?", ("GET",), addresses=_IMDS,
             header="x-aws-ec2-metadata-token"),
    Endpoint(AWS_ECS, "http", 80, r"/v2/credentials/[A-Za-z0-9_-][A-Za-z0-9._-]*", ("GET",),
             addresses=(("169.254.170.2", "169.254.170.2"),)),
    Endpoint(AWS_POD_IDENTITY, "http", 80, r"/v1/credentials", ("GET",),
             addresses=(("169.254.170.23", "169.254.170.23"), ("fd00:ec2::23", "fd00:ec2::23"))),
    Endpoint("AWS STS", "https", 443, r"/", ("POST",), public_host=rf"sts(?:\.{_AWS_REGION})?\.amazonaws\.com"),
)
GOOGLE_ENDPOINTS = (
    # google-auth's compute_engine refresh: the account info (``get_service_account_info``, recursive=True), then the
    # token (``get_service_account_token``, scopes joined by commas; Sensei asks for the one scope)
    Endpoint(GOOGLE_METADATA, "http", 80, rf"/computeMetadata/v1/instance/service-accounts/{_NAME}/", ("GET",),
             addresses=_GCE, header="metadata-flavor", header_value="Google", query=(("recursive", "true"),)),
    Endpoint(GOOGLE_METADATA, "http", 80, rf"/computeMetadata/v1/instance/service-accounts/{_NAME}/token", ("GET",),
             addresses=_GCE, header="metadata-flavor", header_value="Google",
             query=(("scopes", CLOUD_PLATFORM_SCOPE),)),
    # The bound-token form of the same request (_metadata._build_token_request_options): google-auth sends it when an
    # Agent Identity certificate is found (GOOGLE_API_CERTIFICATE_CONFIG or the GKE workload credential bundle, read
    # from local files) and token binding is not turned off; the body carries the certificate chain only
    Endpoint(GOOGLE_METADATA, "http", 80, rf"/computeMetadata/v1/instance/service-accounts/{_NAME}/token", ("POST",),
             addresses=_GCE, header="metadata-flavor", header_value="Google",
             query=(("scopes", CLOUD_PLATFORM_SCOPE),), content_type="application/json",
             json_body=(("certificate_chain", _PEM_CHAIN),)),
    Endpoint("Google OAuth token endpoint", "https", 443, r"/token", ("POST",), public_host=r"oauth2\.googleapis\.com"),
    Endpoint("Google STS", "https", 443, r"/v1/token", ("POST",), public_host=r"sts\.googleapis\.com"),
    Endpoint("Google IAM credentials", "https", 443, rf"/v1/projects/-/serviceAccounts/{_NAME}:generateAccessToken",
             ("POST",), public_host=r"iamcredentials\.googleapis\.com"),
)


def _host(parsed) -> str:
    return (parsed.hostname or "").lower().rstrip(".")


class _StrictJsonError(ValueError):

    """A JSON body with a duplicate key or a NaN / Infinity constant."""


def _unique_object(pairs):
    # json.loads keeps the last of duplicate keys, so a duplicate could hide the value the check did not see
    keys = [key for key, _value in pairs]
    if len(keys) != len(set(keys)):
        msg = "duplicate key"
        raise _StrictJsonError(msg)
    return dict(pairs)


def _refuse_constant(name):
    msg = f"{name} is not allowed"
    raise _StrictJsonError(msg)


def _strict_json(body):
    """Parse ``body`` as JSON, refusing duplicate keys at any level and NaN / Infinity. Raises ValueError."""
    return json.loads(body, object_pairs_hook=_unique_object, parse_constant=_refuse_constant)


def _body_matches(endpoint: Endpoint, names: dict, body) -> bool:
    """True when ``body`` is exactly the JSON object ``endpoint.json_body`` describes, sent as its content type."""
    if not endpoint.json_body:
        return True
    if names.get("content-type") != endpoint.content_type or body is None or len(body) > MAX_JSON_BODY:
        return False
    try:
        payload = _strict_json(body)
    except (TypeError, ValueError):
        return False
    fields = dict(endpoint.json_body)
    return (isinstance(payload, dict) and set(payload) == set(fields)
            and all(isinstance(payload[name], str) and re.fullmatch(pattern, payload[name])
                    for name, pattern in fields.items()))


def check(endpoints, method: str, url: str, headers=None, body=None) -> tuple[Endpoint, str | None]:
    """The endpoint ``url`` matches and the fixed address to reach it at (None: public). Raises CredentialEndpointError."""
    try:
        parsed = urlsplit(url)
        port = parsed.port or {"http": 80, "https": 443}.get(parsed.scheme)
    except ValueError as exc:
        msg = "Refused a credential lookup to a malformed URL."
        raise CredentialEndpointError(msg) from exc
    host = _host(parsed)
    names = {str(name).lower(): value for name, value in (headers or {}).items()}
    # "?" and "#" are tested on the raw URL, so an empty query or fragment counts too
    query = sorted(parse_qsl(parsed.query, keep_blank_values=True)) if "?" in url else None
    if not (parsed.username or parsed.password or "#" in url):
        for endpoint in endpoints:
            if (parsed.scheme, port) != (endpoint.scheme, endpoint.port) or str(method).upper() not in endpoint.methods \
                    or not re.fullmatch(endpoint.path, parsed.path) \
                    or query != (sorted(endpoint.query) if endpoint.query else None):
                continue
            if endpoint.addresses:
                address = dict(endpoint.addresses).get(host)
                if address is None:
                    continue
            elif re.fullmatch(endpoint.public_host, host):
                address = None
            else:
                continue
            value = names.get(endpoint.header) if endpoint.header else None
            if endpoint.header and (not value or (endpoint.header_value and value != endpoint.header_value)):
                continue
            if not _body_matches(endpoint, names, body):
                continue
            return endpoint, address
    msg = (f"Refused a credential lookup to {str(method).upper()} {parsed.scheme}://{host}:{port}{parsed.path}: it is "
           "not a listed credential endpoint.")
    raise CredentialEndpointError(msg)


@dataclass(frozen=True)
class _FixedAddress:

    """An egress policy that admits one address only (a link-local credential endpoint)."""

    address: str

    def refusal(self, host: str, ip: str) -> str | None:
        try:
            if ipaddress.ip_address(ip) == ipaddress.ip_address(self.address):
                return None
        except ValueError:
            pass
        return f"Blocked: a credential lookup for {self.address} resolved to {ip}."


def _netloc(address: str, port) -> str:
    host = f"[{address}]" if ":" in address else address
    return f"{host}:{port}" if port else host


def send(endpoints, method: str, url: str, *, headers=None, data=None) -> requests.Response:
    """One credential request to a listed endpoint, pinned, with proxies ignored and redirects never followed."""
    _endpoint, address = check(endpoints, method, url, headers, data)
    headers = dict(headers or {})
    if address is None:
        session, timeout = egress.session(egress.EgressPolicy()), PUBLIC_TIMEOUT
    else:
        parsed = urlsplit(url)
        if _host(parsed) != address:
            # A name is reached at its fixed address, never through DNS; the Host header keeps the name
            headers["Host"] = parsed.netloc
            url = urlunsplit(parsed._replace(netloc=_netloc(address, parsed.port)))
        session, timeout = egress.session(_FixedAddress(address)), METADATA_TIMEOUT
    session.trust_env = False
    with session:
        try:
            return session.request(method, url, headers=headers, data=data, timeout=timeout, allow_redirects=False)
        except SSRFError as exc:
            # The pinned connection refused the address the endpoint resolved to
            raise CredentialEndpointError(str(exc)) from exc


def _caused_by(exc, kind) -> bool:
    seen = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, kind):
            return True
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return False


# ---------------------------------------------------------------------------
# AWS (botocore)
# ---------------------------------------------------------------------------

class _Body:
    def __init__(self, content: bytes):
        self.content = content

    def stream(self, *args, **kwargs):
        yield self.content


class _BotocoreHttp:

    """botocore's HTTP session interface (``send(prepared) -> AWSResponse``) over ``send`` and ``AWS_ENDPOINTS``."""

    def send(self, request):
        from botocore.awsrequest import AWSResponse  # noqa: PLC0415 -- optional provider dependency
        from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError  # noqa: PLC0415

        headers = {name: value.decode() if isinstance(value, bytes) else value
                   for name, value in request.headers.items()}
        try:
            response = send(AWS_ENDPOINTS, request.method, request.url, headers=headers, data=request.body)
        except requests.Timeout as exc:
            raise ConnectTimeoutError(endpoint_url=request.url) from exc
        except requests.ConnectionError as exc:
            if _caused_by(exc, SSRFError):
                raise
            # Retryable for botocore: no metadata service here is "not this source", not a failure
            raise EndpointConnectionError(endpoint_url=request.url) from exc
        return AWSResponse(request.url, response.status_code, response.headers, _Body(response.content))


def _sts_client_creator(region: str, http: _BotocoreHttp):
    def create(service_name, config=None, **kwargs):
        import botocore.session  # noqa: PLC0415 -- optional provider dependency
        from botocore import UNSIGNED  # noqa: PLC0415

        # Unsigned (AssumeRoleWithWebIdentity), so creating the client never resolves the default chain
        if service_name != "sts" or config is None or config.signature_version is not UNSIGNED:
            msg = "Only an unsigned STS client may be created for platform credentials."
            raise CredentialEndpointError(msg)
        client = botocore.session.Session().create_client("sts", region_name=region, config=config, **kwargs)
        endpoint = getattr(client, "_endpoint", None)
        if endpoint is None or not hasattr(endpoint, "http_session"):
            msg = "The STS client transport cannot be guarded; refusing to connect."
            raise CredentialEndpointError(msg)
        endpoint.http_session = http
        return client

    return create


def _imds_fetcher(http: _BotocoreHttp):
    from botocore.utils import InstanceMetadataFetcher  # noqa: PLC0415 -- optional provider dependency

    config = {"ec2_metadata_v1_disabled": True}
    for name, env in (("ec2_metadata_service_endpoint", "AWS_EC2_METADATA_SERVICE_ENDPOINT"),
                      ("ec2_metadata_service_endpoint_mode", "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE")):
        if os.environ.get(env):
            config[name] = os.environ[env].lower() if name.endswith("_mode") else os.environ[env]
    fetcher = InstanceMetadataFetcher(timeout=METADATA_TIMEOUT[0], num_attempts=1, config=config)
    if not hasattr(fetcher, "_session"):
        msg = "The instance metadata transport cannot be guarded; refusing to connect."
        raise CredentialEndpointError(msg)
    fetcher._session = http
    return fetcher


def _container_source() -> str:
    full_uri = os.environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI", "")
    if "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" not in os.environ and full_uri:
        host = _host(urlsplit(full_uri))
        if host in {"169.254.170.23", "fd00:ec2::23"}:
            return AWS_POD_IDENTITY
    return AWS_ECS


def aws_platform_credentials(region: str):
    """(botocore credentials, source label) from the first platform source that has credentials."""
    from botocore import credentials as aws  # noqa: PLC0415 -- optional provider dependency
    from botocore.exceptions import BotoCoreError, MetadataRetrievalError  # noqa: PLC0415
    from botocore.utils import ContainerMetadataFetcher  # noqa: PLC0415

    http = _BotocoreHttp()
    sources = (
        (aws.EnvProvider, AWS_ENV),
        (lambda: aws.AssumeRoleWithWebIdentityProvider(
            load_config=dict, client_creator=_sts_client_creator(region, http), profile_name="default"),
         AWS_WEB_IDENTITY),
        (lambda: aws.ContainerProvider(fetcher=ContainerMetadataFetcher(session=http, sleep=lambda _seconds: None)),
         _container_source()),
        (lambda: aws.InstanceMetadataProvider(iam_role_fetcher=_imds_fetcher(http)), AWS_IMDS),
    )
    for provider, source in sources:
        try:
            found = provider().load()
            # A web identity is deferred: resolve it now, so a refusal or failure shows here
            frozen = found.get_frozen_credentials() if found else None
        except CredentialEndpointError:
            raise
        except MetadataRetrievalError as exc:
            if source == AWS_IMDS and not _caused_by(exc, SSRFError):
                break  # no instance metadata service: no platform credentials
            raise PlatformCredentialsError(AWS_CREDENTIALS_FAILED) from exc
        except (BotoCoreError, ValueError, OSError, KeyError) as exc:
            if _caused_by(exc, CredentialEndpointError):
                raise CredentialEndpointError(str(exc)) from exc
            raise PlatformCredentialsError(AWS_CREDENTIALS_FAILED) from exc
        if frozen and frozen.access_key and frozen.secret_key:
            return found, source
    raise PlatformCredentialsError(NO_AWS_CREDENTIALS)


# ---------------------------------------------------------------------------
# Google (google-auth)
# ---------------------------------------------------------------------------

def google_request():
    """google-auth's transport limited to ``GOOGLE_ENDPOINTS`` (no mTLS adapter, no redirects, pinned)."""
    from google.auth import exceptions as google_exceptions  # noqa: PLC0415 -- optional provider dependency
    from google.auth.transport import requests as google_requests  # noqa: PLC0415

    class _GoogleRequest(google_requests.Request):
        def __call__(self, url, method="GET", body=None, headers=None, timeout=None, **kwargs):
            try:
                response = send(GOOGLE_ENDPOINTS, method, url, headers=headers, data=body)
            except (requests.RequestException, SSRFError) as exc:
                raise google_exceptions.TransportError(exc) from exc
            return google_requests._Response(response)

    return _GoogleRequest(session=requests.Session())


@functools.cache
def _guarded_class(base: type) -> type:
    class Guarded(base):
        def refresh(self, request):
            # The SDK passes google-auth's own transport; every refresh goes through the guarded one
            super().refresh(google_request())

    Guarded.__name__ = Guarded.__qualname__ = f"Guarded{base.__name__}"
    return Guarded


def guard(credentials):
    """Make ``credentials`` refresh through ``google_request`` only, whatever transport it is handed."""
    credentials.__class__ = _guarded_class(type(credentials))
    return credentials


def _refuse_file():
    raise PlatformCredentialsError(GOOGLE_FILE_REFUSED)


def _require_endpoint(method: str, url, headers=None) -> Endpoint:
    if not isinstance(url, str) or not isinstance(headers or {}, dict):
        _refuse_file()
    try:
        endpoint, _address = check(GOOGLE_ENDPOINTS, method, url, headers)
    except CredentialEndpointError as exc:
        raise PlatformCredentialsError(GOOGLE_FILE_REFUSED) from exc
    # Only the header the endpoint requires, with its value: a file adds no other header to the lookup
    for name, value in (headers or {}).items():
        if str(name).lower() != endpoint.header or (endpoint.header_value and value != endpoint.header_value):
            _refuse_file()
    return endpoint


def check_google_info(info, *, source=False) -> None:
    """Refuse a credentials file that names anything but the Google endpoints. ``source``: an impersonation source."""
    if not isinstance(info, dict) or info.get("universe_domain", GOOGLE_UNIVERSE) != GOOGLE_UNIVERSE:
        _refuse_file()
    kind = info.get("type")
    if kind in {"service_account", "authorized_user"}:
        if info.get("token_uri", GOOGLE_TOKEN_URI) != GOOGLE_TOKEN_URI:
            _refuse_file()
    elif kind == "external_account" and not source:
        if info.get("token_url") != GOOGLE_STS_URL or "aws" in str(info.get("subject_token_type", "")):
            _refuse_file()
        if info.get("service_account_impersonation_url") is not None:
            _require_endpoint("POST", info["service_account_impersonation_url"])
        credential_source = info.get("credential_source")
        if not isinstance(credential_source, dict) or {"executable", "environment_id", "certificate"} & set(
                credential_source):
            _refuse_file()
        if "url" in credential_source:
            _require_endpoint("GET", credential_source["url"], credential_source.get("headers"))
        elif "file" not in credential_source:
            _refuse_file()
    elif kind == "impersonated_service_account" and not source:
        _require_endpoint("POST", info.get("service_account_impersonation_url"))
        check_google_info(info.get("source_credentials"), source=True)
    else:
        _refuse_file()


def google_credentials_from_info(info: dict, scopes):
    """Credentials for a checked credentials file, built without google-auth's project-id lookup."""
    check_google_info(info)
    kind = info["type"]
    if kind == "service_account":
        from google.oauth2 import service_account  # noqa: PLC0415 -- optional provider dependency

        credentials = service_account.Credentials.from_service_account_info(
            {**info, "token_uri": GOOGLE_TOKEN_URI}, scopes=list(scopes))
    elif kind == "authorized_user":
        from google.oauth2 import credentials as user_credentials  # noqa: PLC0415

        credentials = user_credentials.Credentials.from_authorized_user_info(info, scopes=list(scopes))
    elif kind == "external_account":
        from google.auth import identity_pool  # noqa: PLC0415

        credentials = identity_pool.Credentials.from_info(info, scopes=list(scopes))
    else:
        from google.auth import impersonated_credentials  # noqa: PLC0415

        credentials = impersonated_credentials.Credentials.from_impersonated_service_account_info(
            info, scopes=list(scopes))
    return guard(credentials)


def _gcloud_adc_path() -> Path:
    """The application default credentials file gcloud writes (the Linux location google-auth reads)."""
    config = os.environ.get("CLOUDSDK_CONFIG") or Path("~/.config/gcloud").expanduser()
    return Path(config) / "application_default_credentials.json"


def _read_credentials_file(path) -> dict:
    try:
        with Path(path).open(encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise PlatformCredentialsError(NO_GOOGLE_CREDENTIALS) from exc


def google_platform_credentials(scopes):
    """(google-auth credentials, source label): the credentials file, gcloud's ADC file, else the metadata server."""
    from google.auth import compute_engine  # noqa: PLC0415 -- optional provider dependency
    from google.auth import exceptions as google_exceptions  # noqa: PLC0415

    path, source = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"), GOOGLE_FILE
    if not path:
        gcloud = _gcloud_adc_path()
        path, source = (gcloud, GOOGLE_GCLOUD) if gcloud.is_file() else (None, GOOGLE_METADATA)
    if path is None:
        # The universe domain is given, so the credentials never look it up over google-auth's own transport
        credentials = compute_engine.Credentials(scopes=list(scopes), universe_domain=GOOGLE_UNIVERSE)
        return guard(credentials), source
    try:
        return google_credentials_from_info(_read_credentials_file(path), scopes), source
    except (ValueError, KeyError, google_exceptions.GoogleAuthError) as exc:
        raise PlatformCredentialsError(NO_GOOGLE_CREDENTIALS) from exc
