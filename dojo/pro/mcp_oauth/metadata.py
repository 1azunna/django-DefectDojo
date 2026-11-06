"""
The canonical URLs of the MCP authorization server and protected resource, and their discovery documents.

Every URL is built from settings.SITE_URL and settings.URL_PREFIX, never from the request's Host header, so a
forged Host cannot change the issuer, the audience a token is bound to, or where a client is sent. With
SITE_URL https://dojo.example and URL_PREFIX "dd/":

* issuer (and the base of every endpoint): https://dojo.example/dd
* MCP resource (the audience of every token): https://dojo.example/dd/mcp
* protected-resource metadata (RFC 9728): https://dojo.example/.well-known/oauth-protected-resource/dd/mcp, also
  served at /.well-known/oauth-protected-resource and https://dojo.example/dd/.well-known/oauth-protected-resource
* authorization-server metadata (RFC 8414): https://dojo.example/.well-known/oauth-authorization-server/dd, also
  served at https://dojo.example/dd/.well-known/oauth-authorization-server (and at the root form without a prefix)
"""
from urllib.parse import urlsplit

from django.conf import settings

from dojo.pro.mcp_oauth.constants import MCP_SCOPE


def url_prefix() -> str:
    """URL_PREFIX without its slashes ("" when there is none)."""
    return (getattr(settings, "URL_PREFIX", "") or "").strip("/")


def site_origin() -> str:
    parts = urlsplit((getattr(settings, "SITE_URL", "") or "").strip())
    return f"{parts.scheme}://{parts.netloc}"


def base_url() -> str:
    """The issuer: the origin plus URL_PREFIX, without a trailing slash."""
    prefix = url_prefix()
    return f"{site_origin()}/{prefix}" if prefix else site_origin()


def endpoint(path: str) -> str:
    return f"{base_url()}/{path}"


def resource_url() -> str:
    """The canonical MCP server URI (RFC 8707 resource indicator, RFC 9728 resource)."""
    return endpoint("mcp")


def resource_metadata_url() -> str:
    """The protected-resource metadata URL announced in the 401 challenge."""
    return endpoint(".well-known/oauth-protected-resource")


def www_authenticate(error: str | None = None) -> str:
    """The RFC 6750 / RFC 9728 Bearer challenge of the MCP endpoint."""
    value = f'Bearer resource_metadata="{resource_metadata_url()}", scope="{MCP_SCOPE}"'
    if error:
        value += f', error="{error}"'
    return value


def protected_resource_metadata() -> dict:
    return {
        "resource": resource_url(),
        "authorization_servers": [base_url()],
        "scopes_supported": [MCP_SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "DefectDojo MCP",
    }


def authorization_server_metadata() -> dict:
    return {
        "issuer": base_url(),
        "authorization_endpoint": endpoint("oauth/authorize"),
        "token_endpoint": endpoint("oauth/token"),
        "registration_endpoint": endpoint("oauth/register"),
        "revocation_endpoint": endpoint("oauth/revoke"),
        "scopes_supported": [MCP_SCOPE],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
    }


def resource_metadata_suffixes() -> set[str]:
    """The path parts after /.well-known/oauth-protected-resource this server answers."""
    prefix = url_prefix()
    return {"", f"{prefix}/mcp" if prefix else "mcp"}


def server_metadata_suffixes() -> set[str]:
    """The path parts after /.well-known/oauth-authorization-server this server answers (RFC 8414 issuer path)."""
    return {"", url_prefix()}
