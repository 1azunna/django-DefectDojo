"""
Every request to an identity provider: discovery, JWKS, token, userinfo and Validate Config.

Requests go through the connector egress policy's pinned session (``dojo.pro.connectors.egress``): every address of
the host is checked and the connection is made to the checked one. A non-public address is allowed only for a host
listed in ``PRO_SSO_ALLOWED_HOSTS`` (DD_PRO_SSO_ALLOWED_HOSTS: exact names and ``*.suffix`` wildcards, the same
rules as the connectors' host allowlist; empty means public identity providers only). Loopback, link-local and cloud
metadata addresses are refused whatever the list holds. Redirects are followed only for GET, only to the same
scheme, host and port, and at most three times.
"""
from urllib.parse import urljoin, urlsplit

from django.conf import settings

from dojo.pro.connectors import egress

ALLOWED_HOSTS_SETTING = "PRO_SSO_ALLOWED_HOSTS"
TIMEOUT = 10  # seconds, per request
MAX_REDIRECTS = 3


class RedirectRefusedError(ValueError):

    """An identity provider answered with a redirect that is not followed."""


def policy():
    """The SSO egress policy; raises egress.EgressConfigError for a malformed DD_PRO_SSO_ALLOWED_HOSTS entry."""
    hosts = getattr(settings, ALLOWED_HOSTS_SETTING, None) or ()
    try:
        return egress.EgressPolicy.from_lists(hosts=hosts)
    except egress.EgressConfigError as error:
        msg = str(error).replace(egress.HOSTS_SETTING, ALLOWED_HOSTS_SETTING)
        raise egress.EgressConfigError(msg) from error


def check_url(url):
    """Pre-flight check of a URL a form saves: raises dojo.utils_ssrf.SSRFError or egress.EgressConfigError."""
    egress.check_url(url, policy())


def _origin(url):
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)


def send(method, url, *, timeout=TIMEOUT, **kwargs):
    """One request (and its same-origin GET redirects) through the pinned session. Returns the requests.Response."""
    session = egress.session(policy())
    try:
        for _hop in range(MAX_REDIRECTS + 1):
            response = session.request(method, url, timeout=timeout, allow_redirects=False, **kwargs)
            if not response.is_redirect:
                return response
            target = urljoin(url, response.headers.get("Location", ""))
            if method != "GET" or _origin(target) != _origin(url):
                msg = f"The identity provider redirected to {_origin(target)[1] or 'another address'}; not followed."
                raise RedirectRefusedError(msg)
            url = target
        msg = "The identity provider redirected too many times."
        raise RedirectRefusedError(msg)
    finally:
        session.close()
