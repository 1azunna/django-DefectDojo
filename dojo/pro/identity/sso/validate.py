"""
Validate Config: checks a provider's settings as entered on its page, without saving anything.

Runs inline on the explicit POST, through the SSO egress policy (sso/http.py), 10 s per request and under 30 s in
all: a request that would start after 25 s is skipped with a warning. Results never include a response body, a
token or the secret. Returns ``{redirect_uri, checks: [{check, status: "ok"|"warning"|"error", message}]}``.
"""
import json
import time
from urllib.parse import urlsplit

import requests
from django.utils.translation import gettext as _

from dojo.pro.connectors.egress import EgressConfigError
from dojo.pro.identity import providers
from dojo.pro.identity.sso import http
from dojo.utils_ssrf import SSRFError

BUDGET = 25  # seconds: no request starts after this
OK, WARNING, ERROR = "ok", "warning", "error"


class Run:
    def __init__(self):
        self.checks = []
        self.started = time.monotonic()

    def add(self, check, status, message):
        self.checks.append({"check": str(check), "status": status, "message": str(message)})

    def fetch(self, check, url):
        """GET ``url``; returns the response, or None after recording why it could not be fetched."""
        if time.monotonic() - self.started > BUDGET:
            self.add(check, WARNING, _("Skipped: the checks took too long."))
            return None
        host = urlsplit(url).hostname or url
        try:
            return http.send("GET", url, headers={"Accept": "application/json"})
        except (SSRFError, EgressConfigError) as error:
            self.add(check, ERROR, str(error))
        except http.RedirectRefusedError as error:
            self.add(check, ERROR, str(error))
        except requests.Timeout:
            self.add(check, ERROR, _("%(host)s did not answer within %(seconds)s seconds.")
                     % {"host": host, "seconds": http.TIMEOUT})
        except requests.RequestException as error:
            self.add(check, ERROR, _("Could not reach %(host)s (%(error)s).") % {"host": host,
                                                                               "error": type(error).__name__})
        return None

    def json_document(self, check, url):
        response = self.fetch(check, url)
        if response is None:
            return None
        if response.status_code != 200:
            self.add(check, ERROR, _("%(url)s answered HTTP %(status)s.") % {"url": url, "status": response.status_code})
            return None
        try:
            document = response.json()
        except (ValueError, json.JSONDecodeError):
            document = None
        if not isinstance(document, dict):
            self.add(check, ERROR, _("%(url)s did not return a JSON object.") % {"url": url})
            return None
        self.add(check, OK, _("Fetched %(url)s.") % {"url": url})
        return document

    def reachable(self, check, url):
        response = self.fetch(check, url)
        if response is None:
            return
        if response.status_code >= 500:
            self.add(check, WARNING, _("%(url)s answered HTTP %(status)s.") % {"url": url,
                                                                             "status": response.status_code})
        else:
            self.add(check, OK, _("%(url)s is reachable (HTTP %(status)s).") % {"url": url,
                                                                              "status": response.status_code})


def _discovery(run, base):
    return run.json_document(_("Discovery document"), f"{base.rstrip('/')}/.well-known/openid-configuration")


def _check_oidc(run, values, claim_mapping):
    endpoint = values.get("oidc_endpoint", "")
    document = _discovery(run, endpoint)
    if document is None:
        return
    issuer = document.get("issuer")
    if isinstance(issuer, str) and issuer.rstrip("/") == endpoint.rstrip("/"):
        run.add(_("Issuer"), OK, _("The issuer matches the endpoint."))
    else:
        run.add(_("Issuer"), ERROR, _("The issuer %(issuer)s does not match the endpoint %(endpoint)s: ID tokens would "
                                      "be refused.") % {"issuer": issuer, "endpoint": endpoint})
    jwks_uri = document.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri:
        run.add(_("Signing keys"), ERROR, _("The discovery document has no jwks_uri."))
    else:
        jwks = run.json_document(_("Signing keys"), jwks_uri)
        keys = [key for key in (jwks or {}).get("keys", []) if isinstance(key, dict)
                and key.get("kty") == "RSA" and key.get("use", "sig") == "sig"] if jwks else []
        if jwks is not None:
            if keys:
                run.add(_("Signing keys"), OK, _("%(n)s RSA signing key(s) published.") % {"n": len(keys)})
            else:
                run.add(_("Signing keys"), ERROR, _("No RSA signing key is published; RS256 ID tokens cannot be "
                                                    "verified."))
    supported = document.get("claims_supported")
    if isinstance(supported, list) and claim_mapping:
        missing = sorted({m["claim"] for m in claim_mapping} - set(supported))
        if missing:
            run.add(_("Claim mapping"), WARNING, _("Not listed in claims_supported (a hint only): %(claims)s.")
                    % {"claims": ", ".join(missing)})
        else:
            run.add(_("Claim mapping"), OK, _("Every mapped claim is listed in claims_supported."))


def _check_provider(run, spec, values, claim_mapping):
    if spec.key == providers.OIDC:
        _check_oidc(run, values, claim_mapping)
    elif spec.key == "google":
        _discovery(run, "https://accounts.google.com")
        if values.get("whitelisted_domains") or values.get("whitelisted_emails"):
            run.add(_("Whitelist"), OK, _("At least one whitelisted domain or address is set."))
        else:
            run.add(_("Whitelist"), ERROR, _("Enter at least one whitelisted domain or email address."))
    elif spec.key == "azuread":
        _discovery(run, f"https://login.microsoftonline.com/{values.get('tenant_id', '')}")
    elif spec.key == "auth0":
        _discovery(run, f"https://{values.get('domain', '')}")
    elif spec.key == "keycloak":
        run.reachable(_("Authorization URL"), values.get("authorization_url", ""))
        run.reachable(_("Access Token URL"), values.get("access_token_url", ""))
        if values.get("public_key"):
            run.add(_("Public key"), OK, _("A public key is set."))
        else:
            run.add(_("Public key"), ERROR, _("Enter the realm's public key."))
    else:  # okta, gitlab, github_enterprise
        for field_spec in spec.form_fields:
            if field_spec.kind == "url" and values.get(field_spec.name):
                run.reachable(field_spec.label, values[field_spec.name])


def run_checks(spec, values, *, secret_available, redirect_uri, claim_mapping=()):
    """Validate ``values`` (the page's fields as entered) for ``spec``. Saves nothing."""
    run = Run()
    missing = [str(spec.key_label if name == "key" else spec.field(name).label)
               for name in spec.required_fields if not values.get(name)]
    if missing:
        run.add(_("Required fields"), ERROR, _("Missing: %(fields)s.") % {"fields": ", ".join(missing)})
    else:
        run.add(_("Required fields"), OK, _("Every required field is filled in."))
    if secret_available:
        run.add(spec.secret_label, OK, _("A client secret is entered or saved."))
    else:
        run.add(spec.secret_label, ERROR, _("Enter the client secret."))
    run.add(_("Redirect URI"), OK, _("Register this redirect URI with the provider: %(uri)s") % {"uri": redirect_uri})
    if not missing:
        _check_provider(run, spec, values, list(claim_mapping))
    return {"redirect_uri": redirect_uri, "checks": run.checks}
