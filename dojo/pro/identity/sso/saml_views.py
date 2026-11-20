"""
The SAML sign-in views: begin (``login/saml/``), the Assertion Consumer Service (``saml2/acs/``) and the SP metadata
(``saml2/metadata/``). The ACS and the metadata are the only login-exempt SAML routes (one ``Pro:`` line each in
LOGIN_EXEMPT_URLS); begin is exempt as every ``login...`` path is.

- begin is POST-only with CSRF, like the other SSO providers' begin, and rate-limited the same way. It sends an
  AuthnRequest (HTTP-Redirect when the IdP offers it, else HTTP-POST) and keeps the request's ID and the ``next``
  path, checked to stay on this site, in a separate short-lived session store whose cookie (``SAML_COOKIE``) is
  ``SameSite=None; Secure`` over https: the IdP's POST to the ACS is cross-site, so the Lax session cookie is not sent
  with it. Over plain http the cookie is Lax, which works only for an IdP on the same site.
- The ACS accepts POST only (405 otherwise, also before SAML is enabled, as in Pro). The browser's pending requests
  are read from that store and the store is deleted before the response is parsed, so a request is answered at most
  once. The redirect after sign-in goes to the ``next`` saved at begin, never to the posted RelayState.
- A sign-in runs in one transaction; any refusal or error rolls back every account change, is recorded in the ledger
  and Diagnostics, and ends on the login page with the generic message (sso/views.py ``_failed``). Sign-in itself is
  ``django.contrib.auth.login``: service users are refused, MFA is challenged or set up, and Login Settings' Session
  Age applies, as for every other sign-in.
- The metadata is served once the entity ID is saved, enabled or not, so the IdP can be set up first.

No view fetches the IdP metadata: it is read from ``SamlIdpMetadata``.
"""
import base64
import logging
from importlib import import_module

from django.conf import settings
from django.contrib.auth import login
from django.db import transaction
from django.http import Http404, HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from django_ratelimit import ALL
from django_ratelimit.core import is_ratelimited

from dojo.pro.identity import ledger, providers
from dojo.pro.identity.constants import SSO_RATE_PER_IP
from dojo.pro.identity.sso import saml
from dojo.pro.identity.sso import views as sso_views

logger = logging.getLogger(__name__)

SAML_COOKIE = "pro_saml_session"
SAML_SESSION_SECONDS = 600
METADATA_RATE_GROUP = "pro.identity.saml.metadata"


def _state_or_404():
    """The SAML provider's state when it is enabled (configured, installed and Enable SAML on); else 404."""
    state = providers.get_provider(saml.SAML)
    if state is None or not state.enabled:
        raise Http404
    return state


def _store(session_key=None):
    return import_module(settings.SESSION_ENGINE).SessionStore(session_key=session_key)


def _pending_cache(store):
    from djangosaml2.cache import OutstandingQueriesCache  # noqa: PLC0415 -- optional dependency, loaded on use

    return OutstandingQueriesCache(store)


def _set_saml_cookie(request, response, session_key):
    secure = request.is_secure()
    response.set_cookie(SAML_COOKIE, session_key, max_age=SAML_SESSION_SECONDS, path=settings.SESSION_COOKIE_PATH,
                        secure=secure, httponly=True, samesite="None" if secure else "Lax")


def _authn_request(request, next_path):
    """``(request id, HttpResponse)``: the AuthnRequest, sent with the IdP's HTTP-Redirect or HTTP-POST binding."""
    from djangosaml2.overrides import Saml2Client  # noqa: PLC0415 -- optional dependency, loaded on use
    from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT  # noqa: PLC0415 -- optional dependency

    idp = saml.values()["idp"]
    bindings = {endpoint["binding"] for endpoint in idp.get("sso", [])}
    client = Saml2Client(saml.build_config(request))
    if BINDING_HTTP_REDIRECT in bindings:
        request_id, info = client.prepare_for_authenticate(entityid=idp["entity_id"], relay_state=next_path,
                                                           binding=BINDING_HTTP_REDIRECT)
        return request_id, HttpResponseRedirect(dict(info["headers"])["Location"])
    location = client.sso_location(idp["entity_id"], BINDING_HTTP_POST)
    request_id, request_xml = client.create_authn_request(location, binding=BINDING_HTTP_POST)
    page = render(request, "pro/identity/saml_post.html", {
        "target": location, "saml_request": base64.b64encode(str(request_xml).encode()).decode(),
        "relay_state": next_path})
    return request_id, page


@never_cache
@require_POST
def begin(request):
    state = _state_or_404()
    if (throttled := sso_views._throttled(request, state)) is not None:
        return throttled
    target = sso_views.safe_next(request, request.POST.get(sso_views.NEXT, ""))
    if request.user.is_authenticated:
        return HttpResponseRedirect(target or settings.LOGIN_REDIRECT_URL)
    try:
        request_id, response = _authn_request(request, target)
        store = _store()
        _pending_cache(store).set(request_id, target)
        store.set_expiry(SAML_SESSION_SECONDS)
        store.save()
    except Exception as error:  # an unusable configuration ends like a refused sign-in, never as a 500
        sso_views._unexpected(state, error)
        return sso_views._failed(request, state, saml.SamlRefused(code="begin_failed", stage="begin"), None)
    _set_saml_cookie(request, response, store.session_key)
    return response


def _pending_requests(request):
    """The browser's pending AuthnRequests ``{request id: next}``; its store is deleted at once (single use)."""
    session_key = request.COOKIES.get(SAML_COOKIE)
    if not session_key:
        return {}
    store = _store(session_key)
    pending = dict(_pending_cache(store).outstanding_queries())
    store.delete()
    return pending


def _sign_in(request, facts):
    """Map, link and sign in, in the caller's transaction. ``facts`` come from a validated, consumed assertion."""
    saved = saml.values()
    fields = saml.mapped_fields(facts["attributes"], saml.attribute_mapping(), saml.required_attributes(saved))
    user, is_new = saml.resolve_user(issuer=facts["issuer"], name_id=facts["name_id"], fields=fields,
                                     create_unknown_user=bool(saved.get("create_unknown_user")),
                                     use_mapped_username=bool(saved.get("use_mapped_username")))
    saml.sync_groups(user, facts["attributes"])
    login(request, user, backend=saml.BACKEND_PATH)
    ledger.record_login_attempt(request, saml.SAML, "success", user=user, details={
        "issuer": facts["issuer"], "name_id": facts["name_id"], "name_id_format": facts["name_id_format"],
        "is_new": is_new, "attributes": facts["attributes"]})


@never_cache
@csrf_exempt  # the IdP's POST carries no CSRF token: the signed assertion answering this browser's request is the check
@require_POST
def acs(request):
    state = providers.get_provider(saml.SAML)
    if state is None or not state.enabled:
        # Reachable before SAML is enabled (Pro), but it signs no one in
        return sso_views._failed(request, state, saml.SamlRefused(code="not_enabled"), None)
    if (throttled := sso_views._throttled(request, state, per_provider=True)) is not None:
        return throttled
    signed_in_before = request.user.pk if request.user.is_authenticated else None
    try:
        encoded = saml.check_payload(request.POST.get("SAMLResponse", ""))
        pending = _pending_requests(request)
        # Validated and recorded in the replay cache (committed) before any account change
        facts = saml.check_response(request, saml.parse_response(request, encoded, pending))
        with transaction.atomic():
            _sign_in(request, facts)
    except saml.SamlRefused as error:
        response = sso_views._failed(request, state, error, signed_in_before)
    except Exception as error:  # rolled back like a refusal, never a 500
        sso_views._unexpected(state, error)
        response = sso_views._failed(request, state, error, signed_in_before)
    else:
        target = sso_views.safe_next(request, facts["came_from"]) or settings.LOGIN_REDIRECT_URL
        response = HttpResponseRedirect(target)
    if SAML_COOKIE in request.COOKIES:
        response.delete_cookie(SAML_COOKIE, path=settings.SESSION_COOKIE_PATH)
    return response


@never_cache
@require_GET
def metadata(request):
    """This SP's metadata (entity ID, ACS, and the SP certificate once a key pair exists). Public, rate-limited."""
    if not saml.available() or not saml.values().get("entity_id"):
        raise Http404
    if is_ratelimited(request=request, group=METADATA_RATE_GROUP, key="ip", rate=SSO_RATE_PER_IP, method=ALL,
                      increment=True):
        return HttpResponse(status=429)
    from djangosaml2.views import MetadataView  # noqa: PLC0415 -- optional dependency, loaded on use

    # The certificate only: the private key is never written out to describe the SP
    with saml.key_files(with_private_key=False) as (_key_path, cert_path):
        def loader(current):
            return saml.build_config(current, cert_path=cert_path)
        try:
            return MetadataView.as_view(config_loader_path=loader)(request)
        except Exception as error:
            logger.warning("SAML SP metadata could not be built: %s", type(error).__name__)
            raise Http404 from error
