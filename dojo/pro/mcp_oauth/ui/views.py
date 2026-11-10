"""
The MCP OAuth 2.1 authorization server's HTTP endpoints and the client / consent management pages.

The protocol endpoints wrap django-oauth-toolkit's views. Each one answers 404 while the MCP service is off. The
authorization endpoint is an ordinary page: it is not under api/ and not exempt from LoginRequiredMiddleware, so the
user signs in through /login (Login Settings, MFA and later SSO apply) before any consent is shown, and a code is only
issued by a POST of the consent form (CSRF-protected). The token, revocation and registration endpoints and the two
discovery documents authenticate the client, not a user, and are the anchored LOGIN_EXEMPT_URLS lines.
"""
import json
import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.decorators import method_decorator
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from django_ratelimit.core import is_ratelimited
from django_ratelimit.decorators import ALL
from oauth2_provider.exceptions import OAuthToolkitError
from oauth2_provider.models import Application
from oauth2_provider.views import AuthorizationView, RevokeTokenView, TokenView
from oauthlib.oauth2.rfc6749 import errors

from dojo.pro.connectors.mcp import mcp_enabled
from dojo.pro.identity import ledger
from dojo.pro.mcp_oauth import metadata, services
from dojo.pro.mcp_oauth.constants import (
    DCR_MAX_BODY,
    DCR_MAX_NAME_LENGTH,
    DCR_RATE_GLOBAL,
    DCR_RATE_GROUP,
    DCR_RATE_PER_ADDRESS,
    MCP_SCOPE,
    SESSION_BREAK_GLASS,
    RevokeReason,
)
from dojo.pro.mcp_oauth.models import McpAuthorization, McpClient
from dojo.pro.mcp_oauth.ui.forms import McpClientForm
from dojo.utils import add_breadcrumb

logger = logging.getLogger(__name__)

INVALID_METADATA = "invalid_client_metadata"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}

# The consent page shows a fatal authorization error as one of these fixed messages, never the oauthlib description:
# descriptions can carry request text (django-oauth-toolkit's invalid_target names the resource it was sent).
CONSENT_ERROR_MESSAGES = (
    ((errors.MissingClientIdError, errors.InvalidClientIdError),
     gettext_lazy("The client is not registered with DefectDojo, or its registration has expired.")),
    ((errors.MissingRedirectURIError, errors.InvalidRedirectURIError, errors.MismatchingRedirectURIError),
     gettext_lazy("The redirect URI is missing, not valid, or not one this client registered.")),
)
CONSENT_ERROR_DEFAULT = gettext_lazy("A parameter is missing, repeated or not valid.")


def consent_error_message(oauthlib_error):
    for classes, message in CONSENT_ERROR_MESSAGES:
        if isinstance(oauthlib_error, classes):
            return message
    return CONSENT_ERROR_DEFAULT


def require_mcp():
    if not mcp_enabled():
        raise Http404


def oauth_error(error, description, status=400):
    return JsonResponse({"error": error, "error_description": description}, status=status, headers=NO_STORE)


def mcp_request_error(code_challenge_method, resources, state, redirect_uri):
    """PKCE S256 and the RFC 8707 resource, checked on top of django-oauth-toolkit's validation."""
    if code_challenge_method != "S256":
        error = errors.InvalidRequestError(description='PKCE with code_challenge_method "S256" is required.',
                                           state=state)
    elif resources != [metadata.resource_url()]:
        error = errors.CustomOAuth2Error(error="invalid_target",
                                         description=f"resource must be {metadata.resource_url()}", state=state)
    else:
        return None
    return OAuthToolkitError(error=error, redirect_uri=redirect_uri)


# --------------------------------------------------------------------------------------------------
# Discovery (RFC 9728, RFC 8414)
# --------------------------------------------------------------------------------------------------

def _discovery(document, prefix, suffix, suffixes):
    require_mcp()
    if prefix.strip("/") not in {"", metadata.url_prefix()} or (suffix or "").strip("/") not in suffixes:
        raise Http404
    response = JsonResponse(document)
    response["Access-Control-Allow-Origin"] = "*"
    return response


@require_GET
def protected_resource_metadata(request, prefix="", suffix=""):
    return _discovery(metadata.protected_resource_metadata(), prefix, suffix, metadata.resource_metadata_suffixes())


@require_GET
def authorization_server_metadata(request, prefix="", suffix=""):
    return _discovery(metadata.authorization_server_metadata(), prefix, suffix, metadata.server_metadata_suffixes())


# --------------------------------------------------------------------------------------------------
# Authorization endpoint (consent)
# --------------------------------------------------------------------------------------------------

class McpAuthorizationView(AuthorizationView):
    template_name = "pro/mcp_oauth/authorize.html"

    def dispatch(self, request, *args, **kwargs):
        require_mcp()
        return super().dispatch(request, *args, **kwargs)

    def render_to_response(self, context, **response_kwargs):
        # django-oauth-toolkit's error_response renders {"error": <oauthlib error>, "url": ...}: only a fixed message
        # reaches the template
        if "error" in context:
            context = {"error_message": consent_error_message(context["error"])}
        return super().render_to_response(context, **response_kwargs)

    def consent_refusal(self, request):
        if request.session.get(SESSION_BREAK_GLASS):
            return render(request, self.template_name, {"break_glass": True}, status=403)
        return None

    @staticmethod
    def record_consent(request, outcome, application=None, error=""):
        """
        A consent POST in the login attempt ledger (kind mcp_consent): the registered client's id and name only (a
        posted client_id nobody registered is not stored), never a code, token or the request's other parameters.
        """
        if application is None:
            application = Application.objects.select_related("pro_mcp_client").filter(
                client_id=str(request.POST.get("client_id", ""))[:255]).first()
        client = None
        if application is not None:
            mcp_client = getattr(application, "pro_mcp_client", None)
            client = (application.client_id, (mcp_client.name if mcp_client is not None else "") or application.name)
        ledger.record_sign_in(request, "mcp_consent", "mcp", outcome, user=request.user, error=error, client=client)

    def get(self, request, *args, **kwargs):
        # django-oauth-toolkit's get() can grant without a POST (skip_authorization, approval_prompt=auto); this one
        # only validates and shows the consent form.
        try:
            scopes, credentials = self.validate_authorization_request(request)
        except OAuthToolkitError as error:
            return self.error_response(error, application=None)
        application = Application.objects.select_related("pro_mcp_client").get(client_id=credentials["client_id"])
        resources = request.GET.getlist("resource")
        if error := mcp_request_error(credentials.get("code_challenge_method"), resources, credentials.get("state"),
                                      credentials["redirect_uri"]):
            return self.error_response(error, application)
        if refusal := self.consent_refusal(request):
            return refusal
        self.oauth2_data = {
            "client_id": credentials["client_id"], "redirect_uri": credentials["redirect_uri"],
            "response_type": credentials["response_type"], "state": credentials["state"],
            "code_challenge": credentials["code_challenge"],
            "code_challenge_method": credentials["code_challenge_method"],
            "scopes": scopes, "resource": " ".join(resources),
        }
        return self.render_to_response(self.get_context_data(**self.consent_context(application, credentials,
                                                                                    scopes)))

    @staticmethod
    def consent_context(application, credentials, scopes):
        redirect_uri = credentials["redirect_uri"]
        return {
            "application": application,
            "client": application.pro_mcp_client,
            "redirect_uri": redirect_uri,
            "redirect_host": services.redirect_host(redirect_uri),
            "loopback": services.is_loopback(redirect_uri),
            "scopes": scopes,
            "mcp_url": metadata.resource_url(),
        }

    def post(self, request, *args, **kwargs):
        if refusal := self.consent_refusal(request):
            self.record_consent(request, "failure", error="break_glass_session")
            return refusal
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        data = form.cleaned_data
        redirect_uri = data["redirect_uri"]
        # Under the client lock the purge cannot delete the client between this check and its code being issued
        with services.clients_locked():
            application = (Application.objects.select_related("pro_mcp_client")
                           .filter(client_id=data["client_id"]).first())
            # The form's hidden fields can be edited: never redirect an error to a URI the client did not register
            if (application is None or not services.client_is_usable(application)
                    or services.redirect_uri_problem(redirect_uri)
                    or not application.redirect_uri_allowed(redirect_uri)):
                self.record_consent(self.request, "failure", application, error="invalid_request")
                return render(self.request, self.template_name, {"invalid_request": True}, status=400)
            if error := mcp_request_error(data.get("code_challenge_method"), (data.get("resource") or "").split(),
                                          data.get("state"), redirect_uri):
                self.record_consent(self.request, "failure", application, error="invalid_request")
                return self.error_response(error, application)
            response = super().form_valid(form)
            if data.get("allow") and self.success_url:
                services.record_consent(self.request.user, application)
                logger.info("User %s authorized MCP OAuth client %s", self.request.user.pk, application.client_id)
                self.record_consent(self.request, "success", application)
            else:  # denied by the user, or django-oauth-toolkit refused the request
                self.record_consent(self.request, "failure", application,
                                    error="invalid_request" if data.get("allow") else "access_denied")
        return response


# --------------------------------------------------------------------------------------------------
# Token and revocation endpoints (client authentication only; CSRF-exempt like django-oauth-toolkit's)
# --------------------------------------------------------------------------------------------------

@method_decorator(csrf_exempt, name="dispatch")
class McpTokenView(TokenView):
    def dispatch(self, request, *args, **kwargs):
        require_mcp()
        return super().dispatch(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        if request.POST.get("grant_type") not in {"authorization_code", "refresh_token"}:
            return oauth_error("unsupported_grant_type", "Only authorization_code and refresh_token are supported.")
        if request.POST.getlist("resource") != [metadata.resource_url()]:
            return oauth_error("invalid_target", f"resource must be {metadata.resource_url()}")
        return super().post(request, *args, **kwargs)


@method_decorator(csrf_exempt, name="dispatch")
class McpRevokeTokenView(RevokeTokenView):
    def dispatch(self, request, *args, **kwargs):
        require_mcp()
        return super().dispatch(request, *args, **kwargs)


# --------------------------------------------------------------------------------------------------
# Dynamic Client Registration (RFC 7591): open, rate-limited, unused clients expire
# --------------------------------------------------------------------------------------------------

def _registration_rate_limited(request):
    per_address = is_ratelimited(request=request, group=DCR_RATE_GROUP, key="ip", rate=DCR_RATE_PER_ADDRESS,
                                 method=ALL, increment=True)
    overall = is_ratelimited(request=request, group=f"{DCR_RATE_GROUP}.all", key=lambda _group, _request: "all",
                             rate=DCR_RATE_GLOBAL, method=ALL, increment=True)
    return per_address or overall


def _client_metadata(body):
    """The accepted subset of RFC 7591 client metadata; raises RegistrationError."""
    if not isinstance(body, dict):
        msg = "the body must be a JSON object"
        raise services.RegistrationError(INVALID_METADATA, msg)
    redirect_uris = services.clean_redirect_uris(body.get("redirect_uris"))
    method = body.get("token_endpoint_auth_method", "none")
    if method not in {"none", "client_secret_post", "client_secret_basic"}:
        msg = "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic"
        raise services.RegistrationError(INVALID_METADATA, msg)
    grant_types = body.get("grant_types", ["authorization_code", "refresh_token"])
    if (not isinstance(grant_types, list) or "authorization_code" not in grant_types
            or not set(grant_types) <= {"authorization_code", "refresh_token"}):
        msg = "grant_types must be authorization_code (and refresh_token)"
        raise services.RegistrationError(INVALID_METADATA, msg)
    if body.get("response_types", ["code"]) != ["code"]:
        msg = 'response_types must be ["code"]'
        raise services.RegistrationError(INVALID_METADATA, msg)
    scope = body.get("scope")
    if scope is not None and scope != MCP_SCOPE:
        msg = f"scope must be {MCP_SCOPE}"
        raise services.RegistrationError(INVALID_METADATA, msg)
    name = body.get("client_name") or ""
    if not isinstance(name, str):
        msg = "client_name must be a string"
        raise services.RegistrationError(INVALID_METADATA, msg)
    name = " ".join("".join(ch for ch in name if ch.isprintable()).split())[:DCR_MAX_NAME_LENGTH]
    return {"name": name, "redirect_uris": redirect_uris, "confidential": method != "none", "method": method}


@csrf_exempt
def register(request):
    require_mcp()
    if request.method != "POST":
        return HttpResponse(status=405, headers={"Allow": "POST"})
    if _registration_rate_limited(request):
        logger.warning("MCP OAuth client registration rate-limited for %s", request.META.get("REMOTE_ADDR"))
        return oauth_error("temporarily_unavailable", "Too many client registrations; try again later.", status=429)
    if len(request.body) > DCR_MAX_BODY:
        return oauth_error("invalid_client_metadata", "The registration request is too large.")
    try:
        values = _client_metadata(json.loads(request.body or b"null"))
    except (ValueError, UnicodeDecodeError) as exc:
        if isinstance(exc, services.RegistrationError):
            return oauth_error(exc.code, exc.description)
        return oauth_error("invalid_client_metadata", "The body must be JSON.")
    try:
        registered = services.register_client(name=values["name"], redirect_uris=values["redirect_uris"],
                                              confidential=values["confidential"], self_registered=True)
    except services.RegistrationLimitError as exc:
        return oauth_error(exc.code, exc.description, status=429)
    except services.RegistrationError as exc:
        return oauth_error(exc.code, exc.description)
    client = registered.client
    body = {
        "client_id": client.client_id,
        "client_id_issued_at": int(client.created_at.timestamp()),
        "redirect_uris": values["redirect_uris"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": values["method"],
        "scope": MCP_SCOPE,
    }
    if values["name"]:
        body["client_name"] = values["name"]
    if registered.client_secret:
        body["client_secret"] = registered.client_secret
        body["client_secret_expires_at"] = 0
    return JsonResponse(body, status=201, headers=NO_STORE)


# --------------------------------------------------------------------------------------------------
# Management pages
# --------------------------------------------------------------------------------------------------

@login_required
@require_POST
def client_new(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    form = McpClientForm(request.POST)
    if not form.is_valid():
        for errors_of_field in form.errors.values():
            for message in errors_of_field:
                messages.error(request, message)
        return redirect("pro_mcp_service")
    registered = services.register_client(name=form.cleaned_data["name"],
                                          redirect_uris=form.cleaned_data["redirect_uris"],
                                          confidential=form.cleaned_data["confidential"], self_registered=False,
                                          registered_by=request.user)
    add_breadcrumb(title=_("MCP Client Registered"), top_level=False, request=request)
    # Rendered, never redirected: the secret is shown once and is not put in the session or a message
    response = render(request, "pro/mcp_oauth/client_created.html", {
        "client": registered.client, "client_secret": registered.client_secret,
        "issuer": metadata.base_url(), "mcp_url": metadata.resource_url(),
    })
    for header, value in NO_STORE.items():
        response[header] = value
    return response


@login_required
@require_POST
def client_delete(request, pk):
    if not request.user.is_superuser:
        raise PermissionDenied
    client = get_object_or_404(McpClient.objects.select_related("application"), pk=pk)
    services.delete_client(client, request.user)
    messages.success(request, _("MCP client deleted; its tokens no longer work."))
    return redirect("pro_mcp_service")


@login_required
@require_POST
def authorization_revoke(request, pk):
    authorization = get_object_or_404(McpAuthorization.objects.select_related("client"), pk=pk,
                                      revoked_at__isnull=True)
    if authorization.user_id == request.user.pk:
        reason = RevokeReason.USER
    elif request.user.is_superuser:
        reason = RevokeReason.ADMIN
    else:
        raise Http404
    services.revoke_authorization(authorization, reason=reason, actor=request.user)
    messages.success(request, _("Access revoked; the client's tokens no longer work."))
    next_page = request.POST.get("next")
    return redirect("pro_mcp_my_clients" if next_page == "mine" else "pro_mcp_service")


@login_required
@require_GET
def my_clients(request):
    add_breadcrumb(title=_("My MCP Clients"), top_level=True, request=request)
    return render(request, "pro/mcp_oauth/my_clients.html", {
        "authorizations": services.live_authorizations(request.user),
    })


def management_context(user) -> dict:
    """The OAuth part of the MCP Service page: consents (all for a superuser, else own) and registered clients."""
    context = {
        "oauth_issuer": metadata.base_url(),
        "authorizations": services.live_authorizations(None if user.is_superuser else user),
        "show_all_authorizations": user.is_superuser,
        "max_name_length": DCR_MAX_NAME_LENGTH,
    }
    if user.is_superuser:
        context["mcp_clients"] = services.clients_with_counts()
        context["client_form"] = McpClientForm()
    return context
