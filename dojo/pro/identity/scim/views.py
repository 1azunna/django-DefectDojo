"""
SCIM 2.0 endpoints under ``scim/v2/`` (RFC 7643/7644; P4 4.6, BETA): ServiceProviderConfig, ResourceTypes, Schemas,
Users and, in RBAC mode only (R4), Groups. While RBAC mode is off, Groups are not advertised and ``/Groups`` answers
501, as before.

Every request goes through ``scim_view``, in this order, and nothing else authenticates it:

1. A rate limit per client address (REMOTE_ADDR), counted before anything is looked up (429).
2. Enable SCIM Provisioning off: 404 for every URL.
3. ``Authorization: Bearer ddscim_...`` and nothing else: no session, no API token, no Basic. A missing, malformed,
   unknown, rotated or revoked token is 401, counted against a failure limit per address (over it, 429 before the
   database is read) and recorded in Diagnostics (``Source.SCIM``) without the token.
4. A rate limit per token (429).
5. Read-only mode: writes are refused with a SCIM 503 and Retry-After; reads are served. The ReadOnlyModeMiddleware
   lets these URLs through (one ``Pro:`` line in READ_ONLY_MODE_EXEMPT_URLS) so the refusal is a SCIM response, not a
   redirect.
6. Bodies: at most SCIM_MAX_BODY bytes (413), application/scim+json or application/json (415), JSON with bounded
   nesting and value count (400 invalidSyntax).

The views are csrf_exempt (a bearer token, never a cookie) and their path is login-exempt (one anchored ``Pro:`` line in
LOGIN_EXEMPT_URLS). Responses are application/scim+json; refusals use SCIM's error body.
"""
import json
import re
from functools import wraps

from django.conf import settings
from django.http import JsonResponse
from django.http.request import RawPostDataException
from django.urls import reverse
from django.views.decorators.csrf import csrf_exempt
from django_ratelimit import ALL
from django_ratelimit.core import get_usage, is_ratelimited

from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.identity import ledger
from dojo.pro.identity.constants import (
    SCIM_DEFAULT_COUNT,
    SCIM_FAILURE_RATE,
    SCIM_MAX_BODY,
    SCIM_MAX_COUNT,
    SCIM_MAX_DEPTH,
    SCIM_MAX_OPERATIONS,
    SCIM_MAX_VALUES,
    SCIM_RATE_GROUP_ADDRESS,
    SCIM_RATE_GROUP_TOKEN,
    SCIM_RATE_PER_ADDRESS,
    SCIM_RATE_PER_TOKEN,
    SCIM_RETRY_AFTER_SECONDS,
)
from dojo.pro.identity.scim import service
from dojo.pro.identity.scim.service import NOT_FOUND, GroupValues, ScimError, UserValues
from dojo.pro.read_only import read_only_mode_on

CONTENT_TYPE = "application/scim+json"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SPC_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
RESOURCE_TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
SCHEMA_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
GROUPS_UNSUPPORTED = "Groups are not supported: group provisioning waits for RBAC mode."
FILTER_RE = re.compile(r'^\s*([A-Za-z][A-Za-z0-9._:-]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$', re.IGNORECASE)
FILTER_ATTRIBUTES = {"username": "userName", "externalid": "externalId", "id": "id"}
GROUP_FILTER_ATTRIBUTES = {"displayname": "displayName", "externalid": "externalId", "id": "id"}
MEMBER_FILTER_RE = re.compile(r'^members\[\s*value\s+eq\s+"([^"\\]{1,18})"\s*\]$', re.IGNORECASE)
EMAIL_PATH_RE = re.compile(r"^emails(?:\[[^\]]{0,200}\])?(?:\.value)?$", re.IGNORECASE)


def _response(body, status=200, headers=None):
    response = JsonResponse(body, status=status, content_type=CONTENT_TYPE, json_dumps_params={"ensure_ascii": False})
    for name, value in (headers or {}).items():
        response[name] = value
    return response


def error_response(error: ScimError):
    body = {"schemas": [ERROR_SCHEMA], "status": str(error.status), "detail": error.detail}
    if error.scim_type:
        body["scimType"] = error.scim_type
    headers = {}
    if error.status in {429, 503}:
        headers["Retry-After"] = str(SCIM_RETRY_AFTER_SECONDS)
    if error.status == 401:
        headers["WWW-Authenticate"] = 'Bearer realm="SCIM"'
    return _response(body, error.status, headers)


# ---------- authentication and limits ----------

def _address_limited(request):
    return is_ratelimited(request=request, group=SCIM_RATE_GROUP_ADDRESS, key="ip",
                          rate=getattr(settings, "PRO_SCIM_RATE_PER_ADDRESS", SCIM_RATE_PER_ADDRESS), method=ALL,
                          increment=True)


def _failures(request, *, increment):
    return get_usage(request=request, group=f"{SCIM_RATE_GROUP_ADDRESS}.failures", key="ip",
                     rate=getattr(settings, "PRO_SCIM_FAILURE_RATE", SCIM_FAILURE_RATE), method=ALL,
                     increment=increment)


def _token_limited(request, token):
    return is_ratelimited(request=request, group=SCIM_RATE_GROUP_TOKEN, key=lambda _group, _request: str(token.pk),
                          rate=getattr(settings, "PRO_SCIM_RATE_PER_TOKEN", SCIM_RATE_PER_TOKEN), method=ALL,
                          increment=True)


def _bearer(request):
    """The bearer token of ``Authorization: Bearer <token>``, else "" (any other scheme, or none)."""
    parts = request.META.get("HTTP_AUTHORIZATION", "").split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return ""


def _refuse_authentication(request, reason):
    _failures(request, increment=True)
    record_event(source=Source.SCIM, operation="authenticate", status=Status.FAILED, provider="SCIM",
                 summary=f"SCIM request refused: {reason}", trigger=Trigger.API,
                 detail={"reason": reason, "method": request.method}, remote_ip=ledger.client_ip(request))
    return ScimError(401, "A valid SCIM bearer token is required.")


def authenticate(request):
    """The request's active token, else ScimError (see the module docstring, steps 1 to 4)."""
    if _address_limited(request):
        raise ScimError(429, "Too many requests.")
    if not service.enabled():
        raise ScimError(404, NOT_FOUND)
    usage = _failures(request, increment=False)
    if usage is not None and usage["count"] >= usage["limit"]:
        raise ScimError(429, "Too many requests.")
    value = _bearer(request)
    if not value:
        raise _refuse_authentication(request, "no bearer token")
    token = service.resolve(value)
    if token is None:
        raise _refuse_authentication(request, "invalid, rotated or revoked token")
    if _token_limited(request, token):
        raise ScimError(429, "Too many requests.")
    service.record_use(token, ledger.client_ip(request))
    return token


def scim_view(*methods):
    """Authenticate, enforce the method and read-only mode, and turn every ScimError into a SCIM error body."""
    def decorator(view):
        @csrf_exempt
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            try:
                token = authenticate(request)
                if request.method not in methods:
                    raise ScimError(405, f"{request.method} is not supported here.")
                if request.method not in SAFE_METHODS and read_only_mode_on():
                    raise ScimError(503, "Read-only mode is on: DefectDojo accepts no changes until a superuser "
                                         "turns it off.")
                response = view(request, token, *args, **kwargs)
            except ScimError as error:
                response = error_response(error)
                if error.status == 405:
                    response["Allow"] = ", ".join(methods)
            return response
        return wrapped
    return decorator


# ---------- bodies ----------

def _read_body(request):
    """The raw body, never more than SCIM_MAX_BODY bytes read and never a truncated one (413 / 400)."""
    declared = request.META.get("CONTENT_LENGTH")
    try:
        length = int(declared) if declared not in {None, ""} else None
    except ValueError:
        length = None
    if length is not None and length > SCIM_MAX_BODY:
        raise ScimError(413, f"The body is larger than {SCIM_MAX_BODY} bytes.")
    try:
        body = request.read(SCIM_MAX_BODY + 1) if length is not None else \
            request.META["wsgi.input"].read(SCIM_MAX_BODY + 1)
    except RawPostDataException:
        body = request.body
    if len(body) > SCIM_MAX_BODY:
        raise ScimError(413, f"The body is larger than {SCIM_MAX_BODY} bytes.")
    if length is not None and len(body) != length:
        raise ScimError(400, "The body ended before its Content-Length.", "invalidSyntax")
    return body


def read_json(request):
    """The JSON object of the body, bounded in size, nesting and value count; ScimError otherwise."""
    media = (request.META.get("CONTENT_TYPE") or "").split(";", 1)[0].strip().lower()
    if media not in {CONTENT_TYPE, "application/json"}:
        raise ScimError(415, "Send application/scim+json.")
    body = _read_body(request)

    def refuse_constant(_name):
        raise ValueError

    try:
        data = json.loads(body.decode("utf-8"), parse_constant=refuse_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScimError(400, "The body is not valid JSON.", "invalidSyntax") from None
    if not isinstance(data, dict):
        raise ScimError(400, "The body must be a JSON object.", "invalidSyntax")
    stack, count = [(data, 1)], 0
    while stack:
        value, depth = stack.pop()
        count += 1
        if depth > SCIM_MAX_DEPTH or count > SCIM_MAX_VALUES:
            raise ScimError(400, "The body is nested too deeply or has too many values.", "invalidSyntax")
        children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
        stack.extend((child, depth + 1) for child in children)
    return data


def _lower_keys(value):
    return {str(key).lower(): item for key, item in value.items()} if isinstance(value, dict) else {}


def _boolean(value, attribute="active"):
    """A boolean, or the strings "true"/"false" (Entra ID sends those in PATCH)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    raise ScimError(400, f"{attribute} must be a boolean.", "invalidValue")


def _string(value, attribute):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ScimError(400, f"{attribute} must be a string.", "invalidValue")
    return value


def _email_of(emails):
    """The primary email of a SCIM ``emails`` list, else the first one; "" for none."""
    if emails is None:
        return ""
    if not isinstance(emails, list) or not all(isinstance(item, dict) for item in emails):
        raise ScimError(400, "emails must be a list of objects.", "invalidValue")
    chosen = next((item for item in emails if item.get("primary") is True), emails[0] if emails else {})
    return _string(chosen.get("value"), "emails")


def values_from_resource(data) -> UserValues:
    """A User resource (POST, PUT): the attributes SCIM sets; others are accepted and ignored."""
    schemas = data.get("schemas")
    if schemas is not None and (not isinstance(schemas, list) or USER_SCHEMA not in schemas):
        raise ScimError(400, f"schemas must include {USER_SCHEMA}.", "invalidValue")
    name = data.get("name")
    if name is not None and not isinstance(name, dict):
        raise ScimError(400, "name must be an object.", "invalidValue")
    name = _lower_keys(name)
    return UserValues(
        user_name=data.get("userName"), given_name=_string(name.get("givenname"), "name.givenName"),
        family_name=_string(name.get("familyname"), "name.familyName"), email=_email_of(data.get("emails")),
        active=_boolean(data["active"]) if data.get("active") is not None else None,
        external_id=_string(data.get("externalId"), "externalId"))


# ---------- PATCH (RFC 7644 3.5.2) ----------

def _set(state: dict, path: str, value, op: str):
    """Apply one operation's attribute to ``state`` (UserValues fields by name). Unknown attributes are ignored."""
    attribute = path
    if attribute.lower().startswith(USER_SCHEMA.lower() + ":"):
        attribute = attribute[len(USER_SCHEMA) + 1:]
    key = attribute.lower()
    remove = op == "remove"
    if key == "username":
        if remove:
            raise ScimError(400, "userName cannot be removed.", "mutability")
        state["user_name"] = value
    elif key == "active":
        if remove:
            raise ScimError(400, "active cannot be removed.", "mutability")
        state["active"] = _boolean(value)
    elif key == "externalid":
        state["external_id"] = "" if remove else _string(value, "externalId")
    elif key == "name":
        if remove:
            state["given_name"] = state["family_name"] = ""
        elif not isinstance(value, dict):
            raise ScimError(400, "name must be an object.", "invalidValue")
        else:
            parts = _lower_keys(value)
            if "givenname" in parts:
                state["given_name"] = _string(parts["givenname"], "name.givenName")
            if "familyname" in parts:
                state["family_name"] = _string(parts["familyname"], "name.familyName")
    elif key in {"name.givenname", "name.familyname"}:
        field = "given_name" if key == "name.givenname" else "family_name"
        state[field] = "" if remove else _string(value, attribute)
    elif key == "emails":
        state["email"] = "" if remove else _email_of(value)
    elif EMAIL_PATH_RE.match(attribute):
        state["email"] = "" if remove else _string(value, "emails")


def apply_patch(current: UserValues, data) -> UserValues:
    """The account's values after a PatchOp request, applied in order; nothing is saved here."""
    schemas = data.get("schemas")
    if not isinstance(schemas, list) or PATCH_SCHEMA not in schemas:
        raise ScimError(400, f"schemas must include {PATCH_SCHEMA}.", "invalidSyntax")
    operations = data.get("Operations")
    if not isinstance(operations, list) or not operations:
        raise ScimError(400, "Operations must be a non-empty list.", "invalidSyntax")
    if len(operations) > SCIM_MAX_OPERATIONS:
        raise ScimError(400, f"At most {SCIM_MAX_OPERATIONS} operations per request.", "tooMany")
    state = {name: getattr(current, name) for name in UserValues.__dataclass_fields__}
    for operation in operations:
        if not isinstance(operation, dict):
            raise ScimError(400, "Each operation must be an object.", "invalidSyntax")
        op = str(operation.get("op", "")).lower()
        if op not in {"add", "replace", "remove"}:
            raise ScimError(400, "op must be add, replace or remove.", "invalidSyntax")
        path, value = operation.get("path"), operation.get("value")
        if path is not None and not isinstance(path, str):
            raise ScimError(400, "path must be a string.", "invalidPath")
        if path:
            _set(state, path, value, op)
        elif op == "remove":
            raise ScimError(400, "remove needs a path.", "noTarget")
        elif not isinstance(value, dict):
            raise ScimError(400, "Without a path, value must be an object.", "invalidValue")
        else:
            for name, item in value.items():
                _set(state, str(name), item, op)
    return UserValues(**state)


# ---------- resources ----------

def _location(request, user):
    return request.build_absolute_uri(reverse("pro_scim_user", args=[str(user.pk)]))


def user_resource(request, user):
    identity = user.pro_scim_identity
    full_name = " ".join(part for part in (user.first_name, user.last_name) if part)
    resource = {
        "schemas": [USER_SCHEMA], "id": str(user.pk), "userName": user.username,
        "name": {"givenName": user.first_name, "familyName": user.last_name, "formatted": full_name},
        "displayName": full_name or user.username, "active": user.is_active,
        "emails": [{"value": user.email, "type": "work", "primary": True}] if user.email else [],
        "meta": {"resourceType": "User", "created": identity.created_at.isoformat(),
                 "lastModified": identity.updated_at.isoformat(), "location": _location(request, user)},
    }
    if identity.external_id:
        resource["externalId"] = identity.external_id
    return resource


def _filtered(queryset, expression):
    """``attribute eq "value"`` on userName (case-insensitive), externalId or id; anything else is 400 invalidFilter."""
    match = FILTER_RE.match(expression or "") if len(expression or "") <= 512 else None
    attribute = FILTER_ATTRIBUTES.get(match[1].lower().removeprefix(USER_SCHEMA.lower() + ":")) if match else None
    if attribute is None:
        raise ScimError(400, 'Only one filter of the form userName, externalId or id eq "value" is supported.',
                        "invalidFilter")
    try:
        value = json.loads(f'"{match[2]}"')
    except ValueError:
        raise ScimError(400, "The filter value is not a valid string.", "invalidFilter") from None
    if attribute == "userName":
        return queryset.filter(username__iexact=value)
    if attribute == "externalId":
        return queryset.filter(pro_scim_identity__external_id=value) if value else queryset.none()
    return queryset.filter(pk=int(value)) if value.isascii() and value.isdigit() and len(value) <= 18 else \
        queryset.none()


def _integer(request, name, default):
    raw = request.GET.get(name)
    if raw in {None, ""}:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ScimError(400, f"{name} must be an integer.", "invalidValue") from None


# ---------- endpoints ----------

def _base_url(request):
    return request.build_absolute_uri(reverse("pro_scim_root"))


@scim_view("GET")
def service_provider_config(request, token):
    return _response({
        "schemas": [SPC_SCHEMA],
        "documentationUri": f"{settings.DOCUMENTATION_URL.rstrip('/')}/admin/sso/pro__scim/",
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": SCIM_MAX_COUNT},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "OAuth Bearer Token", "primary": True,
                                   "description": "A SCIM token from DefectDojo's SCIM settings page, sent as "
                                                  "Authorization: Bearer <token>."}],
        "meta": {"resourceType": "ServiceProviderConfig", "location": f"{_base_url(request)}ServiceProviderConfig"},
    })


def _user_resource_type(request):
    return {"schemas": [RESOURCE_TYPE_SCHEMA], "id": "User", "name": "User", "endpoint": "/Users",
            "description": "User Account", "schema": USER_SCHEMA,
            "meta": {"resourceType": "ResourceType", "location": f"{_base_url(request)}ResourceTypes/User"}}


def _group_resource_type(request):
    return {"schemas": [RESOURCE_TYPE_SCHEMA], "id": "Group", "name": "Group", "endpoint": "/Groups",
            "description": "Group", "schema": GROUP_SCHEMA,
            "meta": {"resourceType": "ResourceType", "location": f"{_base_url(request)}ResourceTypes/Group"}}


def _list(resources):
    return _response({"schemas": [LIST_SCHEMA], "totalResults": len(resources), "startIndex": 1,
                      "itemsPerPage": len(resources), "Resources": resources})


@scim_view("GET")
def resource_types(request, token, name=None):
    groups_on = service.groups_enabled()
    if name is None:
        return _list([_user_resource_type(request), *([_group_resource_type(request)] if groups_on else [])])
    if name == "Group":
        if not groups_on:
            raise ScimError(404, GROUPS_UNSUPPORTED)
        return _response(_group_resource_type(request))
    if name != "User":
        raise ScimError(404, NOT_FOUND)
    return _response(_user_resource_type(request))


def _attribute(name, description, *, kind="string", required=False, mutability="readWrite", uniqueness="none",
               case_exact=False, multi=False, sub=None):
    attribute = {"name": name, "type": kind, "multiValued": multi, "description": description, "required": required,
                 "mutability": mutability, "returned": "default", "uniqueness": uniqueness}
    if kind == "string":
        attribute["caseExact"] = case_exact
    if sub is not None:
        attribute["subAttributes"] = sub
    return attribute


def _user_schema(request):
    return {
        "schemas": [SCHEMA_SCHEMA], "id": USER_SCHEMA, "name": "User", "description": "User Account",
        "attributes": [
            _attribute("userName", "Letters, digits and @ . + - _ only; at most 150 characters.", required=True,
                       uniqueness="server"),
            _attribute("name", "The user's name.", kind="complex", sub=[
                _attribute("givenName", "First name."), _attribute("familyName", "Last name."),
                _attribute("formatted", "Full name.", mutability="readOnly")]),
            _attribute("displayName", "Full name; not stored.", mutability="readOnly"),
            _attribute("emails", "The primary email is stored.", kind="complex", multi=True, sub=[
                _attribute("value", "Email address."), _attribute("type", "Ignored."),
                _attribute("primary", "Which email is stored.", kind="boolean")]),
            _attribute("active", "False deactivates the account: its sessions and API tokens end.",
                       kind="boolean"),
        ],
        "meta": {"resourceType": "Schema", "location": f"{_base_url(request)}Schemas/{USER_SCHEMA}"},
    }


def _group_schema(request):
    return {
        "schemas": [SCHEMA_SCHEMA], "id": GROUP_SCHEMA, "name": "Group", "description": "Group",
        "attributes": [
            _attribute("displayName", "The group's name; unique.", required=True, uniqueness="server"),
            _attribute("members", "Users this identity provider provisioned; new members get the Reader role.",
                       kind="complex", multi=True, sub=[
                           _attribute("value", "The user's id.", mutability="immutable"),
                           _attribute("display", "The user's userName.", mutability="readOnly")]),
        ],
        "meta": {"resourceType": "Schema", "location": f"{_base_url(request)}Schemas/{GROUP_SCHEMA}"},
    }


@scim_view("GET")
def schemas(request, token, urn=None):
    groups_on = service.groups_enabled()
    if urn is None:
        return _list([_user_schema(request), *([_group_schema(request)] if groups_on else [])])
    if urn == GROUP_SCHEMA and groups_on:
        return _response(_group_schema(request))
    if urn != USER_SCHEMA:
        raise ScimError(404, NOT_FOUND)
    return _response(_user_schema(request))


def _write(token, operation, func, *args, user_id=None):
    """Run a write; a refusal is recorded in Diagnostics (status and type only) and raised again."""
    try:
        return func(*args)
    except ScimError as error:
        service.audit_refusal(token, operation, error, user_id)
        raise


@scim_view("GET", "POST")
def users(request, token):
    if request.method == "POST":
        try:
            values = values_from_resource(read_json(request))
        except ScimError as error:
            service.audit_refusal(token, "create_user", error)
            raise
        user = _write(token, "create_user", service.create_user, token, values)
        return _response(user_resource(request, user), 201, {"Location": _location(request, user)})
    queryset = service.owned_users(token.provider)
    if "filter" in request.GET:
        queryset = _filtered(queryset, request.GET["filter"])
    start = max(1, _integer(request, "startIndex", 1))
    count = min(max(0, _integer(request, "count", SCIM_DEFAULT_COUNT)), SCIM_MAX_COUNT)
    total = queryset.count()
    page = list(queryset.order_by("pk")[start - 1:start - 1 + count]) if count else []
    return _response({"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start,
                      "itemsPerPage": len(page), "Resources": [user_resource(request, user) for user in page]})


@scim_view("GET", "PUT", "PATCH", "DELETE")
def user_detail(request, token, user_id):
    user = service.get_owned(token.provider, user_id)
    if request.method == "GET":
        return _response(user_resource(request, user))
    if request.method == "DELETE":
        service.deactivate_user(token, user)
        return _no_content()
    operation = "replace_user" if request.method == "PUT" else "patch_user"
    try:
        data = read_json(request)
        values = values_from_resource(data) if request.method == "PUT" else \
            apply_patch(service.current_values(user), data)
    except ScimError as error:
        service.audit_refusal(token, operation, error, user.pk)
        raise
    user = _write(token, operation, service.update_user, token, user, values, operation, user_id=user.pk)
    return _response(user_resource(request, user))


def _no_content():
    response = JsonResponse({}, status=204, content_type=CONTENT_TYPE)
    response.content = b""
    return response


# ---------- groups (RBAC mode only) ----------

def _group_location(request, group):
    return request.build_absolute_uri(reverse("pro_scim_group", args=[str(group.pk)]))


def group_resource(request, token, group, *, members=True):
    identity = group.pro_scim_group
    resource = {
        "schemas": [GROUP_SCHEMA], "id": str(group.pk), "displayName": group.name,
        "meta": {"resourceType": "Group", "created": identity.created_at.isoformat(),
                 "lastModified": identity.updated_at.isoformat(), "location": _group_location(request, group)},
    }
    if members:
        resource["members"] = [{"value": str(user.pk), "display": user.username, "$ref": _location(request, user)}
                               for user in service.group_members(token.provider, group)]
    if identity.external_id:
        resource["externalId"] = identity.external_id
    return resource


def _wants_members(request):
    excluded = {name.strip().lower() for name in request.GET.get("excludedAttributes", "").split(",")}
    return "members" not in excluded


def _filtered_groups(queryset, expression):
    match = FILTER_RE.match(expression or "") if len(expression or "") <= 512 else None
    attribute = GROUP_FILTER_ATTRIBUTES.get(match[1].lower().removeprefix(GROUP_SCHEMA.lower() + ":")) if match \
        else None
    if attribute is None:
        raise ScimError(400, 'Only one filter of the form displayName, externalId or id eq "value" is supported.',
                        "invalidFilter")
    try:
        value = json.loads(f'"{match[2]}"')
    except ValueError:
        raise ScimError(400, "The filter value is not a valid string.", "invalidFilter") from None
    if attribute == "displayName":
        return queryset.filter(name=value)
    if attribute == "externalId":
        return queryset.filter(pro_scim_group__external_id=value) if value else queryset.none()
    return queryset.filter(pk=int(value)) if value.isascii() and value.isdigit() and len(value) <= 18 else \
        queryset.none()


def _member_ids(value, attribute="members"):
    """The ``value`` of each member object of a SCIM ``members`` list."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ScimError(400, f"{attribute} must be a list of objects.", "invalidValue")
    ids = []
    for item in value:
        member = _lower_keys(item).get("value")
        if not isinstance(member, str | int) or isinstance(member, bool):
            raise ScimError(400, f"{attribute}: each member needs a value.", "invalidValue")
        ids.append(str(member))
    return ids


def group_values_from_resource(data) -> GroupValues:
    """A Group resource (POST, PUT): displayName, externalId and members."""
    schemas = data.get("schemas")
    if schemas is not None and (not isinstance(schemas, list) or GROUP_SCHEMA not in schemas):
        raise ScimError(400, f"schemas must include {GROUP_SCHEMA}.", "invalidValue")
    return GroupValues(display_name=data.get("displayName"), external_id=_string(data.get("externalId"), "externalId"),
                       members=tuple(_member_ids(data.get("members"))))


def apply_group_patch(group, data):
    """``(GroupValues with members None or an exact list, ids to add, ids to remove)`` of a PatchOp request."""
    schemas = data.get("schemas")
    if not isinstance(schemas, list) or PATCH_SCHEMA not in schemas:
        raise ScimError(400, f"schemas must include {PATCH_SCHEMA}.", "invalidSyntax")
    operations = data.get("Operations")
    if not isinstance(operations, list) or not operations:
        raise ScimError(400, "Operations must be a non-empty list.", "invalidSyntax")
    if len(operations) > SCIM_MAX_OPERATIONS:
        raise ScimError(400, f"At most {SCIM_MAX_OPERATIONS} operations per request.", "tooMany")
    state = {"display_name": group.name, "external_id": group.pro_scim_group.external_id, "members": None}
    add, remove = [], []

    def members_op(op, value):
        ids = _member_ids(value)
        if op == "replace":
            state["members"] = ids
            add.clear()
            remove.clear()
        elif state["members"] is not None:
            state["members"] = ([*state["members"], *ids] if op == "add"
                                else [i for i in state["members"] if i not in set(ids)])
        else:
            (add if op == "add" else remove).extend(ids)

    for operation in operations:
        if not isinstance(operation, dict):
            raise ScimError(400, "Each operation must be an object.", "invalidSyntax")
        op = str(operation.get("op", "")).lower()
        if op not in {"add", "replace", "remove"}:
            raise ScimError(400, "op must be add, replace or remove.", "invalidSyntax")
        path, value = operation.get("path"), operation.get("value")
        if path is not None and not isinstance(path, str):
            raise ScimError(400, "path must be a string.", "invalidPath")
        key = (path or "").strip()
        filtered = MEMBER_FILTER_RE.match(key)
        if filtered and op == "remove":
            members_op("remove", [{"value": filtered[1]}])
        elif key.lower() == "members":
            if op == "remove" and value is None:
                members_op("replace", [])
            else:
                members_op(op, value)
        elif key.lower() == "displayname":
            if op == "remove":
                raise ScimError(400, "displayName cannot be removed.", "mutability")
            state["display_name"] = value
        elif key.lower() == "externalid":
            state["external_id"] = "" if op == "remove" else _string(value, "externalId")
        elif not key and op != "remove" and isinstance(value, dict):
            for name, item in value.items():
                lowered = str(name).lower()
                if lowered == "displayname":
                    state["display_name"] = item
                elif lowered == "externalid":
                    state["external_id"] = _string(item, "externalId")
                elif lowered == "members":
                    members_op(op, item)
        elif not key:
            raise ScimError(400, "Without a path, value must be an object.", "invalidValue")
        else:
            raise ScimError(400, f"{key} cannot be changed.", "invalidPath")
    members = tuple(state["members"]) if state["members"] is not None else None
    return GroupValues(display_name=state["display_name"], external_id=state["external_id"], members=members), \
        add, remove


def _groups_on():
    if not service.groups_enabled():
        raise ScimError(501, GROUPS_UNSUPPORTED)


@scim_view("GET", "POST", "PUT", "PATCH", "DELETE")
def groups(request, token, rest=""):
    _groups_on()
    if rest.strip("/"):
        raise ScimError(404, NOT_FOUND)
    if request.method == "POST":
        try:
            values = group_values_from_resource(read_json(request))
            group = service.create_group(token, values)
        except ScimError as error:
            service.audit_group_refusal(token, "create_group", error)
            raise
        return _response(group_resource(request, token, group), 201, {"Location": _group_location(request, group)})
    if request.method != "GET":
        raise ScimError(405, f"{request.method} is not supported here.")
    queryset = service.owned_groups(token.provider)
    if "filter" in request.GET:
        queryset = _filtered_groups(queryset, request.GET["filter"])
    start = max(1, _integer(request, "startIndex", 1))
    count = min(max(0, _integer(request, "count", SCIM_DEFAULT_COUNT)), SCIM_MAX_COUNT)
    total = queryset.count()
    page = list(queryset.order_by("pk")[start - 1:start - 1 + count]) if count else []
    members = _wants_members(request)
    return _response({"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start,
                      "itemsPerPage": len(page),
                      "Resources": [group_resource(request, token, group, members=members) for group in page]})


@scim_view("GET", "POST", "PUT", "PATCH", "DELETE")
def group_detail(request, token, group_id):
    _groups_on()  # while RBAC mode is off, every method answers 501, as before R4
    if request.method == "POST":
        raise ScimError(405, "POST is not supported here.")
    group = service.get_owned_group(token.provider, group_id)
    if request.method == "GET":
        return _response(group_resource(request, token, group, members=_wants_members(request)))
    operation = {"DELETE": "delete_group", "PUT": "replace_group", "PATCH": "patch_group"}[request.method]
    try:
        if request.method == "DELETE":
            service.delete_group(token, group)
            return _no_content()
        data = read_json(request)
        if request.method == "PUT":
            group = service.update_group(token, group, group_values_from_resource(data))
        else:
            values, add, remove = apply_group_patch(group, data)
            group = service.update_group(token, group, values, "patch_group")
            if add or remove:
                service.change_members(token, group, add=add, remove=remove)
    except ScimError as error:
        service.audit_group_refusal(token, operation, error, group.pk)
        raise
    return _response(group_resource(request, token, service.get_owned_group(token.provider, str(group.pk))))


@scim_view("GET", "POST", "PUT", "PATCH", "DELETE")
def not_found(request, token, rest=""):
    raise ScimError(404, NOT_FOUND)


@scim_view("GET", "POST", "PUT", "PATCH", "DELETE")
def root(request, token):
    """The Tenant URL itself: nothing to list (RFC 7644 has no root resource)."""
    raise ScimError(404, NOT_FOUND)
