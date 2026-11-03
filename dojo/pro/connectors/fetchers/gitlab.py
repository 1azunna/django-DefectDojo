"""
GitLab project asset fetcher.

Every project the token's account is a member of becomes an ASSET record keyed by the project ID, grouped into
organizations by namespace full path (a group or a user). Projects pending deletion are left out, so the framework
marks a mapped one MISSING instead of renaming its asset to GitLab's ``-deletion_scheduled-`` name. No finding is
ever produced. Every request goes through ``base.get_json`` / ``base.paginate_link`` with a ``PRIVATE-TOKEN`` header,
so the token never follows a redirect or a Link: next to another host.
"""
from __future__ import annotations

import urllib.parse

from django.utils.translation import gettext as _

from dojo.pro.connectors.constants import ATTRIBUTE_VALUE_MAX, RecordKind
from dojo.pro.connectors.fetchers.base import (
    CheckResult,
    CrossOriginLink,
    Fetcher,
    FetchError,
    get_json,
    paginate_link,
)
from dojo.pro.connectors.registry import DiscoveredRecord

API_SUFFIX = "/api/v4"
PER_PAGE = 100
MAX_PAGES = 100


def gitlab_api_base(location: str) -> str:
    """
    The REST base ``<location>/api/v4``.

    FetchError unless the location is an https URL with a host and nothing that could move the token elsewhere or
    change the request: no user info (even an empty ``@``), query string, fragment or backslash.
    """
    cleaned = (location or "").strip().rstrip("/").removesuffix(API_SUFFIX)
    if "\\" in cleaned:
        msg = _("The Location URL must not contain a backslash.")
        raise FetchError(msg)
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        hostname = parsed.hostname
    except ValueError:  # for example an unclosed IPv6 bracket
        hostname = None
    if not hostname or parsed.scheme != "https":
        msg = _("The Location URL must use https: the token would otherwise be sent in cleartext.")
        raise FetchError(msg)
    if "@" in parsed.netloc:
        msg = _("The Location URL must not contain a user name or password; put the token in the Secret field.")
        raise FetchError(msg)
    if "?" in cleaned or "#" in cleaned:
        msg = _("The Location URL must not contain a query string or fragment.")
        raise FetchError(msg)
    return f"{cleaned}{API_SUFFIX}"


def pending_deletion(project: dict) -> bool:
    return bool(project.get("marked_for_deletion_at") or project.get("marked_for_deletion_on"))


class GitLabApi:

    def __init__(self, ctx):
        self.ctx = ctx
        self.base = gitlab_api_base(ctx.location)
        self.headers = {"PRIVATE-TOKEN": ctx.secret, "Accept": "application/json"}

    def get(self, path: str, params=None):
        return get_json(self.ctx, f"{self.base}{path}", params=params, headers=self.headers)

    def pages(self, path: str, params=None):
        """Keyset pages; GitLab builds Link headers from its external_url, which may differ from the Location URL."""
        try:
            yield from paginate_link(self.ctx, f"{self.base}{path}", params, max_pages=MAX_PAGES,
                                     headers=self.headers)
        except CrossOriginLink as exc:
            parts = urllib.parse.urlsplit(exc.url)
            msg = _("GitLab returned links for %(host)s; set the Location URL to that address.") % {
                "host": f"{parts.scheme}://{parts.netloc}",
            }
            raise FetchError(msg) from exc


class GitLabProjectsFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.api = GitLabApi(ctx)
        self.exclude_archived = bool((ctx.options or {}).get("exclude_archived"))

    def _project_params(self) -> dict:
        params = {"membership": "true", "per_page": PER_PAGE, "pagination": "keyset", "order_by": "id",
                  "sort": "asc"}
        if self.exclude_archived:
            params["archived"] = "false"
        return params

    def _wanted(self, project) -> bool:
        # Archived projects are left out by the archived=false parameter when excluded
        if not isinstance(project, dict) or project.get("id") is None or not project.get("name"):
            return False
        return not pending_deletion(project)

    def check(self) -> CheckResult:
        user = self.api.get("/user")
        if not isinstance(user, dict) or user.get("id") is None:
            msg = _("GitLab returned an unexpected response for the current user.")
            raise FetchError(msg)
        first_page = self.api.get("/projects", params=self._project_params())
        visible = [p for p in first_page if self._wanted(p)] if isinstance(first_page, list) else []
        return CheckResult(visible=len(visible))

    def discover(self) -> list[DiscoveredRecord]:
        return [self._record(project) for project in self.api.pages("/projects", self._project_params())
                if self._wanted(project)]

    @staticmethod
    def _record(project: dict) -> DiscoveredRecord:
        project_id = str(project["id"])
        name = str(project["name"])
        path_with_namespace = str(project.get("path_with_namespace") or "")
        namespace = project.get("namespace") if isinstance(project.get("namespace"), dict) else {}
        full_path = str(namespace.get("full_path") or "")
        description = str(project.get("description") or "")
        topics = [str(t) for t in project.get("topics") or [] if isinstance(t, str) and t.strip()]
        return DiscoveredRecord(
            vendor_id=project_id,
            vendor_name=name,
            kind=RecordKind.ASSET,
            asset_name=name,
            fallback_asset_name=path_with_namespace,
            description=description,
            organization_name=full_path,
            tags=tuple(f"gitlab:{t}" for t in topics),
            attributes={
                "PROJECT_ID": project_id,
                "PATH_WITH_NAMESPACE": path_with_namespace,
                "NAMESPACE": full_path,
                "NAMESPACE_KIND": str(namespace.get("kind") or ""),
                "WEB_URL": str(project.get("web_url") or ""),
                "DESCRIPTION": description[:ATTRIBUTE_VALUE_MAX],
                "DEFAULT_BRANCH": str(project.get("default_branch") or ""),
                "ARCHIVED": bool(project.get("archived")),
                "TOPICS": ",".join(topics)[:ATTRIBUTE_VALUE_MAX],
            },
        )
