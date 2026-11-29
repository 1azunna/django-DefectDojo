"""
The External Tools page's registry: DefectDojo-maintained, openly available ways to get findings into and out of
this instance.

Owner decision (2026-11-29): only tools DefectDojo itself maintains are listed, so the page never vouches for
third-party code, and Pro's proprietary binaries (Universal Importer, DefectDojo CLI) are never offered or linked.
The registry is static: the page makes no outbound request (no release lookups), and examples carry placeholders,
never the viewer's API token. Each entry was checked against its public repository (owner, licence, latest
release); the sources and dates are in connectors-import.md "External Tools page".
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from django.utils.translation import gettext_lazy as _

MAINTAINER_DEFECTDOJO = "DefectDojo"
# The GitHub organization that holds DefectDojo's own repositories
DEFECTDOJO_GITHUB_ORG = "DefectDojo"
# Placeholders the examples use in place of real values
PLACEHOLDER_URL = "https://defectdojo.example.com"
PLACEHOLDER_TOKEN = "YOUR_API_KEY"  # noqa: S105 -- a placeholder, not a credential


@dataclass(frozen=True)
class Snippet:
    label: object
    code: str


@dataclass(frozen=True)
class ExternalTool:
    key: str
    name: object
    icon: str  # Font Awesome classes
    description: object
    maintainer: str
    repository_url: str
    docs_url: str
    license: str
    works_with: object
    snippets: tuple[Snippet, ...] = ()
    note: object = ""


_REST_IMPORT = f"""curl -X POST "{PLACEHOLDER_URL}/api/v2/import-scan/" \\
  -H "Authorization: Token {PLACEHOLDER_TOKEN}" \\
  -F "scan_type=Trivy Scan" \\
  -F "file=@trivy.json" \\
  -F "auto_create_context=true" \\
  -F "product_type_name=My Organization" \\
  -F "product_name=My Asset" \\
  -F "engagement_name=CI/CD\""""

_REST_REIMPORT = f"""curl -X POST "{PLACEHOLDER_URL}/api/v2/reimport-scan/" \\
  -H "Authorization: Token {PLACEHOLDER_TOKEN}" \\
  -F "scan_type=Trivy Scan" \\
  -F "file=@trivy.json" \\
  -F "auto_create_context=true" \\
  -F "product_type_name=My Organization" \\
  -F "product_name=My Asset" \\
  -F "engagement_name=CI/CD" \\
  -F "close_old_findings=true\""""

_REST_EXPORT = f"""curl -G "{PLACEHOLDER_URL}/api/v2/findings/" \\
  -H "Authorization: Token {PLACEHOLDER_TOKEN}" \\
  --data-urlencode "active=true" \\
  --data-urlencode "severity=Critical" \\
  --data-urlencode "limit=100\""""

_ACTION_STEP = f"""- name: Import into DefectDojo
  # v1.0.0, pinned to its commit so a moved tag cannot change what runs with your secrets
  uses: DefectDojo/defectdojo-action@19cdb2252df096dde1757c6c4e13158dda922311
  with:
    defectdojo-url: {PLACEHOLDER_URL}
    api-token: ${{{{ secrets.DEFECTDOJO_API_TOKEN }}}}
    file: trivy.json
    scan-type: Trivy Scan
    fail-on: critical"""

_MCP_CLAUDE_CODE = f"""claude mcp add defectdojo \\
  --env DEFECTDOJO_URL={PLACEHOLDER_URL} \\
  --env DEFECTDOJO_API_KEY={PLACEHOLDER_TOKEN} \\
  -- uvx defectdojo-mcp-server"""

# --help is answered before the server reads DEFECTDOJO_URL or DEFECTDOJO_API_KEY, so the check needs neither
_MCP_CHECK = "uvx defectdojo-mcp-server --help"

TOOLS: tuple[ExternalTool, ...] = (
    ExternalTool(
        key="rest_api",
        name=_("REST API (import and export)"),
        icon="fa-solid fa-file-arrow-up",
        description=_("The open-source way to do what Pro's Universal Importer and DefectDojo CLI do: send a scan "
                      "report from a pipeline, a script or a terminal with any HTTP client, and pull findings back "
                      "out as JSON. With auto_create_context the organization, asset and engagement are created the "
                      "first time they are named, and reimporting into the same test closes the findings a scan no "
                      "longer reports."),
        maintainer=MAINTAINER_DEFECTDOJO,
        repository_url="https://github.com/DefectDojo/django-DefectDojo",
        docs_url="https://docs.defectdojo.com/automation/api/api-v2-docs/",
        license="BSD-3-Clause",
        works_with=_("Built into this instance"),
        snippets=(
            Snippet(_("Import a scan report"), _REST_IMPORT),
            Snippet(_("Reimport into the same test"), _REST_REIMPORT),
            Snippet(_("Export active critical findings"), _REST_EXPORT),
        ),
        note=_("Pro CLI binaries are not distributed with the open-source build."),
    ),
    ExternalTool(
        key="github_action",
        name=_("DefectDojo GitHub Action"),
        icon="fa-brands fa-github",
        description=_("DefectDojo's official GitHub Action imports a scan report at the end of a workflow job. It "
                      "names the asset after the repository and the engagement after the branch, reimports into "
                      "the same test on every run, records the build, branch and commit, and can fail the job at a "
                      "severity you choose. Store the API key as a repository secret."),
        maintainer=MAINTAINER_DEFECTDOJO,
        repository_url="https://github.com/DefectDojo/defectdojo-action",
        docs_url="https://github.com/DefectDojo/defectdojo-action#readme",
        license="BSD-3-Clause",
        works_with=_("Community Edition and Pro"),
        snippets=(Snippet(_("Workflow step"), _ACTION_STEP),),
    ),
    ExternalTool(
        key="mcp_server",
        name=_("DefectDojo MCP Server"),
        icon="fa-solid fa-robot",
        description=_("DefectDojo's official open-source Model Context Protocol server runs on your machine and lets "
                      "AI assistants such as Claude, Cursor and VS Code read this instance through the REST API, "
                      "with the API key's permissions. It is read-only unless you turn write tools on. The package "
                      "is defectdojo-mcp-server; a package named defectdojo-mcp is an unrelated project."),
        maintainer=MAINTAINER_DEFECTDOJO,
        repository_url="https://github.com/DefectDojo/defectdojo-mcp",
        docs_url="https://github.com/DefectDojo/defectdojo-mcp#readme",
        license="BSD-3-Clause",
        works_with=_("Community Edition and Pro"),
        snippets=(
            Snippet(_("Check that it starts"), _MCP_CHECK),
            Snippet(_("Add it to Claude Code"), _MCP_CLAUDE_CODE),
        ),
        note=_("Keep the real API key in an environment variable or your secret store, never in a script or "
               "file you commit: for example, pass ${DEFECTDOJO_API_KEY} from your shell instead of YOUR_API_KEY."),
    ),
)


def _check_url(tool: ExternalTool, url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        msg = f"External tool {tool.key!r}: {url!r} is not an https URL"
        raise ValueError(msg)
    # Any userinfo, even an empty one ("https://@host/"), is refused: urlsplit reports it as "" (falsy)
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        msg = f"External tool {tool.key!r}: {url!r} carries credentials"
        raise ValueError(msg)


def validate_tools(tools: tuple[ExternalTool, ...]) -> tuple[ExternalTool, ...]:
    """
    Refuse any entry the page must not show: a tool DefectDojo does not maintain, a repository URL that is not exactly
    https://github.com/DefectDojo/<repository>, or a link that is not plain https or carries userinfo (even empty).
    """
    for tool in tools:
        if tool.maintainer != MAINTAINER_DEFECTDOJO:
            msg = f"External tool {tool.key!r} is not maintained by DefectDojo"
            raise ValueError(msg)
        _check_url(tool, tool.repository_url)
        _check_url(tool, tool.docs_url)
        repository = urlsplit(tool.repository_url)
        # Exactly https://github.com/DefectDojo/<repository>: two path segments, no port, query or fragment
        segments = repository.path.split("/")[1:] if repository.path.startswith("/") else []
        if (repository.netloc != "github.com" or len(segments) != 2 or segments[0] != DEFECTDOJO_GITHUB_ORG
                or not segments[1] or repository.query or repository.fragment):
            msg = (f"External tool {tool.key!r}: its repository is not https://github.com/{DEFECTDOJO_GITHUB_ORG}/"
                   "<repository>")
            raise ValueError(msg)
    return tools


def registered_tools() -> tuple[ExternalTool, ...]:
    return validate_tools(TOOLS)
