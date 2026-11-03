"""SonarQube connector parser: delegates to the OSS SonarQubeApiImporter with per-connector options."""
from django.conf import settings

from dojo.pro import hooks
from dojo.pro.connectors.fetchers.base import FetchError
from dojo.tools.api_sonarqube.importer import SonarQubeApiImporter

SCAN_SONARQUBE_API = "SonarQube API Import"
OSS_ISSUE_TYPES = {"VULNERABILITY", "BUG", "CODE_SMELL"}
# /api/issues/search and /api/hotspots/search refuse any page that ends past this result, and the OSS client stops
# there without warning (max_page = 100 at 100 per page). A total of exactly 10,000 is complete.
RESULT_CAP = 10_000


class SonarQubeConnectorParser:
    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_scan_types(self):
        return [SCAN_SONARQUBE_API]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_SONARQUBE_API

    def get_description_for_scan_types(self, scan_type):
        return (
            "SonarQube findings can be directly imported using the SonarQube API. An API Scan Configuration has "
            "to be setup in the Product."
        )

    def requires_file(self, scan_type):
        return False

    def requires_tool_type(self, scan_type):
        return "SonarQube"

    def api_scan_configuration_hint(self):
        return (
            "the field <b>Service key 1</b> has to be set with the SonarQube project key. <b>Service key 2</b> "
            "can be used for the Organization ID if using SonarCloud."
        )

    def _has_issue_types(self, test) -> bool:
        config = getattr(test, "api_scan_configuration", None)
        if not config:
            product = getattr(getattr(test, "engagement", None), "product", None)
            if product:
                sqqs = product.product_api_scan_configuration_set.filter(
                    tool_configuration__tool_type__name="SonarQube",
                )
                if sqqs.count() == 1:
                    config = sqqs.first()
        if not config or not getattr(config, "tool_configuration", None):
            return False
        extras = config.tool_configuration.extras or ""
        has_explicit_types = False
        for raw in extras.split("|"):
            part = raw.strip()
            if not part.startswith("OrgID=") and part:
                has_explicit_types = True
                types = {t.strip() for t in part.split(",") if t.strip()}
                if types & OSS_ISSUE_TYPES:
                    return True
        if not has_explicit_types:
            # When options contains "hotspots", the user configured issue types and chose no OSS types (hotspots only).
            # For a legacy connector (no "hotspots" in options), empty extras defaults to importing vulnerabilities.
            return "hotspots" not in self.options
        return False

    @staticmethod
    def _total(client, endpoint: str, params: dict) -> int:
        response = client.session.get(
            url=f"{client.sonar_api_url}/{endpoint}",
            params={**params, "p": 1, "ps": 1},
            headers=client.default_headers,
            timeout=settings.REQUESTS_TIMEOUT,
        )
        total = None
        if response.ok:
            try:
                total = (response.json().get("paging") or {}).get("total")
            except (ValueError, AttributeError):
                total = None
        if not isinstance(total, int) or isinstance(total, bool):
            msg = f"SonarQube /api/{endpoint} returned HTTP {response.status_code} without a result count."
            raise FetchError(msg, status=response.status_code)
        return total

    def _check_result_cap(self, test, *, issues: bool, hotspots: bool) -> None:
        """In a strict pull, refuse a project whose issues or hotspots the OSS client would silently truncate."""
        if not (issues or hotspots):
            return
        client, config = SonarQubeApiImporter.prepare_client(test)
        organization = config.service_key_2 or None
        if config.service_key_1:
            component = client.get_project(config.service_key_1, organization=organization, branch=test.branch_tag)
        else:
            component = client.find_project(
                test.engagement.product.name, organization=organization, branch=test.branch_tag,
            )
        # The same filters as SonarQubeAPI.find_issues / find_hotspots; resolved issues count too, because the
        # OSS client pages through them and drops them only afterwards.
        scope = {}
        if test.branch_tag:
            scope["branch"] = test.branch_tag
        if organization or client.org_id:
            scope["organization"] = organization or client.org_id
        if issues:
            types = client.extras if client.extras is not None else "VULNERABILITY"
            total = self._total(client, "issues/search", {"componentKeys": component["key"], "types": types, **scope})
            if total > RESULT_CAP:
                msg = (
                    f"This project has {total:,} issues of the selected types; SonarQube's API returns at most "
                    "10,000, so the sync stopped rather than close the rest. Select fewer issue types for this "
                    "connector."
                )
                raise FetchError(msg)
        if hotspots:
            total = self._total(client, "hotspots/search", {"projectKey": component["key"], **scope})
            if total > RESULT_CAP:
                msg = (
                    f"This project has {total:,} security hotspots; SonarQube's API returns at most 10,000, so the "
                    "sync stopped rather than close the rest. Clear Security Hotspots in this connector's Security "
                    "Issue Types."
                )
                raise FetchError(msg)

    def get_findings(self, scan_file, test):
        importer = SonarQubeApiImporter()
        findings = []
        has_issue_types = self._has_issue_types(test)

        import_hotspots = self.options.get("hotspots")
        if import_hotspots is None:
            import_hotspots = getattr(settings, "SONARQUBE_API_PARSER_HOTSPOTS", True)

        # Strict (connector) pulls only: the reimporter parses before it matches or closes anything, so raising here
        # closes nothing. A plain OSS API import keeps its silent 10,000-result truncation.
        if hooks.api_pull_is_strict():
            self._check_result_cap(test, issues=has_issue_types, hotspots=bool(import_hotspots))

        if has_issue_types:
            issues = importer.import_issues(test)
            if issues:
                findings.extend(issues)

        if import_hotspots:
            hotspots = importer.import_hotspots(test)
            if hotspots:
                findings.extend(hotspots)

        return findings
