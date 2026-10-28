"""SonarQube connector parser: delegates to the OSS SonarQubeApiImporter with per-connector options."""
from django.conf import settings

from dojo.tools.api_sonarqube.importer import SonarQubeApiImporter

SCAN_SONARQUBE_API = "SonarQube API Import"
OSS_ISSUE_TYPES = {"VULNERABILITY", "BUG", "CODE_SMELL"}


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

    def get_findings(self, scan_file, test):
        importer = SonarQubeApiImporter()
        findings = []

        if self._has_issue_types(test):
            issues = importer.import_issues(test)
            if issues:
                findings.extend(issues)

        import_hotspots = self.options.get("hotspots")
        if import_hotspots is None:
            import_hotspots = getattr(settings, "SONARQUBE_API_PARSER_HOTSPOTS", True)

        if import_hotspots:
            hotspots = importer.import_hotspots(test)
            if hotspots:
                findings.extend(hotspots)

        return findings
