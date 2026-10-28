# DefectDojo Pro Implementation Progress

| Feature | Area | Priority | Status | Commit | Tests | Notes |
|---------|------|----------|--------|--------|-------|-------|
| Estimates settings entry | analytics | P1 | done | fb1bed52f | `./run-pro-unittest.sh quick unittests.pro.test_shell_nav` (18 passed) | None |
| Insights charts in reports | analytics | P1 | done | 3a4042fc0 | `./run-pro-unittest.sh quick unittests.pro.test_reporting_charts unittests.pro.test_insights_queries` (27 passed) | None |
| TV wall: scene and layouts in one rotation | analytics | P1 | done | a4acb9b67 | `./run-pro-unittest.sh quick unittests.pro.test_dashboards_views unittests.pro.test_command_center_scene` (44 passed) | None |
| Widget settings dialog | analytics | P1 | done | 913e5445a | `./run-pro-unittest.sh quick unittests.pro.test_dashboards_layouts unittests.pro.test_dashboards_widgets unittests.pro.test_dashboards_views` (64 passed) | None |
| Widget report blocks | analytics | P1 | done | b707d5d07 | `./run-pro-unittest.sh quick unittests.pro.test_reporting_widgets` (9 passed) | None |
| Finding risk fields in the REST API | prioritization | P1 | done | 633d7af26 | `./run-pro-unittest.sh quick unittests.pro.test_prioritization_api` (5 passed) | None |
| Merge actions, manual membership, hand back | remediation | P1 | done | c42bf945b | `./run-pro-unittest.sh quick unittests.pro.test_remediation_engine unittests.pro.test_remediation_views unittests.pro.test_remediation_merge` (45 passed) | None |
| Regroup after a risk recalculation | remediation | P1 | done | 2217e2af3 | `./run-pro-unittest.sh quick unittests.pro.test_remediation_engine unittests.pro.test_hooks_import_scope` (21 passed) | None |
| Delivery sweep and housekeeping | rules | P1 | done | e3fb3568c | `./run-pro-unittest.sh quick unittests.pro.test_rules_egress unittests.pro.test_rules_views` (25 passed) | None |
| Slack and Microsoft Teams egress | rules | P1 | done | 3766cbc22 | `./run-pro-unittest.sh quick unittests.pro.test_rules_egress` (21 passed) | None |
| Jira egress (Create a JIRA Issue) | rules | P1 | done | 5a82dbe4f | `./run-pro-unittest.sh quick unittests.pro.test_rules_egress` (29 passed) | None |
| Connector framework: native finding connectors | connectors | P1 | done | 4b6817c95 | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_upstream unittests.pro.test_connectors_review unittests.pro.test_connectors_framework` (60 passed) | None |
| Record remap: Move / Start Fresh | connectors | P1 | done | e9856ba55 | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_remap` (11 passed) | None |
| Auto-mapping and asset creation | connectors | P1 | done | 275e81941 | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_automap` (11 passed) | None |
| Records table parity | connectors | P1 | done | 485f651ae | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_records_parity unittests.pro.test_connectors_upstream` (88 passed across connector suites) | None |
| Connector framework: asset connectors | connectors | P1 | done | 675963388 | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_assets` (124 passed across all connector suites) | None |
| Partial-failure guard for API pulls | connectors | P1 | done | 5ce0c3d7e | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_partial_failure` (4 passed; 132 passed in `unittests.test_import_reimport`) | None |
| SonarQube connector | connectors | P1 | done | 3db359e4d | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_sonarqube` (10 passed; 64 passed across connector suites) | None |
| GitHub connectors | connectors | P1 | done | 89c41dd67 | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_github` (18 passed; 156 passed across connector suites) | None |
| Finding-change events and cascades | rules | P2 | done | fd3afb294 | `./run-pro-unittest.sh quick unittests.pro.test_rules_triggers` (19 passed; 114 passed across rules suites) | None |
| Wiz connector | connectors | P1 | done | 2bb651809 | `./run-pro-unittest.sh connectors unittests.pro.test_connectors_wiz` (11 passed; 157 passed across all connector suites) | None |



