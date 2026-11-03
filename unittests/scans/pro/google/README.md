# Google Cloud connector fixtures

Doc-derived (hand-built from Google's public API references), not recorded. Every id, project, folder, token,
host name and CVE is a placeholder. The service account key used by the tests is generated in the test, never stored.

| File | Follows |
|---|---|
| `token.json` | OAuth 2.0 token response for a service-account JWT assertion, https://developers.google.com/identity/protocols/oauth2/service-account#httprest |
| `token_invalid_grant.json` | the token endpoint's `invalid_grant` error, https://developers.google.com/identity/protocols/oauth2/service-account#error-codes |
| `scc_findings_page1.json` | `GET /v2/{parent}/sources/-/locations/global/findings` (ListFindingsResponse with `listFindingsResults`, `nextPageToken`, `totalSize`), https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources.locations.findings/list; Finding and Resource (`gcpMetadata.project`, `projectDisplayName`, `folders[]` nearest first) as in https://cloud.google.com/security-command-center/docs/reference/rest/v2/ListFindingsResponse#resource |
| `scc_findings_page2.json` | the same endpoint, last page (no `nextPageToken`); one organization-level finding with no project |
| `artifact_occurrences_page1.json` | `GET /v1/projects/{project}/occurrences` (`occurrences`, `nextPageToken`), https://cloud.google.com/artifact-analysis/docs/reference/rest/v1/projects.occurrences/list; VulnerabilityOccurrence as in https://cloud.google.com/artifact-analysis/docs/reference/rest/v1/projects.occurrences#vulnerabilityoccurrence |
| `artifact_occurrences_page2.json` | the same endpoint, last page; one occurrence without `packageIssue` |
| `crm_organization.json` | `GET /v3/organizations/{id}`, https://cloud.google.com/resource-manager/reference/rest/v3/organizations/get |
| `crm_folders_org.json`, `crm_folders_engineering.json` | `GET /v3/folders?parent=...` (`folders`, one `DELETE_REQUESTED`), https://cloud.google.com/resource-manager/reference/rest/v3/folders/list |
| `crm_projects_org.json`, `crm_projects_engineering_page1.json`, `crm_projects_engineering_page2.json`, `crm_projects_payments.json` | `GET /v3/projects?parent=...` (`projects`, `nextPageToken`), https://cloud.google.com/resource-manager/reference/rest/v3/projects/list |
| `crm_empty.json` | a list call with no results, which returns an empty object (same pages) |
| `crm_projects_search.json` | `GET /v3/projects:search?query=state:ACTIVE`, https://cloud.google.com/resource-manager/reference/rest/v3/projects/search |
| `crm_project_example_app.json` | `GET /v3/projects/{id}`, https://cloud.google.com/resource-manager/reference/rest/v3/projects/get |
| `error_service_disabled.json` | a 403 whose `error.details[]` holds an ErrorInfo with reason `SERVICE_DISABLED`, https://cloud.google.com/apis/design/errors#error_info |
| `error_access_not_configured.json` | the older 403 shape with `error.errors[].reason` `accessNotConfigured`, https://cloud.google.com/apis/design/errors#http_mapping |
| `error_permission_denied.json` | a 403 `PERMISSION_DENIED` without a reason, https://cloud.google.com/apis/design/errors#http_mapping |
