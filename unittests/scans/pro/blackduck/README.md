# Black Duck connector fixtures

Doc-derived, not recorded. Black Duck's REST API reference (documentation.blackduck.com) redirected to the site root
when read on 2026-12-09, so the shapes follow Black Duck's open-source REST client
(https://github.com/blackducksoftware/hub-rest-api-python, `blackduck/Authentication.py` and `blackduck/Client.py`,
accessed 2026-12-09) and the vulnerable-component items of the removed OSS importer's fixture
(`unittests/scans/api_blackduck/many_vulns.json` at 6156006d0^). Project, version and component IDs are placeholder
UUIDs, the host is `blackduck.example.com`, and no real token is used (the test's API token is the base64 of two
all-zero/all-one UUIDs).

| File | Follows |
|---|---|
| `tokens_authenticate.json` | `POST api/tokens/authenticate` (`bearerToken`, `expiresInMilliseconds`), Authentication.py |
| `projects_page1.json`, `projects_page2.json` | `GET api/projects` paged by `limit`/`offset` (`totalCount`, `items[].name`, `items[]._meta.href`) |
| `projects_search_alpha.json` | `GET api/projects?q=name:Alpha Service`: "Alpha Service Legacy" and "Alpha Service" (only the second is an exact match) |
| `versions.json`, `versions_unreleased.json` | `GET api/projects/<id>/versions` (`items[].versionName`, `phase`, `_meta.href`); the first has a RELEASED version, the second (three versions, two pages at page size 2) has none |
| `vulnerable_bom_page1.json`, `vulnerable_bom_page2.json`, `vulnerable_bom_empty.json` | `GET api/projects/<id>/versions/<id>/vulnerable-bom-components` with the bill-of-materials-6 media type (`totalCount`, `items[].componentVersion/componentName/componentVersionName/componentVersionOriginId/vulnerabilityWithRemediation`) |
| `error_unauthorized.json` | a 401 body (`errorMessage`, `errorCode`); placeholder text |

The two component pages hold `totalCount` 3 at page size 2, so only the reported total stops the listing after page 2.
BDSA-2021-2909 appears in two components (cdr/code-server MEDIUM, microsoft/vscode CRITICAL), so their findings differ
only by the component part of `unique_id_from_tool`; CVE-2021-23337 in lodash is HIGH with remediation status
NEEDS_REVIEW.
