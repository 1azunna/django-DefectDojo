# SonarQube connector fixtures

Doc-derived (hand-built from SonarQube's public Web API reference and its open-source web service definitions,
accessed 2026-12-08), not recorded. Every file follows the documented response shape of the endpoint listed for it,
with placeholder project keys (`mock-project-*`), the organization `mock-org`, `example.com` authors and no real
token. The error message ("Insufficient privileges") is a placeholder in the documented `errors[].msg` shape.

| File | Follows |
|---|---|
| `authentication_validate.json`, `authentication_invalid.json` | `GET api/authentication/validate` (`{"valid": ...}`), SonarQube Web API reference (https://docs.sonarsource.com/sonarqube-server/latest/extension-guide/web-api/, in-product at `<server>/web_api/api/authentication/validate`) |
| `users_current.json`, `users_current_anonymous.json` | `GET api/users/current` (`isLoggedIn` true with the user's `login`, `name`, `groups`, `permissions`; an anonymous caller gets `isLoggedIn: false` and `permissions` only), SonarQube Web API reference (in-product at `<server>/web_api/api/users/current`, present since SonarQube 5.2, accessed 2026-12-09). The connector's credential check reads it (review fix 2026-12-09: `api/authentication/validate` answers `valid: true` for an anonymous caller when authentication is not forced, and SonarQube 9.9 ignores a bearer header). |
| `components_page1.json`, `components_page2.json` | `GET api/components/search` with `qualifiers=TRK` (`paging.pageIndex/pageSize/total`, `components[].key/name/qualifier/project/organization`) |
| `issues_page1.json`, `issues_page2.json`, `issues_empty.json` | `GET api/issues/search` (https://github.com/SonarSource/sonarqube/blob/master/server/sonar-webserver-webapi/src/main/java/org/sonar/server/issue/ws/SearchAction.java and its `search-example.json`: `paging`, `issues[].key/rule/severity/component/project/line/status/message/type/tags/creationDate/impacts`) |
| `hotspots_page1.json`, `hotspots_empty.json` | `GET api/hotspots/search` (https://github.com/SonarSource/sonarqube/blob/master/server/sonar-webserver-webapi/src/main/java/org/sonar/server/hotspot/ws/SearchAction.java and its `search-example.json`: `paging`, `hotspots[].key/component/project/securityCategory/vulnerabilityProbability/status/line/message/ruleKey/creationDate`) |
| `error_unauthorized.json` | the `errors[].msg` envelope SonarQube returns with 401/403 |

The two issue pages hold `paging.total` 3 at page size 2, so only the reported total stops the listing after page 2.
Issue 0001 is a BLOCKER vulnerability, 0002 a MAJOR bug with status CONFIRMED, 0003 a MINOR code smell; hotspot 0001
has `vulnerabilityProbability` HIGH.
