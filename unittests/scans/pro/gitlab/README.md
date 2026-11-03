# GitLab REST API fixtures

Doc-derived (hand-built from the GitLab REST API reference), not recorded. Every ID, hostname, username and path is a
placeholder (`gitlab.example.com`, `example-group`, `mock-...`). Response headers (keyset `Link: <...>; rel="next"`,
rate-limit headers) are set by the tests, not stored here.

| File | Follows |
|---|---|
| `user.json` | `GET /api/v4/user`, https://docs.gitlab.com/api/users/#retrieve-the-current-user |
| `projects_page1.json` | `GET /api/v4/projects?membership=true&pagination=keyset&order_by=id&sort=asc`, first page (the test adds the `Link` header), https://docs.gitlab.com/api/projects/#list-all-projects and https://docs.gitlab.com/api/rest/#keyset-based-pagination; one project pending deletion with `marked_for_deletion_at` / `marked_for_deletion_on`, https://docs.gitlab.com/api/projects/#mark-a-project-for-deletion |
| `projects_page2.json` | the same listing, last page (no `Link: next`): a project in a user namespace (`namespace.kind` = `user`), an archived project and a second project pending deletion with `marked_for_deletion_on` only |
| `error_unauthorized.json` | the 401 body, https://docs.gitlab.com/api/rest/troubleshooting/#status-codes |

The 429 response the rate-limit test builds (`Retry later` as plain text, `Retry-After`, `RateLimit-Remaining: 0`)
follows https://docs.gitlab.com/security/rate_limits/ and
https://docs.gitlab.com/administration/settings/user_and_ip_rate_limits/#response-headers.
