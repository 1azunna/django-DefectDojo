# Bugcrowd connector fixtures

Doc-derived, not recorded. Bugcrowd's API reference pages (docs.bugcrowd.com/api/reference/, /errors/, /pagination/,
/rate-limits/) answered 404 when read on 2026-12-09 and the 1.4.1 reference page has no endpoint content, so the shapes
follow Bugcrowd's readable API pages (https://docs.bugcrowd.com/api/getting-started/,
https://docs.bugcrowd.com/api/usage/, https://docs.bugcrowd.com/api/headers/, accessed 2026-12-09: JSON:API documents,
`page[limit]`/`page[offset]`, relationship `meta.count`/`meta.total_hits`, `include=target` resources in `included`)
and the submission items of the removed OSS importer's fixture (`unittests/scans/api_bugcrowd/bugcrowd_one.json` at
6156006d0^). Organization, program, target and submission IDs are placeholder UUIDs, the hosts are `example.com`
names, and no real token is used.

| File | Follows |
|---|---|
| `organizations.json` | `GET /organizations`: the token's organization (`type` `organization`, `id`, `attributes.name`) |
| `organizations_anonymous.json` | the same listing as an anonymous caller would get it: no organization |
| `programs_page1.json`, `programs_page2.json` | `GET /programs` paged by `page[limit]`/`page[offset]` (`meta.total_hits` 3; `attributes.code`, `attributes.name`) |
| `submissions_page1.json`, `submissions_page2.json`, `submissions_empty.json` | `GET /submissions?filter[program]=alpha-web&filter[duplicate]=false&include=target&sort=submitted-asc` (`meta.total_hits` 3; attribute names as the removed OSS fixture; `relationships.program.data`, `relationships.target.data`; the targets in `included`) |
| `error_unauthorized.json` | a JSON:API 401 body (`errors[]`); placeholder text |

The two submission pages hold `meta.total_hits` 3 at page size 2, so only the reported total stops the listing after
page 2. `links.next` is present (as Bugcrowd sends it) and is never followed: the connector asks for the next offset of
its own request on the configured host. Severities 1 (unresolved), 3 (triaged) and 5 (new) map to Critical, Medium and
Info.
