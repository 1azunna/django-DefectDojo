# Cobalt.io connector fixtures

Doc-derived, not recorded. docs.cobalt.io/api answered 429 when read on 2026-12-09 and its generated v2 reference is
not in Cobalt's public docs repository, so the shapes follow the readable pages of that repository
(https://github.com/cobalthq/cobalt-product-public-docs, `content/en/Cobalt-API/`: `_index.md`,
`get-organization-token.md`, `get-findings.md`, accessed 2026-12-09: `{"data": [{"resource": {...}, "links": {"ui":
{"url": ...}}}], "pagination": {"next_page": "/findings?cursor=...", "prev_page": ...}}`, the finding resource fields)
and the removed OSS importer's fixtures (`unittests/scans/api_cobalt/` at 6156006d0^: the asset `resource.id` /
`resource.title`, the finding states). Organization, asset, pentest and finding IDs are placeholders in Cobalt's
`<prefix>_<id>` style, the hosts are `example.com` names, the `links.ui.url` values are placeholder
`https://api.cobalt.io/links/...` paths, and no real token is used (the organization tokens start with `EXAMPLE-`).

| File | Follows |
|---|---|
| `orgs.json` | `GET /orgs` (API token only): two organizations, each `resource` {`id`, `name`, `token`} |
| `orgs_anonymous.json` | the same listing as an anonymous caller would get it: no organization |
| `assets_alpha_page1.json`, `assets_alpha_page2.json` | `GET /assets` with the alpha organization's `X-Org-Token`, cursor-paged (`pagination.next_page` `/assets?cursor=YXNzZXRzLTI&limit=2`) |
| `assets_beta.json` | `GET /assets` of the beta organization, one page |
| `findings_page1.json`, `findings_page2.json`, `findings_empty.json` | `GET /findings?asset=as_Web0001` (field names as get-findings.md; `asset_id` on every finding; cursor `ZmluZGluZ3MtMg` to page 2) |
| `error_unauthorized.json` | a 401 body; placeholder text (Cobalt's error format is in the unread v2 reference) |

Severities high, medium and informational map to High, Medium and Info; states need_fix, check_fix and new. The
cursor is the only value the connector reads from `next_page`: it sends its own request, with its own `limit` and
`asset`, to the configured host.
