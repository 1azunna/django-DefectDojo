# Edgescan connector fixtures

Doc-derived, not recorded. The shapes follow Edgescan's API Guide v1.3 (https://live-cdn.edgescan.com/docs/api-guide-latest.pdf,
PDF created 2019-09-17, read 2026-12-09: `GET /api/v1/assets.json` and `GET /api/v1/vulnerabilities.json` answer
`{"total": n, "count": m, "assets" | "vulnerabilities": [...]}`, asset and vulnerability IDs are integers, `c[asset_id]`
and `c[status]` filters) and the removed OSS importer's fixture (`unittests/scans/api_edgescan/one_vuln.json` at
6156006d0^: `asset_id`, `cwes`, `cves`, `cvss_vector`, `cvss_version`, `description`, `remediation`, the
`date_opened` format). Hosts are `example.com` names or documentation addresses (192.0.2.0/24), IDs and CVE numbers
are placeholders, and no real token is used.

| File | Follows |
|---|---|
| `assets_page1.json`, `assets_page2.json` | `GET /api/v1/assets.json?l=2&o=0` and `o=2`: three assets (60, 61, 62), `total` 3 |
| `assets_anonymous.json` | the same listing as a caller the server does not know might get it: no asset |
| `vulnerabilities_page1.json`, `vulnerabilities_page2.json` | `GET /api/v1/vulnerabilities.json?c[asset_id]=60&c[status]=open`, `l=2`, `o=0` and `o=2`: three open vulnerabilities of asset 60 |
| `vulnerabilities_empty.json` | the same listing with no vulnerability |
| `error_forbidden.json` | a 403 body; placeholder text (the guide says only "Explanation of authorization failure") |

Severities 4, 3 and 1 map to High, Medium and Info.
