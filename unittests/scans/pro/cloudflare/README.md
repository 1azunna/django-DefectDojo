# Cloudflare connector fixtures

Doc-derived (hand-built from Cloudflare's public API reference), not recorded. Every file follows the response
example of the page listed for it, with placeholder IDs, `example.com`/`example.org` zones and no real token. The
error messages ("Invalid API Token", "Authentication error") are placeholders in the documented `errors[]` shape; the
reference documents the shape, not the text or the HTTP status.

| File | Follows |
|---|---|
| `token_verify.json` | https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/ |
| `error_invalid_token.json` | the `errors[]` envelope on the same page |
| `error_success_false.json` | the `errors[]` / `success` envelope on https://developers.cloudflare.com/api/resources/security_center/subresources/insights/methods/list/ |
| `accounts.json` | https://developers.cloudflare.com/api/resources/accounts/methods/list/ (`result`, `result_info`) |
| `zones.json` | https://developers.cloudflare.com/api/resources/zones/methods/list/ (`result`, `result_info`) |
| `insights_page1.json`, `insights_page2.json` | https://developers.cloudflare.com/api/resources/security_center/subresources/insights/methods/list/ (`result.count`, `result.issues`, `result.page`, `result.per_page`; no `result_info`) |

The two insights pages hold `count` 4 at `per_page` 2, an exact multiple, so only the reported total can stop the
listing after page 2. Insight 0003 is `status: resolved`; insight 0004 has no `payload.zone_tag` (an account-level
insight).
