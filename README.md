# MediaMarkt PL Flutter traffic capture (Frida)

Runtime capture of MediaMarkt PL (`pl.mediamarkt` v4.128.2) GraphQL traffic on a
non-rooted LAVA LXX504 (Android 15, arm64-v8a), using Frida Gadget.

## Result

The full header set of real GraphQL requests was recovered **from the app's own
memory** (Frida `Memory.scanSync`) while the app ran normally. mitmproxy
interception was attempted first and failed: the Flutter/Dart 3.13.7 TLS stack
would not trust the proxy CA (NVISO pattern miss, CA-store redirect, loopback
connect redirect, DNS rewrite — all failed; see `frida_log.txt`).

Endpoint: `https://mediamarkt.pl/api/v1/graphql`

Recovered operations:

- `ConsentLayer`
- `GetDisplayBasket`
- `GetUserProfile`
- `ProductRecommendationsGroupedByType`

**Approov:** the literal string `Approov-Token` exists in the app's Dart string
pool, but **no captured GraphQL request carried an `Approov-Token` header**.
There is no Approov token attached to these calls.

## Deliverables

| File | Contents |
| --- | --- |
| `graphql_requests.txt` | 4 operations, verbatim headers, query/variables, canonical header block |
| `summary.txt` | Outcome, failures, canonical block, cleanup record |
| `all_hosts2.txt` | Hosts observed; GraphQL host identified |
| `frida_log.txt` | Consolidated Frida log, all errors verbatim |
| `headers_verbatim.txt` | Raw header block |
| `frida_scan.log` | Raw memory-scan output (222 hits) used for extraction |
| `frida_jwt.log` | JWT/Bearer scan output |
| `capture.jsonl` | mitmproxy flow log (0 GraphQL; evidence of failed interception) |
| `mitmproxy2.log` | Proxy log (certificate-unknown handshakes) |

## Scripts

- `ca-redirect*.js` — redirect Dart CA-store reads to the mitmproxy CA
- `redirect-connect.js` / `dns-redirect*.js` — loopback redirects (did not work)
- `scan-mem.js` / `scan-jwt.js` — memory scanners that recovered the requests
- `net-log.js`, `trace-tls.js`, `file-log.js`, `log-ca-opens.js` — diagnostics
- `mms_dump_addon.py`, `sni_route.py`, `run_mitm.sh`, `stop_mitm.sh` — mitmproxy setup
- `disable-flutter-tls.js` — upstream NVISO script (failed on Dart 3.13.7)

## Scope / safety

Test account only. Browsing only; no orders, payments, or card data.
APKs, tool JARs, and extracted `libx/` are intentionally not committed.

## Cleanup

Device proxy reset (`http_proxy :0`), `adb reverse` removed, mitmproxy and Frida
stopped. The patched Frida build was still installed at the end of the run; the
original app should be reinstalled from the store.
