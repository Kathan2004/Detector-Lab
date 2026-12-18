# Live checks: build plan (agreed 17 Dec 2026)

Goal: let anyone see what Cloudflare (and Zscaler) actually do with a pattern or a request, not just what regex101 says.

Facts checked on 17 Dec 2026:
- A web page cannot read another site's response. `fetch(..., {mode:'no-cors'})` gives status 0 for both 200 and 403,
  and `mode:'cors'` fails the same way for both. api.cloudflare.com refuses browser preflights (400, no
  Access-Control-Allow-Origin). Zscaler OneAPI sends no Access-Control-Allow-Origin. So browser-only live checks are impossible.
- ZIA DLP regex rules (POST /dlpDictionaries/validateDlpPattern): no lookarounds, no backreferences, at most 256
  characters, `(?i)` accepted, `[class]{1,32}` followed by `[class]+` rejected while `{1,16}` and `+` pass.

## Part A: Cloudflare probe (Netlify Function, no credentials)
- `netlify/functions/probe.mjs`: the page sends {url, method, headers, body, placement of test string}; the function
  sends the request from Netlify and returns status, `cf-ray`, `cf-mitigated`, `server`, whether the body is a
  Cloudflare block or challenge page, and timing. Never returns the body.
- Abuse guard (required): only hosts that prove ownership. DNS TXT `_detector-lab.<host>` = `verify=<token>` where
  token = HMAC(secret, host) shown in the UI. Plus: https only, no private/loopback/link-local IPs after DNS
  resolution (SSRF), max 10 requests per host per minute, body max 8 KB, 10 s timeout, no redirects followed.
- The probe comes from Netlify's IPs, not the user's network: say so in the UI (bot score and IP reputation can differ).
- CSP: `connect-src 'self'` only for this; update `scripts/build.mjs` (it fails on fetch today: allow exactly one
  call site to `/.netlify/functions/probe`) and the header text "Nothing is sent anywhere" for that tab.
- Tests: function unit tests (SSRF blocklist, TXT check, rate limit) without network.

## Part B: in-browser emulators (no network)
- Cloudflare tab: paste a rule expression and a sample request; evaluate a subset of the Rules language
  (`http.host`, `http.request.uri`, `.uri.path`, `.uri.query`, `http.request.full_uri`, `http.user_agent`,
  `http.request.method`, `http.request.headers["x"]`, operators eq ne contains matches in, `lower()`, `url_decode()`,
  and or not, parentheses). Show which value each field had (path without query, normalised, case-sensitive) and
  why it matched or not. Flag regex the Rust engine rejects (lookarounds, backreferences).
- Zscaler mode in the policy simulator: flag patterns ZIA rejects (rules above) per detector.

## Part C: open-source CLI (live, user's own keys, runs on their machine)
- `cli/live-check.mjs` (Node 22, no dependencies):
  `cf <url> [-X] [-H] [-d]` sends the request, then reads Cloudflare firewall events for the Ray ID (GraphQL
  `firewallEventsAdaptive`, filter rayName) with CF_API_TOKEN; prints rule, action, expression, and the
  host/path/query Cloudflare saw. `zia -d <text> [--url]` posts through the user's Zscaler and finds the ZWA
  INLINE incident by a run id in the URL (ZWA_BASE_URL, ZWA_KEY_ID, ZWA_KEY_SECRET from env). Read-only except `--close`.
- README section, no company hostnames anywhere.

## Order and ownership (agents work in this checkout, no commits)
- Part A: `netlify/`, `netlify.toml`, `scripts/build.mjs`, `tests/probe.test.mjs`.
- Part C: `cli/`, README section.
- Part B and the Part A UI: `src/index.html`, `tests/smoke.mjs` (one owner only).

## Cloudflare probe (built 17 Dec 2026, Part A backend only)
- `netlify/functions/probe.mjs` (POST JSON `{url, method, headers, body}`) returns `{status, cfRay, cfMitigated, server, cloudflare, verdict, ms}`, never the body.
- Guards: https and 443 only, no IP literals, SSRF blocklist after DNS, no redirects, 10 s timeout, 10 headers, 8 KB body, 10 probes per host per minute (per-instance memory).
- Ownership check (DNS TXT `_detector-lab.<host>` with an HMAC token) is deferred. The function is live in production without it (owner's decision, 2026-12-18). Kill switch: set `PROBE_ENABLED=0` in Netlify site settings and redeploy; it then answers 404 `probe disabled`.
- Run locally: `npm run probe:local` (starts `netlify/run-local.mjs` on http://localhost:8788/probe with PROBE_ENABLED=1; no netlify-cli needed), then `curl -X POST localhost:8788/probe -H 'content-type: application/json' -d '{"url":"https://your-site.example/"}'`.
- `netlify.toml` has the functions directory and its own headers for `/.netlify/functions/*`. `scripts/build.mjs` only scans `src/index.html`, so it needed no change.
- Tests: `npm run test:probe` (no network). Not done: the page UI, the CSP `connect-src` change and the build.mjs fetch exception.
