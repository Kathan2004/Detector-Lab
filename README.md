<div align="center">

# `/d/` Detector Lab

**Break your DLP regex before production does.**

I was bored out of my mind bouncing between regex101, a Luhn calculator and a spreadsheet of test values every time I tuned a DLP rule. So I built the lab I actually wanted.

Write a regex, prove it with real checksums and test cases, watch the engine backtrack step by step, check it across six regex engines, and see what a full DLP rule would block. All of it runs in your browser and not a single byte leaves the page.

[![Live](https://img.shields.io/badge/live-detector--lab.netlify.app-00c7b7?logo=netlify&logoColor=white)](https://detector-lab.netlify.app)
[![CI](https://github.com/Kathan2004/Detector-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Kathan2004/Detector-Lab/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kathan2004/Detector-Lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kathan2004/Detector-Lab/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/Kathan2004/Detector-Lab?sort=semver)](https://github.com/Kathan2004/Detector-Lab/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**[Open the live lab →](https://detector-lab.netlify.app)**

![Workbench](docs/images/workbench.webp)

</div>

## Why not just regex101?

regex101 is great at telling you a pattern matches. That's where it stops being useful for DLP work. It won't tell you:

- that your card rule just fired on a 16-digit order ID, because it can't run Luhn
- that your Aadhaar pattern is quietly matching inside a card number
- that one nested quantifier will hang your scanner on a 20 KB log line
- that the pattern you tested in JavaScript gets rejected outright by Go, or matches Devanagari digits in Python
- what the rule actually does once you add thresholds, keyword proximity and unique counts

Detector Lab answers all of those before the rule ships, and before the false positives flood the queue.

## Features

### Workbench
| | |
|---|---|
| **Checks after the match** | Luhn (cards), Verhoeff (Aadhaar), GSTIN mod 36, IBAN mod 97, PAN holder type, SSN issuing rules |
| **Test cases that stay** | Should-match and should-not-match lists re-run on every keystroke, with the reason for each failure |
| **Hang protection** | Every run happens in a Web Worker with a time limit, plus a stress test with up to 20,000-character hostile inputs |
| **Six engines** | Portability matrix for JavaScript, PCRE2, Python, Java, Go (RE2) and .NET |
| **Works in product** | Per-product verdicts (Zscaler, Cloudflare, Purview, Google, AWS, Azure, Netskope, FortiGate and more) with a source link per rule; see [the matrix](docs/product-regex-matrix.md) |
| **Edge cases** | Generates values from the pattern itself, then near misses that drift the way real data does |
| **Compare** | Pattern A vs B on the same text, tests and near misses before you change a rule |
| **Diagram and explanation** | Live railroad diagram and plain-English breakdown, linked to the pattern |
| **Code export** | Ready-to-run snippets for JavaScript, Python, Java, Go, C# and grep, with flags translated |
| **Redact** | Replace or mask matches, optionally only those that pass the checksum |
| **Share link** | Workbench, Cloudflare rules and policy simulator state is encoded in the URL fragment (no server; the data lives in the link, so do not share real sensitive data) |

![Backtracking](docs/images/backtracking.webp)

### Learn
Ten lessons from exact text to checksums, plus a **step-through debugger** that shows the engine trying each start position, accepting, rejecting and giving characters back. Drag across the stage to scrub, or turn on the effort heatmap to see where a slow pattern burns its time.

![Step-through](docs/images/step-through.webp)

### WAF rules (Cloudflare and AWS WAF)
Paste a Cloudflare WAF custom rule expression and a sample request to see whether it matches and why: field values, a true/false trace for every sub-expression, error positions, and warnings for `matches` patterns the Rust regex engine would reject. The emulator is offline; the optional Send a real request panel is described under Live checks.

Switch to AWS WAF (`#waf-aws`) to paste an AWS WAF rule or statement JSON and test it against the same sample request: statements, field to match and text transformations are traced step by step (GeoMatch, SQLi, XSS, rate-based and managed groups are not emulated).

Switch to Azure WAF (`#waf-azure`) to paste an Application Gateway or Front Door custom rule (or a policy with `customRules`): rules are evaluated in priority order with the first Allow, Block or Redirect deciding, conditions ANDed, matchValues ORed, and each transform shown step by step. GeoMatch and rate limit rules are not emulated.

### Policy simulator
Paste text or **drop a file** and see what a full DLP rule would count, filter or block: 11 built-in detectors (cards, Aadhaar, PAN, GSTIN, IFSC, Indian mobile, email, SSN, cloud keys, JWTs, private keys), thresholds, keyword proximity, unique counting, allowed internal domains, your own detector, redacted copy, CSV export and a neutral policy JSON you can map to your DLP product. It can also emulate Zscaler ZIA custom dictionaries (patterns and phrases, count all or unique, proximity) and engine expressions such as `(D1.S > 2) AND NOT (D2.S > 0)`. A Microsoft Purview panel emulates a custom sensitive information type (confidence levels, proximity, supporting elements) and copies the rule package XML.

![Policy simulator](docs/images/policy.webp)

### Feels like a native app
Every selector slides: drag the highlighted option across tabs, segmented controls, the pattern library and the lesson list. Switches flick. Keyboard shortcuts for everything (press `?`).

## Security architecture

The lab handles the kind of text DLP exists to protect, so the design goal is simple: **the page cannot send anything anywhere, and nothing can run in it except its own code.**

```mermaid
flowchart LR
    subgraph User["User device (trust boundary: the browser tab)"]
        direction TB
        IN["Pasted text, dropped files,<br/>patterns, test cases"] --> MAIN
        subgraph MAIN["Main thread"]
            UI["UI and policy scan<br/>(built-in detectors, linear-time)"]
            TR["Step-through tracer<br/>(4,000-step cap)"]
        end
        MAIN -- "pattern + text<br/>(postMessage)" --> WK
        subgraph WK["Web Worker sandbox"]
            RX["User regex execution<br/>killed after 0.5 to 2 s"]
        end
        WK -- "match offsets" --> MAIN
        MAIN <--> LS[("localStorage<br/>settings and saved patterns,<br/>this browser only")]
    end
    subgraph Edge["Netlify CDN"]
        H["Static index.html<br/>+ security headers"]
    end
    H -- "HTTPS only, HSTS preload" --> MAIN
    MAIN -. "connect-src 'self'<br/>one fetch, to this site's own probe function" .-x NET(("Internet"))
```

| Control | How it is enforced |
|---|---|
| No data exfiltration | CSP `connect-src 'self'` and `form-action 'none'`; nothing is sent except when you press "Send to my site", and then only to this site's own function; the build fails on any `fetch`, XHR, WebSocket or `sendBeacon` other than that one call |
| No third-party code | `default-src 'none'`; the build fails on any remote script, stylesheet, font or image |
| Script integrity | `script-src` allows only the page's own inline scripts, pinned by SHA-256 hashes computed at build time |
| ReDoS containment | User patterns run in a Web Worker that is terminated on a time limit; if the host blocks workers, a structural check refuses patterns with nested repetition instead of risking a freeze |
| XSS | All user text is escaped before rendering; CodeQL `security-extended` runs on every push |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` |
| Transport | HSTS with preload, `upgrade-insecure-requests` |
| Isolation | `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`; `Permissions-Policy` turns off camera, microphone, location, sensors, payment and USB |
| Supply chain | Zero runtime dependencies; CI actions pinned to commit SHAs; Dependabot for actions and npm |

Full threat model: [docs/architecture.md](docs/architecture.md).

## Live checks

### Send a real request (site)

In the Cloudflare rules tab, "Send a real request" posts the sample request to this site's own function (`/.netlify/functions/probe`), which sends it to your target and returns only status, verdict, cf-ray, cf-mitigated, server and time. The response body is never returned; only https on port 443 hostnames, rate limited. Test only sites you own or are allowed to test. The function is on; setting `PROBE_ENABLED=0` in the Netlify site settings switches it off, and the page then says so while the emulator keeps working. Locally: `npm run build && npm run probe:local`, then open http://localhost:8788/ (serves the page and the function on one origin). Nothing else in the page makes network calls.

### CLI

A browser page cannot read another site's response, so real checks run from a small Node 22 script with no dependencies. It sends a request from your machine and asks your own Cloudflare zone or Zscaler tenant what happened. Use synthetic test values only.

Setup, pick one or both:

```bash
export CF_API_TOKEN=...        # Cloudflare: Zone Analytics Read + Zone WAF Read (optional; without it you get the HTTP verdict only)
export ZWA_BASE_URL=https://api.us1.zsworkflow.net ZWA_KEY_ID=... ZWA_KEY_SECRET=...   # Zscaler Workflow Automation API key
```

```bash
node cli/live-check.mjs cf 'https://your-site.example/?q=test' -H 'X-Test: 1'
node cli/live-check.mjs zia -d 'synthetic card 4111 1111 1111 1111'
node cli/live-check.mjs zia --find <runId> --since 60
```

Honest limits:
- The traffic leaves your machine, so it passes through whatever proxy or agent you run. Zscaler Client Connector tunnel mode needs nothing; a proxy needs `HTTPS_PROXY` plus `NODE_USE_ENV_PROXY=1`. With `NODE_USE_ENV_PROXY=1` also set `NO_PROXY=api.cloudflare.com,<your ZWA host>` (for example `api.us1.zsworkflow.net`) so the Cloudflare token and ZWA keys do not pass through a TLS-inspecting proxy.
- Cloudflare firewall events exist only when a rule matched. "No event" means allowed, or the token cannot read events.
- ZWA can take minutes to index an incident. A matching Zscaler test creates a real incident; `zia --close <id>` resolves it as a false positive after asking.

## Run it locally

No build step is needed to use it: open `src/index.html` in a browser.

To build and test exactly what Netlify serves:

```bash
npm ci
npm run build        # writes dist/ and dist/_headers with the hash-pinned CSP
npm run serve        # http://127.0.0.1:8080 with production headers applied
npx playwright install chromium
npm test             # end-to-end tests with the CSP enforced
```

## Deployment and CI

```mermaid
flowchart LR
    PR["Pull request"] --> CI["GitHub Actions<br/>build, npm audit,<br/>Playwright e2e, CodeQL"]
    PR --> PREV["Netlify deploy preview"]
    MAIN["Push to main"] --> CI
    MAIN --> PROD["Netlify production<br/>detector-lab.netlify.app"]
    VER["Version bump on main"] --> REL["Release workflow<br/>tests, tag, zipped site + SHA-256,<br/>GitHub release"]
```

- **Netlify** builds every push to `main` and a preview for every pull request (`netlify.toml`).
- **CI** builds the site, audits dependencies, and runs the end-to-end suite against the built output with production headers, including a run with Web Workers blocked.
- **Releases** are automatic: bump `version` in `package.json`, add a matching section to [CHANGELOG.md](CHANGELOG.md), and merge. The workflow tests the build, tags `vX.Y.Z`, and publishes the zipped site with a SHA-256 checksum. Pushing a tag works too.

## Project layout

```
src/index.html            the whole app: HTML, CSS and JS in one file, no dependencies
scripts/build.mjs         builds dist/, computes CSP hashes, blocks network APIs and remote resources
tests/serve.mjs           static server that applies dist/_headers like Netlify
tests/smoke.mjs           Playwright end-to-end suite
netlify.toml              Netlify build settings
.github/workflows/        CI, CodeQL and release pipelines
docs/architecture.md      security architecture and threat model
```

## Sample data

Every identifier in the samples is a published test value (such as `4111 1111 1111 1111`) or made up. Do not paste real customer data into any tool you have not reviewed, including this one. You can review this one: it is a single file.

## License

[Apache License 2.0](LICENSE). Copyright 2026 Kathan Somani.
