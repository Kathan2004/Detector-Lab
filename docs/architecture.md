# Security architecture and threat model

Detector Lab is a static, single-page application. It has no backend, no accounts, no analytics and no runtime dependencies. Everything below follows from one requirement: text pasted into a DLP lab is often exactly the data DLP exists to protect, so it must never leave the browser tab.

## Components

```mermaid
flowchart TB
    subgraph Browser["Browser tab, origin detector-lab.netlify.app"]
        direction TB
        DOC["index.html<br/>inline CSS and two inline scripts<br/>(SHA-256 pinned by CSP)"]
        subgraph Main["Main thread"]
            WB["Workbench<br/>parser, explainer, diagram,<br/>engine matrix, code export"]
            LRN["Learn<br/>lessons and step-through tracer"]
            POL["Policy simulator<br/>11 detectors + validators"]
        end
        subgraph Worker["Dedicated Web Worker"]
            EXE["Runs user-supplied regex<br/>on text, cases and stress inputs"]
        end
        STORE[("localStorage<br/>4 keys: workbench, saved patterns,<br/>lesson progress, policy settings")]
        DOC --> Main
        Main -- "postMessage(pattern, text)" --> Worker
        Worker -- "offsets, timings" --> Main
        Main <--> STORE
    end
    CDN["Netlify CDN<br/>static files + _headers"] -- "TLS, HSTS" --> DOC
    Main -. blocked by CSP .-> X(("Any network destination"))
```

## Trust boundaries

| Boundary | Crosses it | Protection |
|---|---|---|
| Netlify to browser | The static page and its headers | TLS, HSTS preload, hash-pinned CSP; the deployed page can only run the scripts that were built |
| User input to DOM | Pasted text, file contents, patterns, saved patterns from localStorage | Every value is HTML-escaped before it is rendered; text editors use a transparent overlay, never `innerHTML` of raw input |
| Main thread to worker | User regex and text | Worker has no DOM and no storage access; it is terminated on timeout and recreated |
| Browser to network | Only on button press: one fetch to this site's own probe function | `connect-src 'self'`, `form-action 'none'`, one allowed fetch call, no other network APIs in code (enforced at build) |

## Threats (STRIDE)

| Threat | Scenario | Mitigation | Residual risk |
|---|---|---|---|
| **Information disclosure** | Sensitive text sent to a third party by the app, an injected script or a compromised dependency | No runtime dependencies; `default-src 'none'`; `connect-src 'none'`; build fails on network APIs or remote resources | A browser extension with page access can still read the tab. Use a clean profile for real data |
| **Information disclosure** | Text persists on a shared machine | Only settings, sample text and saved patterns are kept in localStorage; "Clear text" empties the scan sheet | Pasted policy text is stored in localStorage until cleared; documented in the UI footer |
| **Tampering** | Script injected through a malicious pattern, file or saved pattern | Output escaping everywhere; CSP refuses any script not matching the two build-time hashes; CodeQL security-extended | Inline style attributes are allowed (`style-src 'unsafe-inline'`), which permits CSS injection but not script execution |
| **Denial of service** | Catastrophic backtracking (ReDoS) freezes the tab | User regex runs in a worker killed after 0.5 to 2 s; stress test finds hostile inputs; built-in detectors are linear-time with bounded quantifiers and edge assertions | In hosts that block workers, a structure check refuses nested repetition on long input. Exotic super-linear patterns without nesting can still be slow there |
| **Denial of service** | Huge file dropped into the simulator | 2 MB limit, binary files refused, per-detector match cap and time budget | None significant |
| **Spoofing** | Clickjacking or framing the lab | `frame-ancestors 'none'`, `X-Frame-Options: DENY` | None |
| **Elevation of privilege** | Browser features abused from the page | `Permissions-Policy` disables camera, microphone, geolocation, sensors, payment and USB; COOP and CORP same-origin | None |
| **Repudiation** | Not applicable | No server, no accounts, no actions on behalf of a user | None |

## Supply chain

- **Runtime:** zero dependencies. The shipped artifact is one HTML file.
- **Build:** Node built-ins only (`scripts/build.mjs`).
- **Test:** Playwright, dev-only, audited in CI with `npm audit --audit-level=high`.
- **CI:** third-party actions pinned to full commit SHAs, `permissions: contents: read` by default, `persist-credentials: false` on checkout, Dependabot updates grouped weekly.
- **Releases:** built and tested in CI from the tag, shipped as a zip with a SHA-256 checksum.

## Verifying a deployment

```bash
curl -sI https://detector-lab.netlify.app | grep -i -E 'content-security|strict-transport|frame|referrer|permissions'
```

The CSP should contain two `sha256-` sources and `connect-src 'none'`. To check that the hashes match the deployed page, build the same tag locally with `npm run build` and compare `dist/_headers`.
