# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- The live probe function is on in production by default; set `PROBE_ENABLED=0` in Netlify site settings to switch it off.
- WAF rules tab (was Cloudflare rules) now has a Cloudflare | AWS WAF switch (`#waf-aws`): paste an AWS WAF Statement or full rule JSON and the same sample request to see MATCH or NO MATCH with a trace per statement (ByteMatch, RegexMatch, RegexPatternSet with inline patterns, SizeConstraint, IPSet with inline CIDRs, And/Or/Not), FieldToMatch options, and each text transformation applied in Priority order with the value after every step. Not emulated: GeoMatch, SQLi, XSS, rate-based and managed rule groups. Share links carry the AWS mode.
- WAF rules tab: Azure WAF mode (`#waf-azure`) emulates Application Gateway v2 and Front Door custom rules: paste a rule or a policy with customRules, rules run in priority order (Allow, Block and Redirect stop, Log continues), conditions are ANDed and matchValues ORed, negation (both `negationCondition` and the documented `negationConditon` spellings), transforms traced step by step, and Regex checked against the Azure Front Door engine notes. GeoMatch and rate limit rules are not emulated. Share links carry the Azure mode.
- Share link in the Workbench, Cloudflare rules and Policy simulator: the view's state (including temporary custom detectors and the Zscaler and Purview panels) is compressed into the URL fragment (`#workbench/s=...`), so there is no server. Opening a link restores it without overwriting saved state until you edit, strictly validated and capped at 64 KB; bad or oversized links show an error and leave the page as it was.
- Policy simulator: Microsoft Purview sensitive information type emulator (primary regex with optional Luhn or Verhoeff check, keyword and regex supporting elements, High 85, Medium 75 and Low 65 patterns with Any minMatches and maxMatches, patternsProximity window, instance-count and confidence verdict, per-regex Purview upload checks, and a copy of the rule package XML for reference). Runs offline.
- Policy simulator: Zscaler-style dictionaries (patterns and phrases with count-all or count-unique, any-phrase or pattern-with-phrase matching, optional proximity) and engine expressions such as `(D1.S > 2) AND NOT (D2.S > 0)`. Shows the engine verdict and per-dictionary counts, highlights matches in the text, flags patterns Zscaler would reject, and copies each dictionary as ZIA API-shaped JSON. Runs offline.
- Cloudflare rules tab: "Send a real request" panel that posts the sample request to this site's own probe function and shows status, verdict, cf-ray, cf-mitigated, server and time; off unless the function is enabled. `connect-src` is now `'self'` and the build allows exactly one fetch, to that function.
- Workbench Engines tab: a "Works in product" table for Zscaler ZIA DLP, Cloudflare WAF and DLP, Microsoft Purview, Google Sensitive Data Protection, AWS WAF, Azure Front Door, Netskope, FortiGate, Palo Alto, ModSecurity/PCRE, Elastic, Splunk and Sentinel KQL. Each verdict (Works, Check, Rejected) lists the reasons with a source link; rules the vendor docs do not confirm are shown muted. Rules live in `docs/product-regex-matrix.md`.
- Cloudflare rules tab: an in-browser emulator for WAF custom rule expressions (the Rules language). Enter a rule and a sample request (method, URL, headers, client IP, body) and see MATCH, NO MATCH or ERROR, the computed field values, and a trace of every sub-expression. Errors show the character position, and `matches` patterns are checked for syntax the Rust regex engine rejects (look-around, backreferences, possessive quantifiers, atomic groups). Runs offline; nothing is sent anywhere.

### Fixed
- Workbench: pasting a JavaScript literal such as `/bot|crawler/gi` now keeps the pattern and moves the flags to the flag boxes, instead of searching for the slashes.
- Workbench: an example's test cases and its check are dropped when its pattern is cleared or replaced outright, so they no longer fail against an unrelated pattern. They are recognised by content, so this also cleans up state saved before this fix and survives reloads. Test cases you typed yourself are kept.
- WAF rules view: evaluation now runs in a Web Worker with a 2 s limit, so a catastrophic regex (for example `\w*\w*\w*\w*!`) shows "Stopped" instead of freezing the page; CIDR prefix lengths are validated and IPv4-mapped IPv6 is accepted; JSON bodies nested over 200 levels follow InvalidFallbackBehavior; elements past 25 are tested (only the trace is capped); SizeConstraint after BASE64_DECODE or HEX_DECODE counts binary bytes.
- Azure WAF mode: AnomalyScoring continues evaluation like Log; Front Door `enabledState: Disabled` rules are skipped; the 1 to 100 priority warning is App Gateway only; an invalid sample IP and an unknown action now warn.
- Review fixes: the Zscaler proximity check is a sorted binary search (it froze the page with many phrases and matches), wildcard rules use a linear glob matcher instead of a regular expression, shared Cloudflare and AWS WAF links show the rule with a Run button instead of evaluating on load, and share links no longer overwrite saved work when you only click tabs.
- Removing a Zscaler dictionary or a Purview supporting element renumbers the references that follow and warns about references to the removed one; a Purview pattern that refers to a missing id is never satisfied.
- Rule package XML comments and control characters are sanitised; case folding keeps offsets after characters such as the dotted capital I; the 1,000-match cap is shown; ZIA JSON trims phrases and skips blank patterns; a share link is validated before it is made, and a late decode no longer overwrites a newer link.
- Cloudflare rules tab: numeric ranges in sets (`{1..10}`), inline flags anywhere in a pattern (noted as not emulated exactly instead of an error), POSIX classes and `\p{..}` classes, `url_decode` options and per-sequence decoding, `lower`/`upper` ASCII-only as documented, `http.host` ignores userinfo, and `\\*` in wildcards.
- Product checks: recursion (`(?R)`, `(?1)`, `(?P>n)`, `(?&n)`) is flagged as unsupported, `\g1`/`\g{-1}` count as backreferences, and a trailing `|` after an escaped backslash is detected.

### Changed
- Workbench starts blank. Your own pattern now clears the library pattern's test cases and check instead of keeping them.
- Policy simulator starts with no detectors. Add built-in detectors, your saved workbench patterns, or any number of new patterns for this scan only (they are not added to the saved list); each card has Remove.
- Workbench quick reference: more room in the column, a category picker with a live token count next to the search, larger rows with the token in a pill, and a new For DLP patterns group (edge guards, optional separators, digit groups).
- The detectors list scrolls inside its panel, so it ends level with the text to scan.

## [1.0.0] - 2026-12-16

First public release.

### Added
- Workbench: pattern library, checksum validators (Luhn, Verhoeff, GSTIN, IBAN, PAN, SSN), persistent test cases, six-engine portability matrix, backtracking stress test, edge-case generator, A/B compare, railroad diagram, redaction and code export for six languages.
- Learn: ten guided lessons and a step-through regex debugger with an effort heatmap.
- Policy simulator: 11 detectors with thresholds, keyword proximity, unique counting and allowed domains; custom detector; redacted copy; policy JSON.
- Open or drop a text file (up to 2 MB) into the policy simulator.
- Copy matches as CSV, with formula-injection protection.
- Drag or swipe the highlight in every selector, flick switches, and scrub the step-through by dragging.
- Fallback for hosts that block Web Workers, with a structural hang check.
- Build that pins inline scripts by SHA-256 in a strict Content-Security-Policy and fails on any network API or remote resource.
- CI with end-to-end tests under the production CSP, CodeQL, Dependabot and tagged releases.
- Netlify deployment with deploy previews.

### Fixed
- Values that count toward a rule were left unredacted when they sat inside a filtered match (for example a PAN inside an allowed-domain email).
- A backtracking custom detector could freeze the tab in the policy simulator.
- The backtracking stress test never ran the inputs built from should-match cases.
- The email detector was quadratic on long runs of characters with no "@".
- Layout no longer stacks on short but wide windows.

[1.0.0]: https://github.com/Kathan2004/Detector-Lab/releases/tag/v1.0.0
