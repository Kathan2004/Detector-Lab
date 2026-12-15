# Security policy

## Supported versions

Only the latest release and the live site at https://detector-lab.netlify.app are supported.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository
(https://github.com/Kathan2004/Detector-Lab/security/advisories/new). Do not open a public issue.

Include the affected view (Workbench, Learn or Policy simulator), the input or pattern that triggers it, and what you expected. You can expect an acknowledgement within 5 working days.

In scope:
- Any way to make the page send data off the device
- Script execution through patterns, pasted text, files or saved patterns
- Bypasses of the Content-Security-Policy or other headers
- Inputs that freeze the tab despite the worker time limit

Out of scope: reports that need a malicious browser extension or a compromised device, and findings on Netlify's own infrastructure.

## Design

See [docs/architecture.md](docs/architecture.md) for the security architecture and threat model.
