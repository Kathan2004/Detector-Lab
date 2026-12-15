# Contributing

1. Fork and branch from `main`.
2. Edit `src/index.html`. Keep it self-contained: no remote scripts, styles, fonts or network calls. The build fails if any appear.
3. Run `npm ci && npx playwright install chromium && npm test`.
4. Add a line to `CHANGELOG.md` under an `Unreleased` heading.
5. Open a pull request. CI and a Netlify deploy preview run automatically.

Sample data must be published test values or made up. Never commit real identifiers.
