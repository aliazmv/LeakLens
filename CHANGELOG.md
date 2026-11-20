# Changelog

All notable changes to LeakLens. Versions follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-11-21

Detection quality release, plus Docker distribution.

### Added
- Public multi-arch Docker image `aliazmv/leaklens` (amd64 + arm64), `docker compose`
  stack (demo, scan, dashboard), `bin/leaklens` and `bin/leaklens.cmd` wrappers, and
  ready CI configs for GitHub Actions, GitLab CI and Jenkins in `examples/ci/`.
- 7 new rules (30 -> 37): Square access token and OAuth secret, Shopify tokens, OpenAI
  `sk-` keys gated by OpenAI/GPT context, credentials in URLs (`https://user:pass@host`,
  git credential store), npm `_auth` / `_authToken`, passwords in XML elements.
- Rule `context` field: platform words that must also appear on the line.
- `generic-password` recognises `access_key`, `app_key` / `appkey`, `application_key`.
- Findings in high-risk file types (`.env`, `.key`, `.bak`, `.secret`, ...) get +0.1
  confidence.

### Changed: fewer false positives
- Entropy context: key names are matched as identifier segments outside the candidate
  token, so `kEy` inside a base64 blob no longer counts.
- Skipped: lock files, design and binary assets, public certificate bodies, password
  hashes, documented samples (RFC 6749, jwt.io), tutorial JWTs, dummy passwords in code
  and docs, upper-case placeholder constants, word/number identifiers, Windows registry
  path segments and `{GUID}`s, and PEM headers inside code.
- Extensionless dotfiles and credential files (`.s3cfg`, `~/.aws/credentials`, `.netrc`)
  are treated as configuration; `//registry/:` lines in `.npmrc` are not comments.

### Measured
- Full history of flask, requests, express and fastapi: **527 -> 70 findings** (-87%),
  `high`+ 112 -> 43.
- Plazmaz/leaky-repo ground truth: files found 22 -> 28 of 43, false positives 1 -> 0.
- Demo repository: 14/14 planted secrets still found.

## [0.1.0] - 2026-11-20

First release: full-history scanning, 30 rules plus entropy, active vs archived
exposure, severity policy, HIBP k-anonymity, OSV.dev, opt-in verification, JSON / HTML /
SARIF / terminal reports, multi-repository scanning, FastAPI dashboard and the GitHub
Action.
