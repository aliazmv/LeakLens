# Detection Rules: How They Work and How to Add One

*Owner: Lala Aliyeva (Detection Rules Engineer)*

All rules live in [`leaklens/detectors/rules.yaml`](../leaklens/detectors/rules.yaml) and
are validated at load time (unique ids, known category, regex compiles). List them with:

```bash
leaklens rules list
leaklens rules list --category vcs-token
```

## Rule schema

```yaml
- id: github-pat                       # unique, kebab-case, STABLE (used in allowlists/SARIF)
  name: GitHub Personal Access Token (classic)
  category: vcs-token                  # cloud-credential | vcs-token | api-key | payment |
                                       # messaging | private-key | password | database |
                                       # token | generic
  detector: regex                      # regex (default) | pem | entropy
  regex: '\b(?P<secret>ghp_[A-Za-z0-9]{36})\b'
  keywords: [ghp_]                     # lowercase literals; regex runs only if one is present
  base_severity: high                  # low | medium | high | critical
  confidence: 0.95                     # prior that a match is real (0..1)
  entropy_min: 3.5                     # optional: discard matches below this entropy
  checksum: github                     # optional: validate the GitHub/npm CRC32 checksum
  priority: 100                        # overlap resolution; provider rules 100, generic 10
  remediation_key: github              # key in leaklens/remediation/guides.yaml
  impact: Acts as the user on GitHub ...   # what an attacker can do
```

**The secret value** is the named group `(?P<secret>...)`. If that group is absent the
engine falls back to group 1, then to the whole match. Capture *only* the credential, not
the variable name, so the fingerprint is stable when the same value moves to another file.

## Choosing the fields

| Field | Guidance |
|---|---|
| `regex` | Anchor on the provider's fixed **prefix** (`ghp_`, `xoxb-`, `AKIA`, `sk_live_`) and exact length/charset. Use `\b` or a negative look-ahead `(?![A-Za-z0-9_\-])` at the end so longer tokens do not partially match. Use YAML single quotes; write a literal `'` as `''`. |
| `keywords` | Lowercase substrings that **must** appear for a match to be possible (usually the prefix). This is the main performance lever. Never leave keywords empty for a regex rule. |
| `context` | Optional lowercase platform words; one must **also** appear in the line. Use it when the prefix alone is weak (`sk-` + 48 chars needs `openai`/`gpt`). This "signature AND platform tag" check removes most dummy look-alikes. |
| `base_severity` | What the credential can do by itself: money movement / full cloud control = critical; repo or workspace access = high; billing abuse or posting = medium; test-mode = low. Exposure adjusts it later. |
| `confidence` | ~0.95 for unique prefixes + checksums, 0.7-0.85 for shorter or ambiguous formats, 0.45-0.6 for generic. |
| `entropy_min` | Set it for context-based rules without a unique prefix (e.g. AWS secret key = 3.5) to reject `AAAA...`. |
| `priority` | Provider-specific = 100. Structural formats (JWT 80, DB URI 70) beat the generic password rule (10). The entropy detector is 0. |

## Step-by-step: adding a rule

1. **Add a fake generator** in `leaklens/fakes.py` that builds a realistic value at
   runtime, splitting the prefix (`"np" + "m_"`) so the source never contains a literal
   token, and register it in `FACTORIES` under the rule id. The parametrized test
   `test_each_fake_secret_detected_by_its_rule` then covers the rule automatically.
2. **Add the rule** to `rules.yaml` in the matching section.
3. **Add a remediation guide** to `leaklens/remediation/guides.yaml` if no existing
   `remediation_key` fits (rotate/revoke steps, log review, safer alternative,
   reference link).
4. **Add negative tests** in `tests/test_regex_rules.py`: placeholder values, look-alikes
   (wrong length, wrong prefix case) and the provider's documentation examples.
5. Run `pytest` and `ruff check .`, then self-scan: `leaklens scan . --no-git`. The
   repository must stay clean.
6. If the provider has a safe read-only "who am I" endpoint, add a verifier to
   `leaklens/intel/verify.py` (`VERIFIERS[rule_id] = fn`) with a mocked test.

## Example: adding a Mailgun API key rule

```yaml
  - id: mailgun-api-key
    name: Mailgun API Key
    category: api-key
    regex: '\b(?P<secret>key-[0-9a-f]{32})\b'
    keywords: [key-]
    base_severity: high
    confidence: 0.8
    entropy_min: 3.0
    priority: 100
    remediation_key: generic-api-key
    impact: Sends email from your Mailgun domains and reads logs.
```

```python
# leaklens/fakes.py
def mailgun_key(rng: random.Random) -> str:
    return "ke" + "y-" + _rand(rng, HEX, 32)

FACTORIES["mailgun-api-key"] = mailgun_key
```

## Testing a regex quickly

```python
from leaklens.detectors.regex import RuleEngine
from leaklens import fakes
eng = RuleEngine()
print([m.rule.id for m in eng.scan_line(f'KEY = "{fakes.make("github-pat")}"')])
```

## False-positive handling that applies to every rule

Placeholders (`changeme`, `your-...`, `xxxx`, `<...>`, `${...}`, `{name}`, `$VAR`,
`EXAMPLE`, ...), inline `# leaklens:ignore`, allowlists, path excludes and the test-path
confidence penalty all live in `detectors/filters.py`. New rules get them for free. Do
not duplicate placeholder logic inside a regex.

### False-positive reductions

Real leaks stand out from noise when an exact token signature, a platform word, a precise
key name and a high-risk file type are combined. LeakLens uses these signals to cut noise:

| Technique | Where | Effect |
|---|---|---|
| Exact signatures for new providers: Square `sq0atp-` / `sq0csp-`, Shopify `shpat_` / `shpca_` / `shppa_` / `shpss_`, OpenAI `sk-` + 48 | `rules.yaml` | fixed length and charset reject dummy keys |
| Platform context (`context:` field) | `regex.py` | `sk-...` is reported only next to `openai` / `gpt` |
| Precise key names: `access_key`, `app_key` / `appkey`, `application_key`, `authsecret` | `rules.yaml`, `entropy.py` | matched as identifier segments (`clientSecret` -> `client`, `secret`), never as raw substrings, so `kEy` inside a base64 blob is not "context" |
| File types: `.env`, `.envrc`, `.secret`, `.private`, `.key`, `.bak`, `.backup`, `.prod`, `.enc` | `filters.py` | +0.1 confidence (`high-risk-file` tag) |
| Not-secret files: `*.lock`, design and binary assets (`.ai`, `.psd`, fonts, archives) | `config.py` default excludes | skipped |
| Public certificate bodies (`.pem`, `.crt`, `.cer` ...) | `filters.py` | no entropy findings; private keys are still caught by the PEM rule |
| Password hashes (`$2b$`, `$argon2id$`, `$pbkdf2`, crypt `$6$`) and `hashed_password`-style keys | `filters.py` | dropped: a hash is not a usable credential |
| Dummy passwords made only of dummy words (`test-password`, `supersecret`, `secret2`) | `filters.py` | dropped in code and docs; in config files kept with -0.3 (`dummy-value`) because it may be a real weak password |
| Documented samples (RFC 6749 tokens, jwt.io signature) and tutorial JWTs (`John Doe`, `1234567890`) | `filters.py` | dropped |
| Upper-case name used as a value (`'USER_OAUTH_TOKEN'`) and constants like `HTTP_401_UNAUTHORIZED` | `filters.py`, `entropy.py` | dropped |
| Values that *name* a credential object under a `secret` / `key` style key (`foo-credentials`, `ClientSecretReference`); under a `password` key only when the name contains a credential noun (`reposure-registry-secrets`) | `filters.py` (`resource-name`) | dropped; a passphrase made of ordinary words under a password key is still reported |
| File paths and file names (`/secrets/sa.json`, `material/form-password.svg`), lower-case dotted property names (`config.db.password`) | `filters.py` | dropped |
| Template syntax (`{{ }}`, `[[ ]]`, `#{ }`, `%{ }`, `{.path}`, `[*]`, a closed `$(params.X)` or `@@VAR@@`, `$ENV_VAR-suffix`, `[SOME_NAME]`) | `filters.py` | dropped. Open `$(` or `@@` alone are not template markers, because random keys (Django) contain them |
| Code fragments (`).append(x)`), shebangs, `true|false`, CSS selectors, prose after an unquoted word | `filters.py` | dropped |
| Sequential placeholders (`abcdef0123456789`) and base64 that decodes to `EXAMPLE` / `placeholder` | `filters.py` | dropped |
| Another tool's "not a secret" comment: `# nosec` (bandit), `//nolint:gosec`, `# notsecret` | `filters.py` | silences the generic rules only; provider formats (`ghp_...`, `AKIA...`) are still reported |

Measured on the full history of four popular open-source projects that contain no real
production secrets (flask, requests, express, fastapi): findings went from **527 to 66
(-87%)**, while the demo repository still yields all 14 planted secrets.

The gitleaks generic-rule false-positive corpus (`gitleaks/fake-leaks`, `some.yaml`:
3,285 values labelled "placeholder or non-secret value") is the reference for the name /
path / template filters: LeakLens flags **22** of them (99.3 % correctly ignored; it was
92). On the whole `fake-leaks` repository findings went from 528 to 312, and every
benchmark repository (demo, leaky-repo, test_keys, sample_secrets, secretsandstuff,
NodeGoat, railsgoat) keeps every finding it had, including a random Django `SECRET_KEY`
that contains `(` and a `secret_id` hard-coded inside an Ansible `{{ lookup(...) }}`.

### Detection coverage: leaky-repo benchmark

[Plazmaz/leaky-repo](https://github.com/Plazmaz/leaky-repo) ships a ground-truth list of
43 files that contain secrets. Fixes made from that benchmark:

| Gap | Fix |
|---|---|
| `~/.aws/credentials`, `.s3cfg`, `.netrc` values dropped as "identifier" | extensionless dotfiles and known credential file names count as config files |
| `//registry.npmjs.org/:_authToken=` treated as a `//` comment | `.npmrc` comments are `#` / `;` only; new `npmrc-auth` rule |
| `https://user:pass@host` and `.git-credentials` not detected | new `url-credentials` rule; example hosts and dummy passwords filtered outside credential files |
| FileZilla / IDE `<Pass>...</Pass>` not detected | new `xml-password` rule |
| A PEM header inside a scanner's rule file reported as a private key | PEM bodies containing code characters are rejected |

Result: files found **22 -> 28 of 43 (51% -> 65%)**, false positives **1 -> 0**, while the
four-project false-positive benchmark stays at 70 findings. Still out of scope by design:
password hashes (`/etc/shadow`, `.htpasswd`), and formats without a key name
(`.pgpass`, positional `login(user, pass)` calls, bare `master.key` files).

## Checksum validation

Some providers build a checksum into every token, so a scanner can tell a real token format
from a look-alike without calling the provider's API (offline, no network, no rate limit).

**Rules with `checksum: github`:** `github-pat`, `github-oauth-token`, `github-app-token`,
`github-refresh-token`, `npm-token`.

**Format:** `<prefix>` + 30 random characters + 6-character checksum. The checksum is the
CRC32 of the 30 random characters, encoded in Base62 (`0-9A-Za-z`) and left-padded with `0` to
six characters. Implementation: `leaklens/detectors/checksums.py`.

**What LeakLens does with the result** (`leaklens/detectors/pipeline.py`):

| Checksum | Confidence | Tag | Severity | CI gate |
|---|---|---|---|---|
| valid | raised to 0.99 (path adjustments for `tests/`, `docs/` still apply) | `checksum-valid` | normal policy | can fail the gate |
| invalid | 0.3 | `checksum-invalid` | `low` | never fails `--fail-on medium` or `high` |
| not applicable (other prefix or length) | unchanged | none | normal policy | unchanged |

An invalid checksum means the provider never issued this value: it is a test fixture, a
truncated copy or a typo. It is still reported (and kept even below `min_confidence`) so a
reviewer can see it, but at `low` severity it does not block a merge. The gate in
`leaklens/reporting/policy.py` is unchanged; the effect comes from the severity policy in
`leaklens/scoring/severity.py`. If the same value is found in a breach corpus or verified live,
it is `critical` regardless of the checksum.

**Sources:**
- GitHub: the token prefixes and the presence of a 32-bit checksum are documented in
  "Behind GitHub's new authentication token formats" (GitHub Blog, 2021):
  https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/
- npm: the `npm_` token format with the same checksum design is announced in
  "npm has a new access token format" (GitHub Changelog, 2021):
  https://github.blog/changelog/2021-09-23-npm-has-a-new-access-token-format/
- Neither post publishes the exact encoding (CRC32, Base62, six characters). That construction
  is the one other secret scanners use. The unit tests in `tests/test_checksums.py` check that
  the implementation is consistent (padding, length, a changed last character fails), but they
  build their tokens with the same function, so they do not prove it matches GitHub. **To do:**
  confirm with one real, already-revoked GitHub PAT that `github_checksum_status()` returns
  `True`, and record the result here (never commit the token itself).

## Official provider format sources

- **HashiCorp Vault token:** service, batch and recovery tokens use `hvs.`, `hvb.` and
  `hvr.` prefixes followed by at least 24 randomly generated characters.
  Official source: https://developer.hashicorp.com/vault/docs/concepts/tokens
- **Doppler token:** Official docs confirm the `dp.st.` service-token prefix and show
  `dp.st.<config>.<token>`-style values. The exact `dp.pt.` and `dp.sa.` formats,
  suffix lengths and character constraints were not confirmed in the official pages
  inspected here, so they use an additional conservative 20–128 character suffix range.
  Official source: https://docs.doppler.com/docs/service-tokens
- **DigitalOcean token:** Format confidence is low for exact prefixes. Official DigitalOcean
  documentation confirms personal API/OAuth access tokens and links to token management, but
  the inspected official pages do not publish the `dop_v1_`, `doo_v1_`, or `dor_v1_` prefixes
  or a 64-character hexadecimal suffix. Official source for token creation and management:
  https://docs.digitalocean.com/reference/api/create-personal-access-token/
- **Hugging Face token:** Official docs confirm the `hf_` prefix for user/OAuth access tokens
  and recommend revoking or refreshing exposed tokens. They do not publish a fixed suffix
  length or alphabet; the common 34-character length is therefore represented with a
  conservative 34–64 alphabetic-character range rather than being presented as official.
  Official source: https://huggingface.co/docs/hub/en/security-tokens
- **Datadog API key:** Format confidence is low. The official page confirms Datadog API
  keys and their management, but does not publish a 32-hex-character format. This rule therefore
  requires a nearby `datadog` or `dd_api_key` context and uses the existing context mechanism.
  Official source: https://docs.datadoghq.com/account_management/api-app-keys/
- **Heroku token:** Format confidence is medium. The official page confirms the `HRKU-`
  prefix and provides an example token, but does not publish an exact suffix length or a
  formal allowed-character set. The rule uses a conservative 40–80 character suffix range.
  Official source: https://devcenter.heroku.com/articles/platform-api-quickstart
- **Sentry organization auth token:** Format confidence is high for the documented prefix and
  structure. The official format is `sntrys_` plus a base64 payload, an underscore, and a
  43-character base64 secret. It also states that organization tokens run about 180–250 characters
  and that payload length varies, so the payload is bounded to 20–220 characters to avoid
  over-matching while covering the documented full-token range. Official source:
  https://docs.sentry.io/security-legal-pii/security/token-formats/
- **Cloudflare API credential:** Format confidence is medium-high for the official prefixes,
  and medium for the total suffix length. The official page confirms `cfk_`, `cfut_`, and
  `cfat_`, plus a structure of 40 characters followed by a checksum. It does not publish the
  checksum length or checksum character set, so the rule uses a conservative 40–80 character
  suffix range after the prefix. Official source:
  https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/
- **Atlassian API token:** Format confidence is low. Atlassian's official documentation says
  API token length varies, but does not publish the `ATATT3` prefix. The prefix is widely observed
  rather than officially documented. The rule uses a bounded 40–250 character suffix and allows `=`.
  Official source: https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/

## Current rule set (47)

AWS access key id, AWS secret access key, Azure storage connection string, Google API key,
GitHub PAT / fine-grained PAT / OAuth / App / refresh tokens, GitLab PAT, npm token, PyPI
token, HashiCorp Vault token, Doppler token, DigitalOcean token, Hugging Face token, Mailgun API key, Datadog API key, Heroku token, Sentry organization auth token, Cloudflare API credential and Atlassian API token, Stripe live / restricted / test keys, Slack token, Slack webhook, Discord webhook,
Telegram bot token, Twilio API key / auth token, SendGrid key, Square access token and
OAuth secret, Shopify tokens, OpenAI key (current, legacy and `sk-` with OpenAI context),
Anthropic key, JWT, PEM private keys (RSA/EC/DSA/OPENSSH/ENCRYPTED/PGP), database
URIs with credentials, credentials in other URLs (`https://user:pass@host`, git credential
store), npm `_auth` / `_authToken` in `.npmrc`, passwords in XML elements (FileZilla,
IDE configs), generic password/secret assignments, and the generic high-entropy
detector.

- **Mailgun API key:** Format confidence is low for the exact legacy format. The official
  page confirms Mailgun Account and Domain API keys and key creation/revocation, but it does
  not publish the `key-` plus 32-hex-character pattern in the inspected page. Official source:
  https://help.mailgun.com/hc/en-us/articles/203380100-Where-can-I-find-my-API-keys-and-SMTP-credentials
