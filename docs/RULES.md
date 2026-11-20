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
| `context` | Optional lowercase platform words; one must **also** appear in the line. Use it when the prefix alone is weak (`sk-` + 48 chars needs `openai`/`gpt`). This is the "signature AND platform tag" technique from the win3zz GitHub-dork list and removes most dummy look-alikes. |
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

### Reductions inspired by the win3zz secret-dork list

[win3zz's GitHub-dork list](https://gist.github.com/win3zz/0a1c70589fcbea64dba4588b93095855)
finds real leaks by combining an exact token signature, a platform word, a precise key
name and a high-risk file type. LeakLens applies the same ideas to cut noise:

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

Measured on the full history of four popular open-source projects that contain no real
production secrets (flask, requests, express, fastapi): findings went from **527 to 70
(-87%)** and `high`+ from **112 to 43**, while the demo repository still yields all 14
planted secrets.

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

## Current rule set (37)

AWS access key id, AWS secret access key, Azure storage connection string, Google API key,
GitHub PAT / fine-grained PAT / OAuth / App / refresh tokens, GitLab PAT, npm token, PyPI
token, Stripe live / restricted / test keys, Slack token, Slack webhook, Discord webhook,
Telegram bot token, Twilio API key / auth token, SendGrid key, Square access token and
OAuth secret, Shopify tokens, OpenAI key (current, legacy and `sk-` with OpenAI context),
Anthropic key, JWT, PEM private keys (RSA/EC/DSA/OPENSSH/ENCRYPTED/PGP), database
URIs with credentials, credentials in other URLs (`https://user:pass@host`, git credential
store), npm `_auth` / `_authToken` in `.npmrc`, passwords in XML elements (FileZilla,
IDE configs), generic password/secret assignments, and the generic high-entropy
detector.
