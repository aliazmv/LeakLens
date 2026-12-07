# Breach Intelligence (credential cross-checking)

Owner: Ali Azimzada (Core Architect).

A leaked password is worse when attackers already have it. LeakLens can check every
leaked **password** against public breach data, and every **account** (e-mail) tied to a
leaked password against known breaches. It then explains in plain words what it found and
why that changes the priority. All checks are opt-in, never stop a scan, and never put a
full secret, hash or e-mail address in a report.

```bash
leaklens scan . --check-breach                            # passwords, k-anonymity, cached
leaklens scan . --breach-db pwned-passwords-sha1.txt      # passwords, fully offline
leaklens scan . --check-breach --check-account-breach     # + e-mails next to passwords
leaklens scan . --check-account-breach --include-authors  # + commit-author e-mails
```

## 1. What is checked

| Check | Flag | Which findings | Sent to the internet |
|---|---|---|---|
| Password in breach dumps | `--check-breach` | Rules with `breach_check: true`: `generic-password`, `database-uri`, `url-credentials`, `xml-password`, `npmrc-auth` | First **5** hex characters of the password's SHA-1, nothing else |
| Same, offline | `--breach-db FILE` | Same rules | Nothing |
| Account in breaches | `--check-account-breach` | E-mail in the user part of `database-uri` / `url-credentials` (`postgres://alice%40corp.com:pw@db`) | The e-mail address, in clear text |
| Committer in breaches | `--include-authors` (with the flag above) | The author e-mail of every commit that added the secret | The e-mail address, in clear text |

API tokens (AWS, Stripe, GitHub, ...) are **never** sent to a password-breach service: they
are random, cannot be in a password dump, and sending them anywhere would be a leak. A rule
opts in with `breach_check: true` in `rules.yaml`; a custom rule without the key keeps the
old default (on for the `password` and `database` categories). `npmrc-auth` `_auth` values
are `base64(user:password)`: only the decoded password half is checked, and `_authToken`
values (random registry tokens) are skipped.

## 2. Sources and privacy

### Pwned Passwords (k-anonymity)

`GET https://api.pwnedpasswords.com/range/{first 5 chars of SHA-1}` with `Add-Padding: true`.
The API returns every hash suffix with that prefix (about 800-1,000 lines, including fake
`:0` padding rows) and LeakLens compares locally. Neither the password nor its full hash
leaves the machine, and the padding hides how many real suffixes the prefix has. The API
needs no key and has no rate limit. Its answer also gives the **count**: how many times the
password appears in breach dumps (`Finding.breach_count`).

### Disk cache

Range answers are cached for **7 days** in `$LEAKLENS_CACHE_DIR`, else
`%LOCALAPPDATA%\leaklens\cache` (Windows) or `~/.cache/leaklens` (`$XDG_CACHE_HOME`).
One file per prefix, `hibp/<PREFIX>`, holding the public suffix list with padding removed.
The cache never contains a secret or a full hash: the file does not say which of its ~1,000
suffixes, if any, belonged to the scanned repository. A second scan of the same repository
sends no request (`settings.breach_requests: 0`, `breach_cache_hits: N`).
`--no-breach-cache` disables it; a read-only cache directory never breaks a scan.

### Offline database (`--breach-db`)

For CI runners without internet access. Download the corpus once with the official
[PwnedPasswordsDownloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader)
(`haveibeenpwned-downloader pwnedpasswords --single`, about 30-40 GB) and pass the file.
Expected format: one `SHA1:COUNT` per line, sorted by hash. Upper or lower case hashes and
LF or CRLF line endings are accepted. LeakLens runs a **binary search over byte offsets**:
the file is never loaded into memory and a lookup reads about 30 lines. When `--breach-db`
is given, **no network request is made at all**, and `--check-breach` is implied.

> The downloader README does not document the single-file line format; the format above
> is the one used by the published corpus. Check the first lines of your file
> (`head -3 file`) before relying on it in CI.

### Account breaches (`--check-account-breach`)

| Provider | When | Request | Not found |
|---|---|---|---|
| [XposedOrNot](https://xposedornot.com/api_doc) | default (free, no key) | `GET https://api.xposedornot.com/v1/breach-analytics?email=...` | HTTP 200 with null sections (or `{"Error":"Not found"}` / 404) |
| [Have I Been Pwned v3](https://haveibeenpwned.com/API/v3#BreachesForAccount) | `HIBP_API_KEY` is set | `GET https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false` with `hibp-api-key` and `user-agent` | HTTP 404 |

Both formats were checked against the live APIs (December 2026). From each breach LeakLens
keeps the name, date, the leaked data types (`Passwords`, `Email addresses`, ...) and the
record count (`Finding.account_breach_details`).

**Privacy.** Unlike the password check, the e-mail address itself is sent to the provider.
That is why this check:

- has its own flag (never implied by `--check-breach`) and prints a warning naming the
  provider every time it runs;
- skips addresses that cannot be in a public breach (`*.invalid`, `*.local`, `*.test`,
  GitHub `users.noreply` addresses) so they are never sent;
- asks each address once per scan (case-insensitive) and keeps at most 2 requests per
  second (XposedOrNot's free tier allows 2/s, 25/hour, 100/day per IP);
- shows addresses only masked (`al***@corp.com`) in every report, and also masks e-mail
  addresses inside code snippets.

`--include-authors` additionally sends commit-author e-mails. Use it only on repositories
whose contributors agreed to it (for example, your own organization).

## 3. Failures never stop a scan

| Situation | Result |
|---|---|
| No network, DNS error, timeout | `breach_status` / `account_breach_status` = `unknown`, a warning in `errors`, a reason saying the check could not complete |
| `429` rate limit | Waits for `Retry-After` (at most 10 s for passwords, 30 s for accounts) and retries once, then `unknown` |
| Any failure | A circuit breaker stops further requests to that provider for the rest of the run, so a dead network costs one timeout, not one per finding |
| `--breach-db` file missing | Exit code 2 with a clear error, before scanning |

## 4. Effect on severity and risk

| Signal | Severity | Risk factor |
|---|---|---|
| Password found in Pwned Passwords | `critical` (rule 4 of [scoring](../leaklens/scoring/severity.py)) | `breach_live` +15 |
| Account found in a breach | one level higher (rule 6) | `breach_live` +15 (added once) |
| Not found / unknown | unchanged | 0 |

## 5. What the reports show: the reasons

Every checked finding gets `breach_reasons`: sentences that say what was found, which
source answered, and why it matters. Example from a real scan (`Summer2024!` as the
password of `test@example.com` in a `postgres://` URI):

```text
Breach intelligence
database-uri settings.py:2 Su**** #323725 -> CRITICAL, risk 85
  - PASSWORD BREACHED: this exact password appears 3,664 time(s) in public breach dumps
    (source: Have I Been Pwned Pwned Passwords API (k-anonymity: only 5 hash characters sent)).
  - Why it matters: attackers try breached passwords first (credential stuffing, password
    spraying), so this password falls to a dictionary attack in seconds no matter how
    complex it looks. Severity is raised to CRITICAL.
  - ACCOUNT BREACHED: te***@example.com appears in 215 public breach(es) (XposedOrNot):
    Baydoner (2026: Passwords, Email addresses, Genders, Dates of birth); Paidwork (2026:
    Passwords, ...); SongTrivia2 (2026: Passwords, ...) (+212 more).
  - 142 of these breaches leaked passwords, so attackers may already hold an old password
    for this login and will try variations of it.
  - Why it matters: the attacker already knows this login is real and targeted; combined
    with the leaked secret, account takeover is likely. Severity is raised one level.
```

| Output | What appears |
|---|---|
| Terminal | `Breached: N`, `Breached accounts: N` in the summary and a **Breach intelligence** section with the reasons |
| JSON | `breach_status`, `breach_count`, `breach_source`, `account_breach_status`, `breached_accounts` (masked), `account_breaches`, `account_breach_details`, `breach_reasons`; summary `breached`, `breached_accounts`; settings `breach_requests`, `breach_cache_hits`, `account_requests` |
| HTML | `breached` / `account breached` chips, a **Breach intelligence: why this matters** list and a table of breaches (date, leaked data with passwords highlighted, records) |
| Dashboard | A **Found in breaches** step in the lifecycle and the reasons under Impact |
| DefectDojo | The reasons in `severity_justification`; tags `breached`, `account-breached`. Hashed fields are unchanged, so re-imports still deduplicate |
| SARIF | `properties.breach_count`, `account_breach_status`, `breached_accounts`, `account_breaches`, `breach_reasons` |
| Telegram / Slack / Discord | `⚠ password in breach dumps 3,664x; account te***@example.com in 215 breach(es)` under the finding |

A password that is **not** found is still exposed in Git and must be rotated; the reason
says so explicitly.

## 6. Verification

`tests/test_breach_v2.py` (35 tests, all network mocked, passes offline) covers: only 5
hash characters sent, count parsing, padding ignored, `429`/`Retry-After`, circuit breaker,
`breach_check: false` rules never sending a request, npmrc decoding, cache hit / expiry /
no secret or hash on disk / path traversal, offline DB at every position (CRLF/LF,
upper/lower case) with no network use, XposedOrNot found / three not-found shapes, HIBP v3
headers / 404 / 429, timeout, one request per address, throttling, author e-mails, the
severity raise, reasons text, and that no report format contains the password, its hash,
its hash prefix or the e-mail address.

Manual check (Windows PowerShell):

```powershell
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo --force
.\.venv\Scripts\leaklens.exe scan demo-repo --check-breach --out reports\breach
.\.venv\Scripts\leaklens.exe scan demo-repo --check-breach --out reports\breach   # 2nd run: from cache
Get-Content reports\breach\demo-repo.json | Select-String breach_requests          # 0 on the 2nd run
```

The demo repository's passwords are random, so they are correctly `not_found`. To see a
breached password and account, put a well-known weak password and the documented test
address in a **local repository that is never pushed**: a `DATABASE_URL` of the form
`postgres://test%40example.com:<PASSWORD>@db/app` with a common password such as
`Summer2024!` in place of `<PASSWORD>`, then scan it with
`--check-breach --check-account-breach`. Never use real colleagues' addresses.
