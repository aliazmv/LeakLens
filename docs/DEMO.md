# LeakLens: 24-Hour Demo Script

*Owner: Ali Azimzada (UX, Dashboard & Documentation). Presenter: Lala Maharramli, with Khayyam Sharbatli at the keyboard.*

Total time: **6 minutes**. Every command below has been run end-to-end. Expected output is
shown so the presenter knows what to point at.

## 0. Before the session (T-15 min)

```bash
cd leaklens
source .venv/bin/activate                     # Windows: .venv\Scripts\activate
pytest -q                                     # expect: all tests passed
rm -rf demo-repo reports
bash scripts/make_demo_repo.sh ./demo-repo
```

Expected:

```text
Demo repository created at ./demo-repo
  planted secrets: 14 (9 active, 5 archived)
  placeholders that must NOT be flagged: app/config.py, .env.example, ignored line
```

Open three terminal tabs and one browser tab. Use a large terminal font.

## 1. The problem in one command (45 s)

```bash
cd demo-repo
git log --oneline --all | head -20
cat .env                                      # "No such file": the team thinks it is gone
git show HEAD~12:.env | sed 's/=.*/=<value hidden for the demo>/'
cd ..
```

**Say:** *"Bob deleted `.env` in a follow-up commit. HEAD looks clean, but the file is
still in history. Anyone who clones the repo, or any fork, gets it. Simple scanners that
look at the working tree miss it."*

## 2. Scan the full history (60 s)

```bash
leaklens scan ./demo-repo --format json,html,sarif --out reports/
echo "exit code: $?"
```

Expected (abridged):

```text
| demo-repo  (git-history, 16 commits, 55 added lines, 0.1s)
| Findings: 14   critical: 6   high: 6   medium: 2   low: 0
| Active: 9   Archived (history only): 5   Active only on other branches: 1
 CRITICAL  aws-secret-access-key   app/settings.py:2   active    OAYG****9D
 CRITICAL  stripe-live-secret-key  .env:2              archived  sk_l****gC
 CRITICAL  stripe-live-secret-key  app/payments.py:1   active@feature/payments-v2  sk_l****af
 HIGH      github-pat              .env:1              archived  ghp_****P4
 HIGH      private-key             deploy/id_ed25519:1 archived  a5kz****6J
 MEDIUM    generic-high-entropy    app/signing.py:1    active    uT5D****is
Policy gate FAILED: 12 finding(s) at or above 'high'.
exit code: 1
```

**Point at:**
1. **14/14 planted secrets found** in 0.1 s, across 47 rules plus entropy.
2. **Active vs archived**: the `.env` secrets are ARCHIVED but still high/critical.
3. `app/payments.py` exists only on the **unmerged branch** `feature/payments-v2`, and
   `--all` caught it.
4. `generic-high-entropy`: no provider prefix, found by Shannon entropy.
5. Secrets are **masked** (`ghp_****P4`). LeakLens never prints a full secret.
6. **Exit code 1** is the CI policy gate.

## 3. What was NOT flagged (45 s)

```bash
cat demo-repo/app/config.py
grep -n "leaklens:ignore" demo-repo/app/ai.py | cut -c1-60
python -c "import json;print(json.load(open('reports/demo-repo.json'))['settings']['filtered'])"
```

Expected: `{'code-reference': 3, 'inline-ignore': 1, 'placeholder': 6}`

**Say:** *"AWS's documented EXAMPLE key, `changeme`, `your-api-key-here`, `user:password@localhost`,
`os.environ[...]` and a line marked `leaklens:ignore` are all filtered, and we report how
many were filtered so the result can be audited."*

## 4. The HTML report (60 s)

Open `reports/demo-repo.html` in the browser.

- Summary cards and severity bar.
- Click the **Critical** chip off and on, choose **Archived only**, search `settings`.
- Click the `aws-secret-access-key` row to show the **impact** narrative (ACTIVE, radius,
  days exposed) and the **remediation** steps (rotate in IAM, CloudTrail review,
  `git filter-repo`, move to a vault).

## 5. CI gate and SARIF (45 s)

```bash
head -c 600 reports/demo-repo.sarif
cat action.yml | sed -n '1,20p'
```

**Say:** *"The same scan runs as a reusable GitHub Action. SARIF lands in GitHub code
scanning, and the job fails on high or above. Our own repo is scanned on every push."*

## 6. Final-phase preview: dashboard + intel (60 s)

```bash
leaklens dashboard --reports reports/showcase  # open http://127.0.0.1:8000
```

Show severity-by-exposure chart, repository table, and the remediation panel.
Optional, if online:

```bash
leaklens scan ./demo-repo --check-breach --out reports/ -q
```

**Say:** *"Passwords are checked against Have I Been Pwned with k-anonymity: only five hex
characters of a SHA-1 hash leave the machine."*

## 6A. Pre-commit + baseline milestone (30-second talk track)

Use only a disposable repository and `leaklens.fakes`; never type or paste a real credential.
Prepare the repository before presenting, then show the three results: **commit blocked**,
**New: 0**, **New: 1**.

### Prepare once (PowerShell)

Run from the LeakLens repository root:

```powershell
$leaklens = (Resolve-Path .\.venv\Scripts\leaklens.exe).Path
$python = (Resolve-Path .\.venv\Scripts\python.exe).Path
$demo = Join-Path ([System.IO.Path]::GetTempPath()) ("leaklens-baseline-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo | Out-Null
Set-Location $demo
git init -q -b main
git config user.name "LeakLens Demo"
git config user.email "demo@example.invalid"
Set-Content -Encoding utf8 README.md "synthetic demo"
git add README.md
git commit -q -m "base"

& $leaklens install-hook .
& $python -c "from leaklens import fakes; from pathlib import Path; Path('first.py').write_text('TOKEN = ' + repr(fakes.make('github-pat', seed=901)) + '\n', encoding='utf-8')"
git add first.py
git commit -m "unsafe change"                 # expected: blocked, HEAD does not move

& $leaklens uninstall-hook .
git commit -q -m "add synthetic reviewed finding"
& $leaklens baseline create . --reason "synthetic demo"
& $leaklens scan .                            # expected: New: 0, gate PASSED

& $python -c "from leaklens import fakes; from pathlib import Path; Path('second.py').write_text('TOKEN = ' + repr(fakes.make('github-pat', seed=902)) + '\n', encoding='utf-8')"
git add second.py
git commit -q -m "add second synthetic finding"
& $leaklens scan .                            # expected: New: 1, gate FAILED
```

The final command returns exit code 1 by design. Do not delete or modify a real repository while
practising this sequence.

### Record the report and dashboard states

Still inside the disposable repository, create every baseline-aware report format:

```powershell
& $leaklens scan . --format json,html,sarif,defectdojo --out reports-final
# expected: New: 1; Baselined: 1; exit 1

& $leaklens dashboard --reports reports-final --no-scan
# open http://127.0.0.1:8000 and stop with Ctrl+C
```

Verify the following without displaying a complete synthetic value:

- JSON contains one `baselined: true` and one `baselined: false` finding.
- SARIF contains one `baselineState: unchanged` and one `baselineState: new` result.
- DefectDojo JSON contains one `risk_accepted: true` and one `risk_accepted: false` finding.
- HTML and the dashboard show **New: 1** and **Baselined: 1**.
- Dashboard **New only** and **Baselined only** filters each return one finding.

This command only writes a DefectDojo-compatible JSON file. It does not contact or upload to a
DefectDojo server unless the separate `--defectdojo` upload option and credentials are supplied.

### What to say

*"The hook scans only staged additions and stops a synthetic credential before it enters history.
The baseline records the reviewed first finding without storing its value, so it reports New: 0.
When a second credential appears, it is not hidden by the baseline: New becomes 1 and the gate fails."*

### Dashboard screenshots for PR #4

1. Scan the prepared repository with `--format json,html --out <folder>` and start
   `leaklens dashboard --reports <folder>`.
2. Capture the overview with **New** and **Baselined** counters.
3. Capture **New only** and **Baselined only** filters separately.
4. In the main demo report, open `app/payments.py` and capture “removed from HEAD, still on 1 branch”.
5. Capture the terminal immediately after the blocked commit. Ensure no full secret is visible.

The final synthetic dashboard and HTML captures are stored in
[`evidence/README.md`](evidence/README.md). They show **New: 1**, **Baselined: 1** and masked
values only. The terminal steps should still be performed live because they prove that the
commit was blocked, `HEAD` did not move and the policy exit codes are correct.

## 7. Close (15 s)

*"LeakLens finds every secret ever committed, tells you which ones are exploitable right
now, and blocks the merge. Questions?"*

## Final presentation: the dashboard with real data

> **Before presenting:** point the dashboard at a folder that holds *only* demo or
> public reports (`reports/showcase`, `reports/demo`). It shows every report in the folder,
> so a scan of a private repository in the same folder would appear on screen.

Build a showcase once before the session (needs network, about 1 minute): the demo repo
plus public repositories that exist to test secret scanners.

```bash
cat > showcase.txt <<'LIST'
./demo-repo
https://github.com/Plazmaz/leaky-repo.git
https://github.com/trufflesecurity/test_keys.git
https://github.com/GitGuardian/sample_secrets.git
https://github.com/dustin-decker/secretsandstuff.git
https://github.com/OWASP/NodeGoat.git
https://github.com/OWASP/railsgoat.git
LIST
leaklens scan-multi showcase.txt --workers 4 --format json,html --out reports/showcase --fail-on none
leaklens dashboard --reports reports/showcase     # http://127.0.0.1:8000
```

PowerShell: put the same seven lines in `showcase.txt` with Notepad, then run the last two
commands with `.\.venv\Scripts\leaklens.exe`.

Expected: **179 findings, 143 unique secrets, 7 repositories, 2,624 commits**; 85 need
action now (high/critical and still in the code); the oldest active leak has been in the
code for about 13.7 years (railsgoat).

Walk-through (2 minutes):

1. **Hero + tiles.** *"179 secrets across 7 repositories. 85 need action now: they are
   high or critical and still in the current code."*
2. **Severity by exposure.** Pink = active, blue = archived. *"77 secrets were deleted, but
   every clone still has them."*
3. **When the secrets were committed.** *"Leaks are not a one-off: they accumulate over
   a decade of history."*
4. **Repositories by risk.** Click `leaky-repo`: the whole dashboard focuses on it. Click
   it again to go back.
5. **Findings + lifecycle.** Click *Slack Token* (critical, active): committed in 2019,
   still in the code today, next step "revoke". Then filter *Archived* and click one:
   *"deleted from the code, still recoverable: rotate it."*

Projector too dark or too bright? Append `?theme=light` or `?theme=dark` to the URL, or
use the moon/sun button (remembered per browser).

## One screen: scan from the dashboard (recommended)

Everything happens in the browser: type a URL, press **Scan**, and the audience watches
clone → scan history → reports → DefectDojo → Telegram light up; then the dashboard
focuses on the new repository and the phone buzzes.

```powershell
cd $HOME\leaklens
$env:DD_URL = "http://127.0.0.1:9080"
$env:DD_API_KEY = "..."           # DefectDojo -> user menu -> API v2 Key
# TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID: set once as user variables (README, Alerts)
.\.venv\Scripts\leaklens.exe dashboard --reports reports\showcase
```

Check the line it prints: `Scan from the browser: on | DefectDojo: on (http://127.0.0.1:9080) | Alerts: telegram`.
Open http://127.0.0.1:8000/?theme=light, click **Try: github.com/trufflesecurity/test_keys**
(or type any public repository) and press **Scan**. Expected for test_keys: 7 commits,
5 findings (4 critical, 1 high; 3 active, 2 archived), *Policy gate failed*, DefectDojo
"5 findings in asset 'test_keys' (5 created)", Alert "sent: telegram". Then:

1. **Open in DefectDojo** → the asset that did not exist a second ago, with 5 findings.
2. Show the Telegram message on the phone (masked values, DefectDojo link).
3. Back in the dashboard: the hero, the timeline and the findings now show test_keys;
   click a finding for its lifecycle. Pick "All repositories" for the full picture.

If a step fails, its card turns red with the reason (for example DefectDojo stopped, or a
private repository). The other steps still run, and the CLI commands below are the backup.

## Live scan into DefectDojo (2 minutes)

One `scan` command scans a public repository live, sends the findings to DefectDojo, where
the product is **created automatically**, and opens them in the browser:

```powershell
cd C:\Users\aliaz\leaklens
$env:DD_URL = "http://127.0.0.1:9080"
$env:DD_API_KEY = "..."          # DefectDojo -> user menu -> API v2 Key (set before the talk)

.\.venv\Scripts\leaklens.exe scan https://github.com/trufflesecurity/test_keys --format json,html --out reports\live --defectdojo
```

`--defectdojo` uploads after the scan (product = repository name, or `--dd-product`). Then
switch to the browser and open **Assets -> All Assets -> test_keys** ("it did not exist a
second ago"), or paste the `Open: .../test/<id>` link the command prints. Add `--open` to
have the browser open it automatically. The exit code is still the policy gate: 1 here,
because the build would be blocked.

Same flow as a script, with an offline fallback:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\live_demo.ps1            # needs internet
powershell -ExecutionPolicy Bypass -File .\scripts\live_demo.ps1 -Offline   # local mirror
```

Default target: `trufflesecurity/test_keys`. Its history tells the story by itself:
commits *"doing some dev work"* -> *"woops, some keys"* -> *"adding stuff"*. Expected:
**5 findings: 4 critical, 1 high; 3 active, 2 archived**. The policy gate fails (in CI the
build would stop), and DefectDojo shows a new `test_keys` product with 5 findings.

**Before the session (T-15 min):**

1. `cd $env:USERPROFILE\defectdojo; docker compose start`, then open http://127.0.0.1:9080
   and **log in** (password: `docker compose logs initializer | Select-String "Admin password"`).
   Logged in, the script's link opens the findings directly.
2. Copy the key from DefectDojo -> user menu -> **API v2 Key** and set it:
   `$env:DD_API_KEY = "..."` (otherwise the script asks for it, input hidden).
3. Make sure no `test_keys` asset exists yet (DefectDojo -> Assets -> All Assets), so the audience
   sees it appear. Delete it **at least a few minutes before** the talk: DefectDojo deletes
   in the background, and an upload during that window reports "0 created, 5 untouched".
4. Offline mirrors live in `$env:USERPROFILE\leaklens-demo-mirrors` (prepare with
   `git clone --mirror https://github.com/trufflesecurity/test_keys.git <dir>\test_keys.git`).

**Say while it runs:** *"LeakLens reads every commit, including the ones where the keys
were 'deleted'. 3 secrets are still in the code, 2 only in history, and all of them must
be rotated. DefectDojo did not know this repository a second ago: the product, the
engagement and the test were created by the upload."*

In DefectDojo, open a finding: *Severity Justification* explains active vs archived,
*Mitigation* lists the rotation steps, and only the masked value was sent.

| Live-demo problem | Fallback |
|---|---|
| No internet | `-Offline` (local mirror) |
| `test_keys` already exists in DefectDojo | delete it under Assets, or show the re-import: "0 created, 5 untouched" = no duplicates |
| DefectDojo down | `docker compose start` in `$env:USERPROFILE\defectdojo` (about 1 minute) |
| Script blocked by execution policy | always start it with `powershell -ExecutionPolicy Bypass -File ...` |

## Fallbacks

| Problem | Fallback |
|---|---|
| No network | Skip `--check-breach`; everything else is offline |
| Dashboard port busy | `leaklens dashboard --reports reports/showcase --port 8765` (on Windows avoid 8048-8247, often reserved by Hyper-V) |
| No network for the showcase | build `reports/showcase` the day before; the dashboard itself is fully offline |
| Terminal too narrow | `leaklens scan ./demo-repo -q` then open the HTML report |
| Demo repo broken | `bash scripts/make_demo_repo.sh ./demo-repo` rebuilds it in about 2 s |
