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
  planted secrets: 14 (8 active, 6 archived)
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
| Active (in HEAD): 8   Archived (history only): 6
 CRITICAL  aws-secret-access-key   app/settings.py:2   active    OAYG****9D
 CRITICAL  stripe-live-secret-key  .env:2              archived  sk_l****gC
 CRITICAL  stripe-live-secret-key  app/payments.py:1   archived  sk_l****af
 HIGH      github-pat              .env:1              archived  ghp_****P4
 HIGH      private-key             deploy/id_ed25519:1 archived  a5kz****6J
 MEDIUM    generic-high-entropy    app/signing.py:1    active    uT5D****is
Policy gate FAILED: 12 finding(s) at or above 'high'.
exit code: 1
```

**Point at:**
1. **14/14 planted secrets found** in 0.1 s, across 30 rules plus entropy.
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
leaklens dashboard --reports reports/          # open http://127.0.0.1:8000
```

Show severity-by-exposure chart, repository table, and the remediation panel.
Optional, if online:

```bash
leaklens scan ./demo-repo --check-breach --out reports/ -q
```

**Say:** *"Passwords are checked against Have I Been Pwned with k-anonymity: only five hex
characters of a SHA-1 hash leave the machine."*

## 7. Close (15 s)

*"LeakLens finds every secret ever committed, tells you which ones are exploitable right
now, and blocks the merge. Questions?"*

## Fallbacks

| Problem | Fallback |
|---|---|
| No network | Skip `--check-breach`; everything else is offline |
| Dashboard port busy | `leaklens dashboard --reports reports/ --port 8080` |
| Terminal too narrow | `leaklens scan ./demo-repo -q` then open the HTML report |
| Demo repo broken | `bash scripts/make_demo_repo.sh ./demo-repo` rebuilds it in about 2 s |
