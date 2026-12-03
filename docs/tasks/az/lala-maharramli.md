> **Archived original (Azerbaijani).** Kept for its implementation details. The English brief
> [`../lala-maharramli.md`](../lala-maharramli.md) defines the current scope and status; where the two differ, it wins.

# Tapşırıq: Pre-commit hook və baseline rejimi

**Sahibi:** Lala Maharramli (Team Lead / Pre-commit & Baseline) · **Branch:** `feat/precommit-baseline` · **Müddət:** ~2 həftə
**Əvvəlcə oxuyun:** [README.md](README.md) (ümumi qaydalar)

> **VƏZİYYƏT (2026-12-01, team-lead review) — CLEANUP ONLY, SCOPE DƏYİŞMİR**
> Branch `feat/precommit-baseline`: altı feature commit-i hazırdır (`316964f`, `c639a92`, `f511f5a`,
> `b7a575e`, `4c839f6`, `3962ebd`), branch push olunub və draft PR #4 açılıb. `origin/main` merge
> olunub; iki sənəd konflikti hər iki tərəfin etibarlı məlumatını saxlayan `94162bf` commit-i ilə
> həll edilib. Qalan iş: Milestone 5 sənədləri, tam verification, screenshot və review.
> Prioritetlər: [`../CAPSTONE_FINAL_PLAN.md`](../../CAPSTONE_FINAL_PLAN.md). Dəyişiklik jurnalı:
> [`../TASK_RECONCILIATION.md`](../../TASK_RECONCILIATION.md).
> Reviewerlər: **Ali Azimzada** (`cli.py`, `git/history.py`) və **Fizuli Gasimov** (`reporting/`).
> Asılılıq: PR #1 merge olunub. PR #4 CI + review-dan sonra merge edilə bilər.

## Cari delivery contract — CLEANUP ONLY, NO SCOPE CHANGE

- **P0:** bu brief-dəki staged scan, hook, baseline, bütün report/dashboard inteqrasiyaları,
  təhlükəsizlik testləri, README/DEMO/CHANGELOG, PR və demo sübutu.
- **P1:** yalnız mərkəzi planda açıq şəkildə gələcəyə saxlanılan yeni ideyalar; P0-dan heç nə çıxarılmır.
- **P2/later:** rename-safe identity və multi-repo baseline export/import yalnız P0 inteqrasiyasından sonra.
- **Reviewer:** Ali Azimzada (`cli.py`, `git/history.py`) və Fizuli Gasimov (`reporting/`).
- **Fərdi demo:** fake secret commit-i hook tərəfindən bloklanır; baseline-dan sonra `New: 0`;
  ikinci fake secret əlavə ediləndə `New: 1`; dashboard-da New/Baselined filtri göstərilir.
- **Definition of Done:** checklist tamdır, full pytest + Ruff + self-scan keçir, GitHub CI yaşıldır,
  PR review olunub və heç bir raw secret/mask baseline faylına yazılmır.

## Niyə?

LeakLens indi secret-i **commit olunandan sonra** tapır. Ən yaxşı halda isə secret heç vaxt
tarixçəyə düşməməlidir. İkinci problem: köhnə, böyük repo-da LeakLens ilk scan-da yüzlərlə finding
çıxarır və komanda CI gate-i ya söndürür, ya da görməzdən gəlir. **Baseline** rejimi mövcud
(qəbul edilmiş, triage olunmuş) finding-ləri yadda saxlayır və gate yalnız **yeni** sızmalarda işləyir.
Hər iki xüsusiyyət roadmap-dədir (`docs/CODEBASE.md` handover notes: *"baseline mode, pre-commit hook"*).

## Nə ediləcək

### 1. Staged scan: `leaklens scan --staged`
- `git diff --cached -U0 --no-color` ilə **yalnız stage olunmuş, əlavə edilmiş sətirlər** scan olunur.
  Tarixçəyə baxılmır, ona görə bir saniyədən tez olmalıdır.
- `git/history.py`-də `iter_file_diffs`-in diff parser-ini təkrar istifadə edin. Ayrı parser yazmayın.
  Ehtiyac olsa, parse hissəsini ayrıca funksiyaya çıxarın. Ali (history.py sahibi) review edəcək.
- Finding-lərdə `commit_sha = "STAGED"`, exposure `active`.
- Çıxış qısa olmalıdır: fayl:sətir, qayda, maskalanmış dəyər və necə keçmək olar
  (`# leaklens:ignore` və ya `git commit --no-verify`, sonuncu tövsiyə edilmir).
- Exit 1 olanda commit bloklanır.

### 2. Hook quraşdırma
- `leaklens install-hook` `.git/hooks/pre-commit` yazır (POSIX sh, Windows Git Bash-da da işləməlidir).
  Mövcud hook varsa, üzərinə yazmır. `--force` ilə yazır, köhnəsini `.bak` kimi saxlayır.
  `leaklens uninstall-hook` da olmalıdır.
- [pre-commit](https://pre-commit.com) framework üçün repo kökündə `.pre-commit-hooks.yaml`:
  ```yaml
  - id: leaklens
    name: LeakLens secret scan
    entry: leaklens scan --staged
    language: python
    pass_filenames: false
  ```
- Docker variantı: `bin/leaklens` wrapper-i ilə işləyən hook nümunəsi (`examples/hooks/`).

### 3. Baseline
- `leaklens baseline create [target] -o .leaklens-baseline.json`: hazırkı finding-lərin siyahısı.
  Hər yazıda `id`, `fingerprint`, `rule_id`, `file`, `exposure_status`, `created_at` və opsional
  `reason` (məs. "rotated 2026-12-01") olur. **Secret və ya maskalanmış dəyər yoxdur.**
- `leaklens scan --baseline .leaklens-baseline.json`: baseline-dakı finding-lər `Finding.baselined = True`
  ilə işarələnir, **gate-ə daxil olmur**, terminal cədvəlində gizlənir (`--show-baselined` ilə görünür).
  Summary: `New: 3   Baselined: 41`.
- `.leaklens.yml`-da `baseline: .leaklens-baseline.json` açarı. Repo kökündə fayl varsa, avtomatik götürülür.
- Baseline uyğunlaşdırması `fingerprint + file` ilə aparılır. Eyni secret yeni fayla kopyalanıbsa, bu **yeni** finding sayılır.
- Edge case: baseline-dakı archived secret yenidən HEAD-ə qayıdıb active olubsa, baselined sayılmır.
  Bu yeni risk-dir. Testlə yoxlayın.
- `leaklens baseline update` yeni finding-ləri əlavə edir və artıq mövcud olmayanları silir. Nə dəyişdiyini çap edir.

### 4. Hesabatlar və dashboard (sizin modulunuz)
- HTML report: "New / Baselined" filtri və badge.
- Dashboard: findings filtrinə "New only" seçimi, overview-da `new` və `baselined` sayları.
  `/api/findings?baselined=false`.
- Branch exposure (yeni) dashboard-da artıq var: detail-də "removed from HEAD, still on N branch".
  Bunu **brauzerdə yoxlayın**. Hələ heç kim brauzerdə test etməyib.
  `leaklens dashboard --reports reports\demo`, sonra Stripe `app/payments.py` finding-i.
  Problem varsa, `leaklens/dashboard/static/app.js`-də düzəldin.
- SARIF: baselined finding-lər `baselineState: "unchanged"`, yeniləri `"new"` (SARIF 2.1.0 sahəsi).
- DefectDojo: baselined finding-lər `false_p` və ya `risk_accepted`. DefectDojo API sənədinə baxıb düzgününü seçin.

### 5. Sənəd
README: "Pre-commit hook" və "Baseline" bölmələri. `docs/DEMO.md`-yə 30 saniyəlik demo addımı:
secret commit etməyə çalışmaq, hook-un bloklaması. CHANGELOG.

## Toxunacağınız fayllar
`leaklens/cli.py` (yeni komandalar və bayraqlar; CLI-da toxunduğunuz hissəni Ali-yə review etdirin),
yeni `leaklens/baseline.py`, yeni `leaklens/hooks.py`, `leaklens/git/history.py` (staged diff),
`leaklens/scanner.py`, `leaklens/models.py` (`baselined`), `leaklens/config.py` (`baseline`),
`leaklens/reporting/` (policy, terminal, html, sarif, defectdojo), `leaklens/dashboard/`,
`.pre-commit-hooks.yaml`, `examples/hooks/`, yeni `tests/test_precommit.py` və `tests/test_baseline.py`.

## Testlər (minimum)
- Staged: stage olunmuş fake secret tapılır, stage olunmamış dəyişiklik scan olunmur, silinən sətir scan olunmur, boş stage exit 0 verir.
- Hook: `install-hook` faylı yaradır və icra edilə biləndir. Mövcud hook-un üzərinə yazmır. Real `git commit` fake secret ilə bloklanır (`make_repo` + `commit_file` fixture-ları ilə).
- Baseline: create, sonra scan: 0 yeni, gate PASSED. Yeni secret əlavə olunanda 1 yeni, gate FAILED. Archived → active keçidi yeni sayılır. Baseline faylında secret və maska yoxdur (`assert_no_leak`). Səhv JSON aydın xəta verir (exit 2).
- Dashboard API: `baselined` filtri işləyir.

## Yoxlama siyahısı (PR-a köçürün)
- [x] `pytest` hamısı keçir, `ruff check .` təmizdir
- [x] Test repo-sunda `leaklens install-hook`, sonra fake secret ilə `git commit`: commit bloklanır, mesaj aydındır
- [ ] `pre-commit try-repo . leaklens --all-files` işləyir (pre-commit quraşdırılıbsa)
- [x] Demo repo-da baseline create, sonra scan: `New: 0`, gate PASSED, exit 0
- [x] Demo repo-ya yeni fake secret commit edib scan: `New: 1`, gate FAILED
- [ ] Dashboard-da "New only" filtri və **branch exposure detail-i brauzerdə** yoxlanıb (screenshot PR-a əlavə olunub)
- [x] README, DEMO.md, CHANGELOG yenilənib; branch-isolated və GitHub self-scan PASSED

### Verification record (2026-12-01)

- Full suite: **243 passed in 57.57s**.
- Focused pre-commit/baseline/reporting/dashboard suite: **90 passed**.
- Ruff: **All checks passed**.
- Synthetic acceptance: blocked commit exit 1 and HEAD unchanged; baseline `New: 0` exit 0;
  second finding `New: 1` exit 1.
- Single-branch clone self-scan: PASSED at `--fail-on high`.
- 2026-12-02 `main` sync-dən sonra GitHub Python 3.11–3.13, self-scan və Docker smoke check-ləri PASSED;
  əvvəlki `58f54408` false-positive blocker-i `main`-dəki düzəlişlə aradan qalxıb.
- `pre-commit try-repo` reached the hook but Windows Application Control blocked its generated launcher
  (`WinError 4551`). Direct installed-hook execution through `python -m leaklens` passed.
- Browser screenshots remain manual; exact capture steps are in `docs/DEMO.md` §6A.

## Necə yoxlamaq olar (manual)
```powershell
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo --force
.\.venv\Scripts\leaklens.exe baseline create demo-repo -o demo-repo\.leaklens-baseline.json
.\.venv\Scripts\leaklens.exe scan demo-repo --baseline demo-repo\.leaklens-baseline.json   # New: 0, PASSED
cd demo-repo
..\.venv\Scripts\leaklens.exe install-hook
..\.venv\Scripts\python.exe -c "from leaklens import fakes; open('leak.py','w').write('T = \"' + fakes.make('github-pat') + '\"\n')"
git add leak.py; git commit -m "test"      # BLOKLANMALIDIR
cd ..
.\.venv\Scripts\leaklens.exe scan demo-repo --out reports\demo; .\.venv\Scripts\leaklens.exe dashboard --reports reports\demo
```

## AI-yə veriləcək başlanğıc prompt
```
You are working on LeakLens (Python 3.11+, Git-history secret scanner). Read docs/tasks/README.md,
docs/tasks/lala-maharramli.md, docs/CODEBASE.md, CONTRIBUTING.md, leaklens/cli.py,
leaklens/git/history.py (iter_file_diffs), leaklens/scanner.py, leaklens/reporting/policy.py and
leaklens/dashboard/ first.

Task: implement the pre-commit hook and baseline mode exactly as described in
docs/tasks/lala-maharramli.md, one step per commit, running pytest and ruff after each:
1) `leaklens scan --staged` reusing the existing diff parser, 2) install-hook / uninstall-hook +
.pre-commit-hooks.yaml + examples/hooks, 3) leaklens/baseline.py with `baseline create/update` and
`scan --baseline` (match on fingerprint+file; archived->active is NOT baselined), 4) reporters
(terminal, HTML, SARIF baselineState, DefectDojo) and dashboard "New only" filter, 5) README, DEMO.md,
CHANGELOG.

Hard rules: the baseline file never contains a secret or masked value; never print a full secret;
fake secrets only via leaklens/fakes.py; the hook must work in Git Bash on Windows; ruff line length
100. Start by showing me the CLI commands/flags you will add and the baseline JSON schema.
```
