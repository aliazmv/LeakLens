> **Archived original (Azerbaijani).** The current overview is [`../README.md`](../README.md).

# Capstone tapşırıqları: ümumi təlimat (hamı oxusun)

Hackathon-dan sonra LeakLens-ə əlavə ediləcək yeniliklər **6 tapşırığa** bölünüb. Altı nəfərlik
hazırkı bölgü komanda rəhbəri tərəfindən 2026-12-01 tarixində təsdiqlənib. Hər nəfərin öz branch-ı
və öz təlimat faylı var. **Əvvəl bu faylı, sonra öz faylınızı oxuyun.**

Ümumi prioritetlər, asılılıqlar və progress: [`../CAPSTONE_FINAL_PLAN.md`](../../CAPSTONE_FINAL_PLAN.md).
Sənəd dəyişiklikləri: [`../TASK_RECONCILIATION.md`](../../TASK_RECONCILIATION.md).

| Üzv | Aktiv branch | Tapşırıq | Fayl | Yoxlanılmış vəziyyət (2026-12-01) |
|---|---|---|---|---|
| Ali Azimzada | `feat/breach-intel` | Breach Intelligence v2, arxitektura və inteqrasiya | [ali-azimzada.md](ali-azimzada.md) | implementasiya commit-i yoxdur |
| Heydar Ibrahimov | `feature/severity-scoring` | 0-100 risk skoru və risk-əsaslı gate | [heydar-ibrahimov.md](heydar-ibrahimov.md) | PR #3 açıqdır, CI qırmızıdır |
| Lala Aliyeva | `feat/rules-v2` | Yeni provayder qaydaları + token checksum yoxlaması | [lala-aliyeva.md](lala-aliyeva.md) | implementasiya commit-i yoxdur |
| Khayyam Sharbatli | `feat/benchmark` | gitleaks və TruffleHog ilə müqayisə (precision/recall) | [khayyam-sharbatli.md](khayyam-sharbatli.md) | corpus, metrics və runner commit olunub; PR yoxdur |
| Lala Maharramli | `feat/precommit-baseline` | Pre-commit hook + baseline rejimi | [lala-maharramli.md](lala-maharramli.md) | 6 feature commit-i; draft PR #4 |
| Fizuli Gasimov | `feat/ci-integrations` | CI/CD v2: Code Quality, JUnit, GitLab, PR şərhi və release | [fizuli-gasimov.md](fizuli-gasimov.md) | brief commit olunub; implementasiya yoxdur |

> **Vəziyyət qaydası:** yalnız GitHub-da görünən kod və test nəticəsi təsdiqlənmiş sayılır. Bir üzvün
> lokal kompüterində ola biləcək push olunmamış iş “yoxdur” kimi qəbul edilmir; sadəcə **NOT VERIFIED**-dir.

Bütün branch-lar `feat/branch-exposure`-dan yaradılıb. Bu, hackathon-dan sonrakı ilk yenilikdir:
secret HEAD-dən silinsə də başqa branch-da qalıbsa "active" sayılır. Yəni hər kəs ən son kodla
başlayır. `feat/branch-exposure` PR #1 ilə `main`-ə merge olunub. Aktiv branch-lar inteqrasiyadan
əvvəl ən son `origin/main` ilə sinxronlaşdırılmalıdır (aşağıda, “Merge qaydası”).

---

## 1. Quraşdırma (bir dəfə)

```powershell
git clone https://github.com/aliazmv/LeakLens.git
cd LeakLens
git checkout feat/<sizin-branch>          # məs. feat/risk-score
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest       # branch-dakı bütün testlər keçməlidir
.\.venv\Scripts\ruff.exe check .           # gözlənilən: All checks passed!
```

Linux/macOS: `.venv/bin/pip`, `.venv/bin/pytest`, `.venv/bin/ruff`.

İşə başlamazdan əvvəl bu iki əmr **yaşıl** olmalıdır. Olmursa, işə başlamayın, Ali-yə yazın.

## 2. AI ilə necə işləmək

AI köməkçisinə (Claude Code, Cursor, Copilot, ChatGPT və s.) ilk mesajda bunları verin:

1. Bu faylı (`docs/tasks/README.md`).
2. Öz tapşırıq faylınızı (`docs/tasks/<ad>.md`).
3. `docs/CODEBASE.md`, `docs/ARCHITECTURE.md` və `CONTRIBUTING.md`.

Hər tapşırıq faylının sonunda **"AI-yə veriləcək başlanğıc prompt"** bölməsi var. Onu olduğu kimi
kopyalayın. Claude Code istifadə edirsinizsə, repo qovluğunda `claude` işə salıb promptu yapışdırmaq kifayətdir.

**AI ilə işləyərkən qaydalar:**
- **Kiçik addımlarla irəliləyin.** Hər addımdan sonra `pytest` və `ruff check .` işlədin və commit edin.
  AI-dən bir dəfəyə "hamısını yaz" istəməyin.
- **AI-nin yazdığı kodu oxuyun.** Başa düşmədiyiniz sətri commit etməyin. Müdafiədə
  "bu kod nə edir?" soruşulacaq.
- **AI testləri "keçsin" deyə zəiflətməməlidir.** Köhnə testlərdən biri sınırsa, səbəbini anlayın.
  Testi yalnız davranış qəsdən dəyişibsə dəyişin və bunu commit mesajında yazın.
- **AI real secret yaratmamalıdır.** Test dəyərləri yalnız `leaklens/fakes.py` ilə generasiya olunur
  (aşağıdakı qızıl qaydalara baxın).

## 3. Qızıl qaydalar (pozulsa PR qəbul olunmur)

1. **Heç vaxt real secret commit etməyin, hətta vaxtı keçmiş olanı da.** Test və demo dəyərlərini
   `leaklens/fakes.py` generasiya edir. Yeni provayder üçün oraya generator əlavə edin.
2. **Tam secret heç yerdə çap olunmamalı, log-a yazılmamalı və saxlanmamalıdır.**
   `masking.mask_secret()` və `masking.fingerprint()` istifadə edin. Testlərdə
   `assert secret in text` yazmayın, `tests/conftest.py`-dəki `assert_no_leak()` funksiyasından istifadə edin.
3. **Şəbəkə funksiyaları opt-in olmalıdır** (bayraqla aktivləşir), timeout-u olmalıdır və şəbəkə
   olmayanda `unknown` vəziyyətinə keçib scan-ı dayandırmamalıdır.
4. **Testlərdə real şəbəkəyə müraciət olmur.** `httpx.MockTransport` istifadə edin
   (`tests/test_intel.py`-də nümunə var).
5. Hər yeni Python modulu docstring ilə başlayır və orada `Author/Owner: <ad> (<rol>)` sətri olur.
6. `ruff check .` təmiz olmalıdır (sətir uzunluğu 100).
7. `.leaklens.yml`-a yeni açar əlavə edirsinizsə, `LeakLensConfig`-ə sahə və validator əlavə edin.
   Naməlum açarlar rədd edilir.

## 4. Commit və PR

- Commit mesajı [Conventional Commits](https://www.conventionalcommits.org/) formatında olur:
  `feat(risk): ...`, `fix(rules): ...`, `test: ...`, `docs: ...`
- Hər məntiqi addım ayrıca commit-dir. Bir nəhəng "final" commit olmamalıdır.
- `CHANGELOG.md`-də `## [Unreleased]` altına öz bölmənizi əlavə edin.
- Öz bölmənizi `README.md`-də yeniləyin: istifadə, konfiqurasiya və test sayı.
- İş bitəndə GitHub-da **`main`-ə Pull Request** açın, reviewer olaraq Ali-ni əlavə edin.
  PR təsvirinə tapşırıq faylındakı **"Yoxlama siyahısı"**nı köçürüb hər bəndi işarələyin.
- CI (lint, 3 Python versiyasında testlər, demo scan, self-scan) yaşıl olmalıdır.

## 5. Merge qaydası

1. `feat/branch-exposure` artıq PR #1 ilə `main`-ə merge olunub.
2. Sonra hər kəs öz branch-ını yeniləyir. Paylaşılmış/push olunmuş branch üçün non-destructive merge
   üstün tutulur; rebase və force-push yalnız team-lead təsdiqi ilə edilir:
   ```powershell
   git fetch origin
   git merge origin/main
   git push
   ```
3. Konflikt ehtimalı olan yerlər: `models.py` (`Finding`-ə yeni sahələr), `cli.py` (yeni bayraqlar),
   `CHANGELOG.md`, `README.md`. Konflikt olanda **hər iki tərəfin** dəyişikliyini saxlayın.
   Başqasının sahəsini silməyin.
4. Cari merge sırası: precommit-baseline, rules-v2, risk-score, breach-intel,
   ci-integrations, benchmark. Benchmark ən sonda merge olunur ki, son vəziyyəti ölçsün;
   ci-integrations risk/baseline/breach interfeyslərini istehlak etdiyinə görə onlardan sonra gəlir.
5. `leaklens/reporting/`-ə toxunan PR-lara Ali ilə yanaşı Fizuli reviewer əlavə olunur.

## 6. Hamı üçün ümumi yoxlama (öz yoxlama siyahınızdan əlavə)

```powershell
.\.venv\Scripts\python.exe -m pytest                       # branch-dakı bütün testlər keçməlidir
.\.venv\Scripts\ruff.exe check .                           # təmiz
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo --force
.\.venv\Scripts\leaklens.exe scan demo-repo --out reports\check
#   gözlənilən: 14 finding (rules-v2 yeni demo secret əlavə etməyibsə), "Policy gate FAILED", exit 1
.\.venv\Scripts\leaklens.exe scan . --fail-on high         # LeakLens-in öz tarixçəsi: PASSED olmalıdır
git diff origin/main --stat                                # yalnız öz sahənizin faylları dəyişməlidir
```

Self-scan **FAILED** verirsə, deməli kodunuza və ya testinizə real görünüşlü secret yazılıb.
Onu `fakes.py` ilə runtime-da generasiya olunan dəyərlə əvəz edin.
