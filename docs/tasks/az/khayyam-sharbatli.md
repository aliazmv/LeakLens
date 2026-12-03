> **Archived original (Azerbaijani).** Kept for its implementation details. The English brief
> [`../khayyam-sharbatli.md`](../khayyam-sharbatli.md) defines the current scope and status; where the two differ, it wins.

# Tapşırıq: Benchmark. LeakLens, gitleaks və TruffleHog müqayisəsi

**Sahibi:** Khayyam Sharbatli (Entropy & Quality Engineer) · **Branch:** `feat/benchmark` · **Müddət:** ~2 həftə
**Əvvəlcə oxuyun:** [README.md](README.md) (ümumi qaydalar)

> **VƏZİYYƏT (2026-12-01, team-lead review) — CLEANUP ONLY, SCOPE DƏYİŞMİR**
> Remote branch `feat/benchmark`: `cd8b2ea`, `e1b5893`, `85085f8` commit-lərində metrics,
> synthetic corpus/ground truth və LeakLens/gitleaks/TruffleHog normalizer-lı runner var. PR və CI
> yoxdur; buna görə nəticələr implementasiya olunub, amma acceptance **NOT VERIFIED** sayılır.
> Üç-alət müqayisəsinin P1-ə keçirilməsi təklifi təsdiqlənməyib; original scope qüvvədədir.
> Prioritetlər: [`../CAPSTONE_FINAL_PLAN.md`](../../CAPSTONE_FINAL_PLAN.md).
> Dəyişiklik jurnalı: [`../TASK_RECONCILIATION.md`](../../TASK_RECONCILIATION.md).
> Reviewer: **Lala Aliyeva** (yeni qaydalar). Asılılıq: yoxdur — dərhal başlaya bilərsiniz.
> Qeyd: branch **ən son** merge olunur, çünki birləşmiş məhsulu ölçür.

## Cari delivery contract — CLEANUP ONLY, NO SCOPE CHANGE

- **P0:** deterministic corpus + ground truth, unified runner, LeakLens/gitleaks/TruffleHog nəticə
  normalizasiyası, precision/recall/F1 və exposure metrics, regression tests, `docs/EVALUATION.md`.
- **P1:** yalnız original brief-də əlavə/optional public-repo genişləndirmələri.
- **P2/later:** böyük public corpus və uzunmüddətli trend analizi P0 final ölçməsindən sonra.
- **Reviewer:** Lala Aliyeva; yeni rule-lar və ground truth id-ləri uyğunlaşdırılmalıdır.
- **Fərdi demo:** eyni corpusda üç alətin nəticələri, TP/FP/FN və P/R/F1 cədvəli; raw secret göstərilmir.
- **Definition of Done:** unit testlər şəbəkə/Docker tələb etmir, pinned tool versiyaları sənədlənib,
  final merged məhsul yenidən ölçülüb, evaluation docs + CI + PR review hazırdır.

## Niyə?

Capstone müdafiəsində ilk sual bu olacaq: *"Mövcud alətlərdən nə ilə yaxşısınız?"* İndi buna
rəqəmlərlə cavab yoxdur. Roadmap (Day 1-2) evaluation corpus, precision/recall və gitleaks/TruffleHog
ilə müqayisə tələb edir. Bu işin nəticəsi final report-un **"Evaluation"** bölməsi olacaq.

## Nə ediləcək

### 1. Korpus (`benchmark/corpus.yaml`)
- **Ground truth olan sintetik repo-lar** (precision/recall bunlarla hesablanır):
  - `leaklens/demo.py` demo repo-su (14 planted secret, `Planted` siyahısı hazır ground truth-dur);
  - 3 yeni sintetik generator (`benchmark/synthetic.py`). Bunlar `fakes.py` ilə runtime-da yaradılır,
    hər biri üçün ground truth JSON olur:
    1. **"noisy"**: çoxlu placeholder, UUID, hash, base64 şəkil, lock faylları. Real secret azdır, FP ölçülür;
    2. **"history"**: secret-lər əlavə olunub silinir, rename olunur, branch-larda qalır, merge olunur. Tarixçə və branch exposure ölçülür;
    3. **"providers"**: hər qaydadan 1 secret, müxtəlif fayl tiplərində (yaml, json, .env, py, js, xml, ipynb).
- **Public repo-lar** (ground truth yoxdur, alətlər arası razılaşma və əl ilə triage ölçülür):
  `Plazmaz/leaky-repo`, `trufflesecurity/test_keys`, `GitGuardian/sample_secrets`, `OWASP/NodeGoat`,
  `OWASP/railsgoat` + öz seçdiyiniz 5 müxtəlif dilli orta ölçülü repo. Commit SHA-nı **pin edin** ki, nəticə təkrarlana bilsin.

### 2. Runner (`benchmark/run.py`)
- Üç aləti eyni repo-larda işlədir. Docker image-lərin versiyalarını pin edin:
  - LeakLens: `leaklens scan <repo> --format json --fail-on none`
  - gitleaks: `docker run --rm -v <repo>:/repo zricethezav/gitleaks:<versiya> git /repo --report-format json --report-path ...`
  - TruffleHog: `docker run --rm -v <repo>:/repo trufflesecurity/trufflehog:<versiya> git file:///repo --json --no-verification`
  - ⚠️ CLI bayraqlarını alətlərin **öz `--help`**-indən yoxlayın, versiyalar arasında dəyişir.
- Çıxışları vahid formata çevirir: `(repo, file, line, rule/detector, sha256(secret))`.
  **Secret-in özü saxlanmır**, yalnız fingerprint (`leaklens.masking.fingerprint`) qalır.
  gitleaks/TruffleHog JSON-u secret-i açıq verir. Normalizasiya addımında dərhal hash-ə çevirib xam JSON-u silin.
- Ölçülür: vaxt (wall clock), pik yaddaş (Windows-da `psutil`, Docker üçün `docker stats` və ya `/usr/bin/time -v`), finding sayı.

### 3. Metriklər (`benchmark/metrics.py`)
- Sintetik repo-lar: TP / FP / FN, **precision, recall, F1**. Uyğunlaşdırma fingerprint ilə aparılır,
  alternativ olaraq file + line ±1.
- Public repo-lar: Venn (yalnız LeakLens / yalnız gitleaks / yalnız TruffleHog / hamısı) və fərqlərin
  **əl ilə triage-i**: `benchmark/triage.csv` (fingerprint-in ilk 12 simvolu, alət, TP/FP, səbəb).
  Triage-də secret yazılmır.
- LeakLens-ə xas metrik: **branch-only secret-lər**. Digər alətlər bunu "active/archived" kimi ayırmır. Bunu göstərin.
- Performans: secret/1k commit, saniyə/1k commit.

### 4. Hesabat (`docs/EVALUATION.md`)
- Metodologiya: korpus, versiyalar, kompüter, təkrarlamaq üçün əmrlər.
- Cədvəllər: precision/recall/F1 hər alət üçün, vaxt/yaddaş, Venn sayları.
- **Dürüst nəticələr:** LeakLens harada geri qalır? FN-lərin səbəbləri. Bunlar Lala Aliyeva-ya
  (yeni qaydalar) və sizin filtrlərə input olur.
- Bir qrafik (PNG və ya SVG): precision vs recall.

### 5. Regressiya testləri
Triage-də tapdığınız hər LeakLens FP və FN üçün `tests/`-ə test əlavə edin (`fakes` ilə). Düzəliş
filtr/entropy tərəfindədirsə, onu da edin: bu sizin modulunuzdur.

## Toxunacağınız fayllar
yeni `benchmark/` qovluğu (`corpus.yaml`, `synthetic.py`, `run.py`, `metrics.py`, `triage.csv`, `README.md`),
yeni `docs/EVALUATION.md`, `leaklens/detectors/filters.py` / `entropy.py` (düzəlişlər), `tests/`,
`.gitignore` (`benchmark/out/`), `pyproject.toml` (lazım olsa, `benchmark` extra: `psutil`, `matplotlib`).
`benchmark/` **paketə daxil edilmir** (`pyproject.toml` `packages.find` yalnız `leaklens*`-dır, belə də qalsın).

## Testlər (minimum)
- `metrics.py`: kiçik əl ilə qurulmuş nümunədə TP/FP/FN və precision/recall düz hesablanır.
- Normalizasiya: gitleaks və TruffleHog nümunə JSON-u (fake dəyərlərlə, test daxilində qurulmuş) vahid formata düz çevrilir, çıxışda secret yoxdur (`assert_no_leak`).
- Sintetik generator: ground truth sayı yaradılan secret sayına bərabərdir, deterministikdir (eyni seed, eyni repo).
- Benchmark runner-in özü CI-da **işləmir** (Docker və şəbəkə tələb edir), yalnız unit testlər işləyir.

## Yoxlama siyahısı (PR-a köçürün)
- [ ] `pytest` hamısı keçir, `ruff check .` təmizdir
- [ ] `python benchmark/run.py --synthetic-only` Docker olmadan da işləyir (yalnız LeakLens)
- [ ] Tam run təkrarlana bilir: versiyalar və SHA-lar pin olunub, əmrlər `docs/EVALUATION.md`-dədir
- [ ] `benchmark/out/`-da və repo-da heç bir açıq secret yoxdur (`git grep` + self-scan PASSED)
- [ ] `docs/EVALUATION.md`-də precision/recall/F1 cədvəli, vaxt/yaddaş və triage xülasəsi var
- [ ] Ən azı 3 regressiya testi triage nəticələrindən gəlir
- [ ] README-də "Evaluation" bölməsi yeni sənədə link verir

## Necə yoxlamaq olar (manual)
```powershell
.\.venv\Scripts\python.exe benchmark\run.py --synthetic-only          # yalnız LeakLens, sürətli
.\.venv\Scripts\python.exe benchmark\run.py --tools leaklens,gitleaks,trufflehog --out benchmark\out
.\.venv\Scripts\python.exe benchmark\metrics.py benchmark\out           # cədvəlləri çap edir
.\.venv\Scripts\leaklens.exe scan . --fail-on high                      # self-scan: PASSED
```

## AI-yə veriləcək başlanğıc prompt
```
You are working on LeakLens (Python 3.11+, Git-history secret scanner). Read docs/tasks/README.md,
docs/tasks/khayyam-sharbatli.md, docs/CODEBASE.md, CONTRIBUTING.md, leaklens/demo.py (Planted ground
truth), leaklens/fakes.py, leaklens/masking.py and leaklens/detectors/filters.py first.

Task: build the benchmark described in docs/tasks/khayyam-sharbatli.md in a top-level benchmark/
folder (not part of the installed package), one step per commit: 1) metrics.py + unit tests,
2) synthetic.py (3 generators with ground truth, deterministic seeds), 3) run.py with normalizers for
LeakLens, gitleaks and TruffleHog JSON (pin docker image versions; check each tool's --help for the
current flags instead of assuming), 4) docs/EVALUATION.md with tables. Raw secrets from other tools'
output must be converted to leaklens.masking.fingerprint immediately and never written to disk.

Hard rules: never commit or print a real secret; fake secrets only via leaklens/fakes.py; unit tests
must not need Docker or network; ruff line length 100. Start by proposing the benchmark/ file layout
and the unified finding schema.
```
