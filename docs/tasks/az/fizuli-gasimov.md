> **Archived original (Azerbaijani).** Kept for its implementation details. The English brief
> [`../fizuli-gasimov.md`](../fizuli-gasimov.md) defines the current scope and status; where the two differ, it wins.

# Tapşırıq: CI/CD inteqrasiyası v2. GitLab, PR şərhi və buraxılış pipeline-ı

**Sahibi:** Fizuli Gasimov (Reporting & CI/CD Engineer) · **Branch:** `feat/ci-integrations` · **Müddət:** ~2 həftə
**Əvvəlcə oxuyun:** [README.md](README.md) (ümumi qaydalar)

> **STATUS: TƏSDİQLƏNİB — cari capstone tapşırığı.**
> Altı nəfərlik bölgü komanda rəhbəri tərəfindən 2026-12-01 tarixində təsdiqlənib. Bu brief Fizulinin
> hackathon dövründəki Reporting/CI/CD sahəsini genişləndirir; mövcud töhfələri yenidən yazmır.
> Prioritetlər, asılılıqlar və inteqrasiya qaydası: [`docs/CAPSTONE_FINAL_PLAN.md`](../../CAPSTONE_FINAL_PLAN.md).
> Dəyişiklik jurnalı: [`docs/TASK_RECONCILIATION.md`](../../TASK_RECONCILIATION.md).

> **CLEANUP ONLY — NO SCOPE CHANGE:** `main`-də merge olunan original brief-in Code Quality, JUnit,
> GitLab, PR comment, Action test, release və documentation tələbləri saxlanılıb. Status, verified
> corrections, reviewer/dependency/demo/DoD məlumatı əlavə olunub. Əlavə Action input-ları ayrıca
> **TƏKLİF** kimi işarələnib və təsdiq olmadan scope-a daxil deyil.

- **P0:** original brief-in §1–§6 tələbləri və acceptance checklist-i.
- **P1:** original brief-də opsional `gitlab-secrets` formatı.
- **P2/later:** SBOM/provenance və əlavə enterprise CI platformaları yalnız P0-dan sonra.

## Vəziyyət (2026-12-01, yoxlanılıb)

| Bənd | Vəziyyət |
|---|---|
| Remote `feat/ci-integrations` | mövcuddur (`0f45874`), yalnız task brief commit-i |
| §0-dakı hackathon infrastrukturu | **tamamlanıb**, CI-də yaşıldır |
| Bu tapşırığın implementasiya bəndləri (§1–§6) | GitHub-da təsdiqlənmiş implementasiya yoxdur |

### Sənədin iddiaları kodla yoxlanıldı (2026-12-01)

| Sənəddəki iddia | Nəticə | Sübut |
|---|---|---|
| GitHub-da SARIF yüklənir, job summary yazılır | ✅ düzdür | `action.yml` `upload-sarif`; `markdown.py:49` → `$GITHUB_STEP_SUMMARY` |
| GitLab template scan edir, nəticə MR-da görünmür | ✅ düzdür | `examples/ci/gitlab-ci.yml`: yalnız `artifacts:paths`, `artifacts:reports:` yoxdur |
| Jenkins/GitLab/Azure üçün JUnit formatı yoxdur | ✅ düzdür | `reporting/__init__.py`: `FORMATS = ("json","html","sarif","defectdojo")` |
| PR-a şərh yazılmır | ✅ düzdür | repo-da `pr-comment` / issue-comment kodu yoxdur |
| `action.yml`-ın “tapıldı → exit 1” yolu CI-da yoxlanmır | ✅ düzdür | self-scan job-u `uses: ./` ilə **öz təmiz tarixçəsini** scan edir |
| Buraxılış əl ilədir | ✅ düzdür | `release.yml` yoxdur; Docker Hub `aliazmv/leaklens` 2026-11-21-də əl ilə push olunub |
| Day 6 GitLab CI sizin adınızadır | ✅ düzdür | `docs/ROADMAP.md:46` |
| Day 13 release sizin adınızdadır | ⚠️ qismən | `docs/ROADMAP.md:77` — **Lala Maharramli + Fizuli** (birgə buraxılış) |
| PR nömrəsi `notify.py` kimi `GITHUB_EVENT_PATH`-dən oxunur | ❌ **yanlış** | `notify.py:118-120` yalnız `GITHUB_RUN_ID`/`GITHUB_REPOSITORY`/`GITHUB_SERVER_URL` işlədir |
| TestPyPI-da `leaklens` adı boşdur | ❌ **tutulub** | PyPI v1.3.0 və TestPyPI v0.1.0 — başqa layihələr |

## 0. Artıq mövcud olan infrastruktur — təkrar yazmayın

Bunlar hackathon dövründə hazırlanıb və işləyir; üzərinə **əlavə** edirsiniz, yenidən yazmırsınız:

- `leaklens/reporting/`: `json_report.py`, `html_report.py`, `sarif.py`, `defectdojo.py`, `markdown.py`,
  `terminal.py`, `policy.py`, `__init__.py` (`FORMATS`, `parse_formats`, `write_reports`).
- `action.yml` (composite Action: `fail-on`, `format`, `since`, `max-commits`, `min-confidence`,
  `check-breach`, `check-osv`, `notify`, SARIF upload, artifact, exit code) — **tarixçə scan-ı üçün tam işləyir,
  lakin CI-də "tapıldı → exit 1" yolu yoxlanmır.**
- `.github/workflows/leaklens.yml` (lint + test 3.11/3.12/3.13, demo scan, self-scan),
  `.github/workflows/docker.yml` (build + smoke; publish əl ilə).
- `examples/ci/gitlab-ci.yml`, `examples/ci/Jenkinsfile`, `examples/ci/github-actions.yml`.
- `leaklens/notify.py` (env-dən konfiqurasiya, `httpx`, timeout) — PR şərhi üçün **nümunə** kimi istifadə edin.

## Niyə?

LeakLens CI-da yalnız GitHub-da tam işləyir: SARIF code scanning-ə yüklənir, job summary yazılır.
Başqa yerlərdə developer yalnız exit kodu və artifact görür:

- **GitLab:** `examples/ci/gitlab-ci.yml` scan edir, amma nəticə MR-da görünmür. Developer artifact-ı
  yükləyib HTML-i açmalıdır. GitLab-ın MR widget-ləri (Code Quality, test reports) pulsuz tier-də də
  işləyir, sadəcə LeakLens onların formatını yazmır.
- **Jenkins / Azure DevOps / GitLab:** hamısının oxuduğu ümumi format (JUnit XML) yoxdur.
- **GitHub PR:** nəticə yalnız Actions tab-ındadır, PR-a şərh yazılmır.
- **`action.yml` test olunmayıb:** self-scan job-u LeakLens-in öz təmiz tarixçəsini scan edir. Yəni
  action-ın "secret tapıldı, exit 1" yolu CI-da heç vaxt yoxlanmır.
- **Buraxılış əl ilədir.** Roadmap-də Day 6 ("GitLab CI template") və Day 13 ("Tag v1.0.0 ... publish
  to TestPyPI") sizin adınızadır (`docs/ROADMAP.md`).

## Nə ediləcək

### 1. İki yeni hesabat formatı (`leaklens/reporting/`)

**a) `--format codequality`** → `<repo>.codequality.json` (GitLab Code Quality, CodeClimate JSON-un alt çoxluğu)

- Hər finding bir obyektdir: `description`, `check_name` (= `rule_id`), `fingerprint`, `severity`,
  `location.path`, `location.lines.begin`.
- Severity xəritəsi: critical → `blocker`, high → `critical`, medium → `major`, low → `minor`.
- `fingerprint` = `Finding.id` (`LL-...`, stabildir). ⚠️ `Finding.fingerprint` secret-in tam SHA-256-dır,
  onu bu fayla **yazmayın**. MR widget-ini MR-a girişi olan hər kəs görür.
- `description`: qayda adı, exposure, ilk commit tarixi və qısa SHA. Məsələn:
  `GitHub PAT: ACTIVE secret, first committed 2026-03-02 (a1b2c3d4)`. Maskalanmış dəyər də yazılmır.
- Archived finding-lərin faylı HEAD-də yoxdur. Onlar da daxil edilir, amma `description` `ARCHIVED (history only)`
  ilə başlayır. GitLab-ın bunu necə göstərdiyini yoxlayıb `docs/CI.md`-də yazın.
- ⚠️ Sahələri GitLab-ın rəsmi sənədindən ("Code Quality report format") yoxlayın.
- **Əlavə (inteqrasiya):** `baselined` finding Code Quality faylına **düşmür** (qəbul edilmiş risk MR widget-ini
  doldurmamalıdır); `risk_score` varsa `description`-a `risk 87/100` kimi yazılır.
- **Qərar qaydası:** əgər GitLab test layihəsində archived finding-lər "file not found" kimi görünürsə,
  onları Code Quality-dən çıxarıb JUnit-də `skipped` kimi saxlayın və bunu `docs/CI.md`-də sənədləşdirin.

**b) `--format junit`** → `<repo>.junit.xml` (GitLab `artifacts:reports:junit`, Jenkins `junit` step, Azure DevOps)

- `<testsuite name="LeakLens">`. Hər finding bir `<testcase>`-dir: `classname` = `rule_id`,
  `name` = `<file>:<line> (<Finding.id>)`.
- Gate-i pozan finding `<failure>` olur, qalanları `<skipped>` olur.
  **Məntiqi təkrar yazmayın:** `reporting/policy.py`-dəki `evaluate_gate`-i çağırın. Gate parametrləri
  artıq `result.settings["fail_on"]` və `result.settings["min_confidence"]`-də var — yeni parametr
  əlavə etmək lazım deyil, `write_reports` imzası dəyişmir.
- `baselined=True` olan finding həmişə `<skipped>` olur (gate onu saymır).
- Finding yoxdursa, bir keçən testcase (`LeakLens policy gate`) yazılır ki, CI "boş report" xətası verməsin.
- XML `xml.etree.ElementTree` ilə qurulur, string birləşdirmə ilə yox. Fayl adında `<`, `&`, `"` ola bilər.
- `risk_score` varsa `failure` mesajına `risk 87/100` əlavə olunur.

Hər iki format üçün: `FORMATS` və `parse_formats` (`reporting/__init__.py`), CLI-da `--format` help-i
(`scan`, `scan-multi`, `report`), `action.yml`-da `format` input-unun təsviri.
Opsional, vaxt qalsa: `--format gitlab-secrets` (GitLab Secret Detection report). Bu yalnız Ultimate tier-də görünür.

### 2. GitLab şablonu (`ci/gitlab/leaklens.yml`, yeni)

- `examples/ci/gitlab-ci.yml`-i include edilə bilən şablona çevirin. `spec: inputs:` istifadə edin
  (GitLab CI/CD inputs): `stage`, `image`, `fail-on`, `formats`, `output-dir`.
- `artifacts:reports:codequality` və `artifacts:reports:junit`, `when: always`. HTML/JSON adi artifact kimi qalır.
- MR pipeline-larında və default branch-da işləyir (`rules:`), `GIT_DEPTH: "0"`.
- Image tag-i pin olunur (`aliazmv/leaklens:<versiya>`), `latest` yox.
- DefectDojo və alert sətirləri qalır (masked CI/CD variable-larla, indiki kimi).
- Repo private olduğu üçün `include: remote:` raw GitHub linki ilə işləməyəcək. `docs/CI.md`-də iki yolu yazın:
  faylı layihəyə kopyalayıb `include: local:` və repo public olanda `include: remote:`.
  `examples/ci/gitlab-ci.yml` şablona istinad edən qısa nümunəyə çevrilir.
- **Real yoxlama gitlab.com-da:** test layihəsi yaradın, demo repo-nu push edin, fake secret əlavə edən
  commit ilə MR açın. Code Quality və test report widget-lərinin screenshot-unu PR-a əlavə edin.
  Yeni formatlar Docker Hub-dakı image-də hələ yoxdur. Image-i lokal build edin (`docker build`), test
  layihənizin GitLab Container Registry-sinə push edin və şablonun `image` input-u ilə onu verin.

### 3. GitHub Action (`action.yml`)

**a) Baseline Action input-u — TƏKLİF, TƏSDİQ GÖZLƏYİR**

- Yeni input `baseline` (default `""`). Dolu olanda `leaklens scan --baseline <fayl>` işlədilir.
- Baseline faylı repoda saxlanılır (`git add` ilə), Action onu olduğu kimi ötürür.
- **Baseline məntiqini təkrar yazmayın** — matching və gate `leaklens/baseline.py` + `reporting/policy.py`-dədir.
- Job summary və output-larda `New: N / Baselined: M` görünməlidir (`summary.new`, `summary.baselined`).
- `staged` **input kimi əlavə olunmur**: CI-də staged index yoxdur (checkout bir commit-dir). Staged scan
  lokal hook və ayrıca CI testi ilə yoxlanılır (§3c).

**b) PR şərhi** — yeni input `comment-on-pr` (default `"false"`). `true` olanda və hadisə `pull_request`-dirsə,
PR-a şərh yazılır: gate nəticəsi, saylar, ən vacib 10 finding (maskalanmış). Mətn üçün mövcud
`reporting/markdown.py` (`render_markdown`) istifadə olunur.

- Yeni CLI komandası `leaklens pr-comment <report.json>`. Konfiqurasiya yalnız env-dəndir: `GITHUB_TOKEN`,
  `GITHUB_REPOSITORY`, PR nömrəsi `GITHUB_EVENT_PATH`-dən. `httpx` ilə, timeout-la.
- **Düzəliş (yoxlanıldı 2026-12-01):** `notify.py` `GITHUB_EVENT_PATH`-i **oxumur** — yalnız `GITHUB_RUN_ID`,
  `GITHUB_REPOSITORY`, `GITHUB_SERVER_URL` ilə run URL-i qurur (`notify.py:118-120`). Ona görə PR nömrəsi
  üçün event parsing **sıfırdan** yazılmalıdır; mövcud helper yoxdur.
- Hər push-da yeni şərh yazılmır. Gizli marker (`<!-- leaklens-report -->`) ilə əvvəlki şərh tapılır və **yenilənir**.
- Fork-dan gələn PR-da `GITHUB_TOKEN` yalnız oxuya bilir. 403 olanda `::warning::` çap olunur, job şərhə görə sınmır.
- Lazım olan icazə: `pull-requests: write` (issue comments endpoint-i). `docs/CI.md`-də nümunə workflow olsun.
- ⚠️ REST endpoint-lərini GitHub-ın rəsmi sənədindən yoxlayın (issue comments: list, create, update).
- ⚠️ **`pull_request_target` istifadə etməyin** — o, fork PR-ın kodunu yüksək icazə ilə işlədir. Yalnız
  `pull_request` + read-only token + 403-də warning.

**c) Action-ın öz testi:** `.github/workflows/leaklens.yml`-a yeni `action-test` job-u. Demo repo yaradılır,
`uses: ./` ilə scan olunur (`continue-on-error: true`, `upload-sarif: false`). Növbəti addım
`steps.<id>.outputs.exit-code == 1` və `findings` = demo-dakı gözlənilən say (indi 14) olduğunu yoxlayır.
Hər iki yeni format da bu job-da yaradılıb yoxlanır.
**Əlavə:** həmin job-da `leaklens install-hook` + fake secret ilə `git commit` bloklanması və
`baseline create` → `New: 0` ssenarisi də yoxlanılır (Lala-nın funksiyaları CI-də ilk dəfə işləyir).

**d) Risk gate input-u — TƏKLİF, TƏSDİQ GÖZLƏYİR:** `fail-on-risk` input-unu siz `action.yml`-a əlavə edirsiniz,
`--fail-on-risk` bayrağını və düsturu Heydar yazır. Sizin hissə yalnız env ilə ötürmə + CI yoxlamasıdır.

### 4. Buraxılış pipeline-ı (`.github/workflows/release.yml`, yeni)

- Trigger: `v*` tag push və `workflow_dispatch`. Sonuncu **dry-run**-dır: build edir, heç nə publish etmir.
- Addımlar:
  1. testlər;
  2. tag `pyproject.toml`-dakı versiya ilə eynidir (fərqlidirsə, dayanır);
  3. `python -m build` (sdist + wheel), `twine check`;
  4. smoke test: wheel təmiz venv-ə quraşdırılır, sonra `leaklens --version` və demo scan (exit 1 gözlənilir);
  5. **TestPyPI**-ya Trusted Publishing (OIDC, `pypa/gh-action-pypi-publish`). Heç bir token secret-i olmur;
  6. GitHub Release: release notes `CHANGELOG.md`-dəki həmin versiyanın bölməsindən götürülür, wheel və sdist əlavə olunur.
- **Docker push bu workflow-a əlavə olunmur.** Docker Hub secret-ləri CI-a qoyulmur (komanda qərarı),
  image-i Ali əl ilə push edir. `docker.yml` indiki kimi yalnız build və smoke test edir.
- **YOXLANILDI (2026-12-01):** `leaklens` adı **həm PyPI, həm TestPyPI-da başqa layihəyə aiddir**
  (PyPI: “Leakage & drift QA for ML datasets”, v1.3.0; TestPyPI: “Local-first ML dataset leakage audit tool”, v0.1.0).
  Ona görə Trusted Publishing üçün “pending publisher” bu adla **yaradıla bilməz**.
  Variantlar (**komanda qərarı tələb olunur**):
  (a) distribusiya adını dəyişmək (məs. `leaklens-scanner`) — CLI `leaklens` olaraq qalır,
  `[project.scripts]` və `pip install -e .` təsirlənmir;
  (b) yalnız GitHub Release + Docker image ilə buraxmaq, PyPI-nı P3-ə saxlamaq.
  Trusted Publisher-i repo admin-i (Ali) qurur; ona dəqiq dəyərləri verin: ad, owner/repo `aliazmv/LeakLens`,
  workflow `release.yml`, environment `testpypi`.
- **Texniki qeyd (yoxlanıldı):** `build` və `twine` `pyproject.toml`-un `[dev]` extras-ında yoxdur; workflow
  onları ayrıca `python -m pip install build twine` ilə quraşdırmalıdır. `python -m build` addımı da
  `[build-system]`-ə (`setuptools>=77`) uyğun işləyir.
- Real yoxlama v1.0.0-dan əvvəl olur: bütün branch-lar merge olunandan sonra `1.0.0rc1` ilə (Day 12),
  Lala Maharramli ilə birlikdə. Bu branch-da yalnız dry-run yaşıl olmalıdır.
- **Təhlükəsizlik:** publish addımı yalnız `refs/tags/v*` üçün, ayrı `environment: testpypi`, yalnız
  `id-token: write` icazəsi; `workflow_dispatch` heç vaxt publish etmir.

### 5. Sənədlər

- Yeni `docs/CI.md`: GitHub Action, GitLab şablonu, Jenkins (`junit` step), hər format harada görünür
  (hansı tier-də pulsuzdur), lazım olan icazələr, PR şərhi və fork məhdudiyyəti.
- Yeni `docs/RELEASE.md`: tag, TestPyPI, GitHub Release, Docker (əl ilə). `CONTRIBUTING.md`-dəki
  "Releasing" bölməsi oraya link verir.
- README: formatlar siyahısı, CI bölməsi `docs/CI.md`-yə link. CHANGELOG `[Unreleased]`.

### 6. `reporting/` modulunun reviewer-i

`leaklens/reporting/` sizin modulunuzdur və digər üç tapşırıq ona toxunur: risk-score (terminal, HTML,
SARIF, DefectDojo, policy), precommit-baseline (policy, SARIF `baselineState`, DefectDojo) və
breach-intel (reporter-lər). Onların PR-larına **reviewer olaraq siz də əlavə olunursunuz**.
Sizin branch-ınız onlardan sonra merge olunur. Rebase-dən sonra yeni formatlara onların sahələrini əlavə edin:

- `baselined` finding-lər Code Quality-də olmur, JUnit-də `<skipped>` olur;
- `risk_score` Code Quality `description`-ına və JUnit `failure` mesajına yazılır (`risk 87/100`).

## Prioritetlər

**Orijinal brief-in scope-u dəyişdirilməyib:** §1–§6-dakı Code Quality, JUnit, GitLab template,
PR comment, Action testi, release pipeline və sənədlər cari tapşırığın P0 qəbul meyarlarıdır.
`gitlab-secrets` formatı orijinal brief-də açıq şəkildə opsionaldır və P1-dir.

Aşağıdakı daha kiçik “deadline slice” əvvəlki auditdə təklif olunub, lakin komanda rəhbəri ayrıca
təsdiqləməyib. Buna görə bu cədvəl scope-u və Definition of Done-u dəyişmir:

| Səviyyə | Bəndlər | Nəticə |
|---|---|---|
| **Təklif olunan ilk slice** | §1a codequality, §1b junit, §2 GitLab şablonu, §3c action-test job, testlər + `docs/CI.md` | CI-da görünən nəticə |
| **Təklif olunan ikinci slice** | §3b sticky PR şərhi, §4 release dry-run | PR və buraxılış avtomatlaşdırması |
| **Ayrıca təsdiq tələb edir** | §3a `baseline`, §3d `fail-on-risk` Action input-ları | Başqa üzvlərin feature-lərini Action-a bağlayır |
| **P2** | Real GitLab MR yoxlaması, Jenkins/Azure geniş testi, TestPyPI pending publisher hazırlığı | sübut və miqyas |
| **P3** | `gitlab-secrets` formatı, enterprise inteqrasiyalar, supply-chain (SBOM/provenance) | gələcək |

## Asılılıqlar (başqasının işi bitmədən başlamayın)

| Asılılıq | Sahibi | Nə üçün |
|---|---|---|
| `--baseline` CLI bayrağı | **Lala Maharramli** (hazırdır, `f511f5a`) | §3a Action input |
| `Finding.baselined`, `summary.new/baselined` | **Lala Maharramli** (hazırdır) | Code Quality/JUnit semantikası |
| `--fail-on-risk`, `Finding.risk_score` | **Heydar Ibrahimov** | §3d, §6 |
| `breach_count` (varsa) | **Ali Azimzada** | yalnız description zənginləşdirməsi (opsional) |
| Branch protection / required checks | **Ali Azimzada** (admin) | release qapısı |

## Toxunacağınız fayllar

yeni `leaklens/reporting/codequality.py`, `junit.py`, `pr_comment.py`, `leaklens/reporting/__init__.py`,
`leaklens/cli.py` (`--format` help-i və `pr-comment` komandası; Ali review edir), `action.yml`,
`.github/workflows/leaklens.yml` (`action-test`), yeni `.github/workflows/release.yml`,
yeni `ci/gitlab/leaklens.yml`, `examples/ci/gitlab-ci.yml`, `examples/ci/Jenkinsfile` (`junit` step),
yeni `docs/CI.md`, `docs/RELEASE.md`, `CONTRIBUTING.md`, yeni `tests/test_ci_formats.py`, `tests/test_pr_comment.py`.

## Testlər (minimum)

- Code Quality: lazımi sahələr var, severity xəritəsi düzdür, `fingerprint` iki scan arasında eynidir.
  Faylda tam secret, maskalanmış dəyər və `Finding.fingerprint` (secret hash-i) yoxdur (`assert_no_leak` + əlavə yoxlama).
  `baselined` finding faylda yoxdur.
- JUnit: XML parse olunur, `failures`/`skipped` sayları gate ilə uyğundur (`fail_on="high"` və `"none"`),
  `baselined` finding `skipped`-dir, finding olmayanda 1 keçən testcase olur, xüsusi simvollu fayl adı XML-i sındırmır,
  tam secret yoxdur.
- `parse_formats("codequality,junit")` işləyir, naməlum format xəta verir.
- PR şərhi (`httpx.MockTransport`): marker-li köhnə şərh varsa PATCH, yoxdursa POST. 403 (fork) və timeout
  xəbərdarlıq verir, exit kodu dəyişmir. Token heç yerdə çap olunmur. Şərhdə tam secret yoxdur. `pull_request`
  olmayan hadisədə heç bir sorğu getmir.
- `release.yml` unit test olunmur. Versiya-tag yoxlaması ayrıca skriptdədirsə (məs. `scripts/check_version.py`), onun testi olur.

## Yoxlama siyahısı (PR-a köçürün)

- [ ] `pytest` hamısı keçir, `ruff check .` təmizdir
- [ ] `leaklens scan demo-repo --format codequality,junit` iki faylı yaradır, hər ikisində tam secret və secret hash-i yoxdur
- [ ] gitlab.com test layihəsində MR-da Code Quality və test report widget-ləri LeakLens finding-lərini göstərir (screenshot PR-da)
- [ ] CI-da `action-test` job-u yaşıldır: action demo repo-da `exit-code=1` və gözlənilən `findings` sayını qaytarır
- [ ] `action-test` job-u hook-un commit-i blokladığını və `baseline create` → `New: 0` olduğunu yoxlayır
- [ ] Test PR-ında `comment-on-pr: true` ilə şərh yazılır, ikinci push-da köhnə şərh yenilənir (screenshot)
- [ ] `release.yml` `workflow_dispatch` dry-run yaşıldır: build, `twine check`, smoke test keçir, heç nə publish olunmur
- [ ] TestPyPI Trusted Publisher dəyərləri Ali-yə verilib
- [ ] `docs/CI.md`, `docs/RELEASE.md`, README, CHANGELOG yenilənib, self-scan PASSED
- [ ] risk-score və precommit-baseline merge olunandan sonra rebase edilib, `baselined` və `risk_score` yeni formatlarda var

## Necə yoxlamaq olar (manual)

```powershell
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo --force
.\.venv\Scripts\leaklens.exe scan demo-repo --format json,codequality,junit --out reports\ci
.\.venv\Scripts\python.exe -c "import json;d=json.load(open('reports/ci/demo-repo.codequality.json'));print(len(d), sorted({x['severity'] for x in d}))"
.\.venv\Scripts\python.exe -c "import xml.etree.ElementTree as E;r=E.parse('reports/ci/demo-repo.junit.xml').getroot();print([(s.get('tests'),s.get('failures'),s.get('skipped')) for s in r.iter('testsuite')])"
docker build -t leaklens:ci-test .        # GitLab testi üçün. Öz test layihənizin registry-sinə push edin
```

## Fərdi demo və müdafiə

**Demo (2 dəqiqə):** demo repo → `--format codequality,junit` → iki fayl açılır; CI-da `action-test` job-u
qırmızıdan yaşıla keçir; PR-a şərh (sticky) yenilənir; `release.yml` dry-run yaşıl.

**Müdafiədə veriləcək 5 sual:**
1. Niyə Code Quality faylında `Finding.fingerprint` yox, `Finding.id` var?
2. JUnit-də `failure` ilə `skipped` sərhədi necə çəkilir və niyə `policy.py` yenidən yazılmır?
3. Fork PR-da şərh niyə yazılmır və bu niyə təhlükəsizlik qərarıdır?
4. TestPyPI publish-in `workflow_dispatch`-də niyə işləməməsi vacibdir?
5. `staged` niyə Action input-u deyil?

**Qəbul ediləcək məhdudiyyət:** real GitLab MR widget yoxlaması GitLab hesabı və test layihəsi tələb edir;
vaxt olmasa, P2-də qalır və `docs/CI.md`-də "verified / not verified" kimi açıq yazılır.

## Definition of Done

P0 bəndləri işləyir, testlər və `ruff` təmizdir, `docs/CI.md` yazılıb, self-scan PASSED, PR açılıb
reviewer (Ali + Lala M.) təsdiq edib, heç bir faylda tam secret/maskalanmış dəyər/secret hash-i yoxdur.

## AI-yə veriləcək başlanğıc prompt

```
You are working on LeakLens (Python 3.11+, Git-history secret scanner). Read docs/tasks/README.md,
docs/tasks/fizuli-gasimov.md, docs/CAPSTONE_FINAL_PLAN.md, docs/CODEBASE.md, docs/ARCHITECTURE.md,
CONTRIBUTING.md, leaklens/reporting/ (all files), leaklens/policy.py, leaklens/baseline.py,
leaklens/cli.py (scan, report), leaklens/notify.py, action.yml, .github/workflows/ and examples/ci/ first.

Task: "CI/CD integrations v2" exactly as described in docs/tasks/fizuli-gasimov.md, one step per commit,
running pytest and ruff after each: 1) --format codequality (GitLab Code Quality) and --format junit
reporters with tests (baselined findings excluded from Code Quality and <skipped> in JUnit; reuse
reporting/policy.evaluate_gate with result.settings["fail_on"]/["min_confidence"], do not reimplement the
gate), 2) include-able GitLab template ci/gitlab/leaklens.yml with spec:inputs and artifacts:reports,
3) action.yml: `baseline` input wired to `leaklens scan --baseline`, no `staged` input, and an action-test
job in CI that proves the hook blocks a fake secret and a baseline turns the gate green, 4) P1: sticky PR
comment (`leaklens pr-comment`, httpx, upsert by hidden marker, fork PRs degrade to a warning, never
pull_request_target) and .github/workflows/release.yml (tag + workflow_dispatch dry-run, build, twine check,
smoke test, TestPyPI trusted publishing only on tags, GitHub Release from CHANGELOG; no Docker Hub secrets),
5) docs/CI.md, docs/RELEASE.md, README, CHANGELOG.

For every external format (GitLab Code Quality, JUnit as read by GitLab and Jenkins, GitHub REST issue
comments, PyPI trusted publishing) tell me which official documentation you used; if you are not sure about
a field, say so instead of guessing. Hard rules: never print/log/persist a full secret; Code Quality and
JUnit files contain neither masked values nor Finding.fingerprint (it is the secret's SHA-256); tests use
httpx.MockTransport only (no real network); fake secrets only via leaklens/fakes.py; ruff line length 100.
Start by showing me the Code Quality JSON and JUnit XML you will produce for one demo finding, and the list
of files you will change.
```
