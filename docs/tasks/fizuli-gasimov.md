# Tapşırıq: CI/CD inteqrasiyası v2. GitLab, PR şərhi və buraxılış pipeline-ı

**Sahibi:** Fizuli Gasimov (Reporting & CI/CD Engineer) · **Branch:** `feat/ci-integrations` · **Müddət:** ~2 həftə
**Əvvəlcə oxuyun:** [README.md](README.md) (ümumi qaydalar)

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

**b) `--format junit`** → `<repo>.junit.xml` (GitLab `artifacts:reports:junit`, Jenkins `junit` step, Azure DevOps)
- `<testsuite name="LeakLens">`. Hər finding bir `<testcase>`-dir: `classname` = `rule_id`,
  `name` = `<file>:<line> (<Finding.id>)`.
- Gate-i pozan finding `<failure>` olur, qalanları (threshold-dan aşağı və ya `min_confidence`-dən aşağı) `<skipped>` olur.
  Bunun üçün writer gate parametrlərini bilməlidir. Məntiqi təkrar yazmayın, `reporting/policy.py`-dən istifadə edin.
  `write_reports`-un imzasını geriyə uyğun saxlayın (yeni parametrlər default-la).
- Finding yoxdursa, bir keçən testcase (`LeakLens policy gate`) yazılır ki, CI "boş report" xətası verməsin.
- XML `xml.etree.ElementTree` ilə qurulur, string birləşdirmə ilə yox. Fayl adında `<`, `&`, `"` ola bilər.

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
- **PR şərhi**, yeni input `comment-on-pr` (default `"false"`). `true` olanda və hadisə `pull_request`-dirsə,
  PR-a şərh yazılır: gate nəticəsi, saylar, ən vacib 10 finding (maskalanmış). Mətn üçün mövcud
  `reporting/markdown.py` (`render_markdown`) istifadə olunur.
  - Yeni CLI komandası `leaklens pr-comment <report.json>`. Konfiqurasiya yalnız env-dəndir: `GITHUB_TOKEN`,
    `GITHUB_REPOSITORY`, PR nömrəsi `GITHUB_EVENT_PATH`-dən (`notify.py` kimi). `httpx` ilə, timeout-la.
  - Hər push-da yeni şərh yazılmır. Gizli marker (`<!-- leaklens-report -->`) ilə əvvəlki şərh tapılır və **yenilənir**.
  - Fork-dan gələn PR-da `GITHUB_TOKEN` yalnız oxuya bilir. 403 olanda `::warning::` çap olunur, job şərhə görə sınmır.
  - Lazım olan icazə: `pull-requests: write`. `docs/CI.md`-də nümunə workflow olsun.
  - ⚠️ REST endpoint-lərini GitHub-ın rəsmi sənədindən yoxlayın (issue comments: list, create, update).
- **Action-ın öz testi:** `.github/workflows/leaklens.yml`-a yeni `action-test` job-u. Demo repo yaradılır,
  `uses: ./` ilə scan olunur (`continue-on-error: true`, `upload-sarif: false`). Növbəti addım
  `steps.<id>.outputs.exit-code == 1` və `findings` = demo-dakı gözlənilən say (indi 14) olduğunu yoxlayır.
  Hər iki yeni format da bu job-da yaradılıb yoxlanır.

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
- TestPyPI-də əvvəlcə `leaklens` adının boş olduğunu yoxlayın. Tutulubsa, alternativ adı komanda ilə razılaşdırın.
  Trusted Publisher-i ("pending publisher") repo admin-i (Ali) qurur. Siz ona dəqiq dəyərləri verin: layihə adı,
  owner/repo `aliazmv/LeakLens`, workflow `release.yml`, environment `testpypi`.
- Real yoxlama v1.0.0-dan əvvəl olur: bütün branch-lar merge olunandan sonra `1.0.0rc1` ilə (Day 12),
  Lala Maharramli ilə birlikdə. Bu branch-da yalnız dry-run yaşıl olmalıdır.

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

## Toxunacağınız fayllar
yeni `leaklens/reporting/codequality.py`, `junit.py`, `pr_comment.py`, `leaklens/reporting/__init__.py`,
`leaklens/cli.py` (`--format` help-i və `pr-comment` komandası; Ali review edir), `action.yml`,
`.github/workflows/leaklens.yml` (`action-test`), yeni `.github/workflows/release.yml`,
yeni `ci/gitlab/leaklens.yml`, `examples/ci/gitlab-ci.yml`, `examples/ci/Jenkinsfile` (`junit` step),
yeni `docs/CI.md`, `docs/RELEASE.md`, `CONTRIBUTING.md`, yeni `tests/test_ci_formats.py`, `tests/test_pr_comment.py`.

## Testlər (minimum)
- Code Quality: lazımi sahələr var, severity xəritəsi düzdür, `fingerprint` iki scan arasında eynidir.
  Faylda tam secret, maskalanmış dəyər və `Finding.fingerprint` (secret hash-i) yoxdur (`assert_no_leak` + əlavə yoxlama).
- JUnit: XML parse olunur, `failures`/`skipped` sayları gate ilə uyğundur (`fail_on="high"` və `"none"`),
  finding olmayanda 1 keçən testcase olur, xüsusi simvollu fayl adı XML-i sındırmır, tam secret yoxdur.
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

## AI-yə veriləcək başlanğıc prompt
```
You are working on LeakLens (Python 3.11+, Git-history secret scanner). Read docs/tasks/README.md,
docs/tasks/fizuli-gasimov.md, docs/CODEBASE.md, docs/ARCHITECTURE.md, CONTRIBUTING.md,
leaklens/reporting/ (all files), leaklens/cli.py (scan, report), leaklens/notify.py, action.yml,
.github/workflows/ and examples/ci/ first.

Task: "CI/CD integrations v2" exactly as described in docs/tasks/fizuli-gasimov.md, one step per
commit, running pytest and ruff after each: 1) --format codequality (GitLab Code Quality) and
--format junit reporters with tests, 2) include-able GitLab template ci/gitlab/leaklens.yml with
spec:inputs and artifacts:reports, 3) action.yml: opt-in sticky PR comment (`leaklens pr-comment`,
httpx, upsert by hidden marker, fork PRs degrade to a warning) and an action-test job in CI,
4) .github/workflows/release.yml (tag + workflow_dispatch dry-run, build, twine check, smoke test,
TestPyPI via trusted publishing, GitHub Release from CHANGELOG; no Docker Hub secrets),
5) docs/CI.md, docs/RELEASE.md, README, CHANGELOG.

For every external format (GitLab Code Quality, JUnit as read by GitLab and Jenkins, GitHub REST
issue comments, PyPI trusted publishing) tell me which official documentation you used; if you are
not sure about a field, say so instead of guessing. Hard rules: never print/log/persist a full
secret; Code Quality and JUnit files contain neither masked values nor Finding.fingerprint (it is
the secret's SHA-256); tests use httpx.MockTransport only (no real network); fake secrets only via
leaklens/fakes.py; ruff line length 100. Start by showing me the Code Quality JSON and JUnit XML
you will produce for one demo finding, and the list of files you will change.
```
