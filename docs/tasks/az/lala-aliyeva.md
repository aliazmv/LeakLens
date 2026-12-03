> **Archived original (Azerbaijani).** Kept for its implementation details. The English brief
> [`../lala-aliyeva.md`](../lala-aliyeva.md) defines the current scope and status; where the two differ, it wins.

# Tapşırıq: Detection Rules v2. Yeni provayderlər və token checksum yoxlaması

**Sahibi:** Lala Aliyeva (Detection Rules Engineer) · **Branch:** `feat/rules-v2` · **Müddət:** ~2 həftə
**Əvvəlcə oxuyun:** [README.md](README.md), sonra mütləq [../RULES.md](../../RULES.md)

> **VƏZİYYƏT (2026-12-01, team-lead review) — CLEANUP ONLY, SCOPE DƏYİŞMİR**
> Remote branch `feat/rules-v2`: `cb4ec19`-dan sonra implementasiya commit-i **yoxdur**;
> lokal iş varsa **NOT VERIFIED**. Checksum-un P1-ə keçirilməsi təklifi təsdiqlənməyib;
> orijinal rules + checksum scope-u qüvvədədir.
> Prioritetlər: [`../CAPSTONE_FINAL_PLAN.md`](../../CAPSTONE_FINAL_PLAN.md).
> Dəyişiklik jurnalı: [`../TASK_RECONCILIATION.md`](../../TASK_RECONCILIATION.md).
> Reviewer: **Khayyam Sharbatli** (benchmark qaydaları istehlak edir). Asılılıq: yoxdur — dərhal başlaya bilərsiniz.

## Cari delivery contract — CLEANUP ONLY, NO SCOPE CHANGE

- **P0:** ən azı 10 yeni provider rule-u, runtime fake generator-ları, remediation guide-ları,
  positive/negative testlər, GitHub/npm checksum validation və RULES/README/CHANGELOG sənədləri.
- **P1:** original brief-də opsional demo genişləndirməsi və yalnız komanda tərəfindən ayrıca təsdiqlənən ideyalar.
- **P2/later:** əlavə provider-lər və heuristics yalnız benchmark nəticəsi P0 boşluğu göstərərsə.
- **Reviewer:** Khayyam Sharbatli; benchmark ground truth yeni rule id-lərini istehlak edir.
- **Fərdi demo:** hər yeni provider üçün bir valid fake tapılır, invalid/checksum-broken nümunələr tapılmır.
- **Definition of Done:** official format mənbələri sənədlənib, regression testləri + Ruff + self-scan + CI keçir.

## Niyə?

LeakLens-də 37 qayda var. Roadmap-də (Day 2-3) "top missed providers" üçün qaydalar və GitHub/npm
token-ləri üçün checksum yoxlaması planlaşdırılıb. Checksum yoxlaması saxta pozitivləri azaldır:
token formatı uyğun gəlsə də checksum düz deyilsə, bu real token deyil.

Mövcud qaydalar: `leaklens rules list` və ya `leaklens/detectors/rules.yaml`.
**GitLab PAT, npm, PyPI, Twilio artıq var.** Onları təkrarlamayın.

## Nə ediləcək

### 1. Ən azı 10 yeni qayda
Hər biri üçün provayderin **rəsmi sənədindən** formatı yoxlayın və mənbə linkini `docs/RULES.md`-də yazın.
Namizədlər:

| Provayder | Təxmini format (rəsmi sənəddən yoxlayın!) |
|---|---|
| HashiCorp Vault | `hvs.` / `hvb.` / `hvr.` prefiksli token |
| Doppler | `dp.pt.` / `dp.st.` / `dp.sa.` ... |
| DigitalOcean | `dop_v1_` + 64 hex (həmçinin `doo_v1_`, `dor_v1_`) |
| Hugging Face | `hf_` + ~34 hərf |
| Mailgun | `key-` + 32 hex (açar sözlə birlikdə) |
| Datadog | 32 hex API key (yalnız `datadog`/`dd_api_key` açar sözü ilə) |
| Heroku | `HRKU-` prefiksli yeni token-lər |
| Postman | `PMAK-` + 24 hex + `-` + 34 hex |
| New Relic | `NRAK-` + 27 simvol |
| Sentry | `sntrys_` (org auth token) |
| Linear | `lin_api_` + 40 simvol |
| Atlassian / Jira | `ATATT3` prefiksli API token |
| Cloudflare | API token (açar sözlə) |
| Azure AD client secret | `~` olan 40 simvolluq secret (açar sözlə, aşağı confidence) |

Hər qayda üçün (`docs/RULES.md` addımları):
1. `rules.yaml`-da `id`, `name`, `category`, `regex` (`(?P<secret>...)` qrupu ilə), `keywords`
   (sürətli prefilter, mütləqdir), `base_severity`, `confidence`, `remediation_key`, `impact`.
2. `leaklens/fakes.py`-də generator. Prefiks **bölünmüş** şəkildə yazılır (`"hv" + "s."`), seeded RNG istifadə olunur.
   Belə olmasa, GitHub push protection və self-scan repo-nu bloklayar.
3. `remediation/guides.yaml`-da provayderə uyğun addımlar: harada revoke etmək, audit log harada.
4. Testlər: 1 pozitiv (fake ilə), ən azı 2 neqativ (placeholder `hvs.xxxxx`, sənəddəki nümunə, qısa/uzun look-alike).

### 2. Checksum yoxlaması (`leaklens/detectors/checksums.py`, yeni)
- **GitHub token-ləri** (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`): son 6 simvol əvvəlki 30 simvolun
  CRC32 dəyərinin base62 kodlamasıdır. GitHub-un 2021 "new token formats" blog yazısında izah olunub, rəsmi mənbədən yoxlayın.
- **npm** (`npm_`) token-ləri də eyni CRC32/base62 sxemindən istifadə edir. Yoxlayın.
- Qaydaya `checksum: github` kimi sahə əlavə edin (`Rule` modelinə).
- Checksum düzdürsə, confidence `0.99`, tag `checksum-valid`. Səhvdirsə, finding **atılmır**, confidence
  `0.3`-ə düşür və tag `checksum-invalid` olur. Səbəb: köhnə formatlı token-lər və ya test dəyərləri ola bilər.
  Bunu `docs/RULES.md`-də əsaslandırın.
- ⚠️ `fakes.py`-dəki GitHub generatoru indi təsadüfi son 6 simvol yaradır. Onu **düz checksum** yaradan
  hala gətirin, yoxsa demo və testlərdə confidence düşəcək. `checksum-invalid` üçün ayrıca generator əlavə edin.

### 3. Demo (opsional, amma tövsiyə olunur)
`leaklens/demo.py`-ə 2 yeni secret əlavə etmək olar, məsələn Vault token. Bu halda demo sayı 14-dən
dəyişəcək. `tests/test_e2e_demo.py`, `tests/test_dashboard.py` (8/9 active sayları), `docs/DEMO.md` və
README-dəki nümunə çıxışı yeniləyin.

## Toxunacağınız fayllar
`leaklens/detectors/rules.yaml`, `regex.py` (`Rule` modeli), yeni `checksums.py`, `pipeline.py` (checksum çağırışı),
`leaklens/fakes.py`, `leaklens/remediation/guides.yaml`, `tests/test_regex_rules.py` (+ yeni `tests/test_checksums.py`),
`docs/RULES.md`, README-də "37 rules" yazılan bütün yerlər (`grep -rn "37" README.md docs`).

## Testlər (minimum)
- Hər yeni qayda: 1 pozitiv + 2 neqativ.
- Checksum: düzgün fake → valid, bir simvolu dəyişdirilmiş → invalid, confidence və tag-lər düzdür.
- `tests/test_regex_rules.py`-də "hər qaydanın fake-i var" tipli test varsa, avtomatik yeni qaydaları da əhatə edir. Yoxlayın.
- Performans: `rules.yaml`-dakı hər qaydanın `keywords`-ü var (testlə yoxlayın).

## Yoxlama siyahısı (PR-a köçürün)
- [ ] `pytest` hamısı keçir, `ruff check .` təmizdir
- [ ] `leaklens rules list` yeni qaydaları göstərir, say README ilə uyğundur
- [ ] Hər yeni qayda üçün `docs/RULES.md`-də rəsmi mənbə linki var
- [ ] Self-scan PASSED. Repo-da heç bir real görünüşlü token yoxdur (GitHub push protection xəbərdarlıq vermir)
- [ ] Demo scan-da GitHub PAT finding-inin tag-lərində `checksum-valid` var
- [ ] Yeni secret-lər demo-ya əlavə olunubsa, bütün saylar (test, DEMO.md, README) yenilənib
- [ ] Yalançı pozitiv yoxlaması: `leaklens scan .` (LeakLens-in öz repo-su) yeni qaydalardan finding çıxarmır

## Necə yoxlamaq olar (manual)
```powershell
.\.venv\Scripts\leaklens.exe rules list
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo --force
.\.venv\Scripts\leaklens.exe scan demo-repo --format json --out reports\rules
.\.venv\Scripts\python.exe -c "import json;d=json.load(open('reports/rules/demo-repo.json'));print([(f['rule_id'],f['tags']) for f in d['findings'] if f['rule_id'].startswith('github')])"
# Böyük real repo-da yalançı pozitivləri yoxlamaq üçün (nəticəyə əl ilə baxın):
.\.venv\Scripts\leaklens.exe scan https://github.com/OWASP/NodeGoat.git --out reports\rules-fp --fail-on none
```

## AI-yə veriləcək başlanğıc prompt
```
You are working on LeakLens (Python 3.11+, Git-history secret scanner). Read docs/tasks/README.md,
docs/tasks/lala-aliyeva.md, docs/RULES.md, CONTRIBUTING.md, leaklens/detectors/rules.yaml,
leaklens/detectors/regex.py, leaklens/detectors/pipeline.py, leaklens/fakes.py and
tests/test_regex_rules.py first.

Task: "Detection Rules v2" as described in docs/tasks/lala-aliyeva.md. Work one provider per commit:
rule in rules.yaml (with keywords), fake generator in fakes.py (split prefixes, seeded RNG),
remediation guide, one positive and two negative tests, docs/RULES.md entry with the official
source URL. For every token format, tell me which official documentation you based it on; if you
are not sure about a format, say so instead of guessing. Then implement GitHub/npm CRC32+base62
checksum validation in leaklens/detectors/checksums.py and make the GitHub fake generator produce
valid checksums.

Hard rules: never write a literal real-looking token in source or tests (generate at runtime);
never print a full secret; run pytest and ruff after each commit; ruff line length 100.
Start by listing the existing rule ids and proposing the 10 new rules with their regexes.
```
