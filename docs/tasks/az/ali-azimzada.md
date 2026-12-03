> **Archived original (Azerbaijani).** Kept for its implementation details. The English brief
> [`../ali-azimzada.md`](../ali-azimzada.md) defines the current scope and status; where the two differ, it wins.

# Tapşırıq: Breach Intelligence v2. Sızmış secret-lər data breach-lərdə varmı?

**Sahibi:** Ali Azimzada (Core Architect) · **Branch:** `feat/breach-intel` · **Müddət:** ~2 həftə
**Əvvəlcə oxuyun:** [README.md](README.md) (ümumi qaydalar)

> **VƏZİYYƏT (2026-12-01, team-lead review) — CLEANUP ONLY, SCOPE DƏYİŞMİR**
> Remote branch `feat/breach-intel`: `cb4ec19`-dan sonra implementasiya commit-i **yoxdur**;
> lokal iş varsa **NOT VERIFIED**. Əvvəlki P0 kəsimi təsdiqlənməyib, ona görə orijinal scope qüvvədədir.
> Prioritetlər: [`../CAPSTONE_FINAL_PLAN.md`](../../CAPSTONE_FINAL_PLAN.md).
> Dəyişiklik jurnalı: [`../TASK_RECONCILIATION.md`](../../TASK_RECONCILIATION.md).
> Reviewer: **Heydar Ibrahimov** (`intel/` və risk inteqrasiyası). Asılılıq: Lala Maharramli-nin
> `models.py` dəyişiklikləri PR #4-dədir; əvvəl branch `origin/main` ilə sinxronlaşdırılmalıdır.

## Cari delivery contract — CLEANUP ONLY, NO SCOPE CHANGE

- **P0:** per-rule `breach_check`, npmrc decode, `breach_count`, təhlükəsiz HIBP cache, offline
  `--breach-db`, opt-in account breach, maskalanmış reporter inteqrasiyası, `docs/BREACH.md` və testlər.
- **P1:** yalnız original brief-də açıq şəkildə optional kimi göstərilən genişləndirmələr.
- **P2/later:** original scope-dan kənar yeni breach provider-ləri yalnız P0-dan sonra.
- **Reviewer:** Heydar Ibrahimov; shared `models.py`/`scanner.py` dəyişikliklərini Lala M. də yoxlayır.
- **Fərdi demo:** online HIBP k-anonymity + ikinci scan cache hit; offline DB scan; account yoxlamasının
  yalnız opt-in olduqda email göndərdiyini göstərmək.
- **Definition of Done:** bütün checklist, mock-network testləri, maskalama, docs, self-scan, CI və PR review.

## Niyə?

Hackathon versiyası yalnız bir şeyi yoxlayır: `password` və `database` kateqoriyalı secret-ləri
Have I Been Pwned **Pwned Passwords** bazasında k-anonymity ilə axtarır
(`leaklens/intel/breach.py`, `--check-breach`). Tapılarsa, severity `critical` olur.

Bunlar yoxlanmır:
- **URL-dəki parollar** (`https://user:pass@host`, `url-credentials`), `.npmrc` auth,
  XML parolları və digər "insanın seçdiyi" parollar;
- **hesablar**: secret-in yanındakı email/istifadəçi adı (DB URI-dəki `user`) və commit
  müəllifinin email-i hansı breach-lərdə görünüb? Breach-də olan hesabın parolu sızıbsa, risk daha da yüksəkdir;
- **hansı breach-lər**: hesabatda yalnız `found` görünür. Breach adı, tarixi və sayı göstərilmir;
- **offline/CI rejimi**: internet olmayan CI-da yoxlama ümumiyyətlə işləmir;
- **cache**: hər scan eyni prefix-ləri yenidən soruşur.

## Nə ediləcək

### 1. Parol breach yoxlamasını genişləndirmək (`leaklens/intel/breach.py`)
- Yoxlanılan kateqoriyaları qayda səviyyəsində idarə edin. `rules.yaml`-a `breach_check: true`
  sahəsi əlavə edin. Bunun üçün `detectors/regex.py`-dəki Rule modelinə sahə və default lazımdır.
  `generic-password`, `database-uri`, `url-credentials`, `xml-password`, `npmrc-auth` qaydalarında aktivləşdirin.
  API token-ləri (AWS, Stripe və s.) yoxlanmır: onlar təsadüfidir və Pwned Passwords-da olmazlar.
- `npmrc-auth` base64 `user:pass` saxlayır. Yoxlamadan əvvəl decode edib yalnız parol hissəsini yoxlayın.
- Tapılanda neçə dəfə göründüyünü (count) də saxlayın: `Finding.breach_count: int | None`.
  API cavabındakı `SUFFIX:COUNT`-dan götürülür, indi isə atılır.
- **Disk cache:** `~/.cache/leaklens/hibp/<prefix>` (Windows: `%LOCALAPPDATA%\leaklens\cache`),
  TTL 7 gün. Cache-də tam hash yox, **yalnız API-nin qaytardığı cavab** saxlanır.
  Secret-in özü və ya hash-i heç vaxt diskə yazılmır.

### 2. Offline rejim: `--breach-db <fayl>`
- HIBP-nin rəsmi yükləyicisi ilə (`PwnedPasswordsDownloader`) yüklənmiş SHA-1 faylı
  (`HASH:COUNT`, sıralanmış) üzərində **binary search** ilə axtarış. Fayl çox böyükdür (~30-40 GB),
  ona görə yaddaşa yüklənməməli, `seek` ilə oxunmalıdır.
- Testlər üçün `tests/` daxilində kiçik sıralanmış fayl generasiya edin, runtime-da `fakes`-dən.
- `--breach-db` verilibsə, şəbəkəyə **heç bir** sorğu getmir.

### 3. Hesab (email) breach yoxlaması: `--check-account-breach`
- Mənbələr:
  - **XposedOrNot** (pulsuz, açarsız): `GET https://api.xposedornot.com/v1/check-email/{email}`.
    Tapılanda breach adlarını, tapılmayanda 404 qaytarır.
  - **HIBP v3** (opsional, pullu açar, `HIBP_API_KEY` env): `GET https://haveibeenpwned.com/api/v3/breachedaccount/{account}?truncateResponse=false`,
    `hibp-api-key` header-i ilə. `User-Agent` tələb olunur, 404 tapılmadı deməkdir, 429 rate limit deməkdir.
  - ⚠️ API formatlarını kodlaşdırmazdan əvvəl **rəsmi sənədlərdə yoxlayın**. Burada yazılanlar
    başlanğıc nöqtəsidir.
- Yoxlanacaq hesablar:
  - `database-uri` və `url-credentials` qaydalarında istifadəçi adı email formatındadırsa, o email.
    Bu qaydaların regex-ində `user` qrupu artıq var.
  - `--include-authors` verilibsə, secret-i commit edən müəllifin email-i. `CommitInfo` email
    saxlamırsa, `git/history.py`-də `git log` formatına `%ae` əlavə edin.
- **Məxfilik:** k-anonymity-dən fərqli olaraq email açıq göndərilir. Ona görə:
  ayrıca opt-in bayraq olmalıdır, CLI-da xəbərdarlıq çap olunmalıdır və README-nin
  "Security notes" bölməsində yazılmalıdır. Hər email bir dəfə soruşulur (dedup). Rate limit-ə hörmət edin:
  sorğular arasında gecikmə qoyun, 429-da `Retry-After`-ə əməl edin.
- Nəticə: `Finding.account_breaches: list[str]` (breach adları), `account_breach_status`.

### 4. Skor və hesabatlar
- `scoring/severity.py`: parol breach-də tapılıbsa, severity `critical` olur (bu artıq var).
  Hesab breach-də tapılıbsa, severity **bir pillə qalxır** (yeni qayda). `describe_impact`-ə mətn əlavə edin:
  `BREACHED ACCOUNT: <email-mask> appears in N breach(es): Adobe, LinkedIn ...`
- Email-lər hesabatda maskalanır: `al***@gmail.com`. Bunun üçün `masking.py`-yə `mask_email()` əlavə edin.
- Göstəriləcək yerlər: terminal summary (`Breached: N`), HTML report (detail-də breach adları),
  dashboard (lifecycle-də "Found in breaches" addımı), DefectDojo `severity_justification`
  və tag `breached`, Telegram/Slack bildirişi, SARIF `properties`.
- `RepoSummary`-ə `breached_accounts: int` əlavə edin.

### 5. Sənədlər
- `docs/BREACH.md`: hər mənbə nəyi yoxlayır, nə göndərilir (k-anonymity vs açıq email), nə saxlanır,
  offline rejim necə qurulur. Bu, final report-un "Credential Cross-Checking" bölməsi üçün əsasdır.
- README: Usage, Configuration, Security notes. CHANGELOG `[Unreleased]`.

## Toxunacağınız fayllar
`leaklens/intel/breach.py` (əsas), yeni `leaklens/intel/accounts.py`, `leaklens/scanner.py` (`_enrich`),
`leaklens/models.py`, `leaklens/masking.py`, `leaklens/detectors/rules.yaml` + `regex.py` (`breach_check`),
`leaklens/cli.py` (`scan` və `scan-multi` bayraqları), `leaklens/scoring/severity.py`, reporter-lər,
`tests/test_intel.py` və ya yeni `tests/test_breach_v2.py`, `docs/BREACH.md`.

## Testlər (minimum)
- Pwned Passwords sorğusunda yalnız 5 simvolluq prefix göndərilir (MockTransport-da URL yoxlanır), count parse olunur, padding (`:0`) nəzərə alınmır.
- `breach_check: false` olan qayda (məs. `aws-access-key-id`) heç vaxt sorğu göndərmir.
- `npmrc-auth`: base64 decode olunur, yalnız parol hissəsinin hash-i soruşulur.
- Disk cache: ikinci scan-da sorğu sayı 0 olur, TTL keçəndə yenidən soruşulur, cache faylında secret və ya tam hash yoxdur.
- `--breach-db`: tapılır, tapılmır, faylın ilk və son sətri yoxlanır, şəbəkə client-i çağırılmır.
- Account: XposedOrNot found və 404, HIBP 404 və 429 (`Retry-After`), timeout zamanı `unknown`, eyni email bir dəfə soruşulur.
- Hesabatlarda tam email və tam secret yoxdur (`assert_no_leak`).
- Scanner inteqrasiyası: breached account olan finding-in severity-si bir pillə qalxır.

## Yoxlama siyahısı (PR-a köçürün)
- [ ] `pytest` hamısı keçir, `ruff check .` təmizdir
- [ ] Testlərdə real şəbəkə yoxdur (internetsiz kompüterdə də testlər keçir)
- [ ] `leaklens scan demo-repo --check-breach` işləyir: demo-dakı `generic-password` və DB parolu yoxlanır, nəticə hesabatda görünür
- [ ] İnternet söndürülüb `--check-breach` işlədiləndə scan dayanmır, `unknown` + xəbərdarlıq görünür
- [ ] `--breach-db tests/...` ilə şəbəkəsiz yoxlama işləyir
- [ ] `--check-account-breach` olmadan heç bir email xaricə göndərilmir (MockTransport ilə test olunub)
- [ ] HTML, JSON, DefectDojo, dashboard və Telegram-da email maskalanıb, tam secret yoxdur
- [ ] `docs/BREACH.md`, README (Security notes daxil), CHANGELOG yenilənib
- [ ] `leaklens scan . --fail-on high` (self-scan) PASSED

## Necə yoxlamaq olar (manual)
```powershell
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo --force
.\.venv\Scripts\leaklens.exe scan demo-repo --check-breach --out reports\breach
# terminalda "Breached: N" görünməlidir. reports\breach\demo-repo.html-də generic-password detail-inə baxın
.\.venv\Scripts\leaklens.exe scan demo-repo --check-breach --out reports\breach   # 2-ci dəfə: cache-dən, sorğu olmamalıdır
```
Öz email-inizi `postgres://<sizin-email>:x@db/app` kimi demo fayla qoyub `--check-account-breach`
ilə yoxlaya bilərsiniz. Bunu yalnız lokal test repo-da edin, commit etməyin.

## AI-yə veriləcək başlanğıc prompt
```
You are working on LeakLens (Python 3.11+, Git-history secret scanner). Read docs/tasks/README.md,
docs/tasks/ali-azimzada.md, docs/CODEBASE.md, docs/ARCHITECTURE.md, CONTRIBUTING.md and
leaklens/intel/breach.py, leaklens/scanner.py (_enrich), tests/test_intel.py first.

Task: implement "Breach Intelligence v2" exactly as described in docs/tasks/ali-azimzada.md, in this
order, one step per commit, running pytest and ruff after each step:
1) per-rule breach_check flag + npmrc base64 decoding + breach_count, 2) on-disk HIBP range cache
with TTL, 3) offline --breach-db binary search, 4) opt-in --check-account-breach (XposedOrNot,
optional HIBP v3 with HIBP_API_KEY), 5) severity/impact/reporter integration with masked emails,
6) docs/BREACH.md, README, CHANGELOG.

Hard rules: never print/log/persist a full secret or full email; tests use httpx.MockTransport only
(no real network); fake secrets only via leaklens/fakes.py; network features opt-in with timeouts
that degrade to "unknown"; ruff line length 100. Before writing code for step 1, show me a short plan
and the files you will change.
```
