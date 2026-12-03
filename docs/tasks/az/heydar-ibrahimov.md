> **Archived original (Azerbaijani).** Kept for its implementation details. The English brief
> [`../heydar-ibrahimov.md`](../heydar-ibrahimov.md) defines the current scope and status; where the two differ, it wins.

# Tapşırıq: 0-100 risk skoru və risk-əsaslı gate

**Sahibi:** Heydar Ibrahimov (Risk & Threat Intelligence) · **Aktiv branch:** `feature/severity-scoring` · **Müddət:** ~2 həftə
**Əvvəlcə oxuyun:** [README.md](README.md) (ümumi qaydalar)

> **VƏZİYYƏT (2026-12-01, team-lead review) — CLEANUP ONLY, SCOPE DƏYİŞMİR**
> Orijinal `feat/risk-score` branch-ı boş qalıb; aktiv implementasiya `feature/severity-scoring`
> branch-ında və PR #3-dədir. PR 29 fayl / 12 commit dəyişir, lakin Python 3.11–3.13 lint/test və
> image job-ları qırmızıdır; buna görə completion **NOT VERIFIED**-dir. Reporter scope-un P1-ə
> keçirilməsi təklifi təsdiqlənməyib və original scope qüvvədədir.
> Prioritetlər: [`../CAPSTONE_FINAL_PLAN.md`](../../CAPSTONE_FINAL_PLAN.md).
> Dəyişiklik jurnalı: [`../TASK_RECONCILIATION.md`](../../TASK_RECONCILIATION.md).
> Reviewerlər: **Fizuli Gasimov** (`reporting/`, `policy.py`) və **Lala Maharramli** (dashboard).
> Asılılıq: `models.py` və `cli.py` üzrə merge nöqtəsi (Lala Maharramli → Ali Azimzada).

## Cari delivery contract — CLEANUP ONLY, NO SCOPE CHANGE

- **P0:** risk formula + factors, model/scanner/rescore/sort/summary, `--fail-on-risk`, bütün original
  terminal/HTML/dashboard/SARIF/DefectDojo/notify inteqrasiyaları, `docs/RISK.md`, README/CHANGELOG və testlər.
- **P1:** yalnız original brief-də açıq optional kimi göstərilən əlavə izah/visualization-lar.
- **P2/later:** compound/fork risk və yeni factor-lar yalnız əsas formula ölçüldükdən sonra.
- **Reviewer:** Fizuli Gasimov (`reporting/`, policy), Lala Maharramli (dashboard), Ali (shared CLI/model).
- **Fərdi demo:** üç fərqli finding üçün score breakdown, monotonluq və risk gate 90/101 ssenarisi.
- **Definition of Done:** PR #3 scope təmizdir, bütün CI check-lər yaşıl, DefectDojo identity sabitdir,
  docs + self-scan + reviewer təsdiqi tamamdır.

## Niyə?

İndi finding-lər yalnız 4 severity səviyyəsi ilə sıralanır. Demo-da 6 finding `critical`-dır və
onların arasında hansının birinci düzəldilməli olduğu görünmür. Halbuki onları fərqləndirən çox
siqnal var:
- **exposure:** HEAD-də active, yalnız başqa branch-da active (`active_refs`, yeni) və ya archived;
- **yaş** (`impact_radius.days_exposed`) və **yayılma** (commits, authors, files, refs);
- **confidence**;
- **breach / liveness** (`breach_status`, `verification`).

Roadmap-də bu tapşırıq belə yazılıb: *"Risk score 0-100 combining severity, exposure, age,
confidence and breach/live signals; document the formula."* (`docs/ROADMAP.md`, Day 5)

## Nə ediləcək

### 1. Düstur (`leaklens/scoring/risk.py`, yeni modul)
`compute_risk(finding) -> RiskScore` funksiyası. Nəticədə `score: int` (0-100) və `factors: dict[str, int]`
olur. Factors hər komponentin neçə bal verdiyini göstərir ki, "niyə 87?" sualına cavab olsun.

Başlanğıc təklifi. Bunu dəyişə bilərsiniz, amma əsaslandırıb `docs/RISK.md`-də yazmalısınız:

| Komponent | Bal |
|---|---|
| Severity bazası | critical 55, high 40, medium 25, low 10 |
| Exposure | HEAD-də active +20, yalnız başqa branch-da active +15, archived 0 |
| Breach / live | `breach_status == found` və ya `verification == live`: +15 |
| Yaş | `min(10, round(log2(1 + days_exposed / 30) * 2))` |
| Yayılma | `min(5, authors - 1 + (files - 1) + refs // 2)` |
| Confidence | ümumi cəm `× (0.6 + 0.4 × confidence)` |
| Verified invalid | `verification == invalid` (token artıq ölüdür): skor `× 0.5` |

Nəticə `0..100` aralığına sıxılır (clamp) və int-ə yuvarlaqlaşdırılır.

**Xassələr.** Testlərdə bunlar yoxlanır:
- monotonluq: başqa hər şey eyni olanda active ≥ archived, breach ≥ no-breach, daha yaşlı ≥ daha cavan;
- critical/active/live finding ≥ 90, low/archived/low-confidence finding ≤ 30;
- skor yalnız modeldəki sahələrdən hesablanır. Şəbəkə və ya secret dəyəri lazım deyil.

### 2. Model və scanner
- `Finding.risk_score: int = 0` və `Finding.risk_factors: dict[str, int]`.
- Scanner-də skor `_build_findings`-dən sonra hesablanır. `_rescore`-da (breach/verify-dan sonra)
  yenidən hesablanmalıdır.
- Sıralama: `risk_score` azalan, sonra indiki açarlar.
- `RepoSummary`: `max_risk`, `avg_risk`, `risk_buckets` (`0-24`, `25-49`, `50-74`, `75-100` üzrə say).

### 3. Gate
- `--fail-on-risk N` (CLI) və `.leaklens.yml`-da `fail_on_risk: N`. Hər hansı finding-in `risk_score >= N`
  olarsa, exit 1. Mövcud `--fail-on <severity>` ilə birlikdə işləyir: hər hansı biri pozulursa, gate FAILED.
- `reporting/policy.py`-də `GateResult` bunu izah etməlidir: `3 finding(s) with risk >= 80`.
- GitHub Action (`action.yml`) üçün `fail-on-risk` input-u.

### 4. Hesabatlar
- Terminal: cədvələ `Risk` sütunu (rəngli), summary-də `Max risk: 92`.
- HTML report: sütun, risk üzrə sıralama, detail-də "Risk breakdown" (factors).
- Dashboard: findings cədvəlində risk, detail-də breakdown çubuqları. `/api/overview`-a risk bucket-lər.
  Lala Maharramli dashboard-un sahibidir, UI hissəsini onunla razılaşdırın.
- SARIF: `properties.risk_score`. DefectDojo: `severity_justification`-a `Risk: 87/100 (...)`.
  ⚠️ DefectDojo-nun hash sahələrinə (`title`, `unique_id_from_tool`) **risk qoymayın**, yoxsa hər scan dublikat yaradar.
- Telegram/Slack: ən yüksək riskli 3 finding.

### 5. Sənəd
`docs/RISK.md`: düstur, hər komponentin səbəbi, 3 nümunə hesablama (demo-dan) və məhdudiyyətlər.
README və CHANGELOG.

## Toxunacağınız fayllar
yeni `leaklens/scoring/risk.py`, `leaklens/models.py`, `leaklens/scanner.py`, `leaklens/config.py`,
`leaklens/cli.py`, `leaklens/reporting/policy.py`, `terminal.py`, `templates/report.html.j2`, `sarif.py`,
`defectdojo.py`, `leaklens/notify.py`, `leaklens/dashboard/` (Lala M. ilə), `action.yml`, yeni `tests/test_risk.py`.

## Testlər (minimum)
- Düstur: yuxarıdakı xassələr, sərhədlər (0 və 100-dən kənara çıxmır), factors-un cəmi skorla uyğun gəlir.
- `_rescore`: breach tapılanda skor artır.
- Demo end-to-end: ən yüksək riskli finding active critical-dır. Archived `.env` secret-ləri active olanlardan aşağıdadır.
- Gate: `--fail-on-risk 101` hər zaman PASSED, `--fail-on-risk 0` finding varsa FAILED, config dəyəri oxunur, CLI config-i əvəz edir.
- DefectDojo export-unda `unique_id_from_tool` risk dəyişəndə də dəyişmir.

## Yoxlama siyahısı (PR-a köçürün)
- [ ] `pytest` hamısı keçir, `ruff check .` təmizdir
- [ ] `docs/RISK.md` düsturu və 3 nümunəni izah edir
- [ ] Demo scan-da terminal cədvəlində `Risk` sütunu var, finding-lər riskə görə sıralanıb
- [ ] `leaklens scan demo-repo --fail-on none --fail-on-risk 90` gözlənilən nəticəni verir
- [ ] HTML report-da risk breakdown görünür
- [ ] DefectDojo-ya iki dəfə yükləmək dublikat yaratmır (`untouched` = hamısı)
- [ ] `.leaklens.yml`-da `fail_on_risk: abc` səhv mesajı verir
- [ ] README, CHANGELOG yenilənib, self-scan PASSED

## Necə yoxlamaq olar (manual)
```powershell
.\.venv\Scripts\python.exe -m leaklens.demo demo-repo --force
.\.venv\Scripts\leaklens.exe scan demo-repo --out reports\risk --fail-on none --fail-on-risk 90
echo $LASTEXITCODE          # 1 olmalıdır, çünki demo-da risk >= 90 olan finding var
.\.venv\Scripts\leaklens.exe scan demo-repo --out reports\risk --fail-on none --fail-on-risk 101
echo $LASTEXITCODE          # 0
start reports\risk\demo-repo.html
```

## AI-yə veriləcək başlanğıc prompt
```
You are working on LeakLens (Python 3.11+, Git-history secret scanner). Read docs/tasks/README.md,
docs/tasks/heydar-ibrahimov.md, docs/CODEBASE.md, docs/ARCHITECTURE.md, CONTRIBUTING.md,
leaklens/models.py, leaklens/scoring/severity.py, leaklens/scanner.py and leaklens/reporting/policy.py first.

Task: implement the 0-100 risk score exactly as described in docs/tasks/heydar-ibrahimov.md, one step
per commit, running pytest and ruff after each: 1) leaklens/scoring/risk.py + tests/test_risk.py
(property tests first), 2) model fields + scanner integration incl. _rescore + sorting + summary,
3) --fail-on-risk / fail_on_risk gate + action.yml input, 4) terminal/HTML/SARIF/DefectDojo/notify output
(never put the risk into DefectDojo hashed fields), 5) docs/RISK.md, README, CHANGELOG.

Hard rules: the score uses only model fields (no secrets, no network); never print a full secret;
fake secrets only via leaklens/fakes.py; ruff line length 100. Before writing code, show me the
formula you will implement and the list of files you will change.
```
