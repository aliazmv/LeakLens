# Lala Maharramli — Müdafiə bələdçisi

Bu sənəd `feat/precommit-baseline` branch-ında Lala Maharramlinin cari capstone assignment-ını
izah edir. Məqsəd kodu əzbərləmək deyil; problemin nə olduğunu, feature-lərin necə işlədiyini,
security qərarlarını və demo nəticəsini başa düşməkdir.

## 1. Mənim cari contribution-ım nədir?

Mənim assignment-ım beş engineering milestone və onların sənədləşdirilməsidir:

1. **Staged Scanning** — commit olunacaq əlavə sətirləri tarixçəyə düşməzdən əvvəl scan edir.
2. **Pre-commit Hook** — staged scan-ı hər `git commit` zamanı avtomatik işlədir.
3. **Baseline Engine** — əvvəl review edilmiş finding-ləri saxlayır; gate yalnız yeni risklərdə sınır.
4. **Reporting Integration** — terminal, HTML, SARIF və DefectDojo baseline state-i göstərir.
5. **Dashboard Integration** — New/Baselined counters, filter və detail state verir.

Bu feature-lər branch-da implementasiya və test olunub. PR #4 merge olunmayıb; buna görə müdafiədə
“final məhsula merge olunub” yox, “branch-da hazırdır, PR/CI inteqrasiyası gedir” demək düzgündür.
Hackathon commit-ləri shared account ilə yazıldığı üçün onların şəxsi müəllifliyini commit adından çıxarmaq olmaz.

## 2. Staged Scanning necə işləyir?

Əsas axın:

```text
git index → git diff --cached → shared diff parser → detector pipeline → policy gate
```

- `leaklens/git/history.py::iter_staged_diffs()` `git diff --cached --unified=0` oxuyur.
- `_DiffParser` həm history scan, həm staged scan üçün eyni parser-dir; iki fərqli davranış yaranmır.
- `--no-ext-diff` və `--no-textconv` repository-defined helper-lərin icrasını bloklayır.
- Yalnız `+` sətirlər scan olunur; silinən sətir yeni exposure deyil.
- `leaklens/scanner.py::Scanner.scan_staged()` detection pipeline və allowlist-ləri reuse edir.
- Finding `commit_sha="STAGED"`, exposure `active` olur.
- Exit code `0` pass, `1` policy violation, `2` execution/config error deməkdir.

**Niyə vacibdir?** History scanner secret commit olunandan sonra tapır. Staged scan secret-in Git
history-yə daxil olmasının qarşısını alır.

## 3. Pre-commit Hook necə işləyir?

Əsas funksiyalar `leaklens/hooks.py`-dədir:

- `hook_path()` `git rev-parse --git-path hooks` istifadə edir; worktree və `core.hooksPath` işləyir.
- `script()` POSIX `sh` script-i yaradır və installing Python interpreter-i çağırır.
- `install()` foreign hook-u icazəsiz overwrite etmir.
- `--force` istifadə edilərsə əvvəlki hook `.bak`, `.bak.1` və s. kimi saxlanılır.
- `uninstall()` yalnız `# leaklens-hook` marker-i olan hook-u silir.

Hook `leaklens scan --staged` çağırır. Ayrı rule engine və ya ayrıca security policy yoxdur.
Beləliklə CLI və hook eyni nəticəni verir.

**Security qərarı:** LeakLens executable tapılmasa hook “pass” etmir; recovery instruction ilə
fail-closed olur. Səssiz pass security control-u mənasız edərdi.

## 4. Baseline Engine necə işləyir?

`leaklens/baseline.py` schema `leaklens-baseline/1` istifadə edir. Entry yalnız bunları saxlayır:

- id və SHA-256 fingerprint;
- rule id və file path;
- qəbul edilən exposure state;
- created time və optional reason.

Raw secret, masked secret, source snippet və plaintext value saxlanmır.

Əsas funksiyalar:

- `from_findings()` cari finding-lərdən baseline yaradır;
- `load()` schema və təhlükəli/naməlum secret sahələrini yoxlayır;
- `save()` temporary file + atomic replace ilə yazır;
- `matches()` `fingerprint + file` identity-sini yoxlayır;
- `apply_baseline()` matching finding-ə `baselined=True` verir;
- `update()` stale entry-ləri silir, yeni riskləri default olaraq qəbul etmir;
- `resolve()` CLI, config və auto-discovery sırasını idarə edir.

İki kritik qayda:

1. Eyni secret başqa file-a kopyalanıbsa **new finding**-dir.
2. Archived qəbul edilmiş secret yenidən active olarsa baseline match etmir; bu **new risk**-dir.

`reporting/policy.py::evaluate_gate()` finding-i yalnız severity/confidence həddini keçəndə və
`baselined=False` olanda gate violation kimi sayır.

## 5. Reporting və dashboard inteqrasiyası

- Terminal `New` və `Baselined` saylarını göstərir; accepted finding default gizlidir,
  `--show-baselined` ilə görünür.
- HTML report New/Baselined cards, badge və filter verir.
- SARIF `baselineState: "new"` və ya `"unchanged"` yazır.
- DefectDojo `risk_accepted: true` istifadə edir; `false_p` istifadə etmir, çünki finding realdır.
- Dashboard `/api/overview`-da `new`/`baselined`, `/api/findings?baselined=false|true` filter-i verir.
- Köhnə JSON report-larda field yoxdursa model default `baselined=False` qəbul edir.

**Niyə vacibdir?** Böyük legacy repository yüzlərlə köhnə finding verə bilər. Hamısını hər PR-da
gate violation etmək komandanı control-u söndürməyə məcbur edir. Baseline köhnə riskləri görünən saxlayır,
amma yalnız yeni exposure-u bloklayır.

## 6. Test strategiyası və verification

Əsas test faylları:

- `tests/test_precommit.py` — index-only behavior, conflict guard, hook install/backup/uninstall,
  real `git commit` block və Git Bash syntax.
- `tests/test_baseline.py` — schema, load/save, matching, archived→active, CLI, gate və backward compatibility.
- `tests/test_baseline_reporting.py` — SARIF və DefectDojo semantics/identity.
- `tests/test_baseline_html.py` — counters, filters və secret safety.
- `tests/test_baseline_dashboard.py` — API filters, counters, composition və branch exposure detail.

Test secret-ləri literal deyil; `leaklens/fakes.py` runtime-da synthetic dəyər yaradır.
`tests/conftest.py::assert_no_leak()` çıxış və report-larda full secret olmadığını yoxlayır.

Final nəticələri yalnız bu komandalar real olaraq keçəndən sonra demək olar:

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\leaklens.exe scan . --fail-on high
```

GitHub CI Python 3.11, 3.12, 3.13, self-scan və Docker check-lərini ayrıca yoxlamalıdır.

## 7. Demo runbook

Tam təhlükəsiz PowerShell runbook və screenshot siyahısı [`DEMO.md`](DEMO.md) bölmə 6A-dadır.
30 saniyəlik nəticə:

1. Runtime fake secret stage edilir və hook commit-i bloklayır.
2. Review edilmiş synthetic finding üçün baseline yaradılır: `New: 0`, gate pass.
3. İkinci fake secret commit edilir: `New: 1`, gate fail.
4. Dashboard New/Baselined filter-ləri göstərilir.

Demo zamanı full secret-i terminalda göstərməyin. `cat`/`Get-Content` ilə synthetic secret file-ı
ekrana çıxarmaq lazım deyil; LeakLens-in masked çıxışı kifayətdir.

## 8. Məlum məhdudiyyətlər

- Baseline credential-i təhlükəsiz etmir və rotation/history cleanup-u əvəz etmir.
- Identity `fingerprint + file` olduğuna görə file rename yeni finding kimi görünə bilər.
- Staged scan yalnız Git index-i scan edir; untracked/unstaged dəyişikliklər commit olunmayacağı üçün daxil deyil.
- Hook `git commit --no-verify` ilə bypass edilə bilər; CI history scan ikinci müdafiə qatıdır.
- Dashboard hazırda local loopback service-dir; public multi-user authentication sistemi deyil.
- DefectDojo reimport matched finding-in əvvəlki UI status-unu saxlaya bilər.
- PR #4 merge və CI acceptance tamamlanmadan feature final integrated sayılmır.

## 9. Ehtimal olunan examiner sualları

**Niyə yalnız staged sətirlər?**
Çünki hook növbəti commit-in exact content-ini yoxlamalıdır; unstaged code commit-ə daxil deyil.

**Niyə history parser reuse olunur?**
Eyni diff semantics, az duplication və artıq test olunmuş parser.

**Baseline allowlist-dən nə ilə fərqlənir?**
Allowlist finding-i report-dan tam çıxara bilər. Baseline finding-i report-da saxlayır, sadəcə gate-dən çıxarır.

**Baseline file secret saxlayır?**
Xeyr. Yalnız fingerprint və metadata; loader secret/value/snippet tipli sahələri rədd edir.

**Niyə archived→active match deyil?**
Çünki əvvəl yalnız history-də olan credential yenidən deploy edilə bilən code-a qayıdıb; risk artıb.

**Niyə DefectDojo `false_p` deyil?**
Finding doğrudur; komanda riski qəbul edib. Düz status `risk_accepted`-dir.

**Hook bypass edilə bilər?**
Bəli, Git hook-ları local control-dur. CI scan müstəqil ikinci qat olmalıdır.

**Backward compatibility necə qorunur?**
Yeni model/report fields additive-dir və field olmayan köhnə JSON `baselined=False` kimi load olunur.

## 10. Team Lead kimi məsuliyyətim

- Cari capstone ownership və merge order-i aydın saxlamaq.
- Başqasının scope-unu razılıqsız dəyişməmək.
- Hər PR üçün reviewer, acceptance checklist və yaşıl CI tələb etmək.
- Shared file conflict-lərində hər feature-in valid field/behavior-unu qorumaq.
- Real secret, unsafe workflow və şişirdilmiş measurement claim-lərini qəbul etməmək.
- Benchmark final integrated məhsul üzərində yenidən işlədilmədən müqayisə üstünlüyü iddia etməmək.
- Release/tag/publish işlərini yalnız bütün P0 və explicit approval-dan sonra etmək.

Müdafiədə ən doğru cümlə: *“Mən pre-commit və baseline assignment-ının branch-dakı implementation,
test, documentation və integration hazırlığına cavabdehəm; hackathon tarixçəsini və komanda üzvlərinin
ayrı contribution-larını öz adıma yazmıram.”*
