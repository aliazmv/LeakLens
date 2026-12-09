# LeakLens + DefectDojo

[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) is an open-source
vulnerability management platform: dashboards, finding status, history, SLAs, Jira. LeakLens
sends its findings there, and DefectDojo **creates the product, engagement and test
automatically** on the first upload.

```
leaklens scan --format defectdojo  ->  my-repo.defectdojo.json  ->  leaklens defectdojo-upload
                                                                      (reimport-scan,
                                                                       auto_create_context)
```

## 1. Run DefectDojo locally (skip if you already have one)

```bash
git -c core.longpaths=true clone --depth 1 https://github.com/DefectDojo/django-DefectDojo.git defectdojo   # longpaths: Windows
cd defectdojo
docker compose up -d                       # pulls ready images; ~3 GB RAM
docker compose logs initializer | grep "Admin password:"
```

Open http://localhost:8080 and log in as `admin`.

> **Windows:** Hyper-V often reserves ports 8048-8247, so 8080 fails with
> "bind: An attempt was made to access a socket in a way forbidden". Check with
> `netsh interface ipv4 show excludedportrange protocol=tcp`, then add a
> `docker-compose.override.yml` next to DefectDojo's compose file:
>
> ```yaml
> services:
>   nginx:
>     ports: !override
>       - "127.0.0.1:9080:8080"   # localhost only
> ```
>
> and use http://127.0.0.1:9080.

Get an API key: user menu (top right) -> **API v2 Key**.

> **Names in the UI.** DefectDojo 3.x shows *products* as **Assets** and *product types* as
> **Organizations** (sidebar: Assets -> All Assets / All Organizations). The API and this
> guide still use the API names: `product_name` = asset, `product_type_name` = organization.

## 2. Scan and upload

```bash
export DD_URL=http://127.0.0.1:9080
export DD_API_KEY=...            # environment variable, so it stays out of shell history

leaklens scan . --format json,html,defectdojo --out reports
leaklens defectdojo-upload reports/my-repo.defectdojo.json --product my-repo
# DefectDojo: product_id=3 engagement_id=3 test_id=3 {'imported': 9}
```

PowerShell: `$env:DD_URL="http://127.0.0.1:9080"; $env:DD_API_KEY="..."`.

One step (scan + upload), the command used in the live demo:

```bash
leaklens scan https://github.com/trufflesecurity/test_keys --format json,html --out reports/live --defectdojo
```

With Docker only (the `bin/leaklens` wrappers pass `DD_URL` / `DD_API_KEY` through too).
Inside a container `127.0.0.1` is the container itself, so point `DD_URL` at
`host.docker.internal` when DefectDojo runs on the same machine:

```bash
export DD_URL=http://host.docker.internal:9080
docker run --rm -e DD_URL -e DD_API_KEY -v "$PWD:/src/my-repo" -w /src/my-repo \
  aliazmv/leaklens:1.0.0 scan . --format json,html --out reports --defectdojo
```

`--product-type` (default `LeakLens`) and `--engagement` (default `Secrets (CI)`) can be set
too, or via `DD_PRODUCT_TYPE` / `DD_ENGAGEMENT`.

## 3. In CI

The files in [`examples/ci/`](../examples/ci) (GitHub Actions, GitLab CI, Jenkins) already
contain an upload step. It runs only when `DD_URL` and `DD_API_KEY` are configured as
secrets / CI variables, and runs even when the LeakLens gate fails, so DefectDojo always
gets the latest state.

## 4. What happens on repeated uploads

Every upload uses `reimport-scan` on the same test, so DefectDojo tracks each leak over time:

| Situation | LeakLens | DefectDojo after upload |
|---|---|---|
| First upload | 14 findings | product, engagement and test created; 14 open findings |
| Same scan again | unchanged | 0 created, 0 closed, 14 untouched (no duplicates) |
| A developer deletes the secret from the code | finding goes from `active` (Critical) to `archived` (High) | "(active)" finding **closed as mitigated, with a date**; "(archived)" finding **opened** with the lower severity |
| The leak is triaged in DefectDojo | - | false positive / risk accepted states are kept across re-imports |

This was verified end to end against DefectDojo 3.5 (see the commit introducing this file).

### Baseline / accepted-risk behavior

When a scan uses a LeakLens baseline, a matched finding is still a real secret and is still exported.
The Generic Findings payload sets `risk_accepted: true`, adds the `baselined` tag and explains the
acceptance in `severity_justification`. It deliberately does **not** set `false_p`: accepting a risk
does not make the detection false. A new finding exports `risk_accepted: false`.

The deduplication fields stay unchanged when a finding becomes baselined, so acceptance does not create
a second finding identity. DefectDojo's Generic Findings reimport may preserve the status already stored
on a matched finding rather than updating it from a later import; verify the accepted-risk state in the UI
when demonstrating an existing test. LeakLens' JSON/HTML/dashboard remain the authoritative view of which
findings matched the current baseline.

Why the exposure is part of the title: DefectDojo deduplicates this scan type on
`title + cwe + line + file_path + description` and does not update the severity of a
matched finding on re-import. Keeping the exposure in the identity is what lets DefectDojo
close the "active" leak and open the "archived" one, instead of showing a stale Critical.

## 5. Field mapping

| DefectDojo field | LeakLens value |
|---|---|
| Title | `<rule name> in <file> (<active/archived>)` |
| Severity | final, exposure-adjusted severity (Critical .. Low) |
| CWE | 798 (Use of Hard-coded Credentials) |
| File path / line | file and line where the secret was first committed |
| Description | rule, **masked** secret, LeakLens finding id, first commit, masked line |
| Severity justification | exposure, confidence, spread (commits, authors, files, days), last seen, breach/verification |
| Impact | what an attacker can do with this credential type |
| Mitigation | exposure-aware remediation steps (rotate first, remove, purge history) |
| Tags | `leaklens`, `exposure-active` / `exposure-archived`, `rule-<id>`, category, `test-path`, ... |
| Unique id from tool | LeakLens finding id + exposure |

Only masked values leave LeakLens; DefectDojo never receives a full secret.

Why not SARIF: DefectDojo's SARIF parser takes severity from the rule
(`security-severity`) or from `level` (`error` = High, never Critical), so the
exposure-adjusted severity of each finding would be lost.
