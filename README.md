1	# LeakLens
2	
3	**Git-History Secret Detection and Exposure Prioritization for DevSecOps**
4	
5	[![LeakLens CI](https://github.com/lalamaharramli/LeakLens/actions/workflows/leaklens.yml/badge.svg)](https://github.com/lalamaharramli/LeakLens/actions/workflows/leaklens.yml)
6	[![Docker image](https://github.com/lalamaharramli/LeakLens/actions/workflows/docker.yml/badge.svg)](https://github.com/lalamaharramli/LeakLens/actions/workflows/docker.yml)
7	[![Docker Hub](https://img.shields.io/badge/docker-aliazmv%2Fleaklens-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/aliazmv/leaklens)
8	![Python](https://img.shields.io/badge/python-3.11%2B-blue)
9	![License](https://img.shields.io/badge/license-MIT-green)
10	
11	LeakLens scans the **entire Git commit history** of a repository, across every branch and
12	tag, for hardcoded secrets: API keys, tokens, passwords and private keys. It combines 37
13	provider-specific regex rules with Shannon-entropy analysis and false-positive filters.
14	Each finding is classified by severity, confidence and impact. Every leak is labeled
15	**active** (still in `HEAD`, exploitable now) or **archived** (deleted from HEAD but still
16	recoverable from history), so teams rotate the most exposed credentials first. Opt-in
17	intelligence checks passwords against public breach data using k-anonymity, adds
18	supply-chain context from OSV.dev, and can verify token liveness. Results go to JSON, a
19	self-contained HTML report, SARIF for GitHub code scanning, and a FastAPI dashboard. A
20	reusable GitHub Action enforces a severity policy gate in CI/CD.
21	
22	> ### 🛡️ Capstone Project Theme Guide
23	> **Theme Title:** Detecting Secrets and Leaked Credentials in Code and Repositories  
24	> **Description:** Develop a DevSecOps scanner that meticulously analyzes source-code repositories and the complete Git commit history. The goal is to identify hardcoded secrets such as API keys, tokens, passwords, and private certificates by employing entropy and regex rules. The scanner will also verify leaked credentials against open breach databases, prioritize active threats, and ensure automated CI/CD pipeline gating.
25	
26	**Quick start** (only Docker needed, run inside the repository you want to check):
27	
28	```bash
29	docker run --rm -v "$PWD:/src/repo" -w /src/repo aliazmv/leaklens scan .       # Linux / macOS / Git Bash
30	```
31	```powershell
32	docker run --rm -v "${PWD}:/src/repo" -w /src/repo aliazmv/leaklens scan .     # Windows PowerShell
33	```
34	
35	Want to run the full presentation demo (live scan into DefectDojo + dashboard)? See
36	[docs/DEMO.md](docs/DEMO.md).
37	
38	---
39	
40	## How it works
41	
42	### 1. What a scan does
43	
44	```
45	Git history ──► 1. Read ──► 2. Detect ──► 3. Filter ──► 4. Prioritize ──► 5. Report ──► gate
46	```
47	
48	1. **Read.** `git log --all -p` is streamed and the lines *added* in every commit, on every
49	   branch and tag, are extracted.
50	2. **Detect.** 37 rules (AWS, GitHub, Stripe, Square, Shopify, Slack, Google, private keys, DB and URL credentials,
51	   passwords and more) plus an entropy check that catches random-looking secrets with no
52	   known prefix.
53	3. **Filter.** False positives are dropped: placeholders (`password="changeme"`),
54	   variables (`${API_KEY}`, `$PWD`), code references (`os.environ["TOKEN"]`), test
55	   fixtures, allowlists and inline `# leaklens:ignore`.
56	4. **Prioritize.** Each secret is checked against the current `HEAD`:
57	   - **Active**: still in the code today. Most urgent, so severity is raised one level.
58	   - **Archived**: deleted later but still in history. Anyone with a clone can recover it,
59	     so it is never rated below `medium`.
60	   - Opt-in checks: breached passwords (HIBP, k-anonymity) and token liveness (`--verify`).
61	     Either one makes the finding `critical`.
62	5. **Report.** Terminal table, HTML, JSON and SARIF (GitHub Security tab). Secrets are
63	   **always masked** (`AKIA****7Q`) and never printed or stored in full.
64	
65	The **policy gate** decides the exit code: with `--fail-on high`, any `high` or `critical`
66	finding returns exit code 1 and stops the pipeline. Exit 0 = clean, 2 = scan error.
67	
68	### 2. How it is distributed
69	
70	```
71	GitHub repository (source)                 Docker Hub (ready-to-run tool)
72	lalamaharramli/LeakLens   ──── build ────► aliazmv/leaklens  (public, amd64 + arm64)
73	                                                   ▲
74	                                                   │ docker pull
75	                                   developers, demos and CI pipelines
76	```
77	
78	The image already contains Python, Git and LeakLens, so users install nothing and build
79	nothing: they pull the image and run it.
80	
81	### 3. Ways to use it
82	
83	| Who / where | How |
84	|---|---|
85	| Developer on a laptop | Copy [`bin/leaklens`](bin/leaklens) (Linux/macOS) or [`bin/leaklens.cmd`](bin/leaklens.cmd) (Windows) onto `PATH`, then run `leaklens scan .` in any repo |
86	| One-off check | `docker run ... aliazmv/leaklens scan .` (see Quick start; PowerShell needs `${PWD}`) |
87	| Python, no Docker | `pip install -e ".[dashboard]"` in a clone, then `leaklens scan .` (see [Install](#install), option B) |
88	| Presentation / demo | `docker compose up`: builds a demo repo with fake secrets, scans it and opens the dashboard at http://localhost:8000. Live scan into DefectDojo: [docs/DEMO.md](docs/DEMO.md) |
89	| Another project's CI | Copy a file from [`examples/ci/`](examples/ci) (GitHub Actions, GitLab CI, Jenkins). Every push is scanned and the build fails if a secret is found |
90	| Browser only | `leaklens dashboard`: paste a repository URL into **Scan a repository**; the result appears in the dashboard and, if configured, in DefectDojo and Telegram |
91	| Phone / team chat | `--notify telegram` (or `slack`, `discord`, `webhook`): the verdict and the secrets to fix first arrive as a message (see [Alerts](#alerts-telegram-slack-discord-webhook)) |
92	| Contributors | `pip install -e ".[dev]"`, see [CONTRIBUTING.md](CONTRIBUTING.md) |
93	
94	### 4. What runs automatically in this repository
95	
96	On every push to GitHub:
97	
98	- **LeakLens CI**: ruff, the full test suite on Python 3.11 to 3.13, a demo scan that
99	  must find the planted secrets, and a **self-scan** of LeakLens' own history that fails on
100	  `high` or above.
101	- **Docker image**: builds the image and smoke-tests it (lists the rules and scans this
102	  repo). Publishing to Docker Hub from CI is optional and only runs when the
103	  `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` secrets exist. Otherwise maintainers publish
104	  with `docker buildx build --platform linux/amd64,linux/arm64 -t aliazmv/leaklens:latest --push .`
105	
106	**In one sentence:** the source lives on GitHub, the ready image lives on Docker Hub, and
107	anyone can pull it and run it. No version conflicts anymore!
108	
109	---
110	
111	## Capstone MVP Expectations & Fulfillment
112	
113	### 24-Hour Hackathon MVP Expectations
114	- [x] **Repository Scanning:** Analyze a single repository's full Git commit history across all branches and tags (`git log --all -p`, streamed with constant memory overhead).
115	- [x] **Secret Detection:** Identify hardcoded API keys, tokens, passwords, and private certificates using 37 provider-specific regex rules and Shannon entropy heuristics for high-entropy secrets without known prefixes.
116	- [x] **Findings Classification:** Categorize findings with severity levels (`critical`, `high`, `medium`, `low`), confidence scores (0..1), and impact metadata (blast radius, compromised capabilities).
117	- [x] **Report Generation:** Generate structured machine-readable JSON reports, self-contained interactive HTML dashboards, SARIF 2.1.0 (for GitHub code scanning), and formatted Rich terminal summaries. Masked secrets only (`first4****last2`); raw secrets are never persisted.
118	
119	### Final Project MVP Expectations
120	- [x] **Multi-Repository Detection Engine:** Engine capable of scanning multiple repositories concurrently (`leaklens scan-multi`), supporting directories or `repos.txt`, producing per-repo reports and an aggregated `leaklens-multi-summary.json`.
121	- [x] **Credential Cross-Checking:** Compare leaked credentials against open breach databases (Have I Been Pwned Pwned Passwords via privacy-preserving **k-anonymity**) and cross-check pinned dependencies against OSV.dev advisories, with opt-in live token verification (`--verify`).
122	- [x] **Exposure Prioritization:** Differentiate between **active** exposures (present in current `HEAD`, exploitable immediately) and **archived** exposures (deleted from HEAD but recoverable from history), escalating severity accordingly and quantifying blast-radius impact (commits, authors, files, days exposed).
123	- [x] **CI/CD Integration:** Enforce automated policy gates in CI/CD pipelines via a reusable **GitHub Action** (`action.yml`) with configurable failure thresholds (`--fail-on critical|high|medium`), standard exit codes (`0` clean, `1` breach, `2` error), and ready-to-use GitLab CI / Jenkins templates.
124	- [x] **Results Dashboard:** Provide a modern web-based results dashboard (FastAPI + client-side rendered SPA) with real-time filtering, repository overviews, and actionable, provider-specific remediation guides (`remediation/guides.yaml`).
125	
126	---
127	
128	## Architecture
129	
130	```mermaid
131	flowchart LR
132	    A["Target: path / git URL / repos.txt"] --> B["git/history.py<br/>streaming git log --all -p"]
133	    B -->|added lines per file| C[detectors/pipeline.py]
134	    C --> C1["regex.py<br/>37 rules + keyword prefilter + PEM"]
135	    C --> C2["entropy.py<br/>Shannon base64/hex"]
136	    C1 & C2 --> C3["filters.py<br/>placeholders, test paths, allowlist, ignore"]
137	    C3 --> D["scanner.py<br/>dedup fingerprint+file, first/last seen"]
138	    D --> E["git/exposure.py<br/>HEAD tree index: active vs archived"]
139	    E --> F["scoring/severity.py<br/>severity, confidence, impact radius"]
140	    F --> G{opt-in intel}
141	    G --> G1[intel/breach.py HIBP k-anon]
142	    G --> G2[intel/osv.py OSV.dev]
143	    G --> G3[intel/verify.py liveness]
144	    F --> H[remediation/guides.yaml]
145	    G1 & G2 & G3 & H --> I["ScanResult (masked values only)"]
146	    I --> R1[JSON] & R2[HTML] & R3[SARIF] & R4[Rich terminal]
147	    I --> P["reporting/policy.py<br/>--fail-on gate, exit 0/1/2"]
148	    R1 --> DB[dashboard/app.py FastAPI + SPA]
149	    R3 --> GH[GitHub code scanning]
150	```
151	
152	Full details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
153	
154	---
155	
156	## Prerequisites
157	
158	| Tool | Version | Needed for | Download | Check |
159	|---|---|---|---|---|
160	| **Git** | any recent | everything (LeakLens reads Git history) | https://git-scm.com/downloads | `git --version` |
161	| **Python** | 3.11 or newer | install option B, dashboard, live demo | https://www.python.org/downloads/ (Windows: tick *Add python.exe to PATH*) | `python --version` |
162	| **Docker Desktop** | recent; Compose 2.24 or newer | install option A, `docker compose` demo, DefectDojo | https://www.docker.com/products/docker-desktop/ (Windows: uses WSL 2) | `docker --version` and `docker compose version` |
163	
164	- **Just scanning** needs only one of them: Docker (option A) *or* Python + Git (option B).
165	- **The full demo with DefectDojo** needs all three, about **8 GB RAM** (DefectDojo uses ~3 GB
166	  while running), about **5 GB of free disk** and internet for the first download.
167	- Windows commands in this README are for **PowerShell**; Linux/macOS equivalents are given
168	  next to them.
169	
170	## Install
171	
172	Two ways; both give the same `leaklens` command.
173	
174	| | A. Docker | B. Python |
175	|---|---|---|
176	| Needs | Docker | Python 3.11+ and Git |
177	| Best for | trying it, CI pipelines | the dashboard and the live DefectDojo demo on a laptop |
178	
179	### A. Docker (nothing to install or build)
180	
181	The ready image [`aliazmv/leaklens`](https://hub.docker.com/r/aliazmv/leaklens) is pulled on
182	first run.
183	
184	**Step 1. Install the `leaklens` command** (one time):
185	
186	```bash
187	# Linux / macOS
188	curl -fsSL https://raw.githubusercontent.com/lalamaharramli/LeakLens/main/bin/leaklens -o ~/.local/bin/leaklens
189	chmod +x ~/.local/bin/leaklens
190	```
191	```powershell
192	# Windows (PowerShell)
193	iwr https://raw.githubusercontent.com/lalamaharramli/LeakLens/main/bin/leaklens.cmd -OutFile $env:LOCALAPPDATA\Microsoft\WindowsApps\leaklens.cmd
194	```
195	
196	**Step 2. Scan a repository:**
197	
198	```bash
199	cd my-repo
200	leaklens scan .          # reports are written to ./reports
201	```
202	
203	That's it. Every command in [Usage](#usage) now works the same way.
204	
205	**Without installing anything**, run the image directly (as in Quick start; in PowerShell
206	write `"${PWD}:/src/repo"`, because `"$PWD:..."` is a parse error there).
207	
208	With Docker the current folder is mounted into the container, so scan `.` or a URL, not a
209	path outside the folder. To reach a DefectDojo on the same machine from the container, use
210	`DD_URL=http://host.docker.internal:<port>`.
211	
212	**In CI**, copy a ready file from [`examples/ci/`](examples/ci):
213	[GitHub Actions](examples/ci/github-actions.yml) ·
214	[GitLab CI](examples/ci/gitlab-ci.yml) · [Jenkins](examples/ci/Jenkinsfile).
215	
216	**Demo + dashboard** (clone this repo first):
217	
218	```bash
219	docker compose up        # demo repo -> scan -> dashboard at http://localhost:8000
220	docker compose down -v   # stop
221	```
222	
223	### B. Python (no Docker)
224	
225	```powershell
226	git clone https://github.com/lalamaharramli/LeakLens.git leaklens
227	cd leaklens
228	python -m venv .venv
229	.\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"     # Linux/macOS: .venv/bin/python
230	.\.venv\Scripts\leaklens.exe --version
231	```
232	
233	On Windows, call `.\.venv\Scripts\leaklens.exe` directly (no need to activate the venv;
234	`Activate.ps1` is often blocked by the execution policy). On Linux/macOS use
235	`source .venv/bin/activate` and then `leaklens`. Try it on the built-in demo:
236	
237	```powershell
238	.\.venv\Scripts\python.exe -m leaklens.demo demo-repo        # 16 commits, 14 FAKE secrets
239	.\.venv\Scripts\leaklens.exe scan demo-repo --format json,html --out reports
240	.\.venv\Scripts\leaklens.exe dashboard --reports reports        # http://127.0.0.1:8000
241	```
242	
243	> Contributors who want to change the code: see [CONTRIBUTING.md](CONTRIBUTING.md).
244	
245	## Full demo, step by step: scan → DefectDojo → dashboard
246	
247	Everything needed to reproduce the presentation on a fresh computer, with nothing but this
248	README. Commands are for **Windows PowerShell**; Linux/macOS equivalents are in the comments.
249	
250	**You need:** Git, Python 3.11+ and Docker Desktop, see [Prerequisites](#prerequisites)
251	(Docker running). About 15 minutes the first time, mostly the DefectDojo download.
252	
253	### Step 1. Install LeakLens (one time)
254	
255	```powershell
256	cd $HOME                                   # Linux/macOS: cd ~
257	git clone https://github.com/lalamaharramli/LeakLens.git leaklens
258	cd leaklens
259	python -m venv .venv                       # Linux/macOS: python3 -m venv .venv
260	.\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"      # Linux/macOS: .venv/bin/pip install -e ".[dashboard]"
261	.\.venv\Scripts\leaklens.exe --version     # Linux/macOS: .venv/bin/leaklens --version
262	```
263	
264	On Linux/macOS replace `.\.venv\Scripts\leaklens.exe` with `.venv/bin/leaklens` in every
265	command below.
266	
267	### Step 2. Install DefectDojo (one time)
268	
269	[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) is the open-source
270	vulnerability management platform the findings are sent to. Use its official Docker setup:
271	
272	```powershell
273	cd $HOME
274	git -c core.longpaths=true clone --depth 1 https://github.com/DefectDojo/django-DefectDojo.git defectdojo
275	cd defectdojo
276	```
277	
278	`core.longpaths` matters on Windows: some DefectDojo test files have very long names, and
279	without it the clone stops with "Filename too long" in deeper folders.
280	
281	Publish DefectDojo on **127.0.0.1:9080** (localhost only). On Windows this is required:
282	Hyper-V usually reserves ports 8048-8247, so the default 8080 fails with "An attempt was
283	made to access a socket in a way forbidden by its access permissions". Create the file
284	`docker-compose.override.yml` next to DefectDojo's `docker-compose.yml`:
285	
286	```powershell
287	@"
288	services:
289	  nginx:
290	    ports: !override
291	      - "127.0.0.1:9080:8080"
292	"@ | Set-Content -Encoding ascii docker-compose.override.yml
293	```
294	```bash
295	# Linux/macOS
296	cat > docker-compose.override.yml <<'EOF'
297	services:
298	  nginx:
299	    ports: !override
300	      - "127.0.0.1:9080:8080"
301	EOF
302	```
303	
304	Start it (the first time downloads about 3 GB and takes 5-10 minutes):
305	
306	```powershell
307	docker compose up -d
308	docker compose logs initializer | Select-String "Admin password"      # Linux/macOS: | grep "Admin password"
309	```
310	
311	If the password line is not there yet, wait a minute and run the second command again (the
312	initializer needs 2-3 minutes). **Write the password down.** Then:
313	
314	1. Open http://127.0.0.1:9080 and log in as **admin** with that password.
315	2. User menu (top right) → **API v2 Key** → copy the key.
316	
317	### Step 3. Live scan into DefectDojo
318	
319	In a PowerShell window in the LeakLens folder (keep this window for the demo):
320	
321	```powershell
322	cd $HOME\leaklens
323	$env:DD_URL = "http://127.0.0.1:9080"       # Linux/macOS: export DD_URL=http://127.0.0.1:9080
324	$env:DD_API_KEY = "<the API v2 key>"        # Linux/macOS: export DD_API_KEY=<the API v2 key>
325	
326	.\.venv\Scripts\leaklens.exe scan https://github.com/trufflesecurity/test_keys --format json,html --out reports\live --defectdojo
327	```
328	
329	Expected: 7 commits scanned, **5 findings (4 critical, 1 high; 3 active, 2 archived)**,
330	`Policy gate FAILED` (exit code 1: in CI the build would stop), then
331	`DefectDojo: 5 findings in asset 'test_keys' ... {'imported': 5}` and an `Open:` link.
332	`trufflesecurity/test_keys` is a public repository published for testing secret scanners;
333	its keys are deactivated.
334	
335	### Step 4. Show it in DefectDojo
336	
337	In the browser: sidebar **Assets → All Assets → test_keys → Findings**. DefectDojo 3.x calls
338	products *Assets* and product types *Organizations*; the asset, its engagement and test, and
339	the `LeakLens` organization were created by the upload. Open a finding: *Description*
340	(masked value, file, first commit), *Severity Justification* (active vs archived, days
341	exposed) and *Mitigation* (rotate, remove, purge history).
342	
343	Run the same command again: `{'created': 0, ..., 'untouched': 5}`, no duplicates. To show the
344	creation again later, delete the asset (asset page → Delete) **a few minutes before**:
345	DefectDojo deletes in the background.
346	
347	### Step 5. LeakLens dashboard
348	
349	```powershell
350	.\.venv\Scripts\python.exe -m leaklens.demo demo-repo
351	@"
352	demo-repo
353	https://github.com/Plazmaz/leaky-repo.git
354	https://github.com/trufflesecurity/test_keys.git
355	https://github.com/GitGuardian/sample_secrets.git
356	https://github.com/dustin-decker/secretsandstuff.git
357	https://github.com/OWASP/NodeGoat.git
358	https://github.com/OWASP/railsgoat.git
359	"@ | Set-Content -Encoding ascii showcase.txt
360	.\.venv\Scripts\leaklens.exe scan-multi showcase.txt --workers 4 --format json,html --out reports\showcase --fail-on none
361	.\.venv\Scripts\leaklens.exe dashboard --reports reports\showcase
362	```
363	
364	Open http://127.0.0.1:8000 (`?theme=light` for projectors): 7 repositories, 179 findings,
365	a timeline of when the secrets were committed, and per finding its lifecycle (committed →
366	still in the code / deleted but in history → next step). Stop with Ctrl+C. The dashboard
367	shows every report in the folder, so keep private scans out of `reports\showcase`.
368	
369	Everything on one screen: start the dashboard in the PowerShell window where `DD_URL`,
370	`DD_API_KEY` (and optionally `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) are set, type a
371	repository URL into **Scan a repository** and press **Scan**: the scan, the DefectDoo
372	upload and the Telegram alert run from the browser, and the dashboard focuses on the new
373	repository.
374	
375	**Safety:** scanning from the browser is on only when the dashboard listens on loopback
376	(`--no-scan` turns it off, `--scan` forces it). Scan requests must come from the dashboard
377	page itself (custom header, loopback `Host` and `Origin`), so another website open in the
378	same browser cannot start scans and DNS rebinding is refused. Targets must be `https://`
379	URLs or existing local folders (never git options); one scan runs at a time; private
380	repositories fail at once instead of waiting for a password. The browser only learns
381	*whether* DefectDojo and alerts are configured, never the keys.
382	
383	**Exit codes:** `0` = no findings at or above `--fail-on`, `1` = policy violation, `2` = error.
384	
385	### Try the demo
386	
387	```bash
388	docker compose up      # 16-commit demo repo with 14 planted FAKE secrets -> scan -> dashboard
389	```
390	
391	## Sample output
392	
393	```text
394	+--------------------------------------- LeakLens scan summary ---------------------------------------+
395	| demo-repo  (git-history, 16 commits, 55 added lines, 0.1s)                                          |
396	| Findings: 14   critical: 6   high: 6   medium: 2   low: 0                                           |
397	| Active (in HEAD): 8   Archived (history only): 6                                                    |
398	+-----------------------------------------------------------------------------------------------------+
399	| Severity | Rule                   | Location             | Exposure | Secret             | Commit   |
400	|----------+------------------------+----------------------+----------+--------------------+----------|
401	| CRITICAL | anthropic-api-key      | app/ai.py:1          | active   | sk-a****AA #162387 | 15d3edcb |
402	| CRITICAL | aws-access-key-id      | app/settings.py:1    | active   | AKIA****A7 #d4b09c | 803d7a88 |
403	| CRITICAL | aws-secret-access-key  | app/settings.py:2    | active   | OAYG****9D #ccb57b | 803d7a88 |
404	| CRITICAL | database-uri           | docker-compose.yml:5 | active   | F4u1****Dm #d0ab8d | ba944f4e |
405	| CRITICAL | stripe-live-secret-key | .env:2               | archived | sk_l****gC #e9e5e8 | b1cc8d39 |
406	| CRITICAL | stripe-live-secret-key | app/payments.py:1    | archived | sk_l****af #8f6f15 | a9d58031 |
407	| HIGH     | slack-webhook          | app/notify.py:1      | active   | http****Eq #dbf809 | ba944f4e |
408	+-----------------------------------------------------------------------------------------------------+
409	... and 7 more (see the reports)
410	Policy gate FAILED: 12 finding(s) at or above 'high'.
411	```
412	
413	`#162387` is a short fingerprint: the same id means the same secret (a secret copied into
414	several files is listed once per file), a different id means a different secret even when
415	the masks look alike. When copies exist, the summary also shows `N findings (M unique secrets)`.
416	
417	Each finding includes an impact narrative, for example:
418	
419	> *Signs AWS API requests. Together with the access key ID it gives full programmatic
420	> control within the IAM policy... ACTIVE: still present in HEAD (app/settings.py:2);
421	> anyone who can read the current code can use it right now. Radius: 1 commit(s),
422	> 1 author(s), 1 file(s), exposed for 681 day(s).*
423	
424	## Severity policy
425	
426	| Step | Rule |
427	|---|---|
428	| Base | From the rule (what the credential can do), e.g. AWS secret = critical, Google key = medium |
429	| Active in HEAD | Raised **one level** |
430	| Archived (history only) | At least **medium**, because the history is still public |
431	| Breached (HIBP) or verified live | **Critical** |
432	| Confidence | Lowered for test/fixture paths and low-entropy generic matches |
433	
434	## CI usage (GitHub Actions)
435	
436	```yaml
437	name: secret-scan
438	on: [push, pull_request]
439	permissions:
440	  contents: read
441	  security-events: write          # SARIF upload
442	jobs:
443	  leaklens:
444	    runs-on: ubuntu-latest
445	    steps:
446	      - uses: actions/checkout@v4
447	        with:
448	          fetch-depth: 0            # REQUIRED: scan the full history
449	      - uses: lalamaharramli/LeakLens@v0.7.1
450	        with:
451	          fail-on: high             # critical|high|medium|low|none
452	          format: json,html,sarif
453	          check-breach: "false"
452	```
454	
455	The action installs LeakLens, scans the repository, uploads SARIF to code scanning and the
456	reports as an artifact, writes a Markdown job summary, and fails the job on policy
457	violations. Inputs reach the shell only through environment variables, which prevents
458	script injection. This repository dogfoods it in
459	[`.github/workflows/leaklens.yml`](.github/workflows/leaklens.yml).
460	
461	## Report formats
462	
463	| Format | File | Purpose |
464	|---|---|---|
465	| JSON | `reports/<repo>.json` | Machine-readable `ScanResult` (findings, summary, settings, advisories); dashboard input |
466	| HTML | `reports/<repo>.html` | Self-contained, offline report: summary cards, severity bar, filters (severity, exposure, category, search), expandable impact + remediation |
467	| SARIF 2.1.0 | `reports/<repo>.sarif` | GitHub code scanning alerts with `security-severity` |
468	| DefectDojo | `reports/<repo>.defectdojo.json` | Generic Findings Import for DefectDojo; upload with `leaklens defectdojo-upload` |
469	| Markdown | `$GITHUB_STEP_SUMMARY` | CI job summary (written automatically inside GitHub Actions) |
470	| Multi-repo | `reports/leaklens-multi-summary.json` | Aggregated `scan-multi` results |
471	
472	### DefectDojo
473	
474	Send findings to [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) for
475	dashboards, history and triage. Product, engagement and test are created automatically,
476	re-uploads do not duplicate findings, and a secret removed from the code is closed as
477	mitigated while its archived (history) finding stays open:
478	
479	```bash
480	export DD_URL=https://defectdojo.example.org DD_API_KEY=...
481	leaklens scan . --format json,defectdojo --out reports
482	leaklens defectdojo-upload reports/my-repo.defectdojo.json --product my-repo
483	
484	# or in one step: scan, upload and open the findings in the browser
485	leaklens scan https://github.com/org/repo --defectdojo --open
486	```
487	
488	The CI templates in `examples/ci/` include this step (it runs when `DD_URL` / `DD_API_KEY`
489	are set). In DefectDojo 3.x the product appears under **Assets** (product types are called
490	**Organizations**). `--open` opens a browser only with the Python install; inside Docker
491	use the printed `Open:` link. Local DefectDojo setup (including the Windows reserved-port
492	issue), Docker notes and field mapping: [docs/DEFECTDOJO.md](docs/DEFECTDOJO.md).
493	
494	## Alerts: Telegram, Slack, Discord, webhook
495	
496	Get the result on your phone or in the team chat the moment a scan finishes. Open-source
497	history scanners such as gitleaks only write report files; LeakLens can push the verdict
498	itself, from a laptop or from CI:
499	
500	```text
501	🔴 LeakLens · test_keys
502	Policy gate FAILED: 5 finding(s) at or above 'high'.
503	
504	5 findings · 5 unique secrets
505	critical 4 · high 1 · medium 0 · low 0
506	active (in HEAD) 3 · archived (history only) 2
507	
508	Fix first:
509	• CRITICAL · Private Key (PEM block) · active
510	   keys:6 b3Bl****I= #befba5
511	• CRITICAL · AWS Access Key ID · active
512	   new_key:2 AKIA****M2 #53de5b
513	• CRITICAL · AWS Secret Access Key · active
514	   new_key:3 1tUm****IU #19c385
515	• CRITICAL · AWS Secret Access Key · archived
516	   keys:5 Zt2U****th #385b6c
517	• HIGH · AWS Access Key ID · archived
518	   keys:4 AKIA****XG #bf838e
519	
520	DefectDojo: http://127.0.0.1:9080/test/12
521	```
522	
523	| Channel | Environment variables |
524	|---|---|
525	| `telegram` | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` (optional `TELEGRAM_API_URL` for a self-hosted Bot API server) |
526	| `slack` | `SLACK_WEBHOOK_URL` (incoming webhook) |
527	| `discord` | `DISCORD_WEBHOOK_URL` |
528	| `webhook` | `LEAKLENS_WEBHOOK_URL`: JSON POST with summary, top findings and a `text` field (works with Mattermost / Rocket.Chat hooks, n8n, Zapier, a SOAR) |
529	
530	**Telegram in two minutes**
531	
532	1. In Telegram open **@BotFather**, send `/newbot`, pick a name: you get the bot token.
533	2. Send any message to your new bot (or add it to a group).
534	3. Set the token and find your chat id:
535	
536	```bash
537	export TELEGRAM_BOT_TOKEN='<token from BotFather>'
538	leaklens notify --test --to telegram        # lists the chats that wrote to the bot
539	export TELEGRAM_CHAT_ID='<id printed above>'
540	leaklens notify --test --to telegram        # "Test alert sent: telegram"
541	```
542	```powershell
543	# Windows PowerShell
544	$env:TELEGRAM_BOT_TOKEN = "<token from BotFather>"
545	leaklens notify --test --to telegram
546	$env:TELEGRAM_CHAT_ID = "<id printed above>"
547	leaklens notify --test --to telegram
548	```
549	
550	**Use it**
551	
552	```bash
553	leaklens scan https://github.com/org/repo --notify telegram            # alert when anything is found
554	leaklens scan . --notify telegram,slack --notify-on fail                # only when the gate fails
555	leaklens scan . --defectdojo --notify telegram                          # the alert links the DefectDojo test
556	leaklens scan-multi repos.txt --notify discord                          # one alert for all repositories
557	leaklens notify reports/my-repo.json --to webhook --link DefectDojo=https://dd/test/9   # from a saved report
558	```
559	
560	`--notify-on`: `findings` (default, any finding), `fail` (policy gate failed) or `always`
561	(also "clean" messages, e.g. for nightly scans). In CI the alert links the run
562	automatically (GitHub Actions, GitLab CI, Jenkins). The Docker wrappers, `docker compose
563	run scan` and all templates in `examples/ci/` pass these variables through when they are
564	set; the GitHub Action takes `notify:` / `notify-on:` inputs.
565	
566	**Safety:** alerts contain only masked values and short fingerprint ids. Configuration is
567	read from environment variables only, never from command-line flags (no tokens in shell
568	history). Bot tokens and webhook URLs are credentials too: they are never printed, not
569	even in error messages. Text from the scanned repository is escaped and Discord mentions
570	are disabled, so a crafted file name cannot format the message or ping `@everyone`. Each
571	request has a 10 s timeout; a failed alert is a warning and never changes the exit code.
572	Alerts send file names and masked values to the chat provider: for private repositories
573	make sure that is acceptable. LeakLens itself detects leaked Telegram bot tokens and
574	Slack / Discord webhook URLs, so keep them in CI secrets, not in code.
575	
576	## Configuration
577	
578	Put a `.leaklens.yml` at the repository root (see the [example](.leaklens.yml)): gate
579	threshold, entropy thresholds, excluded paths, and an allowlist by fingerprint, path, rule,
580	regex or commit. Suppress a single line with `# leaklens:ignore`
581	(`pragma: allowlist secret` and `gitleaks:allow` are also honored).
582	
583	## Security notes
584	
585	- **No full secrets anywhere.** Reports, terminal output, SARIF, the dashboard and logs only
586	  contain `secret_masked` (first 4 + `****` + last 2; less for short values) and a
587	  SHA-256 fingerprint. Raw values exist only in memory during a scan.
588	- **Fingerprint caveat:** a SHA-256 of a *weak password* can be brute-forced by
589	  dictionary. Treat reports as confidential.
590	- **All network features are opt-in** (`--check-breach`, `--check-osv`, `--verify`,
591	  `--defectdojo`, `--notify`), use timeouts, and degrade gracefully when offline. Nothing is
592	  sent by default.
593	- **k-anonymity:** the HIBP check sends only the first 5 hex characters of the SHA-1 hash
594	  and asks for response padding.
595	- **`--verify` contacts the provider with the credential.** Use it only on repositories and
596	  credentials you own or are authorized to test. The CLI prints a warning.
597	- The dashboard binds to `127.0.0.1`, sends a strict CSP, and renders all repository text
598	  with `textContent`.
599	- Tests and the demo build fake secrets at runtime, so this repository contains no literal
600	  secrets and passes GitHub push protection.
601	
602	## Development and tests
603	
604	```bash
605	python -m venv .venv
606	.venv/bin/pip install -e ".[dev]"     # Windows: .\.venv\Scripts\python.exe -m pip install -e ".[dev]"
607	.venv/bin/pytest                      # 145 tests: unit, real-git integration, end-to-end demo, mocked network
608	.venv/bin/ruff check .                # lint rules in pyproject.toml; .editorconfig for editors
609	.venv/bin/leaklens scan . --fail-on high   # self-scan of the full history, as CI does
610	```
611	
612	CI (`.github/workflows/leaklens.yml`) runs lint and the tests on Python 3.11, 3.12 and 3.13,
613	a demo scan and the self-scan on every push. Contribution rules: [CONTRIBUTING.md](CONTRIBUTING.md).
614	Handover overview for new maintainers: [docs/CODEBASE.md](docs/CODEBASE.md).
615	
616	## Project structure
617	
618	```text
619	leaklens/
620	  cli.py                  Typer CLI: scan, scan-multi, report, defectdojo-upload, dashboard, rules list
621	  config.py               .leaklens.yml loading (thresholds, allowlist, excludes)
622	  models.py               Pydantic Finding, ScanResult, RepoSummary
623	  scanner.py              orchestration: history -> detect -> dedup -> exposure -> score
624	  multi.py                multi-repository engine
625	  masking.py              masking, fingerprints, line redaction
626	  fakes.py / demo.py      runtime fake-secret generators and demo repo builder
627	  git/history.py          streaming git log parser, HEAD blob reader
628	  git/exposure.py         active vs archived (HEAD tree index)
629	  detectors/rules.yaml    rule library
630	  detectors/regex.py      rule engine, keyword prefilter, PEM reassembly
631	  detectors/entropy.py    Shannon entropy + generic high-entropy detector
632	  detectors/filters.py    false-positive reduction
633	  detectors/pipeline.py   combines detectors + filters
634	  scoring/severity.py     severity, impact radius, impact narrative
635	  intel/breach.py         HIBP k-anonymity
636	  intel/osv.py            OSV.dev batch queries
637	  intel/verify.py         opt-in liveness checks
638	  reporting/              json_report, html_report (+templates), sarif, defectdojo, terminal, markdown, policy
639	  remediation/            guides.yaml + guides.py
640	  dashboard/              app.py (FastAPI) + static/ (index.html, app.js, style.css)
641	tests/                    pytest suite (unit, integration, end-to-end, offline intel mocks)
642	bin/                      leaklens (sh) / leaklens.cmd: run the Docker image like a local command
643	examples/ci/              ready GitHub Actions, GitLab CI and Jenkins pipelines
644	scripts/                  make_demo_repo.sh (demo repo), live_demo.ps1 (presentation script)
645	Dockerfile, docker-compose.yml   image and the demo / scan / dashboard stack
646	action.yml                reusable GitHub Action
647	.github/workflows/        CI: lint, tests, demo scan, self-scan gate; Docker image build
648	docs/                     architecture, rules, roadmap, demo script, DefectDojo, presentation, final report
649	CHANGELOG.md              release notes
650	```
651	
652	## Roadmap
653	
654	See [docs/ROADMAP.md](docs/ROADMAP.md) for the 2-week, day-by-day plan with owners.
655	Other documents: [Architecture](docs/ARCHITECTURE.md) · [Adding rules](docs/RULES.md) ·
656	[Demo script](docs/DEMO.md) · [DefectDojo](docs/DEFECTDOJO.md) ·
657	[Phase 1 presentation](docs/phase1-presentation.md) · [Final report](docs/final-report.md) ·
658	[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)
659	
660	## Team & Contributions
661	| Member | Role | Responsibilities (owned modules) |
662	|---|---|---|
663	| Lala Maharramli | Team Lead / UX, Dashboard & Documentation | Team coordination, dashboard (`dashboard/`), HTML report UX, remediation guides (`remediation/`), presentation and final report |
664	| Lala Aliyeva | Detection Rules Engineer | Regex rule library (`detectors/rules.yaml`, `detectors/regex.py`), provider-specific patterns, `docs/RULES.md` |
665	| Khayyam Sharbatli | Entropy & Quality Engineer | Entropy analysis (`detectors/entropy.py`), false-positive reduction (`detectors/filters.py`), test suite, demo repo script |
666	| Heydar Ibrahimov | Risk & Threat Intelligence | Severity/impact scoring (`scoring/`), active vs archived exposure (`git/exposure.py`), breach/OSV/verification (`intel/`) |
667	| Fizuli Gasimov | Reporting & CI/CD Engineer | JSON/HTML/SARIF reports (`reporting/`), GitHub Actions workflow and reusable action, policy gates |
668	| Ali Azimzada | Core Architect | Overall architecture, CLI (`cli.py`, `config.py`), Git history engine (`git/history.py`), integration, code reviews, release |
669	
670	## License
671	
672	[MIT](LICENSE). LeakLens is a defensive tool. Scan only repositories you are authorized to assess.
673	