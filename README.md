# Threat Intelligence-Driven Security Gate for CI/CD Pipelines

A DevSecOps security gate built with **Python**, **AlienVault OTX**, **regex-based secret leak detection**, **Trivy**, and **GitHub Actions**. Every push to `main`, pull request targeting `main`, or manual dispatch runs automated tests and three independent security scanners, generates consolidated dynamic reports (Markdown and JSON), uploads them as workflow artifacts, and enforces a single **fail-closed** pass/block decision.

> **Repository:** https://github.com/rohanreddy817-rrr/threat-intel-ci-cd
> **Demonstrated Runs:** [Run #15 — BLOCKED](https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/actions/runs/51553920844) · [Run #18 — SAFE](https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/actions/runs/51558228222)

---

## 1. Project Title and Overview

**Threat Intelligence-Driven Security Gate for CI/CD Pipelines** integrates external threat intelligence, local Indicator of Compromise (IOC) matching, hardcoded secret detection, and dependency/misconfiguration vulnerability scanning directly into GitHub Actions.

Instead of stopping at the first failing scanner or hiding errors behind generic pass/fail logs, this pipeline:
- Executes **all** configured scanners and captures each exit code independently.
- Consolidates findings, file paths, line numbers, severities, and scanner errors into structured JSON and human-readable Markdown reports.
- Uploads the full report bundle (`security-gate-reports`) on every run—even when the build fails.
- Enforces one clear policy decision (`SAFE`, `THREATS DETECTED`, or `SCAN INCOMPLETE / ERROR`).

> **Scope note:** A `SAFE` result confirms that all configured scanners completed without errors and detected no violations of the configured policies. It does **not** prove an application is completely free of all possible security risks.

---

## 2. Project Objective

- Automate pre-merge and post-push security checks inside GitHub Actions using Python.
- Enrich CI/CD pipelines with external threat intelligence from **AlienVault OTX** (IPv4, domain, and file-hash indicators) alongside a maintained local IOC feed (`malicious_iocs.txt`).
- Prevent hardcoded credentials from entering the repository without ever exposing detected secret values in logs or reports.
- Detect `HIGH` and `CRITICAL` dependency vulnerabilities and misconfigurations using **Trivy**, while explicitly verifying that Trivy scanned at least one target and one discovered package.
- Never treat missing credentials, network failures, zero-target scans, or crashed scanners as `SAFE`.
- Keep the codebase clean, modular, tested with mocked unit tests, and easy to explain during cybersecurity and DevSecOps interviews.

---

## 3. Problem Statement

Many beginner or rushed CI/CD pipelines suffer from critical security blind spots:

1. **Hardcoded API keys and secrets** accidentally committed to source code or logged in CI output.
2. **Silent scanner failures** where timeouts, rate limits, missing credentials, or unpinned dependency manifests cause a scanner to exit without checking anything—resulting in a misleading green build.
3. **Early pipeline exits** where the first failing check prevents subsequent scanners and reporting steps from running, hiding additional risks.
4. **No single source of truth** combining threat intelligence hits, leaked credentials, vulnerability findings, and scanner health into one auditable report.

This project solves those gaps using explicit exit-code contracts, secret redaction, exact dependency pinning, fail-closed reporting, and automated verification.

---

## 4. Solution and Architecture

```text
Developer Push → GitHub Repository → GitHub Actions → Security Scanners → Security Report → Final Security Gate
```

![Threat Intelligence-Driven Security Gate Architecture](docs/security-gate-architecture.png)

**Final Gate Decision Rules:**

| Condition | Overall Status | Exit Code | Pipeline Decision |
| --- | --- | :---: | --- |
| No policy-violating findings **and** all required scans completed (`targets_scanned >= 1`, `packages_scanned >= 1`, `OTX_API_KEY` present) | **`SAFE`** | `0` | **ALLOWED** |
| One or more confirmed policy-violating findings (IOC/OTX hit, secret leak, or Trivy `HIGH`/`CRITICAL`) | **`THREATS DETECTED`** | `1` | **BLOCKED** |
| No confirmed findings, but any scanner errored, missed credentials, returned invalid/missing JSON, or scanned 0 targets/packages | **`SCAN INCOMPLETE / ERROR`** | `2` | **BLOCKED** |

> Incomplete scans can **never** be treated as `SAFE`.

---

## 5. Technologies Used

| Category | Technology | Role in Pipeline |
| --- | --- | --- |
| **Language** | Python 3.10+ (CI uses Python 3.11) | Scanners, report generator, and unit tests |
| **Threat Intelligence** | AlienVault OTX REST API v1 (`requests==2.34.2`) | External reputation checks for IPv4, domain, and hash IOCs |
| **Secret Detection** | Python `re` + custom pattern engine (`secret_scan.py`) | Hardcoded credential detection with value redaction |
| **Vulnerability Scanning** | Aqua Security Trivy `v0.77.0` (`aquasecurity/setup-trivy@v0.3.1`) | Filesystem dependency vulnerability & misconfiguration scanning |
| **CI/CD Platform** | GitHub Actions | Automated execution, secrets management, artifact storage, and gating |
| **Testing** | Python `unittest` & `unittest.mock` | 27 automated unit tests using mocked API responses |
| **Reporting** | JSON + Markdown (`security_report.py`) | Dynamic consolidated audit report and artifact bundle |

---

## 6. How the Security Pipeline Works

Every push to `main`, pull request targeting `main`, or manual `workflow_dispatch` runs a single job (`Security Scans & Gate Evaluation`) on `ubuntu-latest`:

1. **Checkout & Setup:** Clones the repository, installs Python 3.11 (with pip cache), installs exact-pinned dependencies from `requirements.txt`, and creates `reports/`.
2. **Automated Unit Tests:** Runs `python -m unittest discover -s tests -v` (27 mocked tests verifying validation, OTX error handling, secret detection, redaction, and gate logic).
3. **Threat Intelligence & IOC Scan:** Reads `OTX_API_KEY` from GitHub Actions Secrets, loads `malicious_iocs.txt`, scans eligible source/config files, queries AlienVault OTX for unique validated indicators, writes `reports/threat_intel_results.json`, and saves its exit code (`0`, `1`, or `2`).
4. **Secret Leak Detection:** Runs `secret_scan.py` (even if step 3 exited non-zero), writes redacted findings to `reports/secret_scan_results.json`, and saves its exit code.
5. **Trivy Vulnerability & Misconfiguration Scan:** Installs pinned Trivy `v0.77.0` and runs `trivy fs --scanners vuln,misconfig --list-all-pkgs --severity HIGH,CRITICAL --exit-code 42`, writing `reports/trivy_results.json` and saving its exit code.
6. **Consolidated Security Report (`if: always()`):** Runs `security_report.py` with all three captured exit codes, generating `reports/security_report.json` and `reports/security_report.md` (and appending to `GITHUB_STEP_SUMMARY` when available).
7. **Upload Artifact (`if: always()`):** Uploads the entire `reports/` folder as `security-gate-reports` (30-day retention).
8. **Enforce Final Security Gate (`if: always()`):** Exits with the exact gate code (`0` allowed, `1` blocked on threats, `2` blocked on incomplete/error).

---

## 7. Individual Scanner Explanation

### AlienVault OTX Threat Intelligence (`threat_intel/threat_check.py`)
- **Secure credentials:** Reads `OTX_API_KEY` exclusively via `os.getenv("OTX_API_KEY")`. Never hardcodes, logs, prints, or stores the key in reports; applies explicit redaction if an exception string ever echoes it.
- **Supported indicator types & OTX v1 endpoints:**
  - IPv4: `/api/v1/indicators/IPv4/<ip>/general`
  - Domain: `/api/v1/indicators/domain/<domain>/general`
  - File hash (MD5, SHA-1, SHA-256): `/api/v1/indicators/file/<hash>/general`
- **Validation & deduplication:** Validates IPv4 addresses via `ipaddress.IPv4Address` (skipping non-global/private/reserved/doc ranges for external lookups), validates domain syntax, restricts extracted source-code domains to common public TLDs (so expressions like `os.path.join` are never queried), skips known benign hosts, validates 32/40/64-char hex hashes, and caches OTX lookups in memory to prevent duplicate requests.
- **Local IOC matching:** Parses `malicious_iocs.txt` (ignoring blank lines and `#` comments), records invalid entries rather than dropping them, and scans eligible files line-by-line using boundary-aware matching to record exact relative paths and line numbers.
- **Explicit status & error handling:** Distinguishes `malicious` (`pulse_count > 0`), `clean` (`0` pulses or HTTP `404` unindexed), `skipped` (non-global IP / invalid format), and `error` (missing `OTX_API_KEY`, timeout, connection error, HTTP `401`/`403`, HTTP `429` rate limit, unexpected status codes, or invalid JSON).
- **Exit codes:** `0` (`SAFE`), `1` (`THREATS DETECTED`), `2` (`SCAN INCOMPLETE / ERROR`).

### Python Secret Leak Detection (`secret_scan.py`)
- **Coverage:** Detects AWS Access Key IDs & Secret Access Keys, GitHub tokens (`ghp_...`, `github_pat_...`), Stripe/live API keys (`sk_live_...`, `rk_live_...`), Slack tokens, Google API keys, private key headers (`-----BEGIN ... PRIVATE KEY-----`), JWTs, database URIs with embedded credentials, hardcoded 64-character hex API keys, and quoted hardcoded password/API key/secret/token assignments.
- **Zero secret exposure:** Matched values are never printed or persisted—every finding records `"value": "[REDACTED]"` along with category, rule name, severity (`CRITICAL` or `HIGH`), relative file path, and line number.
- **Sensible false-positive controls:** Excludes only the root `secret_scan.py` (so its own regex rules are not flagged), excludes `.git`/venvs/caches/reports/lockfiles/binaries, requires quoted string literals on generic assignments (so `os.getenv("OTX_API_KEY")` is ignored), and filters obvious placeholders such as `<your-api-key>` or `${SECRET}`.
- **Deduplication & exit codes:** Deduplicates per `(file, line, category)`. Exits `0` (`SAFE`), `1` (`THREATS DETECTED`), or `2` (`SCAN INCOMPLETE / ERROR` on unreadable files).

### Trivy Vulnerability Scanning (`.github/workflows/security.yml` + `security_report.py`)
- **Role:** Trivy performs dependency vulnerability and misconfiguration scanning (separate from AlienVault OTX threat intelligence).
- **Exact command executed in CI:**
  ```bash
  trivy fs \
    --scanners vuln,misconfig \
    --list-all-pkgs \
    --severity HIGH,CRITICAL \
    --exit-code 42 \
    --skip-dirs .git,reports,tests \
    --format json \
    --output reports/trivy_results.json \
    .
  ```
- **Why `--exit-code 42`?** Exit code `0` means clean, `42` means Trivy succeeded and found `HIGH`/`CRITICAL` policy violations, and any other exit code (e.g., `1`, `2`, `127`) is unambiguously treated as a **scanner execution failure** (`SCAN INCOMPLETE / ERROR`).
- **Why `requests==2.34.2` and `--list-all-pkgs`?** Trivy's default `pip` parser ignores range specifiers like `>=` and only parses exact `==` pins. Pinning `requests==2.34.2` and enabling `--list-all-pkgs` ensures `requirements.txt` and its discovered package appear in `trivy_results.json` even when there are zero vulnerabilities.
- **Anti-silent-pass guard:** `security_report.py` marks Trivy as `SCAN INCOMPLETE / ERROR` if `targets_scanned == 0` **or** `packages_scanned == 0`, even when Trivy exits `0`.

### Automated Unit Testing (`tests/`)
- **27 unit tests** using Python standard-library `unittest` and `unittest.mock`—no real malicious infrastructure or live API key required:
  - `tests/test_threat_check.py`: IPv4/domain/hash validation, endpoint URL building, mocked OTX positive/clean/404/timeout/connection/403/429/500/invalid-JSON responses, missing API key, request deduplication, source candidate extraction, and local IOC matching with line numbers.
  - `tests/test_secret_scan.py`: Secret detection across categories, redaction verification, clean files & false-positive filtering, root self-exclusion, and per-line deduplication.
  - `tests/test_security_report.py`: `SAFE` (exit `0`), `THREATS DETECTED` (exit `1`), `SCAN INCOMPLETE / ERROR` (exit `2`), Trivy execution failure (exit `1`), Trivy zero targets (exit `0`), and Trivy zero packages (exit `0`).

### Dynamic Security Report Generation (`security_report.py`)
- Reads all three scanner JSON outputs plus explicit exit codes.
- Produces both `reports/security_report.json` (machine-readable) and `reports/security_report.md` (human-readable).
- Includes project name, repository name, UTC timestamp, workflow/run/event/commit metadata, per-scanner statuses, file/indicator/target/package counts, detailed finding locations, errors/incomplete checks, and the final security-gate decision.
- Double-checks output redaction so the runtime `OTX_API_KEY` value can never appear in any report.

---

## 8. SAFE vs BLOCKED Demonstration

Both outcomes were demonstrated in real GitHub Actions runs on the `main` branch.

### UNSAFE — BLOCKED (Workflow Run #15)
- **Workflow Run:** https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/actions/runs/51553920844
- **Commit:** [`e1330020e9154a672473097a1dc7ff0edf871dc1`](https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/commit/e1330020e9154a672473097a1dc7ff0edf871dc1) (`Complete threat intelligence CI/CD security gate`)
- **Duration / Artifact:** `28s` total (`21s` job) · Artifact `security-gate-reports` (`3.83 KB`)
- **Demonstrated Result:**
  - Overall status: **`THREATS DETECTED`**
  - Final decision: **`BLOCKED`** (step 13, `Enforce Final Security Gate`, failed with exit code `1`)
  - Total findings: **`4`**
  - Scanner errors: **`0`**
  - **AlienVault OTX Threat Intelligence:** Detected a `HIGH` threat intelligence finding.
  - **Secret Leak Detection:** Detected potential hardcoded credentials (from the synthetic `demo_leak.py` file present in that commit).
  - **Trivy Vulnerability Scan:** Reported `0` findings.
- **How blocking worked:** Each scanner saved its exit code (`set +e`) so all scanners, report generation, and artifact upload still completed. The final step (`Enforce Final Security Gate`) read `gate_exit=1` from `reports/security_report.json` and exited with code `1`, marking the workflow run as failed and blocking promotion.

### SAFE — ALLOWED (Workflow Run #18)
- **Workflow Run:** https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/actions/runs/51558228222
- **Commit:** [`31b8b6f18a15d73a730360ab15d33572755361dc`](https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/commit/31b8b6f18a15d73a730360ab15d33572755361dc) (`Add clean SAFE scenario and strengthen Trivy validation`)
- **Duration / Artifact:** `27s` total (`20s` job) · Artifact `security-gate-reports` (`2.91 KB`)
- **Demonstrated Result:**
  - Overall status: **`SAFE`**
  - Final decision: **`ALLOWED`** (all 17 job steps succeeded; exit code `0`)
  - Total findings: **`0`**
  - Scanner errors: **`0`**
  - **Secret Leak Detection:** `13` files scanned, `0` findings.
  - **Trivy Vulnerability Scan:** `1` target (`requirements.txt`), `1` package (`requests==2.34.2`), `0` findings.
  - **AlienVault OTX Threat Intelligence:** `0` indicators checked out of `0` supplied.
- **Important clarification:** In Run #18, OTX checked **0/0** indicators because the cleaned `malicious_iocs.txt` feed contained no active test indicators and no external IOC candidates were extracted from the repository source files. This run did **not** query live indicators against AlienVault OTX—though `OTX_API_KEY` presence was still strictly enforced (missing credentials would have triggered `SCAN INCOMPLETE / ERROR`).

### Side-by-Side Comparison

| Metric | UNSAFE — BLOCKED (Run #15) | SAFE — ALLOWED (Run #18) |
| --- | --- | --- |
| **Workflow Run** | [#15 (`51553920844`)](https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/actions/runs/51553920844) | [#18 (`51558228222`)](https://github.com/rohanreddy817-rrr/threat-intel-ci-cd/actions/runs/51558228222) |
| **Commit** | `e133002` | `31b8b6f` |
| **Overall Status** | **`THREATS DETECTED`** | **`SAFE`** |
| **Final Gate Decision** | **`BLOCKED`** (Exit `1`) | **`ALLOWED`** (Exit `0`) |
| **Total Findings** | `4` | `0` |
| **Scanner Errors** | `0` | `0` |
| **OTX Threat Intel** | `HIGH` threat intelligence finding | `0/0` checked (clean empty IOC feed) |
| **Secret Leak Detection** | Potential hardcoded credentials detected | `13` files scanned, `0` findings |
| **Trivy Scan** | `0` findings | `1` target, `1` package, `0` findings |
| **Duration / Artifact** | `28s` · `security-gate-reports` (`3.83 KB`) | `27s` · `security-gate-reports` (`2.91 KB`) |

---

## 9. Screenshots

### Captured from Public GitHub Actions Pages

#### UNSAFE — BLOCKED (Run #15)

![BLOCKED Workflow Overview](docs/screenshots/blocked-workflow.png)

![BLOCKED Pipeline Steps Showing Final Gate Failure](docs/screenshots/blocked-scanners.png)

#### SAFE — ALLOWED (Run #18)

![SAFE Workflow Overview](docs/screenshots/safe-workflow.png)

![SAFE Scanners and Final Gate Passing](docs/screenshots/safe-scanners.png)

### Additional Screenshots Requiring GitHub Sign-In

GitHub requires authentication to expand individual workflow step logs and download `security-gate-reports` artifacts, so the following screenshots could not be captured automatically while logged out. Capture them while signed into GitHub and save them under `docs/screenshots/`:

| Screenshot to Capture | Recommended Filename | Where to Capture |
| --- | --- | --- |
| Threat Intelligence scanner findings | `blocked-threat-findings.png` | Run #15 → `Run Threat Intelligence & IOC Scan` step log |
| Secret scanner findings | `blocked-secret-findings.png` | Run #15 → `Run Secret Leak Detection` step log |
| Trivy target and package counts | `safe-trivy-results.png` | Run #18 → `security-gate-reports` artifact (`trivy_results.json`) or report output |
| Final SAFE security report | `safe-security-report.png` | Run #18 → `Generate Consolidated Security Report` step log or `security_report.md` |
| Final BLOCKED security report | `blocked-security-report.png` | Run #15 → `Generate Consolidated Security Report` step log or `security_report.md` |

<!-- Add each line below to this section once the corresponding genuine screenshot is saved in docs/screenshots/:
![BLOCKED Threat Findings](docs/screenshots/blocked-threat-findings.png)
![BLOCKED Secret Findings](docs/screenshots/blocked-secret-findings.png)
![SAFE Trivy Results](docs/screenshots/safe-trivy-results.png)
![SAFE Security Report](docs/screenshots/safe-security-report.png)
![BLOCKED Security Report](docs/screenshots/blocked-security-report.png)
-->

---

## 10. Sample Security Reports

*Illustrative Markdown report examples matching `security_report.py` output (using RFC 5737 / RFC 2606 documentation examples and synthetic placeholders).*

### `SAFE` (Exit Code `0`)

```markdown
# Security Gate Report: SAFE

- **Project:** Threat Intelligence-Driven Security Gate for CI/CD Pipelines
- **Repository:** rohanreddy817-rrr/threat-intel-ci-cd
- **Overall Security Status:** **SAFE**
- **Final Gate Decision:** ALLOWED — All required scans completed cleanly with no policy-violating findings.

| Scanner | Status | Findings | Errors | Details |
| --- | --- | ---: | ---: | --- |
| Threat Intelligence & IOC Scan | **SAFE** | 0 | 0 | Files: 7, IOCs: 0, OTX Checked: 0/0 |
| Secret Leak Detection | **SAFE** | 0 | 0 | Files scanned: 13 |
| Trivy Vulnerability Scan | **SAFE** | 0 | 0 | Targets: 1, Packages: 1, Policy: CRITICAL,HIGH |
```

### `THREATS DETECTED` (Exit Code `1`)

```markdown
# Security Gate Report: THREATS DETECTED

- **Project:** Threat Intelligence-Driven Security Gate for CI/CD Pipelines
- **Repository:** rohanreddy817-rrr/threat-intel-ci-cd
- **Overall Security Status:** **THREATS DETECTED**
- **Final Gate Decision:** BLOCKED — Confirmed security policy violations detected.

| Scanner | Status | Findings | Errors | Details |
| --- | --- | ---: | ---: | --- |
| Threat Intelligence & IOC Scan | **THREATS DETECTED** | 1 | 0 | Files: 8, IOCs: 3, OTX Checked: 3/3 |
| Secret Leak Detection | **THREATS DETECTED** | 3 | 0 | Files scanned: 14 |
| Trivy Vulnerability Scan | **SAFE** | 0 | 0 | Targets: 1, Packages: 1, Policy: CRITICAL,HIGH |
```

### `SCAN INCOMPLETE / ERROR` (Exit Code `2`)

```markdown
# Security Gate Report: SCAN INCOMPLETE / ERROR

- **Project:** Threat Intelligence-Driven Security Gate for CI/CD Pipelines
- **Repository:** rohanreddy817-rrr/threat-intel-ci-cd
- **Overall Security Status:** **SCAN INCOMPLETE / ERROR**
- **Final Gate Decision:** BLOCKED — One or more required security scans failed or could not complete.

| Scanner | Status | Findings | Errors | Details |
| --- | --- | ---: | ---: | --- |
| Threat Intelligence & IOC Scan | **SCAN INCOMPLETE / ERROR** | 0 | 1 | Files: 7, IOCs: 0, OTX Checked: 0/0 |
| Secret Leak Detection | **SAFE** | 0 | 0 | Files scanned: 13 |
| Trivy Vulnerability Scan | **SCAN INCOMPLETE / ERROR** | 0 | 1 | Targets: 0, Packages: 0, Policy: CRITICAL,HIGH |

## Errors & Incomplete Checks

- **Threat Intelligence & IOC Scan:** OTX_API_KEY environment variable is not set; external threat intelligence checks could not be completed.
- **Trivy Vulnerability Scan:** Trivy reported zero scanned targets; verify dependency files use exact version pins (e.g., ==) and intended scan paths are included.
```

---

## 11. Project Folder Structure

```text
threat-intel-ci-cd/
├── .github/
│   └── workflows/
│       └── security.yml              # GitHub Actions security gate workflow
├── app/
│   └── app.py                        # Sample application source file
├── docs/
│   ├── security-gate-architecture.png  # Pipeline architecture diagram
│   └── screenshots/                  # Genuine GitHub Actions screenshots
│       ├── blocked-workflow.png
│       ├── blocked-scanners.png
│       ├── safe-workflow.png
│       └── safe-scanners.png
├── threat_intel/
│   ├── __init__.py                   # Package initializer
│   └── threat_check.py               # AlienVault OTX + local IOC scanner
├── tests/
│   ├── __init__.py
│   ├── test_threat_check.py          # Validation, OTX mock, and local IOC tests
│   ├── test_secret_scan.py           # Secret detection & false-positive tests
│   └── test_security_report.py       # Report statuses & Trivy/gate logic tests
├── .gitignore                        # Excludes caches, venvs, reports, and .env files
├── malicious_iocs.txt                # Maintained local IOC feed (clean by default)
├── requirements.txt                  # Exact-pinned dependency manifest (requests==2.34.2)
├── secret_scan.py                    # Regex-based secret leak detector (values redacted)
├── security_report.py                # Consolidated dynamic report & gate evaluator
└── README.md                         # Portfolio documentation
```

---

## 12. Installation and Setup

### Local Setup

```bash
git clone https://github.com/rohanreddy817-rrr/threat-intel-ci-cd.git
cd threat-intel-ci-cd
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate
pip install -r requirements.txt
```

Optional: install [Trivy](https://aquasecurity.github.io/trivy/) (`v0.77.0`) to execute the vulnerability scan locally.

### Configuring `OTX_API_KEY` (GitHub Actions Secrets)

1. Generate an API key in your AlienVault OTX account settings.
   - *Security hygiene:* Never commit API keys to source control. If a key was ever exposed in historical Git commits, revoke/rotate it immediately in AlienVault OTX.
2. On GitHub, go to **Repository → Settings → Secrets and variables → Actions**.
3. Create a new repository secret named exactly **`OTX_API_KEY`**.
4. Paste your API key as the secret value. The workflow injects it exclusively into the `Run Threat Intelligence & IOC Scan` step via `env.OTX_API_KEY`.

### Running Locally

```powershell
# Windows PowerShell
$env:OTX_API_KEY = "<your-otx-api-key>"
```

```bash
# Linux / macOS
export OTX_API_KEY="<your-otx-api-key>"
```

```bash
python -m unittest discover -s tests -v
python threat_intel/threat_check.py --root . --ioc-file malicious_iocs.txt --output reports/threat_intel_results.json
python secret_scan.py --root . --output reports/secret_scan_results.json
trivy fs --scanners vuln,misconfig --list-all-pkgs --severity HIGH,CRITICAL --exit-code 42 --skip-dirs .git,reports,tests --format json --output reports/trivy_results.json .
python security_report.py \
  --threat-json reports/threat_intel_results.json \
  --secret-json reports/secret_scan_results.json \
  --trivy-json reports/trivy_results.json \
  --output-json reports/security_report.json \
  --output-md reports/security_report.md
```

---

## 13. GitHub Actions Workflow

[`.github/workflows/security.yml`](.github/workflows/security.yml) is the **sole** CI/CD implementation in this repository:

- **Triggers:** `push` to `main`, `pull_request` targeting `main`, and `workflow_dispatch`.
- **Permissions:** Least-privilege `contents: read`.
- **Secret isolation:** `OTX_API_KEY` is scoped solely to the Threat Intelligence step—it is never exposed to Trivy, report generation, or artifact uploads.
- **Artifact upload:** `security-gate-reports` contains `threat_intel_results.json`, `secret_scan_results.json`, `trivy_results.json`, `security_report.json`, and `security_report.md` (30-day retention).
- **Single enforcement point:** `Enforce Final Security Gate` runs last with `if: always()` and exits `0`, `1`, or `2` based on `reports/security_report.json`.

---

## 14. Key Features

- **Fail-closed security gate:** Missing `OTX_API_KEY`, API errors, unreadable files, missing JSON reports, Trivy crashes, zero targets, or zero discovered packages all block the pipeline (`SCAN INCOMPLETE / ERROR`).
- **Complete visibility per run:** Every scanner executes even if an earlier scanner detects threats, producing one consolidated report per run.
- **Defense against credential leakage:** API keys are read from environment/GitHub Secrets only, and detected secrets are always recorded as `[REDACTED]`.
- **Verified dependency scanning:** Exact `==` pinning in `requirements.txt`, Trivy `--list-all-pkgs`, custom `--exit-code 42`, and explicit non-zero target/package checks eliminate silent pass bugs.
- **Deterministic testability:** 27 mocked unit tests validate every positive, negative, and failure path without contacting external malicious infrastructure.
- **Honest security boundary:** Passing checks confirm compliance with the configured policies and scanners—not absolute security against all possible threats.

### Known Limitations & Future Improvements
- Earlier Git history prior to commit `e133002` contained a previously exposed OTX API key (since removed from active code); history was preserved intentionally rather than force-pushed, so that old key must be revoked in AlienVault OTX.
- Third-party GitHub Actions are pinned to major/minor tags (`@v4`, `@v5`, `@v0.3.1`); pinning to immutable commit SHAs and upgrading to Node.js 24-compatible action releases are recommended next steps.
- Regex secret scanning can miss heavily obfuscated secrets compared to AST/entropy analyzers.
- Future enhancements: SARIF output for GitHub Code Scanning alerts, SBOM generation, retry/backoff caching for OTX rate limits, and additional threat-intel feeds (e.g., AbuseIPDB, VirusTotal).

---

## 15. Learning Outcomes

Through designing, breaking, fixing, and verifying this pipeline, this project demonstrates practical hands-on skills in:

- **DevSecOps Pipeline Engineering:** Building multi-stage, fail-closed security gates in GitHub Actions with least-privilege permissions, secret scoping, and artifact retention.
- **Threat Intelligence Operations:** Integrating AlienVault OTX REST APIs safely with strict indicator validation, deduplication, caching, and explicit error classification.
- **Secrets Management & Incident Hygiene:** Detecting credential leaks with redaction, eliminating hardcoded secrets, and understanding Git-history exposure vs. key rotation.
- **Vulnerability Management Reliability:** Catching real-world Trivy blind spots (`requirements.txt` exact pinning, `--list-all-pkgs`, distinguishing `--exit-code 42` findings from tool failures, and enforcing non-zero target/package checks).
- **Test-Driven Security Tooling:** Writing comprehensive mocked `unittest` suites covering edge cases, false positives, API failures, and gate enforcement contracts.
