# Threat Intelligence-Driven Security Gate for CI/CD Pipelines

A DevSecOps security gate built with **Python**, **AlienVault OTX**, **Trivy**, regex-based **secret leak detection**, and **GitHub Actions**. On every push to `main`, pull request targeting `main`, or manual dispatch, the pipeline runs all security checks, produces consolidated dynamic reports (Markdown and JSON), uploads them as workflow artifacts, and enforces a single pass/block gate decision.

---

## 1. Project Overview

Modern CI/CD pipelines automate build and delivery, but automation without integrated security controls can push exposed credentials, vulnerable dependencies, or known malicious Indicators of Compromise (IOCs) straight into production.

This project implements an automated security gate inside GitHub Actions that combines:

1. **External Threat Intelligence (AlienVault OTX)** for IPv4, domain, and file-hash reputation checks.
2. **Local IOC Matching** against a maintained indicator list (`malicious_iocs.txt`).
3. **Secret Leak Detection** (`secret_scan.py`) with redacted findings and line-level attribution.
4. **Dependency & Misconfiguration Vulnerability Scanning** using **Trivy**.
5. **Consolidated Dynamic Reporting & Gate Enforcement** (`security_report.py`).

## 2. Problem Statement

Basic CI pipelines often:
- Fail silently when an external threat intelligence API times out, hits rate limits, or lacks credentials.
- Stop at the first failing scanner, preventing teams from seeing the complete security picture.
- Rely on hardcoded API keys or log raw secret values inside CI output.
- Report misleading `"SAFE"` statuses when a scanner failed to execute.

This project addresses each of those problems with explicit error handling, fail-closed gate logic, secret redaction, and structured reporting.

## 3. Objectives

- Remove hardcoded credentials and load `OTX_API_KEY` securely via environment variables and GitHub Actions Secrets.
- Validate and deduplicate IPv4, domain, and hash indicators before querying AlienVault OTX.
- Match repository files against `malicious_iocs.txt` with file paths and line numbers.
- Detect exposed secrets without displaying or storing raw secret values.
- Run Trivy filesystem vulnerability and misconfiguration scanning with explicit `HIGH`/`CRITICAL` blocking policy.
- Always generate a dynamic report and upload artifacts, even when scanners fail.
- Enforce three distinct outcomes: `SAFE`, `THREATS DETECTED`, and `SCAN INCOMPLETE / ERROR`.
- Validate scanner and gate behavior with an automated unit test suite using mocked API responses.

## 4. Architecture Diagram

```mermaid
flowchart TD
    A["Developer Push / Pull Request / Manual Dispatch"] --> B["GitHub Actions Workflow\n(.github/workflows/security.yml)"]
    B --> C["Unit Tests\n(python -m unittest)"]
    C --> D["Threat Intel & IOC Scanner\n(threat_intel/threat_check.py)"]
    C --> E["Secret Leak Scanner\n(secret_scan.py)"]
    C --> F["Trivy Filesystem Scan\n(vuln + misconfig, HIGH/CRITICAL)"]
    G["AlienVault OTX API v1\n(OTX_API_KEY Secret)"] <--> D
    H["malicious_iocs.txt"] --> D
    D --> I["reports/threat_intel_results.json"]
    E --> J["reports/secret_scan_results.json"]
    F --> K["reports/trivy_results.json"]
    I --> L["Consolidated Report Generator\n(security_report.py)"]
    J --> L
    K --> L
    L --> M["reports/security_report.md\nreports/security_report.json"]
    M --> N["Upload Artifacts & Step Summary"]
    M --> O{"Final Security Gate"}
    O -->|"Exit 0"| P["SAFE — Build Allowed"]
    O -->|"Exit 1"| Q["THREATS DETECTED — Build Blocked"]
    O -->|"Exit 2"| R["SCAN INCOMPLETE / ERROR — Build Blocked"]
```

## 5. Technologies Used

- **Language:** Python 3.10+ (CI uses Python 3.11)
- **Threat Intelligence:** AlienVault OTX REST API v1 (`requests`)
- **Vulnerability Scanner:** Aqua Security Trivy (`aquasecurity/setup-trivy@v0.3.1`, pinned to `v0.77.0`)
- **CI/CD Platform:** GitHub Actions (sole CI/CD implementation)
- **Testing:** Python standard-library `unittest` with `unittest.mock`
- **Reporting:** Structured JSON + human-readable Markdown + GitHub Step Summary

## 6. Project Folder Structure

```text
threat-intel-ci-cd/
├── .github/
│   └── workflows/
│       └── security.yml              # GitHub Actions security gate workflow
├── app/
│   └── app.py                        # Sample application source file
├── threat_intel/
│   ├── __init__.py                   # Package initializer
│   └── threat_check.py               # AlienVault OTX + local IOC scanner
├── tests/
│   ├── __init__.py
│   ├── test_threat_check.py          # Validation, OTX mock, and local IOC tests
│   ├── test_secret_scan.py           # Secret detection & false-positive tests
│   └── test_security_report.py       # Report statuses & gate decision tests
├── .gitignore                        # Excludes caches, venvs, reports, and .env files
├── malicious_iocs.txt                # Maintained local IOC list (# comments supported; clean by default)
├── requirements.txt                  # Exact-pinned Python runtime dependencies
├── secret_scan.py                    # Regex-based secret leak detector
├── security_report.py                # Consolidated dynamic report & gate evaluator
└── README.md                         # Project documentation
```

## 7. Threat Intelligence Integration

`threat_intel/threat_check.py` integrates with AlienVault OTX API v1:

- **Authentication:** Reads `OTX_API_KEY` exclusively via `os.getenv("OTX_API_KEY")`. Never hardcodes, logs, prints, or writes the key into reports.
- **Supported indicator types & endpoints:**
  - IPv4: `/api/v1/indicators/IPv4/<ip>/general`
  - Domain: `/api/v1/indicators/domain/<domain>/general`
  - File hash (MD5, SHA-1, SHA-256): `/api/v1/indicators/file/<hash>/general`
- **Validation & Deduplication:**
  - IPv4 addresses are validated with `ipaddress.IPv4Address`; private, loopback, link-local, reserved, and documentation ranges (`not ip.is_global`) are skipped for external OTX queries.
  - Domains are validated as properly formatted FQDNs; source-code candidate extraction restricts TLDs and skips known benign hosts (e.g., `github.com`, `pypi.org`, `otx.alienvault.com`) so Python expressions like `os.path.join` are never sent to OTX.
  - File hashes must be valid 32-, 40-, or 64-character hex strings (and extracted source candidates must contain both digits and hex letters to reduce false positives).
  - Duplicate indicators are queried only once per run via an in-memory cache.
- **Explicit Error Handling:**
  - Distinguishes `malicious` (`pulse_count > 0`), `clean` (0 pulses or HTTP 404 not indexed), `skipped` (non-global IP / invalid format), and `error` (missing API key, timeout, connection failure, HTTP 401/403, HTTP 429 rate limit, unexpected HTTP status, or malformed JSON).
  - Missing credentials or lookup failures never produce a `SAFE` result.

## 8. Local IOC Scanning Methodology

- Loads indicators from `malicious_iocs.txt`, ignoring blank lines and `#` comment lines.
- Validates every entry and records invalid entries instead of silently ignoring them.
- Scans eligible source and configuration files line-by-line while excluding `.git`, virtual environments, `__pycache__`, `.pytest_cache`, `node_modules`, `reports`, `dist`, `build`, `tests`, binary/oversized files, `malicious_iocs.txt`, and generated reports.
- Uses boundary-aware matching so indicators are not falsely matched inside unrelated tokens.
- Reports exact relative file paths, line numbers, indicator type, and severity (`HIGH`), deduplicated per `(file, line, indicator)`.
- Records unreadable files in `errors` rather than swallowing exceptions.

## 9. Secret Leak Detection Methodology

`secret_scan.py` scans repository files for common credential categories:

- AWS Access Key IDs (`AKIA...`) and Secret Access Key assignments (`CRITICAL`)
- GitHub tokens (`ghp_...`, `github_pat_...`, etc.) (`CRITICAL`)
- Live API keys (`sk_live_...`, `rk_live_...`) (`CRITICAL`)
- Private key headers (`-----BEGIN ... PRIVATE KEY-----`) (`CRITICAL`)
- Hardcoded 64-character hex API keys (`CRITICAL`)
- Slack tokens, Google API keys, JWTs, database URIs with embedded credentials (`HIGH`)
- Hardcoded password, API key, secret, and token string assignments (`HIGH`)

Safety and accuracy controls:
- **Redaction:** Matched secret values are never printed or saved (recorded as `[REDACTED]`).
- **Self-exclusion:** The root `secret_scan.py` file is excluded so its own regex rules are not flagged.
- **False-positive filtering:** Assignment rules require quoted string literals (so `os.getenv("OTX_API_KEY")` is not flagged) and filter obvious placeholders such as `<your-api-key>`, `${SECRET}`, or `YOUR_API_KEY`.
- **Clean repository state:** No hardcoded credentials are kept in the active repository (`demo_leak.py` was removed after demonstrating the `THREATS DETECTED` blocking gate).

## 10. Trivy Vulnerability Scanning

Trivy performs **vulnerability and misconfiguration scanning** (it is separate from AlienVault OTX threat intelligence):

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

- **Installation:** Uses the official maintained `aquasecurity/setup-trivy@v0.3.1` GitHub Action pinned to Trivy `v0.77.0` (replacing deprecated `apt-key add -`).
- **Policy:** `HIGH` and `CRITICAL` findings block the build.
- **Target verification:** `requirements.txt` uses an exact version pin (`==`) and `--list-all-pkgs` is passed so Trivy records scanned targets and packages even when zero vulnerabilities are found. `security_report.py` treats both `targets_scanned == 0` and `packages_scanned == 0` as `SCAN INCOMPLETE / ERROR` rather than `SAFE`.
- **Distinguishing findings from errors:** Passing `--exit-code 42` ensures exit code `0` means clean, `42` means policy-violating findings were detected, and any other exit code (e.g., `1`, `2`, `127`) indicates a scanner execution failure (`SCAN INCOMPLETE / ERROR`).

## 11. GitHub Actions Workflow

`.github/workflows/security.yml` is the **only** CI/CD implementation in this repository.

- **Triggers:** `push` to `main`, `pull_request` targeting `main`, and `workflow_dispatch`.
- **Permissions:** Least-privilege `contents: read`.
- **Execution flow:**
  1. Checkout code, configure Python 3.11, install `requirements.txt`.
  2. Run the automated unit test suite (`python -m unittest discover -s tests -v`).
  3. Run Threat Intelligence & IOC Scan (receiving `OTX_API_KEY` from `${{ secrets.OTX_API_KEY }}`).
  4. Run Secret Leak Detection.
  5. Install pinned Trivy and run filesystem vulnerability/misconfiguration scanning.
  6. Always run `security_report.py` using the captured exit codes from all three scanners.
  7. Always upload `reports/` as the `security-gate-reports` workflow artifact (30-day retention).
  8. Enforce the final security-gate exit code in one dedicated step.

## 12. Security-Gate Decision Process

| Overall Status | Exit Code | Condition | Pipeline Result |
| --- | :---: | --- | --- |
| `SAFE` | `0` | All 3 required scanners completed cleanly with zero policy-violating findings and zero errors | Allowed |
| `THREATS DETECTED` | `1` | One or more confirmed IOC, OTX, secret, or Trivy `HIGH`/`CRITICAL` findings detected | Blocked |
| `SCAN INCOMPLETE / ERROR` | `2` | No confirmed violations, but one or more required scanners failed, missed credentials, or returned invalid/missing output | Blocked |

> Missing `OTX_API_KEY` or scanner errors can **never** result in a `SAFE` status.

## 13. API Key Configuration (GitHub Repository Secrets)

1. Generate an AlienVault OTX API key from your OTX account settings.
   - *Security note:* If an older API key was ever committed to Git history, **revoke/rotate it immediately** in AlienVault OTX. Do not reuse compromised keys.
2. In GitHub, open **Repository → Settings → Secrets and variables → Actions**.
3. Create a repository secret named exactly: `OTX_API_KEY`.
4. Paste the replacement key as the secret value.
5. The workflow injects it solely into the Threat Intelligence scan step via `env.OTX_API_KEY`.

## 14. Local Installation Instructions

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

Optional (for running vulnerability scans locally): install [Trivy](https://aquasecurity.github.io/trivy/) matching the pinned workflow version (`v0.77.0`).

## 15. How to Execute the Project Locally

Set your replacement OTX API key in your shell environment (never commit it):

```powershell
# Windows PowerShell
$env:OTX_API_KEY = "<your-replacement-otx-api-key>"
```

```bash
# Linux / macOS
export OTX_API_KEY="<your-replacement-otx-api-key>"
```

Run the scanners and generate the consolidated report:

```bash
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

Pass `--threat-exit-code`, `--secret-exit-code`, and `--trivy-exit-code` when integrating with scripts so unexpected scanner failures are captured accurately.

## 16. How to Run Automated Tests

All tests use mocked API responses and temporary directories—no real malicious infrastructure or live API key is required:

```bash
python -m unittest discover -s tests -v
```

## 17. Viewing GitHub Actions Results and Artifacts

1. Open the repository on GitHub and click the **Actions** tab.
2. Select **Threat Intelligence Security Gate**.
3. Open a workflow run to inspect:
   - Step logs for unit tests, Threat Intel scan, Secret scan, Trivy scan, and Gate decision.
   - The **Summary** page (populated from `GITHUB_STEP_SUMMARY`).
   - The **Artifacts** section → download `security-gate-reports` containing:
     - `threat_intel_results.json`
     - `secret_scan_results.json`
     - `trivy_results.json`
     - `security_report.json`
     - `security_report.md`

## 18. Sample Reports (All Three Statuses)

*The examples below illustrate the report format using RFC 5737 / RFC 2606 documentation values and synthetic placeholders.*

### SAFE

```markdown
# Security Gate Report: SAFE

- **Project:** Threat Intelligence-Driven Security Gate for CI/CD Pipelines
- **Repository:** rohanreddy817-rrr/threat-intel-ci-cd
- **Overall Security Status:** **SAFE**
- **Final Gate Decision:** ALLOWED — All required scans completed cleanly with no policy-violating findings.

| Scanner | Status | Findings | Errors | Details |
| --- | --- | ---: | ---: | --- |
| Threat Intelligence & IOC Scan | **SAFE** | 0 | 0 | Files: 3, IOCs: 2, OTX Checked: 2/2 |
| Secret Leak Detection | **SAFE** | 0 | 0 | Files scanned: 4 |
| Trivy Vulnerability Scan | **SAFE** | 0 | 0 | Targets: 1, Policy: CRITICAL,HIGH |
```

### THREATS DETECTED

```markdown
# Security Gate Report: THREATS DETECTED

- **Project:** Threat Intelligence-Driven Security Gate for CI/CD Pipelines
- **Repository:** rohanreddy817-rrr/threat-intel-ci-cd
- **Overall Security Status:** **THREATS DETECTED**
- **Final Gate Decision:** BLOCKED — Confirmed security policy violations detected.

| Scanner | Status | Findings | Errors | Details |
| --- | --- | ---: | ---: | --- |
| Threat Intelligence & IOC Scan | **THREATS DETECTED** | 1 | 0 | Files: 3, IOCs: 2, OTX Checked: 2/2 |
| Secret Leak Detection | **THREATS DETECTED** | 2 | 0 | Files scanned: 5 |
| Trivy Vulnerability Scan | **SAFE** | 0 | 0 | Targets: 1, Policy: CRITICAL,HIGH |

| Scanner | Severity | Category | Location | Details |
| --- | --- | --- | --- | --- |
| Threat Intelligence & IOC Scan | HIGH | LOCAL_IOC_MATCH | `app/config.py:4` | Known malicious domain indicator matched (bad-example.invalid) |
| Secret Leak Detection | CRITICAL | LIVE_API_KEY | `demo_leak.py:1` | Potential Stripe/Live API Key detected in demo_leak.py:1 |
| Secret Leak Detection | HIGH | HARDCODED_PASSWORD | `demo_leak.py:3` | Potential Hardcoded Password Assignment detected in demo_leak.py:3 |
```

### SCAN INCOMPLETE / ERROR

```markdown
# Security Gate Report: SCAN INCOMPLETE / ERROR

- **Project:** Threat Intelligence-Driven Security Gate for CI/CD Pipelines
- **Repository:** rohanreddy817-rrr/threat-intel-ci-cd
- **Overall Security Status:** **SCAN INCOMPLETE / ERROR**
- **Final Gate Decision:** BLOCKED — One or more required security scans failed or could not complete.

| Scanner | Status | Findings | Errors | Details |
| --- | --- | ---: | ---: | --- |
| Threat Intelligence & IOC Scan | **SCAN INCOMPLETE / ERROR** | 0 | 1 | Files: 3, IOCs: 2, OTX Checked: 0/2 |
| Secret Leak Detection | **SAFE** | 0 | 0 | Files scanned: 4 |
| Trivy Vulnerability Scan | **SCAN INCOMPLETE / ERROR** | 0 | 1 | Targets: 0, Policy: CRITICAL,HIGH |

## Errors & Incomplete Checks

- **Threat Intelligence & IOC Scan:** OTX_API_KEY environment variable is not set; external threat intelligence checks could not be completed.
- **Trivy Vulnerability Scan:** Trivy failed to execute cleanly (exit code 127; expected 0 for clean or 42 for policy findings)
```

## 19. Limitations and Future Improvements

### Current Limitations
- Regex-based secret scanning can miss heavily obfuscated secrets or produce edge-case false positives compared to entropy-plus-AST analyzers.
- AlienVault OTX free-tier APIs enforce rate limits and do not provide instant indexing for newly created infrastructure.
- In the SAFE demonstration state, `malicious_iocs.txt` contains no active malicious indicators; add verified IOCs (IPv4, domain, or hash) when actively monitoring custom indicators alongside AlienVault OTX.
- The historical Git commit before the key-removal commit contained an old AlienVault OTX API key; history was preserved intentionally rather than force-pushed, so the old key must be revoked in AlienVault OTX (and history cleaned separately if required).

### Future Improvements
- Pin third-party GitHub Actions to full immutable commit SHAs for stronger supply-chain security.
- Add SARIF output so findings appear directly in GitHub's **Security → Code scanning alerts** tab.
- Add retry/backoff handling and persistent caching for AlienVault OTX API rate limits.
- Expand threat intelligence correlation with additional feeds (e.g., AbuseIPDB, VirusTotal) using a pluggable provider interface.
- Add SBOM generation alongside Trivy scans.
