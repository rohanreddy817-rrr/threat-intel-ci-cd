"""Consolidated Dynamic Security Report and Security-Gate Evaluator.

Aggregates structured JSON outputs from:
1. Threat Intelligence & IOC Scanner (``threat_intel/threat_check.py``)
2. Secret Leak Detector (``secret_scan.py``)
3. Trivy Vulnerability Scanner (``trivy fs --format json``)

Produces:
- Human-readable Markdown report (``reports/security_report.md``)
- Structured JSON report (``reports/security_report.json``)
- Optional GitHub Actions Step Summary (when ``GITHUB_STEP_SUMMARY`` is set)

Overall Statuses & Exit Codes:
    0 - SAFE                    (all required scans completed with no violations)
    1 - THREATS DETECTED        (confirmed findings violated security policy)
    2 - SCAN INCOMPLETE / ERROR (one or more required scans failed/incomplete)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

PROJECT_NAME = "Threat Intelligence-Driven Security Gate for CI/CD Pipelines"
DEFAULT_REPOSITORY = "rohanreddy817-rrr/threat-intel-ci-cd"

STATUS_SAFE = "SAFE"
STATUS_THREATS_DETECTED = "THREATS DETECTED"
STATUS_INCOMPLETE = "SCAN INCOMPLETE / ERROR"

EXIT_SAFE = 0
EXIT_THREATS_DETECTED = 1
EXIT_INCOMPLETE = 2

DEFAULT_BLOCKING_SEVERITIES = ("HIGH", "CRITICAL")
DEFAULT_TRIVY_VULN_EXIT_CODE = 42


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_env_secret(text: str) -> str:
    """Ensure the OTX API key value can never appear in a generated report."""
    api_key = os.getenv("OTX_API_KEY")
    if api_key and api_key.strip() and api_key.strip() in text:
        return text.replace(api_key.strip(), "[REDACTED]")
    return text


def _load_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.exists():
        return None, f"Report file not found: {path}"
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except OSError as exc:
        return None, f"Failed to read report file {path}: {exc}"
    except ValueError as exc:
        return None, f"Invalid JSON in report file {path}: {exc}"
    if not isinstance(data, dict):
        return None, f"Unexpected JSON root type in {path} (expected object)"
    return data, None


def evaluate_threat_intel(
    path: Path, exit_code: int | None = None
) -> dict[str, Any]:
    """Normalize and validate threat intelligence scan results."""
    data, error = _load_json(path)
    if error or data is None:
        return {
            "name": "Threat Intelligence & IOC Scan",
            "status": STATUS_INCOMPLETE,
            "files_scanned": 0,
            "indicators_checked": 0,
            "indicators_queued": 0,
            "ioc_entries_loaded": 0,
            "otx_configured": False,
            "findings": [],
            "errors": [error or "Missing threat intelligence scan output"],
            "exit_code": exit_code,
        }

    findings = list(data.get("findings") or [])
    errors = [
        err.get("message", str(err)) if isinstance(err, dict) else str(err)
        for err in (data.get("errors") or [])
    ]
    raw_status = data.get("status")

    if findings:
        status = STATUS_THREATS_DETECTED
    elif raw_status == STATUS_SAFE and not errors and not data.get("incomplete") and exit_code in (None, 0):
        status = STATUS_SAFE
    else:
        status = STATUS_INCOMPLETE
        if not errors and exit_code not in (None, 0):
            errors.append(f"Scanner exited with unexpected status code {exit_code}")

    return {
        "name": "Threat Intelligence & IOC Scan",
        "status": status,
        "files_scanned": int(data.get("files_scanned", 0)),
        "indicators_checked": int(data.get("indicators_checked", 0)),
        "indicators_queued": int(data.get("indicators_queued", 0)),
        "ioc_entries_loaded": int(data.get("ioc_entries_loaded", 0)),
        "otx_configured": bool(data.get("otx_configured", False)),
        "findings": findings,
        "errors": errors,
        "exit_code": exit_code,
    }


def evaluate_secret_scan(
    path: Path, exit_code: int | None = None
) -> dict[str, Any]:
    """Normalize and validate secret leak detection scan results."""
    data, error = _load_json(path)
    if error or data is None:
        return {
            "name": "Secret Leak Detection",
            "status": STATUS_INCOMPLETE,
            "files_scanned": 0,
            "findings": [],
            "errors": [error or "Missing secret scan output"],
            "exit_code": exit_code,
        }

    findings = list(data.get("findings") or [])
    errors = [
        err.get("message", str(err)) if isinstance(err, dict) else str(err)
        for err in (data.get("errors") or [])
    ]
    raw_status = data.get("status")

    if findings:
        status = STATUS_THREATS_DETECTED
    elif raw_status == STATUS_SAFE and not errors and not data.get("incomplete") and exit_code in (None, 0):
        status = STATUS_SAFE
    else:
        status = STATUS_INCOMPLETE
        if not errors and exit_code not in (None, 0):
            errors.append(f"Scanner exited with unexpected status code {exit_code}")

    return {
        "name": "Secret Leak Detection",
        "status": status,
        "files_scanned": int(data.get("files_scanned", 0)),
        "findings": findings,
        "errors": errors,
        "exit_code": exit_code,
    }


def evaluate_trivy_scan(
    path: Path,
    exit_code: int | None = None,
    *,
    vuln_exit_code: int = DEFAULT_TRIVY_VULN_EXIT_CODE,
    blocking_severities: tuple[str, ...] = DEFAULT_BLOCKING_SEVERITIES,
) -> dict[str, Any]:
    """Normalize and validate Trivy filesystem scan results.

    Distinguishes Trivy vulnerability findings (exit code ``0`` or
    ``vuln_exit_code``) from scanner execution errors (any other exit code,
    missing output, or invalid JSON).
    """
    blocking_set = {s.upper() for s in blocking_severities}
    errors: list[str] = []

    if exit_code is not None and exit_code not in (0, vuln_exit_code):
        errors.append(
            f"Trivy failed to execute cleanly (exit code {exit_code}; "
            f"expected 0 for clean or {vuln_exit_code} for policy findings)"
        )

    data, load_error = _load_json(path)
    if load_error or data is None:
        errors.append(load_error or "Missing Trivy JSON report")
        return {
            "name": "Trivy Vulnerability Scan",
            "status": STATUS_INCOMPLETE,
            "blocking_severities": sorted(blocking_set),
            "targets_scanned": 0,
            "packages_scanned": 0,
            "total_vulnerabilities": 0,
            "blocking_findings_count": 0,
            "findings": [],
            "errors": errors,
            "exit_code": exit_code,
        }

    results = data.get("Results")
    if results is None:
        results = []
    if not isinstance(results, list):
        errors.append("Unexpected Trivy JSON schema: 'Results' is not a list")
        return {
            "name": "Trivy Vulnerability Scan",
            "status": STATUS_INCOMPLETE,
            "blocking_severities": sorted(blocking_set),
            "targets_scanned": 0,
            "packages_scanned": 0,
            "total_vulnerabilities": 0,
            "blocking_findings_count": 0,
            "findings": [],
            "errors": errors,
            "exit_code": exit_code,
        }

    findings: list[dict[str, Any]] = []
    total_vulns = 0
    packages_scanned = 0

    for target_entry in results:
        if not isinstance(target_entry, dict):
            continue
        target = str(target_entry.get("Target", "unknown"))
        pkgs = target_entry.get("Packages")
        if isinstance(pkgs, list):
            packages_scanned += len(pkgs)

        for vuln in target_entry.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            total_vulns += 1
            severity = str(vuln.get("Severity", "UNKNOWN")).upper()
            if severity not in blocking_set:
                continue
            findings.append(
                {
                    "category": "DEPENDENCY_VULNERABILITY",
                    "severity": severity,
                    "id": str(vuln.get("VulnerabilityID", "UNKNOWN")),
                    "package": str(vuln.get("PkgName", "unknown")),
                    "installed_version": str(vuln.get("InstalledVersion", "")),
                    "fixed_version": str(vuln.get("FixedVersion", "")),
                    "file": target,
                    "line": None,
                    "title": str(vuln.get("Title", "")),
                    "message": (
                        f"{vuln.get('VulnerabilityID', 'UNKNOWN')} in "
                        f"{vuln.get('PkgName', 'unknown')} "
                        f"({vuln.get('InstalledVersion', 'unknown')}) [{severity}]"
                    ),
                }
            )

        for misconfig in target_entry.get("Misconfigurations") or []:
            if not isinstance(misconfig, dict):
                continue
            if str(misconfig.get("Status", "")).upper() != "FAIL":
                continue
            total_vulns += 1
            severity = str(misconfig.get("Severity", "UNKNOWN")).upper()
            if severity not in blocking_set:
                continue
            findings.append(
                {
                    "category": "MISCONFIGURATION",
                    "severity": severity,
                    "id": str(misconfig.get("ID", "UNKNOWN")),
                    "file": target,
                    "line": None,
                    "title": str(misconfig.get("Title", "")),
                    "message": f"{misconfig.get('ID', 'UNKNOWN')} in {target} [{severity}]",
                }
            )

    if findings:
        status = STATUS_THREATS_DETECTED
    elif errors:
        status = STATUS_INCOMPLETE
    elif exit_code == vuln_exit_code:
        # Trivy signaled policy findings, even if custom filter produced none
        status = STATUS_THREATS_DETECTED
        errors.append(
            f"Trivy exited with policy-violation code {vuln_exit_code}, "
            "but no matching entries were extracted from the JSON report."
        )
    elif len(results) == 0:
        # Never report SAFE if Trivy did not scan any relevant targets.
        status = STATUS_INCOMPLETE
        errors.append(
            "Trivy reported zero scanned targets; verify dependency files use "
            "exact version pins (e.g., ==) and intended scan paths are included."
        )
    elif packages_scanned == 0:
        # Never report SAFE for our dependency scan if zero packages were discovered.
        status = STATUS_INCOMPLETE
        errors.append(
            "Trivy reported zero discovered packages; ensure dependency manifests "
            "use exact version pins (e.g., ==) and --list-all-pkgs is enabled."
        )
    else:
        status = STATUS_SAFE

    return {
        "name": "Trivy Vulnerability Scan",
        "status": status,
        "blocking_severities": sorted(blocking_set),
        "targets_scanned": len(results),
        "packages_scanned": packages_scanned,
        "total_vulnerabilities": total_vulns,
        "blocking_findings_count": len(findings),
        "findings": findings,
        "errors": errors,
        "exit_code": exit_code,
    }


def _collect_workflow_metadata() -> dict[str, str]:
    return {
        "repository": os.getenv("GITHUB_REPOSITORY", DEFAULT_REPOSITORY),
        "workflow": os.getenv("GITHUB_WORKFLOW", "local"),
        "run_id": os.getenv("GITHUB_RUN_ID", "local"),
        "run_number": os.getenv("GITHUB_RUN_NUMBER", "N/A"),
        "event_name": os.getenv("GITHUB_EVENT_NAME", "local"),
        "ref": os.getenv("GITHUB_REF_NAME", "local"),
        "commit_sha": os.getenv("GITHUB_SHA", "local"),
    }


def compute_overall_decision(
    scanners: list[dict[str, Any]],
) -> tuple[str, int, str]:
    """Apply the single final security-gate decision policy."""
    has_threats = any(s["status"] == STATUS_THREATS_DETECTED for s in scanners)
    has_incomplete = any(
        s["status"] != STATUS_SAFE and s["status"] != STATUS_THREATS_DETECTED
        for s in scanners
    ) or any(bool(s.get("errors")) for s in scanners)

    if has_threats:
        decision = "BLOCKED — Confirmed security policy violations detected."
        if has_incomplete:
            decision += " One or more scanners also reported errors or incomplete checks."
        return STATUS_THREATS_DETECTED, EXIT_THREATS_DETECTED, decision

    if has_incomplete:
        return (
            STATUS_INCOMPLETE,
            EXIT_INCOMPLETE,
            "BLOCKED — One or more required security scans failed or could not complete.",
        )

    return (
        STATUS_SAFE,
        EXIT_SAFE,
        "ALLOWED — All required scans completed cleanly with no policy-violating findings.",
    )


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render the consolidated report dictionary as clean Markdown."""
    meta = report["metadata"]
    summary = report["summary"]
    lines: list[str] = [
        f"# Security Gate Report: {report['overall_status']}",
        "",
        f"- **Project:** {report['project_name']}",
        f"- **Repository:** {meta['repository']}",
        f"- **Timestamp (UTC):** {report['timestamp']}",
        f"- **Workflow / Event:** {meta['workflow']} (`{meta['event_name']}`)",
        f"- **Run ID / Number:** {meta['run_id']} (#{meta['run_number']})",
        f"- **Ref / Commit:** `{meta['ref']}` / `{meta['commit_sha'][:12]}`",
        f"- **Overall Security Status:** **{report['overall_status']}**",
        f"- **Final Gate Decision:** {report['gate_decision']}",
        "",
        "## Scanner Summary",
        "",
        "| Scanner | Status | Findings | Errors | Details |",
        "| --- | --- | ---: | ---: | --- |",
    ]

    for key in ("threat_intel", "secret_scan", "trivy"):
        scanner = report["scanners"][key]
        if key == "threat_intel":
            details = (
                f"Files: {scanner['files_scanned']}, "
                f"IOCs: {scanner['ioc_entries_loaded']}, "
                f"OTX Checked: {scanner['indicators_checked']}/{scanner['indicators_queued']}"
            )
        elif key == "secret_scan":
            details = f"Files scanned: {scanner['files_scanned']}"
        else:
            details = (
                f"Targets: {scanner['targets_scanned']}, "
                f"Packages: {scanner.get('packages_scanned', 0)}, "
                f"Policy: {','.join(scanner['blocking_severities'])}"
            )
        lines.append(
            f"| {scanner['name']} | **{scanner['status']}** | "
            f"{len(scanner['findings'])} | {len(scanner['errors'])} | {details} |"
        )

    lines.extend(
        [
            "",
            "## Aggregate Metrics",
            "",
            f"- **Total Policy-Violating Findings:** {summary['total_findings']}",
            f"- **Total Scanner Errors / Incomplete Checks:** {summary['total_errors']}",
            f"- **Indicators Checked (OTX):** {summary['indicators_checked']}",
            "",
        ]
    )

    lines.append("## Detailed Findings")
    lines.append("")
    all_findings: list[tuple[str, dict[str, Any]]] = []
    for key in ("threat_intel", "secret_scan", "trivy"):
        scanner = report["scanners"][key]
        for finding in scanner["findings"]:
            all_findings.append((scanner["name"], finding))

    if not all_findings:
        lines.append("No policy-violating findings were recorded.")
    else:
        lines.append("| Scanner | Severity | Category | Location | Details |")
        lines.append("| --- | --- | --- | --- | --- |")
        for scanner_name, item in all_findings:
            file_path = item.get("file") or "N/A"
            location = f"`{file_path}:{item['line']}`" if item.get("line") else f"`{file_path}`"
            message = str(item.get("message", "")).replace("|", "\\|")
            lines.append(
                f"| {scanner_name} | {item.get('severity', 'UNKNOWN')} | "
                f"{item.get('category', 'UNKNOWN')} | {location} | {message} |"
            )

    lines.extend(["", "## Errors & Incomplete Checks", ""])
    all_errors: list[tuple[str, str]] = []
    for key in ("threat_intel", "secret_scan", "trivy"):
        scanner = report["scanners"][key]
        for err in scanner["errors"]:
            all_errors.append((scanner["name"], err))

    if not all_errors:
        lines.append("All required scanners completed without errors.")
    else:
        for scanner_name, err in all_errors:
            lines.append(f"- **{scanner_name}:** {err}")

    lines.append("")
    return "\n".join(lines)


def generate_security_report(
    *,
    threat_intel_path: Path,
    secret_scan_path: Path,
    trivy_path: Path,
    output_json: Path | None = None,
    output_md: Path | None = None,
    threat_exit_code: int | None = None,
    secret_exit_code: int | None = None,
    trivy_exit_code: int | None = None,
    trivy_vuln_exit_code: int = DEFAULT_TRIVY_VULN_EXIT_CODE,
    blocking_severities: tuple[str, ...] = DEFAULT_BLOCKING_SEVERITIES,
) -> tuple[dict[str, Any], str, int]:
    """Build consolidated JSON and Markdown reports and compute the gate exit code."""
    threat_res = evaluate_threat_intel(threat_intel_path, exit_code=threat_exit_code)
    secret_res = evaluate_secret_scan(secret_scan_path, exit_code=secret_exit_code)
    trivy_res = evaluate_trivy_scan(
        trivy_path,
        exit_code=trivy_exit_code,
        vuln_exit_code=trivy_vuln_exit_code,
        blocking_severities=blocking_severities,
    )

    all_scanners = [threat_res, secret_res, trivy_res]
    overall_status, exit_code, gate_decision = compute_overall_decision(all_scanners)

    report: dict[str, Any] = {
        "project_name": PROJECT_NAME,
        "timestamp": _utc_now_iso(),
        "metadata": _collect_workflow_metadata(),
        "overall_status": overall_status,
        "exit_code": exit_code,
        "gate_decision": gate_decision,
        "summary": {
            "total_findings": sum(len(s["findings"]) for s in all_scanners),
            "total_errors": sum(len(s["errors"]) for s in all_scanners),
            "indicators_checked": threat_res["indicators_checked"],
            "threat_files_scanned": threat_res["files_scanned"],
            "secret_files_scanned": secret_res["files_scanned"],
            "trivy_targets_scanned": trivy_res["targets_scanned"],
        },
        "scanners": {
            "threat_intel": threat_res,
            "secret_scan": secret_res,
            "trivy": trivy_res,
        },
    }

    markdown = _redact_env_secret(render_markdown_report(report))
    serialized_json = _redact_env_secret(json.dumps(report, indent=2) + "\n")

    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(serialized_json, encoding="utf-8")

    if output_md is not None:
        output_md.parent.mkdir(parents=True, exist_ok=True)
        output_md.write_text(markdown, encoding="utf-8")

    return report, markdown, exit_code


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate consolidated dynamic security report and evaluate CI/CD gate."
    )
    parser.add_argument(
        "--threat-json",
        default="reports/threat_intel_results.json",
        help="Path to threat intelligence JSON output.",
    )
    parser.add_argument(
        "--secret-json",
        default="reports/secret_scan_results.json",
        help="Path to secret scan JSON output.",
    )
    parser.add_argument(
        "--trivy-json",
        default="reports/trivy_results.json",
        help="Path to Trivy JSON output.",
    )
    parser.add_argument(
        "--output-json",
        default="reports/security_report.json",
        help="Destination path for consolidated JSON report.",
    )
    parser.add_argument(
        "--output-md",
        default="reports/security_report.md",
        help="Destination path for consolidated Markdown report.",
    )
    parser.add_argument("--threat-exit-code", type=int, default=None)
    parser.add_argument("--secret-exit-code", type=int, default=None)
    parser.add_argument("--trivy-exit-code", type=int, default=None)
    parser.add_argument(
        "--trivy-vuln-exit-code",
        type=int,
        default=DEFAULT_TRIVY_VULN_EXIT_CODE,
    )
    parser.add_argument(
        "--blocking-severities",
        default="HIGH,CRITICAL",
        help="Comma-separated Trivy severities that block the build (default: HIGH,CRITICAL).",
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help="Always exit 0 after writing reports (useful when a separate gate step enforces the code).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    severities = tuple(
        s.strip().upper() for s in args.blocking_severities.split(",") if s.strip()
    )
    report, markdown, exit_code = generate_security_report(
        threat_intel_path=Path(args.threat_json),
        secret_scan_path=Path(args.secret_json),
        trivy_path=Path(args.trivy_json),
        output_json=Path(args.output_json),
        output_md=Path(args.output_md),
        threat_exit_code=args.threat_exit_code,
        secret_exit_code=args.secret_exit_code,
        trivy_exit_code=args.trivy_exit_code,
        trivy_vuln_exit_code=args.trivy_vuln_exit_code,
        blocking_severities=severities,
    )

    print(markdown)

    summary_file = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_file:
        try:
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write(markdown + "\n")
        except OSError as exc:
            print(f"[WARN] Could not append to GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr)

    if args.no_fail:
        return 0
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
