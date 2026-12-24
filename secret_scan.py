"""Secret leak detection scanner for CI/CD security gating.

Scans repository source and configuration files for hardcoded credentials,
API keys, tokens, and private-key material without ever printing or storing
the detected secret values.

Exit codes:
    0 - SAFE (scan completed with no secrets and no errors)
    1 - THREATS DETECTED (one or more potential secrets detected)
    2 - SCAN INCOMPLETE / ERROR (scanner encountered unreadable files/errors)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

STATUS_SAFE = "SAFE"
STATUS_THREATS_DETECTED = "THREATS DETECTED"
STATUS_INCOMPLETE = "SCAN INCOMPLETE / ERROR"

EXIT_SAFE = 0
EXIT_THREATS_DETECTED = 1
EXIT_INCOMPLETE = 2

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        "node_modules",
        "reports",
        "dist",
        "build",
    }
)

EXCLUDED_FILES = frozenset(
    {
        "secret_scan.py",  # Avoid flagging scanner's own detection regex patterns
        "scan_log.txt",
        "security_report.txt",
        "security_report.md",
        "security_report.json",
        "package-lock.json",
        "poetry.lock",
        "pnpm-lock.yaml",
    }
)

BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".svg",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyc",
        ".pyo",
        ".woff",
        ".woff2",
        ".ttf",
        ".mp3",
        ".mp4",
        ".mov",
    }
)

PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:"
    r"<[^>]+>|"
    r"\$\{[^}]+\}|"
    r"\$[A-Z_][A-Z0-9_]*|"
    r"your[_-][a-z0-9_-]*|"
    r"replace[_-]?me|"
    r"change[_-]?me|"
    r"placeholder|"
    r"example[_-]?(?:key|token|secret|password)?|"
    r"dummy[_-]?(?:key|token|secret|password)?|"
    r"test[_-]?(?:key|token|secret|password)?|"
    r"sample[_-]?(?:key|token|secret|password)?|"
    r"x{4,}|\*{4,}|redacted|none|null|true|false"
    r")$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SecretPattern:
    name: str
    category: str
    severity: str
    regex: re.Pattern[str]
    filter_placeholders: bool = False


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        name="AWS Access Key ID",
        category="AWS_ACCESS_KEY",
        severity="CRITICAL",
        regex=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        category="AWS_SECRET_KEY",
        severity="CRITICAL",
        regex=re.compile(
            r"""(?i)\baws[_-]?secret(?:[_-]?access)?[_-]?key\s*[:=]\s*["']([A-Za-z0-9/+=]{32,48})["']"""
        ),
        filter_placeholders=True,
    ),
    SecretPattern(
        name="GitHub Personal Access Token",
        category="GITHUB_TOKEN",
        severity="CRITICAL",
        regex=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    SecretPattern(
        name="Stripe/Live API Key",
        category="LIVE_API_KEY",
        severity="CRITICAL",
        regex=re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{12,}\b"),
    ),
    SecretPattern(
        name="Slack Token",
        category="SLACK_TOKEN",
        severity="HIGH",
        regex=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    SecretPattern(
        name="Google API Key",
        category="GOOGLE_API_KEY",
        severity="HIGH",
        regex=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    SecretPattern(
        name="Private Key Material",
        category="PRIVATE_KEY",
        severity="CRITICAL",
        regex=re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    SecretPattern(
        name="JSON Web Token",
        category="JWT_TOKEN",
        severity="HIGH",
        regex=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    SecretPattern(
        name="Database Connection String With Credentials",
        category="DATABASE_URI",
        severity="HIGH",
        regex=re.compile(
            r"\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis)://[^:\s'\"/]+:[^@\s'\"]+@[^\s'\"]+",
            re.IGNORECASE,
        ),
    ),
    SecretPattern(
        name="Hardcoded 64-char Hex API Key",
        category="HEX_API_KEY",
        severity="CRITICAL",
        regex=re.compile(
            r"""(?i)\b(?:otx[_-]?)?(?:api[_-]?key|token|secret)\s*[:=]\s*["']([a-f0-9]{64})["']"""
        ),
    ),
    SecretPattern(
        name="Hardcoded Password Assignment",
        category="HARDCODED_PASSWORD",
        severity="HIGH",
        regex=re.compile(
            r"""(?i)\b(?:password|passwd|pwd)\s*[:=]\s*["']([^"'\r\n]{6,})["']"""
        ),
        filter_placeholders=True,
    ),
    SecretPattern(
        name="Hardcoded API Key Assignment",
        category="HARDCODED_API_KEY",
        severity="HIGH",
        regex=re.compile(
            r"""(?i)\b(?:[a-z0-9]+_)*api[_-]?key\s*[:=]\s*["']([^"'\r\n]{8,})["']"""
        ),
        filter_placeholders=True,
    ),
    SecretPattern(
        name="Hardcoded Secret Assignment",
        category="HARDCODED_SECRET",
        severity="HIGH",
        regex=re.compile(
            r"""(?i)\b(?:client[_-]?)?secret(?:[_-]?key)?\s*[:=]\s*["']([^"'\r\n]{8,})["']"""
        ),
        filter_placeholders=True,
    ),
    SecretPattern(
        name="Hardcoded Token Assignment",
        category="HARDCODED_TOKEN",
        severity="HIGH",
        regex=re.compile(
            r"""(?i)\b(?:auth[_-]?|access[_-]?|bearer[_-]?)?token\s*[:=]\s*["']([^"'\r\n]{10,})["']"""
        ),
        filter_placeholders=True,
    ),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_placeholder(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return True
    if PLACEHOLDER_VALUE_RE.fullmatch(cleaned):
        return True
    if cleaned.startswith("<") and cleaned.endswith(">"):
        return True
    return False


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _should_skip_file(file_path: Path, root_dir: Path, excluded_files: frozenset[str]) -> bool:
    rel_parts = file_path.relative_to(root_dir).parts
    if any(part in EXCLUDED_DIRS for part in rel_parts[:-1]):
        return True
    if len(rel_parts) == 1 and file_path.name in excluded_files:
        return True
    if file_path.name in (
        "scan_log.txt",
        "security_report.txt",
        "security_report.md",
        "security_report.json",
        "package-lock.json",
        "poetry.lock",
        "pnpm-lock.yaml",
    ):
        return True
    if file_path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    return False


def scan_text_for_secrets(text: str, rel_path: str) -> list[dict[str, Any]]:
    """Inspect text content and return redacted, deduplicated secret findings."""
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue

        for rule in SECRET_PATTERNS:
            match = rule.regex.search(line)
            if not match:
                continue

            if rule.filter_placeholders and match.lastindex:
                captured = match.group(1)
                if _is_placeholder(captured):
                    continue

            key = (rel_path, line_no, rule.category)
            if key in seen:
                continue
            seen.add(key)

            # Never include the matched secret value in findings or logs.
            findings.append(
                {
                    "category": rule.category,
                    "rule": rule.name,
                    "severity": rule.severity,
                    "file": rel_path,
                    "line": line_no,
                    "value": "[REDACTED]",
                    "message": f"Potential {rule.name} detected in {rel_path}:{line_no}",
                }
            )

    return findings


def run_secret_scan(
    root_dir: Path | None = None,
    output_path: Path | None = None,
    *,
    excluded_files: frozenset[str] = EXCLUDED_FILES,
) -> tuple[dict[str, Any], int]:
    """Scan ``root_dir`` for exposed secrets and optionally write JSON output."""
    base_dir = Path(root_dir or ".").resolve()
    files_scanned = 0
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(base_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if _should_skip_file(file_path, base_dir, excluded_files):
                continue

            rel_path = file_path.relative_to(base_dir).as_posix()

            try:
                if file_path.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw_bytes = file_path.read_bytes()
            except OSError as exc:
                errors.append(
                    {
                        "file": rel_path,
                        "message": f"Unable to read file: {exc}",
                    }
                )
                continue

            if _is_binary_bytes(raw_bytes[:4096]):
                continue

            files_scanned += 1
            text = raw_bytes.decode("utf-8", errors="replace")
            findings.extend(scan_text_for_secrets(text, rel_path))

    # Also avoid reporting duplicate entries across the same file/line/category.
    deduped: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()
    for item in findings:
        key = (item["file"], item["line"], item["category"])
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(item)

    if deduped:
        status = STATUS_THREATS_DETECTED
        exit_code = EXIT_THREATS_DETECTED
    elif errors:
        status = STATUS_INCOMPLETE
        exit_code = EXIT_INCOMPLETE
    else:
        status = STATUS_SAFE
        exit_code = EXIT_SAFE

    severity_counts: dict[str, int] = {}
    for item in deduped:
        sev = item["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    report: dict[str, Any] = {
        "scanner": "secret_scan",
        "timestamp": _utc_now_iso(),
        "status": status,
        "incomplete": bool(errors),
        "files_scanned": files_scanned,
        "finding_count": len(deduped),
        "severity_counts": severity_counts,
        "findings": deduped,
        "errors": errors,
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report, exit_code


def _print_summary(report: dict[str, Any]) -> None:
    print("=== Secret Leak Detection Scan ===")
    print(f"Files scanned:    {report['files_scanned']}")
    print(f"Findings:         {report['finding_count']}")

    if report["findings"]:
        print("\n--- Findings (secret values redacted) ---")
        for item in report["findings"]:
            print(
                f"[{item['severity']}] {item['category']} | {item['file']}:{item['line']} | "
                f"{item['rule']} (value: [REDACTED])"
            )

    if report["errors"]:
        print("\n--- Errors ---")
        for err in report["errors"]:
            print(f"[ERROR] {err['file']}: {err['message']}")

    print(f"\nSecret Scan Status: {report['status']}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scan repository files for hardcoded secrets.")
    parser.add_argument(
        "--root",
        default=".",
        help="Root directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--output",
        default="reports/secret_scan_results.json",
        help="Path for structured JSON output (default: reports/secret_scan_results.json).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report, exit_code = run_secret_scan(
        root_dir=Path(args.root),
        output_path=Path(args.output),
    )
    _print_summary(report)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
