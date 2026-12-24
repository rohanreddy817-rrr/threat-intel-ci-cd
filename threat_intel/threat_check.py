"""Threat Intelligence and Local IOC Scanner using AlienVault OTX.

Checks validated indicators (IPv4, domain, MD5/SHA-1/SHA-256 hashes) from both
the maintained ``malicious_iocs.txt`` file and source/config files against
AlienVault OTX and local IOC rules.

Exit codes:
    0 - SAFE (scan completed with no confirmed threats and no errors)
    1 - THREATS DETECTED (confirmed malicious IOC or OTX threat hit)
    2 - SCAN INCOMPLETE / ERROR (missing API key or lookup/file error)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import urlparse

import requests

# Read AlienVault OTX API key exclusively from the environment.
# Never hardcode, print, log, or write this credential to any report.
API_KEY = os.getenv("OTX_API_KEY")

OTX_BASE_URL = "https://otx.alienvault.com/api/v1/indicators"
DEFAULT_TIMEOUT_SECONDS = 10
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB safety limit per file

STATUS_SAFE = "SAFE"
STATUS_THREATS_DETECTED = "THREATS DETECTED"
STATUS_INCOMPLETE = "SCAN INCOMPLETE / ERROR"

EXIT_SAFE = 0
EXIT_THREATS_DETECTED = 1
EXIT_INCOMPLETE = 2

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
        "tests",
    }
)

EXCLUDED_FILES = frozenset(
    {
        "malicious_iocs.txt",
        "scan_log.txt",
        "security_report.txt",
        "security_report.md",
        "security_report.json",
        "package-lock.json",
        "poetry.lock",
        "pnpm-lock.yaml",
    }
)

SCANNABLE_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".txt",
        ".sh",
        ".ps1",
        ".sql",
        ".xml",
        ".properties",
        ".html",
    }
)

# Restrict extracted source-code domain candidates to common public TLDs so
# code expressions such as "os.path.join" or "data.get" are not sent to OTX.
EXTRACTED_DOMAIN_TLDS = frozenset(
    {
        "com",
        "net",
        "org",
        "io",
        "info",
        "biz",
        "xyz",
        "ru",
        "cn",
        "tk",
        "top",
        "pw",
        "cc",
        "co",
        "me",
        "gov",
        "edu",
        "dev",
        "app",
        "cloud",
        "online",
        "site",
        "tech",
        "shop",
        "club",
        "live",
        "pro",
        "uk",
        "de",
        "fr",
        "in",
        "us",
        "ca",
        "au",
        "jp",
        "br",
        "nl",
        "su",
        "onion",
    }
)

# Known benign infrastructure/documentation domains skipped during source-code
# candidate extraction to avoid unnecessary external API lookups.
BENIGN_EXTRACTED_DOMAINS = frozenset(
    {
        "otx.alienvault.com",
        "github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "aquasecurity.github.io",
        "pypi.org",
        "python.org",
        "docs.python.org",
        "example.com",
        "example.org",
        "example.net",
    }
)

IPV4_CANDIDATE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_CANDIDATE_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
DOMAIN_CANDIDATE_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)
HASH_CANDIDATE_RE = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
HEX_RE = re.compile(r"^[a-f0-9]+$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_secret(text: str, secret: str | None) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def is_valid_ipv4(value: str) -> bool:
    """Return True if ``value`` is a syntactically valid IPv4 address."""
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except (ValueError, AttributeError):
        return False


def is_global_ipv4(value: str) -> bool:
    """Return True for valid globally routable IPv4 addresses."""
    try:
        ip = ipaddress.IPv4Address(value.strip())
        return bool(ip.is_global)
    except (ValueError, AttributeError):
        return False


def is_valid_hash(value: str) -> bool:
    """Return True if ``value`` is a valid MD5 (32), SHA-1 (40), or SHA-256 (64) hex hash."""
    if not isinstance(value, str):
        return False
    normalized = value.strip().lower()
    return len(normalized) in (32, 40, 64) and bool(HEX_RE.fullmatch(normalized))


def hash_algorithm(value: str) -> str | None:
    """Return the hash algorithm name for a valid hex digest."""
    length = len(value.strip())
    return {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(length)


def is_valid_domain(value: str, *, restrict_tlds: bool = False) -> bool:
    """Return True if ``value`` is a valid fully-qualified domain name."""
    if not isinstance(value, str):
        return False
    candidate = value.strip().lower().rstrip(".")
    if not candidate or len(candidate) > 253 or "." not in candidate:
        return False
    if is_valid_ipv4(candidate):
        return False

    labels = candidate.split(".")
    if len(labels) < 2:
        return False

    for label in labels:
        if not label or len(label) > 63 or not DOMAIN_LABEL_RE.fullmatch(label):
            return False

    tld = labels[-1]
    if not tld.isalpha() or len(tld) < 2:
        return False
    if restrict_tlds and tld not in EXTRACTED_DOMAIN_TLDS:
        return False
    return True


def classify_indicator(value: str) -> tuple[str | None, str]:
    """Classify and normalize an indicator into (type, normalized_value).

    Supported types: ``IPv4``, ``domain``, ``hash``.
    Returns ``(None, stripped_value)`` for invalid indicators.
    """
    if not isinstance(value, str):
        return None, ""
    stripped = value.strip()
    if not stripped:
        return None, ""

    if is_valid_ipv4(stripped):
        return "IPv4", str(ipaddress.IPv4Address(stripped))

    if is_valid_hash(stripped):
        return "hash", stripped.lower()

    if is_valid_domain(stripped):
        return "domain", stripped.lower().rstrip(".")

    return None, stripped


def build_otx_endpoint(indicator_type: str, indicator: str) -> str:
    """Return the AlienVault OTX v1 general endpoint URL for an indicator."""
    if indicator_type == "IPv4":
        return f"{OTX_BASE_URL}/IPv4/{indicator}/general"
    if indicator_type == "domain":
        return f"{OTX_BASE_URL}/domain/{indicator}/general"
    if indicator_type == "hash":
        return f"{OTX_BASE_URL}/file/{indicator}/general"
    raise ValueError(f"Unsupported indicator type: {indicator_type}")


def check_indicator_otx(
    indicator: str,
    indicator_type: str | None = None,
    api_key: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    """Query AlienVault OTX for a single validated indicator.

    Returns a structured dict whose ``status`` is one of:
    - ``malicious``: OTX returned pulse_count > 0
    - ``clean``: OTX returned no threat pulses (or HTTP 404 not indexed)
    - ``skipped``: Non-routable IPv4 or invalid indicator format
    - ``error``: Missing API key, timeout, connection error, rate limit, or HTTP/JSON error
    """
    if indicator_type is None:
        indicator_type, normalized = classify_indicator(indicator)
    else:
        _, normalized = indicator_type, indicator.strip().lower() if indicator_type != "IPv4" else indicator.strip()

    if indicator_type is None:
        return {
            "indicator": indicator,
            "type": "invalid",
            "status": "skipped",
            "pulse_count": 0,
            "pulses": [],
            "details": "Invalid indicator format",
            "error": None,
        }

    if indicator_type == "IPv4" and not is_global_ipv4(normalized):
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "skipped",
            "pulse_count": 0,
            "pulses": [],
            "details": "Non-global/private/reserved IPv4 skipped for external OTX lookup",
            "error": None,
        }

    if not api_key or not api_key.strip():
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": "OTX_API_KEY environment variable is not set",
            "error": "missing_api_key",
        }

    url = build_otx_endpoint(indicator_type, normalized)
    headers = {"X-OTX-API-KEY": api_key.strip()}
    client = session or requests

    try:
        response = client.get(url, headers=headers, timeout=timeout)
    except requests.exceptions.Timeout:
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": f"OTX request timed out after {timeout}s",
            "error": "timeout",
        }
    except requests.exceptions.ConnectionError:
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": "Failed to connect to AlienVault OTX API",
            "error": "connection_error",
        }
    except requests.exceptions.RequestException as exc:
        safe_msg = _redact_secret(str(exc), api_key)
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": f"OTX request failed: {safe_msg}",
            "error": "request_error",
        }

    status_code = response.status_code

    if status_code in (401, 403):
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": f"OTX authentication/authorization failed (HTTP {status_code})",
            "error": "auth_error",
        }

    if status_code == 429:
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": "OTX API rate limit exceeded (HTTP 429)",
            "error": "rate_limited",
        }

    if status_code == 404:
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "clean",
            "pulse_count": 0,
            "pulses": [],
            "details": "No OTX record found (HTTP 404)",
            "error": None,
        }

    if status_code != 200:
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": f"Unexpected OTX HTTP status: {status_code}",
            "error": f"http_{status_code}",
        }

    try:
        data = response.json()
    except ValueError:
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": "OTX returned invalid JSON response",
            "error": "invalid_json",
        }

    if not isinstance(data, dict):
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": "OTX returned unexpected JSON payload structure",
            "error": "unexpected_response",
        }

    pulse_info = data.get("pulse_info", {})
    if not isinstance(pulse_info, dict):
        pulse_info = {}

    raw_count = pulse_info.get("count", 0)
    try:
        pulse_count = int(raw_count)
    except (TypeError, ValueError):
        return {
            "indicator": normalized,
            "type": indicator_type,
            "status": "error",
            "pulse_count": 0,
            "pulses": [],
            "details": "OTX pulse count field was not a valid integer",
            "error": "unexpected_response",
        }

    raw_pulses = pulse_info.get("pulses", [])
    pulse_names: list[str] = []
    if isinstance(raw_pulses, list):
        for pulse in raw_pulses[:5]:
            if isinstance(pulse, dict) and pulse.get("name"):
                pulse_names.append(str(pulse["name"]))

    country = data.get("country_name")
    reputation = data.get("reputation")
    extra: dict[str, Any] = {}
    if country:
        extra["country"] = str(country)
    if reputation is not None:
        extra["reputation"] = reputation

    if pulse_count > 0:
        result: dict[str, Any] = {
            "indicator": normalized,
            "type": indicator_type,
            "status": "malicious",
            "pulse_count": pulse_count,
            "pulses": pulse_names,
            "details": f"Reported in {pulse_count} AlienVault OTX pulse(s)",
            "error": None,
        }
        result.update(extra)
        return result

    result = {
        "indicator": normalized,
        "type": indicator_type,
        "status": "clean",
        "pulse_count": 0,
        "pulses": [],
        "details": "No AlienVault OTX threat pulses found",
        "error": None,
    }
    result.update(extra)
    return result


def load_iocs(ioc_file: Path) -> tuple[list[dict[str, str]], list[str], list[dict[str, str]]]:
    """Load, deduplicate, and validate IOCs from ``ioc_file``.

    Returns ``(valid_iocs, invalid_entries, errors)``.
    """
    valid_iocs: list[dict[str, str]] = []
    invalid_entries: list[str] = []
    errors: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    try:
        raw_lines = ioc_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        errors.append(
            {
                "stage": "load_iocs",
                "file": str(ioc_file),
                "message": f"Unable to read IOC file: {exc}",
            }
        )
        return valid_iocs, invalid_entries, errors

    for line in raw_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indicator_type, normalized = classify_indicator(stripped)
        if indicator_type is None:
            invalid_entries.append(stripped)
            continue
        key = (indicator_type, normalized)
        if key not in seen:
            seen.add(key)
            entry = {"indicator": normalized, "type": indicator_type}
            if indicator_type == "hash":
                algo = hash_algorithm(normalized)
                if algo:
                    entry["algorithm"] = algo
            valid_iocs.append(entry)

    return valid_iocs, invalid_entries, errors


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _should_skip_file(path: Path, root: Path, excluded_files: frozenset[str]) -> bool:
    rel_parts = path.relative_to(root).parts
    if any(part in EXCLUDED_DIRS for part in rel_parts[:-1]):
        return True
    if path.name in excluded_files:
        return True
    if path.suffix.lower() not in SCANNABLE_EXTENSIONS:
        return True
    return False


def _match_ioc_in_line(line: str, indicator: str, indicator_type: str) -> bool:
    """Match an IOC using boundary checks to minimize substring false positives."""
    flags = 0 if indicator_type == "IPv4" else re.IGNORECASE
    if indicator_type == "IPv4":
        pattern = rf"(?<![\d.]){re.escape(indicator)}(?![\d.])"
    elif indicator_type == "hash":
        pattern = rf"(?<![a-fA-F0-9]){re.escape(indicator)}(?![a-fA-F0-9])"
    else:
        # Domain boundary: avoid matching prefixed or suffixed hostnames (e.g. .invalid)
        pattern = rf"(?<![a-zA-Z0-9-]){re.escape(indicator)}(?![a-zA-Z0-9.-])"
    return bool(re.search(pattern, line, flags))


def _extract_candidates_from_line(line: str) -> list[tuple[str, str]]:
    """Extract validated, non-trivial IOC candidates from a single line of text."""
    candidates: list[tuple[str, str]] = []

    for ip_match in IPV4_CANDIDATE_RE.findall(line):
        if is_valid_ipv4(ip_match) and is_global_ipv4(ip_match):
            candidates.append(("IPv4", str(ipaddress.IPv4Address(ip_match))))

    for url_match in URL_CANDIDATE_RE.findall(line):
        parsed = urlparse(url_match.rstrip(".,;:)'\""))
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            continue
        if is_valid_ipv4(host):
            if is_global_ipv4(host):
                candidates.append(("IPv4", str(ipaddress.IPv4Address(host))))
        elif is_valid_domain(host, restrict_tlds=True) and host not in BENIGN_EXTRACTED_DOMAINS:
            candidates.append(("domain", host))

    for domain_match in DOMAIN_CANDIDATE_RE.findall(line):
        domain = domain_match.lower().rstrip(".")
        if (
            is_valid_domain(domain, restrict_tlds=True)
            and domain not in BENIGN_EXTRACTED_DOMAINS
            and not any(domain.endswith(f".{benign}") for benign in BENIGN_EXTRACTED_DOMAINS)
        ):
            candidates.append(("domain", domain))

    for hash_match in HASH_CANDIDATE_RE.findall(line):
        normalized = hash_match.lower()
        # Require at least one digit and one hex letter (a-f) to avoid matching
        # pure decimal IDs or English words made only of a-f letters.
        if (
            is_valid_hash(normalized)
            and len(set(normalized)) > 2
            and any(ch.isdigit() for ch in normalized)
            and any(ch in "abcdef" for ch in normalized)
        ):
            candidates.append(("hash", normalized))

    return candidates


def scan_directory_for_iocs(
    root_dir: Path,
    known_iocs: list[dict[str, str]],
    *,
    excluded_files: frozenset[str] = EXCLUDED_FILES,
) -> tuple[int, list[dict[str, Any]], dict[tuple[str, str], list[dict[str, Any]]], list[dict[str, str]]]:
    """Scan relevant files for known local IOCs and extract external candidates.

    Returns ``(files_scanned, local_findings, extracted_candidates, errors)``.
    ``extracted_candidates`` maps ``(type, indicator)`` -> list of ``{file, line}``.
    """
    files_scanned = 0
    local_findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, int, str]] = set()
    extracted_candidates: dict[tuple[str, str], list[dict[str, Any]]] = {}
    errors: list[dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if _should_skip_file(file_path, root_dir, excluded_files):
                continue

            rel_path = file_path.relative_to(root_dir).as_posix()

            try:
                if file_path.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw_bytes = file_path.read_bytes()
            except OSError as exc:
                errors.append(
                    {
                        "stage": "local_scan",
                        "file": rel_path,
                        "message": f"Unable to read file: {exc}",
                    }
                )
                continue

            if _is_binary_bytes(raw_bytes[:4096]):
                continue

            files_scanned += 1
            text = raw_bytes.decode("utf-8", errors="replace")

            for line_no, line in enumerate(text.splitlines(), start=1):
                for ioc in known_iocs:
                    indicator = ioc["indicator"]
                    indicator_type = ioc["type"]
                    if _match_ioc_in_line(line, indicator, indicator_type):
                        key = (rel_path, line_no, indicator)
                        if key not in seen_findings:
                            seen_findings.add(key)
                            local_findings.append(
                                {
                                    "category": "LOCAL_IOC_MATCH",
                                    "severity": "HIGH",
                                    "indicator": indicator,
                                    "indicator_type": indicator_type,
                                    "file": rel_path,
                                    "line": line_no,
                                    "source": "malicious_iocs.txt",
                                    "message": f"Known malicious {indicator_type} indicator matched in {rel_path}:{line_no}",
                                }
                            )

                for cand_type, cand_value in _extract_candidates_from_line(line):
                    ref = {"file": rel_path, "line": line_no}
                    refs = extracted_candidates.setdefault((cand_type, cand_value), [])
                    if ref not in refs:
                        refs.append(ref)

    return files_scanned, local_findings, extracted_candidates, errors


def run_threat_scan(
    root_dir: Path | None = None,
    ioc_file: Path | None = None,
    output_path: Path | None = None,
    api_key: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    skip_otx: bool = False,
) -> tuple[dict[str, Any], int]:
    """Execute the complete threat intelligence and local IOC scan."""
    base_dir = Path(root_dir or ".").resolve()
    ioc_path = Path(ioc_file) if ioc_file else base_dir / "malicious_iocs.txt"
    effective_api_key = os.getenv("OTX_API_KEY") if api_key is None else api_key

    known_iocs, invalid_iocs, errors = load_iocs(ioc_path)
    files_scanned, findings, extracted_map, scan_errors = scan_directory_for_iocs(
        base_dir, known_iocs
    )
    errors.extend(scan_errors)

    # Deduplicate all indicators to query via AlienVault OTX.
    query_queue: dict[tuple[str, str], dict[str, Any]] = {}
    for ioc in known_iocs:
        key = (ioc["type"], ioc["indicator"])
        query_queue[key] = {"source": "malicious_iocs.txt", "locations": []}

    extracted_summary: list[dict[str, Any]] = []
    for key, locations in sorted(extracted_map.items()):
        extracted_summary.append(
            {
                "type": key[0],
                "indicator": key[1],
                "locations": locations,
            }
        )
        if key not in query_queue:
            query_queue[key] = {"source": "source_code", "locations": locations}
        else:
            query_queue[key]["locations"] = locations

    otx_results: list[dict[str, Any]] = []
    otx_cache: dict[tuple[str, str], dict[str, Any]] = {}
    otx_errors_count = 0

    if not skip_otx:
        if not effective_api_key or not effective_api_key.strip():
            errors.append(
                {
                    "stage": "otx_lookup",
                    "file": None,
                    "message": "OTX_API_KEY environment variable is not set; external threat intelligence checks could not be completed.",
                }
            )
            otx_errors_count += 1
        else:
            for (indicator_type, indicator), meta in sorted(query_queue.items()):
                cache_key = (indicator_type, indicator)
                if cache_key in otx_cache:
                    result = otx_cache[cache_key]
                else:
                    result = check_indicator_otx(
                        indicator=indicator,
                        indicator_type=indicator_type,
                        api_key=effective_api_key,
                        timeout=timeout,
                    )
                    otx_cache[cache_key] = result

                enriched = dict(result)
                enriched["source"] = meta["source"]
                enriched["locations"] = meta["locations"]
                otx_results.append(enriched)

                if result["status"] == "malicious":
                    loc_file = meta["locations"][0]["file"] if meta["locations"] else (
                        ioc_path.name if meta["source"] == "malicious_iocs.txt" else None
                    )
                    loc_line = meta["locations"][0]["line"] if meta["locations"] else None
                    findings.append(
                        {
                            "category": "OTX_THREAT_INTEL",
                            "severity": "HIGH",
                            "indicator": indicator,
                            "indicator_type": indicator_type,
                            "file": loc_file,
                            "line": loc_line,
                            "source": "AlienVault OTX",
                            "pulse_count": result["pulse_count"],
                            "pulses": result.get("pulses", []),
                            "message": (
                                f"AlienVault OTX flagged {indicator_type} {indicator} "
                                f"({result['pulse_count']} pulse(s))"
                            ),
                        }
                    )
                elif result["status"] == "error":
                    otx_errors_count += 1
                    errors.append(
                        {
                            "stage": "otx_lookup",
                            "file": None,
                            "indicator": indicator,
                            "indicator_type": indicator_type,
                            "reason": result.get("error"),
                            "message": result["details"],
                        }
                    )
    else:
        errors.append(
            {
                "stage": "otx_lookup",
                "file": None,
                "message": "External OTX lookups were skipped via --skip-otx flag.",
            }
        )
        otx_errors_count += 1

    has_threats = len(findings) > 0
    has_errors = len(errors) > 0 or otx_errors_count > 0

    if has_threats:
        status = STATUS_THREATS_DETECTED
        exit_code = EXIT_THREATS_DETECTED
    elif has_errors:
        status = STATUS_INCOMPLETE
        exit_code = EXIT_INCOMPLETE
    else:
        status = STATUS_SAFE
        exit_code = EXIT_SAFE

    indicators_checked = sum(1 for r in otx_results if r["status"] in ("clean", "malicious"))

    report: dict[str, Any] = {
        "scanner": "threat_intel",
        "timestamp": _utc_now_iso(),
        "status": status,
        "incomplete": has_errors,
        "files_scanned": files_scanned,
        "ioc_entries_loaded": len(known_iocs),
        "invalid_ioc_entries": invalid_iocs,
        "indicators_queued": len(query_queue),
        "indicators_checked": indicators_checked,
        "otx_configured": bool(effective_api_key and effective_api_key.strip()),
        "otx_results": otx_results,
        "extracted_candidates": extracted_summary,
        "findings": findings,
        "errors": errors,
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(report, indent=2)
        serialized = _redact_secret(serialized, effective_api_key)
        out.write_text(serialized + "\n", encoding="utf-8")

    return report, exit_code


def _print_summary(report: dict[str, Any]) -> None:
    print("=== Threat Intelligence & IOC Scan ===")
    print(f"Files scanned:      {report['files_scanned']}")
    print(f"IOC entries loaded: {report['ioc_entries_loaded']}")
    print(f"Indicators checked: {report['indicators_checked']} / {report['indicators_queued']}")
    print(f"OTX key configured: {'Yes' if report['otx_configured'] else 'No'}")

    if report["invalid_ioc_entries"]:
        print(f"[!] Invalid IOC entries skipped: {len(report['invalid_ioc_entries'])}")
        for bad in report["invalid_ioc_entries"]:
            print(f"    - {bad}")

    for result in report["otx_results"]:
        tag = result["status"].upper()
        print(
            f"[{tag}] {result['type']} {result['indicator']} "
            f"(source: {result['source']}) - {result['details']}"
        )

    if report["findings"]:
        print("\n--- Findings ---")
        for finding in report["findings"]:
            loc = finding["file"] or "N/A"
            if finding.get("line"):
                loc = f"{loc}:{finding['line']}"
            print(
                f"[{finding['severity']}] {finding['category']} | {loc} | "
                f"{finding['message']}"
            )

    if report["errors"]:
        print("\n--- Errors / Incomplete Checks ---")
        for err in report["errors"]:
            print(f"[ERROR] {err['stage']}: {err['message']}")

    print(f"\nThreat Intelligence Status: {report['status']}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Threat intelligence (AlienVault OTX) and local IOC scanner."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Root directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--ioc-file",
        default="malicious_iocs.txt",
        help="Path to the maintained IOC list file (default: malicious_iocs.txt).",
    )
    parser.add_argument(
        "--output",
        default="reports/threat_intel_results.json",
        help="Path for structured JSON output (default: reports/threat_intel_results.json).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"HTTP timeout in seconds for OTX requests (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--skip-otx",
        action="store_true",
        help="Skip external OTX API calls (marks the scan incomplete).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report, exit_code = run_threat_scan(
        root_dir=Path(args.root),
        ioc_file=Path(args.ioc_file),
        output_path=Path(args.output),
        timeout=args.timeout,
        skip_otx=args.skip_otx,
    )
    _print_summary(report)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
