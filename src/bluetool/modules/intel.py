"""Threat intelligence lookups against AbuseIPDB, VirusTotal, and MISP."""

from __future__ import annotations

import re
from typing import Any

import requests

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import Finding, FindingType, Severity

# ---------------------------------------------------------------------------
# IOC type auto-detection
# ---------------------------------------------------------------------------

_IP_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")

_REQUEST_TIMEOUT = 30  # seconds


def detect_ioc_type(ioc: str) -> str:
    """Return 'ip', 'hash', or 'domain' based on the value of *ioc*.

    Raises ``ValueError`` if the IOC cannot be classified.
    """
    if _IP_RE.match(ioc):
        return "ip"
    if _HASH_RE.match(ioc):
        return "hash"
    # Domain heuristic: contains at least one dot, no slashes
    if "." in ioc and "/" not in ioc:
        return "domain"
    raise ValueError(f"Cannot auto-detect IOC type for: {ioc!r}")


# ---------------------------------------------------------------------------
# Individual service queries
# ---------------------------------------------------------------------------


def _query_abuseipdb(
    ioc: str,
    ioc_type: str,
    api_key: str,
) -> tuple[list[Finding], list[str]]:
    """Query AbuseIPDB.  Only applicable to IPs."""
    findings: list[Finding] = []
    errors: list[str] = []

    if ioc_type != "ip":
        return findings, errors

    if not api_key:
        errors.append("No API key configured for AbuseIPDB")
        return findings, errors

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ioc, "maxAgeInDays": "90"},
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json().get("data", {})

        score: int = data.get("abuseConfidenceScore", 0)
        total_reports: int = data.get("totalReports", 0)
        country: str = data.get("countryCode", "??")
        usage: str = data.get("usageType", "Unknown")
        is_tor: bool = data.get("isTor", False)

        if score >= 75:
            severity = Severity.CRITICAL
        elif score >= 50:
            severity = Severity.HIGH
        elif score >= 25:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        findings.append(
            Finding(
                tool="abuseipdb",
                finding_type=FindingType.REPUTATION,
                severity=severity,
                title=f"AbuseIPDB: {ioc} confidence {score}%",
                description=(
                    f"IP {ioc} has abuse confidence score {score}% "
                    f"with {total_reports} report(s). "
                    f"Country: {country}, Usage: {usage}, Tor: {is_tor}"
                ),
                metadata={
                    "abuseConfidenceScore": score,
                    "totalReports": total_reports,
                    "countryCode": country,
                    "usageType": usage,
                    "isTor": is_tor,
                },
            )
        )
    except requests.RequestException as exc:
        errors.append(f"AbuseIPDB request failed: {exc}")

    return findings, errors


def _query_virustotal(
    ioc: str,
    ioc_type: str,
    api_key: str,
) -> tuple[list[Finding], list[str]]:
    """Query VirusTotal for hashes, IPs, or domains."""
    findings: list[Finding] = []
    errors: list[str] = []

    if not api_key:
        errors.append("No API key configured for VirusTotal")
        return findings, errors

    type_map = {
        "hash": "files",
        "ip": "ip_addresses",
        "domain": "domains",
    }
    vt_type = type_map.get(ioc_type)
    if vt_type is None:
        errors.append(f"VirusTotal: unsupported IOC type {ioc_type!r}")
        return findings, errors

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/{vt_type}/{ioc}",
            headers={"x-apikey": api_key},
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        attrs: dict[str, Any] = resp.json().get("data", {}).get("attributes", {})
        stats: dict[str, int] = attrs.get("last_analysis_stats", {})

        malicious: int = stats.get("malicious", 0)
        suspicious: int = stats.get("suspicious", 0)

        if malicious >= 5:
            severity = Severity.CRITICAL
        elif malicious >= 2:
            severity = Severity.HIGH
        elif malicious >= 1:
            severity = Severity.MEDIUM
        else:
            severity = Severity.INFO

        findings.append(
            Finding(
                tool="virustotal",
                finding_type=FindingType.IOC_MATCH,
                severity=severity,
                title=f"VirusTotal: {ioc} ({malicious} malicious, {suspicious} suspicious)",
                description=(
                    f"VirusTotal analysis for {ioc}: "
                    f"{malicious} engine(s) flagged malicious, "
                    f"{suspicious} engine(s) flagged suspicious."
                ),
                metadata={
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "last_analysis_stats": stats,
                },
            )
        )
    except requests.RequestException as exc:
        errors.append(f"VirusTotal request failed: {exc}")

    return findings, errors


def _query_misp(
    ioc: str,
    ioc_type: str,
    misp_url: str,
    api_key: str,
) -> tuple[list[Finding], list[str]]:
    """Query a MISP instance for matching attributes."""
    findings: list[Finding] = []
    errors: list[str] = []

    if not api_key:
        errors.append("No API key configured for MISP")
        return findings, errors

    if not misp_url:
        errors.append("No MISP URL configured")
        return findings, errors

    try:
        resp = requests.post(
            f"{misp_url.rstrip('/')}/attributes/restSearch",
            headers={
                "Authorization": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            json={"value": ioc},
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        body: dict[str, Any] = resp.json()
        attributes: list[dict[str, Any]] = (
            body.get("response", {}).get("Attribute", [])
        )

        for attr in attributes:
            findings.append(
                Finding(
                    tool="misp",
                    finding_type=FindingType.IOC_MATCH,
                    severity=Severity.HIGH,
                    title=f"MISP match: {attr.get('value', ioc)}",
                    description=(
                        f"MISP attribute match — category: {attr.get('category', 'N/A')}, "
                        f"type: {attr.get('type', 'N/A')}, "
                        f"event_id: {attr.get('event_id', 'N/A')}"
                    ),
                    metadata=attr,
                )
            )
    except requests.RequestException as exc:
        errors.append(f"MISP request failed: {exc}")

    return findings, errors


# ---------------------------------------------------------------------------
# Public entry-point
# ---------------------------------------------------------------------------


def run_intel_check(
    ioc: str,
    ioc_type: str,
    config: BlueToolConfig,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Run threat-intelligence lookups for *ioc* across configured services.

    Parameters
    ----------
    ioc:
        The indicator of compromise value (IP, hash, or domain).
    ioc_type:
        One of ``"ip"``, ``"hash"``, ``"domain"``, or ``"auto"``
        (auto-detect).
    config:
        A :class:`BlueToolConfig` instance carrying API keys.

    Returns
    -------
    tuple
        ``(findings, errors, versions)`` where *findings* is a list of
        :class:`Finding` objects, *errors* is a list of human-readable
        error strings, and *versions* is a metadata dict of service
        names to version/status strings.
    """
    all_findings: list[Finding] = []
    all_errors: list[str] = []
    versions: dict[str, str] = {}

    # --- resolve IOC type ---------------------------------------------------
    if ioc_type == "auto":
        try:
            ioc_type = detect_ioc_type(ioc)
        except ValueError as exc:
            all_errors.append(str(exc))
            return all_findings, all_errors, versions

    # --- AbuseIPDB ----------------------------------------------------------
    findings, errors = _query_abuseipdb(
        ioc, ioc_type, config.api_keys.abuseipdb
    )
    all_findings.extend(findings)
    all_errors.extend(errors)
    if config.api_keys.abuseipdb:
        versions["abuseipdb"] = "v2"

    # --- VirusTotal ---------------------------------------------------------
    findings, errors = _query_virustotal(
        ioc, ioc_type, config.api_keys.virustotal
    )
    all_findings.extend(findings)
    all_errors.extend(errors)
    if config.api_keys.virustotal:
        versions["virustotal"] = "v3"

    # --- MISP ---------------------------------------------------------------
    findings, errors = _query_misp(
        ioc, ioc_type, config.api_keys.misp_url, config.api_keys.misp_key
    )
    all_findings.extend(findings)
    all_errors.extend(errors)
    if config.api_keys.misp_key and config.api_keys.misp_url:
        versions["misp"] = config.api_keys.misp_url

    return all_findings, all_errors, versions
