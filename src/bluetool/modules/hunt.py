"""Threat-hunting module — wraps Hayabusa and Chainsaw for log analysis."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import tempfile
from pathlib import Path

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import Finding, FindingType, Severity
from bluetool.core.runner import check_tool, get_tool_version, run_tool

# ---------------------------------------------------------------------------
# Severity mapping helpers
# ---------------------------------------------------------------------------

_HAYABUSA_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "med": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}

_CHAINSAW_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}


def _map_hayabusa_severity(level: str) -> Severity:
    """Map a Hayabusa level string to a normalised Severity."""
    return _HAYABUSA_SEVERITY_MAP.get(level.strip().lower(), Severity.INFO)


def _map_chainsaw_severity(level: str) -> Severity:
    """Map a Chainsaw severity string to a normalised Severity."""
    return _CHAINSAW_SEVERITY_MAP.get(level.strip().lower(), Severity.INFO)


# ---------------------------------------------------------------------------
# MITRE ATT&CK extraction
# ---------------------------------------------------------------------------

_MITRE_TAG_RE = re.compile(r"(T\d{4}(?:\.\d{3})?)", re.IGNORECASE)


def _extract_mitre_tags(text: str) -> list[str]:
    """Pull MITRE ATT&CK technique IDs (e.g. T1059, T1059.001) from text."""
    if not text:
        return []
    # Normalise to uppercase (T1059.001, not t1059.001)
    return sorted(set(m.upper() for m in _MITRE_TAG_RE.findall(text)))


# ---------------------------------------------------------------------------
# Hayabusa
# ---------------------------------------------------------------------------

def _run_hayabusa(
    path: str,
    config: BlueToolConfig,
    timeout: int,
) -> tuple[list[Finding], list[str], str | None]:
    """Run Hayabusa and return (findings, errors, version)."""
    tool_name = config.tool_paths.get("hayabusa", "hayabusa")
    findings: list[Finding] = []
    errors: list[str] = []

    if not check_tool(tool_name):
        errors.append(f"hayabusa is not installed or not on PATH")
        return findings, errors, None

    version = get_tool_version(tool_name)

    # Create a temporary CSV file for Hayabusa output
    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".csv", prefix="hayabusa_")
    os.close(tmp_fd)

    try:
        result = run_tool(
            tool_name,
            [
                "csv-timeline",
                "--directory", path,
                "--output", tmp_path,
                "--min-level", "low",
                "--profile", "verbose",
            ],
            timeout=timeout,
        )

        if not result.success:
            errors.append(f"hayabusa failed: {result.stderr}")
            return findings, errors, version

        # Parse the CSV output file
        csv_path = Path(tmp_path)
        if csv_path.exists() and csv_path.stat().st_size > 0:
            csv_text = csv_path.read_text(encoding="utf-8", errors="replace")
            findings = _parse_hayabusa_csv(csv_text)

    finally:
        # Clean up the temp file
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    return findings, errors, version


def _parse_hayabusa_csv(csv_text: str) -> list[Finding]:
    """Parse Hayabusa verbose-profile CSV into Finding objects."""
    findings: list[Finding] = []

    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        timestamp = row.get("Timestamp", "")
        computer = row.get("Computer", "")
        channel = row.get("Channel", "")
        event_id = row.get("EventID", "")
        level = row.get("Level", "info")
        mitre_tactics = row.get("MitreTactics", "")
        mitre_tags = row.get("MitreTags", "")
        rule_title = row.get("RuleTitle", "")
        details = row.get("Details", "")

        # Combine MITRE fields for tag extraction
        mitre_combined = f"{mitre_tactics} {mitre_tags}"
        mitre_ids = _extract_mitre_tags(mitre_combined)

        severity = _map_hayabusa_severity(level)

        description_parts = []
        if details:
            description_parts.append(details)
        if channel:
            description_parts.append(f"Channel: {channel}")
        if event_id:
            description_parts.append(f"EventID: {event_id}")
        description = " | ".join(description_parts) if description_parts else rule_title

        finding = Finding(
            tool="hayabusa",
            finding_type=FindingType.LOG_ALERT,
            severity=severity,
            title=rule_title or f"Event {event_id}",
            description=description,
            source_file=computer,
            metadata={
                "timestamp": timestamp,
                "computer": computer,
                "channel": channel,
                "event_id": event_id,
                "mitre_tactics": mitre_tactics,
                "mitre_tags": mitre_tags,
                "details": details,
            },
            mitre_attack=mitre_ids,
        )
        findings.append(finding)

    return findings


# ---------------------------------------------------------------------------
# Chainsaw
# ---------------------------------------------------------------------------

def _run_chainsaw(
    path: str,
    config: BlueToolConfig,
    rules_dir: str | None,
    timeout: int,
) -> tuple[list[Finding], list[str], str | None]:
    """Run Chainsaw and return (findings, errors, version)."""
    tool_name = config.tool_paths.get("chainsaw", "chainsaw")
    findings: list[Finding] = []
    errors: list[str] = []

    if not check_tool(tool_name):
        errors.append(f"chainsaw is not installed or not on PATH")
        return findings, errors, None

    version = get_tool_version(tool_name)

    # Resolve rules directory
    sigma_dir = _resolve_sigma_rules_dir(rules_dir, config)
    if sigma_dir is None:
        errors.append(
            "chainsaw: no sigma rules directory found. "
            "Provide rules_dir or configure sigma_rules_paths."
        )
        return findings, errors, version

    result = run_tool(
        tool_name,
        [
            "hunt", path,
            "--rules", sigma_dir,
            "--json",
        ],
        timeout=timeout,
    )

    if not result.success:
        errors.append(f"chainsaw failed: {result.stderr}")
        return findings, errors, version

    # Parse JSON output from stdout
    if result.stdout.strip():
        findings = _parse_chainsaw_json(result.stdout)

    return findings, errors, version


def _resolve_sigma_rules_dir(
    explicit: str | None,
    config: BlueToolConfig,
) -> str | None:
    """Return the first existing sigma-rules directory, or None."""
    if explicit and Path(explicit).is_dir():
        return explicit
    for candidate in config.sigma_rules_paths:
        if Path(candidate).is_dir():
            return candidate
    return None


def _parse_chainsaw_json(raw_json: str) -> list[Finding]:
    """Parse Chainsaw JSON output into Finding objects."""
    findings: list[Finding] = []

    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return findings

    # Chainsaw outputs a list of detection groups or a flat list of detections
    detections: list[dict] = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                # A detection group may nest detections under "detections"
                if "detections" in item:
                    for det in item["detections"]:
                        det["_group"] = {
                            k: v for k, v in item.items() if k != "detections"
                        }
                        detections.append(det)
                else:
                    detections.append(item)
    elif isinstance(data, dict):
        if "detections" in data:
            detections = data["detections"]
        else:
            detections = [data]

    for det in detections:
        title = (
            det.get("name")
            or det.get("title")
            or det.get("_group", {}).get("name")
            or "Chainsaw Detection"
        )

        level = (
            det.get("level")
            or det.get("severity")
            or det.get("_group", {}).get("level")
            or "info"
        )
        severity = _map_chainsaw_severity(level)

        # Extract MITRE tags from the 'tags' list or 'mitre' field
        mitre_source = ""
        tags = det.get("tags") or det.get("_group", {}).get("tags")
        if isinstance(tags, list):
            mitre_source = " ".join(str(t) for t in tags)
        elif isinstance(tags, str):
            mitre_source = tags

        mitre_field = det.get("mitre") or det.get("_group", {}).get("mitre")
        if isinstance(mitre_field, str):
            mitre_source += " " + mitre_field
        elif isinstance(mitre_field, list):
            mitre_source += " " + " ".join(str(m) for m in mitre_field)

        mitre_ids = _extract_mitre_tags(mitre_source)

        description = det.get("description") or det.get("authors", "") or title
        if isinstance(description, list):
            description = ", ".join(str(d) for d in description)

        computer = det.get("system", {}).get("computer", "") if isinstance(det.get("system"), dict) else ""
        timestamp = det.get("timestamp", "")

        finding = Finding(
            tool="chainsaw",
            finding_type=FindingType.LOG_ALERT,
            severity=severity,
            title=title,
            description=str(description),
            source_file=computer,
            metadata={
                "timestamp": timestamp,
                "raw_detection": det,
            },
            mitre_attack=mitre_ids,
        )
        findings.append(finding)

    return findings


# ---------------------------------------------------------------------------
# Public entry-point
# ---------------------------------------------------------------------------

def run_hunt(
    path: str,
    config: BlueToolConfig,
    rules_dir: str | None = None,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Run Hayabusa and Chainsaw against an evtx directory.

    Parameters
    ----------
    path:
        Path to the directory containing .evtx log files.
    config:
        BlueTool configuration object.
    rules_dir:
        Optional explicit path to sigma rules directory (used by Chainsaw).
        If *None*, the first existing path from ``config.sigma_rules_paths``
        is used.

    Returns
    -------
    tuple of (findings, errors, versions)
        *findings* - list of normalised :class:`Finding` objects.
        *errors*   - list of human-readable error strings.
        *versions* - dict mapping tool name to version string.
    """
    all_findings: list[Finding] = []
    all_errors: list[str] = []
    versions: dict[str, str] = {}
    timeout = config.max_timeout

    # --- Hayabusa ---
    h_findings, h_errors, h_version = _run_hayabusa(path, config, timeout)
    all_findings.extend(h_findings)
    all_errors.extend(h_errors)
    if h_version:
        versions["hayabusa"] = h_version

    # --- Chainsaw ---
    c_findings, c_errors, c_version = _run_chainsaw(path, config, rules_dir, timeout)
    all_findings.extend(c_findings)
    all_errors.extend(c_errors)
    if c_version:
        versions["chainsaw"] = c_version

    return all_findings, all_errors, versions
