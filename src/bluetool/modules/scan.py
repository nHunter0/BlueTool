"""Scan module — wraps YARA, ClamAV, and FLOSS for malware/suspicious file detection."""

from __future__ import annotations

import re
from pathlib import Path

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import Finding, FindingType, Severity
from bluetool.core.runner import check_tool, get_tool_version, run_tool


# ---------------------------------------------------------------------------
# YARA
# ---------------------------------------------------------------------------

def _resolve_yara_rules_dir(
    rules_dir: str | None,
    config: BlueToolConfig,
) -> str | None:
    """Return the first existing YARA rules directory, or *rules_dir* if given."""
    if rules_dir is not None:
        p = Path(rules_dir)
        if p.is_dir():
            return str(p)
        return None

    for candidate in config.yara_rules_paths:
        if Path(candidate).is_dir():
            return candidate
    return None


def _parse_yara_output(stdout: str) -> list[Finding]:
    """Parse YARA output lines of the form ``RuleName TargetFile``."""
    findings: list[Finding] = []
    for line in stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # YARA outputs: RuleName TargetFile
        parts = line.split(maxsplit=1)
        if len(parts) < 2:
            continue
        rule_name, target_file = parts
        findings.append(
            Finding(
                tool="yara",
                finding_type=FindingType.MALWARE,
                severity=Severity.HIGH,
                title=f"YARA match: {rule_name}",
                description=f"YARA rule '{rule_name}' matched on {target_file}",
                source_file=target_file,
                raw_output=line,
                metadata={"rule": rule_name},
            )
        )
    return findings


def _run_yara(
    target: str,
    config: BlueToolConfig,
    rules_dir: str | None,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Execute YARA against *target* and return (findings, errors, versions)."""
    findings: list[Finding] = []
    errors: list[str] = []
    versions: dict[str, str] = {}

    tool_name = config.tool_paths.get("yara", "yara")

    if not check_tool(tool_name):
        errors.append(f"{tool_name} is not installed or not on PATH")
        return findings, errors, versions

    # Version -----------------------------------------------------------------
    ver = get_tool_version(tool_name, "--version")
    if ver:
        versions["yara"] = ver

    # Resolve rules directory -------------------------------------------------
    resolved_rules = _resolve_yara_rules_dir(rules_dir, config)
    if resolved_rules is None:
        errors.append("No YARA rules directory found")
        return findings, errors, versions

    # Run ---------------------------------------------------------------------
    result = run_tool(
        tool_name,
        ["-r", resolved_rules, target],
        timeout=config.max_timeout,
    )

    if not result.success and result.stderr:
        errors.append(f"yara error: {result.stderr.strip()}")

    findings.extend(_parse_yara_output(result.stdout))
    return findings, errors, versions


# ---------------------------------------------------------------------------
# ClamAV
# ---------------------------------------------------------------------------

def _parse_clamav_output(stdout: str) -> list[Finding]:
    """Parse clamscan output lines like ``/path/to/file: MalwareName FOUND``."""
    findings: list[Finding] = []
    for line in stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # Lines ending with " FOUND" indicate infections
        match = re.match(r"^(.+?):\s+(.+?)\s+FOUND$", line)
        if match:
            file_path = match.group(1)
            malware_name = match.group(2)
            findings.append(
                Finding(
                    tool="clamav",
                    finding_type=FindingType.MALWARE,
                    severity=Severity.CRITICAL,
                    title=f"ClamAV detection: {malware_name}",
                    description=f"ClamAV detected '{malware_name}' in {file_path}",
                    source_file=file_path,
                    raw_output=line,
                    metadata={"malware_name": malware_name},
                )
            )
    return findings


def _run_clamav(
    target: str,
    config: BlueToolConfig,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Execute ClamAV against *target* and return (findings, errors, versions)."""
    findings: list[Finding] = []
    errors: list[str] = []
    versions: dict[str, str] = {}

    tool_name = config.tool_paths.get("clamscan", "clamscan")

    if not check_tool(tool_name):
        errors.append(f"{tool_name} is not installed or not on PATH")
        return findings, errors, versions

    # Version -----------------------------------------------------------------
    ver = get_tool_version(tool_name, "--version")
    if ver:
        versions["clamav"] = ver

    # Run ---------------------------------------------------------------------
    result = run_tool(
        tool_name,
        ["--no-summary", "--infected", target],
        timeout=config.max_timeout,
    )

    # clamscan returns 1 when it finds infections — that is not really a
    # failure, so we only record stderr as an error when the return code
    # indicates an actual problem (not 0 or 1).
    if result.returncode not in (0, 1) and result.stderr:
        errors.append(f"clamscan error: {result.stderr.strip()}")

    findings.extend(_parse_clamav_output(result.stdout))
    return findings, errors, versions


# ---------------------------------------------------------------------------
# FLOSS
# ---------------------------------------------------------------------------

_FLOSS_SECTION_HEADERS = re.compile(
    r"^(FLOSS decoded \d+ strings|FLOSS extracted \d+ stackstrings)$",
    re.IGNORECASE,
)


def _parse_floss_output(stdout: str, target: str) -> list[Finding]:
    """Parse FLOSS decoded/stacked strings output.

    FLOSS outputs sections headed by lines such as::

        FLOSS decoded 5 strings
        FLOSS extracted 3 stackstrings

    Each line beneath those headers (until the next blank line or header) is
    one interesting string.
    """
    findings: list[Finding] = []
    in_section = False

    for line in stdout.splitlines():
        stripped = line.strip()

        # Detect section headers
        if _FLOSS_SECTION_HEADERS.match(stripped):
            in_section = True
            continue

        # Blank line ends a section
        if not stripped:
            in_section = False
            continue

        if in_section:
            findings.append(
                Finding(
                    tool="floss",
                    finding_type=FindingType.SUSPICIOUS_FILE,
                    severity=Severity.MEDIUM,
                    title=f"FLOSS string: {stripped[:80]}",
                    description=f"Suspicious string extracted from {target}: {stripped}",
                    source_file=target,
                    raw_output=stripped,
                    metadata={"string": stripped},
                )
            )
    return findings


def _run_floss(
    target: str,
    config: BlueToolConfig,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Execute FLOSS against *target* and return (findings, errors, versions)."""
    findings: list[Finding] = []
    errors: list[str] = []
    versions: dict[str, str] = {}

    tool_name = config.tool_paths.get("floss", "floss")

    if not check_tool(tool_name):
        errors.append(f"{tool_name} is not installed or not on PATH")
        return findings, errors, versions

    # Version -----------------------------------------------------------------
    ver = get_tool_version(tool_name, "--version")
    if ver:
        versions["floss"] = ver

    # Run — FLOSS operates on a single file, so directories are not
    # applicable.  We still allow calling with a directory; FLOSS will
    # simply produce an error which we capture.
    result = run_tool(
        tool_name,
        ["--no-static-strings", target],
        timeout=config.max_timeout,
    )

    if not result.success and result.stderr:
        errors.append(f"floss error: {result.stderr.strip()}")

    findings.extend(_parse_floss_output(result.stdout, target))
    return findings, errors, versions


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_scan(
    target: str,
    config: BlueToolConfig,
    rules_dir: str | None = None,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Run YARA, ClamAV, and FLOSS against *target*.

    Parameters
    ----------
    target:
        Path to a file or directory to scan.
    config:
        :class:`BlueToolConfig` instance controlling tool paths and timeouts.
    rules_dir:
        Optional explicit YARA rules directory.  When ``None`` the first
        existing path in ``config.yara_rules_paths`` is used.

    Returns
    -------
    tuple[list[Finding], list[str], dict[str, str]]
        A 3-tuple of ``(findings, errors, tool_versions)``.
    """
    all_findings: list[Finding] = []
    all_errors: list[str] = []
    all_versions: dict[str, str] = {}

    for runner in (_run_yara, _run_clamav, _run_floss):
        if runner is _run_yara:
            findings, errors, versions = runner(target, config, rules_dir)
        else:
            findings, errors, versions = runner(target, config)

        all_findings.extend(findings)
        all_errors.extend(errors)
        all_versions.update(versions)

    return all_findings, all_errors, all_versions
