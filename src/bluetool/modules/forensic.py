"""Forensic analysis module — wraps Volatility3 and OSQuery."""

from __future__ import annotations

import json
from typing import Any

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import Finding, FindingType, Severity
from bluetool.core.runner import check_tool, get_tool_version, run_tool

# ---------------------------------------------------------------------------
# Suspicious indicators
# ---------------------------------------------------------------------------

SUSPICIOUS_PROCESS_NAMES: list[str] = [
    "mimikatz",
    "procdump",
    "pwdump",
    "lazagne",
    "rubeus",
    "seatbelt",
    "sharphound",
    "bloodhound",
    "cobalt",
    "beacon",
    "meterpreter",
    "psexec",
    "wce",
    "gsecdump",
    "fgdump",
    "ncat",
    "nc.exe",
    "powercat",
]

# Ports that are unusual or commonly associated with attacker tools.
SUSPICIOUS_PORTS: set[int] = {
    4444,   # Metasploit default
    5555,   # common backdoor
    1234,   # generic reverse shell
    31337,  # elite / Back Orifice
    6666,   # IRC / backdoor
    6667,   # IRC
    8888,   # misc backdoor
    9999,   # misc backdoor
    12345,  # NetBus
    54321,  # reverse shell
}

# ---------------------------------------------------------------------------
# Volatility3 output parsers
# ---------------------------------------------------------------------------


def _parse_vol_table(raw: str) -> list[dict[str, str]]:
    """Parse Volatility3 tabular output into a list of row-dicts.

    Volatility3 can output tab-separated or space-aligned tables.
    We detect tabs and use the appropriate splitting strategy.
    """
    lines = raw.strip().splitlines()

    # Skip any preamble / progress lines until we find the header.
    header_idx: int | None = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("Volatility") or stripped.startswith("*"):
            continue
        header_idx = idx
        break

    if header_idx is None:
        return []

    header_line = lines[header_idx]

    # Detect whether the output is tab-delimited.
    is_tab_delimited = "\t" in header_line

    if is_tab_delimited:
        headers = [h.strip() for h in header_line.split("\t")]
        rows: list[dict[str, str]] = []
        for line in lines[header_idx + 1 :]:
            stripped = line.strip()
            if not stripped or stripped.startswith("-"):
                continue
            values = [v.strip() for v in line.split("\t")]
            # Pad values if fewer columns than headers.
            while len(values) < len(headers):
                values.append("")
            row = {headers[i]: values[i] for i in range(len(headers))}
            rows.append(row)
        return rows

    # Fallback: space-aligned columns — use header token positions.
    headers_list: list[str] = header_line.split()
    col_starts: list[int] = []
    search_from = 0
    for h in headers_list:
        pos = header_line.index(h, search_from)
        col_starts.append(pos)
        search_from = pos + len(h)

    rows = []
    for line in lines[header_idx + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("-"):
            continue
        values: list[str] = []
        for i, start in enumerate(col_starts):
            if i + 1 < len(col_starts):
                val = line[start : col_starts[i + 1]]
            else:
                val = line[start:]
            values.append(val.strip())
        row = {headers_list[i]: values[i] for i in range(min(len(headers_list), len(values)))}
        rows.append(row)

    return rows


def _is_suspicious_name(name: str) -> bool:
    """Return True if the process name matches a known-suspicious pattern."""
    lower = name.lower()
    for suspicious in SUSPICIOUS_PROCESS_NAMES:
        if suspicious in lower:
            return True
    return False


# ---------------------------------------------------------------------------
# Volatility3 plugin handlers
# ---------------------------------------------------------------------------


def _parse_pslist(raw: str, dump: str) -> list[Finding]:
    """Parse ``windows.pslist`` output and flag suspicious processes."""
    findings: list[Finding] = []
    rows = _parse_vol_table(raw)
    for row in rows:
        proc_name = row.get("Name", row.get("ImageFileName", ""))
        pid = row.get("PID", "")
        ppid = row.get("PPID", "")
        if _is_suspicious_name(proc_name):
            findings.append(
                Finding(
                    tool="volatility3",
                    finding_type=FindingType.FORENSIC_ARTIFACT,
                    severity=Severity.HIGH,
                    title=f"Suspicious process detected: {proc_name}",
                    description=(
                        f"Process '{proc_name}' (PID {pid}, PPID {ppid}) matches a "
                        f"known offensive tool name."
                    ),
                    source_file=dump,
                    raw_output=json.dumps(row),
                    metadata={"pid": pid, "ppid": ppid, "name": proc_name},
                    mitre_attack=["T1059"],
                )
            )
    return findings


def _parse_netscan(raw: str, dump: str) -> list[Finding]:
    """Parse ``windows.netscan`` output and flag unusual connections."""
    findings: list[Finding] = []
    rows = _parse_vol_table(raw)
    for row in rows:
        local_addr = row.get("LocalAddr", "")
        local_port_str = row.get("LocalPort", "")
        foreign_addr = row.get("ForeignAddr", "")
        foreign_port_str = row.get("ForeignPort", "")
        state = row.get("State", "")
        pid = row.get("PID", row.get("Owner Pid", ""))
        owner = row.get("Owner", "")

        # Try to flag suspicious ports.
        suspicious = False
        reason_parts: list[str] = []

        for label, port_str in [("local", local_port_str), ("foreign", foreign_port_str)]:
            try:
                port = int(port_str)
            except (ValueError, TypeError):
                continue
            if port in SUSPICIOUS_PORTS:
                suspicious = True
                reason_parts.append(f"{label} port {port}")

        if suspicious:
            findings.append(
                Finding(
                    tool="volatility3",
                    finding_type=FindingType.NETWORK_ALERT,
                    severity=Severity.MEDIUM,
                    title=f"Unusual network connection: {', '.join(reason_parts)}",
                    description=(
                        f"Connection {local_addr}:{local_port_str} -> "
                        f"{foreign_addr}:{foreign_port_str} (state={state}, "
                        f"PID={pid}, owner={owner}) uses a suspicious port."
                    ),
                    source_file=dump,
                    raw_output=json.dumps(row),
                    metadata={
                        "pid": pid,
                        "local_addr": local_addr,
                        "local_port": local_port_str,
                        "foreign_addr": foreign_addr,
                        "foreign_port": foreign_port_str,
                        "state": state,
                        "owner": owner,
                    },
                    mitre_attack=["T1071"],
                )
            )
    return findings


def _parse_malfind(raw: str, dump: str) -> list[Finding]:
    """Parse ``windows.malfind`` output — every hit is suspicious."""
    findings: list[Finding] = []
    rows = _parse_vol_table(raw)
    for row in rows:
        pid = row.get("PID", "")
        proc_name = row.get("Process", row.get("Name", ""))
        start_vpn = row.get("Start VPN", row.get("StartVPN", ""))
        protection = row.get("Protection", "")
        findings.append(
            Finding(
                tool="volatility3",
                finding_type=FindingType.FORENSIC_ARTIFACT,
                severity=Severity.CRITICAL,
                title=f"Injected code found in process {proc_name} (PID {pid})",
                description=(
                    f"Malfind detected potentially injected code in "
                    f"'{proc_name}' (PID {pid}) at VPN {start_vpn} "
                    f"with protection {protection}."
                ),
                source_file=dump,
                raw_output=json.dumps(row),
                metadata={
                    "pid": pid,
                    "name": proc_name,
                    "start_vpn": start_vpn,
                    "protection": protection,
                },
                mitre_attack=["T1055"],
            )
        )
    return findings


def _parse_cmdline(raw: str, dump: str) -> list[Finding]:
    """Parse ``windows.cmdline`` output and flag suspicious commands."""
    findings: list[Finding] = []
    rows = _parse_vol_table(raw)
    for row in rows:
        pid = row.get("PID", "")
        proc_name = row.get("Process", row.get("Name", ""))
        args = row.get("Args", row.get("Cmdline", ""))
        if _is_suspicious_name(proc_name) or _is_suspicious_name(args):
            findings.append(
                Finding(
                    tool="volatility3",
                    finding_type=FindingType.FORENSIC_ARTIFACT,
                    severity=Severity.HIGH,
                    title=f"Suspicious command line: {proc_name}",
                    description=(
                        f"Process '{proc_name}' (PID {pid}) has suspicious "
                        f"command line: {args}"
                    ),
                    source_file=dump,
                    raw_output=json.dumps(row),
                    metadata={"pid": pid, "name": proc_name, "args": args},
                    mitre_attack=["T1059"],
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Volatility3 runner
# ---------------------------------------------------------------------------

_VOL_PLUGINS: list[tuple[str, Any]] = [
    ("windows.pslist", _parse_pslist),
    ("windows.netscan", _parse_netscan),
    ("windows.malfind", _parse_malfind),
    ("windows.cmdline", _parse_cmdline),
]


def _run_volatility(
    dump: str,
    config: BlueToolConfig,
    profile: str | None,
) -> tuple[list[Finding], list[str], str | None]:
    """Run all Volatility3 plugins and collect findings.

    Returns (findings, errors, version_string).
    """
    vol_bin = config.tool_paths.get("vol", "vol")
    findings: list[Finding] = []
    errors: list[str] = []

    if not check_tool(vol_bin):
        errors.append(f"volatility3 ({vol_bin}) is not installed or not on PATH")
        return findings, errors, None

    version = get_tool_version(vol_bin)

    for plugin, parser in _VOL_PLUGINS:
        args = ["-f", dump, plugin]
        if profile:
            args = ["-f", dump, "--profile", profile, plugin]
        result = run_tool(vol_bin, args, timeout=config.max_timeout)
        if not result.success:
            errors.append(
                f"volatility3 plugin {plugin} failed: {result.stderr.strip()}"
            )
            continue
        plugin_findings = parser(result.stdout, dump)
        findings.extend(plugin_findings)

    return findings, errors, version


# ---------------------------------------------------------------------------
# OSQuery runner
# ---------------------------------------------------------------------------

_OSQUERY_QUERIES: list[tuple[str, str]] = [
    ("processes_not_on_disk", "SELECT * FROM processes WHERE on_disk = 0"),
    ("listening_ports", "SELECT * FROM listening_ports"),
    ("logged_in_users", "SELECT * FROM logged_in_users"),
]


def _parse_osquery_processes(rows: list[dict[str, Any]], dump: str) -> list[Finding]:
    """Flag processes that are not on disk (highly suspicious)."""
    findings: list[Finding] = []
    for row in rows:
        pid = str(row.get("pid", ""))
        name = row.get("name", "")
        path = row.get("path", "")
        findings.append(
            Finding(
                tool="osquery",
                finding_type=FindingType.FORENSIC_ARTIFACT,
                severity=Severity.HIGH,
                title=f"Process not on disk: {name} (PID {pid})",
                description=(
                    f"Process '{name}' (PID {pid}) has on_disk=0, meaning "
                    f"its binary is not present on the filesystem. "
                    f"This may indicate fileless malware or a deleted executable."
                ),
                source_file=dump,
                raw_output=json.dumps(row),
                metadata={"pid": pid, "name": name, "path": path},
                mitre_attack=["T1620"],
            )
        )
    return findings


def _parse_osquery_ports(rows: list[dict[str, Any]], dump: str) -> list[Finding]:
    """Flag listening ports that are suspicious."""
    findings: list[Finding] = []
    for row in rows:
        port_str = row.get("port", "")
        try:
            port = int(port_str)
        except (ValueError, TypeError):
            continue
        if port in SUSPICIOUS_PORTS:
            pid = str(row.get("pid", ""))
            address = row.get("address", "")
            protocol = row.get("protocol", "")
            findings.append(
                Finding(
                    tool="osquery",
                    finding_type=FindingType.NETWORK_ALERT,
                    severity=Severity.MEDIUM,
                    title=f"Suspicious listening port: {port}",
                    description=(
                        f"Port {port} ({protocol}) is open on {address} "
                        f"(PID {pid}). This port is commonly associated "
                        f"with offensive tools."
                    ),
                    source_file=dump,
                    raw_output=json.dumps(row),
                    metadata={
                        "pid": pid,
                        "port": str(port),
                        "address": address,
                        "protocol": protocol,
                    },
                    mitre_attack=["T1071"],
                )
            )
    return findings


def _parse_osquery_users(rows: list[dict[str, Any]], dump: str) -> list[Finding]:
    """Return informational findings for logged-in users (for auditing)."""
    # Currently informational — no findings generated unless needed.
    return []


_OSQUERY_PARSERS: dict[str, Any] = {
    "processes_not_on_disk": _parse_osquery_processes,
    "listening_ports": _parse_osquery_ports,
    "logged_in_users": _parse_osquery_users,
}


def _run_osquery(
    dump: str,
    config: BlueToolConfig,
) -> tuple[list[Finding], list[str], str | None]:
    """Run OSQuery queries for live-system forensic analysis.

    Returns (findings, errors, version_string).
    """
    osqueryi_bin = config.tool_paths.get("osqueryi", "osqueryi")
    findings: list[Finding] = []
    errors: list[str] = []

    if not check_tool(osqueryi_bin):
        errors.append(f"osquery ({osqueryi_bin}) is not installed or not on PATH")
        return findings, errors, None

    version = get_tool_version(osqueryi_bin)

    for query_name, sql in _OSQUERY_QUERIES:
        result = run_tool(
            osqueryi_bin,
            ["--json", sql],
            timeout=config.max_timeout,
        )
        if not result.success:
            errors.append(
                f"osquery query '{query_name}' failed: {result.stderr.strip()}"
            )
            continue

        try:
            rows = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            errors.append(
                f"osquery query '{query_name}' returned invalid JSON: {exc}"
            )
            continue

        parser = _OSQUERY_PARSERS.get(query_name)
        if parser:
            query_findings = parser(rows, dump)
            findings.extend(query_findings)

    return findings, errors, version


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_forensic_analysis(
    dump: str,
    config: BlueToolConfig,
    profile: str | None = None,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Run full forensic analysis on a memory dump / live system.

    Parameters
    ----------
    dump:
        Path to the memory dump file (used by Volatility3) or a label
        for the live system (used contextually by OSQuery).
    config:
        BlueTool configuration with tool paths and timeouts.
    profile:
        Optional Volatility memory profile override.

    Returns
    -------
    tuple of (findings, errors, versions):
        - findings: list of Finding objects from all tools
        - errors: list of error strings for tools that failed
        - versions: dict mapping tool name to version string
    """
    all_findings: list[Finding] = []
    all_errors: list[str] = []
    versions: dict[str, str] = {}

    # --- Volatility3 ---
    vol_findings, vol_errors, vol_version = _run_volatility(dump, config, profile)
    all_findings.extend(vol_findings)
    all_errors.extend(vol_errors)
    if vol_version:
        versions["volatility3"] = vol_version

    # --- OSQuery ---
    osq_findings, osq_errors, osq_version = _run_osquery(dump, config)
    all_findings.extend(osq_findings)
    all_errors.extend(osq_errors)
    if osq_version:
        versions["osquery"] = osq_version

    return all_findings, all_errors, versions
