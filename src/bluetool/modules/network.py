"""Network traffic analysis module — wraps Suricata and Zeek."""

from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import Finding, FindingType, Severity
from bluetool.core.runner import check_tool, get_tool_version, run_tool

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Severity mapping for Suricata alert.severity values
# ---------------------------------------------------------------------------
_SURICATA_SEVERITY_MAP: dict[int, Severity] = {
    1: Severity.CRITICAL,
    2: Severity.HIGH,
    3: Severity.MEDIUM,
}


# ---------------------------------------------------------------------------
# Suricata helpers
# ---------------------------------------------------------------------------

def _parse_suricata_eve(eve_path: Path, pcap: str) -> list[Finding]:
    """Parse Suricata eve.json and return normalised Finding objects."""
    findings: list[Finding] = []
    if not eve_path.exists():
        return findings

    for line in eve_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        # Only process alert events
        if record.get("event_type") != "alert":
            continue

        alert = record.get("alert", {})
        signature = alert.get("signature", "Unknown signature")
        raw_severity = alert.get("severity", 3)
        category = alert.get("category", "")
        src_ip = record.get("src_ip", "")
        dest_ip = record.get("dest_ip", "")
        src_port = record.get("src_port", "")
        dest_port = record.get("dest_port", "")
        proto = record.get("proto", "")
        timestamp = record.get("timestamp", "")

        severity = _SURICATA_SEVERITY_MAP.get(raw_severity, Severity.MEDIUM)

        findings.append(
            Finding(
                tool="suricata",
                finding_type=FindingType.NETWORK_ALERT,
                severity=severity,
                title=signature,
                description=(
                    f"Suricata alert: {signature} "
                    f"(category={category}, proto={proto}) "
                    f"{src_ip}:{src_port} -> {dest_ip}:{dest_port}"
                ),
                source_file=pcap,
                raw_output=line,
                metadata={
                    "src_ip": str(src_ip),
                    "dest_ip": str(dest_ip),
                    "src_port": str(src_port),
                    "dest_port": str(dest_port),
                    "proto": proto,
                    "category": category,
                    "alert_severity": raw_severity,
                    "timestamp": timestamp,
                },
            )
        )

    return findings


def _run_suricata(
    pcap: str,
    config: BlueToolConfig,
    rules_dir: str | None = None,
) -> tuple[list[Finding], list[str], str | None]:
    """Run Suricata on a PCAP and return (findings, errors, version)."""
    tool_name = config.tool_paths.get("suricata", "suricata")
    findings: list[Finding] = []
    errors: list[str] = []
    version: str | None = None

    if not check_tool(tool_name):
        errors.append(f"suricata is not installed or not on PATH")
        return findings, errors, version

    version = get_tool_version(tool_name, "--build-info") or get_tool_version(tool_name, "-V")

    tmp_dir = tempfile.mkdtemp(prefix="bluetool_suricata_")
    try:
        args = ["-r", pcap, "-l", tmp_dir, "-k", "none"]
        if rules_dir:
            args.extend(["-S", str(Path(rules_dir) / "*.rules")])

        result = run_tool(tool_name, args, timeout=config.max_timeout)
        if not result.success:
            errors.append(
                f"suricata exited with code {result.returncode}: {result.stderr[:500]}"
            )

        # Parse eve.json even if returncode != 0 — partial results are useful
        eve_path = Path(tmp_dir) / "eve.json"
        findings = _parse_suricata_eve(eve_path, pcap)
    finally:
        # Clean up temp directory
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return findings, errors, version


# ---------------------------------------------------------------------------
# Zeek helpers
# ---------------------------------------------------------------------------

def _parse_zeek_json_log(log_path: Path) -> list[dict]:
    """Read a Zeek JSON log file and return a list of parsed records."""
    records: list[dict] = []
    if not log_path.exists():
        return records

    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    return records


def _parse_zeek_notice_log(records: list[dict], pcap: str) -> list[Finding]:
    """Parse Zeek notice.log entries into Findings (MEDIUM severity)."""
    findings: list[Finding] = []
    for rec in records:
        note = rec.get("note", "Unknown")
        msg = rec.get("msg", "")
        src = rec.get("src", rec.get("id.orig_h", ""))
        dst = rec.get("dst", rec.get("id.resp_h", ""))
        src_port = rec.get("p", rec.get("id.orig_p", ""))
        dst_port = rec.get("id.resp_p", "")

        findings.append(
            Finding(
                tool="zeek",
                finding_type=FindingType.NETWORK_ALERT,
                severity=Severity.MEDIUM,
                title=f"Zeek Notice: {note}",
                description=f"{note}: {msg}",
                source_file=pcap,
                raw_output=json.dumps(rec),
                metadata={
                    "src_ip": str(src),
                    "dest_ip": str(dst),
                    "src_port": str(src_port),
                    "dest_port": str(dst_port),
                    "note_type": note,
                },
            )
        )
    return findings


def _parse_zeek_weird_log(records: list[dict], pcap: str) -> list[Finding]:
    """Parse Zeek weird.log entries into Findings (LOW severity)."""
    findings: list[Finding] = []
    for rec in records:
        name = rec.get("name", "unknown_weird")
        src = rec.get("id.orig_h", "")
        dst = rec.get("id.resp_h", "")
        src_port = rec.get("id.orig_p", "")
        dst_port = rec.get("id.resp_p", "")

        findings.append(
            Finding(
                tool="zeek",
                finding_type=FindingType.NETWORK_ALERT,
                severity=Severity.LOW,
                title=f"Zeek Weird: {name}",
                description=f"Unusual network behaviour detected: {name}",
                source_file=pcap,
                raw_output=json.dumps(rec),
                metadata={
                    "src_ip": str(src),
                    "dest_ip": str(dst),
                    "src_port": str(src_port),
                    "dest_port": str(dst_port),
                    "weird_name": name,
                },
            )
        )
    return findings


def _is_suspicious_dns(rec: dict) -> bool:
    """Heuristic: flag DNS queries that look suspicious."""
    query = rec.get("query", "")
    # Long subdomain labels, high entropy names, or known-bad TLDs
    if len(query) > 60:
        return True
    if query.count(".") > 5:
        return True
    rcode_name = rec.get("rcode_name", "")
    if rcode_name == "NXDOMAIN":
        return True
    return False


def _parse_zeek_dns_log(records: list[dict], pcap: str) -> list[Finding]:
    """Parse Zeek dns.log — INFO unless suspicious."""
    findings: list[Finding] = []
    for rec in records:
        query = rec.get("query", "")
        qtype = rec.get("qtype_name", "")
        src = rec.get("id.orig_h", "")
        dst = rec.get("id.resp_h", "")
        src_port = rec.get("id.orig_p", "")
        dst_port = rec.get("id.resp_p", "")

        suspicious = _is_suspicious_dns(rec)
        severity = Severity.MEDIUM if suspicious else Severity.INFO

        findings.append(
            Finding(
                tool="zeek",
                finding_type=FindingType.NETWORK_ALERT,
                severity=severity,
                title=f"DNS query: {query}" if not suspicious else f"Suspicious DNS: {query}",
                description=(
                    f"DNS {qtype} query for {query}"
                    + (" [SUSPICIOUS]" if suspicious else "")
                ),
                source_file=pcap,
                raw_output=json.dumps(rec),
                metadata={
                    "src_ip": str(src),
                    "dest_ip": str(dst),
                    "src_port": str(src_port),
                    "dest_port": str(dst_port),
                    "query": query,
                    "qtype": qtype,
                    "suspicious": suspicious,
                },
            )
        )
    return findings


def _is_suspicious_http(rec: dict) -> bool:
    """Heuristic: flag HTTP requests that look suspicious."""
    uri = rec.get("uri", "")
    method = rec.get("method", "")
    user_agent = rec.get("user_agent", "")
    status_code = rec.get("status_code", 0)

    # Suspicious patterns
    if method in ("PUT", "DELETE", "PATCH", "CONNECT"):
        return True
    if any(tok in uri.lower() for tok in ("/cmd", "/shell", "/exec", "..%2f", "../", "/etc/passwd")):
        return True
    if user_agent and len(user_agent) < 10:
        return True
    if status_code and int(status_code) >= 400:
        return True
    return False


def _parse_zeek_http_log(records: list[dict], pcap: str) -> list[Finding]:
    """Parse Zeek http.log — INFO unless suspicious."""
    findings: list[Finding] = []
    for rec in records:
        method = rec.get("method", "")
        host = rec.get("host", "")
        uri = rec.get("uri", "")
        status_code = rec.get("status_code", "")
        src = rec.get("id.orig_h", "")
        dst = rec.get("id.resp_h", "")
        src_port = rec.get("id.orig_p", "")
        dst_port = rec.get("id.resp_p", "")

        suspicious = _is_suspicious_http(rec)
        severity = Severity.MEDIUM if suspicious else Severity.INFO

        findings.append(
            Finding(
                tool="zeek",
                finding_type=FindingType.NETWORK_ALERT,
                severity=severity,
                title=(
                    f"Suspicious HTTP: {method} {host}{uri}"
                    if suspicious
                    else f"HTTP: {method} {host}{uri}"
                ),
                description=(
                    f"HTTP {method} {host}{uri} (status={status_code})"
                    + (" [SUSPICIOUS]" if suspicious else "")
                ),
                source_file=pcap,
                raw_output=json.dumps(rec),
                metadata={
                    "src_ip": str(src),
                    "dest_ip": str(dst),
                    "src_port": str(src_port),
                    "dest_port": str(dst_port),
                    "method": method,
                    "host": host,
                    "uri": uri,
                    "status_code": str(status_code),
                    "suspicious": suspicious,
                },
            )
        )
    return findings


def _parse_zeek_conn_log(records: list[dict], pcap: str) -> list[Finding]:
    """Parse Zeek conn.log — INFO level connection summaries."""
    findings: list[Finding] = []
    for rec in records:
        src = rec.get("id.orig_h", "")
        dst = rec.get("id.resp_h", "")
        src_port = rec.get("id.orig_p", "")
        dst_port = rec.get("id.resp_p", "")
        proto = rec.get("proto", "")
        service = rec.get("service", "")
        duration = rec.get("duration", "")
        conn_state = rec.get("conn_state", "")

        findings.append(
            Finding(
                tool="zeek",
                finding_type=FindingType.NETWORK_ALERT,
                severity=Severity.INFO,
                title=f"Connection: {src}:{src_port} -> {dst}:{dst_port} ({proto})",
                description=(
                    f"{proto} connection {src}:{src_port} -> {dst}:{dst_port} "
                    f"service={service} state={conn_state} duration={duration}"
                ),
                source_file=pcap,
                raw_output=json.dumps(rec),
                metadata={
                    "src_ip": str(src),
                    "dest_ip": str(dst),
                    "src_port": str(src_port),
                    "dest_port": str(dst_port),
                    "proto": proto,
                    "service": service,
                    "duration": str(duration),
                    "conn_state": conn_state,
                },
            )
        )
    return findings


def _run_zeek(
    pcap: str,
    config: BlueToolConfig,
) -> tuple[list[Finding], list[str], str | None]:
    """Run Zeek on a PCAP and return (findings, errors, version)."""
    tool_name = config.tool_paths.get("zeek", "zeek")
    findings: list[Finding] = []
    errors: list[str] = []
    version: str | None = None

    if not check_tool(tool_name):
        errors.append("zeek is not installed or not on PATH")
        return findings, errors, version

    version = get_tool_version(tool_name, "--version")

    tmp_dir = tempfile.mkdtemp(prefix="bluetool_zeek_")
    try:
        args = ["-r", pcap, "--exec", 'redef LogAscii::use_json=T;']

        result = run_tool(tool_name, args, timeout=config.max_timeout, cwd=tmp_dir)
        if not result.success:
            errors.append(
                f"zeek exited with code {result.returncode}: {result.stderr[:500]}"
            )

        tmp = Path(tmp_dir)

        # Parse each Zeek log type
        notice_records = _parse_zeek_json_log(tmp / "notice.log")
        findings.extend(_parse_zeek_notice_log(notice_records, pcap))

        weird_records = _parse_zeek_json_log(tmp / "weird.log")
        findings.extend(_parse_zeek_weird_log(weird_records, pcap))

        dns_records = _parse_zeek_json_log(tmp / "dns.log")
        findings.extend(_parse_zeek_dns_log(dns_records, pcap))

        http_records = _parse_zeek_json_log(tmp / "http.log")
        findings.extend(_parse_zeek_http_log(http_records, pcap))

        conn_records = _parse_zeek_json_log(tmp / "conn.log")
        findings.extend(_parse_zeek_conn_log(conn_records, pcap))

    finally:
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return findings, errors, version


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_network_analysis(
    pcap: str,
    config: BlueToolConfig,
    rules_dir: str | None = None,
) -> tuple[list[Finding], list[str], dict[str, str]]:
    """Run Suricata and Zeek against a PCAP file.

    Parameters
    ----------
    pcap:
        Path to the PCAP file to analyse.
    config:
        BlueTool configuration.
    rules_dir:
        Optional directory containing Suricata rule files.

    Returns
    -------
    tuple of (findings, errors, versions)
        findings — normalised :class:`Finding` objects from both tools.
        errors   — human-readable error strings (e.g. "tool not installed").
        versions — ``{"suricata": "...", "zeek": "..."}`` for tools that ran.
    """
    all_findings: list[Finding] = []
    all_errors: list[str] = []
    versions: dict[str, str] = {}

    # --- Suricata ---
    suri_findings, suri_errors, suri_version = _run_suricata(pcap, config, rules_dir)
    all_findings.extend(suri_findings)
    all_errors.extend(suri_errors)
    if suri_version:
        versions["suricata"] = suri_version

    # --- Zeek ---
    zeek_findings, zeek_errors, zeek_version = _run_zeek(pcap, config)
    all_findings.extend(zeek_findings)
    all_errors.extend(zeek_errors)
    if zeek_version:
        versions["zeek"] = zeek_version

    return all_findings, all_errors, versions
