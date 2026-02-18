"""Tests for the network analysis module (Suricata + Zeek)."""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import Finding, FindingType, Severity
from bluetool.modules.network import (
    _is_suspicious_dns,
    _is_suspicious_http,
    _parse_suricata_eve,
    _parse_zeek_conn_log,
    _parse_zeek_dns_log,
    _parse_zeek_http_log,
    _parse_zeek_json_log,
    _parse_zeek_notice_log,
    _parse_zeek_weird_log,
    run_network_analysis,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def config() -> BlueToolConfig:
    """Default BlueToolConfig for tests."""
    return BlueToolConfig()


SAMPLE_PCAP = "/tmp/test_capture.pcap"


# ---------------------------------------------------------------------------
# Sample data
# ---------------------------------------------------------------------------

SURICATA_EVE_ALERT_SEV1 = json.dumps({
    "timestamp": "2025-06-01T12:00:00.000000+0000",
    "event_type": "alert",
    "src_ip": "10.0.0.5",
    "dest_ip": "192.168.1.100",
    "src_port": 54321,
    "dest_port": 443,
    "proto": "TCP",
    "alert": {
        "signature": "ET MALWARE Known Trojan C2 Channel",
        "severity": 1,
        "category": "A Network Trojan was detected",
    },
})

SURICATA_EVE_ALERT_SEV2 = json.dumps({
    "timestamp": "2025-06-01T12:01:00.000000+0000",
    "event_type": "alert",
    "src_ip": "10.0.0.6",
    "dest_ip": "8.8.8.8",
    "src_port": 12345,
    "dest_port": 53,
    "proto": "UDP",
    "alert": {
        "signature": "ET DNS Suspicious Query Length",
        "severity": 2,
        "category": "Potentially Bad Traffic",
    },
})

SURICATA_EVE_ALERT_SEV3 = json.dumps({
    "timestamp": "2025-06-01T12:02:00.000000+0000",
    "event_type": "alert",
    "src_ip": "10.0.0.7",
    "dest_ip": "172.16.0.1",
    "src_port": 80,
    "dest_port": 8080,
    "proto": "TCP",
    "alert": {
        "signature": "ET INFO Observed DNS Query",
        "severity": 3,
        "category": "Not Suspicious Traffic",
    },
})

SURICATA_EVE_FLOW = json.dumps({
    "timestamp": "2025-06-01T12:03:00.000000+0000",
    "event_type": "flow",
    "src_ip": "10.0.0.1",
    "dest_ip": "10.0.0.2",
})

ZEEK_CONN_RECORD = {
    "ts": 1622548800.0,
    "uid": "CHhAvVGS1DHFjwGM9",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 49200,
    "id.resp_h": "93.184.216.34",
    "id.resp_p": 80,
    "proto": "tcp",
    "service": "http",
    "duration": 1.234,
    "conn_state": "SF",
}

ZEEK_DNS_RECORD_NORMAL = {
    "ts": 1622548801.0,
    "uid": "CAbcDeFgHi",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 53412,
    "id.resp_h": "8.8.8.8",
    "id.resp_p": 53,
    "query": "example.com",
    "qtype_name": "A",
    "rcode_name": "NOERROR",
}

ZEEK_DNS_RECORD_SUSPICIOUS_LONG = {
    "ts": 1622548802.0,
    "uid": "CXyZaBcDeF",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 53413,
    "id.resp_h": "8.8.8.8",
    "id.resp_p": 53,
    "query": "a" * 65 + ".evil.com",
    "qtype_name": "A",
    "rcode_name": "NOERROR",
}

ZEEK_DNS_RECORD_SUSPICIOUS_NXDOMAIN = {
    "ts": 1622548803.0,
    "uid": "CNxDoMaIn1",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 53414,
    "id.resp_h": "8.8.8.8",
    "id.resp_p": 53,
    "query": "doesnotexist.example.com",
    "qtype_name": "A",
    "rcode_name": "NXDOMAIN",
}

ZEEK_DNS_RECORD_SUSPICIOUS_DOTS = {
    "ts": 1622548804.0,
    "uid": "CDotsDots1",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 53415,
    "id.resp_h": "8.8.8.8",
    "id.resp_p": 53,
    "query": "a.b.c.d.e.f.g.evil.com",
    "qtype_name": "A",
    "rcode_name": "NOERROR",
}

ZEEK_HTTP_RECORD_NORMAL = {
    "ts": 1622548805.0,
    "uid": "CHttpNorm1",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 49201,
    "id.resp_h": "93.184.216.34",
    "id.resp_p": 80,
    "method": "GET",
    "host": "example.com",
    "uri": "/index.html",
    "status_code": 200,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
}

ZEEK_HTTP_RECORD_SUSPICIOUS = {
    "ts": 1622548806.0,
    "uid": "CHttpSusp1",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 49202,
    "id.resp_h": "93.184.216.34",
    "id.resp_p": 80,
    "method": "GET",
    "host": "evil.com",
    "uri": "/shell?cmd=whoami",
    "status_code": 200,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
}

ZEEK_NOTICE_RECORD = {
    "ts": 1622548807.0,
    "note": "Scan::Port_Scan",
    "msg": "192.168.1.10 scanned at least 15 unique ports of host 10.0.0.1",
    "src": "192.168.1.10",
    "dst": "10.0.0.1",
    "p": 0,
}

ZEEK_WEIRD_RECORD = {
    "ts": 1622548808.0,
    "name": "bad_TCP_checksum",
    "id.orig_h": "192.168.1.10",
    "id.orig_p": 49300,
    "id.resp_h": "10.0.0.1",
    "id.resp_p": 80,
}


# ===========================================================================
# Suricata parsing tests
# ===========================================================================

class TestSuricataEveParsing:
    """Test Suricata eve.json parsing."""

    def test_parse_alert_severity_1_is_critical(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(SURICATA_EVE_ALERT_SEV1 + "\n")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.tool == "suricata"
        assert f.finding_type == FindingType.NETWORK_ALERT
        assert f.severity == Severity.CRITICAL
        assert f.title == "ET MALWARE Known Trojan C2 Channel"
        assert f.metadata["src_ip"] == "10.0.0.5"
        assert f.metadata["dest_ip"] == "192.168.1.100"
        assert f.metadata["src_port"] == "54321"
        assert f.metadata["dest_port"] == "443"
        assert f.metadata["proto"] == "TCP"
        assert f.metadata["alert_severity"] == 1
        assert f.source_file == SAMPLE_PCAP

    def test_parse_alert_severity_2_is_high(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(SURICATA_EVE_ALERT_SEV2 + "\n")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert findings[0].metadata["src_ip"] == "10.0.0.6"

    def test_parse_alert_severity_3_is_medium(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(SURICATA_EVE_ALERT_SEV3 + "\n")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM

    def test_multiple_alerts_parsed(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(
            SURICATA_EVE_ALERT_SEV1 + "\n"
            + SURICATA_EVE_ALERT_SEV2 + "\n"
            + SURICATA_EVE_ALERT_SEV3 + "\n"
        )

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        assert len(findings) == 3
        severities = [f.severity for f in findings]
        assert severities == [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM]

    def test_non_alert_events_are_skipped(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(
            SURICATA_EVE_FLOW + "\n"
            + SURICATA_EVE_ALERT_SEV1 + "\n"
        )

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_empty_eve_file(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text("")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        assert findings == []

    def test_missing_eve_file(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        # Don't create the file

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        assert findings == []

    def test_malformed_json_lines_are_skipped(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(
            "this is not json\n"
            + SURICATA_EVE_ALERT_SEV1 + "\n"
            + "{bad json too\n"
        )

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        assert len(findings) == 1

    def test_raw_output_contains_original_line(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(SURICATA_EVE_ALERT_SEV1 + "\n")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        assert findings[0].raw_output == SURICATA_EVE_ALERT_SEV1

    def test_description_includes_category_and_proto(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(SURICATA_EVE_ALERT_SEV1 + "\n")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        desc = findings[0].description
        assert "A Network Trojan was detected" in desc
        assert "TCP" in desc
        assert "10.0.0.5" in desc
        assert "192.168.1.100" in desc


# ===========================================================================
# Zeek parsing tests
# ===========================================================================

class TestZeekJsonLogParsing:
    """Test _parse_zeek_json_log for reading log files."""

    def test_parse_valid_records(self, tmp_path: Path):
        log = tmp_path / "test.log"
        log.write_text(json.dumps(ZEEK_CONN_RECORD) + "\n")

        records = _parse_zeek_json_log(log)
        assert len(records) == 1
        assert records[0]["uid"] == "CHhAvVGS1DHFjwGM9"

    def test_parse_skips_comment_lines(self, tmp_path: Path):
        log = tmp_path / "test.log"
        log.write_text(
            "#separator \\x09\n"
            "#fields ts uid\n"
            + json.dumps(ZEEK_CONN_RECORD) + "\n"
        )

        records = _parse_zeek_json_log(log)
        assert len(records) == 1

    def test_parse_missing_file(self, tmp_path: Path):
        log = tmp_path / "nonexistent.log"
        records = _parse_zeek_json_log(log)
        assert records == []

    def test_parse_empty_file(self, tmp_path: Path):
        log = tmp_path / "empty.log"
        log.write_text("")
        records = _parse_zeek_json_log(log)
        assert records == []


class TestZeekConnLog:
    """Test conn.log parsing."""

    def test_conn_log_produces_info_findings(self):
        findings = _parse_zeek_conn_log([ZEEK_CONN_RECORD], SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.tool == "zeek"
        assert f.severity == Severity.INFO
        assert f.finding_type == FindingType.NETWORK_ALERT
        assert f.metadata["src_ip"] == "192.168.1.10"
        assert f.metadata["dest_ip"] == "93.184.216.34"
        assert f.metadata["proto"] == "tcp"
        assert f.metadata["service"] == "http"
        assert f.source_file == SAMPLE_PCAP


class TestZeekNoticeLog:
    """Test notice.log parsing."""

    def test_notice_produces_medium_findings(self):
        findings = _parse_zeek_notice_log([ZEEK_NOTICE_RECORD], SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.tool == "zeek"
        assert f.severity == Severity.MEDIUM
        assert "Port_Scan" in f.title
        assert f.metadata["src_ip"] == "192.168.1.10"
        assert f.metadata["dest_ip"] == "10.0.0.1"
        assert f.metadata["note_type"] == "Scan::Port_Scan"

    def test_notice_description_includes_message(self):
        findings = _parse_zeek_notice_log([ZEEK_NOTICE_RECORD], SAMPLE_PCAP)
        assert "scanned at least 15 unique ports" in findings[0].description


class TestZeekWeirdLog:
    """Test weird.log parsing."""

    def test_weird_produces_low_findings(self):
        findings = _parse_zeek_weird_log([ZEEK_WEIRD_RECORD], SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.tool == "zeek"
        assert f.severity == Severity.LOW
        assert "bad_TCP_checksum" in f.title
        assert f.metadata["src_ip"] == "192.168.1.10"
        assert f.metadata["dest_ip"] == "10.0.0.1"
        assert f.metadata["weird_name"] == "bad_TCP_checksum"


class TestZeekDnsLog:
    """Test dns.log parsing."""

    def test_normal_dns_is_info(self):
        findings = _parse_zeek_dns_log([ZEEK_DNS_RECORD_NORMAL], SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.INFO
        assert f.title == "DNS query: example.com"
        assert f.metadata["suspicious"] is False

    def test_long_query_is_suspicious(self):
        findings = _parse_zeek_dns_log([ZEEK_DNS_RECORD_SUSPICIOUS_LONG], SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.MEDIUM
        assert "Suspicious DNS" in f.title
        assert f.metadata["suspicious"] is True

    def test_nxdomain_is_suspicious(self):
        findings = _parse_zeek_dns_log([ZEEK_DNS_RECORD_SUSPICIOUS_NXDOMAIN], SAMPLE_PCAP)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].metadata["suspicious"] is True

    def test_many_dots_is_suspicious(self):
        findings = _parse_zeek_dns_log([ZEEK_DNS_RECORD_SUSPICIOUS_DOTS], SAMPLE_PCAP)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].metadata["suspicious"] is True


class TestZeekHttpLog:
    """Test http.log parsing."""

    def test_normal_http_is_info(self):
        findings = _parse_zeek_http_log([ZEEK_HTTP_RECORD_NORMAL], SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.INFO
        assert f.title == "HTTP: GET example.com/index.html"
        assert f.metadata["suspicious"] is False
        assert f.metadata["src_ip"] == "192.168.1.10"
        assert f.metadata["dest_ip"] == "93.184.216.34"

    def test_suspicious_http_uri_is_medium(self):
        findings = _parse_zeek_http_log([ZEEK_HTTP_RECORD_SUSPICIOUS], SAMPLE_PCAP)

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.MEDIUM
        assert "Suspicious HTTP" in f.title
        assert f.metadata["suspicious"] is True

    def test_put_method_is_suspicious(self):
        rec = dict(ZEEK_HTTP_RECORD_NORMAL, method="PUT")
        findings = _parse_zeek_http_log([rec], SAMPLE_PCAP)
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].metadata["suspicious"] is True

    def test_error_status_is_suspicious(self):
        rec = dict(ZEEK_HTTP_RECORD_NORMAL, status_code=404)
        findings = _parse_zeek_http_log([rec], SAMPLE_PCAP)
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].metadata["suspicious"] is True

    def test_short_user_agent_is_suspicious(self):
        rec = dict(ZEEK_HTTP_RECORD_NORMAL, user_agent="curl")
        findings = _parse_zeek_http_log([rec], SAMPLE_PCAP)
        assert findings[0].severity == Severity.MEDIUM


# ===========================================================================
# Suspicious-detection heuristic tests
# ===========================================================================

class TestSuspiciousHeuristics:
    """Direct tests for _is_suspicious_dns and _is_suspicious_http."""

    def test_dns_short_query_not_suspicious(self):
        assert _is_suspicious_dns({"query": "google.com", "rcode_name": "NOERROR"}) is False

    def test_dns_long_query_suspicious(self):
        assert _is_suspicious_dns({"query": "x" * 61}) is True

    def test_dns_many_labels_suspicious(self):
        assert _is_suspicious_dns({"query": "a.b.c.d.e.f.g.com"}) is True

    def test_dns_nxdomain_suspicious(self):
        assert _is_suspicious_dns({"query": "foo.com", "rcode_name": "NXDOMAIN"}) is True

    def test_http_get_normal_not_suspicious(self):
        assert _is_suspicious_http({"method": "GET", "uri": "/", "user_agent": "Mozilla/5.0 long agent", "status_code": 200}) is False

    def test_http_put_suspicious(self):
        assert _is_suspicious_http({"method": "PUT"}) is True

    def test_http_delete_suspicious(self):
        assert _is_suspicious_http({"method": "DELETE"}) is True

    def test_http_connect_suspicious(self):
        assert _is_suspicious_http({"method": "CONNECT"}) is True

    def test_http_path_traversal_suspicious(self):
        assert _is_suspicious_http({"method": "GET", "uri": "/../../etc/passwd"}) is True

    def test_http_shell_uri_suspicious(self):
        assert _is_suspicious_http({"method": "GET", "uri": "/shell"}) is True

    def test_http_error_status_suspicious(self):
        assert _is_suspicious_http({"method": "GET", "uri": "/", "status_code": 500, "user_agent": "Mozilla/5.0 long agent"}) is True


# ===========================================================================
# Integration tests — run_network_analysis with mocks
# ===========================================================================

class TestRunNetworkAnalysisIntegration:
    """Test the top-level run_network_analysis function with mocked subprocesses."""

    def test_both_tools_not_installed(self, config: BlueToolConfig):
        """When neither tool is installed we get errors but no crash."""
        with patch("bluetool.modules.network.check_tool", return_value=False):
            findings, errors, versions = run_network_analysis(SAMPLE_PCAP, config)

        assert findings == []
        assert len(errors) == 2
        assert any("suricata" in e for e in errors)
        assert any("zeek" in e for e in errors)
        assert versions == {}

    def test_suricata_not_installed_zeek_not_installed(self, config: BlueToolConfig):
        """Both missing: two error messages, zero findings."""
        with patch("bluetool.modules.network.check_tool", return_value=False):
            findings, errors, versions = run_network_analysis(SAMPLE_PCAP, config)

        assert len(findings) == 0
        assert len(errors) == 2

    def test_suricata_installed_produces_findings(self, config: BlueToolConfig, tmp_path: Path):
        """Suricata installed + eve.json produces Finding objects."""

        def mock_check_tool(name):
            return name == "suricata"

        def mock_get_version(name, flag="--version"):
            if name == "suricata":
                return "Suricata 7.0.3"
            return None

        def mock_run_tool(name, args, timeout=300, cwd=None, stdin_data=None):
            # Write a fake eve.json into the -l output directory
            from bluetool.core.runner import ToolResult
            if name == "suricata":
                log_dir = args[args.index("-l") + 1]
                eve_path = Path(log_dir) / "eve.json"
                eve_path.write_text(
                    SURICATA_EVE_ALERT_SEV1 + "\n"
                    + SURICATA_EVE_ALERT_SEV2 + "\n"
                )
                return ToolResult(
                    tool="suricata", command=[name] + args, returncode=0,
                    stdout="", stderr="", elapsed_seconds=1.0, success=True,
                )
            return ToolResult(
                tool=name, command=[name] + args, returncode=1,
                stdout="", stderr="not found", elapsed_seconds=0.0, success=False,
            )

        with (
            patch("bluetool.modules.network.check_tool", side_effect=mock_check_tool),
            patch("bluetool.modules.network.get_tool_version", side_effect=mock_get_version),
            patch("bluetool.modules.network.run_tool", side_effect=mock_run_tool),
        ):
            findings, errors, versions = run_network_analysis(SAMPLE_PCAP, config)

        # Suricata should produce 2 findings; Zeek should report not-installed error
        assert len(findings) == 2
        assert findings[0].severity == Severity.CRITICAL
        assert findings[1].severity == Severity.HIGH
        assert versions["suricata"] == "Suricata 7.0.3"
        assert "zeek" not in versions
        assert any("zeek" in e for e in errors)

    def test_zeek_installed_produces_findings(self, config: BlueToolConfig, tmp_path: Path):
        """Zeek installed + log files produces Finding objects."""

        def mock_check_tool(name):
            return name == "zeek"

        def mock_get_version(name, flag="--version"):
            if name == "zeek":
                return "zeek version 6.0.2"
            return None

        def mock_run_tool(name, args, timeout=300, cwd=None, stdin_data=None):
            from bluetool.core.runner import ToolResult
            if name == "zeek" and cwd:
                # Write fake Zeek log files into the cwd
                cwd_path = Path(cwd)
                (cwd_path / "conn.log").write_text(json.dumps(ZEEK_CONN_RECORD) + "\n")
                (cwd_path / "notice.log").write_text(json.dumps(ZEEK_NOTICE_RECORD) + "\n")
                (cwd_path / "weird.log").write_text(json.dumps(ZEEK_WEIRD_RECORD) + "\n")
                (cwd_path / "dns.log").write_text(json.dumps(ZEEK_DNS_RECORD_NORMAL) + "\n")
                (cwd_path / "http.log").write_text(json.dumps(ZEEK_HTTP_RECORD_NORMAL) + "\n")
                return ToolResult(
                    tool="zeek", command=[name] + args, returncode=0,
                    stdout="", stderr="", elapsed_seconds=2.0, success=True,
                )
            return ToolResult(
                tool=name, command=[name] + args, returncode=1,
                stdout="", stderr="not found", elapsed_seconds=0.0, success=False,
            )

        with (
            patch("bluetool.modules.network.check_tool", side_effect=mock_check_tool),
            patch("bluetool.modules.network.get_tool_version", side_effect=mock_get_version),
            patch("bluetool.modules.network.run_tool", side_effect=mock_run_tool),
        ):
            findings, errors, versions = run_network_analysis(SAMPLE_PCAP, config)

        # Suricata not installed -> error; Zeek produces 5 findings (one from each log)
        assert any("suricata" in e for e in errors)
        assert len(findings) == 5
        assert versions["zeek"] == "zeek version 6.0.2"

        # Verify different severity levels
        severities = {f.severity for f in findings}
        assert Severity.INFO in severities     # conn + dns + http
        assert Severity.LOW in severities      # weird
        assert Severity.MEDIUM in severities   # notice

    def test_both_tools_installed(self, config: BlueToolConfig):
        """Both tools installed, both produce findings."""

        def mock_check_tool(name):
            return True

        def mock_get_version(name, flag="--version"):
            return f"{name} v1.0.0"

        def mock_run_tool(name, args, timeout=300, cwd=None, stdin_data=None):
            from bluetool.core.runner import ToolResult
            if name == "suricata":
                log_dir = args[args.index("-l") + 1]
                eve_path = Path(log_dir) / "eve.json"
                eve_path.write_text(SURICATA_EVE_ALERT_SEV1 + "\n")
                return ToolResult(
                    tool="suricata", command=[name] + args, returncode=0,
                    stdout="", stderr="", elapsed_seconds=1.0, success=True,
                )
            elif name == "zeek" and cwd:
                cwd_path = Path(cwd)
                (cwd_path / "conn.log").write_text(json.dumps(ZEEK_CONN_RECORD) + "\n")
                (cwd_path / "notice.log").write_text(json.dumps(ZEEK_NOTICE_RECORD) + "\n")
                return ToolResult(
                    tool="zeek", command=[name] + args, returncode=0,
                    stdout="", stderr="", elapsed_seconds=1.5, success=True,
                )
            return ToolResult(
                tool=name, command=[name] + args, returncode=1,
                stdout="", stderr="", elapsed_seconds=0.0, success=False,
            )

        with (
            patch("bluetool.modules.network.check_tool", side_effect=mock_check_tool),
            patch("bluetool.modules.network.get_tool_version", side_effect=mock_get_version),
            patch("bluetool.modules.network.run_tool", side_effect=mock_run_tool),
        ):
            findings, errors, versions = run_network_analysis(SAMPLE_PCAP, config)

        # 1 suricata + 2 zeek = 3 findings, no errors
        assert len(findings) == 3
        assert len(errors) == 0
        assert "suricata" in versions
        assert "zeek" in versions

    def test_suricata_nonzero_exit_still_parses_eve(self, config: BlueToolConfig):
        """Even if suricata exits non-zero, we still parse partial eve.json output."""

        def mock_check_tool(name):
            return name == "suricata"

        def mock_get_version(name, flag="--version"):
            return "Suricata 7.0.3"

        def mock_run_tool(name, args, timeout=300, cwd=None, stdin_data=None):
            from bluetool.core.runner import ToolResult
            if name == "suricata":
                log_dir = args[args.index("-l") + 1]
                eve_path = Path(log_dir) / "eve.json"
                eve_path.write_text(SURICATA_EVE_ALERT_SEV3 + "\n")
                return ToolResult(
                    tool="suricata", command=[name] + args, returncode=1,
                    stdout="", stderr="Error: something went wrong",
                    elapsed_seconds=0.5, success=False,
                )
            return ToolResult(
                tool=name, command=[name] + args, returncode=1,
                stdout="", stderr="", elapsed_seconds=0.0, success=False,
            )

        with (
            patch("bluetool.modules.network.check_tool", side_effect=mock_check_tool),
            patch("bluetool.modules.network.get_tool_version", side_effect=mock_get_version),
            patch("bluetool.modules.network.run_tool", side_effect=mock_run_tool),
        ):
            findings, errors, versions = run_network_analysis(SAMPLE_PCAP, config)

        # Should still get the finding from the partial eve.json
        suricata_findings = [f for f in findings if f.tool == "suricata"]
        assert len(suricata_findings) == 1
        assert suricata_findings[0].severity == Severity.MEDIUM
        # Error about the non-zero exit code
        assert any("suricata exited with code 1" in e for e in errors)

    def test_rules_dir_passed_to_suricata(self, config: BlueToolConfig):
        """When rules_dir is supplied, -S flag is passed to suricata."""
        captured_args: list[list[str]] = []

        def mock_check_tool(name):
            return name == "suricata"

        def mock_get_version(name, flag="--version"):
            return "Suricata 7.0.3"

        def mock_run_tool(name, args, timeout=300, cwd=None, stdin_data=None):
            from bluetool.core.runner import ToolResult
            captured_args.append(args)
            if name == "suricata":
                # Create empty eve.json
                log_dir = args[args.index("-l") + 1]
                Path(log_dir, "eve.json").write_text("")
                return ToolResult(
                    tool="suricata", command=[name] + args, returncode=0,
                    stdout="", stderr="", elapsed_seconds=0.5, success=True,
                )
            return ToolResult(
                tool=name, command=[name] + args, returncode=1,
                stdout="", stderr="", elapsed_seconds=0.0, success=False,
            )

        with (
            patch("bluetool.modules.network.check_tool", side_effect=mock_check_tool),
            patch("bluetool.modules.network.get_tool_version", side_effect=mock_get_version),
            patch("bluetool.modules.network.run_tool", side_effect=mock_run_tool),
        ):
            run_network_analysis(SAMPLE_PCAP, config, rules_dir="/opt/rules")

        # The first call should have -S
        suricata_args = captured_args[0]
        assert "-S" in suricata_args
        idx = suricata_args.index("-S")
        assert "rules" in suricata_args[idx + 1]

    def test_temp_dirs_cleaned_up(self, config: BlueToolConfig):
        """Temp directories are cleaned up after analysis."""
        created_dirs: list[str] = []

        def mock_check_tool(name):
            return True

        def mock_get_version(name, flag="--version"):
            return f"{name} v1"

        def mock_run_tool(name, args, timeout=300, cwd=None, stdin_data=None):
            from bluetool.core.runner import ToolResult
            if name == "suricata":
                log_dir = args[args.index("-l") + 1]
                created_dirs.append(log_dir)
                Path(log_dir, "eve.json").write_text("")
            elif name == "zeek" and cwd:
                created_dirs.append(cwd)
            return ToolResult(
                tool=name, command=[name] + args, returncode=0,
                stdout="", stderr="", elapsed_seconds=0.1, success=True,
            )

        with (
            patch("bluetool.modules.network.check_tool", side_effect=mock_check_tool),
            patch("bluetool.modules.network.get_tool_version", side_effect=mock_get_version),
            patch("bluetool.modules.network.run_tool", side_effect=mock_run_tool),
        ):
            run_network_analysis(SAMPLE_PCAP, config)

        # Temp dirs should have been cleaned up
        assert len(created_dirs) == 2
        for d in created_dirs:
            assert not Path(d).exists(), f"Temp dir was not cleaned up: {d}"

    def test_config_tool_paths_respected(self, config: BlueToolConfig):
        """Tool binary names from config.tool_paths are used."""
        config.tool_paths["suricata"] = "/opt/bin/suricata-custom"
        config.tool_paths["zeek"] = "/opt/bin/zeek-custom"

        check_calls: list[str] = []

        def mock_check_tool(name):
            check_calls.append(name)
            return False

        with patch("bluetool.modules.network.check_tool", side_effect=mock_check_tool):
            run_network_analysis(SAMPLE_PCAP, config)

        assert "/opt/bin/suricata-custom" in check_calls
        assert "/opt/bin/zeek-custom" in check_calls


# ===========================================================================
# Finding attribute tests
# ===========================================================================

class TestFindingAttributes:
    """Verify Finding objects have correct attributes."""

    def test_suricata_finding_has_fingerprint(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(SURICATA_EVE_ALERT_SEV1 + "\n")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        assert findings[0].fingerprint  # non-empty string

    def test_suricata_finding_to_dict(self, tmp_path: Path):
        eve = tmp_path / "eve.json"
        eve.write_text(SURICATA_EVE_ALERT_SEV1 + "\n")

        findings = _parse_suricata_eve(eve, SAMPLE_PCAP)
        d = findings[0].to_dict()
        assert d["tool"] == "suricata"
        assert d["severity"] == "critical"
        assert d["finding_type"] == "network_alert"
        assert "fingerprint" in d

    def test_zeek_notice_finding_to_dict(self):
        findings = _parse_zeek_notice_log([ZEEK_NOTICE_RECORD], SAMPLE_PCAP)
        d = findings[0].to_dict()
        assert d["tool"] == "zeek"
        assert d["severity"] == "medium"
        assert d["finding_type"] == "network_alert"
