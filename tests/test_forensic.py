"""Tests for the forensic analysis module."""

from __future__ import annotations

import json

import pytest

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import FindingType, Severity
from bluetool.core.runner import ToolResult
from bluetool.modules.forensic import (
    SUSPICIOUS_PROCESS_NAMES,
    _is_suspicious_name,
    _parse_cmdline,
    _parse_malfind,
    _parse_netscan,
    _parse_osquery_processes,
    _parse_osquery_ports,
    _parse_pslist,
    _parse_vol_table,
    run_forensic_analysis,
)

# ---------------------------------------------------------------------------
# Sample tool outputs
# ---------------------------------------------------------------------------

SAMPLE_PSLIST_OUTPUT = """\
Volatility 3 Framework 2.5.0

PID	PPID	ImageFileName	Offset(V)	Threads	Handles	SessionId	Wow64	CreateTime	ExitTime
4	0	System	0xfa8000c7e040	104	512	N/A	False	2023-01-15 08:00:00.000000	N/A
312	4	smss.exe	0xfa8001a3f900	2	29	N/A	False	2023-01-15 08:00:01.000000	N/A
400	312	csrss.exe	0xfa8001f4b060	10	462	0	False	2023-01-15 08:00:05.000000	N/A
1284	400	explorer.exe	0xfa80023ab060	30	756	1	False	2023-01-15 08:01:00.000000	N/A
6660	1284	mimikatz.exe	0xfa80028cd060	3	85	1	False	2023-01-15 09:15:23.000000	N/A
7788	1284	procdump.exe	0xfa80028ef060	2	42	1	False	2023-01-15 09:16:00.000000	N/A
9000	1284	notepad.exe	0xfa80029ab060	1	30	1	False	2023-01-15 09:20:00.000000	N/A
"""

SAMPLE_NETSCAN_OUTPUT = """\
Volatility 3 Framework 2.5.0

Offset	Proto	LocalAddr	LocalPort	ForeignAddr	ForeignPort	State	PID	Owner
0xfa800200a360	TCPv4	10.0.0.5	49152	10.0.0.1	443	ESTABLISHED	1284	explorer.exe
0xfa800210b480	TCPv4	10.0.0.5	4444	192.168.1.100	54321	ESTABLISHED	6660	mimikatz.exe
0xfa800220c590	TCPv4	10.0.0.5	80	0.0.0.0	0	LISTENING	4	System
0xfa800230d6a0	TCPv4	10.0.0.5	31337	10.10.10.10	9999	ESTABLISHED	7788	procdump.exe
"""

SAMPLE_MALFIND_OUTPUT = """\
Volatility 3 Framework 2.5.0

PID	Process	Start VPN	End VPN	Tag	Protection	CommitCharge	PrivateMemory	File output	Hexdump	Disasm
6660	mimikatz.exe	0x400000	0x401000	VadS	PAGE_EXECUTE_READWRITE	1	1	Disabled	4d5a9000	MZ...
7788	procdump.exe	0x7f0000	0x7f1000	VadS	PAGE_EXECUTE_READWRITE	1	1	Disabled	4d5a9000	MZ...
"""

SAMPLE_CMDLINE_OUTPUT = """\
Volatility 3 Framework 2.5.0

PID	Process	Args
4	System
1284	explorer.exe	C:\\Windows\\explorer.exe
6660	mimikatz.exe	mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords"
9000	notepad.exe	notepad.exe C:\\Users\\admin\\notes.txt
9500	cmd.exe	cmd.exe /c lazagne.exe all
"""

SAMPLE_OSQUERY_PROCESSES_JSON = json.dumps([
    {"pid": "1234", "name": "evil_loader", "path": "", "on_disk": "0"},
    {"pid": "5678", "name": "hidden_miner", "path": "/tmp/.hidden", "on_disk": "0"},
])

SAMPLE_OSQUERY_PORTS_JSON = json.dumps([
    {"pid": "1234", "port": "4444", "address": "0.0.0.0", "protocol": "6"},
    {"pid": "5678", "port": "80", "address": "0.0.0.0", "protocol": "6"},
    {"pid": "9012", "port": "31337", "address": "0.0.0.0", "protocol": "6"},
])

SAMPLE_OSQUERY_USERS_JSON = json.dumps([
    {"uid": "0", "user": "root", "host": "localhost", "time": "1674000000"},
])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_config() -> BlueToolConfig:
    return BlueToolConfig()


def _make_tool_result(
    tool: str = "vol",
    stdout: str = "",
    stderr: str = "",
    success: bool = True,
    returncode: int = 0,
) -> ToolResult:
    return ToolResult(
        tool=tool,
        command=[tool],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        elapsed_seconds=0.1,
        success=success,
    )


# ===================================================================
# Unit tests: Volatility table parser
# ===================================================================


class TestVolTableParser:
    def test_parse_pslist_rows(self):
        rows = _parse_vol_table(SAMPLE_PSLIST_OUTPUT)
        # We should get 7 data rows (System, smss, csrss, explorer,
        # mimikatz, procdump, notepad).
        assert len(rows) == 7
        # Check first row
        assert rows[0]["PID"] == "4"
        assert rows[0]["ImageFileName"] == "System"

    def test_parse_empty_input(self):
        rows = _parse_vol_table("")
        assert rows == []

    def test_parse_header_only(self):
        rows = _parse_vol_table("PID\tName\n")
        assert rows == []


# ===================================================================
# Unit tests: pslist parsing
# ===================================================================


class TestParsePslist:
    def test_detects_mimikatz(self):
        findings = _parse_pslist(SAMPLE_PSLIST_OUTPUT, "/mem/dump.raw")
        names = [f.metadata["name"] for f in findings]
        assert "mimikatz.exe" in names

    def test_detects_procdump(self):
        findings = _parse_pslist(SAMPLE_PSLIST_OUTPUT, "/mem/dump.raw")
        names = [f.metadata["name"] for f in findings]
        assert "procdump.exe" in names

    def test_does_not_flag_benign(self):
        findings = _parse_pslist(SAMPLE_PSLIST_OUTPUT, "/mem/dump.raw")
        names = [f.metadata["name"] for f in findings]
        assert "notepad.exe" not in names
        assert "explorer.exe" not in names
        assert "System" not in names

    def test_severity_is_high(self):
        findings = _parse_pslist(SAMPLE_PSLIST_OUTPUT, "/mem/dump.raw")
        assert all(f.severity == Severity.HIGH for f in findings)

    def test_finding_type(self):
        findings = _parse_pslist(SAMPLE_PSLIST_OUTPUT, "/mem/dump.raw")
        assert all(f.finding_type == FindingType.FORENSIC_ARTIFACT for f in findings)

    def test_pid_in_metadata(self):
        findings = _parse_pslist(SAMPLE_PSLIST_OUTPUT, "/mem/dump.raw")
        for f in findings:
            assert "pid" in f.metadata
            assert f.metadata["pid"] != ""


# ===================================================================
# Unit tests: netscan parsing
# ===================================================================


class TestParseNetscan:
    def test_flags_port_4444(self):
        findings = _parse_netscan(SAMPLE_NETSCAN_OUTPUT, "/mem/dump.raw")
        ports_flagged = set()
        for f in findings:
            if f.metadata.get("local_port"):
                ports_flagged.add(f.metadata["local_port"])
            if f.metadata.get("foreign_port"):
                ports_flagged.add(f.metadata["foreign_port"])
        assert "4444" in ports_flagged

    def test_flags_port_31337(self):
        findings = _parse_netscan(SAMPLE_NETSCAN_OUTPUT, "/mem/dump.raw")
        local_ports = [f.metadata.get("local_port") for f in findings]
        assert "31337" in local_ports

    def test_does_not_flag_443(self):
        findings = _parse_netscan(SAMPLE_NETSCAN_OUTPUT, "/mem/dump.raw")
        # Port 443 is normal and should not be flagged.
        for f in findings:
            assert f.metadata.get("local_port") != "443" or f.metadata.get("foreign_port") != "443"

    def test_severity_is_medium(self):
        findings = _parse_netscan(SAMPLE_NETSCAN_OUTPUT, "/mem/dump.raw")
        assert all(f.severity == Severity.MEDIUM for f in findings)

    def test_finding_type_is_network_alert(self):
        findings = _parse_netscan(SAMPLE_NETSCAN_OUTPUT, "/mem/dump.raw")
        assert all(f.finding_type == FindingType.NETWORK_ALERT for f in findings)


# ===================================================================
# Unit tests: malfind parsing
# ===================================================================


class TestParseMalfind:
    def test_all_hits_are_findings(self):
        findings = _parse_malfind(SAMPLE_MALFIND_OUTPUT, "/mem/dump.raw")
        assert len(findings) == 2

    def test_severity_is_critical(self):
        findings = _parse_malfind(SAMPLE_MALFIND_OUTPUT, "/mem/dump.raw")
        assert all(f.severity == Severity.CRITICAL for f in findings)

    def test_contains_pid(self):
        findings = _parse_malfind(SAMPLE_MALFIND_OUTPUT, "/mem/dump.raw")
        pids = [f.metadata["pid"] for f in findings]
        assert "6660" in pids
        assert "7788" in pids

    def test_finding_type_is_forensic(self):
        findings = _parse_malfind(SAMPLE_MALFIND_OUTPUT, "/mem/dump.raw")
        assert all(f.finding_type == FindingType.FORENSIC_ARTIFACT for f in findings)

    def test_process_name_in_metadata(self):
        findings = _parse_malfind(SAMPLE_MALFIND_OUTPUT, "/mem/dump.raw")
        names = [f.metadata["name"] for f in findings]
        assert "mimikatz.exe" in names
        assert "procdump.exe" in names


# ===================================================================
# Unit tests: cmdline parsing
# ===================================================================


class TestParseCmdline:
    def test_flags_mimikatz_cmdline(self):
        findings = _parse_cmdline(SAMPLE_CMDLINE_OUTPUT, "/mem/dump.raw")
        names = [f.metadata["name"] for f in findings]
        assert "mimikatz.exe" in names

    def test_flags_lazagne_in_args(self):
        findings = _parse_cmdline(SAMPLE_CMDLINE_OUTPUT, "/mem/dump.raw")
        # cmd.exe running lazagne should be caught via args inspection.
        found_lazagne = any("lazagne" in f.metadata.get("args", "").lower() for f in findings)
        assert found_lazagne

    def test_does_not_flag_notepad(self):
        findings = _parse_cmdline(SAMPLE_CMDLINE_OUTPUT, "/mem/dump.raw")
        names = [f.metadata["name"] for f in findings]
        assert "notepad.exe" not in names


# ===================================================================
# Unit tests: suspicious process name detection
# ===================================================================


class TestSuspiciousNameDetection:
    @pytest.mark.parametrize(
        "name",
        [
            "mimikatz.exe",
            "MIMIKATZ.EXE",
            "procdump64.exe",
            "lazagne.exe",
            "rubeus.exe",
            "SeatBelt.exe",
            "SharpHound.exe",
            "bloodhound",
            "cobalt_strike",
            "beacon.dll",
            "meterpreter_reverse_tcp",
            "psexec.exe",
            "wce.exe",
            "gsecdump.exe",
            "fgdump.exe",
            "ncat.exe",
            "nc.exe",
            "powercat.ps1",
        ],
    )
    def test_suspicious_names_detected(self, name: str):
        assert _is_suspicious_name(name) is True

    @pytest.mark.parametrize(
        "name",
        [
            "explorer.exe",
            "notepad.exe",
            "svchost.exe",
            "System",
            "chrome.exe",
            "python.exe",
        ],
    )
    def test_benign_names_not_flagged(self, name: str):
        assert _is_suspicious_name(name) is False

    def test_suspicious_list_completeness(self):
        """Verify the list contains all expected entries."""
        expected = {
            "mimikatz", "procdump", "pwdump", "lazagne", "rubeus",
            "seatbelt", "sharphound", "bloodhound", "cobalt", "beacon",
            "meterpreter", "psexec", "wce", "gsecdump", "fgdump",
            "ncat", "nc.exe", "powercat",
        }
        assert set(SUSPICIOUS_PROCESS_NAMES) == expected


# ===================================================================
# Unit tests: OSQuery JSON parsing
# ===================================================================


class TestOsqueryProcessesParsing:
    def test_processes_not_on_disk(self):
        rows = json.loads(SAMPLE_OSQUERY_PROCESSES_JSON)
        findings = _parse_osquery_processes(rows, "/live")
        assert len(findings) == 2

    def test_severity_is_high(self):
        rows = json.loads(SAMPLE_OSQUERY_PROCESSES_JSON)
        findings = _parse_osquery_processes(rows, "/live")
        assert all(f.severity == Severity.HIGH for f in findings)

    def test_pid_in_metadata(self):
        rows = json.loads(SAMPLE_OSQUERY_PROCESSES_JSON)
        findings = _parse_osquery_processes(rows, "/live")
        pids = [f.metadata["pid"] for f in findings]
        assert "1234" in pids
        assert "5678" in pids

    def test_name_in_metadata(self):
        rows = json.loads(SAMPLE_OSQUERY_PROCESSES_JSON)
        findings = _parse_osquery_processes(rows, "/live")
        names = [f.metadata["name"] for f in findings]
        assert "evil_loader" in names
        assert "hidden_miner" in names

    def test_path_in_metadata(self):
        rows = json.loads(SAMPLE_OSQUERY_PROCESSES_JSON)
        findings = _parse_osquery_processes(rows, "/live")
        paths = [f.metadata["path"] for f in findings]
        assert "/tmp/.hidden" in paths

    def test_empty_list(self):
        findings = _parse_osquery_processes([], "/live")
        assert findings == []


class TestOsqueryPortsParsing:
    def test_flags_suspicious_port(self):
        rows = json.loads(SAMPLE_OSQUERY_PORTS_JSON)
        findings = _parse_osquery_ports(rows, "/live")
        ports = [f.metadata["port"] for f in findings]
        assert "4444" in ports
        assert "31337" in ports

    def test_does_not_flag_port_80(self):
        rows = json.loads(SAMPLE_OSQUERY_PORTS_JSON)
        findings = _parse_osquery_ports(rows, "/live")
        ports = [f.metadata["port"] for f in findings]
        assert "80" not in ports

    def test_severity_is_medium(self):
        rows = json.loads(SAMPLE_OSQUERY_PORTS_JSON)
        findings = _parse_osquery_ports(rows, "/live")
        assert all(f.severity == Severity.MEDIUM for f in findings)


# ===================================================================
# Integration tests: run_forensic_analysis with mocking
# ===================================================================


class TestRunForensicAnalysisBothToolsMissing:
    """When neither Volatility3 nor OSQuery is installed."""

    def test_returns_errors_for_missing_tools(self, mocker):
        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            return_value=False,
        )
        config = _make_config()
        findings, errors, versions = run_forensic_analysis(
            "/mem/dump.raw", config
        )
        assert len(findings) == 0
        assert len(errors) == 2  # one for vol, one for osquery
        assert any("volatility3" in e for e in errors)
        assert any("osquery" in e for e in errors)
        assert versions == {}

    def test_does_not_crash(self, mocker):
        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            return_value=False,
        )
        config = _make_config()
        # Should not raise any exception.
        run_forensic_analysis("/mem/dump.raw", config)


class TestRunForensicAnalysisVolatilityOnly:
    """When only Volatility3 is installed."""

    def _mock_check_tool(self, name: str) -> bool:
        return name == "vol"

    def _mock_run_tool(self, tool_name: str, args: list[str], **kwargs) -> ToolResult:
        if tool_name != "vol":
            return _make_tool_result(tool=tool_name, success=False, returncode=1)
        # Find which plugin is being run.
        for arg in args:
            if arg == "windows.pslist":
                return _make_tool_result(stdout=SAMPLE_PSLIST_OUTPUT)
            if arg == "windows.netscan":
                return _make_tool_result(stdout=SAMPLE_NETSCAN_OUTPUT)
            if arg == "windows.malfind":
                return _make_tool_result(stdout=SAMPLE_MALFIND_OUTPUT)
            if arg == "windows.cmdline":
                return _make_tool_result(stdout=SAMPLE_CMDLINE_OUTPUT)
        return _make_tool_result(stdout="")

    def test_volatility_findings_collected(self, mocker):
        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            side_effect=self._mock_check_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.run_tool",
            side_effect=self._mock_run_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.get_tool_version",
            return_value="Volatility 3 Framework 2.5.0",
        )
        config = _make_config()
        findings, errors, versions = run_forensic_analysis(
            "/mem/dump.raw", config
        )
        # We should have findings from all vol plugins.
        assert len(findings) > 0
        # Should have at least a CRITICAL from malfind and HIGH from pslist.
        severities = {f.severity for f in findings}
        assert Severity.CRITICAL in severities
        assert Severity.HIGH in severities
        # osquery should have an error since it's not installed.
        assert any("osquery" in e for e in errors)
        # versions should contain volatility3.
        assert "volatility3" in versions

    def test_profile_passed_to_vol(self, mocker):
        """When profile is provided it should appear in args."""
        captured_args: list[list[str]] = []

        def capture_run_tool(tool_name, args, **kwargs):
            captured_args.append(args)
            return _make_tool_result(stdout="PID\tName\n")

        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            side_effect=self._mock_check_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.run_tool",
            side_effect=capture_run_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.get_tool_version",
            return_value="Volatility 3 Framework 2.5.0",
        )
        config = _make_config()
        run_forensic_analysis("/mem/dump.raw", config, profile="Win10x64_19041")
        # Every vol call should contain --profile.
        for args in captured_args:
            assert "--profile" in args
            assert "Win10x64_19041" in args


class TestRunForensicAnalysisOsqueryOnly:
    """When only OSQuery is installed."""

    def _mock_check_tool(self, name: str) -> bool:
        return name == "osqueryi"

    def _mock_run_tool(self, tool_name: str, args: list[str], **kwargs) -> ToolResult:
        if tool_name != "osqueryi":
            return _make_tool_result(tool=tool_name, success=False, returncode=1)
        sql = args[-1] if args else ""
        if "on_disk" in sql:
            return _make_tool_result(
                tool="osqueryi", stdout=SAMPLE_OSQUERY_PROCESSES_JSON
            )
        if "listening_ports" in sql:
            return _make_tool_result(
                tool="osqueryi", stdout=SAMPLE_OSQUERY_PORTS_JSON
            )
        if "logged_in_users" in sql:
            return _make_tool_result(
                tool="osqueryi", stdout=SAMPLE_OSQUERY_USERS_JSON
            )
        return _make_tool_result(tool="osqueryi", stdout="[]")

    def test_osquery_findings_collected(self, mocker):
        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            side_effect=self._mock_check_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.run_tool",
            side_effect=self._mock_run_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.get_tool_version",
            return_value="osqueryi version 5.9.1",
        )
        config = _make_config()
        findings, errors, versions = run_forensic_analysis("/live", config)
        assert len(findings) > 0
        # processes not on disk -> HIGH
        assert any(f.severity == Severity.HIGH for f in findings)
        # suspicious ports -> MEDIUM
        assert any(f.severity == Severity.MEDIUM for f in findings)
        # volatility should be in errors.
        assert any("volatility3" in e for e in errors)
        # versions should contain osquery.
        assert "osquery" in versions

    def test_osquery_invalid_json_handled(self, mocker):
        """OSQuery returning non-JSON should produce an error, not crash."""

        def bad_run_tool(tool_name, args, **kwargs):
            return _make_tool_result(tool="osqueryi", stdout="NOT VALID JSON{{{")

        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            side_effect=self._mock_check_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.run_tool",
            side_effect=bad_run_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.get_tool_version",
            return_value="osqueryi version 5.9.1",
        )
        config = _make_config()
        findings, errors, versions = run_forensic_analysis("/live", config)
        # Should have JSON parse errors from osquery queries.
        json_errors = [e for e in errors if "invalid JSON" in e]
        assert len(json_errors) >= 1


class TestRunForensicAnalysisBothTools:
    """When both tools are installed and produce output."""

    def _mock_run_tool(self, tool_name: str, args: list[str], **kwargs) -> ToolResult:
        if tool_name == "vol":
            for arg in args:
                if arg == "windows.pslist":
                    return _make_tool_result(stdout=SAMPLE_PSLIST_OUTPUT)
                if arg == "windows.netscan":
                    return _make_tool_result(stdout=SAMPLE_NETSCAN_OUTPUT)
                if arg == "windows.malfind":
                    return _make_tool_result(stdout=SAMPLE_MALFIND_OUTPUT)
                if arg == "windows.cmdline":
                    return _make_tool_result(stdout=SAMPLE_CMDLINE_OUTPUT)
        if tool_name == "osqueryi":
            sql = args[-1] if args else ""
            if "on_disk" in sql:
                return _make_tool_result(
                    tool="osqueryi", stdout=SAMPLE_OSQUERY_PROCESSES_JSON
                )
            if "listening_ports" in sql:
                return _make_tool_result(
                    tool="osqueryi", stdout=SAMPLE_OSQUERY_PORTS_JSON
                )
            if "logged_in_users" in sql:
                return _make_tool_result(
                    tool="osqueryi", stdout=SAMPLE_OSQUERY_USERS_JSON
                )
        return _make_tool_result(stdout="")

    def test_combined_findings(self, mocker):
        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            return_value=True,
        )
        mocker.patch(
            "bluetool.modules.forensic.run_tool",
            side_effect=self._mock_run_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.get_tool_version",
            side_effect=lambda name: (
                "Volatility 3 Framework 2.5.0" if name == "vol"
                else "osqueryi version 5.9.1"
            ),
        )
        config = _make_config()
        findings, errors, versions = run_forensic_analysis(
            "/mem/dump.raw", config
        )
        # We should have findings from both tools.
        tools_found = {f.tool for f in findings}
        assert "volatility3" in tools_found
        assert "osquery" in tools_found
        # Both versions should be reported.
        assert "volatility3" in versions
        assert "osquery" in versions
        # Should have no errors (both tools are installed and succeed).
        assert errors == []

    def test_all_severity_levels_present(self, mocker):
        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            return_value=True,
        )
        mocker.patch(
            "bluetool.modules.forensic.run_tool",
            side_effect=self._mock_run_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.get_tool_version",
            return_value="test-version",
        )
        config = _make_config()
        findings, errors, versions = run_forensic_analysis(
            "/mem/dump.raw", config
        )
        severities = {f.severity for f in findings}
        # CRITICAL from malfind, HIGH from pslist + osquery processes,
        # MEDIUM from netscan + osquery ports.
        assert Severity.CRITICAL in severities
        assert Severity.HIGH in severities
        assert Severity.MEDIUM in severities


class TestVolatilityPluginFailure:
    """When a specific Volatility plugin fails but others succeed."""

    def _mock_run_tool(self, tool_name: str, args: list[str], **kwargs) -> ToolResult:
        for arg in args:
            if arg == "windows.pslist":
                return _make_tool_result(stdout=SAMPLE_PSLIST_OUTPUT)
            if arg == "windows.netscan":
                # Simulate this plugin failing.
                return _make_tool_result(
                    success=False, returncode=1, stderr="Error: unsupported"
                )
            if arg == "windows.malfind":
                return _make_tool_result(stdout=SAMPLE_MALFIND_OUTPUT)
            if arg == "windows.cmdline":
                return _make_tool_result(stdout=SAMPLE_CMDLINE_OUTPUT)
        return _make_tool_result(stdout="")

    def test_partial_failure_still_returns_findings(self, mocker):
        mocker.patch(
            "bluetool.modules.forensic.check_tool",
            return_value=True,
        )
        mocker.patch(
            "bluetool.modules.forensic.run_tool",
            side_effect=self._mock_run_tool,
        )
        mocker.patch(
            "bluetool.modules.forensic.get_tool_version",
            return_value="Volatility 3 Framework 2.5.0",
        )
        config = _make_config()
        findings, errors, versions = run_forensic_analysis(
            "/mem/dump.raw", config
        )
        # Should have findings from pslist, malfind, cmdline (not netscan).
        assert len(findings) > 0
        # Should have an error for netscan.
        netscan_errors = [e for e in errors if "netscan" in e]
        assert len(netscan_errors) == 1
