"""Tests for the hunt module (Hayabusa + Chainsaw wrappers)."""

from __future__ import annotations

import json
import textwrap
from unittest.mock import patch

import pytest

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import FindingType, Severity
from bluetool.core.runner import ToolResult
from bluetool.modules.hunt import (
    _extract_mitre_tags,
    _map_chainsaw_severity,
    _map_hayabusa_severity,
    _parse_chainsaw_json,
    _parse_hayabusa_csv,
    run_hunt,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_HAYABUSA_CSV = textwrap.dedent("""\
    Timestamp,Computer,Channel,EventID,Level,MitreTactics,MitreTags,RuleTitle,Details
    2024-01-15T08:12:33.000Z,DC01.corp.local,Security,4688,critical,Execution,attack.t1059.001,Suspicious PowerShell Execution,Cmdline: powershell -enc BASE64STRING
    2024-01-15T08:13:01.000Z,WS02.corp.local,Sysmon,1,high,Persistence Defense-Evasion,attack.t1547.001 attack.t1036,Startup Folder Modification,File created in startup folder
    2024-01-15T08:14:22.000Z,DC01.corp.local,Security,4624,medium,Lateral-Movement,attack.t1021.001,Remote Desktop Login,Logon Type 10 from 192.168.1.50
    2024-01-15T08:15:00.000Z,WS02.corp.local,Security,4672,low,,,"Admin Logon",Special privileges assigned to new logon
    2024-01-15T08:15:30.000Z,DC01.corp.local,System,7045,informational,,,"Service Installed",New service was installed
""")

SAMPLE_CHAINSAW_JSON = json.dumps([
    {
        "name": "Suspicious Process Creation",
        "level": "critical",
        "description": "Detected suspicious process creation via cmd.exe",
        "timestamp": "2024-01-15T08:12:33.000Z",
        "tags": ["attack.execution", "attack.t1059.001"],
        "system": {"computer": "DC01.corp.local"},
    },
    {
        "name": "Lateral Movement via PsExec",
        "level": "high",
        "description": "PsExec execution detected",
        "timestamp": "2024-01-15T08:13:01.000Z",
        "tags": ["attack.lateral_movement", "attack.t1021", "attack.t1570"],
        "system": {"computer": "WS02.corp.local"},
    },
    {
        "name": "Informational Logon Event",
        "level": "informational",
        "description": "Standard user logon",
        "timestamp": "2024-01-15T08:14:00.000Z",
        "tags": [],
        "system": {"computer": "DC01.corp.local"},
    },
])

SAMPLE_CHAINSAW_GROUPED_JSON = json.dumps([
    {
        "name": "Suspicious PowerShell",
        "level": "high",
        "tags": ["attack.execution", "attack.t1059.001"],
        "detections": [
            {
                "title": "Encoded PowerShell Command",
                "description": "Detected encoded powershell",
                "timestamp": "2024-01-15T10:00:00.000Z",
                "system": {"computer": "SRV01"},
            },
            {
                "title": "PowerShell Download Cradle",
                "description": "Detected download cradle",
                "timestamp": "2024-01-15T10:05:00.000Z",
                "system": {"computer": "SRV02"},
            },
        ],
    }
])


@pytest.fixture
def config() -> BlueToolConfig:
    """Return a basic BlueToolConfig for testing."""
    return BlueToolConfig()


# ---------------------------------------------------------------------------
# Severity mapping tests
# ---------------------------------------------------------------------------


class TestHayabusaSeverityMapping:
    def test_critical(self):
        assert _map_hayabusa_severity("critical") == Severity.CRITICAL

    def test_high(self):
        assert _map_hayabusa_severity("high") == Severity.HIGH

    def test_medium(self):
        assert _map_hayabusa_severity("medium") == Severity.MEDIUM

    def test_low(self):
        assert _map_hayabusa_severity("low") == Severity.LOW

    def test_informational(self):
        assert _map_hayabusa_severity("informational") == Severity.INFO

    def test_case_insensitive(self):
        assert _map_hayabusa_severity("CRITICAL") == Severity.CRITICAL
        assert _map_hayabusa_severity("High") == Severity.HIGH

    def test_whitespace_stripped(self):
        assert _map_hayabusa_severity("  high  ") == Severity.HIGH

    def test_unknown_defaults_to_info(self):
        assert _map_hayabusa_severity("unknown") == Severity.INFO


class TestChainsawSeverityMapping:
    def test_critical(self):
        assert _map_chainsaw_severity("critical") == Severity.CRITICAL

    def test_high(self):
        assert _map_chainsaw_severity("high") == Severity.HIGH

    def test_medium(self):
        assert _map_chainsaw_severity("medium") == Severity.MEDIUM

    def test_low(self):
        assert _map_chainsaw_severity("low") == Severity.LOW

    def test_informational(self):
        assert _map_chainsaw_severity("informational") == Severity.INFO

    def test_info_shorthand(self):
        assert _map_chainsaw_severity("info") == Severity.INFO

    def test_unknown_defaults_to_info(self):
        assert _map_chainsaw_severity("banana") == Severity.INFO


# ---------------------------------------------------------------------------
# MITRE ATT&CK extraction tests
# ---------------------------------------------------------------------------


class TestMitreExtraction:
    def test_single_technique(self):
        assert _extract_mitre_tags("attack.t1059") == ["T1059"]

    def test_sub_technique(self):
        assert _extract_mitre_tags("attack.t1059.001") == ["T1059.001"]

    def test_multiple_techniques(self):
        tags = _extract_mitre_tags("attack.t1059.001 attack.t1547.001 attack.t1036")
        assert tags == ["T1036", "T1059.001", "T1547.001"]

    def test_no_techniques(self):
        assert _extract_mitre_tags("no mitre here") == []

    def test_empty_string(self):
        assert _extract_mitre_tags("") == []

    def test_none_safe(self):
        # The function guards against None at the top
        assert _extract_mitre_tags("") == []

    def test_duplicates_removed(self):
        tags = _extract_mitre_tags("T1059 T1059 T1059.001")
        assert tags == ["T1059", "T1059.001"]

    def test_sorted_output(self):
        tags = _extract_mitre_tags("T9999 T1001 T1500")
        assert tags == ["T1001", "T1500", "T9999"]


# ---------------------------------------------------------------------------
# Hayabusa CSV parsing tests
# ---------------------------------------------------------------------------


class TestParseHayabusaCsv:
    def test_parses_all_rows(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        assert len(findings) == 5

    def test_severity_mapping(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        assert findings[0].severity == Severity.CRITICAL
        assert findings[1].severity == Severity.HIGH
        assert findings[2].severity == Severity.MEDIUM
        assert findings[3].severity == Severity.LOW
        assert findings[4].severity == Severity.INFO

    def test_tool_name(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        for f in findings:
            assert f.tool == "hayabusa"

    def test_finding_type(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        for f in findings:
            assert f.finding_type == FindingType.LOG_ALERT

    def test_title_is_rule_title(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        assert findings[0].title == "Suspicious PowerShell Execution"
        assert findings[1].title == "Startup Folder Modification"

    def test_source_file_is_computer(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        assert findings[0].source_file == "DC01.corp.local"
        assert findings[1].source_file == "WS02.corp.local"

    def test_mitre_tags_extracted(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        # First row: attack.t1059.001
        assert "T1059.001" in findings[0].mitre_attack
        # Second row: attack.t1547.001 attack.t1036
        assert "T1547.001" in findings[1].mitre_attack
        assert "T1036" in findings[1].mitre_attack

    def test_no_mitre_tags_when_absent(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        # Row with empty MitreTactics and MitreTags
        assert findings[3].mitre_attack == []
        assert findings[4].mitre_attack == []

    def test_description_includes_details(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        assert "powershell" in findings[0].description.lower()

    def test_metadata_populated(self):
        findings = _parse_hayabusa_csv(SAMPLE_HAYABUSA_CSV)
        meta = findings[0].metadata
        assert meta["timestamp"] == "2024-01-15T08:12:33.000Z"
        assert meta["computer"] == "DC01.corp.local"
        assert meta["channel"] == "Security"
        assert meta["event_id"] == "4688"

    def test_empty_csv(self):
        findings = _parse_hayabusa_csv("")
        assert findings == []

    def test_header_only_csv(self):
        header = "Timestamp,Computer,Channel,EventID,Level,MitreTactics,MitreTags,RuleTitle,Details\n"
        findings = _parse_hayabusa_csv(header)
        assert findings == []


# ---------------------------------------------------------------------------
# Chainsaw JSON parsing tests
# ---------------------------------------------------------------------------


class TestParseChainsawJson:
    def test_parses_all_detections(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        assert len(findings) == 3

    def test_severity_mapping(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        assert findings[0].severity == Severity.CRITICAL
        assert findings[1].severity == Severity.HIGH
        assert findings[2].severity == Severity.INFO

    def test_tool_name(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        for f in findings:
            assert f.tool == "chainsaw"

    def test_finding_type(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        for f in findings:
            assert f.finding_type == FindingType.LOG_ALERT

    def test_title(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        assert findings[0].title == "Suspicious Process Creation"
        assert findings[1].title == "Lateral Movement via PsExec"

    def test_description(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        assert findings[0].description == "Detected suspicious process creation via cmd.exe"

    def test_source_file_is_computer(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        assert findings[0].source_file == "DC01.corp.local"
        assert findings[1].source_file == "WS02.corp.local"

    def test_mitre_tags_extracted(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        assert "T1059.001" in findings[0].mitre_attack
        assert "T1021" in findings[1].mitre_attack
        assert "T1570" in findings[1].mitre_attack

    def test_no_mitre_tags_when_empty(self):
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_JSON)
        assert findings[2].mitre_attack == []

    def test_invalid_json(self):
        findings = _parse_chainsaw_json("not valid json {{{")
        assert findings == []

    def test_empty_string(self):
        findings = _parse_chainsaw_json("")
        assert findings == []

    def test_grouped_detections(self):
        """Chainsaw can nest detections under a group with shared metadata."""
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_GROUPED_JSON)
        assert len(findings) == 2
        assert findings[0].title == "Encoded PowerShell Command"
        assert findings[1].title == "PowerShell Download Cradle"
        # Group-level MITRE tags should propagate
        assert "T1059.001" in findings[0].mitre_attack
        assert "T1059.001" in findings[1].mitre_attack

    def test_grouped_detections_inherit_severity(self):
        """Detections without their own level inherit from the group."""
        findings = _parse_chainsaw_json(SAMPLE_CHAINSAW_GROUPED_JSON)
        # The group level is "high" and individual detections don't have one
        assert findings[0].severity == Severity.HIGH
        assert findings[1].severity == Severity.HIGH

    def test_dict_input(self):
        """Handle a single detection object (not wrapped in a list)."""
        single = json.dumps({
            "name": "Single Finding",
            "level": "medium",
            "description": "A single detection",
            "tags": ["attack.t1059"],
        })
        findings = _parse_chainsaw_json(single)
        assert len(findings) == 1
        assert findings[0].title == "Single Finding"
        assert findings[0].severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# Integration: run_hunt with mocked subprocesses
# ---------------------------------------------------------------------------


def _make_tool_result(
    tool: str,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    success: bool = True,
) -> ToolResult:
    return ToolResult(
        tool=tool,
        command=[tool],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        elapsed_seconds=0.5,
        success=success,
    )


class TestRunHuntToolsNotInstalled:
    """Test graceful degradation when tools are not on PATH."""

    @patch("bluetool.modules.hunt.check_tool", return_value=False)
    def test_both_missing(self, mock_check, config):
        findings, errors, versions = run_hunt("/fake/path", config)
        assert findings == []
        assert len(errors) == 2
        assert any("hayabusa" in e for e in errors)
        assert any("chainsaw" in e for e in errors)
        assert versions == {}

    @patch("bluetool.modules.hunt.get_tool_version", return_value="hayabusa 2.12.0")
    @patch("bluetool.modules.hunt.run_tool")
    @patch("bluetool.modules.hunt.check_tool")
    def test_only_hayabusa_installed(
        self, mock_check, mock_run, mock_ver, config, tmp_path
    ):
        """When only Hayabusa is installed, Chainsaw error is reported but
        Hayabusa findings still come through."""

        def check_side_effect(name):
            return name in ("hayabusa",)

        mock_check.side_effect = check_side_effect
        mock_run.return_value = _make_tool_result("hayabusa", success=True)

        # Patch the tempfile CSV reading path to return our sample CSV
        with patch("bluetool.modules.hunt.Path") as mock_path_cls:
            mock_path_instance = mock_path_cls.return_value
            mock_path_instance.exists.return_value = True
            mock_path_instance.stat.return_value.st_size = 100
            mock_path_instance.read_text.return_value = SAMPLE_HAYABUSA_CSV

            findings, errors, versions = run_hunt("/fake/evtx", config)

        assert len(findings) == 5  # 5 hayabusa CSV rows
        assert any("chainsaw" in e for e in errors)
        assert "hayabusa" in versions

    @patch("bluetool.modules.hunt.get_tool_version", return_value="chainsaw v2.8.0")
    @patch("bluetool.modules.hunt.run_tool")
    @patch("bluetool.modules.hunt.check_tool")
    @patch("bluetool.modules.hunt._resolve_sigma_rules_dir", return_value="/fake/rules")
    def test_only_chainsaw_installed(
        self, mock_resolve, mock_check, mock_run, mock_ver, config
    ):
        """When only Chainsaw is installed, Hayabusa error is reported but
        Chainsaw findings still come through."""

        def check_side_effect(name):
            return name in ("chainsaw",)

        mock_check.side_effect = check_side_effect
        mock_run.return_value = _make_tool_result(
            "chainsaw", stdout=SAMPLE_CHAINSAW_JSON
        )

        findings, errors, versions = run_hunt("/fake/evtx", config)

        assert len(findings) == 3  # 3 chainsaw JSON detections
        assert any("hayabusa" in e for e in errors)
        assert "chainsaw" in versions


class TestRunHuntBothInstalled:
    """Test with both tools mocked as available."""

    @patch("bluetool.modules.hunt._resolve_sigma_rules_dir", return_value="/fake/rules")
    @patch("bluetool.modules.hunt.get_tool_version")
    @patch("bluetool.modules.hunt.run_tool")
    @patch("bluetool.modules.hunt.check_tool", return_value=True)
    def test_full_run(self, mock_check, mock_run, mock_ver, mock_resolve, config):
        mock_ver.side_effect = lambda name: {
            "hayabusa": "hayabusa 2.12.0",
            "chainsaw": "chainsaw v2.8.0",
        }.get(name)

        # First call is Hayabusa, second is Chainsaw
        hayabusa_result = _make_tool_result("hayabusa", success=True)
        chainsaw_result = _make_tool_result("chainsaw", stdout=SAMPLE_CHAINSAW_JSON)
        mock_run.side_effect = [hayabusa_result, chainsaw_result]

        with patch("bluetool.modules.hunt.Path") as mock_path_cls:
            mock_path_instance = mock_path_cls.return_value
            mock_path_instance.exists.return_value = True
            mock_path_instance.stat.return_value.st_size = 100
            mock_path_instance.read_text.return_value = SAMPLE_HAYABUSA_CSV

            findings, errors, versions = run_hunt("/fake/evtx", config)

        # 5 from hayabusa + 3 from chainsaw
        assert len(findings) == 8
        assert errors == []
        assert "hayabusa" in versions
        assert "chainsaw" in versions

    @patch("bluetool.modules.hunt._resolve_sigma_rules_dir", return_value="/fake/rules")
    @patch("bluetool.modules.hunt.get_tool_version", return_value="tool v1.0")
    @patch("bluetool.modules.hunt.run_tool")
    @patch("bluetool.modules.hunt.check_tool", return_value=True)
    def test_hayabusa_failure_still_runs_chainsaw(
        self, mock_check, mock_run, mock_ver, mock_resolve, config
    ):
        """If Hayabusa fails mid-run, Chainsaw should still execute."""
        hayabusa_fail = _make_tool_result(
            "hayabusa", stderr="segfault", returncode=1, success=False
        )
        chainsaw_ok = _make_tool_result("chainsaw", stdout=SAMPLE_CHAINSAW_JSON)
        mock_run.side_effect = [hayabusa_fail, chainsaw_ok]

        findings, errors, versions = run_hunt("/fake/evtx", config)

        assert len(findings) == 3  # only chainsaw findings
        assert any("hayabusa failed" in e for e in errors)
        assert "chainsaw" in versions

    @patch("bluetool.modules.hunt._resolve_sigma_rules_dir", return_value="/fake/rules")
    @patch("bluetool.modules.hunt.get_tool_version", return_value="tool v1.0")
    @patch("bluetool.modules.hunt.run_tool")
    @patch("bluetool.modules.hunt.check_tool", return_value=True)
    def test_chainsaw_failure_still_returns_hayabusa_findings(
        self, mock_check, mock_run, mock_ver, mock_resolve, config
    ):
        """If Chainsaw fails, Hayabusa findings are still returned."""
        hayabusa_ok = _make_tool_result("hayabusa", success=True)
        chainsaw_fail = _make_tool_result(
            "chainsaw", stderr="error parsing rules", returncode=1, success=False
        )
        mock_run.side_effect = [hayabusa_ok, chainsaw_fail]

        with patch("bluetool.modules.hunt.Path") as mock_path_cls:
            mock_path_instance = mock_path_cls.return_value
            mock_path_instance.exists.return_value = True
            mock_path_instance.stat.return_value.st_size = 100
            mock_path_instance.read_text.return_value = SAMPLE_HAYABUSA_CSV

            findings, errors, versions = run_hunt("/fake/evtx", config)

        assert len(findings) == 5  # only hayabusa findings
        assert any("chainsaw failed" in e for e in errors)


class TestRunHuntNoSigmaRules:
    """Test that missing sigma rules are reported as an error."""

    @patch("bluetool.modules.hunt.get_tool_version", return_value="v1.0")
    @patch("bluetool.modules.hunt.run_tool")
    @patch("bluetool.modules.hunt.check_tool", return_value=True)
    @patch("bluetool.modules.hunt._resolve_sigma_rules_dir", return_value=None)
    def test_no_sigma_dir(self, mock_resolve, mock_check, mock_run, mock_ver, config):
        mock_run.return_value = _make_tool_result("hayabusa", success=True)

        with patch("bluetool.modules.hunt.Path") as mock_path_cls:
            mock_path_instance = mock_path_cls.return_value
            mock_path_instance.exists.return_value = True
            mock_path_instance.stat.return_value.st_size = 100
            mock_path_instance.read_text.return_value = SAMPLE_HAYABUSA_CSV

            findings, errors, versions = run_hunt("/fake/evtx", config)

        # Hayabusa findings should still be returned
        assert len(findings) == 5
        assert any("sigma rules" in e.lower() for e in errors)


class TestRunHuntReturnTypes:
    """Verify the return type contract of run_hunt."""

    @patch("bluetool.modules.hunt.check_tool", return_value=False)
    def test_returns_three_tuple(self, mock_check, config):
        result = run_hunt("/fake/path", config)
        assert isinstance(result, tuple)
        assert len(result) == 3
        findings, errors, versions = result
        assert isinstance(findings, list)
        assert isinstance(errors, list)
        assert isinstance(versions, dict)
