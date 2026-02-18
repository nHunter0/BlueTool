"""Tests for the scan module — YARA, ClamAV, and FLOSS wrappers."""

from __future__ import annotations

import pytest

from bluetool.core.config import BlueToolConfig
from bluetool.core.normalizer import Finding, FindingType, Severity
from bluetool.core.runner import ToolResult
from bluetool.modules.scan import (
    _parse_clamav_output,
    _parse_floss_output,
    _parse_yara_output,
    run_scan,
)


# ── Helpers ──────────────────────────────────────────────────────────────────

def _make_tool_result(
    tool: str,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    success: bool | None = None,
) -> ToolResult:
    """Build a ``ToolResult`` suitable for patching into ``run_tool``."""
    if success is None:
        success = returncode == 0
    return ToolResult(
        tool=tool,
        command=[tool],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        elapsed_seconds=0.1,
        success=success,
    )


@pytest.fixture()
def config() -> BlueToolConfig:
    """Return a default config."""
    return BlueToolConfig()


# ── YARA parsing ─────────────────────────────────────────────────────────────

SAMPLE_YARA_OUTPUT = """\
Trojan_Generic /tmp/samples/evil.exe
Ransomware_Locky /tmp/samples/ransom.bin
Miner_CoinHive /tmp/samples/miner.js
"""


class TestYaraParser:
    def test_parse_basic_matches(self):
        findings = _parse_yara_output(SAMPLE_YARA_OUTPUT)
        assert len(findings) == 3

    def test_finding_fields(self):
        findings = _parse_yara_output(SAMPLE_YARA_OUTPUT)
        f = findings[0]
        assert f.tool == "yara"
        assert f.finding_type == FindingType.MALWARE
        assert f.severity == Severity.HIGH
        assert "Trojan_Generic" in f.title
        assert f.source_file == "/tmp/samples/evil.exe"
        assert f.metadata["rule"] == "Trojan_Generic"

    def test_empty_output(self):
        assert _parse_yara_output("") == []
        assert _parse_yara_output("   \n\n  ") == []

    def test_single_word_lines_are_skipped(self):
        """Lines with only a rule name and no file path are skipped."""
        assert _parse_yara_output("OnlyRuleName\n") == []

    def test_file_path_with_spaces(self):
        output = "SomeRule /tmp/my samples/file with spaces.exe\n"
        findings = _parse_yara_output(output)
        assert len(findings) == 1
        assert findings[0].source_file == "/tmp/my samples/file with spaces.exe"


# ── ClamAV parsing ───────────────────────────────────────────────────────────

SAMPLE_CLAMAV_OUTPUT = """\
/tmp/samples/evil.exe: Win.Trojan.Agent-12345 FOUND
/tmp/samples/ransom.bin: Win.Ransom.Locky-6789 FOUND
/home/user/clean.txt: OK
"""


class TestClamavParser:
    def test_parse_infected_lines(self):
        findings = _parse_clamav_output(SAMPLE_CLAMAV_OUTPUT)
        # Only the lines ending with "FOUND" should produce findings; the OK
        # line is skipped.
        assert len(findings) == 2

    def test_finding_fields(self):
        findings = _parse_clamav_output(SAMPLE_CLAMAV_OUTPUT)
        f = findings[0]
        assert f.tool == "clamav"
        assert f.finding_type == FindingType.MALWARE
        assert f.severity == Severity.CRITICAL
        assert "Win.Trojan.Agent-12345" in f.title
        assert f.source_file == "/tmp/samples/evil.exe"
        assert f.metadata["malware_name"] == "Win.Trojan.Agent-12345"

    def test_empty_output(self):
        assert _parse_clamav_output("") == []

    def test_no_infections(self):
        clean_output = "/home/user/clean.txt: OK\n"
        assert _parse_clamav_output(clean_output) == []

    def test_path_with_colon(self):
        """Windows-style paths or paths containing colons are handled."""
        output = "C:\\Users\\admin\\bad.exe: Eicar-Signature FOUND\n"
        findings = _parse_clamav_output(output)
        assert len(findings) == 1
        assert findings[0].metadata["malware_name"] == "Eicar-Signature"


# ── FLOSS parsing ────────────────────────────────────────────────────────────

SAMPLE_FLOSS_OUTPUT = """\
FLOSS static analysis skipped (--no-static-strings)

FLOSS decoded 3 strings
http://evil.com/callback
cmd.exe /c whoami
powershell -enc ZW...

FLOSS extracted 2 stackstrings
CreateRemoteThread
VirtualAllocEx
"""


class TestFlossParser:
    def test_parse_decoded_and_stacked(self):
        findings = _parse_floss_output(SAMPLE_FLOSS_OUTPUT, "/tmp/suspect.exe")
        assert len(findings) == 5  # 3 decoded + 2 stackstrings

    def test_finding_fields_decoded(self):
        findings = _parse_floss_output(SAMPLE_FLOSS_OUTPUT, "/tmp/suspect.exe")
        f = findings[0]
        assert f.tool == "floss"
        assert f.finding_type == FindingType.SUSPICIOUS_FILE
        assert f.severity == Severity.MEDIUM
        assert "http://evil.com/callback" in f.title
        assert f.source_file == "/tmp/suspect.exe"
        assert f.metadata["string"] == "http://evil.com/callback"

    def test_finding_fields_stackstring(self):
        findings = _parse_floss_output(SAMPLE_FLOSS_OUTPUT, "/tmp/suspect.exe")
        # The last finding should be a stackstring
        f = findings[-1]
        assert "VirtualAllocEx" in f.title

    def test_empty_output(self):
        assert _parse_floss_output("", "/tmp/file.exe") == []

    def test_no_interesting_strings(self):
        output = "FLOSS static analysis skipped (--no-static-strings)\n\n"
        assert _parse_floss_output(output, "/tmp/file.exe") == []

    def test_section_ends_on_blank_line(self):
        output = (
            "FLOSS decoded 1 strings\n"
            "secret_string\n"
            "\n"
            "This line is not in a section and should be ignored.\n"
        )
        findings = _parse_floss_output(output, "/tmp/f.exe")
        assert len(findings) == 1
        assert findings[0].metadata["string"] == "secret_string"


# ── Integration: tools not installed ─────────────────────────────────────────

class TestToolsNotInstalled:
    """When tools are missing, run_scan must NOT crash — it records errors."""

    def test_all_tools_missing(self, mocker, config):
        mocker.patch(
            "bluetool.modules.scan.check_tool",
            return_value=False,
        )

        findings, errors, versions = run_scan("/tmp/target", config)

        assert findings == []
        assert len(errors) == 3  # one per tool
        assert versions == {}

    def test_only_yara_missing(self, mocker, config, tmp_path):
        """Only YARA is missing; ClamAV and FLOSS run normally (no matches)."""

        def _check(name):
            return name != "yara"

        mocker.patch("bluetool.modules.scan.check_tool", side_effect=_check)
        mocker.patch(
            "bluetool.modules.scan.get_tool_version",
            return_value="1.0.0",
        )
        mocker.patch(
            "bluetool.modules.scan.run_tool",
            return_value=_make_tool_result("stub", stdout=""),
        )

        findings, errors, versions = run_scan(str(tmp_path), config)

        # YARA should have produced exactly one error about not being installed
        yara_errors = [e for e in errors if "yara" in e.lower()]
        assert len(yara_errors) == 1
        # ClamAV and FLOSS should have run (versions populated)
        assert "clamav" in versions
        assert "floss" in versions

    def test_only_clamav_missing(self, mocker, config, tmp_path):
        def _check(name):
            return name != "clamscan"

        mocker.patch("bluetool.modules.scan.check_tool", side_effect=_check)
        mocker.patch(
            "bluetool.modules.scan.get_tool_version",
            return_value="1.0.0",
        )
        mocker.patch(
            "bluetool.modules.scan.run_tool",
            return_value=_make_tool_result("stub", stdout=""),
        )
        # Ensure a YARA rules dir exists so YARA does not short-circuit
        rules = tmp_path / "rules"
        rules.mkdir()

        findings, errors, versions = run_scan(
            str(tmp_path), config, rules_dir=str(rules)
        )

        clam_errors = [e for e in errors if "clamscan" in e.lower()]
        assert len(clam_errors) == 1
        assert "yara" in versions
        assert "floss" in versions


# ── Integration: run_scan with mock output ───────────────────────────────────

class TestRunScanWithMockOutput:
    """Full run_scan with all three tools mocked to return sample output."""

    def test_file_target(self, mocker, config, tmp_path):
        mocker.patch("bluetool.modules.scan.check_tool", return_value=True)
        mocker.patch(
            "bluetool.modules.scan.get_tool_version",
            return_value="4.2.0",
        )

        rules = tmp_path / "rules"
        rules.mkdir()

        # Map tool invocations to different output depending on args
        def _run_tool(tool_name, args, **kwargs):
            if tool_name == "yara":
                return _make_tool_result(
                    "yara",
                    stdout="EvilRule /tmp/malware.bin\n",
                )
            if tool_name == "clamscan":
                return _make_tool_result(
                    "clamscan",
                    stdout="/tmp/malware.bin: Trojan.Gen FOUND\n",
                    returncode=1,
                    success=False,
                )
            if tool_name == "floss":
                return _make_tool_result(
                    "floss",
                    stdout=(
                        "FLOSS decoded 1 strings\n"
                        "http://evil.example.com\n"
                        "\n"
                    ),
                )
            return _make_tool_result(tool_name)

        mocker.patch("bluetool.modules.scan.run_tool", side_effect=_run_tool)

        findings, errors, versions = run_scan(
            "/tmp/malware.bin", config, rules_dir=str(rules)
        )

        # 1 YARA + 1 ClamAV + 1 FLOSS = 3
        assert len(findings) == 3

        # Check severities
        yara_f = [f for f in findings if f.tool == "yara"]
        clam_f = [f for f in findings if f.tool == "clamav"]
        floss_f = [f for f in findings if f.tool == "floss"]
        assert len(yara_f) == 1 and yara_f[0].severity == Severity.HIGH
        assert len(clam_f) == 1 and clam_f[0].severity == Severity.CRITICAL
        assert len(floss_f) == 1 and floss_f[0].severity == Severity.MEDIUM

        # Versions should be populated for all three
        assert "yara" in versions
        assert "clamav" in versions
        assert "floss" in versions

        # No real errors
        assert errors == []

    def test_directory_target(self, mocker, config, tmp_path):
        """Scanning a directory target should pass it through to the tools."""
        mocker.patch("bluetool.modules.scan.check_tool", return_value=True)
        mocker.patch(
            "bluetool.modules.scan.get_tool_version",
            return_value="1.0",
        )

        rules = tmp_path / "rules"
        rules.mkdir()
        scan_dir = tmp_path / "scan_target"
        scan_dir.mkdir()

        captured_args: list[tuple[str, list[str]]] = []

        def _run_tool(tool_name, args, **kwargs):
            captured_args.append((tool_name, args))
            return _make_tool_result(tool_name)

        mocker.patch("bluetool.modules.scan.run_tool", side_effect=_run_tool)

        run_scan(str(scan_dir), config, rules_dir=str(rules))

        # All three tools should have been called with the directory path
        for tool_name, args in captured_args:
            assert str(scan_dir) in args

    def test_yara_no_rules_dir(self, mocker, config):
        """When no rules directory exists, YARA adds an error but does not crash."""
        mocker.patch("bluetool.modules.scan.check_tool", return_value=True)
        mocker.patch(
            "bluetool.modules.scan.get_tool_version",
            return_value="4.2.0",
        )
        mocker.patch(
            "bluetool.modules.scan.run_tool",
            return_value=_make_tool_result("stub", stdout=""),
        )

        # Default config paths do not exist on the test machine
        findings, errors, versions = run_scan("/tmp/target", config)

        yara_errors = [e for e in errors if "rules" in e.lower()]
        assert len(yara_errors) >= 1

    def test_tool_stderr_captured(self, mocker, config, tmp_path):
        """Stderr from a failing tool is captured in the errors list."""
        mocker.patch("bluetool.modules.scan.check_tool", return_value=True)
        mocker.patch(
            "bluetool.modules.scan.get_tool_version",
            return_value="1.0",
        )

        rules = tmp_path / "rules"
        rules.mkdir()

        def _run_tool(tool_name, args, **kwargs):
            if tool_name == "yara":
                return _make_tool_result(
                    "yara",
                    returncode=2,
                    stderr="error: could not open rules file",
                    success=False,
                )
            return _make_tool_result(tool_name)

        mocker.patch("bluetool.modules.scan.run_tool", side_effect=_run_tool)

        findings, errors, versions = run_scan(
            "/tmp/target", config, rules_dir=str(rules)
        )

        assert any("could not open rules file" in e for e in errors)


# ── Edge-case parsing tests ─────────────────────────────────────────────────

class TestEdgeCases:
    def test_yara_multiple_spaces_in_output(self):
        output = "Rule_Name   /path/with   spaces/file.bin\n"
        findings = _parse_yara_output(output)
        assert len(findings) == 1
        # str.split(maxsplit=1) treats consecutive whitespace as a single
        # delimiter, so no leading spaces remain in the second part.
        assert findings[0].source_file == "/path/with   spaces/file.bin"

    def test_clamav_multiple_infections(self):
        output = (
            "/a: Virus.A FOUND\n"
            "/b: Virus.B FOUND\n"
            "/c: Virus.C FOUND\n"
        )
        findings = _parse_clamav_output(output)
        assert len(findings) == 3
        names = {f.metadata["malware_name"] for f in findings}
        assert names == {"Virus.A", "Virus.B", "Virus.C"}

    def test_floss_multiple_sections(self):
        output = (
            "FLOSS decoded 2 strings\n"
            "decoded_a\n"
            "decoded_b\n"
            "\n"
            "FLOSS extracted 1 stackstrings\n"
            "stack_a\n"
        )
        findings = _parse_floss_output(output, "/target")
        assert len(findings) == 3

    def test_finding_fingerprint_uniqueness(self):
        findings = _parse_clamav_output(
            "/a: Virus.A FOUND\n/b: Virus.B FOUND\n"
        )
        fps = {f.fingerprint for f in findings}
        assert len(fps) == 2  # unique fingerprints
