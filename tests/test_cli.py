"""Tests for the CLI module — Click command group and subcommands."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
from click.testing import CliRunner

from bluetool.cli import (
    TOOL_REGISTRY,
    main,
)


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def mock_config():
    """Return a patched BlueToolConfig.load() that returns defaults."""
    from bluetool.core.config import BlueToolConfig
    return BlueToolConfig()


# ── CLI group ───────────────────────────────────────────────────────────────


class TestMainGroup:
    def test_help_shows_description(self, runner):
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "BlueTool" in result.output
        assert "Unified Blue Team CLI" in result.output

    def test_version_flag(self, runner):
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert "0.1.0" in result.output

    def test_no_args_shows_usage(self, runner):
        """Click groups with no subcommand exit with code 2 and show usage."""
        result = runner.invoke(main, [])
        assert result.exit_code == 0 or result.exit_code == 2
        assert "Usage" in result.output or "Commands" in result.output


# ── TOOL_REGISTRY ───────────────────────────────────────────────────────────


class TestToolRegistry:
    def test_has_all_modules(self):
        expected_modules = {"scan", "hunt", "network", "forensic"}
        assert expected_modules.issubset(set(TOOL_REGISTRY.keys()))

    def test_scan_module_tools(self):
        assert "yara" in TOOL_REGISTRY["scan"]
        assert "clamscan" in TOOL_REGISTRY["scan"]
        assert "floss" in TOOL_REGISTRY["scan"]

    def test_hunt_module_tools(self):
        assert "hayabusa" in TOOL_REGISTRY["hunt"]
        assert "chainsaw" in TOOL_REGISTRY["hunt"]

    def test_network_module_tools(self):
        assert "suricata" in TOOL_REGISTRY["network"]
        assert "zeek" in TOOL_REGISTRY["network"]

    def test_forensic_module_tools(self):
        assert "vol" in TOOL_REGISTRY["forensic"]
        assert "osqueryi" in TOOL_REGISTRY["forensic"]

    def test_all_tools_have_descriptions(self):
        for module, tools in TOOL_REGISTRY.items():
            for tool_name, desc in tools.items():
                assert isinstance(desc, str)
                assert len(desc) > 0, f"Empty description for {module}/{tool_name}"


# ── scan command ────────────────────────────────────────────────────────────


class TestScanCommand:
    def test_scan_help(self, runner):
        result = runner.invoke(main, ["scan", "--help"])
        assert result.exit_code == 0
        assert "YARA" in result.output or "malware" in result.output.lower()

    def test_scan_nonexistent_target(self, runner):
        result = runner.invoke(main, ["scan", "/nonexistent/path"])
        assert result.exit_code != 0

    def test_scan_with_mock_tools(self, runner, tmp_path):
        target = tmp_path / "sample.exe"
        target.write_text("fake binary")

        with (
            patch("bluetool.modules.scan.check_tool", return_value=False),
            patch("bluetool.cli.BlueToolConfig.load") as mock_load,
        ):
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main, ["scan", str(target), "-o", str(tmp_path / "output")]
            )

        # Should succeed even with no tools (reports errors)
        assert result.exit_code == 0

    def test_scan_json_only(self, runner, tmp_path):
        target = tmp_path / "sample.exe"
        target.write_text("fake binary")

        with (
            patch("bluetool.modules.scan.check_tool", return_value=False),
            patch("bluetool.cli.BlueToolConfig.load") as mock_load,
        ):
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main,
                ["scan", str(target), "--json-only", "-o", str(tmp_path / "output")],
            )
        assert result.exit_code == 0


# ── hunt command ────────────────────────────────────────────────────────────


class TestHuntCommand:
    def test_hunt_help(self, runner):
        result = runner.invoke(main, ["hunt", "--help"])
        assert result.exit_code == 0
        assert "event log" in result.output.lower() or "Hayabusa" in result.output

    def test_hunt_nonexistent_path(self, runner):
        result = runner.invoke(main, ["hunt", "/nonexistent/path"])
        assert result.exit_code != 0

    def test_hunt_with_mock_tools(self, runner, tmp_path):
        evtx_dir = tmp_path / "evtx_logs"
        evtx_dir.mkdir()

        with (
            patch("bluetool.modules.hunt.check_tool", return_value=False),
            patch("bluetool.cli.BlueToolConfig.load") as mock_load,
        ):
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main, ["hunt", str(evtx_dir), "-o", str(tmp_path / "output")]
            )
        assert result.exit_code == 0


# ── network command ─────────────────────────────────────────────────────────


class TestNetworkCommand:
    def test_network_help(self, runner):
        result = runner.invoke(main, ["network", "--help"])
        assert result.exit_code == 0
        assert "PCAP" in result.output or "Suricata" in result.output

    def test_network_nonexistent_pcap(self, runner):
        result = runner.invoke(main, ["network", "/nonexistent/capture.pcap"])
        assert result.exit_code != 0

    def test_network_with_mock_tools(self, runner, tmp_path):
        pcap = tmp_path / "test.pcap"
        pcap.write_text("fake pcap")

        with (
            patch("bluetool.modules.network.check_tool", return_value=False),
            patch("bluetool.cli.BlueToolConfig.load") as mock_load,
        ):
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main, ["network", str(pcap), "-o", str(tmp_path / "output")]
            )
        assert result.exit_code == 0


# ── intel command ───────────────────────────────────────────────────────────


class TestIntelCommand:
    def test_intel_help(self, runner):
        result = runner.invoke(main, ["intel", "--help"])
        assert result.exit_code == 0
        assert "IOC" in result.output or "threat" in result.output.lower()

    def test_intel_with_no_keys(self, runner, tmp_path):
        """Intel with no API keys should still succeed (reports errors)."""
        with patch("bluetool.cli.BlueToolConfig.load") as mock_load:
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main, ["intel", "8.8.8.8", "-o", str(tmp_path / "output")]
            )
        assert result.exit_code == 0

    def test_intel_type_option(self, runner, tmp_path):
        with patch("bluetool.cli.BlueToolConfig.load") as mock_load:
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main,
                ["intel", "8.8.8.8", "--type", "ip", "-o", str(tmp_path / "output")],
            )
        assert result.exit_code == 0

    def test_intel_auto_detect(self, runner, tmp_path):
        with patch("bluetool.cli.BlueToolConfig.load") as mock_load:
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main,
                ["intel", "d41d8cd98f00b204e9800998ecf8427e", "-o", str(tmp_path / "output")],
            )
        assert result.exit_code == 0


# ── forensic command ────────────────────────────────────────────────────────


class TestForensicCommand:
    def test_forensic_help(self, runner):
        result = runner.invoke(main, ["forensic", "--help"])
        assert result.exit_code == 0
        assert "memory" in result.output.lower() or "Volatility" in result.output

    def test_forensic_nonexistent_dump(self, runner):
        result = runner.invoke(main, ["forensic", "/nonexistent/dump.raw"])
        assert result.exit_code != 0

    def test_forensic_with_mock_tools(self, runner, tmp_path):
        dump = tmp_path / "memory.raw"
        dump.write_text("fake dump")

        with (
            patch("bluetool.modules.forensic.check_tool", return_value=False),
            patch("bluetool.cli.BlueToolConfig.load") as mock_load,
        ):
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main, ["forensic", str(dump), "-o", str(tmp_path / "output")]
            )
        assert result.exit_code == 0


# ── status command ──────────────────────────────────────────────────────────


class TestStatusCommand:
    def test_status_help(self, runner):
        result = runner.invoke(main, ["status", "--help"])
        assert result.exit_code == 0

    def test_status_runs(self, runner):
        with (
            patch("bluetool.cli.check_tool", return_value=False),
            patch("bluetool.cli.get_tool_version", return_value=None),
        ):
            result = runner.invoke(main, ["status"])
        assert result.exit_code == 0
        assert "Tool Status" in result.output

    def test_status_shows_all_modules(self, runner):
        with (
            patch("bluetool.cli.check_tool", return_value=False),
            patch("bluetool.cli.get_tool_version", return_value=None),
        ):
            result = runner.invoke(main, ["status"])
        output = result.output
        assert "scan" in output
        assert "hunt" in output
        assert "network" in output
        assert "forensic" in output

    def test_status_shows_tool_names(self, runner):
        with (
            patch("bluetool.cli.check_tool", return_value=False),
            patch("bluetool.cli.get_tool_version", return_value=None),
        ):
            result = runner.invoke(main, ["status"])
        output = result.output
        assert "yara" in output
        assert "suricata" in output
        assert "zeek" in output

    def test_status_shows_missing_status(self, runner):
        with (
            patch("bluetool.cli.check_tool", return_value=False),
            patch("bluetool.cli.get_tool_version", return_value=None),
        ):
            result = runner.invoke(main, ["status"])
        assert "missing" in result.output


# ── init command ────────────────────────────────────────────────────────────


class TestInitCommand:
    def test_init_help(self, runner):
        result = runner.invoke(main, ["init", "--help"])
        assert result.exit_code == 0

    def test_init_creates_config(self, runner, tmp_path, monkeypatch):
        """init should call save() and create the config file."""
        config_path = tmp_path / ".bluetool" / "config.json"
        # Redirect the default config path so init writes to tmp_path
        monkeypatch.setattr(
            "bluetool.core.config.DEFAULT_CONFIG_PATH", config_path
        )
        result = runner.invoke(main, ["init"])
        assert result.exit_code == 0
        assert config_path.exists()


# ── Output results ──────────────────────────────────────────────────────────


class TestOutputResults:
    def test_output_generates_reports(self, runner, tmp_path):
        """Full scan command should generate report files."""
        target = tmp_path / "sample.exe"
        target.write_text("fake binary")
        output_dir = tmp_path / "output"

        with (
            patch("bluetool.modules.scan.check_tool", return_value=False),
            patch("bluetool.cli.BlueToolConfig.load") as mock_load,
        ):
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main, ["scan", str(target), "-o", str(output_dir)]
            )

        assert result.exit_code == 0
        # Should have created report files in the output directory
        assert output_dir.exists()

    def test_output_shows_results_summary(self, runner, tmp_path):
        target = tmp_path / "sample.exe"
        target.write_text("fake binary")

        with (
            patch("bluetool.modules.scan.check_tool", return_value=False),
            patch("bluetool.cli.BlueToolConfig.load") as mock_load,
        ):
            from bluetool.core.config import BlueToolConfig
            mock_load.return_value = BlueToolConfig()
            result = runner.invoke(
                main, ["scan", str(target), "-o", str(tmp_path / "output")]
            )

        assert "Results Summary" in result.output
