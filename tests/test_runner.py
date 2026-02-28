"""Tests for the core runner module — subprocess execution and tool detection."""

from __future__ import annotations

import subprocess
from unittest.mock import patch

import pytest

from bluetool.core.runner import (
    ToolResult,
    check_tool,
    get_tool_version,
    require_tool,
    run_tool,
    which,
)


# ── ToolResult dataclass ────────────────────────────────────────────────────


class TestToolResult:
    """Validate ToolResult fields and helper methods."""

    def test_default_findings_empty(self):
        tr = ToolResult(
            tool="echo",
            command=["echo", "hi"],
            returncode=0,
            stdout="hi\n",
            stderr="",
            elapsed_seconds=0.01,
            success=True,
        )
        assert tr.findings == []

    def test_summary_line_success(self):
        tr = ToolResult(
            tool="yara",
            command=["yara"],
            returncode=0,
            stdout="",
            stderr="",
            elapsed_seconds=1.23,
            success=True,
        )
        line = tr.summary_line()
        assert "yara" in line
        assert "OK" in line
        assert "1.2s" in line
        assert "0 findings" in line

    def test_summary_line_failure(self):
        tr = ToolResult(
            tool="clamscan",
            command=["clamscan"],
            returncode=1,
            stdout="",
            stderr="error",
            elapsed_seconds=0.5,
            success=False,
        )
        line = tr.summary_line()
        assert "FAIL" in line
        assert "clamscan" in line

    def test_summary_line_finding_count(self):
        tr = ToolResult(
            tool="test",
            command=["test"],
            returncode=0,
            stdout="",
            stderr="",
            elapsed_seconds=0.0,
            success=True,
            findings=[{"id": 1}, {"id": 2}, {"id": 3}],
        )
        assert "3 findings" in tr.summary_line()

    def test_fields_accessible(self):
        tr = ToolResult(
            tool="suricata",
            command=["suricata", "-r", "test.pcap"],
            returncode=2,
            stdout="out",
            stderr="err",
            elapsed_seconds=5.0,
            success=False,
        )
        assert tr.tool == "suricata"
        assert tr.command == ["suricata", "-r", "test.pcap"]
        assert tr.returncode == 2
        assert tr.stdout == "out"
        assert tr.stderr == "err"
        assert tr.elapsed_seconds == 5.0
        assert tr.success is False


# ── which() ─────────────────────────────────────────────────────────────────


class TestWhich:
    def test_returns_path_for_existing_tool(self):
        # python should be on PATH in every test environment
        path = which("python3") or which("python")
        assert path is not None

    def test_returns_none_for_nonexistent_tool(self):
        assert which("this_tool_does_not_exist_xyz") is None


# ── check_tool() ────────────────────────────────────────────────────────────


class TestCheckTool:
    def test_true_for_existing(self):
        assert check_tool("python3") or check_tool("python")

    def test_false_for_missing(self):
        assert check_tool("nonexistent_tool_abc123") is False


# ── require_tool() ──────────────────────────────────────────────────────────


class TestRequireTool:
    def test_returns_path_when_found(self):
        path = require_tool("python3") if which("python3") else require_tool("python")
        assert path is not None

    def test_raises_when_not_found(self):
        with pytest.raises(FileNotFoundError, match="not installed"):
            require_tool("nonexistent_tool_abc123")


# ── run_tool() ──────────────────────────────────────────────────────────────


class TestRunTool:
    def test_successful_command(self):
        result = run_tool("echo", ["hello", "world"])
        assert result.success is True
        assert result.returncode == 0
        assert "hello world" in result.stdout
        assert result.tool == "echo"
        assert result.command == ["echo", "hello", "world"]
        assert result.elapsed_seconds >= 0

    def test_nonzero_exit(self):
        result = run_tool("python3", ["-c", "import sys; sys.exit(42)"])
        assert result.success is False
        assert result.returncode == 42

    def test_captures_stderr(self):
        result = run_tool(
            "python3",
            ["-c", "import sys; sys.stderr.write('err_msg'); sys.exit(1)"],
        )
        assert "err_msg" in result.stderr
        assert result.success is False

    def test_timeout_returns_failure(self):
        result = run_tool(
            "python3",
            ["-c", "import time; time.sleep(60)"],
            timeout=1,
        )
        assert result.success is False
        assert result.returncode == -1
        assert "TIMEOUT" in result.stderr

    def test_tool_not_found_returns_failure(self):
        result = run_tool("nonexistent_tool_xyz", ["--help"])
        assert result.success is False
        assert result.returncode == -1
        assert "not found" in result.stderr

    def test_stdin_data_passed(self):
        result = run_tool(
            "python3",
            ["-c", "import sys; print(sys.stdin.read().strip())"],
            stdin_data="hello_stdin",
        )
        assert result.success is True
        assert "hello_stdin" in result.stdout

    def test_cwd_parameter(self, tmp_path):
        result = run_tool("pwd", [], cwd=str(tmp_path))
        assert result.success is True
        assert str(tmp_path) in result.stdout

    def test_elapsed_seconds_populated(self):
        result = run_tool("echo", ["fast"])
        assert result.elapsed_seconds >= 0
        assert isinstance(result.elapsed_seconds, float)


# ── get_tool_version() ──────────────────────────────────────────────────────


class TestGetToolVersion:
    def test_returns_version_for_python(self):
        version = get_tool_version("python3")
        assert version is not None
        assert "Python" in version or "python" in version.lower()

    def test_returns_none_for_missing_tool(self):
        version = get_tool_version("nonexistent_tool_xyz")
        assert version is None

    def test_custom_version_flag(self):
        version = get_tool_version("python3", "-V")
        assert version is not None

    def test_returns_first_line_only(self):
        """get_tool_version returns only the first line of output."""
        version = get_tool_version("python3")
        assert "\n" not in version
