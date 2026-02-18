"""Subprocess runner for external security tools."""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Console

console = Console()


@dataclass
class ToolResult:
    """Standardised result from running an external tool."""

    tool: str
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_seconds: float
    success: bool
    findings: list[dict] = field(default_factory=list)

    def summary_line(self) -> str:
        status = "[green]OK[/green]" if self.success else "[red]FAIL[/red]"
        return f"{self.tool}: {status}  ({self.elapsed_seconds:.1f}s, {len(self.findings)} findings)"


def which(tool_name: str) -> str | None:
    """Return the full path of a tool, or None if not installed."""
    return shutil.which(tool_name)


def require_tool(tool_name: str) -> str:
    """Return tool path or raise with a helpful message."""
    path = which(tool_name)
    if path is None:
        raise FileNotFoundError(
            f"[bold red]{tool_name}[/bold red] is not installed or not on PATH.\n"
            f"Install it first — see the README for instructions."
        )
    return path


def check_tool(tool_name: str) -> bool:
    """Return True if a tool is available on PATH."""
    return which(tool_name) is not None


def run_tool(
    tool_name: str,
    args: list[str],
    *,
    timeout: int = 300,
    cwd: str | Path | None = None,
    stdin_data: str | None = None,
) -> ToolResult:
    """Run an external CLI tool and capture output."""
    cmd = [tool_name, *args]
    start = time.perf_counter()

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            input=stdin_data,
        )
        elapsed = time.perf_counter() - start
        return ToolResult(
            tool=tool_name,
            command=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            elapsed_seconds=round(elapsed, 2),
            success=proc.returncode == 0,
        )
    except subprocess.TimeoutExpired:
        elapsed = time.perf_counter() - start
        return ToolResult(
            tool=tool_name,
            command=cmd,
            returncode=-1,
            stdout="",
            stderr=f"TIMEOUT after {timeout}s",
            elapsed_seconds=round(elapsed, 2),
            success=False,
        )
    except FileNotFoundError:
        elapsed = time.perf_counter() - start
        return ToolResult(
            tool=tool_name,
            command=cmd,
            returncode=-1,
            stdout="",
            stderr=f"{tool_name} not found on PATH",
            elapsed_seconds=round(elapsed, 2),
            success=False,
        )


def get_tool_version(tool_name: str, version_flag: str = "--version") -> str | None:
    """Try to get a tool's version string."""
    result = run_tool(tool_name, [version_flag], timeout=10)
    if result.success:
        return result.stdout.strip().split("\n")[0]
    return None
