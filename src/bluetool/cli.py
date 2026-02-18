"""BlueTool — Unified Blue Team CLI.

Usage:
    bluetool scan   <target>     Scan files with YARA + ClamAV + FLOSS
    bluetool hunt   <path>       Hunt through event logs with Hayabusa + Chainsaw
    bluetool network <pcap>      Analyze PCAPs with Suricata + Zeek
    bluetool intel  <ioc>        Check IOCs against threat intel feeds
    bluetool forensic <dump>     Analyze memory dumps with Volatility3 + OSQuery
    bluetool report              Generate unified report from last run
    bluetool status              Show which tools are installed
    bluetool init                Create default config file
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .core.config import BlueToolConfig
from .core.normalizer import ScanReport
from .core.reporter import generate_reports
from .core.runner import check_tool, get_tool_version

console = Console()

TOOL_REGISTRY = {
    "scan": {
        "yara": "YARA — malware pattern matching",
        "clamscan": "ClamAV — antivirus scanning",
        "floss": "FLOSS — obfuscated string extraction",
    },
    "hunt": {
        "hayabusa": "Hayabusa — Windows event log threat hunting",
        "chainsaw": "Chainsaw — Windows event log analysis",
    },
    "network": {
        "suricata": "Suricata — IDS/IPS & deep packet inspection",
        "zeek": "Zeek — network traffic analysis",
    },
    "forensic": {
        "vol": "Volatility3 — memory forensics",
        "osqueryi": "OSQuery — endpoint querying",
    },
}


def print_banner() -> None:
    console.print(
        f"[bold blue]BlueTool[/bold blue] v{__version__} — Unified Blue Team CLI",
        highlight=False,
    )
    console.print()


@click.group()
@click.version_option(__version__, prog_name="bluetool")
@click.pass_context
def main(ctx: click.Context) -> None:
    """BlueTool — Unified Blue Team CLI.

    One command to rule them all: YARA, ClamAV, FLOSS, Hayabusa, Chainsaw,
    Suricata, Zeek, Volatility3, OSQuery, and threat intel APIs.
    """
    ctx.ensure_object(dict)
    ctx.obj["config"] = BlueToolConfig.load()


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option("--rules", "-r", help="Custom YARA rules directory")
@click.option("--output", "-o", default="./bluetool-output", help="Output directory")
@click.option("--json-only", is_flag=True, help="Only output JSON, no HTML")
@click.pass_context
def scan(ctx: click.Context, target: str, rules: str | None, output: str, json_only: bool) -> None:
    """Scan files/directories for malware using YARA + ClamAV + FLOSS."""
    from .modules.scan import run_scan

    print_banner()
    config = ctx.obj["config"]
    report = ScanReport(target=target, modules_run=["scan"])

    with console.status("[bold blue]Scanning...[/bold blue]"):
        findings, errors, versions = run_scan(target, config, rules_dir=rules)

    report.add_findings(findings)
    report.errors.extend(errors)
    report.tool_versions.update(versions)
    report.finished_at = datetime.now(timezone.utc).isoformat()

    _output_results(report, output, json_only)


@main.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("--rules", "-r", help="Custom Sigma rules directory")
@click.option("--output", "-o", default="./bluetool-output", help="Output directory")
@click.option("--json-only", is_flag=True, help="Only output JSON, no HTML")
@click.pass_context
def hunt(ctx: click.Context, path: str, rules: str | None, output: str, json_only: bool) -> None:
    """Hunt through Windows event logs using Hayabusa + Chainsaw."""
    from .modules.hunt import run_hunt

    print_banner()
    config = ctx.obj["config"]
    report = ScanReport(target=path, modules_run=["hunt"])

    with console.status("[bold blue]Hunting through logs...[/bold blue]"):
        findings, errors, versions = run_hunt(path, config, rules_dir=rules)

    report.add_findings(findings)
    report.errors.extend(errors)
    report.tool_versions.update(versions)
    report.finished_at = datetime.now(timezone.utc).isoformat()

    _output_results(report, output, json_only)


@main.command()
@click.argument("pcap", type=click.Path(exists=True))
@click.option("--rules", "-r", help="Custom Suricata rules directory")
@click.option("--output", "-o", default="./bluetool-output", help="Output directory")
@click.option("--json-only", is_flag=True, help="Only output JSON, no HTML")
@click.pass_context
def network(ctx: click.Context, pcap: str, rules: str | None, output: str, json_only: bool) -> None:
    """Analyze PCAP files using Suricata + Zeek."""
    from .modules.network import run_network_analysis

    print_banner()
    config = ctx.obj["config"]
    report = ScanReport(target=pcap, modules_run=["network"])

    with console.status("[bold blue]Analyzing network capture...[/bold blue]"):
        findings, errors, versions = run_network_analysis(pcap, config, rules_dir=rules)

    report.add_findings(findings)
    report.errors.extend(errors)
    report.tool_versions.update(versions)
    report.finished_at = datetime.now(timezone.utc).isoformat()

    _output_results(report, output, json_only)


@main.command()
@click.argument("ioc")
@click.option("--type", "-t", "ioc_type", type=click.Choice(["ip", "hash", "domain", "auto"]),
              default="auto", help="IOC type (auto-detected if not specified)")
@click.option("--output", "-o", default="./bluetool-output", help="Output directory")
@click.option("--json-only", is_flag=True, help="Only output JSON, no HTML")
@click.pass_context
def intel(ctx: click.Context, ioc: str, ioc_type: str, output: str, json_only: bool) -> None:
    """Check IOCs against threat intelligence feeds (AbuseIPDB, VirusTotal, MISP)."""
    from .modules.intel import run_intel_check

    print_banner()
    config = ctx.obj["config"]
    report = ScanReport(target=ioc, modules_run=["intel"])

    with console.status("[bold blue]Checking threat intel...[/bold blue]"):
        findings, errors, versions = run_intel_check(ioc, ioc_type, config)

    report.add_findings(findings)
    report.errors.extend(errors)
    report.tool_versions.update(versions)
    report.finished_at = datetime.now(timezone.utc).isoformat()

    _output_results(report, output, json_only)


@main.command()
@click.argument("dump", type=click.Path(exists=True))
@click.option("--profile", "-p", help="Volatility OS profile")
@click.option("--output", "-o", default="./bluetool-output", help="Output directory")
@click.option("--json-only", is_flag=True, help="Only output JSON, no HTML")
@click.pass_context
def forensic(ctx: click.Context, dump: str, profile: str | None, output: str, json_only: bool) -> None:
    """Analyze memory dumps with Volatility3 + live system with OSQuery."""
    from .modules.forensic import run_forensic_analysis

    print_banner()
    config = ctx.obj["config"]
    report = ScanReport(target=dump, modules_run=["forensic"])

    with console.status("[bold blue]Running forensic analysis...[/bold blue]"):
        findings, errors, versions = run_forensic_analysis(dump, config, profile=profile)

    report.add_findings(findings)
    report.errors.extend(errors)
    report.tool_versions.update(versions)
    report.finished_at = datetime.now(timezone.utc).isoformat()

    _output_results(report, output, json_only)


@main.command()
def status() -> None:
    """Show which tools are installed and their versions."""
    print_banner()
    table = Table(title="Tool Status", show_header=True)
    table.add_column("Module", style="bold")
    table.add_column("Tool", style="cyan")
    table.add_column("Status")
    table.add_column("Version")
    table.add_column("Description")

    for module, tools in TOOL_REGISTRY.items():
        for tool_name, desc in tools.items():
            installed = check_tool(tool_name)
            status_str = "[green]installed[/green]" if installed else "[red]missing[/red]"
            version = get_tool_version(tool_name) if installed else "-"
            table.add_row(module, tool_name, status_str, version or "-", desc)

    console.print(table)
    console.print()
    console.print("[bold]Threat Intel APIs:[/bold] configure via [cyan]bluetool init[/cyan] or ~/.bluetool/config.json")


@main.command(name="init")
def init_config() -> None:
    """Create default config file at ~/.bluetool/config.json."""
    print_banner()
    config = BlueToolConfig()
    config.save()
    console.print(f"[green]Config created at[/green] {config.save.__func__}")
    path = Path.home() / ".bluetool" / "config.json"
    console.print(f"[green]Config created:[/green] {path}")
    console.print("Edit it to set API keys and custom tool paths.")


def _output_results(report: ScanReport, output_dir: str, json_only: bool) -> None:
    """Print results to console and write report files."""
    console.print()

    # Summary table
    table = Table(title="Results Summary", show_header=True)
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    severity_styles = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "blue",
        "info": "dim",
    }

    counts = report.counts_by_severity
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = counts.get(sev, 0)
        style = severity_styles.get(sev, "")
        table.add_row(f"[{style}]{sev.upper()}[/{style}]", str(count))

    console.print(table)

    # Findings detail
    if report.findings:
        console.print()
        detail = Table(title="Findings", show_header=True, show_lines=True)
        detail.add_column("Sev", width=8)
        detail.add_column("Tool", width=12)
        detail.add_column("Title", min_width=30)
        detail.add_column("Source", max_width=40)

        for f in report.deduplicated()[:50]:  # cap at 50 for terminal
            sev_style = severity_styles.get(f.severity.value, "")
            detail.add_row(
                f"[{sev_style}]{f.severity.value.upper()}[/{sev_style}]",
                f.tool,
                f.title,
                f.source_file or "-",
            )
        console.print(detail)

        if len(report.findings) > 50:
            console.print(f"  ... and {len(report.findings) - 50} more (see full report)")

    # Errors
    if report.errors:
        console.print()
        for err in report.errors:
            console.print(f"  [red]ERROR:[/red] {err}")

    # Write reports
    console.print()
    reports = generate_reports(report, output_dir)
    for fmt, path in reports.items():
        if json_only and fmt == "html":
            continue
        console.print(f"  [green]Report:[/green] {path}")

    console.print()
