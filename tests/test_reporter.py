"""Tests for the core reporter module — JSON and HTML report generation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bluetool.core.normalizer import (
    Finding,
    FindingType,
    ScanReport,
    Severity,
)
from bluetool.core.reporter import (
    generate_reports,
    write_html_report,
    write_json_report,
)


# ── Helpers ─────────────────────────────────────────────────────────────────


def _make_finding(
    tool: str = "test",
    title: str = "Test Finding",
    severity: Severity = Severity.MEDIUM,
    source_file: str = "/tmp/file",
    finding_type: FindingType = FindingType.MALWARE,
    mitre_attack: list[str] | None = None,
) -> Finding:
    return Finding(
        tool=tool,
        finding_type=finding_type,
        severity=severity,
        title=title,
        description=f"Description for {title}",
        source_file=source_file,
        mitre_attack=mitre_attack or [],
    )


def _make_report(**kwargs) -> ScanReport:
    defaults = {
        "target": "/tmp/target",
        "modules_run": ["scan"],
    }
    defaults.update(kwargs)
    return ScanReport(**defaults)


# ── write_json_report ───────────────────────────────────────────────────────


class TestWriteJsonReport:
    def test_creates_file(self, tmp_path):
        report = _make_report()
        path = tmp_path / "report.json"
        result = write_json_report(report, path)
        assert result == path
        assert path.exists()

    def test_creates_parent_directories(self, tmp_path):
        report = _make_report()
        path = tmp_path / "deep" / "nested" / "report.json"
        write_json_report(report, path)
        assert path.exists()

    def test_produces_valid_json(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding())
        path = tmp_path / "report.json"
        write_json_report(report, path)
        data = json.loads(path.read_text())
        assert data["target"] == "/tmp/target"

    def test_findings_included(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding(title="Evil malware"))
        path = tmp_path / "report.json"
        write_json_report(report, path)
        data = json.loads(path.read_text())
        assert len(data["findings"]) == 1
        assert data["findings"][0]["title"] == "Evil malware"

    def test_errors_included(self, tmp_path):
        report = _make_report()
        report.errors.append("yara not found")
        path = tmp_path / "report.json"
        write_json_report(report, path)
        data = json.loads(path.read_text())
        assert "yara not found" in data["errors"]

    def test_empty_report(self, tmp_path):
        report = _make_report()
        path = tmp_path / "report.json"
        write_json_report(report, path)
        data = json.loads(path.read_text())
        assert data["summary"]["total_findings"] == 0
        assert data["findings"] == []

    def test_versions_included(self, tmp_path):
        report = _make_report()
        report.tool_versions["yara"] = "4.3.0"
        path = tmp_path / "report.json"
        write_json_report(report, path)
        data = json.loads(path.read_text())
        assert data["tool_versions"]["yara"] == "4.3.0"


# ── write_html_report ──────────────────────────────────────────────────────


class TestWriteHtmlReport:
    def test_creates_file(self, tmp_path):
        report = _make_report()
        path = tmp_path / "report.html"
        result = write_html_report(report, path)
        assert result == path
        assert path.exists()

    def test_creates_parent_directories(self, tmp_path):
        report = _make_report()
        path = tmp_path / "deep" / "nested" / "report.html"
        write_html_report(report, path)
        assert path.exists()

    def test_produces_valid_html(self, tmp_path):
        report = _make_report()
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "<!DOCTYPE html>" in html
        assert "</html>" in html

    def test_contains_target_name(self, tmp_path):
        report = _make_report(target="/evidence/malware.bin")
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "/evidence/malware.bin" in html

    def test_contains_findings(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding(title="Trojan Detected", severity=Severity.CRITICAL))
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "Trojan Detected" in html
        assert "critical" in html

    def test_contains_severity_badges(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding(severity=Severity.HIGH))
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "badge-high" in html

    def test_no_findings_shows_clean(self, tmp_path):
        report = _make_report()
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "Clean" in html
        assert "No findings detected" in html

    def test_errors_section_shown(self, tmp_path):
        report = _make_report()
        report.errors.append("suricata not installed")
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "suricata not installed" in html
        assert "Errors" in html

    def test_no_errors_section_hidden(self, tmp_path):
        report = _make_report()
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        # The Errors section should not appear when there are no errors
        # (the template uses {% if report.errors %})
        assert "suricata not installed" not in html

    def test_tool_versions_shown(self, tmp_path):
        report = _make_report()
        report.tool_versions["suricata"] = "Suricata 7.0.3"
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "Suricata 7.0.3" in html

    def test_mitre_tags_shown(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding(mitre_attack=["T1059", "T1055"]))
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "T1059" in html
        assert "T1055" in html

    def test_modules_listed(self, tmp_path):
        report = _make_report(modules_run=["scan", "hunt", "network"])
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "scan" in html
        assert "hunt" in html
        assert "network" in html

    def test_multiple_severity_cards(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding(severity=Severity.CRITICAL, title="C", source_file="/c"))
        report.add_finding(_make_finding(severity=Severity.HIGH, title="H", source_file="/h"))
        report.add_finding(_make_finding(severity=Severity.MEDIUM, title="M", source_file="/m"))
        path = tmp_path / "report.html"
        write_html_report(report, path)
        html = path.read_text()
        assert "sev-critical" in html
        assert "sev-high" in html
        assert "sev-medium" in html


# ── generate_reports ────────────────────────────────────────────────────────


class TestGenerateReports:
    def test_creates_both_json_and_html(self, tmp_path):
        report = _make_report()
        results = generate_reports(report, tmp_path)
        assert "json" in results
        assert "html" in results
        assert results["json"].exists()
        assert results["html"].exists()

    def test_creates_output_directory(self, tmp_path):
        report = _make_report()
        out_dir = tmp_path / "nonexistent" / "output"
        results = generate_reports(report, out_dir)
        assert out_dir.exists()
        assert results["json"].exists()
        assert results["html"].exists()

    def test_filenames_contain_target_slug(self, tmp_path):
        report = _make_report(target="/evidence/malware.bin")
        results = generate_reports(report, tmp_path)
        json_name = results["json"].name
        html_name = results["html"].name
        assert "_evidence_malware.bin_" in json_name
        assert "_evidence_malware.bin_" in html_name

    def test_filenames_contain_bluetool_prefix(self, tmp_path):
        report = _make_report()
        results = generate_reports(report, tmp_path)
        assert results["json"].name.startswith("bluetool_")
        assert results["html"].name.startswith("bluetool_")

    def test_json_file_is_valid_json(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding())
        results = generate_reports(report, tmp_path)
        data = json.loads(results["json"].read_text())
        assert data["target"] == "/tmp/target"

    def test_html_file_is_valid_html(self, tmp_path):
        report = _make_report()
        results = generate_reports(report, tmp_path)
        html = results["html"].read_text()
        assert "<!DOCTYPE html>" in html

    def test_target_with_special_chars(self, tmp_path):
        """Target paths with special characters should be slugified."""
        report = _make_report(target="C:\\Users\\admin\\evil.exe")
        results = generate_reports(report, tmp_path)
        json_name = results["json"].name
        # Colons and backslashes should be replaced
        assert ":" not in json_name
        assert "\\" not in json_name

    def test_report_with_findings_and_errors(self, tmp_path):
        report = _make_report()
        report.add_finding(_make_finding(severity=Severity.CRITICAL))
        report.errors.append("floss not installed")
        results = generate_reports(report, tmp_path)
        # Both files should exist and contain data
        json_data = json.loads(results["json"].read_text())
        assert json_data["summary"]["total_findings"] == 1
        assert "floss not installed" in json_data["errors"]
