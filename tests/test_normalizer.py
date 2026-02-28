"""Tests for the core normalizer module — Finding and ScanReport dataclasses."""

from __future__ import annotations

import json

import pytest

from bluetool.core.normalizer import (
    Finding,
    FindingType,
    ScanReport,
    Severity,
)


# ── Severity enum ───────────────────────────────────────────────────────────


class TestSeverity:
    def test_all_values(self):
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"

    def test_is_string_enum(self):
        """Severity values should be usable as strings."""
        assert isinstance(Severity.HIGH, str)
        assert Severity.HIGH == "high"

    def test_membership(self):
        assert "critical" in [s.value for s in Severity]
        assert "info" in [s.value for s in Severity]

    def test_count(self):
        assert len(Severity) == 5


# ── FindingType enum ────────────────────────────────────────────────────────


class TestFindingType:
    def test_all_values(self):
        assert FindingType.MALWARE.value == "malware"
        assert FindingType.SUSPICIOUS_FILE.value == "suspicious_file"
        assert FindingType.NETWORK_ALERT.value == "network_alert"
        assert FindingType.LOG_ALERT.value == "log_alert"
        assert FindingType.IOC_MATCH.value == "ioc_match"
        assert FindingType.FORENSIC_ARTIFACT.value == "forensic_artifact"
        assert FindingType.VULNERABILITY.value == "vulnerability"
        assert FindingType.REPUTATION.value == "reputation"

    def test_is_string_enum(self):
        assert isinstance(FindingType.MALWARE, str)
        assert FindingType.MALWARE == "malware"

    def test_count(self):
        assert len(FindingType) == 8


# ── Finding dataclass ───────────────────────────────────────────────────────


class TestFinding:
    @pytest.fixture
    def sample_finding(self) -> Finding:
        return Finding(
            tool="yara",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="YARA match: EvilRule",
            description="YARA rule 'EvilRule' matched",
            source_file="/tmp/evil.exe",
            raw_output="EvilRule /tmp/evil.exe",
            metadata={"rule": "EvilRule"},
            mitre_attack=["T1059"],
        )

    def test_fields(self, sample_finding):
        f = sample_finding
        assert f.tool == "yara"
        assert f.finding_type == FindingType.MALWARE
        assert f.severity == Severity.HIGH
        assert f.title == "YARA match: EvilRule"
        assert f.source_file == "/tmp/evil.exe"
        assert f.metadata["rule"] == "EvilRule"
        assert f.mitre_attack == ["T1059"]

    def test_defaults(self):
        f = Finding(
            tool="test",
            finding_type=FindingType.IOC_MATCH,
            severity=Severity.INFO,
            title="Test finding",
            description="A test",
        )
        assert f.source_file == ""
        assert f.line_number is None
        assert f.raw_output == ""
        assert f.metadata == {}
        assert f.mitre_attack == []
        assert f.timestamp  # should be auto-set

    def test_timestamp_auto_populated(self):
        f = Finding(
            tool="test",
            finding_type=FindingType.IOC_MATCH,
            severity=Severity.INFO,
            title="Test",
            description="desc",
        )
        assert f.timestamp is not None
        assert len(f.timestamp) > 0
        # Should be ISO format
        assert "T" in f.timestamp

    # ── fingerprint ──

    def test_fingerprint_is_string(self, sample_finding):
        fp = sample_finding.fingerprint
        assert isinstance(fp, str)
        assert len(fp) == 16

    def test_fingerprint_deterministic(self, sample_finding):
        fp1 = sample_finding.fingerprint
        fp2 = sample_finding.fingerprint
        assert fp1 == fp2

    def test_fingerprint_unique_by_tool(self):
        f1 = Finding(
            tool="yara",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Test",
            description="desc",
            source_file="/tmp/file.exe",
        )
        f2 = Finding(
            tool="clamav",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Test",
            description="desc",
            source_file="/tmp/file.exe",
        )
        assert f1.fingerprint != f2.fingerprint

    def test_fingerprint_unique_by_title(self):
        f1 = Finding(
            tool="yara",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Rule A",
            description="desc",
            source_file="/tmp/file.exe",
        )
        f2 = Finding(
            tool="yara",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Rule B",
            description="desc",
            source_file="/tmp/file.exe",
        )
        assert f1.fingerprint != f2.fingerprint

    def test_fingerprint_unique_by_source_file(self):
        f1 = Finding(
            tool="yara",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Test",
            description="desc",
            source_file="/tmp/a.exe",
        )
        f2 = Finding(
            tool="yara",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Test",
            description="desc",
            source_file="/tmp/b.exe",
        )
        assert f1.fingerprint != f2.fingerprint

    def test_fingerprint_unique_by_finding_type(self):
        f1 = Finding(
            tool="test",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Same",
            description="desc",
            source_file="/tmp/file",
        )
        f2 = Finding(
            tool="test",
            finding_type=FindingType.SUSPICIOUS_FILE,
            severity=Severity.HIGH,
            title="Same",
            description="desc",
            source_file="/tmp/file",
        )
        assert f1.fingerprint != f2.fingerprint

    def test_fingerprint_ignores_severity(self):
        """Severity is not part of the fingerprint key."""
        f1 = Finding(
            tool="test",
            finding_type=FindingType.MALWARE,
            severity=Severity.HIGH,
            title="Same",
            description="desc",
            source_file="/tmp/file",
        )
        f2 = Finding(
            tool="test",
            finding_type=FindingType.MALWARE,
            severity=Severity.LOW,
            title="Same",
            description="desc",
            source_file="/tmp/file",
        )
        assert f1.fingerprint == f2.fingerprint

    # ── to_dict ──

    def test_to_dict_basic(self, sample_finding):
        d = sample_finding.to_dict()
        assert isinstance(d, dict)
        assert d["tool"] == "yara"
        assert d["severity"] == "high"
        assert d["finding_type"] == "malware"
        assert d["title"] == "YARA match: EvilRule"
        assert "fingerprint" in d
        assert d["fingerprint"] == sample_finding.fingerprint

    def test_to_dict_enums_serialized_as_strings(self, sample_finding):
        d = sample_finding.to_dict()
        assert isinstance(d["severity"], str)
        assert isinstance(d["finding_type"], str)

    def test_to_dict_includes_all_fields(self, sample_finding):
        d = sample_finding.to_dict()
        expected_keys = {
            "tool", "finding_type", "severity", "title", "description",
            "source_file", "line_number", "raw_output", "metadata",
            "mitre_attack", "timestamp", "fingerprint",
        }
        assert set(d.keys()) == expected_keys

    def test_to_dict_metadata_preserved(self, sample_finding):
        d = sample_finding.to_dict()
        assert d["metadata"]["rule"] == "EvilRule"

    def test_to_dict_mitre_preserved(self, sample_finding):
        d = sample_finding.to_dict()
        assert d["mitre_attack"] == ["T1059"]


# ── ScanReport dataclass ───────────────────────────────────────────────────


def _make_finding(
    tool: str = "test",
    title: str = "Test Finding",
    severity: Severity = Severity.MEDIUM,
    source_file: str = "/tmp/file",
    finding_type: FindingType = FindingType.MALWARE,
) -> Finding:
    return Finding(
        tool=tool,
        finding_type=finding_type,
        severity=severity,
        title=title,
        description=f"Description for {title}",
        source_file=source_file,
    )


class TestScanReport:
    def test_empty_report(self):
        report = ScanReport(target="/tmp/target")
        assert report.target == "/tmp/target"
        assert report.modules_run == []
        assert report.findings == []
        assert report.errors == []
        assert report.finished_at == ""
        assert report.tool_versions == {}

    def test_started_at_auto_populated(self):
        report = ScanReport(target="/tmp/target")
        assert report.started_at
        assert "T" in report.started_at

    def test_add_finding(self):
        report = ScanReport(target="/tmp/target")
        f = _make_finding()
        report.add_finding(f)
        assert len(report.findings) == 1
        assert report.findings[0] is f

    def test_add_findings(self):
        report = ScanReport(target="/tmp/target")
        findings = [_make_finding(title=f"F{i}") for i in range(5)]
        report.add_findings(findings)
        assert len(report.findings) == 5

    def test_add_findings_appends(self):
        report = ScanReport(target="/tmp/target")
        report.add_finding(_make_finding(title="First"))
        report.add_findings([_make_finding(title="Second"), _make_finding(title="Third")])
        assert len(report.findings) == 3


class TestScanReportDeduplication:
    def test_deduplicated_no_dupes(self):
        report = ScanReport(target="/tmp/target")
        report.add_findings([
            _make_finding(title="A", source_file="/a"),
            _make_finding(title="B", source_file="/b"),
        ])
        deduped = report.deduplicated()
        assert len(deduped) == 2

    def test_deduplicated_removes_exact_dupes(self):
        f1 = _make_finding(title="Same", source_file="/same")
        f2 = _make_finding(title="Same", source_file="/same")
        report = ScanReport(target="/tmp/target")
        report.add_findings([f1, f2])
        deduped = report.deduplicated()
        assert len(deduped) == 1

    def test_deduplicated_preserves_order(self):
        report = ScanReport(target="/tmp/target")
        findings = [
            _make_finding(title="First", source_file="/first"),
            _make_finding(title="Second", source_file="/second"),
            _make_finding(title="First", source_file="/first"),  # dupe
        ]
        report.add_findings(findings)
        deduped = report.deduplicated()
        assert len(deduped) == 2
        assert deduped[0].title == "First"
        assert deduped[1].title == "Second"

    def test_deduplicated_different_tools_not_deduped(self):
        """Same title/file from different tools should NOT be deduped."""
        f1 = _make_finding(tool="yara", title="Match", source_file="/f")
        f2 = _make_finding(tool="clamav", title="Match", source_file="/f")
        report = ScanReport(target="/tmp/target")
        report.add_findings([f1, f2])
        deduped = report.deduplicated()
        assert len(deduped) == 2


class TestScanReportCountsBySeverity:
    def test_empty_report(self):
        report = ScanReport(target="/tmp/target")
        assert report.counts_by_severity == {}

    def test_single_severity(self):
        report = ScanReport(target="/tmp/target")
        report.add_findings([
            _make_finding(severity=Severity.HIGH),
            _make_finding(severity=Severity.HIGH, title="Another", source_file="/b"),
        ])
        assert report.counts_by_severity == {"high": 2}

    def test_multiple_severities(self):
        report = ScanReport(target="/tmp/target")
        report.add_findings([
            _make_finding(severity=Severity.CRITICAL, title="C", source_file="/c"),
            _make_finding(severity=Severity.HIGH, title="H", source_file="/h"),
            _make_finding(severity=Severity.MEDIUM, title="M", source_file="/m"),
            _make_finding(severity=Severity.LOW, title="L", source_file="/l"),
            _make_finding(severity=Severity.INFO, title="I", source_file="/i"),
        ])
        counts = report.counts_by_severity
        assert counts["critical"] == 1
        assert counts["high"] == 1
        assert counts["medium"] == 1
        assert counts["low"] == 1
        assert counts["info"] == 1


class TestScanReportSerialization:
    def test_to_dict_structure(self):
        report = ScanReport(
            target="/tmp/target",
            modules_run=["scan", "hunt"],
            tool_versions={"yara": "4.3.0"},
        )
        report.add_finding(_make_finding(severity=Severity.HIGH))
        report.finished_at = "2024-01-01T00:00:00Z"

        d = report.to_dict()
        assert d["target"] == "/tmp/target"
        assert d["modules_run"] == ["scan", "hunt"]
        assert d["started_at"]
        assert d["finished_at"] == "2024-01-01T00:00:00Z"
        assert d["tool_versions"] == {"yara": "4.3.0"}
        assert d["summary"]["total_findings"] == 1
        assert "high" in d["summary"]["by_severity"]
        assert isinstance(d["findings"], list)
        assert isinstance(d["errors"], list)

    def test_to_dict_findings_are_deduplicated(self):
        report = ScanReport(target="/tmp/target")
        f = _make_finding()
        report.add_findings([f, f])  # exact dupe
        d = report.to_dict()
        # to_dict uses deduplicated()
        assert d["summary"]["total_findings"] == 2  # total count includes dupes
        assert len(d["findings"]) == 1  # deduplicated list

    def test_to_dict_errors_included(self):
        report = ScanReport(target="/tmp/target")
        report.errors.append("tool not found")
        d = report.to_dict()
        assert d["errors"] == ["tool not found"]

    def test_to_json_produces_valid_json(self):
        report = ScanReport(target="/tmp/target")
        report.add_finding(_make_finding())
        json_str = report.to_json()
        data = json.loads(json_str)
        assert data["target"] == "/tmp/target"

    def test_to_json_indent(self):
        report = ScanReport(target="/tmp/target")
        json_str = report.to_json(indent=4)
        # 4-space indent means lines should start with 4 spaces
        lines = json_str.split("\n")
        indented_lines = [l for l in lines if l.startswith("    ")]
        assert len(indented_lines) > 0

    def test_to_json_no_indent(self):
        report = ScanReport(target="/tmp/target")
        json_str = report.to_json(indent=0)
        # Should still be valid JSON
        data = json.loads(json_str)
        assert data["target"] == "/tmp/target"

    def test_findings_dict_contains_fingerprint(self):
        report = ScanReport(target="/tmp/target")
        report.add_finding(_make_finding())
        d = report.to_dict()
        for finding_dict in d["findings"]:
            assert "fingerprint" in finding_dict
            assert len(finding_dict["fingerprint"]) == 16
