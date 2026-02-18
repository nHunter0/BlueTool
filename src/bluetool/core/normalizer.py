"""Normalize findings from different tools into a common schema."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    MALWARE = "malware"
    SUSPICIOUS_FILE = "suspicious_file"
    NETWORK_ALERT = "network_alert"
    LOG_ALERT = "log_alert"
    IOC_MATCH = "ioc_match"
    FORENSIC_ARTIFACT = "forensic_artifact"
    VULNERABILITY = "vulnerability"
    REPUTATION = "reputation"


@dataclass
class Finding:
    """A single normalized finding from any tool."""

    tool: str
    finding_type: FindingType
    severity: Severity
    title: str
    description: str
    source_file: str = ""
    line_number: int | None = None
    raw_output: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    mitre_attack: list[str] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def fingerprint(self) -> str:
        """Unique hash for deduplication."""
        key = f"{self.tool}:{self.finding_type}:{self.title}:{self.source_file}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["finding_type"] = self.finding_type.value
        d["severity"] = self.severity.value
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class ScanReport:
    """Aggregated report from one or more tool runs."""

    target: str
    modules_run: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    finished_at: str = ""
    tool_versions: dict[str, str] = field(default_factory=dict)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def add_findings(self, findings: list[Finding]) -> None:
        self.findings.extend(findings)

    def deduplicated(self) -> list[Finding]:
        seen: set[str] = set()
        out: list[Finding] = []
        for f in self.findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                out.append(f)
        return out

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "modules_run": self.modules_run,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "tool_versions": self.tool_versions,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self.counts_by_severity,
            },
            "findings": [f.to_dict() for f in self.deduplicated()],
            "errors": self.errors,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
