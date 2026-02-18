"""Configuration management for BlueTool."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path.home() / ".bluetool" / "config.json"

# Default tool binary names (override in config if installed elsewhere)
DEFAULT_TOOL_PATHS: dict[str, str] = {
    "yara": "yara",
    "clamscan": "clamscan",
    "floss": "floss",
    "hayabusa": "hayabusa",
    "chainsaw": "chainsaw",
    "suricata": "suricata",
    "zeek": "zeek",
    "vol": "vol",          # volatility3
    "osqueryi": "osqueryi",
}

# Default YARA rules paths to search
DEFAULT_YARA_RULES_PATHS: list[str] = [
    "./rules/yara",
    "/usr/share/yara-rules",
    "/opt/bluetool/rules/yara",
]

# Default Sigma rules paths
DEFAULT_SIGMA_RULES_PATHS: list[str] = [
    "./rules/sigma",
    "/usr/share/sigma-rules",
    "/opt/bluetool/rules/sigma",
]

# Default Suricata rules paths
DEFAULT_SURICATA_RULES_PATHS: list[str] = [
    "./rules/suricata",
    "/etc/suricata/rules",
    "/var/lib/suricata/rules",
]


@dataclass
class ApiKeys:
    """API keys for threat intelligence services."""

    virustotal: str = ""
    abuseipdb: str = ""
    misp_url: str = ""
    misp_key: str = ""
    opencti_url: str = ""
    opencti_token: str = ""


@dataclass
class BlueToolConfig:
    """Main configuration for BlueTool."""

    tool_paths: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_TOOL_PATHS))
    yara_rules_paths: list[str] = field(default_factory=lambda: list(DEFAULT_YARA_RULES_PATHS))
    sigma_rules_paths: list[str] = field(default_factory=lambda: list(DEFAULT_SIGMA_RULES_PATHS))
    suricata_rules_paths: list[str] = field(default_factory=lambda: list(DEFAULT_SURICATA_RULES_PATHS))
    api_keys: ApiKeys = field(default_factory=ApiKeys)
    output_dir: str = "./bluetool-output"
    max_timeout: int = 600

    def save(self, path: Path | None = None) -> None:
        p = path or DEFAULT_CONFIG_PATH
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "tool_paths": self.tool_paths,
            "yara_rules_paths": self.yara_rules_paths,
            "sigma_rules_paths": self.sigma_rules_paths,
            "suricata_rules_paths": self.suricata_rules_paths,
            "api_keys": {
                "virustotal": self.api_keys.virustotal,
                "abuseipdb": self.api_keys.abuseipdb,
                "misp_url": self.api_keys.misp_url,
                "misp_key": self.api_keys.misp_key,
                "opencti_url": self.api_keys.opencti_url,
                "opencti_token": self.api_keys.opencti_token,
            },
            "output_dir": self.output_dir,
            "max_timeout": self.max_timeout,
        }
        p.write_text(json.dumps(data, indent=2))

    @classmethod
    def load(cls, path: Path | None = None) -> "BlueToolConfig":
        p = path or DEFAULT_CONFIG_PATH
        if not p.exists():
            return cls()
        data = json.loads(p.read_text())
        api_data = data.get("api_keys", {})
        return cls(
            tool_paths=data.get("tool_paths", dict(DEFAULT_TOOL_PATHS)),
            yara_rules_paths=data.get("yara_rules_paths", list(DEFAULT_YARA_RULES_PATHS)),
            sigma_rules_paths=data.get("sigma_rules_paths", list(DEFAULT_SIGMA_RULES_PATHS)),
            suricata_rules_paths=data.get("suricata_rules_paths", list(DEFAULT_SURICATA_RULES_PATHS)),
            api_keys=ApiKeys(**api_data),
            output_dir=data.get("output_dir", "./bluetool-output"),
            max_timeout=data.get("max_timeout", 600),
        )
