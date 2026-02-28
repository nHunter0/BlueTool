"""Tests for the core config module — configuration management."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bluetool.core.config import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_SIGMA_RULES_PATHS,
    DEFAULT_SURICATA_RULES_PATHS,
    DEFAULT_TOOL_PATHS,
    DEFAULT_YARA_RULES_PATHS,
    ApiKeys,
    BlueToolConfig,
)


# ── ApiKeys dataclass ───────────────────────────────────────────────────────


class TestApiKeys:
    def test_defaults_are_empty(self):
        keys = ApiKeys()
        assert keys.virustotal == ""
        assert keys.abuseipdb == ""
        assert keys.misp_url == ""
        assert keys.misp_key == ""
        assert keys.opencti_url == ""
        assert keys.opencti_token == ""

    def test_custom_values(self):
        keys = ApiKeys(
            virustotal="vt_key",
            abuseipdb="ab_key",
            misp_url="https://misp.local",
            misp_key="misp_key",
            opencti_url="https://opencti.local",
            opencti_token="oc_token",
        )
        assert keys.virustotal == "vt_key"
        assert keys.abuseipdb == "ab_key"
        assert keys.misp_url == "https://misp.local"
        assert keys.misp_key == "misp_key"
        assert keys.opencti_url == "https://opencti.local"
        assert keys.opencti_token == "oc_token"


# ── BlueToolConfig defaults ─────────────────────────────────────────────────


class TestBlueToolConfigDefaults:
    def test_default_tool_paths(self):
        config = BlueToolConfig()
        assert config.tool_paths == DEFAULT_TOOL_PATHS
        # Default should be a copy, not a reference
        config.tool_paths["yara"] = "/custom/yara"
        assert DEFAULT_TOOL_PATHS["yara"] == "yara"

    def test_default_rules_paths(self):
        config = BlueToolConfig()
        assert config.yara_rules_paths == DEFAULT_YARA_RULES_PATHS
        assert config.sigma_rules_paths == DEFAULT_SIGMA_RULES_PATHS
        assert config.suricata_rules_paths == DEFAULT_SURICATA_RULES_PATHS

    def test_default_output_dir(self):
        config = BlueToolConfig()
        assert config.output_dir == "./bluetool-output"

    def test_default_max_timeout(self):
        config = BlueToolConfig()
        assert config.max_timeout == 600

    def test_default_api_keys_empty(self):
        config = BlueToolConfig()
        assert config.api_keys.virustotal == ""
        assert config.api_keys.abuseipdb == ""

    def test_all_expected_tools_present(self):
        config = BlueToolConfig()
        expected_tools = {
            "yara", "clamscan", "floss", "hayabusa", "chainsaw",
            "suricata", "zeek", "vol", "osqueryi",
        }
        assert set(config.tool_paths.keys()) == expected_tools


# ── BlueToolConfig save/load round-trip ─────────────────────────────────────


class TestBlueToolConfigSaveLoad:
    def test_save_creates_file(self, tmp_path):
        config = BlueToolConfig()
        path = tmp_path / "config.json"
        config.save(path)
        assert path.exists()

    def test_save_creates_parent_dirs(self, tmp_path):
        config = BlueToolConfig()
        path = tmp_path / "deep" / "nested" / "config.json"
        config.save(path)
        assert path.exists()

    def test_save_produces_valid_json(self, tmp_path):
        config = BlueToolConfig()
        path = tmp_path / "config.json"
        config.save(path)
        data = json.loads(path.read_text())
        assert isinstance(data, dict)
        assert "tool_paths" in data
        assert "api_keys" in data

    def test_roundtrip_preserves_defaults(self, tmp_path):
        original = BlueToolConfig()
        path = tmp_path / "config.json"
        original.save(path)

        loaded = BlueToolConfig.load(path)
        assert loaded.tool_paths == original.tool_paths
        assert loaded.yara_rules_paths == original.yara_rules_paths
        assert loaded.sigma_rules_paths == original.sigma_rules_paths
        assert loaded.suricata_rules_paths == original.suricata_rules_paths
        assert loaded.output_dir == original.output_dir
        assert loaded.max_timeout == original.max_timeout

    def test_roundtrip_preserves_api_keys(self, tmp_path):
        original = BlueToolConfig(
            api_keys=ApiKeys(
                virustotal="vt-secret",
                abuseipdb="ab-secret",
                misp_url="https://misp.test",
                misp_key="misp-secret",
                opencti_url="https://opencti.test",
                opencti_token="oc-secret",
            )
        )
        path = tmp_path / "config.json"
        original.save(path)

        loaded = BlueToolConfig.load(path)
        assert loaded.api_keys.virustotal == "vt-secret"
        assert loaded.api_keys.abuseipdb == "ab-secret"
        assert loaded.api_keys.misp_url == "https://misp.test"
        assert loaded.api_keys.misp_key == "misp-secret"
        assert loaded.api_keys.opencti_url == "https://opencti.test"
        assert loaded.api_keys.opencti_token == "oc-secret"

    def test_roundtrip_preserves_custom_tool_paths(self, tmp_path):
        original = BlueToolConfig(
            tool_paths={"yara": "/opt/bin/yara", "clamscan": "/usr/local/bin/clamscan"},
        )
        path = tmp_path / "config.json"
        original.save(path)

        loaded = BlueToolConfig.load(path)
        assert loaded.tool_paths["yara"] == "/opt/bin/yara"
        assert loaded.tool_paths["clamscan"] == "/usr/local/bin/clamscan"

    def test_roundtrip_preserves_custom_timeout(self, tmp_path):
        original = BlueToolConfig(max_timeout=120)
        path = tmp_path / "config.json"
        original.save(path)

        loaded = BlueToolConfig.load(path)
        assert loaded.max_timeout == 120

    def test_roundtrip_preserves_custom_output_dir(self, tmp_path):
        original = BlueToolConfig(output_dir="/tmp/custom-output")
        path = tmp_path / "config.json"
        original.save(path)

        loaded = BlueToolConfig.load(path)
        assert loaded.output_dir == "/tmp/custom-output"


# ── BlueToolConfig.load edge cases ──────────────────────────────────────────


class TestBlueToolConfigLoadEdgeCases:
    def test_load_missing_file_returns_defaults(self, tmp_path):
        path = tmp_path / "nonexistent.json"
        config = BlueToolConfig.load(path)
        assert config.tool_paths == DEFAULT_TOOL_PATHS
        assert config.max_timeout == 600

    def test_load_partial_config_uses_defaults_for_missing(self, tmp_path):
        """A config file that only sets some keys should use defaults for the rest."""
        path = tmp_path / "partial.json"
        path.write_text(json.dumps({
            "output_dir": "/custom/output",
        }))
        config = BlueToolConfig.load(path)
        assert config.output_dir == "/custom/output"
        assert config.tool_paths == DEFAULT_TOOL_PATHS
        assert config.max_timeout == 600

    def test_load_empty_api_keys_section(self, tmp_path):
        path = tmp_path / "config.json"
        path.write_text(json.dumps({"api_keys": {}}))
        config = BlueToolConfig.load(path)
        assert config.api_keys.virustotal == ""
        assert config.api_keys.abuseipdb == ""

    def test_load_with_extra_unknown_fields(self, tmp_path):
        """Unknown fields in JSON should not cause errors."""
        path = tmp_path / "config.json"
        path.write_text(json.dumps({
            "tool_paths": DEFAULT_TOOL_PATHS,
            "unknown_field": "should be ignored",
            "api_keys": {},
        }))
        config = BlueToolConfig.load(path)
        assert config.tool_paths == DEFAULT_TOOL_PATHS

    def test_save_overwrites_existing(self, tmp_path):
        path = tmp_path / "config.json"
        config1 = BlueToolConfig(output_dir="/first")
        config1.save(path)

        config2 = BlueToolConfig(output_dir="/second")
        config2.save(path)

        loaded = BlueToolConfig.load(path)
        assert loaded.output_dir == "/second"


# ── Module-level constants ──────────────────────────────────────────────────


class TestConfigConstants:
    def test_default_config_path_is_in_home(self):
        assert ".bluetool" in str(DEFAULT_CONFIG_PATH)
        assert "config.json" in str(DEFAULT_CONFIG_PATH)

    def test_default_tool_paths_not_empty(self):
        assert len(DEFAULT_TOOL_PATHS) > 0

    def test_default_yara_rules_paths_not_empty(self):
        assert len(DEFAULT_YARA_RULES_PATHS) > 0

    def test_default_sigma_rules_paths_not_empty(self):
        assert len(DEFAULT_SIGMA_RULES_PATHS) > 0

    def test_default_suricata_rules_paths_not_empty(self):
        assert len(DEFAULT_SURICATA_RULES_PATHS) > 0
