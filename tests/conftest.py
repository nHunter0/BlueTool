"""Shared test fixtures for BlueTool tests."""

from __future__ import annotations

import pytest

from bluetool.core.config import ApiKeys, BlueToolConfig


@pytest.fixture
def config() -> BlueToolConfig:
    """Return a test config with dummy API keys."""
    return BlueToolConfig(
        api_keys=ApiKeys(
            virustotal="test-vt-key",
            abuseipdb="test-abuse-key",
            misp_url="https://misp.test.local",
            misp_key="test-misp-key",
        ),
    )


@pytest.fixture
def config_no_keys() -> BlueToolConfig:
    """Return a test config with no API keys configured."""
    return BlueToolConfig()
