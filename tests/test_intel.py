"""Tests for the intel (threat-intelligence) module."""

from __future__ import annotations

import pytest
import requests

from bluetool.core.config import ApiKeys, BlueToolConfig
from bluetool.core.normalizer import FindingType, Severity
from bluetool.modules.intel import (
    _query_abuseipdb,
    _query_misp,
    _query_virustotal,
    detect_ioc_type,
    run_intel_check,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_config(
    *,
    vt_key: str = "",
    abuse_key: str = "",
    misp_url: str = "",
    misp_key: str = "",
) -> BlueToolConfig:
    return BlueToolConfig(
        api_keys=ApiKeys(
            virustotal=vt_key,
            abuseipdb=abuse_key,
            misp_url=misp_url,
            misp_key=misp_key,
        )
    )


# ---------------------------------------------------------------------------
# IOC type auto-detection
# ---------------------------------------------------------------------------


class TestDetectIocType:
    def test_ipv4(self):
        assert detect_ioc_type("8.8.8.8") == "ip"

    def test_ipv4_large_octets(self):
        assert detect_ioc_type("192.168.1.1") == "ip"

    def test_md5_hash(self):
        assert detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e") == "hash"

    def test_sha1_hash(self):
        assert detect_ioc_type("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "hash"

    def test_sha256_hash(self):
        h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert detect_ioc_type(h) == "hash"

    def test_domain(self):
        assert detect_ioc_type("evil.example.com") == "domain"

    def test_domain_simple(self):
        assert detect_ioc_type("malware.io") == "domain"

    def test_url_is_not_domain(self):
        with pytest.raises(ValueError):
            detect_ioc_type("https://evil.example.com/path")

    def test_unknown_raises(self):
        with pytest.raises(ValueError):
            detect_ioc_type("not-an-ioc")


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------


class TestAbuseIPDB:
    """Unit tests for the AbuseIPDB query function."""

    @pytest.fixture()
    def abuse_response_factory(self):
        """Return a helper that builds a mock AbuseIPDB JSON response."""

        def _make(score: int, reports: int = 10) -> dict:
            return {
                "data": {
                    "abuseConfidenceScore": score,
                    "totalReports": reports,
                    "countryCode": "US",
                    "usageType": "Data Center/Web Hosting/Transit",
                    "isTor": False,
                }
            }

        return _make

    def test_skips_non_ip(self):
        findings, errors = _query_abuseipdb("evil.com", "domain", "key123")
        assert findings == []
        assert errors == []

    def test_no_api_key(self):
        findings, errors = _query_abuseipdb("1.2.3.4", "ip", "")
        assert findings == []
        assert len(errors) == 1
        assert "No API key configured for AbuseIPDB" in errors[0]

    @pytest.mark.parametrize(
        ("score", "expected_severity"),
        [
            (100, Severity.CRITICAL),
            (75, Severity.CRITICAL),
            (74, Severity.HIGH),
            (50, Severity.HIGH),
            (49, Severity.MEDIUM),
            (25, Severity.MEDIUM),
            (24, Severity.LOW),
            (0, Severity.LOW),
        ],
    )
    def test_severity_thresholds(
        self, mocker, abuse_response_factory, score, expected_severity
    ):
        mock_resp = mocker.Mock()
        mock_resp.json.return_value = abuse_response_factory(score)
        mock_resp.raise_for_status = mocker.Mock()
        mocker.patch("bluetool.modules.intel.requests.get", return_value=mock_resp)

        findings, errors = _query_abuseipdb("1.2.3.4", "ip", "testkey")

        assert errors == []
        assert len(findings) == 1
        assert findings[0].severity == expected_severity
        assert findings[0].finding_type == FindingType.REPUTATION
        assert findings[0].tool == "abuseipdb"
        assert findings[0].metadata["abuseConfidenceScore"] == score

    def test_http_error(self, mocker):
        mocker.patch(
            "bluetool.modules.intel.requests.get",
            side_effect=requests.ConnectionError("connection refused"),
        )
        findings, errors = _query_abuseipdb("1.2.3.4", "ip", "testkey")
        assert findings == []
        assert len(errors) == 1
        assert "AbuseIPDB request failed" in errors[0]

    def test_timeout_error(self, mocker):
        mocker.patch(
            "bluetool.modules.intel.requests.get",
            side_effect=requests.Timeout("read timed out"),
        )
        findings, errors = _query_abuseipdb("1.2.3.4", "ip", "testkey")
        assert findings == []
        assert len(errors) == 1
        assert "AbuseIPDB request failed" in errors[0]


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------


class TestVirusTotal:
    """Unit tests for the VirusTotal query function."""

    @pytest.fixture()
    def vt_response_factory(self):
        def _make(malicious: int = 0, suspicious: int = 0) -> dict:
            return {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": malicious,
                            "suspicious": suspicious,
                            "harmless": 60,
                            "undetected": 10,
                        }
                    }
                }
            }

        return _make

    def test_no_api_key(self):
        findings, errors = _query_virustotal("abc123", "hash", "")
        assert findings == []
        assert "No API key configured for VirusTotal" in errors[0]

    @pytest.mark.parametrize(
        ("malicious", "expected_severity"),
        [
            (10, Severity.CRITICAL),
            (5, Severity.CRITICAL),
            (4, Severity.HIGH),
            (2, Severity.HIGH),
            (1, Severity.MEDIUM),
            (0, Severity.INFO),
        ],
    )
    def test_severity_thresholds(
        self, mocker, vt_response_factory, malicious, expected_severity
    ):
        mock_resp = mocker.Mock()
        mock_resp.json.return_value = vt_response_factory(malicious=malicious)
        mock_resp.raise_for_status = mocker.Mock()
        mocker.patch("bluetool.modules.intel.requests.get", return_value=mock_resp)

        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        findings, errors = _query_virustotal(sha256, "hash", "vtkey")

        assert errors == []
        assert len(findings) == 1
        assert findings[0].severity == expected_severity
        assert findings[0].finding_type == FindingType.IOC_MATCH
        assert findings[0].tool == "virustotal"
        assert findings[0].metadata["malicious"] == malicious

    def test_ip_uses_ip_addresses_endpoint(self, mocker, vt_response_factory):
        mock_resp = mocker.Mock()
        mock_resp.json.return_value = vt_response_factory(malicious=0)
        mock_resp.raise_for_status = mocker.Mock()
        mock_get = mocker.patch(
            "bluetool.modules.intel.requests.get", return_value=mock_resp
        )

        _query_virustotal("8.8.8.8", "ip", "vtkey")

        mock_get.assert_called_once()
        call_url = mock_get.call_args[0][0]
        assert "/ip_addresses/" in call_url

    def test_domain_uses_domains_endpoint(self, mocker, vt_response_factory):
        mock_resp = mocker.Mock()
        mock_resp.json.return_value = vt_response_factory(malicious=0)
        mock_resp.raise_for_status = mocker.Mock()
        mock_get = mocker.patch(
            "bluetool.modules.intel.requests.get", return_value=mock_resp
        )

        _query_virustotal("evil.com", "domain", "vtkey")

        mock_get.assert_called_once()
        call_url = mock_get.call_args[0][0]
        assert "/domains/" in call_url

    def test_http_error(self, mocker):
        mocker.patch(
            "bluetool.modules.intel.requests.get",
            side_effect=requests.HTTPError("403 Forbidden"),
        )
        findings, errors = _query_virustotal("abc", "hash", "vtkey")
        assert findings == []
        assert len(errors) == 1
        assert "VirusTotal request failed" in errors[0]


# ---------------------------------------------------------------------------
# MISP
# ---------------------------------------------------------------------------


class TestMISP:
    """Unit tests for the MISP query function."""

    MISP_URL = "https://misp.local"

    def test_no_api_key(self):
        findings, errors = _query_misp("1.2.3.4", "ip", self.MISP_URL, "")
        assert findings == []
        assert "No API key configured for MISP" in errors[0]

    def test_no_misp_url(self):
        findings, errors = _query_misp("1.2.3.4", "ip", "", "somekey")
        assert findings == []
        assert "No MISP URL configured" in errors[0]

    def test_matches_found(self, mocker):
        misp_resp = {
            "response": {
                "Attribute": [
                    {
                        "value": "1.2.3.4",
                        "category": "Network activity",
                        "type": "ip-dst",
                        "event_id": "42",
                    },
                    {
                        "value": "1.2.3.4",
                        "category": "Network activity",
                        "type": "ip-src",
                        "event_id": "99",
                    },
                ]
            }
        }
        mock_resp = mocker.Mock()
        mock_resp.json.return_value = misp_resp
        mock_resp.raise_for_status = mocker.Mock()
        mocker.patch("bluetool.modules.intel.requests.post", return_value=mock_resp)

        findings, errors = _query_misp("1.2.3.4", "ip", self.MISP_URL, "mispkey")

        assert errors == []
        assert len(findings) == 2
        assert findings[0].finding_type == FindingType.IOC_MATCH
        assert findings[0].severity == Severity.HIGH
        assert findings[0].tool == "misp"
        assert findings[0].metadata["event_id"] == "42"
        assert findings[1].metadata["event_id"] == "99"

    def test_no_matches(self, mocker):
        mock_resp = mocker.Mock()
        mock_resp.json.return_value = {"response": {"Attribute": []}}
        mock_resp.raise_for_status = mocker.Mock()
        mocker.patch("bluetool.modules.intel.requests.post", return_value=mock_resp)

        findings, errors = _query_misp("clean.example.com", "domain", self.MISP_URL, "mispkey")

        assert errors == []
        assert findings == []

    def test_http_error(self, mocker):
        mocker.patch(
            "bluetool.modules.intel.requests.post",
            side_effect=requests.ConnectionError("refused"),
        )
        findings, errors = _query_misp("1.2.3.4", "ip", self.MISP_URL, "mispkey")
        assert findings == []
        assert len(errors) == 1
        assert "MISP request failed" in errors[0]


# ---------------------------------------------------------------------------
# Integration: run_intel_check
# ---------------------------------------------------------------------------


class TestRunIntelCheck:
    """Tests for the top-level orchestrator function."""

    def test_auto_detect_ip(self, mocker):
        """Auto-detect should resolve an IP and hit AbuseIPDB + VT + MISP."""
        mock_get = mocker.patch("bluetool.modules.intel.requests.get")
        mock_post = mocker.patch("bluetool.modules.intel.requests.post")

        # AbuseIPDB response
        abuse_resp = mocker.Mock()
        abuse_resp.json.return_value = {
            "data": {
                "abuseConfidenceScore": 80,
                "totalReports": 5,
                "countryCode": "RU",
                "usageType": "ISP",
                "isTor": True,
            }
        }
        abuse_resp.raise_for_status = mocker.Mock()

        # VT response
        vt_resp = mocker.Mock()
        vt_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 3,
                        "suspicious": 1,
                        "harmless": 50,
                        "undetected": 10,
                    }
                }
            }
        }
        vt_resp.raise_for_status = mocker.Mock()

        # Two GET calls: first AbuseIPDB, second VT
        mock_get.side_effect = [abuse_resp, vt_resp]

        # MISP response
        misp_resp = mocker.Mock()
        misp_resp.json.return_value = {"response": {"Attribute": []}}
        misp_resp.raise_for_status = mocker.Mock()
        mock_post.return_value = misp_resp

        config = _make_config(
            abuse_key="ak", vt_key="vk", misp_url="https://misp.local", misp_key="mk"
        )
        findings, errors, versions = run_intel_check("1.2.3.4", "auto", config)

        assert errors == []
        assert len(findings) == 2  # AbuseIPDB + VT (MISP returned nothing)
        assert findings[0].tool == "abuseipdb"
        assert findings[0].severity == Severity.CRITICAL
        assert findings[1].tool == "virustotal"
        assert findings[1].severity == Severity.HIGH
        assert "abuseipdb" in versions
        assert "virustotal" in versions
        assert "misp" in versions

    def test_auto_detect_hash(self, mocker):
        """Auto-detect hash should skip AbuseIPDB."""
        mock_get = mocker.patch("bluetool.modules.intel.requests.get")
        mock_post = mocker.patch("bluetool.modules.intel.requests.post")

        vt_resp = mocker.Mock()
        vt_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 60,
                        "undetected": 10,
                    }
                }
            }
        }
        vt_resp.raise_for_status = mocker.Mock()
        mock_get.return_value = vt_resp

        misp_resp = mocker.Mock()
        misp_resp.json.return_value = {"response": {"Attribute": []}}
        misp_resp.raise_for_status = mocker.Mock()
        mock_post.return_value = misp_resp

        config = _make_config(
            vt_key="vk", misp_url="https://misp.local", misp_key="mk"
        )
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        findings, errors, versions = run_intel_check(md5, "auto", config)

        assert errors == []
        # Only VT finding (AbuseIPDB skipped for non-IP, MISP returned nothing)
        assert len(findings) == 1
        assert findings[0].tool == "virustotal"

    def test_no_api_keys_configured(self):
        """When no keys are configured we get errors but no crash."""
        config = _make_config()  # all keys empty
        findings, errors, versions = run_intel_check("1.2.3.4", "ip", config)

        assert findings == []
        assert len(errors) == 3
        assert any("AbuseIPDB" in e for e in errors)
        assert any("VirusTotal" in e for e in errors)
        assert any("MISP" in e for e in errors)
        assert versions == {}

    def test_partial_api_keys(self, mocker):
        """Only services with keys should be queried."""
        mock_get = mocker.patch("bluetool.modules.intel.requests.get")

        vt_resp = mocker.Mock()
        vt_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 1,
                        "suspicious": 0,
                        "harmless": 60,
                        "undetected": 10,
                    }
                }
            }
        }
        vt_resp.raise_for_status = mocker.Mock()
        mock_get.return_value = vt_resp

        config = _make_config(vt_key="vtonly")
        findings, errors, versions = run_intel_check(
            "d41d8cd98f00b204e9800998ecf8427e", "hash", config
        )

        # VT succeeds; AbuseIPDB skipped (not an IP); MISP missing key
        assert len(findings) == 1
        assert findings[0].tool == "virustotal"
        assert any("MISP" in e for e in errors)
        assert "virustotal" in versions

    def test_auto_detect_failure(self):
        """Unrecognisable IOC with auto type returns an error."""
        config = _make_config()
        findings, errors, versions = run_intel_check(":::bad:::", "auto", config)

        assert findings == []
        assert len(errors) == 1
        assert "Cannot auto-detect" in errors[0]

    def test_http_errors_all_services(self, mocker):
        """HTTP failures across all services are captured gracefully."""
        mocker.patch(
            "bluetool.modules.intel.requests.get",
            side_effect=requests.Timeout("timed out"),
        )
        mocker.patch(
            "bluetool.modules.intel.requests.post",
            side_effect=requests.ConnectionError("refused"),
        )

        config = _make_config(
            abuse_key="ak", vt_key="vk", misp_url="https://misp.local", misp_key="mk"
        )
        findings, errors, versions = run_intel_check("1.2.3.4", "ip", config)

        assert findings == []
        # AbuseIPDB timeout, VT timeout, MISP connection error
        assert len(errors) == 3
        assert any("AbuseIPDB" in e for e in errors)
        assert any("VirusTotal" in e for e in errors)
        assert any("MISP" in e for e in errors)
