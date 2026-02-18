```
 ____  _            _____           _
| __ )| |_   _  ___|_   _|__   ___ | |
|  _ \| | | | |/ _ \ | |/ _ \ / _ \| |
| |_) | | |_| |  __/ | | (_) | (_) | |
|____/|_|\__,_|\___| |_|\___/ \___/|_|
```

# BlueTool -- Unified Blue Team CLI

**One interface. Ten tools. Zero context switching.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Status: Alpha](https://img.shields.io/badge/status-alpha-orange.svg)]()
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

---

## Overview

BlueTool is a unified command-line interface that wraps the most essential open-source blue team tools into a single, consistent workflow. Instead of juggling ten different binaries with ten different output formats, BlueTool provides:

- **One command** to scan files for malware (YARA + ClamAV + FLOSS)
- **One command** to hunt through Windows event logs (Hayabusa + Chainsaw + Sigma)
- **One command** to analyze network captures (Suricata + Zeek)
- **One command** to query threat intelligence feeds (VirusTotal, AbuseIPDB, MISP)
- **One command** to perform memory forensics (Volatility3 + OSQuery)
- **Normalized JSON output** with a common finding schema across all tools
- **Automatic deduplication** and severity-ranked reporting
- **HTML reports** generated from Jinja2 templates

BlueTool is built for SOC analysts, incident responders, threat hunters, and forensic investigators who need to move fast during investigations without wrestling with tool-specific syntax and output formats.

---

## Architecture

```
                          +--------------------+
                          |   bluetool CLI     |
                          |  (click + rich)    |
                          +--------+-----------+
                                   |
            +----------+-----------+-----------+----------+
            |          |           |           |          |
        +---v---+  +---v---+  +---v----+  +---v---+  +--v----+
        | scan  |  | hunt  |  |network |  | intel |  |forens.|
        +---+---+  +---+---+  +---+----+  +---+---+  +--+----+
            |          |           |           |         |
     +------+---+ +----+----+ +---+----+ +----+---+ +---+------+
     |YARA      | |Hayabusa | |Suricata| |VT API  | |Volatil.3 |
     |ClamAV    | |Chainsaw | |Zeek    | |AbuseIP | |OSQuery   |
     |FLOSS     | |         | |        | |MISP    | |          |
     +----------+ +---------+ +--------+ +--------+ +----------+
            |          |           |           |         |
            +----------+-----------+-----------+---------+
                                   |
                      +------------v------------+
                      |     core/normalizer     |
                      |  (Finding + ScanReport) |
                      +------------+------------+
                                   |
                      +------------v------------+
                      |     core/reporter       |
                      |   JSON + HTML output    |
                      +-------------------------+
```

Every module calls its wrapped tools via subprocess, parses their output, and normalizes each result into a common `Finding` dataclass with fields for severity, MITRE ATT&CK mappings, source file, and raw output. Findings are deduplicated by fingerprint (SHA-256 of tool + type + title + source) before being written to the final report.

---

## Quick Start

### Install BlueTool

```bash
pip install bluetool
```

Or install from source:

```bash
git clone https://github.com/ralf-test/bluetool.git
cd bluetool
pip install -e ".[dev]"
```

### Create a default configuration file

```bash
bluetool init
```

This creates `~/.bluetool/config.json` with default tool paths and empty API key fields.

### Check which tools are available

```bash
bluetool status
```

This prints a table showing each wrapped tool, whether it is installed, and its detected version.

### Run your first scan

```bash
bluetool scan ./suspicious-files/
```

---

## Commands

### `bluetool scan <target>`

Scan files or directories for malware using YARA, ClamAV, and FLOSS.

```bash
# Basic scan
bluetool scan ./malware-samples/

# Scan with custom YARA rules
bluetool scan ./samples/ --rules ./my-yara-rules/

# JSON output only (no HTML report)
bluetool scan ./samples/ --output ./results --json-only
```

| Option | Description |
|--------|-------------|
| `--rules, -r` | Path to a custom YARA rules directory |
| `--output, -o` | Output directory (default: `./bluetool-output`) |
| `--json-only` | Suppress HTML report generation |

---

### `bluetool hunt <path>`

Hunt through Windows event logs using Hayabusa and Chainsaw with Sigma rules.

```bash
# Hunt through exported EVTX logs
bluetool hunt ./evtx-logs/

# Hunt with custom Sigma rules
bluetool hunt /cases/incident-42/logs/ --rules ./sigma-rules/

# Output JSON only
bluetool hunt ./logs/ --json-only
```

| Option | Description |
|--------|-------------|
| `--rules, -r` | Path to a custom Sigma rules directory |
| `--output, -o` | Output directory (default: `./bluetool-output`) |
| `--json-only` | Suppress HTML report generation |

---

### `bluetool network <pcap>`

Analyze PCAP files using Suricata (IDS alerting) and Zeek (protocol analysis).

```bash
# Analyze a packet capture
bluetool network ./capture.pcap

# With custom Suricata rules
bluetool network ./traffic.pcap --rules /etc/suricata/custom-rules/
```

| Option | Description |
|--------|-------------|
| `--rules, -r` | Path to a custom Suricata rules directory |
| `--output, -o` | Output directory (default: `./bluetool-output`) |
| `--json-only` | Suppress HTML report generation |

---

### `bluetool intel <ioc>`

Check indicators of compromise against threat intelligence feeds (VirusTotal, AbuseIPDB, MISP).

```bash
# Auto-detect IOC type
bluetool intel 192.168.1.100

# Specify IOC type explicitly
bluetool intel d41d8cd98f00b204e9800998ecf8427e --type hash
bluetool intel evil-domain.com --type domain
```

| Option | Description |
|--------|-------------|
| `--type, -t` | IOC type: `ip`, `hash`, `domain`, or `auto` (default: `auto`) |
| `--output, -o` | Output directory (default: `./bluetool-output`) |
| `--json-only` | Suppress HTML report generation |

---

### `bluetool forensic <dump>`

Analyze memory dumps with Volatility3 and query the live system with OSQuery.

```bash
# Analyze a memory dump
bluetool forensic ./memory.raw

# Specify a Volatility OS profile
bluetool forensic ./memory.dmp --profile Win10x64_19041
```

| Option | Description |
|--------|-------------|
| `--profile, -p` | Volatility OS profile for the memory image |
| `--output, -o` | Output directory (default: `./bluetool-output`) |
| `--json-only` | Suppress HTML report generation |

---

### `bluetool status`

Display an overview of all wrapped tools and their installation status.

```bash
bluetool status
```

Example output:

```
BlueTool v0.1.0 -- Unified Blue Team CLI

                    Tool Status
+----------+----------+-----------+---------+-------------------------------+
| Module   | Tool     | Status    | Version | Description                   |
+----------+----------+-----------+---------+-------------------------------+
| scan     | yara     | installed | 4.5.5   | YARA -- malware pattern match |
| scan     | clamscan | installed | 1.5.1   | ClamAV -- antivirus scanning  |
| scan     | floss    | missing   | -       | FLOSS -- string extraction    |
| hunt     | hayabusa | installed | 3.8.0   | Hayabusa -- log threat hunt   |
| hunt     | chainsaw | installed | 2.13.1  | Chainsaw -- log analysis      |
| network  | suricata | installed | 8.0.3   | Suricata -- IDS/IPS engine    |
| network  | zeek     | missing   | -       | Zeek -- traffic analysis      |
| forensic | vol      | installed | 2.27.0  | Volatility3 -- memory forens. |
| forensic | osqueryi | installed | 5.21.0  | OSQuery -- endpoint querying  |
+----------+----------+-----------+---------+-------------------------------+
```

---

### `bluetool init`

Create the default configuration file at `~/.bluetool/config.json`.

```bash
bluetool init
```

---

## Wrapped Tools Reference

The table below documents each external tool that BlueTool wraps, its latest upstream release, what BlueTool uses it for, and how to install it.

| Tool | Repository | Latest Release | BlueTool Module | Purpose | Install |
|------|-----------|---------------|-----------------|---------|---------|
| **YARA** | [VirusTotal/yara](https://github.com/VirusTotal/yara) | `v4.5.5` | `scan` | Pattern-based malware signature matching against files and directories | `brew install yara` / `apt install yara` / `choco install yara` |
| **ClamAV** | [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav) | `clamav-1.5.1` | `scan` | Antivirus engine for detecting trojans, viruses, and other malicious threats | `brew install clamav` / `apt install clamav` / `choco install clamav` |
| **FLOSS** | [mandiant/flare-floss](https://github.com/mandiant/flare-floss) | `v3.1.1` | `scan` | Extraction of obfuscated strings from malware binaries using static analysis | Download binary from [releases](https://github.com/mandiant/flare-floss/releases) or `pip install flare-floss` |
| **Hayabusa** | [Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa) | `v3.8.0` | `hunt` | Sigma-based threat hunting and fast forensics timeline generation for Windows event logs | Download binary from [releases](https://github.com/Yamato-Security/hayabusa/releases) |
| **Chainsaw** | [WithSecureLabs/chainsaw](https://github.com/WithSecureLabs/chainsaw) | `v2.13.1` | `hunt` | Rapid search and hunt through Windows forensic artefacts (EVTX, Shimcache, SRUM, MFT) | Download binary from [releases](https://github.com/WithSecureLabs/chainsaw/releases) or `cargo install chainsaw` |
| **Suricata** | [OISF/suricata](https://github.com/OISF/suricata) | `suricata-8.0.3` | `network` | Network intrusion detection/prevention system and deep packet inspection | `brew install suricata` / `apt install suricata` / [build from source](https://docs.suricata.io/en/latest/install.html) |
| **Zeek** | [zeek/zeek](https://github.com/zeek/zeek) | `v8.0.6` | `network` | Passive network traffic analysis framework for protocol logging and anomaly detection | `brew install zeek` / [binary packages](https://github.com/zeek/zeek/wiki/Binary-Packages) |
| **Volatility3** | [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) | `v2.27.0` | `forensic` | Advanced memory forensics framework for analyzing RAM dumps from Windows, Linux, and macOS | `pip install volatility3` or download from [releases](https://github.com/volatilityfoundation/volatility3/releases) |
| **OSQuery** | [osquery/osquery](https://github.com/osquery/osquery) | `5.21.0` | `forensic` | SQL-powered operating system instrumentation, monitoring, and endpoint analytics | `brew install osquery` / `apt install osquery` / `choco install osquery` / [download](https://osquery.io/downloads) |
| **Sigma Rules** | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `r2026-01-01` | `hunt` | Community detection rules in generic signature format consumed by Hayabusa and Chainsaw | `git clone https://github.com/SigmaHQ/sigma.git` |

> **Note:** BlueTool does not bundle any of these tools. They must be installed separately and available on your `PATH`, or their locations must be specified in the configuration file. Run `bluetool status` at any time to verify which tools are detected.

---

## Configuration

BlueTool reads its configuration from `~/.bluetool/config.json`. Run `bluetool init` to generate the default file, then edit it to match your environment.

### Full configuration schema

```json
{
  "tool_paths": {
    "yara": "yara",
    "clamscan": "clamscan",
    "floss": "floss",
    "hayabusa": "hayabusa",
    "chainsaw": "chainsaw",
    "suricata": "suricata",
    "zeek": "zeek",
    "vol": "vol",
    "osqueryi": "osqueryi"
  },
  "yara_rules_paths": [
    "./rules/yara",
    "/usr/share/yara-rules",
    "/opt/bluetool/rules/yara"
  ],
  "sigma_rules_paths": [
    "./rules/sigma",
    "/usr/share/sigma-rules",
    "/opt/bluetool/rules/sigma"
  ],
  "suricata_rules_paths": [
    "./rules/suricata",
    "/etc/suricata/rules",
    "/var/lib/suricata/rules"
  ],
  "api_keys": {
    "virustotal": "",
    "abuseipdb": "",
    "misp_url": "",
    "misp_key": "",
    "opencti_url": "",
    "opencti_token": ""
  },
  "output_dir": "./bluetool-output",
  "max_timeout": 600
}
```

### Configuration fields

| Field | Type | Description |
|-------|------|-------------|
| `tool_paths` | `object` | Override binary names or paths for each wrapped tool. Use this if a tool is installed in a non-standard location. |
| `yara_rules_paths` | `array` | Directories to search for `.yar`/`.yara` rule files. Checked in order; first match wins. |
| `sigma_rules_paths` | `array` | Directories to search for Sigma detection rules (YAML). |
| `suricata_rules_paths` | `array` | Directories to search for Suricata `.rules` files. |
| `api_keys.virustotal` | `string` | VirusTotal API key for IOC reputation checks. |
| `api_keys.abuseipdb` | `string` | AbuseIPDB API key for IP reputation lookups. |
| `api_keys.misp_url` | `string` | Base URL for your MISP instance (e.g., `https://misp.local`). |
| `api_keys.misp_key` | `string` | MISP API authentication key. |
| `api_keys.opencti_url` | `string` | Base URL for your OpenCTI instance. |
| `api_keys.opencti_token` | `string` | OpenCTI API bearer token. |
| `output_dir` | `string` | Default directory for report output. Overridden by `--output` flag. |
| `max_timeout` | `integer` | Maximum time in seconds to wait for any single tool to complete. Default: 600. |

---

## Output Format

### JSON report structure

Every BlueTool command produces a JSON report with the following top-level structure:

```json
{
  "target": "/path/to/scanned/target",
  "modules_run": ["scan"],
  "started_at": "2026-02-18T14:30:00+00:00",
  "finished_at": "2026-02-18T14:31:12+00:00",
  "tool_versions": {
    "yara": "4.5.5",
    "clamscan": "1.5.1",
    "floss": "3.1.1"
  },
  "summary": {
    "total_findings": 12,
    "by_severity": {
      "critical": 1,
      "high": 3,
      "medium": 5,
      "low": 2,
      "info": 1
    }
  },
  "findings": [ ... ],
  "errors": []
}
```

### Finding object schema

Each entry in the `findings` array is a normalized finding with these fields:

| Field | Type | Description |
|-------|------|-------------|
| `tool` | `string` | Name of the tool that produced the finding (e.g., `"yara"`, `"hayabusa"`) |
| `finding_type` | `string` | Category: `malware`, `suspicious_file`, `network_alert`, `log_alert`, `ioc_match`, `forensic_artifact`, `vulnerability`, `reputation` |
| `severity` | `string` | One of: `critical`, `high`, `medium`, `low`, `info` |
| `title` | `string` | Short description of the finding |
| `description` | `string` | Detailed explanation |
| `source_file` | `string` | File path or artifact that triggered the finding |
| `line_number` | `int|null` | Line number, if applicable |
| `raw_output` | `string` | Original output from the underlying tool |
| `metadata` | `object` | Tool-specific additional data |
| `mitre_attack` | `array` | MITRE ATT&CK technique IDs (e.g., `["T1059.001", "T1547.001"]`) |
| `timestamp` | `string` | ISO 8601 timestamp of when the finding was created |
| `fingerprint` | `string` | 16-character SHA-256 prefix used for deduplication |

### HTML reports

When `--json-only` is not set, BlueTool also generates an HTML report rendered with Jinja2 templates. The report includes a severity summary dashboard, a sortable findings table, expandable raw output sections, and MITRE ATT&CK references. Reports are written to the output directory alongside the JSON file.

---

## Contributing

Contributions are welcome. BlueTool is designed to be modular, making it straightforward to add new tool integrations.

### Adding a new module

1. **Create the module file** in `src/bluetool/modules/`. Follow the pattern established by `scan.py` or `hunt.py`. Your module function should return a tuple of `(findings, errors, versions)`.

2. **Register the tool** in the `TOOL_REGISTRY` dictionary in `src/bluetool/cli.py` so that `bluetool status` can detect it.

3. **Add the CLI command** using a `@main.command()` decorated function in `src/bluetool/cli.py`.

4. **Add the default binary name** to `DEFAULT_TOOL_PATHS` in `src/bluetool/core/config.py`.

5. **Normalize output** into `Finding` objects using the severity and finding type enums from `src/bluetool/core/normalizer.py`.

6. **Write tests** in the `tests/` directory. Use `pytest-mock` to mock subprocess calls to the external tool.

### Development setup

```bash
git clone https://github.com/ralf-test/bluetool.git
cd bluetool
pip install -e ".[dev]"
pytest
```

### Project structure

```
bluetool/
  src/
    bluetool/
      __init__.py             # Package version
      cli.py                  # Click CLI entry point and command definitions
      core/
        config.py             # Configuration loading/saving
        normalizer.py         # Finding and ScanReport dataclasses
        reporter.py           # JSON and HTML report generation
        runner.py             # Subprocess execution and tool detection
      modules/
        scan.py               # YARA + ClamAV + FLOSS integration
        hunt.py               # Hayabusa + Chainsaw integration
        network.py            # Suricata + Zeek integration
        intel.py              # Threat intel API integrations
  tests/
  pyproject.toml
  README.md
```

---

## License

BlueTool is released under the [MIT License](LICENSE).

```
MIT License

Copyright (c) 2026 ralf-test

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
