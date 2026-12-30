<div align="center">

# SIGIL

**Detection-as-Code framework for writing, testing, and deploying Sigma detection rules.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)](#cicd-pipeline)

</div>

---

SIGIL is a complete Detection-as-Code pipeline for Sigma rules. It validates rule syntax against the Sigma specification, converts rules to Splunk SPL and Microsoft Sentinel KQL, tests them against sample log data with TP/FP/TN/FN verdicts, maps coverage to the MITRE ATT&CK Enterprise matrix, and visualizes gaps through an interactive web dashboard.

## Features

- **Schema Validation**: validates required fields, UUID format, ATT&CK tag syntax, detection structure, and severity/status enums against the Sigma specification
- **SIEM Conversion**: converts Sigma rules to Splunk SPL and Microsoft Sentinel KQL via pySigma backends with pipeline transforms
- **Rule Testing**: checks rules against sample log files, giving true positive, false positive, true negative and false negative verdicts. A rule without a sample that it should find, or a file that can't be read, fails the run
- **ATT&CK Coverage Mapping**: extracts technique tags from rules and cross-references a 100+ technique Enterprise matrix to identify detection gaps
- **Web Dashboard**: FastAPI-powered dark-themed heatmap showing per-tactic coverage with color-coded cells and rule validation status
- **Full Pipeline**: single CLI command chains validate, convert, test, and coverage stages with pass/fail exit codes for CI/CD
- **8 Sample Rules** spanning Windows process creation, registry, network, Linux process creation, and AWS CloudTrail
- **CI/CD Ready**: GitHub Actions workflow runs linting and tests on every push

## Quick Start

### Local Installation

```bash
git clone https://github.com/fredzirbel/SIGIL.git
cd SIGIL
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -e ".[dev]"
```

SIGIL runs from this folder: the dashboard reads the rules and settings here.

### Run the Pipeline

```bash
# Validate all rules
sigil validate rules/

# Convert to Splunk SPL
sigil convert rules/ -t splunk

# Convert to Microsoft Sentinel KQL
sigil convert rules/ -t sentinel

# Save each full query to its own file
sigil convert rules/ -t sentinel -o queries/

# Test rules against sample logs
sigil test rules/ -l sample_logs/

# Show ATT&CK coverage summary
sigil coverage rules/

# Run the full pipeline (validate + convert + test + coverage)
sigil pipeline rules/ -t splunk -l sample_logs/

# Launch the web dashboard
sigil dashboard
```

### Docker

```bash
docker build -t sigil .
docker run -p 127.0.0.1:8000:8000 sigil
```

Open **http://localhost:8000** to view the ATT&CK coverage heatmap.

### Docker Compose

```bash
docker compose up --build
```

## CLI Commands

| Command | Description |
|---------|-------------|
| `sigil validate <rules_dir>` | Validate Sigma rules against the specification |
| `sigil convert <rules_dir> -t <splunk\|sentinel> [-o DIR]` | Convert rules to a target SIEM query language, and optionally save each query to a file |
| `sigil test <rules_dir> -l <logs_dir>` | Test rules against sample log files (TP/FP/TN/FN) |
| `sigil coverage <rules_dir>` | Display MITRE ATT&CK coverage summary |
| `sigil pipeline <rules_dir> -t <target> -l <logs_dir>` | Run the full pipeline end-to-end |
| `sigil dashboard [--host HOST] [--port PORT]` | Launch the FastAPI web dashboard |

## Pipeline Stages

The `sigil pipeline` command executes four stages sequentially. Each stage produces a Rich-formatted table in the terminal and returns a pass/fail exit code.

| Stage | What It Does |
|-------|-------------|
| **Validate** | Parses every `.yml` file, checks required fields (`title`, `id`, `logsource`, `detection`, `level`, `status`), validates UUID format, status/level enums, ATT&CK tag syntax, and the condition and modifiers of the detection |
| **Convert** | Feeds each rule through the pySigma backend for the target SIEM, producing native queries (SPL or KQL) with field mapping pipelines |
| **Test** | Matches rules against sample log JSON files by log source, evaluates detection conditions, and classifies results as TP/FP/TN/FN. Every rule needs at least one sample that it should find |
| **Coverage** | Extracts `attack.tXXXX` tags, maps them to a 100+ technique Enterprise matrix, and reports per-tactic coverage with gap identification |

### Adding a sample log

Each rule needs a JSON file in `sample_logs/` with an event that it should find. `log_source` must match the rule's `logsource`, and `should_match_rules` lists the ids of the rules that should match. Leave that list empty for a harmless event that no rule should find.

```json
{
    "metadata": {
        "description": "What happens in this event",
        "should_match_rules": ["the id of the rule"],
        "log_source": {"category": "process_creation", "product": "windows"}
    },
    "events": [
        {"Image": "C:\\Temp\\example.exe", "CommandLine": "example.exe --run"}
    ]
}
```

The tester reads conditions with pySigma, the library that also writes the queries. It checks the logic of a rule, not what a query finds in a real workspace. Give a rule one condition: several conditions in a list are rejected, so join them with `or`.

## Sample Rules

SIGIL ships with 8 detection rules covering Windows, Linux, and AWS cloud environments:

| Rule | Platform | Tactic | Technique | Level |
|------|----------|--------|-----------|-------|
| Mimikatz Credential Dumping | Windows | Credential Access | T1003.001 | Critical |
| LSASS Memory Access | Windows | Credential Access | T1003.001 | Critical |
| PowerShell Download Cradle | Windows | Execution, C2 | T1059.001, T1105 | High |
| Scheduled Task Creation | Windows | Persistence, Execution | T1053.005 | Medium |
| Registry Run Key Persistence | Windows | Persistence | T1547.001 | High |
| Suspicious Outbound Connection | Windows | Command and Control | T1071.001 | Medium |
| Linux Reverse Shell | Linux | Execution | T1059.004 | Critical |
| AWS Root Console Login | AWS | Initial Access | T1078.004 | Critical |

## ATT&CK Coverage

The web dashboard renders a full-width heatmap across all 14 Enterprise tactics:

- **Green cells**: technique is covered by one or more Sigma rules
- **Red cells**: detection gap, no rules map to this technique
- **Per-tactic summary** row shows covered/total counts
- **Coverage percentage** displayed in the header stats

Access the heatmap at `http://localhost:8000` after running `sigil dashboard`.

JSON coverage data is available at `GET /api/coverage` and rule metadata at `GET /api/rules`.

## Architecture

```
                   ┌─────────────────────────────────────────┐
                   │           CLI  (argparse + Rich)        │
                   │  validate | convert | test | coverage   │
                   └────────────────────┬────────────────────┘
                                        │
          ┌─────────────────────────────┼─────────────────────────────┐
          │                             │                             │
 ┌────────▼────────┐        ┌───────────▼──────────┐       ┌─────────▼────────┐
 │    Validator     │        │     Converter        │       │     Tester       │
 │  (schema.py)    │        │ (splunk / sentinel)  │       │   (engine.py)    │
 ├─────────────────┤        ├──────────────────────┤       ├──────────────────┤
 │ Required fields │        │ pySigma backends     │       │ Log loader       │
 │ UUID format     │        │ Pipeline transforms  │       │ Condition eval   │
 │ ATT&CK tags     │        │ Field mappings       │       │ TP/FP/TN/FN     │
 │ Detection block │        │ SPL + KQL output     │       │ Verdict report   │
 └─────────────────┘        └──────────────────────┘       └──────────────────┘
          │                             │                             │
          └─────────────────────────────┼─────────────────────────────┘
                                        │
                   ┌────────────────────▼────────────────────┐
                   │        ATT&CK Coverage Mapper           │
                   │  (100+ technique Enterprise matrix)     │
                   └────────────────────┬────────────────────┘
                                        │
                   ┌────────────────────▼────────────────────┐
                   │        FastAPI Web Dashboard            │
                   │  (Jinja2 heatmap + JSON API endpoints)  │
                   └─────────────────────────────────────────┘
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Dashboard with ATT&CK coverage heatmap |
| `GET` | `/rules` | Rules listing page |
| `GET` | `/api/coverage` | JSON coverage data (per-tactic breakdowns, gaps) |
| `GET` | `/api/rules` | JSON rule list with validation status and ATT&CK tags |

## Tech Stack

- **Backend:** Python 3.11, FastAPI, Uvicorn
- **Rule Parsing:** PyYAML, pySigma, pydantic
- **SIEM Backends:** pysigma-backend-splunk, pysigma-backend-kusto, pysigma-pipeline-sysmon
- **Frontend:** Jinja2 templates, vanilla CSS (dark theme)
- **CLI Output:** Rich tables and panels
- **CI/CD:** GitHub Actions (lint + test)
- **Container:** Docker, Docker Compose

## Development

### Setup

```bash
git clone https://github.com/fredzirbel/SIGIL.git
cd SIGIL
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
```

### Running Tests

```bash
pytest
```

### Linting

```bash
ruff check src/ tests/
```

## CI/CD Pipeline

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on every push to `main` and `dev`:

1. **Checkout** the repository
2. **Setup** Python 3.11 on Linux and 3.14 on Windows
3. **Install** dependencies with `pip install -e ".[dev]"`
4. **Lint** with ruff across `src/` and `tests/`
5. **Test** with pytest

A second workflow (`.github/workflows/sigma-validate.yml`) runs on every pull request that changes a rule. It validates the rules, converts them for Splunk and Sentinel, and tests them against the sample logs.

To test the Sentinel queries in a real workspace, see [`sentinel-lab/`](sentinel-lab/README.md).

## License

MIT
