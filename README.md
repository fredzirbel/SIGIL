# SIGIL

**Write, test and convert Sigma detection rules, and see why each one works.**

[![CI](https://github.com/fredzirbel/SIGIL/actions/workflows/ci.yml/badge.svg)](https://github.com/fredzirbel/SIGIL/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![A rule page in SIGIL: what the rule looks for, and an event to judge](docs/rule-page.png)

A [Sigma](https://sigmahq.io) rule describes something suspicious in a log, in a format that works for many security tools. SIGIL treats such rules like code (detection as code): it checks them, tests them on sample events, and translates them for Splunk and Microsoft Sentinel.

1. A program starts on a computer, and Windows writes an event with fields such as `Image` (the program) and `CommandLine`.
2. A rule says which values in those fields are suspicious.
3. SIGIL tests the rule: does it find the attack, and does it ignore harmless events?
4. SIGIL translates the rule into a query, and shows which [MITRE ATT&CK](https://attack.mitre.org) techniques have a rule.

## Start

You need Python 3.11 or newer.

### Local Installation

Linux or macOS (bash):

```bash
git clone https://github.com/fredzirbel/SIGIL.git
cd SIGIL
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
sigil dashboard
```

Windows (PowerShell):

```powershell
git clone https://github.com/fredzirbel/SIGIL.git
cd SIGIL
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
sigil dashboard
```

Open **http://localhost:8000** and pick a rule. SIGIL runs from this folder: the dashboard reads the rules and settings here.

### Docker

```bash
docker compose up --build
```

## Practice

The [`practice/`](practice/README.md) folder has five exercises. In four, a rule has a real weakness, and you find and fix it. In the fifth you write a rule from one attack log. A second set of logs then checks that your rule understands the attack, and doesn't only fit the first examples.

## Commands

| Command | What it does |
|---------|--------------|
| `sigil validate rules/` | Checks each rule against the Sigma specification |
| `sigil convert rules/ -t splunk` | Translates the rules, `-t splunk` or `-t sentinel`. Add `-o queries/` to save each query to a file |
| `sigil test rules/ -l sample_logs/` | Tests the rules on the sample logs |
| `sigil coverage rules/` | Shows which ATT&CK techniques have a rule |
| `sigil pipeline rules/ -t splunk -l sample_logs/` | Does all of the above |
| `sigil dashboard` | Starts the web page, by default for this computer only |

Commands print a short summary and list every problem. Add `--details` to see everything behind it. `sigil pipeline` stops if a rule is invalid, and its exit code is 0 only if everything passed.

`sigil test` also fails if a rule has no sample that it should find, or if a sample expects a rule that is missing. To test only a part of the rules on purpose, add `--part`: `sigil test rules/cloud -l sample_logs/ --part`.

These tests run on your computer. They check the logic of a rule, not what a query finds in a real workspace. For that, see [`sentinel-lab/`](sentinel-lab/README.md).

## Add a rule

1. Put the rule as a `.yml` file into `rules/`. It needs a `title`, an `id` (a new UUID), a `logsource` and a `detection` with one `condition`.
2. Add a sample log with an event that it should find, see below.
3. Run `sigil pipeline rules/ -t sentinel -l sample_logs/`.

### Adding a sample log

Each rule needs a JSON file in `sample_logs/` with an event that it should find. `log_source` must match the rule's `logsource`, and `should_match_rules` lists the ids of the rules that should match. Leave that list empty for an event that no rule should find.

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

Some samples are real events from the SigmaHQ project, see [credits and license](sample_logs/README.md).

## How it is built

- Python with [pySigma](https://github.com/SigmaHQ/pySigma), the library that reads the rules for the tests and also writes the queries
- FastAPI and Jinja2 for the web pages, with plain CSS and JavaScript
- The coverage page lists a selection of ATT&CK techniques, not the whole catalog. A technique with a rule is not fully covered: one rule never finds every form of it
- Other programs can read `/api/rules` and `/api/coverage` as JSON

## Development

```bash
pytest
ruff check src/ tests/
```

GitHub runs both, and `sigil pipeline`, for every pull request.

## License

MIT. The [recorded sample events](sample_logs/README.md) come from SigmaHQ and have their own license.
