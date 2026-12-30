"""Load sample log files for detection rule testing.

Sample log files are JSON with this structure:

    {
        "metadata": {
            "description": "...",
            "should_match_rules": ["rule-uuid-1", "rule-uuid-2"],
            "log_source": {"category": "process_creation", "product": "windows"}
        },
        "events": [
            {"CommandLine": "...", "Image": "...", ...},
            ...
        ]
    }

If should_match_rules is empty or omitted, the log is treated as benign
(rules should NOT match these events).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class SampleLog:
    """A loaded sample log file with metadata."""

    file_path: str
    description: str
    should_match_rules: list[str] = field(default_factory=list)
    log_source: dict = field(default_factory=dict)
    events: list[dict] = field(default_factory=list)

    @property
    def is_malicious(self) -> bool:
        """Whether this log is expected to trigger detections."""
        return len(self.should_match_rules) > 0


def load_sample_log(path: Path) -> SampleLog:
    """Load a single sample log JSON file.

    Args:
        path: Path to the JSON log file.

    Returns:
        Parsed SampleLog with metadata and events.

    Raises:
        ValueError: If the file format is invalid.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:  # broken JSON, or text that is not UTF-8
        raise ValueError(f"{path.name}: can't be read as JSON: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("metadata"), dict):
        raise ValueError(f"{path.name}: must be a JSON object with 'metadata' and 'events'")

    metadata = data["metadata"]
    events = data.get("events")
    if not isinstance(events, list) or not events or not all(isinstance(e, dict) for e in events):
        raise ValueError(f"{path.name}: 'events' must be a list with at least one event")
    if not isinstance(metadata.get("log_source"), dict) or not metadata["log_source"]:
        raise ValueError(f"{path.name}: 'metadata' needs a 'log_source', such as a category")
    if not isinstance(metadata.get("should_match_rules", []), list):
        raise ValueError(f"{path.name}: 'should_match_rules' must be a list of rule ids")

    return SampleLog(
        file_path=str(path),
        description=metadata.get("description", ""),
        should_match_rules=metadata.get("should_match_rules", []),
        log_source=metadata["log_source"],
        events=events,
    )


def load_sample_logs(directory: Path) -> tuple[list[SampleLog], list[str]]:
    """Load all sample log JSON files from a directory tree.

    Args:
        directory: Root directory containing .json log files.

    Returns:
        The sample logs, and a message for each file that could not be used.
    """
    logs: list[SampleLog] = []
    problems: list[str] = []
    for path in sorted(directory.rglob("*.json")):
        try:
            logs.append(load_sample_log(path))
        except ValueError as exc:
            problems.append(str(exc))
    if not logs and not problems:
        problems.append(f"No .json sample logs in {directory}")
    return logs, problems
