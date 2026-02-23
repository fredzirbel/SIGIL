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
    with open(path) as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError(f"Sample log must be a JSON object: {path}")

    metadata = data.get("metadata", {})

    return SampleLog(
        file_path=str(path),
        description=metadata.get("description", ""),
        should_match_rules=metadata.get("should_match_rules", []),
        log_source=metadata.get("log_source", {}),
        events=data.get("events", []),
    )


def load_sample_logs(directory: Path) -> list[SampleLog]:
    """Load all sample log JSON files from a directory tree.

    Args:
        directory: Root directory containing .json log files.

    Returns:
        List of parsed SampleLog objects.
    """
    logs: list[SampleLog] = []
    for path in sorted(directory.rglob("*.json")):
        try:
            logs.append(load_sample_log(path))
        except (json.JSONDecodeError, ValueError):
            continue  # Skip malformed files
    return logs
