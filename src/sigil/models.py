"""Pydantic models for SIGIL detection rules, results, and coverage."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Sigma Rule Models
# ---------------------------------------------------------------------------


class RuleStatus(str, Enum):
    """Sigma rule maturity status."""

    EXPERIMENTAL = "experimental"
    TEST = "test"
    STABLE = "stable"
    DEPRECATED = "deprecated"
    UNSUPPORTED = "unsupported"


class RuleSeverity(str, Enum):
    """Sigma rule severity / risk level."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SigmaRule(BaseModel):
    """Parsed representation of a Sigma detection rule."""

    title: str
    id: str
    status: RuleStatus | None = None
    level: RuleSeverity | None = None
    description: str = ""
    author: str = ""
    date: str = ""
    logsource: dict
    detection: dict
    tags: list[str] = Field(default_factory=list)
    falsepositives: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    file_path: str = ""


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


class ValidationResult(BaseModel):
    """Output of schema validation for a single Sigma rule."""

    rule_path: str
    valid: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    rule: SigmaRule | None = None  # the parsed rule, only if it is valid


# ---------------------------------------------------------------------------
# Conversion
# ---------------------------------------------------------------------------


class ConversionResult(BaseModel):
    """Output of converting a Sigma rule to a target SIEM query."""

    rule_id: str
    rule_title: str
    target: str  # "splunk" | "sentinel"
    query: str
    pipeline_applied: str = ""
    errors: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Testing
# ---------------------------------------------------------------------------


class TestVerdict(str, Enum):
    """Outcome of testing a rule against a log sample."""

    TRUE_POSITIVE = "true_positive"
    FALSE_NEGATIVE = "false_negative"
    TRUE_NEGATIVE = "true_negative"
    FALSE_POSITIVE = "false_positive"


class TestResult(BaseModel):
    """Output of testing a single rule against a single log sample."""

    rule_id: str
    rule_title: str
    log_file: str
    expected_match: bool
    actual_match: bool
    verdict: TestVerdict


# ---------------------------------------------------------------------------
# ATT&CK Coverage
# ---------------------------------------------------------------------------


class AttackCoverage(BaseModel):
    """Coverage status for a single MITRE ATT&CK technique."""

    technique_id: str
    technique_name: str
    tactic: str
    rule_count: int
    rule_ids: list[str] = Field(default_factory=list)


class CoverageReport(BaseModel):
    """Full MITRE ATT&CK coverage summary."""

    total_techniques_covered: int
    total_techniques_in_matrix: int
    coverage_percentage: float
    tactics: dict[str, list[AttackCoverage]]
    gaps: list[AttackCoverage]
    generated_at: datetime = Field(default_factory=datetime.now)
