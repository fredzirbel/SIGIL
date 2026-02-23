"""Abstract base class for all SIEM query converters."""

from __future__ import annotations

from abc import ABC, abstractmethod

from sigil.models import ConversionResult


class BaseConverter(ABC):
    """All converter implementations must inherit from this class.

    Follows the same extensible pattern as IRIS BaseAnalyzer and
    CSPM BaseCheck — new SIEM targets are added by subclassing.
    """

    name: str = ""
    target_siem: str = ""

    @abstractmethod
    def convert(self, raw_yaml: str, rule_id: str, rule_title: str) -> ConversionResult:
        """Convert a Sigma rule (raw YAML) into a target SIEM query.

        Args:
            raw_yaml: The original Sigma rule YAML string.
            rule_id: The rule's UUID for result tracking.
            rule_title: The rule's title for result tracking.

        Returns:
            A ConversionResult with the generated query or errors.
        """
        ...
