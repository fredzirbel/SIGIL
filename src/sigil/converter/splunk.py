"""Splunk SPL converter using pySigma backend."""

from __future__ import annotations

from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.rule import SigmaRule as PySigmaRule

from sigil.converter.base import BaseConverter
from sigil.models import ConversionResult


class SplunkConverter(BaseConverter):
    """Convert Sigma rules to Splunk Search Processing Language (SPL).

    Uses the pySigma Splunk backend with the Sysmon pipeline for
    field mapping and index/sourcetype configuration.
    """

    name = "Splunk SPL"
    target_siem = "splunk"

    def __init__(self, pipeline: str = "sysmon") -> None:
        """Initialize the Splunk converter.

        Args:
            pipeline: Processing pipeline to apply. Currently supports 'sysmon'.
        """
        self._pipeline_name = pipeline

    def convert(self, raw_yaml: str, rule_id: str, rule_title: str) -> ConversionResult:
        """Convert a Sigma rule to Splunk SPL.

        Args:
            raw_yaml: The original Sigma rule YAML string.
            rule_id: The rule's UUID for result tracking.
            rule_title: The rule's title for result tracking.

        Returns:
            ConversionResult with the generated SPL query or errors.
        """
        try:
            pipeline = sysmon_pipeline()
            backend = SplunkBackend(processing_pipeline=pipeline)

            sigma_rule = PySigmaRule.from_yaml(raw_yaml)
            queries = backend.convert_rule(sigma_rule)

            if not queries:
                return ConversionResult(
                    rule_id=rule_id,
                    rule_title=rule_title,
                    target=self.target_siem,
                    query="",
                    pipeline_applied=self._pipeline_name,
                    errors=["No SPL query generated — rule may use unsupported logsource"],
                )

            return ConversionResult(
                rule_id=rule_id,
                rule_title=rule_title,
                target=self.target_siem,
                query=queries[0],
                pipeline_applied=self._pipeline_name,
            )

        except Exception as exc:
            return ConversionResult(
                rule_id=rule_id,
                rule_title=rule_title,
                target=self.target_siem,
                query="",
                pipeline_applied=self._pipeline_name,
                errors=[f"Conversion error: {exc}"],
            )
