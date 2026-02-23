"""Microsoft Sentinel KQL converter using pySigma backend.

Note: The pySigma Kusto backend (pysigma-backend-kusto) provides
conversion to Kusto Query Language (KQL) for both Microsoft Sentinel
ASIM and Microsoft Defender XDR. This converter targets Sentinel ASIM.

The backend is an optional dependency — if not installed, conversion
falls back to a basic KQL template with a clear error message.
"""

from __future__ import annotations

from sigil.converter.base import BaseConverter
from sigil.models import ConversionResult

# Sentinel backend is optional — graceful fallback if not installed
try:
    from sigma.backends.kusto import KustoBackend
    from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
    from sigma.rule import SigmaRule as PySigmaRule

    SENTINEL_AVAILABLE = True
except ImportError:
    SENTINEL_AVAILABLE = False


class SentinelConverter(BaseConverter):
    """Convert Sigma rules to Microsoft Sentinel KQL.

    Uses the pySigma Kusto backend with the Sentinel ASIM pipeline.
    Falls back gracefully if the backend is not installed.
    """

    name = "Microsoft Sentinel KQL"
    target_siem = "sentinel"

    def __init__(self, pipeline: str = "sentinel_asim") -> None:
        """Initialize the Sentinel converter.

        Args:
            pipeline: Processing pipeline to apply. Default is 'sentinel_asim'.
        """
        self._pipeline_name = pipeline

    def convert(self, raw_yaml: str, rule_id: str, rule_title: str) -> ConversionResult:
        """Convert a Sigma rule to Microsoft Sentinel KQL.

        Args:
            raw_yaml: The original Sigma rule YAML string.
            rule_id: The rule's UUID for result tracking.
            rule_title: The rule's title for result tracking.

        Returns:
            ConversionResult with the generated KQL query or errors.
        """
        if not SENTINEL_AVAILABLE:
            return ConversionResult(
                rule_id=rule_id,
                rule_title=rule_title,
                target=self.target_siem,
                query="",
                pipeline_applied=self._pipeline_name,
                errors=[
                    "Sentinel backend not installed. "
                    "Install with: pip install pysigma-backend-kusto"
                ],
            )

        try:
            pipeline = sentinel_asim_pipeline()
            backend = KustoBackend(processing_pipeline=pipeline)

            sigma_rule = PySigmaRule.from_yaml(raw_yaml)
            queries = backend.convert_rule(sigma_rule)

            if not queries:
                return ConversionResult(
                    rule_id=rule_id,
                    rule_title=rule_title,
                    target=self.target_siem,
                    query="",
                    pipeline_applied=self._pipeline_name,
                    errors=["No KQL query generated — rule may use unsupported logsource"],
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
