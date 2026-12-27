"""Microsoft Sentinel KQL converter using the pySigma Kusto backend.

Most rules go through the Sentinel ASIM pipeline, which maps Sigma fields to
Microsoft's normalized tables. Two cases need extra care here:

- The ASIM pipeline has no table for AWS CloudTrail, so those rules are mapped
  to Sentinel's ``AWSCloudTrail`` table.
- ``Initiated: true`` has to become ``NetworkDirection =~ "Outbound"``. The ASIM
  pipeline renames the field but keeps the value ``true``, which never matches.
"""

from __future__ import annotations

from sigma.backends.kusto import KustoBackend
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
from sigma.processing.conditions import IncludeFieldCondition, LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation, MapStringTransformation
from sigma.rule import SigmaDetection
from sigma.rule import SigmaRule as PySigmaRule

from sigil.converter.base import BaseConverter
from sigil.models import ConversionResult

# https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/awscloudtrail
_AWS_TABLE = "AWSCloudTrail"
_AWS_FIELDS = {
    "eventName": "EventName",
    "eventSource": "EventSource",
    "sourceIPAddress": "SourceIpAddress",
    "userIdentity.accountId": "UserIdentityAccountId",
    "userIdentity.arn": "UserIdentityArn",
    "userIdentity.type": "UserIdentityType",
    "userIdentity.userName": "UserIdentityUserName",
}
# Sentinel stores these parts of a CloudTrail event as JSON text.
_AWS_JSON_COLUMNS = {
    "requestParameters": "RequestParameters",
    "responseElements": "ResponseElements",
}


def _outbound_connections() -> ProcessingPipeline:
    """Translate Sysmon's ``Initiated`` flag into the values ASIM uses."""
    return ProcessingPipeline(
        name="Sysmon connection direction",
        priority=5,
        items=[
            ProcessingItem(
                transformation=MapStringTransformation({"true": "Outbound", "false": "Inbound"}),
                rule_conditions=[LogsourceCondition(category="network_connection")],
                field_name_conditions=[IncludeFieldCondition(["Initiated"])],
            )
        ],
    )


def _field_names(rule: PySigmaRule) -> set[str]:
    """Collect every field name that a rule looks at."""
    names: set[str] = set()

    def walk(detection: SigmaDetection) -> None:
        for item in detection.detection_items:
            if isinstance(item, SigmaDetection):
                walk(item)
            elif item.field:
                names.add(item.field)

    for detection in rule.detection.detections.values():
        walk(detection)
    return names


def _convert_cloudtrail(rule: PySigmaRule) -> list[str]:
    """Convert an AWS CloudTrail rule for Sentinel's ``AWSCloudTrail`` table.

    Raises:
        ValueError: If the rule uses a field with no known column.
    """
    mapping: dict[str, str] = {}
    extracted: list[str] = []
    for name in sorted(_field_names(rule)):
        parent, _, child = name.partition(".")
        if name in _AWS_FIELDS:
            mapping[name] = _AWS_FIELDS[name]
        elif parent in _AWS_JSON_COLUMNS and child.replace(".", "").isalnum():
            column = _AWS_JSON_COLUMNS[parent]
            alias = f"{column}_{child.replace('.', '_')}"
            mapping[name] = alias
            extracted.append(f"| extend {alias} = tostring(parse_json({column}).{child})")
        else:
            raise ValueError(f"No {_AWS_TABLE} column is known for the field '{name}'")

    pipeline = ProcessingPipeline(
        name="AWS CloudTrail to Sentinel",
        items=[ProcessingItem(transformation=FieldMappingTransformation(mapping))],
    )
    conditions = KustoBackend(processing_pipeline=pipeline).convert_rule(rule)
    return ["\n".join([_AWS_TABLE, *extracted, f"| where {c}"]) for c in conditions]


class SentinelConverter(BaseConverter):
    """Convert Sigma rules to Microsoft Sentinel KQL."""

    name = "Microsoft Sentinel KQL"
    target_siem = "sentinel"

    def convert(self, raw_yaml: str, rule_id: str, rule_title: str) -> ConversionResult:
        """Convert a Sigma rule to Microsoft Sentinel KQL.

        Args:
            raw_yaml: The original Sigma rule YAML string.
            rule_id: The rule's UUID for result tracking.
            rule_title: The rule's title for result tracking.

        Returns:
            ConversionResult with the generated KQL query or errors.
        """
        applied = "sentinel_asim"
        query = ""
        errors: list[str] = []

        try:
            rule = PySigmaRule.from_yaml(raw_yaml)
            if rule.logsource.product == "aws" and rule.logsource.service == "cloudtrail":
                applied = "aws_cloudtrail"
                queries = _convert_cloudtrail(rule)
            else:
                pipeline = _outbound_connections() + sentinel_asim_pipeline()
                queries = KustoBackend(processing_pipeline=pipeline).convert_rule(rule)

            if queries:
                query = queries[0]
            else:
                errors.append("No KQL query generated: the rule may use an unsupported logsource")
        except Exception as exc:
            errors.append(f"Conversion error: {exc}")

        return ConversionResult(
            rule_id=rule_id,
            rule_title=rule_title,
            target=self.target_siem,
            query=query,
            pipeline_applied=applied,
            errors=errors,
        )
