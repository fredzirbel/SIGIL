"""Microsoft Sentinel KQL converter using the pySigma Kusto backend.

Most rules go through the Sentinel ASIM pipeline, which maps Sigma fields to
Microsoft's normalized tables. Some things need extra care here. All but the last
were found or checked in a real workspace (see sentinel-lab/):

- The pipeline calls ``imProcessCreate`` and similar functions. A new workspace
  doesn't have them, only Microsoft's built-in ones such as ``_Im_ProcessEvent``.
- The pipeline looks for the program behind a network connection in
  ``SrcProcessName``. Only some sources fill that column. All of them fill
  ``SrcAppName``: Defender with "powershell.exe", others with the whole path.
- The pipeline has no table for AWS CloudTrail.
- The pipeline doesn't say that a registry_set rule is only about values that are set.
"""

from __future__ import annotations

from sigma.backends.kusto import KustoBackend
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
from sigma.processing.conditions import IncludeFieldCondition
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


_BUILT_IN = {
    # Not _Im_ProcessCreate: in a new workspace it skips ASimProcessEventLogs,
    # Sentinel's own table for normalized process events.
    "imProcessCreate": '_Im_ProcessEvent\n| where EventType == "ProcessCreated"',
    "imRegistry": "_Im_RegistryEvent",
}

# https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network
_NETWORK_TABLE = "_Im_NetworkSession"
_NETWORK_FIELDS = {
    "DestinationHostname": "DstHostname",
    "DestinationIp": "DstIpAddr",
    "DestinationPort": "DstPortNumber",
    "Image": "SrcProgram",
    "Initiated": "NetworkDirection",
    "Protocol": "NetworkProtocol",
    "SourceIp": "SrcIpAddr",
    "SourcePort": "SrcPortNumber",
    "User": "SrcUsername",
}
# With a backslash in front, "powershell.exe" ends with "\\powershell.exe" too.
_SRC_PROGRAM = '| extend SrcProgram = strcat("\\\\", SrcAppName)'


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

    return _build(rule, _AWS_TABLE, mapping, extracted)


def _convert_network(rule: PySigmaRule) -> list[str]:
    """Convert a network rule for Sentinel's normalized network sessions.

    Raises:
        ValueError: If the rule uses a field with no known column.
    """
    names = _field_names(rule)
    if unknown := sorted(names - set(_NETWORK_FIELDS)):
        raise ValueError(f"No {_NETWORK_TABLE} column is known for the field '{unknown[0]}'")
    direction = ProcessingItem(
        transformation=MapStringTransformation({"true": "Outbound", "false": "Inbound"}),
        field_name_conditions=[IncludeFieldCondition(["Initiated"])],
    )
    extra = [_SRC_PROGRAM] if "Image" in names else []
    return _build(rule, _NETWORK_TABLE, dict(_NETWORK_FIELDS), extra, [direction])


def _build(
    rule: PySigmaRule,
    table: str,
    mapping: dict[str, str],
    extra_lines: list[str],
    first: list[ProcessingItem] | None = None,
) -> list[str]:
    """Rename the fields and write one query for each condition of the rule."""
    renaming = ProcessingItem(transformation=FieldMappingTransformation(mapping))
    pipeline = ProcessingPipeline(name=f"Sigma to {table}", items=[*(first or []), renaming])
    conditions = KustoBackend(processing_pipeline=pipeline).convert_rule(rule)
    return ["\n".join([table, *extra_lines, f"| where {c}"]) for c in conditions]


def _convert_asim(rule: PySigmaRule) -> list[str]:
    """Convert with the ASIM pipeline, and call the functions that every workspace has."""
    queries = KustoBackend(processing_pipeline=sentinel_asim_pipeline()).convert_rule(rule)
    # _Im_RegistryEvent also lists keys that are only created or deleted.
    only_set = rule.logsource.category == "registry_set"
    built_in = []
    for query in queries:
        name, line_break, rest = query.partition("\n")
        table = _BUILT_IN.get(name.strip(), name)
        if only_set:
            table += '\n| where EventType == "RegistryValueSet"'
        built_in.append(table + line_break + rest)
    return built_in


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
            elif rule.logsource.category == "network_connection":
                applied = "asim_network"
                queries = _convert_network(rule)
            else:
                queries = _convert_asim(rule)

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
