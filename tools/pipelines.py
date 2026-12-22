from __future__ import annotations

from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

LINUX_TO_ECS = {
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "ParentImage": "process.parent.executable",
    "User": "user.name",
    "program": "process.name",
    "src_ip": "source.ip",
}

WEB_TO_ECS = {
    "cs-uri-stem": "url.path",
    "cs-uri-query": "url.query",
    "cs-user-agent": "user_agent.original",
    "cs-method": "http.request.method",
    "sc-status": "http.response.status_code",
    "c-ip": "source.ip",
}

WEB_TO_SPLUNK_CIM = {
    "cs-uri-stem": "uri_path",
    "cs-uri-query": "uri_query",
    "cs-user-agent": "http_user_agent",
    "cs-method": "http_method",
    "sc-status": "status",
    "c-ip": "src_ip",
}


def _mapping(identifier: str, mapping: dict[str, str], **logsource: str) -> ProcessingItem:
    return ProcessingItem(
        identifier=identifier,
        transformation=FieldMappingTransformation(mapping),
        rule_conditions=[LogsourceCondition(**logsource)],
    )


def elastic_linux_web_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="loriel linux and web to ECS",
        priority=20,
        items=[
            _mapping("loriel_linux_ecs", LINUX_TO_ECS, product="linux"),
            _mapping("loriel_web_ecs", WEB_TO_ECS, category="webserver"),
        ],
    )


def splunk_web_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="loriel web to Splunk CIM",
        priority=20,
        items=[_mapping("loriel_web_cim", WEB_TO_SPLUNK_CIM, category="webserver")],
    )
