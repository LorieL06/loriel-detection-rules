from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.conversion.base import Backend
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.processing.pipeline import ProcessingPipeline

from tools.catalog import RuleFile
from tools.pipelines import elastic_linux_web_pipeline, splunk_web_pipeline


@dataclass(frozen=True)
class Target:
    backend: str
    name: str
    backend_class: type[Backend]
    windows_pipeline: Callable[[], ProcessingPipeline]
    other_pipeline: Callable[[], ProcessingPipeline]

    @property
    def label(self) -> str:
        return f"{self.backend}-{self.name}"

    def build(self, rule_file: RuleFile) -> Backend:
        pipeline = self.windows_pipeline if rule_file.is_windows else self.other_pipeline
        return self.backend_class(pipeline())


TARGETS: dict[str, tuple[Target, ...]] = {
    "splunk": (
        Target("splunk", "spl", SplunkBackend, splunk_windows_pipeline, splunk_web_pipeline),
    ),
    "elastic": (
        Target("elastic", "lucene", LuceneBackend, ecs_windows, elastic_linux_web_pipeline),
        Target("elastic", "esql", ESQLBackend, ecs_windows, elastic_linux_web_pipeline),
    ),
}


def all_targets() -> list[Target]:
    return [target for targets in TARGETS.values() for target in targets]


def render(queries: list[Any]) -> str:
    parts = [json.dumps(q, indent=2) if isinstance(q, dict) else str(q).strip() for q in queries]
    return "\n\n".join(parts) + "\n"


def convert(rule_file: RuleFile, target: Target) -> str:
    collection = SigmaCollection.from_yaml(rule_file.text)
    return render(target.build(rule_file).convert(collection))


def output_suffix(target: Target, query: str) -> str:
    return ".json" if query.lstrip().startswith("{") else f".{target.name}"
