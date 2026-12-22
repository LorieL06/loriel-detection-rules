from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from tools.attack import TECHNIQUES
from tools.catalog import RuleFile

LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _sorted(rule_files: Iterable[RuleFile]) -> list[RuleFile]:
    return sorted(rule_files, key=lambda rf: (rf.platform, LEVEL_ORDER[rf.level], rf.title))


def coverage_markdown(
    rule_files: Iterable[RuleFile],
    results: Mapping[str, Mapping[str, bool]],
    target_labels: list[str],
) -> str:
    rule_files = _sorted(rule_files)
    header = ["Rule", "Level", "Platform", "ATT&CK", *target_labels]
    lines = [
        "# Detection coverage",
        "",
        f"{len(rule_files)} rule files, {len(technique_rules(rule_files))} ATT&CK techniques.",
        "",
        "| " + " | ".join(header) + " |",
        "|" + "|".join("---" for _ in header) + "|",
    ]
    for rf in rule_files:
        status = ["ok" if results[rf.rule_id][label] else "FAILED" for label in target_labels]
        row = [rf.title, rf.level, rf.platform, ", ".join(rf.techniques), *status]
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "## Techniques", "", "| Technique | Name | Rules |", "|---|---|---|"]
    for technique, titles in sorted(technique_rules(rule_files).items()):
        name = TECHNIQUES.get(technique, "")
        lines.append(f"| {technique} | {name} | {len(titles)} |")
    return "\n".join(lines) + "\n"


def technique_rules(rule_files: Iterable[RuleFile]) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = defaultdict(list)
    for rf in rule_files:
        for technique in rf.techniques:
            mapping[technique].append(rf.title)
    return dict(mapping)


def navigator_layer(rule_files: Iterable[RuleFile]) -> dict[str, Any]:
    mapping = technique_rules(rule_files)
    top = max((len(titles) for titles in mapping.values()), default=1)
    return {
        "name": "loriel-detection-rules",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Techniques covered by the Sigma rules in loriel-detection-rules",
        "sorting": 3,
        "hideDisabled": False,
        "techniques": [
            {
                "techniqueID": technique,
                "score": len(titles),
                "comment": "; ".join(sorted(titles)),
                "enabled": True,
                "showSubtechniques": False,
            }
            for technique, titles in sorted(mapping.items())
        ],
        "gradient": {"colors": ["#fff3b0", "#e63946"], "minValue": 0, "maxValue": top},
        "legendItems": [],
        "metadata": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#1d3557",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
