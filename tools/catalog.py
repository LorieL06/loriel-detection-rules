from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"


def slugify(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")


@dataclass(frozen=True)
class RuleFile:
    path: Path
    rules_dir: Path = RULES_DIR

    @cached_property
    def text(self) -> str:
        return self.path.read_text(encoding="utf-8")

    @cached_property
    def documents(self) -> tuple[dict[str, Any], ...]:
        return tuple(doc for doc in yaml.safe_load_all(self.text) if doc)

    @property
    def detections(self) -> list[dict[str, Any]]:
        return [doc for doc in self.documents if "detection" in doc]

    @property
    def correlation(self) -> dict[str, Any] | None:
        return next((doc for doc in self.documents if "correlation" in doc), None)

    @property
    def primary(self) -> dict[str, Any]:
        return self.correlation or self.documents[0]

    @property
    def rule_id(self) -> str:
        return str(self.primary["id"])

    @property
    def title(self) -> str:
        return self.primary["title"]

    @property
    def level(self) -> str:
        return self.primary["level"]

    @property
    def relative_path(self) -> Path:
        return self.path.relative_to(self.rules_dir)

    @property
    def platform(self) -> str:
        return self.relative_path.parts[0]

    @property
    def log_folder(self) -> str:
        return self.relative_path.parts[1]

    @property
    def is_windows(self) -> bool:
        return self.platform == "windows"

    @property
    def tags(self) -> list[str]:
        seen: dict[str, None] = {}
        for doc in self.documents:
            for tag in doc.get("tags") or []:
                seen.setdefault(str(tag), None)
        return list(seen)

    @property
    def techniques(self) -> list[str]:
        found = []
        for tag in self.tags:
            match = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag)
            if match:
                found.append(match.group(1).upper())
        return found


def discover(rules_dir: Path = RULES_DIR) -> list[RuleFile]:
    return [RuleFile(path, rules_dir) for path in sorted(rules_dir.rglob("*.yml"))]
