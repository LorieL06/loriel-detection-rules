from __future__ import annotations

import datetime as dt
import re
import uuid
from collections import Counter
from collections.abc import Iterable
from typing import Any

from tools.attack import TACTICS, TECHNIQUES
from tools.catalog import RuleFile, slugify

AUTHOR = "Bora Dogan"
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
COMMON_FIELDS = ("title", "id", "status", "description", "author", "date", "level", "tags")
DETECTION_FIELDS = (*COMMON_FIELDS, "logsource", "detection", "falsepositives")
CORRELATION_FIELDS = (*COMMON_FIELDS, "correlation")
TAG_PATTERN = re.compile(r"attack\.(?:t\d{4}(?:\.\d{3})?|[a-z]+(?:-[a-z]+)*)")
PLATFORMS = {"windows", "linux", "web", "cloud"}


def _document_errors(doc: dict[str, Any], where: str) -> list[str]:
    errors = []
    required = CORRELATION_FIELDS if "correlation" in doc else DETECTION_FIELDS
    errors += [f"{where}: missing '{name}'" for name in required if not doc.get(name)]

    try:
        if uuid.UUID(str(doc.get("id"))).version != 4:
            errors.append(f"{where}: id is not a uuid4")
    except ValueError:
        errors.append(f"{where}: id is not a valid uuid")

    if doc.get("status") not in STATUSES:
        errors.append(f"{where}: unknown status {doc.get('status')!r}")
    if doc.get("level") not in LEVELS:
        errors.append(f"{where}: unknown level {doc.get('level')!r}")
    if doc.get("author") != AUTHOR:
        errors.append(f"{where}: author must be {AUTHOR!r}")
    if not isinstance(doc.get("date"), dt.date):
        errors.append(f"{where}: date must be YYYY-MM-DD")

    for reference in doc.get("references") or []:
        if not str(reference).startswith("https://"):
            errors.append(f"{where}: reference is not https: {reference}")

    tags = [str(tag) for tag in doc.get("tags") or []]
    for tag in tags:
        if not TAG_PATTERN.fullmatch(tag):
            errors.append(f"{where}: bad tag format {tag!r}")
            continue
        name = tag.removeprefix("attack.")
        if name.startswith("t") and name.upper() not in TECHNIQUES:
            errors.append(f"{where}: unknown technique {tag!r}")
        if not name.startswith("t") and name not in TACTICS:
            errors.append(f"{where}: unknown tactic {tag!r}")
    if tags and not any(tag.startswith("attack.t") for tag in tags):
        errors.append(f"{where}: needs at least one technique tag")
    duplicated = [tag for tag, count in Counter(tags).items() if count > 1]
    errors += [f"{where}: duplicate tag {tag!r}" for tag in duplicated]
    return errors


def _logsource_errors(rule_file: RuleFile, doc: dict[str, Any], where: str) -> list[str]:
    logsource = doc.get("logsource") or {}
    errors = []
    if rule_file.platform not in PLATFORMS:
        errors.append(f"{where}: unknown platform folder {rule_file.platform!r}")
    platform = rule_file.platform
    if platform in {"windows", "linux"} and logsource.get("product") != platform:
        errors.append(f"{where}: product should be {rule_file.platform!r}")
    if rule_file.log_folder not in {logsource.get("category"), logsource.get("service")}:
        errors.append(f"{where}: folder {rule_file.log_folder!r} does not match logsource")
    return errors


def _correlation_errors(rule_file: RuleFile, where: str) -> list[str]:
    correlation = rule_file.correlation
    if correlation is None:
        return []
    names = {doc.get("name") for doc in rule_file.detections}
    errors = []
    for referenced in correlation["correlation"].get("rules") or []:
        if referenced not in names:
            errors.append(f"{where}: correlation references unknown rule {referenced!r}")
    return errors


def check_rule_file(rule_file: RuleFile) -> list[str]:
    where = str(rule_file.relative_path)
    errors = []
    if not rule_file.documents:
        return [f"{where}: empty file"]
    if len(rule_file.documents) > 1 and rule_file.correlation is None:
        errors.append(f"{where}: several documents without a correlation")
    expected_name = f"{slugify(rule_file.title)}.yml"
    if rule_file.path.name != expected_name:
        errors.append(f"{where}: file name should be {expected_name}")
    for doc in rule_file.documents:
        errors += _document_errors(doc, where)
    for doc in rule_file.detections:
        errors += _logsource_errors(rule_file, doc, where)
    errors += _correlation_errors(rule_file, where)
    return errors


def duplicate_ids(rule_files: Iterable[RuleFile]) -> list[str]:
    counts = Counter(str(doc.get("id")) for rf in rule_files for doc in rf.documents)
    return sorted(rule_id for rule_id, count in counts.items() if count > 1)
