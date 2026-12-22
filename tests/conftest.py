import json
from pathlib import Path

import pytest

from tools.catalog import RuleFile, discover

TESTS_DIR = Path(__file__).resolve().parent
EVENTS_DIR = TESTS_DIR / "events"
SNAPSHOTS_DIR = TESTS_DIR / "snapshots"
RULE_FILES = discover()


def rule_params():
    return [pytest.param(rf, id=rf.path.stem) for rf in RULE_FILES]


def load_events(rule_file: RuleFile, kind: str) -> list[dict]:
    return json.loads((EVENTS_DIR / rule_file.rule_id / f"{kind}.json").read_text("utf-8"))
