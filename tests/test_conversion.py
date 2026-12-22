import os

import pytest

from tests.conftest import RULE_FILES, SNAPSHOTS_DIR
from tools.backends import all_targets, convert

UPDATE = os.environ.get("UPDATE_SNAPSHOTS") == "1"
CASES = [
    pytest.param(rf, target, id=f"{target.label}:{rf.path.stem}")
    for target in all_targets()
    for rf in RULE_FILES
]


@pytest.mark.parametrize("rule_file, target", CASES)
def test_conversion_matches_snapshot(rule_file, target):
    query = convert(rule_file, target)
    assert query.strip()
    snapshot = SNAPSHOTS_DIR / target.label / f"{rule_file.path.stem}.txt"
    if UPDATE or not snapshot.exists():
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        snapshot.write_text(query, encoding="utf-8")
        if not UPDATE:
            pytest.fail(f"snapshot was missing and has been written: {snapshot.name}")
    assert query == snapshot.read_text(encoding="utf-8")


def test_no_orphan_snapshots():
    expected = {f"{t.label}/{rf.path.stem}.txt" for t in all_targets() for rf in RULE_FILES}
    found = {str(p.relative_to(SNAPSHOTS_DIR)) for p in SNAPSHOTS_DIR.rglob("*.txt")}
    assert found == expected


def by_stem(stem):
    return next(rf for rf in RULE_FILES if rf.path.stem == stem)


def target(label):
    return next(t for t in all_targets() if t.label == label)


def test_windows_rules_use_vendor_field_names():
    rule_file = by_stem("member_added_to_local_administrators_group")
    assert 'source="WinEventLog:Security" EventCode=4732' in convert(
        rule_file, target("splunk-spl")
    )
    assert "winlog.channel" in convert(rule_file, target("elastic-lucene"))


def test_web_rules_are_mapped_to_cim_and_ecs():
    rule_file = by_stem("vulnerability_scanner_user_agent")
    assert "http_user_agent" in convert(rule_file, target("splunk-spl"))
    assert "user_agent.original" in convert(rule_file, target("elastic-lucene"))
    assert "user_agent.original" in convert(rule_file, target("elastic-esql"))


def test_correlation_rules_become_aggregations():
    rule_file = by_stem("rdp_brute_force_via_failed_logons")
    spl = convert(rule_file, target("splunk-spl"))
    assert "stats count as event_count by _time IpAddress" in spl
    assert "event_count >= 10" in spl
    esql = convert(rule_file, target("elastic-esql"))
    assert "stats event_count=count()" in esql
    assert '"script": "params.count >= 10"' in convert(rule_file, target("elastic-lucene"))
