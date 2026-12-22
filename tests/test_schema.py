import pytest
import yaml

from tests.conftest import RULE_FILES, rule_params
from tools.catalog import RuleFile, slugify
from tools.schema import check_rule_file, duplicate_ids


def test_rule_count_is_in_range():
    assert 20 <= len(RULE_FILES) <= 30


def test_every_platform_has_rules():
    assert {rf.platform for rf in RULE_FILES} >= {"windows", "linux", "web"}


@pytest.mark.parametrize("rule_file", rule_params())
def test_rule_file_passes_schema(rule_file):
    assert check_rule_file(rule_file) == []


def test_ids_are_unique():
    assert duplicate_ids(RULE_FILES) == []


def test_file_stems_are_unique():
    stems = [rf.path.stem for rf in RULE_FILES]
    assert len(stems) == len(set(stems))


def test_slugify():
    assert slugify("LSASS Memory Access With Suspicious Rights") == (
        "lsass_memory_access_with_suspicious_rights"
    )
    assert slugify("  SQL Injection: Attempt / In URL ") == "sql_injection_attempt_in_url"


def write_rule(tmp_path, folder, name, body):
    path = tmp_path / "rules" / folder / name
    path.parent.mkdir(parents=True)
    path.write_text(yaml.safe_dump(body, sort_keys=False), encoding="utf-8")
    return RuleFile(path, tmp_path / "rules")


def broken_rule():
    return {
        "title": "Bad Rule",
        "id": "not-a-uuid",
        "status": "beta",
        "description": "x",
        "author": "someone",
        "date": "22.12.2026",
        "tags": ["attack.T1059", "attack.t9999", "attack.lateral_movement"],
        "logsource": {"product": "linux", "category": "process_creation"},
        "detection": {"selection": {"Image": "x"}, "condition": "selection"},
        "falsepositives": ["none"],
        "level": "severe",
    }


def test_schema_catches_broken_rule(tmp_path):
    rule_file = write_rule(tmp_path, "windows/security", "wrong_name.yml", broken_rule())
    errors = "\n".join(check_rule_file(rule_file))
    for expected in (
        "file name should be bad_rule.yml",
        "id is not a valid uuid",
        "unknown status",
        "unknown level",
        "author must be",
        "date must be",
        "bad tag format 'attack.T1059'",
        "unknown technique 'attack.t9999'",
        "bad tag format 'attack.lateral_movement'",
        "product should be 'windows'",
        "folder 'security' does not match logsource",
    ):
        assert expected in errors


def test_schema_catches_missing_fields(tmp_path):
    body = {"title": "Thin Rule", "id": "1f48ba64-8436-48ce-b1b9-f6ba27835a86"}
    rule_file = write_rule(tmp_path, "linux/auditd", "thin_rule.yml", body)
    errors = check_rule_file(rule_file)
    assert any("missing 'detection'" in error for error in errors)
    assert any("missing 'falsepositives'" in error for error in errors)


def test_duplicate_ids_are_reported(tmp_path):
    first = write_rule(tmp_path, "a", "one.yml", {"id": "x"})
    second = write_rule(tmp_path, "b", "two.yml", {"id": "x"})
    assert duplicate_ids([first, second]) == ["x"]
