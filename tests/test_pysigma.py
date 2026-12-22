import pytest
from sigma.collection import SigmaCollection

from tests.conftest import RULE_FILES
from tools.validation import build_validator, load_collection, pysigma_issues


def test_pysigma_parses_every_rule():
    collection = load_collection(RULE_FILES)
    assert collection.errors == []
    expected = sum(len(rf.documents) for rf in RULE_FILES)
    assert len(collection.rules) == expected


def test_pysigma_validators_report_nothing():
    assert pysigma_issues(RULE_FILES) == []


@pytest.mark.parametrize(
    "detection, needle",
    [
        ({"selection": {"Image": "*\\cmd.exe"}, "condition": "selection"}, "Wildcard"),
        (
            {"selection": {"Image": "x"}, "unused": {"User": "y"}, "condition": "selection"},
            "unused",
        ),
    ],
)
def test_pysigma_validators_flag_bad_patterns(detection, needle):
    rule = {
        "title": "Probe",
        "id": "0a2787a3-f07c-4c27-b5fb-463a79091368",
        "status": "test",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": detection,
        "level": "low",
    }
    issues = build_validator().validate_rules(SigmaCollection.from_dicts([rule]).rules)
    assert any(needle.lower() in str(issue).lower() for issue in issues)
