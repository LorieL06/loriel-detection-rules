import pytest

from tests.conftest import EVENTS_DIR, RULE_FILES, load_events, rule_params
from tools.matcher import RuleFileMatcher


def test_every_rule_has_samples():
    folders = {path.name for path in EVENTS_DIR.iterdir() if path.is_dir()}
    assert folders == {rf.rule_id for rf in RULE_FILES}


@pytest.mark.parametrize("rule_file", rule_params())
def test_rule_fires_on_positive_samples(rule_file):
    events = load_events(rule_file, "positive")
    matcher = RuleFileMatcher(rule_file)
    assert events
    assert matcher.fires(events)
    if matcher.correlation is None:
        assert matcher.matching_events(events) == events


@pytest.mark.parametrize("rule_file", rule_params())
def test_rule_stays_quiet_on_negative_samples(rule_file):
    events = load_events(rule_file, "negative")
    matcher = RuleFileMatcher(rule_file)
    assert events
    assert not matcher.fires(events)
    if matcher.correlation is None:
        assert matcher.matching_events(events) == []


@pytest.mark.parametrize(
    "rule_file", [p for p in rule_params() if p.values[0].correlation is not None]
)
def test_correlation_base_rule_matches_each_attack_event(rule_file):
    matcher = RuleFileMatcher(rule_file)
    events = load_events(rule_file, "positive")
    assert matcher.matching_events(events) == events
