import pytest

from tools.matcher import (
    ConditionParser,
    DetectionMatcher,
    EventCountMatcher,
    UnsupportedSigma,
    parse_timespan,
    value_matches,
)


def rule(detection):
    return DetectionMatcher({"title": "t", "detection": detection})


@pytest.mark.parametrize(
    "actual, expected, modifiers, result",
    [
        ("C:\\Windows\\System32\\cmd.exe", "c:\\windows\\system32\\CMD.EXE", set(), True),
        ("cmd.exe /c whoami", "whoami", {"contains"}, True),
        ("cmd.exe /c whoami", "cmd", {"startswith"}, True),
        ("cmd.exe /c whoami", "cmd", {"endswith"}, False),
        ("powershell.exe", "power*.exe", set(), True),
        ("powershell.exe", "power?hell.exe", set(), True),
        ("a*b", "a\\*b", set(), True),
        ("axb", "a\\*b", set(), False),
        (4625, 4625, set(), True),
        ("4625", 4625, set(), True),
        (4624, 4625, set(), False),
        ("abcABC", "[a-c]{3}[A-C]{3}", {"re"}, True),
        ("ABCabc", "^[a-c]{3}", {"re"}, False),
        (None, None, set(), True),
        (None, "x", {"contains"}, False),
    ],
)
def test_value_matches(actual, expected, modifiers, result):
    assert value_matches(actual, expected, frozenset(modifiers)) is result


def test_list_values_are_or_and_all_makes_them_and():
    any_of = rule({"sel": {"CommandLine|contains": ["foo", "bar"]}, "condition": "sel"})
    all_of = rule({"sel": {"CommandLine|contains|all": ["foo", "bar"]}, "condition": "sel"})
    assert any_of.matches({"CommandLine": "foo only"})
    assert not all_of.matches({"CommandLine": "foo only"})
    assert all_of.matches({"CommandLine": "bar and foo"})


def test_map_is_and_and_list_of_maps_is_or():
    matcher = rule(
        {
            "sel": [{"Image|endswith": "\\a.exe", "User": "x"}, {"Image|endswith": "\\b.exe"}],
            "condition": "sel",
        }
    )
    assert matcher.matches({"Image": "C:\\a.exe", "User": "x"})
    assert not matcher.matches({"Image": "C:\\a.exe", "User": "y"})
    assert matcher.matches({"Image": "C:\\b.exe"})


def test_missing_field_never_matches():
    matcher = rule({"sel": {"User": "x"}, "condition": "sel"})
    assert not matcher.matches({"Image": "x"})


@pytest.mark.parametrize(
    "condition, results, expected",
    [
        ("a and b", {"a": True, "b": False}, False),
        ("a or b", {"a": False, "b": True}, True),
        ("a and not b", {"a": True, "b": False}, True),
        ("not a or b", {"a": True, "b": False}, False),
        ("a or b and c", {"a": True, "b": False, "c": False}, True),
        ("(a or b) and c", {"a": True, "b": False, "c": False}, False),
        ("not (a and b)", {"a": True, "b": True}, False),
        ("1 of sel_*", {"sel_a": False, "sel_b": True, "filter": True}, True),
        ("all of sel_*", {"sel_a": False, "sel_b": True, "filter": False}, False),
        (
            "all of sel_* and not 1 of filter*",
            {"sel_a": True, "sel_b": True, "filter": False},
            True,
        ),
        ("1 of them", {"a": False, "b": False}, False),
        ("all of them", {"a": True, "b": True}, True),
        ("A AND NOT B", {"A": True, "B": False}, True),
    ],
)
def test_condition_parser(condition, results, expected):
    assert ConditionParser(condition, results).parse()(results) is expected


@pytest.mark.parametrize(
    "condition", ["a and", "a b", "(a or b", "unknown", "1 of nothing_*", "a ) b"]
)
def test_condition_parser_rejects_bad_conditions(condition):
    with pytest.raises(UnsupportedSigma):
        ConditionParser(condition, ["a", "b"]).parse()


def test_unsupported_modifier_is_an_error():
    matcher = rule({"sel": {"CommandLine|base64offset|contains": "x"}, "condition": "sel"})
    with pytest.raises(UnsupportedSigma):
        matcher.matches({"CommandLine": "x"})


def test_keyword_lists_are_rejected():
    with pytest.raises(UnsupportedSigma):
        rule({"keywords": ["mimikatz"], "condition": "keywords"}).matches({"x": "mimikatz"})


def test_parse_timespan():
    assert parse_timespan("90s").total_seconds() == 90
    assert parse_timespan("5m").total_seconds() == 300
    assert parse_timespan("1h").total_seconds() == 3600
    with pytest.raises(UnsupportedSigma):
        parse_timespan("5 minutes")


def correlation(limit=3, timespan="1m", operator="gte"):
    base = rule({"sel": {"EventID": 4625}, "condition": "sel"})
    spec = {
        "correlation": {
            "type": "event_count",
            "rules": ["base"],
            "group-by": ["ip"],
            "timespan": timespan,
            "condition": {operator: limit},
        }
    }
    return EventCountMatcher(spec, {"base": base})


def failures(ip, seconds):
    return [
        {"EventID": 4625, "ip": ip, "timestamp": f"2026-12-22T10:{s // 60:02d}:{s % 60:02d}Z"}
        for s in seconds
    ]


def test_event_count_fires_per_group_inside_window():
    events = failures("10.0.0.1", [0, 20, 40]) + failures("10.0.0.2", [0, 20])
    assert correlation().firing_groups(events) == [("10.0.0.1",)]


def test_event_count_uses_a_sliding_window():
    events = failures("10.0.0.1", [0, 70, 100, 120])
    assert correlation().firing_groups(events) == [("10.0.0.1",)]
    assert correlation().firing_groups(failures("10.0.0.1", [0, 70, 140])) == []


def test_event_count_gt_is_strict():
    events = failures("10.0.0.1", [0, 10, 20])
    assert correlation(operator="gt").firing_groups(events) == []
    assert correlation(limit=2, operator="gt").firing_groups(events) == [("10.0.0.1",)]


def test_event_count_rejects_unknown_operator():
    with pytest.raises(UnsupportedSigma):
        correlation(operator="lte")
