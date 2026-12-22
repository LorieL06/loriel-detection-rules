from __future__ import annotations

import fnmatch
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from tools.catalog import RuleFile

SUPPORTED_MODIFIERS = frozenset({"contains", "startswith", "endswith", "re", "all"})
TIMESPAN_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
THRESHOLD_OPERATORS: dict[str, Callable[[int, int], bool]] = {
    "gt": lambda count, limit: count > limit,
    "gte": lambda count, limit: count >= limit,
}

Event = Mapping[str, Any]
Condition = Callable[[Mapping[str, bool]], bool]


class UnsupportedSigma(ValueError):
    pass


@lru_cache(maxsize=4096)
def wildcard_pattern(value: str, leading: bool, trailing: bool) -> re.Pattern[str]:
    parts = [".*"] if leading else []
    index = 0
    while index < len(value):
        char = value[index]
        following = value[index + 1] if index + 1 < len(value) else ""
        if char == "\\" and following in {"*", "?", "\\"}:
            parts.append(re.escape(following))
            index += 2
            continue
        parts.append({"*": ".*", "?": "."}.get(char, re.escape(char)))
        index += 1
    if trailing:
        parts.append(".*")
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def value_matches(actual: Any, expected: Any, modifiers: frozenset[str]) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    if "re" in modifiers:
        return re.search(str(expected), str(actual)) is not None
    if isinstance(expected, bool) or isinstance(actual, bool):
        return str(actual).lower() == str(expected).lower()
    if isinstance(expected, int | float):
        return str(actual).strip() == str(expected)
    pattern = wildcard_pattern(
        str(expected),
        leading=bool(modifiers & {"contains", "endswith"}),
        trailing=bool(modifiers & {"contains", "startswith"}),
    )
    return pattern.fullmatch(str(actual)) is not None


def field_matches(event: Event, key: str, expected: Any) -> bool:
    field, *names = key.split("|")
    modifiers = frozenset(names)
    unknown = modifiers - SUPPORTED_MODIFIERS
    if unknown:
        raise UnsupportedSigma(f"modifier not supported: {', '.join(sorted(unknown))}")
    values = expected if isinstance(expected, list) else [expected]
    results = (value_matches(event.get(field), value, modifiers) for value in values)
    return all(results) if "all" in modifiers else any(results)


def definition_matches(event: Event, definition: Any) -> bool:
    if isinstance(definition, Mapping):
        return all(field_matches(event, key, value) for key, value in definition.items())
    if isinstance(definition, list) and all(isinstance(item, Mapping) for item in definition):
        return any(definition_matches(event, item) for item in definition)
    raise UnsupportedSigma("only selection maps and lists of maps are supported")


def tokenize(condition: str) -> list[str]:
    return re.findall(r"\(|\)|[^\s()]+", condition)


class ConditionParser:
    def __init__(self, condition: str, names: Iterable[str]):
        self.tokens = tokenize(condition)
        self.position = 0
        self.names = list(names)

    def parse(self) -> Condition:
        node = self.parse_or()
        if self.position != len(self.tokens):
            raise UnsupportedSigma(f"unexpected token {self.tokens[self.position]!r}")
        return node

    def peek(self) -> str | None:
        return self.tokens[self.position].lower() if self.position < len(self.tokens) else None

    def take(self) -> str:
        if self.position >= len(self.tokens):
            raise UnsupportedSigma("condition ended too early")
        token = self.tokens[self.position]
        self.position += 1
        return token

    def parse_or(self) -> Condition:
        nodes = [self.parse_and()]
        while self.peek() == "or":
            self.take()
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else lambda r, n=tuple(nodes): any(x(r) for x in n)

    def parse_and(self) -> Condition:
        nodes = [self.parse_not()]
        while self.peek() == "and":
            self.take()
            nodes.append(self.parse_not())
        return nodes[0] if len(nodes) == 1 else lambda r, n=tuple(nodes): all(x(r) for x in n)

    def parse_not(self) -> Condition:
        if self.peek() == "not":
            self.take()
            inner = self.parse_not()
            return lambda r: not inner(r)
        return self.parse_atom()

    def parse_atom(self) -> Condition:
        token = self.take()
        if token == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise UnsupportedSigma("missing closing parenthesis")
            return node
        if token.lower() in {"1", "all"} and self.peek() == "of":
            self.take()
            selected = self.expand(self.take())
            combine = any if token == "1" else all
            return lambda r: combine(r[name] for name in selected)
        if token not in self.names:
            raise UnsupportedSigma(f"unknown detection {token!r}")
        return lambda r: r[token]

    def expand(self, target: str) -> tuple[str, ...]:
        if target.lower() == "them":
            selected = [name for name in self.names if not name.startswith("_")]
        else:
            selected = fnmatch.filter(self.names, target)
        if not selected:
            raise UnsupportedSigma(f"pattern {target!r} matches no detection")
        return tuple(selected)


class DetectionMatcher:
    def __init__(self, document: Mapping[str, Any]):
        detection = dict(document["detection"])
        condition = detection.pop("condition")
        self.title = document.get("title", "")
        self.definitions = detection
        conditions = condition if isinstance(condition, list) else [condition]
        self.conditions = [ConditionParser(c, detection).parse() for c in conditions]

    def matches(self, event: Event) -> bool:
        results = {name: definition_matches(event, d) for name, d in self.definitions.items()}
        return any(condition(results) for condition in self.conditions)


def parse_timespan(spec: str) -> timedelta:
    match = re.fullmatch(r"(\d+)([smhd])", str(spec).strip())
    if not match:
        raise UnsupportedSigma(f"bad timespan {spec!r}")
    return timedelta(seconds=int(match.group(1)) * TIMESPAN_UNITS[match.group(2)])


def parse_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


class EventCountMatcher:
    def __init__(self, document: Mapping[str, Any], rules: Mapping[str, DetectionMatcher]):
        spec = document["correlation"]
        if spec.get("type") != "event_count":
            raise UnsupportedSigma(f"correlation type {spec.get('type')!r} not supported")
        self.rules = [rules[name] for name in spec["rules"]]
        self.group_by = list(spec.get("group-by") or [])
        self.timespan = parse_timespan(spec["timespan"])
        ((operator, limit),) = dict(spec["condition"]).items()
        if operator not in THRESHOLD_OPERATORS:
            raise UnsupportedSigma(f"correlation operator {operator!r} not supported")
        self.reached = lambda count: THRESHOLD_OPERATORS[operator](count, int(limit))

    def firing_groups(self, events: Iterable[Event], time_field: str = "timestamp") -> list[tuple]:
        buckets: dict[tuple, list[datetime]] = defaultdict(list)
        for event in events:
            if any(rule.matches(event) for rule in self.rules):
                key = tuple(event.get(field) for field in self.group_by)
                buckets[key].append(parse_time(event[time_field]))
        firing = []
        for key, times in buckets.items():
            times.sort()
            start = 0
            for end, current in enumerate(times):
                while current - times[start] > self.timespan:
                    start += 1
                if self.reached(end - start + 1):
                    firing.append(key)
                    break
        return firing


class RuleFileMatcher:
    def __init__(self, rule_file: RuleFile):
        self.detections = {
            str(doc.get("name") or doc["id"]): DetectionMatcher(doc) for doc in rule_file.detections
        }
        correlation = rule_file.correlation
        self.correlation = EventCountMatcher(correlation, self.detections) if correlation else None

    def matching_events(self, events: Iterable[Event]) -> list[Event]:
        primary = next(iter(self.detections.values()))
        return [event for event in events if primary.matches(event)]

    def fires(self, events: list[Event]) -> bool:
        if self.correlation is not None:
            return bool(self.correlation.firing_groups(events))
        return bool(self.matching_events(events))
