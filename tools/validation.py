from __future__ import annotations

from collections.abc import Iterable

from sigma.collection import SigmaCollection
from sigma.plugins import InstalledSigmaPlugins
from sigma.validation import SigmaValidator

from tools.catalog import RuleFile

NEEDS_NETWORK = frozenset({"attacktag"})


def build_validator() -> SigmaValidator:
    plugins = InstalledSigmaPlugins.autodiscover()
    checks = [check for name, check in plugins.validators.items() if name not in NEEDS_NETWORK]
    return SigmaValidator(checks)


def load_collection(rule_files: Iterable[RuleFile]) -> SigmaCollection:
    return SigmaCollection.load_ruleset([str(rf.path) for rf in rule_files])


def pysigma_issues(rule_files: Iterable[RuleFile]) -> list[str]:
    collection = load_collection(rule_files)
    issues = [f"parse error: {error}" for error in collection.errors]
    issues += [str(issue) for issue in build_validator().validate_rules(collection.rules)]
    return issues
