from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tools.backends import TARGETS, Target, convert, output_suffix
from tools.catalog import RULES_DIR, RuleFile, discover
from tools.coverage import coverage_markdown, navigator_layer


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tools.convert",
        description="Convert the Sigma rules to SIEM queries and write a coverage report.",
    )
    parser.add_argument("--backend", choices=[*TARGETS, "all"], default="all")
    parser.add_argument("--out", type=Path, default=Path("build"))
    parser.add_argument("--rules", type=Path, default=RULES_DIR)
    return parser.parse_args(argv)


def write_queries(rule_file: RuleFile, target: Target, out: Path) -> bool:
    try:
        query = convert(rule_file, target)
    except Exception as error:
        print(f"[{target.label}] {rule_file.relative_path}: {error}", file=sys.stderr)
        return False
    destination = out / target.backend / target.name / rule_file.relative_path.parent
    destination.mkdir(parents=True, exist_ok=True)
    file_name = rule_file.path.stem + output_suffix(target, query)
    (destination / file_name).write_text(query, encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rule_files = discover(args.rules)
    backends = list(TARGETS) if args.backend == "all" else [args.backend]
    args.out.mkdir(parents=True, exist_ok=True)
    failures = 0

    for backend in backends:
        targets = TARGETS[backend]
        results = {
            rf.rule_id: {t.label: write_queries(rf, t, args.out) for t in targets}
            for rf in rule_files
        }
        failures += sum(not ok for row in results.values() for ok in row.values())
        report = coverage_markdown(rule_files, results, [t.label for t in targets])
        (args.out / backend / "COVERAGE.md").write_text(report, encoding="utf-8")
        converted = sum(ok for row in results.values() for ok in row.values())
        print(f"{backend}: {converted} queries from {len(rule_files)} rule files")

    layer_path = args.out / "attack-navigator-layer.json"
    layer_path.write_text(json.dumps(navigator_layer(rule_files), indent=2) + "\n", "utf-8")
    print(f"navigator layer: {layer_path}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
