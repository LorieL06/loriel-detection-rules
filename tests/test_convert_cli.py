import json

from tests.conftest import RULE_FILES
from tools.convert import main


def test_cli_writes_queries_coverage_and_layer(tmp_path, capsys):
    assert main(["--backend", "all", "--out", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert f"splunk: {len(RULE_FILES)} queries" in output
    assert f"elastic: {2 * len(RULE_FILES)} queries" in output

    assert len(list((tmp_path / "splunk" / "spl").rglob("*.*"))) == len(RULE_FILES)
    assert len(list((tmp_path / "elastic" / "esql").rglob("*.esql"))) == len(RULE_FILES)
    assert list((tmp_path / "elastic" / "lucene").rglob("*.json"))

    coverage = (tmp_path / "splunk" / "COVERAGE.md").read_text("utf-8")
    for rule_file in RULE_FILES:
        assert f"| {rule_file.title} |" in coverage
    assert "FAILED" not in coverage

    layer = json.loads((tmp_path / "attack-navigator-layer.json").read_text("utf-8"))
    assert layer["domain"] == "enterprise-attack"
    techniques = {t["techniqueID"] for t in layer["techniques"]}
    assert techniques == {t for rf in RULE_FILES for t in rf.techniques}


def test_cli_single_backend(tmp_path):
    assert main(["--backend", "splunk", "--out", str(tmp_path)]) == 0
    assert (tmp_path / "splunk" / "COVERAGE.md").exists()
    assert not (tmp_path / "elastic").exists()
