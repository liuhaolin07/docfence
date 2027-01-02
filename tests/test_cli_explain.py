"""Tests for the `docfence explain` CLI subcommand and rule metadata registry (#96)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from docfence.cli import main
from docfence.rules import RULES, explain_rule, list_rules


def test_rules_registry_covers_all_source_rule_ids() -> None:
    src_root = Path(__file__).resolve().parent.parent / "src" / "docfence"
    source_ids: set[str] = set()
    for py_file in src_root.rglob("*.py"):
        if py_file.name == "rules.py":
            continue
        source_ids.update(re.findall(r"DF-[A-Z]+-\d{3}", py_file.read_text(encoding="utf-8")))
    missing = sorted(source_ids - set(RULES))
    assert not missing, f"Missing rule explanations for: {missing}"


def test_explain_single_rule_text_and_case_insensitive(capsys) -> None:
    rc = main(["explain", "df-uni-005"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "DF-UNI-005" in out
    assert "Why it matters" in out
    assert "Remediation" in out
    assert "False positives" in out


def test_explain_single_rule_json_and_list(capsys) -> None:
    rc = main(["explain", "DF-PDF-001", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rule_id"] == "DF-PDF-001"
    assert payload["category"] == "pdf"
    assert payload["remediation"]

    rc_list = main(["explain", "--list", "--json"])
    assert rc_list == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["rules"]) == len(list_rules())
    assert {r["rule_id"] for r in listed["rules"]} >= {"DF-PDF-001", "DF-HTML-001", "DF-OBF-001"}


def test_explain_unknown_or_missing_rule_returns_nonzero(capsys) -> None:
    assert explain_rule("DF-DOES-NOT-EXIST") is None
    assert main(["explain", "DF-DOES-NOT-EXIST"]) == 2
    err = capsys.readouterr().err
    assert "Unknown DocFence rule ID" in err

    assert main(["explain"]) == 2
