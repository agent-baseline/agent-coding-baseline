"""The probe for real Gitleaks (`tools/gitleaks-probe/`): the build script lays out the
cases, the evaluation detects when a run does not report one of them. The run in a
scan sandbox itself is not tested here."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

from helpers import git

PROBE = Path(__file__).resolve().parents[1] / "tools" / "gitleaks-probe"
spec = importlib.util.spec_from_file_location("gitleaks_probe", PROBE / "probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    repo = tmp_path_factory.mktemp("probe") / "repo"
    return repo, probe.build(repo)


def test_the_build_script_holds_no_token():
    text = (PROBE / "build.sh").read_text() + (PROBE / "probe.py").read_text()
    assert "ghp_%s" in text  # only the pattern the tokens are made from
    assert not [word for word in text.split() if word.startswith("ghp_") and len(word) > 12]


def test_the_build_script_lays_out_every_case(built):
    repo, marks = built
    assert set(marks) == {"base", "head", "msg", "merge", "head2"}
    assert git(repo, "rev-parse", "main") == marks["base"] and git(repo, "rev-parse", "card") == marks["head"]
    assert git(repo, "rev-list", "--count", "main..card") == "14"
    assert git(repo, "rev-list", "--merges", "main..card") == marks["merge"]
    assert git(repo, "rev-list", "card..card2") == marks["head2"]
    assert "ghp_" in git(repo, "log", "-1", "--format=%B", marks["msg"])
    # In the card's tree only the token that its own exception hides remains.
    assert git(repo, "grep", "-l", "ghp_", marks["head"]).split() == [f"{marks['head']}:src/keep.py"]
    assert git(repo, "ls-tree", "--name-only", marks["base"]).split() == ["README.md", "src"]  # base without rules
    plain = subprocess.run(["git", "log", "-p", "main..card"], cwd=repo, capture_output=True).stdout
    assert b"Binary files" in plain  # the file with a NUL byte and the one behind `-diff`


def test_each_build_makes_new_tokens(built, tmp_path):
    repo, _ = built
    again = tmp_path / "repo"
    probe.build(again)
    assert git(repo, "show", "card:src/keep.py") != git(again, "show", "card:src/keep.py")


def output_for(case, **changes):
    """The output of the gate lines as it looks when the expectation is met."""
    found = {name: set(case[name]) for name in probe.REPORTS} | changes
    lines = []
    for name in probe.REPORTS:
        items = [{"RuleID": "github-pat", "File": f, "Commit": case["commit_of"].get(f, "")} for f in sorted(found[name])]
        lines += [f"RESULT {name} {int(bool(items))}", f"REPORT {name} {json.dumps(items)}"]
    lines += [f"HISTORY commits {case['commits']}", f"HISTORY messages {case['commits']}",
              "VERSION git git version 2.47.3", "VERSION gitleaks 8.30.1"]
    return "\n".join(lines)


def test_the_expected_result_shows_no_deviation(built):
    for case in probe.expectations(built[1]):
        result = probe.parse(output_for(case))
        assert probe.deviations(case, result) == []
        assert result["versions"] == {"git": "git version 2.47.3", "gitleaks": "8.30.1"}


def test_a_case_that_gitleaks_misses_is_a_deviation(built):
    case = probe.expectations(built[1])[0]
    missed = case["gitleaks-history"] - {"src/merge.py"}
    problems = probe.deviations(case, probe.parse(output_for(case, **{"gitleaks-history": missed})))
    assert problems == ["gitleaks-history: not reported ['src/merge.py']"]


def test_an_exception_of_the_card_that_applies_is_a_deviation(built):
    case = probe.expectations(built[1])[0]
    problems = probe.deviations(case, probe.parse(output_for(case, gitleaks=set())))
    assert "gitleaks: not reported ['src/keep.py']" in problems


def test_a_missing_report_a_wrong_count_and_a_token_in_a_report_are_deviations(built):
    case = probe.expectations(built[1])[1]
    lines = [line for line in output_for(case).splitlines() if not line.startswith("REPORT gitleaks-messages")]
    lines = [line.replace("HISTORY commits 1", "HISTORY commits 0") for line in lines]
    # In the file name a token survives the coordinator's filter, in the commit message it does not.
    lines = [line.replace('"RuleID"', '"Message": "ghp_' + "x" * 8 + '", "RuleID"')
             if line.startswith("REPORT gitleaks-history ") else line for line in lines]
    lines = [line.replace("src/other.py", "src/ghp_" + "y" * 8 + ".py") if line.startswith("REPORT gitleaks ")
             else line for line in lines]
    result = probe.parse("\n".join(lines))
    problems = probe.deviations(case, result)
    assert any(p.startswith("gitleaks-messages: report missing") for p in problems)
    assert "HISTORY commits: 0, expected 1" in problems
    assert result["raw_with_token"] == ["gitleaks", "gitleaks-history"] and result["with_token"] == ["gitleaks"]
    assert "gitleaks: the report still contains a plaintext token after the filter" in problems
    assert not any(p.startswith("gitleaks-history: the report") for p in problems)


def test_the_gate_lines_of_the_probe_are_those_of_the_cycle():
    from baseline.cycle import extract_snippet, secrets_snippet
    lines = probe.gate_lines()
    assert extract_snippet() in lines and secrets_snippet() in lines
    assert subprocess.run(["sh", "-n", "-c", lines]).returncode == 0  # syntactically valid
