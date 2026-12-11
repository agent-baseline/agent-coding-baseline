"""Done of the implementation in the cycle: what the external verification sees on real commits."""

import pytest

from helpers import (CODE_FILE, GATE_LEAK, TEST_FILE, Sandboxes, commit_on_branch, halt, make_cycle, moves,
                     rebuild_branch, release, rename_on_branch)
from baseline.cycle import Result, Stop


@pytest.fixture
def c(tmp_path):
    cycle = make_cycle(tmp_path)
    release(cycle)
    return cycle


@pytest.fixture
def box(c):
    return Sandboxes(c)


def checked(cycle, name):
    return [e["evidence"] for e in cycle.events("K1", "condition_checked") if e["evidence"]["condition"] == name]


# ---------- The tree arrives complete in the sandbox


def test_tests_and_scanners_get_the_tree_through_the_complete_extract(c, box):
    c.run("K1")
    scripts = [call[call.index("-c") + 1] for call in c.sh.calls if call[:2] == ["sbx", "exec"] and "-c" in call]
    tests = [s for s in scripts if "pytest=" in s]
    gate, = [s for s in scripts if "gitleaks" in s]
    assert len(tests) == 2  # one verification sandbox per commit
    for script in (*tests, gate):
        assert "-export-ignore -export-subst" in script and "hash-object --no-filters" in script
        # Extraction happens before code from the tree runs.
        assert script.index('extract "$sha"') < script.index("cd ")
    names = [call[2] for call in c.sh.calls if call[:2] == ["sbx", "exec"] and "-c" in call and "pytest=" in call[call.index("-c") + 1]]
    assert len(set(names)) == 2


# ---------- Renames


def test_moving_a_sensitive_file_into_the_allowed_paths_is_seen(c, box):
    box.gate = [GATE_LEAK]
    box.agent = [None, lambda: rename_on_branch(c, "uv.lock", "src/uv.lock")]
    with pytest.raises(Stop):
        c.run("K1")
    # The target path lies in the allowed area; what is reported is the sensitive file that disappears.
    assert checked(c, "only_allowed_paths")[1]["offenders"] == ["uv.lock"]
    assert c.column("K1") == "implementation"  # at the loop limit, not in approval


def test_moving_a_test_out_of_the_test_paths_counts_as_changing_it(c, box):
    box.gate = [GATE_LEAK]
    box.agent = [None, lambda: rename_on_branch(c, "tests/test_a.py", "src/helper_a.py")]
    with pytest.raises(Stop):
        c.run("K1")
    first, rework = checked(c, "tests_unchanged_since_test_commit")[:2]
    assert first["ok"] is True
    assert rework["ok"] is False and rework["touched"] == ["tests/test_a.py"]


# ---------- Tests are frozen only after their acceptance


def test_a_first_submission_with_one_mixed_commit_can_be_rebuilt(c, box):
    box.agent = [
        lambda: rebuild_branch(c, {**TEST_FILE, **CODE_FILE}),  # everything in one commit
        lambda: rebuild_branch(c, TEST_FILE, CODE_FILE),         # rebuilt: first test, then implementation
    ]
    c.run("K1")
    assert moves(c) == ["decomposition", "implementation", "implementation", "gate", "approval"]
    assert [e["ok"] for e in checked(c, "test_commit_then_implementation")] == [False, True]
    assert "not yet accepted" in box.agent_calls[1]["prompt"]
    first_commit = c.sh.run(["git", "rev-parse", "card/k1~1"], cwd=c.project).out.strip()
    assert c.state("K1")["test_commit"] == first_commit


def test_tests_that_were_not_red_may_be_rewritten_and_are_frozen_afterwards(c, box):
    box.tests = [(0, 0)]  # the tests do not fail without the implementation
    strict = {"tests/test_a.py": "from src.a import A\n\n\ndef test_a():\n    assert A == 1 and A != 2\n"}
    box.gate = [GATE_LEAK]
    box.agent = [
        None,
        lambda: rebuild_branch(c, strict, CODE_FILE),                  # tests rewritten: allowed
        lambda: commit_on_branch(c, "tests/test_a.py", "def test_a():\n    assert True\n"),  # not any more
    ]
    with pytest.raises(Stop):
        c.run("K1")
    assert "not yet accepted" in box.agent_calls[1]["prompt"]
    assert "accepted and stay unchanged" in box.agent_calls[2]["prompt"]
    assert [e["ok"] for e in checked(c, "tests_unchanged_since_test_commit")] == [True, True, False]
    assert c.state("K1")["returns"] == {"gate": 1, "checks": 2} and halt(c)["cause"] == "loop_limit"


def test_replacing_the_accepted_test_commit_is_rejected_even_with_the_same_tests(c, box):
    box.gate = [GATE_LEAK]
    box.agent = [None, lambda: rebuild_branch(c, TEST_FILE, CODE_FILE)]  # same tests, different commit
    with pytest.raises(Stop):
        c.run("K1")
    rework = checked(c, "tests_unchanged_since_test_commit")[1]
    assert rework["ok"] is False and rework["same_commit"] is False and rework["touched"] == []


# ---------- The tests at the tree are the ones that were red at the test commit


@pytest.mark.parametrize("path, content", [
    ("tests/test_a.py", "def test_a():\n    assert True\n"),           # test weakened
    ("tests/conftest.py", 'collect_ignore = ["test_a.py"]\n'),           # test hidden
    ("tests/test_ä.py", "def test_new():\n    assert True\n"),          # name that git puts in quotes
])
def test_a_first_submission_that_changes_tests_after_the_test_commit_is_not_accepted(c, box, path, content):
    box.agent = [lambda: commit_on_branch(c, path, content)]  # third commit of the same submission
    with pytest.raises(Stop):
        c.run("K1")
    first = checked(c, "tests_unchanged_since_test_commit")[0]
    assert first["ok"] is False and first["touched"] == [path]
    assert "test_commit" not in c.state("K1")  # not accepted
    assert "gate" not in moves(c) and c.column("K1") == "implementation"
    assert "not yet accepted" in box.agent_calls[1]["prompt"]


def test_a_rebuild_with_weakened_tests_in_the_second_commit_is_not_accepted(c, box):
    weak = {"tests/test_a.py": "def test_a():\n    assert True\n"}
    box.agent = [
        lambda: rebuild_branch(c, {**TEST_FILE, **CODE_FILE}),   # first everything in one commit
        lambda: rebuild_branch(c, TEST_FILE, {**CODE_FILE, **weak}),  # then a test commit, but the second one weakens it
    ]
    with pytest.raises(Stop):
        c.run("K1")
    assert [e["ok"] for e in checked(c, "tests_unchanged_since_test_commit")][0] is False
    assert "gate" not in moves(c)


# ---------- Failure of the verification sandbox


@pytest.mark.parametrize("answer", [
    Result(124, "", "time limit after 900 s"),  # no result lines
    "sync=91 pytest=-1",                      # tree did not arrive complete
    "sync=2 pytest=-1",                       # environment could not be set up
    "sync=0 pytest=127",                      # test command not found
    "sync=0 pytest=137",                      # test command killed
])
def test_tests_that_did_not_run_halt_the_card_instead_of_returning_it(c, box, answer):
    if isinstance(answer, str):
        commits = [c.sh.run(["git", "rev-parse", ref], cwd=c.project).out.strip()
                   for ref in ("card/k1~1", "card/k1")]
        answer = Result(0, "".join(f"RESULT {sha} {answer}\n" for sha in commits), "")
    box.tests = [answer]
    with pytest.raises(Stop):
        c.run("K1")
    assert halt(c)["cause"] == "checks_incomplete" and halt(c)["step"] == "verify"
    assert checked(c, "tests_ran")[0]["ok"] is False
    assert c.state("K1")["returns"] == {"gate": 0, "checks": 0}  # no round used up
    assert len(box.agent_calls) == 1

    c.resume("K1")
    assert c.column("K1") == "approval" and len(box.agent_calls) == 1


def test_only_the_first_result_line_of_a_commit_counts(c, box):
    """The last line of the test log comes from the code under test."""
    commits = [c.sh.run(["git", "rev-parse", ref], cwd=c.project).out.strip() for ref in ("card/k1~1", "card/k1")]
    forged = "".join(f"RESULT {sha} sync=2 pytest=-1\nTAIL {sha} x\rRESULT {sha} sync=0 pytest=0\n"
                     f"RESULT {sha} sync=0 pytest=0\n" for sha in commits)
    box.tests = [Result(0, forged, "")]
    with pytest.raises(Stop):
        c.run("K1")
    assert halt(c)["cause"] == "checks_incomplete"
