"""Whole runs with played sandboxes: every abort leaves a halt in the log,
and `resume` continues at the step the halt names."""

import json
import os
import subprocess

import pytest

import baseline.cycle as cycle_module
from helpers import (CARD, CLEAN, GATE_LEAK, Sandboxes, commit_on_branch, git, halt, hold_lock, killed,
                     lock_is_free, make_cycle, moves, rebase_branch, release, set_card)
from baseline.cycle import Halt, Result, Stop
from baseline.machine import TRANSITIONS


@pytest.fixture
def c(tmp_path):
    cycle = make_cycle(tmp_path)
    release(cycle)
    return cycle


@pytest.fixture
def box(c):
    return Sandboxes(c)


def conditions(cycle):
    return {e["evidence"]["condition"]: e["evidence"] for e in cycle.events("K1", "condition_checked")}


def kinds(cycle):
    return [e["event"] for e in cycle.events("K1")]


def assert_only_table_transitions(cycle):
    path = [None] + moves(cycle)
    for step in zip(path, path[1:]):
        assert step in TRANSITIONS, step


# ---------- Without a halt


def test_a_run_without_findings_goes_through_to_the_merge(c, box):
    c.run("K1")
    assert moves(c) == ["decomposition", "implementation", "gate", "approval"]
    assert halt(c) is None
    assert len(box.agent_calls) == 1 and box.test_runs == 1 and box.gate_runs == 1
    assert lock_is_free(c)
    c.decide("K1", None, "approved", "yes")
    c.merge("K1")
    assert moves(c)[-1] == "merged"
    assert_only_table_transitions(c)


def test_a_gate_finding_returns_the_card_once_and_then_passes(c, box):
    box.gate = [GATE_LEAK]
    c.run("K1")
    assert moves(c) == ["decomposition", "implementation", "gate", "implementation", "gate", "approval"]
    assert c.state("K1")["returns"] == {"gate": 1, "checks": 0}
    first, rework = box.agent_calls
    assert not first["resume"]
    assert rework["resume"] and rework["model"] == CARD["model"]  # the same implementer, session resumed
    assert "Rework" in rework["prompt"]
    assert_only_table_transitions(c)


def test_a_failed_check_from_outside_returns_the_card_within_implementation(c, box):
    box.tests = [(0, 0)]  # the tests of the test commit do not fail without the implementation
    c.run("K1")
    assert moves(c) == ["decomposition", "implementation", "implementation", "gate", "approval"]
    assert c.state("K1")["returns"] == {"gate": 0, "checks": 1}
    assert box.gate_runs == 1  # the gate runs only after a passed verification
    assert_only_table_transitions(c)


# ---------- Halt and resumption per step


@pytest.mark.parametrize("result, cause", [
    (Result(1, "", "boom"), "agent_failed"),
    (Result(124, "", "time limit after 2400 s"), "agent_timeout"),
    (Result(1, "", "usage limit reached, resets at 5pm"), "limit_reached"),
])
def test_a_failed_agent_run_halts_and_resume_runs_it_again(c, box, result, cause):
    box.agent = [result]
    with pytest.raises(Stop):
        c.run("K1")
    assert c.column("K1") == "implementation"
    assert halt(c)["cause"] == cause and halt(c)["step"] == "agent" and halt(c)["waiting_for"] == "coordinator"
    assert ("limit_reached" in kinds(c)) == (cause == "limit_reached")

    c.resume("K1")
    assert moves(c) == ["decomposition", "implementation", "gate", "approval"]
    assert halt(c) is None and "card_resumed" in kinds(c)
    again, = {call["prompt"] for call in box.agent_calls}  # the same job, twice
    assert len(box.agent_calls) == 2 and "Work package K1" in again


def test_run_does_not_start_a_halted_card_again(c, box):
    box.agent = [Result(1, "", "boom")]
    with pytest.raises(Stop):
        c.run("K1")
    with pytest.raises(Stop):
        c.run("K1")
    assert conditions(c)["command_allowed"]["ok"] is False
    assert len(box.agent_calls) == 1
    assert halt(c)["cause"] == "agent_failed"  # the halt still stands


def test_a_failed_fetch_halts_and_resume_does_not_run_the_agent_again(c, box):
    box.fetch = Result(1, "", "fatal: no remote")
    with pytest.raises(Stop):
        c.run("K1")
    assert halt(c)["cause"] == "fetch_failed" and halt(c)["step"] == "verify"
    box.fetch = Result(0, "", "")
    c.resume("K1")
    assert c.column("K1") == "approval"
    assert len(box.agent_calls) == 1


def test_an_incomplete_gate_halts_in_the_gate_and_resume_runs_only_the_gate(c, box):
    without_report = {k: v for k, v in CLEAN.items() if k != "osv.json"}
    box.gate = [({"gitleaks": 0, "gitleaks-history": 0, "gitleaks-messages": 0, "osv-scanner": 1, "syft": 0}, without_report)]
    with pytest.raises(Stop):
        c.run("K1")
    assert c.column("K1") == "gate"
    assert halt(c)["cause"] == "gate_incomplete" and halt(c)["step"] == "gate"

    c.resume("K1")
    assert moves(c) == ["decomposition", "implementation", "gate", "approval"]  # no second move into the gate
    assert len(box.agent_calls) == 1 and box.test_runs == 1 and box.gate_runs == 2
    assert c._gate_green("K1", c.state("K1")["head"])


def test_an_unexpected_error_halts_at_the_running_step(c, box):
    box.tests = [RuntimeError("verification sandbox broken")]
    with pytest.raises(Stop):
        c.run("K1")
    assert halt(c)["cause"] == "error" and halt(c)["step"] == "verify"
    assert "RuntimeError" in c.events("K1", "card_halted")[-1]["reason"]
    c.resume("K1")
    assert c.column("K1") == "approval"
    assert len(box.agent_calls) == 1


def test_an_unexpected_error_before_the_start_halts_in_decomposition(c, box):
    def boom(argv):
        raise RuntimeError("git broken")

    c.sh.on(("git", "status"), boom)
    with pytest.raises(Stop):
        c.run("K1")
    assert c.column("K1") == "decomposition"
    assert halt(c)["cause"] == "error" and halt(c)["step"] == "start"
    assert not c.sh.called("sbx")

    c.sh.on(("git", "status"), lambda argv: Result(0, "", ""))
    c.resume("K1")
    assert c.column("K1") == "approval"


def test_an_interrupt_is_logged_as_a_halt_and_passed_on(c, box):
    box.agent = [KeyboardInterrupt()]
    with pytest.raises(KeyboardInterrupt):
        c.run("K1")
    assert halt(c)["cause"] == "interrupted" and halt(c)["step"] == "agent"
    assert lock_is_free(c)
    c.resume("K1")
    assert c.column("K1") == "approval"
    # The aborted run counts as a round: the next one gets a new number and its own output file.
    rounds = [e["evidence"]["round"] for e in c.events("K1", "run_started") if e.get("actor") == "implementer"]
    assert rounds == [1, 2]
    assert (c.run_dir / "K1" / "run-2.stdout.json").exists()


@pytest.mark.parametrize("killed_in, step, agent_runs", [("agent", "agent", 2), ("tests", "verify", 1)])
def test_resume_picks_up_a_killed_run_that_left_no_halt(c, box, killed_in, step, agent_runs):
    """A killed process writes nothing more: the card stands in the middle of the
    cycle, without a halt in the log, and its lock is still there."""
    getattr(box, killed_in).append(KeyboardInterrupt())
    with killed(c), pytest.raises(KeyboardInterrupt):
        c.run("K1")
    dead = subprocess.Popen(["true"])
    dead.wait()
    (c.run_dir / "K1" / "lock").write_text(str(dead.pid))
    assert c.column("K1") == "implementation" and halt(c) is None

    c.resume("K1")
    recovered = c.events("K1", "card_halted")[-1]["evidence"]
    assert recovered["cause"] == "interrupted" and recovered["step"] == step
    assert c.column("K1") == "approval"
    assert len(box.agent_calls) == agent_runs


# ---------- Loop limit: the card waits for the human


def at_the_loop_limit(c, box, findings=3):
    box.gate = [GATE_LEAK] * findings
    with pytest.raises(Stop):
        c.run("K1")


def test_the_loop_limit_halts_the_card_until_the_human_decides(c, box):
    at_the_loop_limit(c, box)
    assert c.column("K1") == "implementation"
    assert halt(c)["cause"] == "loop_limit" and halt(c)["waiting_for"] == "human"
    assert c.state("K1")["returns"] == {"gate": 3, "checks": 0}
    assert c.state("K1")["step"] == halt(c)["step"] == "agent"  # work state and log name the same step
    task, first, second = box.agent_calls
    assert first["resume"] and first["model"] == CARD["model"]
    assert not second["resume"] and second["model"] == cycle_module.ESCALATION["model"]  # fresh, stronger

    with pytest.raises(Stop):  # without the human's decision it does not go on
        c.resume("K1")
    assert conditions(c)["human_decision_after_halt"]["ok"] is False
    assert halt(c)["cause"] == "loop_limit" and len(box.agent_calls) == 3

    c.decide("K1", None, "approved", "one more round")
    c.resume("K1")
    assert c.column("K1") == "approval"
    assert len(box.agent_calls) == 4 and box.agent_calls[-1]["model"] == cycle_module.ESCALATION["model"]
    assert_only_table_transitions(c)


def test_the_approval_at_the_loop_limit_is_good_for_one_more_round(c, box):
    at_the_loop_limit(c, box, findings=4)
    c.decide("K1", None, "approved", "one more round")
    with pytest.raises(Stop):
        c.resume("K1")
    assert halt(c)["cause"] == "loop_limit"
    assert c.state("K1")["returns"]["gate"] == 4
    with pytest.raises(Stop):  # the old approval does not count for the new halt
        c.resume("K1")
    assert len(box.agent_calls) == 4


def test_a_decision_of_the_coordinator_does_not_lift_the_loop_limit(c, box):
    at_the_loop_limit(c, box)
    c.decide("K1", None, "approved", "I think this is fine", actor="coordinator")
    with pytest.raises(Stop):
        c.resume("K1")
    assert len(box.agent_calls) == 3


def test_a_rejected_halted_card_goes_to_parked(c, box):
    at_the_loop_limit(c, box)
    c.decide("K1", None, "rejected", "cut wrongly")
    assert c.column("K1") == "parked" and halt(c) is None
    with pytest.raises(Stop):
        c.resume("K1")
    assert_only_table_transitions(c)


def test_the_human_cannot_wave_through_a_halt_that_is_not_theirs(c, box):
    box.agent = [Result(1, "", "boom")]
    with pytest.raises(Stop):
        c.run("K1")
    with pytest.raises(Stop):
        c.decide("K1", None, "approved", "go on")
    assert conditions(c)["card_waits_for_decision"]["ok"] is False
    assert [e for e in c.events("K1", "decision") if e["column"] == "implementation"] == []
    c.decide("K1", None, "rejected", "let's drop it")  # rejecting is always possible
    assert c.column("K1") == "parked"


# ---------- Commands apply only in the matching state


def test_run_and_resume_refuse_a_card_that_waits_in_approval(c, box):
    c.run("K1")
    with pytest.raises(Stop):
        c.run("K1")
    with pytest.raises(Stop):
        c.resume("K1")
    assert c.column("K1") == "approval" and halt(c) is None
    assert len(box.agent_calls) == 1


def test_a_transition_outside_the_table_is_refused(c):
    with pytest.raises(Halt) as refused:
        c._move("K1", "merged")
    assert refused.value.cause == "illegal_transition"
    assert moves(c) == ["decomposition"]


def test_an_incomplete_card_does_not_start_and_leaves_no_halt(c, box):
    set_card(c, task="")
    with pytest.raises(Stop):
        c.run("K1")
    assert conditions(c)["card_valid"]["ok"] is False
    assert c.column("K1") == "decomposition" and halt(c) is None
    assert not c.sh.called("sbx")


@pytest.mark.parametrize("command", ["run", "resume", "merge", "decide", "cleanup"])
def test_a_card_is_worked_on_by_one_process_at_a_time(c, box, command):
    fd = hold_lock(c)  # another process holds the card
    before = len(c.log.read())
    with pytest.raises(Stop) as refused:
        if command == "decide":
            c.decide("K1", None, "rejected", "no")
        else:
            getattr(c, command)("K1")
    os.close(fd)
    assert "4711" in str(refused.value)
    assert len(c.log.read()) == before and not c.sh.called("sbx")
    assert lock_is_free(c)


def test_the_lock_file_of_a_dead_process_does_not_block(c, box):
    dead = subprocess.Popen(["true"])
    dead.wait()
    lock = c.run_dir / "K1" / "lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(str(dead.pid))
    c.run("K1")
    assert c.column("K1") == "approval"


# ---------- WIP


def test_a_halted_card_does_not_count_against_the_wip_limit(c, box, monkeypatch):
    monkeypatch.setattr(cycle_module, "WIP_LIMIT", 1)
    other = c.project / ".baseline" / "jobs" / "j1" / "cards" / "K2.json"
    other.write_text(json.dumps({**CARD, "id": "K2", "branch": "card/k2"}))
    git(c.project, "add", "-A")
    git(c.project, "commit", "-q", "-m", "K2")
    # The card's branch is created in the sandbox from the tree at the start; here it catches up.
    rebase_branch(c)
    c.init()
    c.log.write("card_moved", card="K2", column="implementation", actor="script")

    with pytest.raises(Stop):
        c.run("K1")
    assert conditions(c)["wip_free"]["ok"] is False
    assert c.column("K1") == "decomposition"

    c.log.write("card_halted", card="K2", column="implementation", actor="script",
                evidence={"cause": "agent_failed", "step": "agent", "waiting_for": "coordinator"})
    c.run("K1")
    assert c.column("K1") == "approval"


def test_resume_checks_the_wip_limit_before_an_agent_run(c, box, monkeypatch):
    box.agent = [Result(1, "", "boom")]
    with pytest.raises(Stop):
        c.run("K1")
    monkeypatch.setattr(cycle_module, "WIP_LIMIT", 1)
    c.log.write("card_created", card="K2", column="decomposition", actor="coordinator")
    c.log.write("card_moved", card="K2", column="implementation", actor="script")
    (c.project / ".baseline" / "jobs" / "j1" / "cards" / "K2.json").write_text(json.dumps({**CARD, "id": "K2"}))

    with pytest.raises(Stop):
        c.resume("K1")
    assert conditions(c)["wip_free"]["ok"] is False
    assert halt(c)["cause"] == "agent_failed" and len(box.agent_calls) == 1


# ---------- Reworks with real commits


def test_a_rework_commit_is_fetched_and_checked_again(c, box):
    box.gate = [GATE_LEAK]
    box.agent = [None, lambda: commit_on_branch(c, "src/a.py", "A = 1  # without token\n")]
    first = git(c.project, "rev-parse", "card/k1")
    c.run("K1")
    assert c.column("K1") == "approval"
    assert c.state("K1")["head"] == git(c.project, "rev-parse", "card/k1") != first
    assert conditions(c)["tests_unchanged_since_test_commit"]["ok"] is True
    assert c._gate_green("K1", c.state("K1")["head"]) and not c._gate_green("K1", first)


def test_tests_changed_in_a_rework_stay_rejected_in_the_rounds_after_it(c, box):
    """The rework weakens the test; the round after it leaves it like that."""
    box.gate = [GATE_LEAK]
    box.agent = [
        None,
        lambda: commit_on_branch(c, "tests/test_a.py", "def test_a():\n    assert True\n"),
        lambda: commit_on_branch(c, "src/b.py", "B = 2\n"),
    ]
    with pytest.raises(Stop):
        c.run("K1")
    assert c.column("K1") == "implementation" and halt(c)["cause"] == "loop_limit"
    assert c.state("K1")["returns"] == {"gate": 1, "checks": 2}
    checked = [e["evidence"] for e in c.events("K1", "condition_checked")
               if e["evidence"]["condition"] == "tests_unchanged_since_test_commit"]
    assert [e["ok"] for e in checked] == [True, False, False]
    assert checked[-1]["touched"] == ["tests/test_a.py"]


def test_a_rework_outside_the_allowed_paths_is_returned(c, box):
    box.gate = [GATE_LEAK]
    box.agent = [None, lambda: commit_on_branch(c, "docs/note.md", "x\n"),
                 lambda: commit_on_branch(c, "docs/note.md", "")]
    with pytest.raises(Stop):  # the file stays in the branch, the card ends at the loop limit
        c.run("K1")
    offenders = [e["evidence"]["offenders"] for e in c.events("K1", "condition_checked")
                 if e["evidence"]["condition"] == "only_allowed_paths"]
    assert offenders == [[], ["docs/note.md"], ["docs/note.md"]]
    assert halt(c)["cause"] == "loop_limit"


# ---------- Aborts at places the review found


@pytest.mark.parametrize("kind, queue", [("check", "tests"), ("gate", "gate")])
def test_resume_after_an_abort_in_a_helper_sandbox_uses_a_new_name(c, box, kind, queue):
    getattr(box, queue).append(KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        c.run("K1")
    c.resume("K1")
    assert c.column("K1") == "approval"
    created = [call[call.index("--name") + 1] for call in c.sh.calls if call[:2] == ["sbx", "create"]]
    helpers = [name for name in created if f"-{kind}-" in name]
    # The aborted sandbox keeps its name; every new attempt gets a new one.
    assert len(helpers) == len(set(helpers)) == {"check": 3, "gate": 2}[kind]
    assert helpers[0] == f"demo-j1-k1-{kind}-1"
    assert set(helpers) <= set(c.state("K1")["helper_sandboxes"])  # cleanup knows both


def test_a_kill_in_the_round_the_human_granted_is_an_interrupt_not_a_new_loop_limit(c, box):
    at_the_loop_limit(c, box)
    c.decide("K1", None, "approved", "one more round")
    box.tests.append(KeyboardInterrupt())  # the agent ran through, the process dies in verification
    with killed(c), pytest.raises(KeyboardInterrupt):
        c.resume("K1")
    assert halt(c) is None and len(box.agent_calls) == 4

    c.resume("K1")  # without a second decision of the human, without a second agent run
    recovered = c.events("K1", "card_halted")[-1]["evidence"]
    assert recovered["cause"] == "interrupted" and recovered["step"] == "verify"
    assert c.column("K1") == "approval" and len(box.agent_calls) == 4


def test_a_kill_between_the_last_return_and_its_halt_still_waits_for_the_human(c, box):
    box.gate = [GATE_LEAK] * 3
    with killed(c), pytest.raises(Stop):
        c.run("K1")
    assert halt(c) is None and c.column("K1") == "implementation"

    with pytest.raises(Stop):
        c.resume("K1")
    assert halt(c)["cause"] == "loop_limit" and halt(c)["waiting_for"] == "human"
    assert len(box.agent_calls) == 3
    c.decide("K1", None, "approved", "one more round")
    c.resume("K1")
    assert c.column("K1") == "approval" and len(box.agent_calls) == 4


def test_a_halt_names_a_step_that_runs_in_the_column_of_the_card(c, box):
    c.run("K1")  # the card is in approval: no step runs there
    assert c._halt("K1", "error", "gate", "too late") is False
    assert halt(c) is None and "card_halted" not in kinds(c)


def test_an_error_before_run_is_allowed_does_not_overwrite_an_open_halt(c, box):
    at_the_loop_limit(c, box)

    def boom(card_id):
        raise RuntimeError("card not readable")

    c._card_checked = boom
    with pytest.raises(Stop):
        c.run("K1")
    assert halt(c)["cause"] == "loop_limit" and halt(c)["step"] == "agent"
    assert len(c.events("K1", "card_halted")) == 1


def test_a_card_with_an_unsafe_branch_does_not_start(c, box):
    set_card(c, branch="card/k1; touch x", dry_run_fault="secret")
    with pytest.raises(Stop):
        c.run("K1", inject_fault=True)
    assert conditions(c)["card_valid"]["ok"] is False
    assert c.column("K1") == "decomposition" and halt(c) is None
    assert not c.sh.called("sbx")


# ---------- Planted fault of the dry run


def test_the_dry_run_fault_gets_the_branch_as_an_argument(c, box):
    set_card(c, dry_run_fault="secret")
    rebase_branch(c)
    box.gate = [GATE_LEAK]
    c.run("K1", inject_fault=True)
    call = next(a for a in c.sh.calls
                if a[:2] == ["sbx", "exec"] and "-c" in a and "FAULT_TOKEN" in a[a.index("-c") + 1])
    script = call[call.index("-c") + 1]
    assert CARD["branch"] not in script and 'git checkout -q "$1"' in script
    assert call[call.index("-c") + 2:] == ["sh", CARD["branch"]]


def test_the_dry_run_fault_is_planted_once(c, box):
    set_card(c, dry_run_fault="secret")
    rebase_branch(c)
    box.gate = [GATE_LEAK]
    c.run("K1", inject_fault=True)
    assert box.faults == 1 and len(c.events("K1", "fault_injected")) == 1
    assert c.column("K1") == "approval" and c.state("K1")["returns"]["gate"] == 1


def test_without_the_flag_no_fault_is_planted(c, box):
    set_card(c, dry_run_fault="secret-every-round")
    rebase_branch(c)
    c.run("K1")
    assert box.faults == 0 and c.column("K1") == "approval"


def test_the_persistent_dry_run_fault_comes_back_after_every_rework_until_the_loop_limit(c, box):
    """So that the loop limit can be reached with a real card: the fault comes back
    after every rework, the gate returns every round."""
    set_card(c, dry_run_fault="secret-every-round")
    rebase_branch(c)
    box.gate = [GATE_LEAK] * 4
    with pytest.raises(Stop):
        c.run("K1", inject_fault=True)
    assert box.faults == 3 and len(c.events("K1", "fault_injected")) == 3  # after each of the three agent runs
    assert halt(c)["cause"] == "loop_limit" and c.state("K1")["returns"]["gate"] == 3
    assert [call["model"] for call in box.agent_calls] == [CARD["model"], CARD["model"], cycle_module.ESCALATION["model"]]

    c.decide("K1", None, "approved", "one more round")
    with pytest.raises(Stop):
        c.resume("K1")
    assert box.faults == 4 and halt(c)["cause"] == "loop_limit"  # the extra round gets the fault too


# ---------- Diff report


def test_the_diff_report_names_full_commit_ids_and_the_branch_main(c, box):
    """Short forms and the bare name `main` would be ambiguous if a tag has that name."""
    c.run("K1")
    st = c.state("K1")
    report = (c.run_dir / "K1" / "diff-report.md").read_text()
    assert f"git diff {st['base']} {st['head']}" in report
    assert f"git diff refs/heads/main refs/sandboxes/{st['sandbox']}/" in report
    assert "git diff main " not in report
    assert f"base `{st['base']}`" in report
