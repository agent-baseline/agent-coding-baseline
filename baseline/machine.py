"""State machine of a card: columns, allowed transitions, halt and resume.

Pure functions over the event log, without side effects. The state of a card
is its column and, if it has halted, the halt with the step at which
``resume`` continues. Both follow from the log alone.
"""

from __future__ import annotations

from dataclasses import dataclass

# Events that put a card into a column.
MOVES = ("card_created", "card_moved", "card_returned")

# Transition table: (from, to) -> caused by. What is not listed here does not exist.
TRANSITIONS: dict[tuple[str | None, str], str] = {
    (None, "decomposition"): "init: card created",
    ("decomposition", "implementation"): "run: Ready met, work sandbox in place",
    ("implementation", "implementation"): "return from external verification",
    ("implementation", "gate"): "Done of the implementation met",
    ("gate", "implementation"): "return from the gate",
    ("gate", "approval"): "gate without findings",
    ("approval", "approval"): "merge: tests on the Mac red, merge reverted",
    ("approval", "merged"): "merge: merged, tests on the Mac green",
    ("approval", "parked"): "decide: rejected in approval",
    ("decomposition", "parked"): "decide: halted card rejected",
    ("implementation", "parked"): "decide: halted card rejected",
    ("gate", "parked"): "decide: halted card rejected",
}

# Nothing leads out of these columns.
TERMINAL = ("merged", "parked")

# Steps of the cycle and the column they run in. A halt names the step at
# which ``resume`` continues.
STEP_COLUMN = {
    "start": "decomposition",     # check Ready, create work sandbox
    "agent": "implementation",    # run the pending agent run
    "verify": "implementation",   # fetch, verify Done of the implementation from outside
    "gate": "gate",               # scanners on the fetched tree
}

# Causes of a halt and who acts next. If the card waits for the human,
# ``resume`` continues it only after the human's decision.
CAUSES = {
    "agent_failed": "coordinator",
    "agent_timeout": "coordinator",
    "limit_reached": "coordinator",
    "fault_injection_failed": "coordinator",
    "fetch_failed": "coordinator",
    "sandbox_failed": "coordinator",
    "checks_incomplete": "coordinator",
    "gate_incomplete": "coordinator",
    "approval_not_ready": "coordinator",
    "illegal_transition": "coordinator",
    "interrupted": "coordinator",
    "error": "coordinator",
    "loop_limit": "human",
}


@dataclass(frozen=True)
class CardState:
    column: str | None = None
    commit: str | None = None   # commit of the last column change
    halt: dict | None = None    # {"cause", "step", "waiting_for", "index"} or None

    @property
    def halted(self) -> bool:
        return self.halt is not None


def card_state(events: list[dict]) -> CardState:
    """State of a card from its events in log order."""
    column = commit = halt = None
    for index, e in enumerate(events):
        kind = e.get("event")
        if kind in MOVES:
            column, commit, halt = e.get("column"), e.get("commit"), None
        elif kind == "card_halted":
            ev = e.get("evidence") or {}
            halt = {"cause": ev.get("cause"), "step": ev.get("step"),
                    "waiting_for": ev.get("waiting_for"), "index": index}
        elif kind == "card_resumed":
            halt = None
    return CardState(column, commit, halt)


def allowed(frm: str | None, to: str) -> bool:
    return (frm, to) in TRANSITIONS


def command_problem(state: CardState, command: str) -> str | None:
    """Why the command does not apply in this state; None if it does."""
    where = state.column or "not in the log"
    if command == "run":
        if state.halted:
            return f"card is halted ({state.halt['cause']}); continue with resume"
        if state.column != "decomposition":
            return f"run starts a card from decomposition, the card is in {where}"
    elif command == "resume":
        if not state.halted:
            return f"card is not halted (column {where})"
        step = state.halt["step"]
        if STEP_COLUMN.get(step) != state.column:
            return f"halt names step {step!r}, which does not run in column {where}"
    elif command == "merge":
        if state.halted or state.column != "approval":
            return f"merge needs a card in approval, the card is in {where}"
    else:
        return f"unknown command {command!r}"
    return None


def decision_problem(state: CardState, column: str, verdict: str) -> str | None:
    """Why the human has nothing to decide here; None if the card waits for the human.

    Decisions happen at three points: when releasing from decomposition, in
    approval and at a halted card. A halted card can always be rejected; the
    human can approve only if it waits for the human.
    """
    where = state.column or "not in the log"
    if column != state.column:
        return f"decision is for {column}, the card is in {where}"
    if state.halted:
        if verdict == "rejected" or state.halt["waiting_for"] == "human":
            return None
        if column == "decomposition" and verdict == "approved":
            return None  # release from decomposition; the halt remains
        return f"card is halted ({state.halt['cause']}) and does not wait for the human; continue with resume"
    if column == "decomposition" and verdict == "approved":
        return None
    if column == "approval":
        return None
    return f"a card in {where} does not wait for a decision"


def approved_after_halt(events: list[dict]) -> bool:
    """The human approved after the halt, in the column the card is in."""
    state = card_state(events)
    if not state.halted:
        return False
    later = [e for e in events[state.halt["index"] + 1:]
             if e.get("event") == "decision" and e.get("column") == state.column]
    return bool(later) and later[-1].get("actor") == "human" \
        and (later[-1].get("evidence") or {}).get("verdict") == "approved"
