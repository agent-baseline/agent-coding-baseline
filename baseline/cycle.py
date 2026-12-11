"""The cycle of a card: implementation, external verification, gate, approval, merge.

Runs on the Mac and drives ``sbx``. Foreign code is never executed here:
tests run in a fresh check sandbox, scanners in a fresh scan sandbox, both
from a template without a model and without a login.
Only this script writes the event log.

The flow of a card is a sequence of steps: start → agent → verify → gate →
approval; a finding leads back to agent. Which column changes exist is
defined in ``machine.TRANSITIONS``. If a step aborts, a halt with that step
is written to the log, and ``resume`` continues from there.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import secrets
import shutil
import string
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import checks, machine
from .events import EventLog

WORK_TEMPLATE = os.environ.get("BASELINE_WORK_TEMPLATE", "baseline-claude:2026-11-18-3")
SCAN_TEMPLATE = os.environ.get("BASELINE_SCAN_TEMPLATE", "baseline-scan:2026-11-20")
WIP_LIMIT = int(os.environ.get("BASELINE_WIP", "2"))
RUN_TIMEOUT = int(os.environ.get("BASELINE_RUN_TIMEOUT", "2400"))
# Second return: fresh context, stronger model (Workflow.md, loop).
ESCALATION = {"model": "claude-opus-5-5", "effort": "high"}
MAX_RETURNS = 2
# Built-in faults of the dry run (`dry_run_fault` in the card, only with --inject-fault):
# `secret` once after the first agent run, `secret-every-round` after every agent run,
# so that the gate rejects every round and the loop limit can be reached.
DRY_RUN_FAULTS = ("secret", "secret-every-round")
SANDBOX_HOME = "/home/agent"
SANDBOX_SOURCE_GIT = "/run/sandbox/source/.git"


_EXTRACT = r"""extract() {
  g="$HOME/.baseline-git"
  export GIT_NO_REPLACE_OBJECTS=1
  rm -rf "$g"
  git init -q --bare "$g" || return 90
  mkdir -p "$g/info" "$g/objects/info"
  echo "@SOURCE@/objects" > "$g/objects/info/alternates"
  printf '* -export-ignore -export-subst -text -crlf -eol -ident -filter -working-tree-encoding\n' > "$g/info/attributes"
  git --git-dir="$g" cat-file -e "$1^{commit}" || return 90
  mkdir -p "$2"
  git --git-dir="$g" archive -o "$2.tar" "$1" || return 90
  tar -x -C "$2" -f "$2.tar" || return 90
  rm -f "$2.tar"
  git --git-dir="$g" ls-tree -r -z "$1" > "$2.treez" || return 90
  tr '\0\n' '\n?' < "$2.treez" > "$2.tree"
  want=$(grep -vc '^160000 ' "$2.tree")
  got=$(find "$2" \( -type f -o -type l \) -print0 | tr -dc '\0' | wc -c | tr -d ' ')
  [ "$want" -eq "$got" ] || return 91
  grep '^100' "$2.tree" | cut -d' ' -f3 | cut -f1 | sort > "$2.want"
  find "$2" -type f -print0 | xargs -0 git --git-dir="$g" hash-object --no-filters -- | sort > "$2.got"
  cmp -s "$2.want" "$2.got" || return 91
  rm -f "$2.treez" "$2.tree" "$2.want" "$2.got"
}
"""


def extract_snippet(source_git: str = SANDBOX_SOURCE_GIT) -> str:
    """Shell function `extract <commit> <target>`: puts the state into the target completely and unchanged.

    `git archive` applies attributes from the checked state: `export-ignore` omits
    files, `export-subst`, `ident`, `text`/`eol` and `working-tree-encoding`
    change their content. Tests and scanners would then see different bytes than
    those that get merged. The function therefore reads the objects through a
    separate empty repository whose `info/attributes` switches these attributes off
    for all paths (highest precedence), and independently checks the result against
    the commit's tree: number of entries and object hash of each file. An attribute
    missing here thus leads to an abort instead of a modified state.

    Return 90: commit unknown or not unpacked, 91: incomplete or modified. No
    verdict depends on the exit code of a pipe. The function runs before any code
    from the checked state is executed in the sandbox.
    """
    return _EXTRACT.replace("@SOURCE@", source_git)


_SECRETS = r"""g="$HOME/.baseline-git"; m="$HOME/commits"
opts="--ignore-gitleaks-allow --no-banner --redact --report-format json"
for f in .gitleaks.toml .gitleaksignore; do
  rm -rf "$HOME/scan/$f" "$g/$f"
  if git --git-dir="$g" cat-file -e "$base:$f" 2>/dev/null; then
    git --git-dir="$g" cat-file blob "$base:$f" > "$g/$f" || exit 92
    cp "$g/$f" "$HOME/scan/$f" || exit 92
  fi
done
cfg=""; [ -f "$g/.gitleaks.toml" ] && cfg="$g/.gitleaks.toml"
( cd "$HOME/scan" && gitleaks dir . $opts --report-path "$HOME/out/gitleaks.json" ) > "$HOME/out/gitleaks.log" 2>&1
echo "RESULT gitleaks $?"
n=$(git --git-dir="$g" rev-list --count "$base..$sha") && echo "HISTORY commits $n"
( cd "$g" && gitleaks git . --log-opts="--text --no-textconv --no-ext-diff --diff-merges=first-parent $base..$sha" $opts --report-path "$HOME/out/gitleaks-history.json" ) > "$HOME/out/gitleaks-history.log" 2>&1
echo "RESULT gitleaks-history $?"
rm -rf "$m"; mkdir -p "$m"
for c in $(git --git-dir="$g" rev-list "$base..$sha"); do
  git --git-dir="$g" cat-file commit "$c" > "$m/$c" || rm -f "$m/$c"
done
echo "HISTORY messages $(find "$m" -type f | wc -l | tr -d ' ')"
( cd "$m" && gitleaks dir . ${cfg:+--config "$cfg"} $opts --report-path "$HOME/out/gitleaks-messages.json" ) > "$HOME/out/gitleaks-messages.log" 2>&1
echo "RESULT gitleaks-messages $?"
"""


def secrets_snippet() -> str:
    """Shell lines: Gitleaks over the state, over the card's commits and over their headers.

    The lines run after `extract "$sha" "$HOME/scan"` and need `$sha` and `$base`.

    State (`gitleaks.json`): the unpacked tree.

    Commits (`gitleaks-history.json`): The scan of the state does not see a secret that an
    earlier commit of the card contained and a later one removed; with the merge it would
    still reach `main`. The helper repository of `extract` also reads the project's objects,
    and after fetching, all commits of the card are there. The scan sandbox does not need a
    separate repository with history for this. The options for `git log`: `--text` also
    shows files that git considers binary or that an attribute excludes from the diff,
    `--diff-merges=first-parent` shows what a merge commit changes relative to its first
    parent, `--no-textconv` and `--no-ext-diff` leave no filter between object and output.

    Headers (`gitleaks-messages.json`): `git log -p` only shows Gitleaks file contents.
    Therefore the raw commit object (author, committer, other header lines, message) of
    each commit is stored as a file under `$HOME/commits/<commit>`.

    Rules and exceptions (`.gitleaks.toml`, `.gitleaksignore`) apply to all three runs as
    they stand in the base: whatever the card changes in them or newly brings along only
    takes effect after the merge. `--ignore-gitleaks-allow` takes away the checked code's
    ability to exempt a line itself with `gitleaks:allow`. If a file of the base cannot be
    read, the script aborts with 92.

    `HISTORY commits <n>` and `HISTORY messages <n>` state how many commits the helper
    repository sees in the range and how many headers were written; the coordinator
    compares both numbers with its own.
    """
    return _SECRETS


def _brief(finding: dict, *keys: str) -> dict:
    """A finding for the log. A finding from the history also names its commit."""
    brief = {k: finding.get(k) for k in keys}
    if finding.get("found_in"):
        brief["found_in"] = finding["found_in"]
    return brief


def cost_number(value: object) -> float | int | None:
    """Cost figure from the agent's output: only a finite number from 0 upwards, otherwise None.

    The value comes from the sandbox and is a statement, not an observation. Text,
    booleans and lists do not go into the log; neither do NaN and Infinity, because
    the line would otherwise no longer be valid JSON.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return value


class Stop(Exception):
    """The command does not apply here or a condition is not met. The card has
    not moved; the checked conditions are in the log."""


class Halt(Stop):
    """The card halts in the middle of the flow. The halt is written to the log with
    cause and step; ``resume`` continues at this step."""

    def __init__(self, message: str, cause: str, step: str | None = None) -> None:
        super().__init__(message)
        self.cause = cause
        self.step = step  # None: the step that was running
        self.waiting_for = machine.CAUSES[cause]


@dataclass
class Result:
    rc: int
    out: str
    err: str


class Sh:
    def run(self, argv, cwd=None, timeout=None) -> Result:
        try:
            p = subprocess.run(
                [str(a) for a in argv], cwd=cwd, timeout=timeout,
                capture_output=True, text=True,
            )
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            if isinstance(out, bytes):  # at the timeout subprocess returns bytes, despite text=True
                out = out.decode(errors="replace")
            return Result(124, out, f"timed out after {timeout} s")
        return Result(p.returncode, p.stdout, p.stderr)


class Cycle:
    def __init__(self, project: str | os.PathLike, job: str, sh: Sh | None = None) -> None:
        self.project = Path(project).resolve()
        self.job = job
        self.sh = sh or Sh()
        self.cfg = json.loads((self.project / ".baseline" / "project.json").read_text())
        self.name = self.cfg.get("project", self.project.name)
        self.tier = self.cfg.get("tier", "")
        self.sensitive = self.cfg.get("sensitive_paths", [])
        self.run_dir = self.project / ".baseline" / "runs" / job
        self.log = EventLog(self.run_dir / "events.jsonl", project=self.name, job=job)
        self._step: str | None = None  # step that is currently running

    # ---------- Helpers

    def card(self, card_id: str) -> dict:
        path = self.project / ".baseline" / "jobs" / self.job / "cards" / f"{card_id}.json"
        return json.loads(path.read_text())

    def _card_checked(self, card_id: str) -> dict:
        """The card, if it is readable and complete. Otherwise the command stops,
        and the gaps are in the log."""
        try:
            card = self.card(card_id)
            problems = checks.card_problems(card, card_id)
        except (OSError, json.JSONDecodeError) as exc:
            card, problems = {}, [f"card not readable: {type(exc).__name__}: {exc}"]
        if not self.condition(card_id, self.card_state(card_id).column or "decomposition", "ready",
                              "card_valid", not problems, problems=problems):
            raise Stop(f"{card_id}: card incomplete or not readable: {'; '.join(problems)}")
        return card

    def card_ids(self) -> list[str]:
        cards = self.project / ".baseline" / "jobs" / self.job / "cards"
        return sorted(p.stem for p in cards.glob("*.json"))

    def _state_path(self, card_id: str) -> Path:
        return self.run_dir / card_id / "state.json"

    def state(self, card_id: str) -> dict:
        path = self._state_path(card_id)
        return json.loads(path.read_text()) if path.exists() else {}

    def save_state(self, card_id: str, state: dict) -> None:
        path = self._state_path(card_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n")

    def git(self, *args: str, check: bool = True) -> str:
        r = self.sh.run(["git", *args], cwd=self.project)
        if check and r.rc != 0:
            raise RuntimeError(f"git {' '.join(args)}: {r.err.strip()}")
        return r.out.strip()

    def _names(self, *args: str) -> list[str]:
        """Path list of a git command. With `-z` git returns the names unchanged;
        without it, git puts names with umlauts or special characters in quotes,
        and they no longer match any pattern."""
        r = self.sh.run(["git", *args, "-z"], cwd=self.project)
        if r.rc != 0:
            raise RuntimeError(f"git {' '.join(args)}: {r.err.strip()}")
        return [name for name in r.out.split("\0") if name]

    def sbx(self, *args: str, timeout: int | None = 600) -> Result:
        return self.sh.run(["sbx", *args], timeout=timeout)

    def observe_network(self, card_id: str, column: str, sandbox: str) -> None:
        """Records which network destinations the sandbox contacted (``sbx policy log``).

        An observation, not a condition: if the report is missing, that is recorded
        in the log (``ok: false``) and the cycle continues. The counters are
        totals since the sandbox was created; per sandbox the last entry counts.
        """
        r = self.sbx("policy", "log", sandbox, "--json", "--limit", "0", timeout=60)
        try:
            if r.rc != 0:
                raise ValueError((r.err or r.out).strip()[-300:] or "sbx policy log failed")
            net = checks.parse_policy_log(r.out, sandbox)
        except ValueError as exc:
            evidence = {"ok": False, "exit_code": r.rc, "detail": str(exc)}
        else:
            evidence = {
                "ok": True, "cumulative": True,
                "allowed_hosts": len(net["allowed"]), "blocked_hosts": len(net["blocked"]),
                "allowed_requests": sum(e["count"] for e in net["allowed"]),
                "blocked_requests": sum(e["count"] for e in net["blocked"]),
                "allowed": net["allowed"], "blocked": net["blocked"],
            }
        self.log.write("network_observed", card=card_id, column=column, actor="script",
                       sandbox=sandbox, evidence=evidence)

    def sandbox_name(self, card_id: str) -> str:
        prefix = self.cfg.get("sandbox_prefix", self.name)
        return f"{prefix}-{self.job}-{card_id}".lower()

    def condition(self, card_id: str, column: str, phase: str, name: str, ok: bool, **detail) -> bool:
        self.log.write(
            "condition_checked", card=card_id, column=column, actor="script",
            evidence={"phase": phase, "condition": name, "ok": bool(ok), **detail},
        )
        return bool(ok)

    def events(self, card_id: str, event: str | None = None) -> list[dict]:
        return [
            e for e in self.log.read()
            if e.get("card") == card_id and (event is None or e["event"] == event)
        ]

    # ---------- State, transitions, halt

    def card_state(self, card_id: str) -> machine.CardState:
        """Column and halt of the card, from the log alone."""
        return machine.card_state(self.events(card_id))

    def column(self, card_id: str) -> str | None:
        return self.card_state(card_id).column

    def _move(self, card_id: str, to: str, event: str = "card_moved", **fields) -> None:
        """Puts the card into a column. Only transitions from the table exist."""
        now = self.column(card_id)
        if not machine.allowed(now, to):
            raise Halt(f"{card_id}: The transition {now or '-'} → {to} is not in the transition table.",
                       "illegal_transition")
        self.log.write(event, card=card_id, column=to, **fields)

    def _allowed(self, card_id: str, command: str) -> None:
        """The command only applies in the states the state machine provides for it."""
        state = self.card_state(card_id)
        problem = machine.command_problem(state, command)
        halted = {"halted": state.halt["cause"]} if state.halted else {}
        if not self.condition(card_id, state.column or "decomposition", "ready", "command_allowed",
                              problem is None, command=command, **halted,
                              detail=problem or "allowed in this state"):
            raise Stop(f"{card_id}: {command} does not apply here: {problem}")

    def _fitting_step(self, card_id: str) -> str | None:
        """The step that runs in the card's column: in `gate` the gate, in
        `implementation` the pending agent run or otherwise the verification. In the
        other columns no step runs that could be resumed."""
        column = self.column(card_id)
        if column == "gate":
            return "gate"
        if column == "implementation":
            return "agent" if self.state(card_id).get("pending") else "verify"
        return None

    def _halt(self, card_id: str, cause: str, step: str | None, detail: str) -> bool:
        """Writes the halt. The step must run in the column the card is in;
        otherwise the step that runs there applies. If the card is in a column
        without a step (for example already in approval), there is nothing to resume
        and no halt."""
        column = self.column(card_id)
        if machine.STEP_COLUMN.get(step) != column:
            step = self._fitting_step(card_id)
        if step is None:
            return False
        self.log.write(
            "card_halted", card=card_id, column=column, actor="script",
            commit=self.state(card_id).get("head"), reason=detail[:300],
            evidence={"cause": cause, "step": step, "waiting_for": machine.CAUSES[cause]},
        )
        return True

    @contextmanager
    def _locked(self, card_id: str):
        """Only one process works on a card at a time. The operating system holds the
        lock (`flock`); if the process dies, it is released. The file remains and names
        the last owner."""
        path = self.run_dir / card_id / "lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                holder = os.pread(fd, 32, 0).decode(errors="replace").strip() or "?"
                raise Stop(f"{card_id}: currently being worked on by process {holder} "
                           f"(lock {path.relative_to(self.project)}).") from None
            os.ftruncate(fd, 0)
            os.pwrite(fd, str(os.getpid()).encode(), 0)
            yield
        finally:
            os.close(fd)  # releases the lock

    def _guarded(self, card_id: str, work) -> None:
        """Runs a section of the flow. If it aborts in the middle of the work,
        a halt is in the log afterwards, also on an unexpected error."""
        with self._locked(card_id):
            try:
                work()
            except Halt as halt:
                self._halt(card_id, halt.cause, halt.step or self._step, str(halt))
                raise
            except Stop:
                raise  # condition not met, nothing has moved
            except BaseException as exc:
                interrupted = not isinstance(exc, Exception)
                # Without a running step there is nothing to resume: the card has not moved.
                halted = bool(self._step) and self._halt(
                    card_id, "interrupted" if interrupted else "error", self._step,
                    f"{type(exc).__name__}: {exc}")
                if interrupted:
                    raise
                raise Stop(f"{card_id}: unexpected error ({type(exc).__name__}: {exc})."
                           + (" The card has halted." if halted else "")) from exc

    def _wip_free(self, card_id: str, column: str) -> bool:
        """Halted cards do not count: they use no usage window."""
        busy = []
        for other in self.card_ids():
            state = self.card_state(other)
            if other != card_id and state.column == "implementation" and not state.halted:
                busy.append(other)
        return self.condition(card_id, column, "ready", "wip_free", len(busy) < WIP_LIMIT,
                              detail=f"{len(busy)} of {WIP_LIMIT} in implementation")

    # ---------- Decomposition and decisions of the human

    def init(self) -> None:
        invalid = self._init_cards()
        if invalid:
            raise Stop(f"Cards incomplete or not readable, not added: {', '.join(invalid)}")

    def _init_cards(self) -> list[str]:
        """Adds the job's cards to the log. Returns the cards that are
        incomplete; their gaps are in the log."""
        invalid = []
        for card_id in self.card_ids():
            if self.events(card_id, "card_created"):
                continue
            try:
                card = self._card_checked(card_id)
            except Stop:
                invalid.append(card_id)
                continue
            self._move(
                card_id, "decomposition", "card_created", actor="coordinator",
                model=card["model"], effort=card["effort"],
                evidence={
                    "title": card["title"], "route": card["route"], "branch": card["branch"],
                    "allowed_paths": card["allowed_paths"], "acceptance": card["acceptance"],
                    "tier": self.tier,
                },
            )
        return invalid

    def decide(self, card_id: str, column: str | None, verdict: str, reason: str, actor: str = "human") -> None:
        """Records a decision of the human: when releasing from decomposition, in
        approval or on a halted card. Without `column` the column the card is in
        applies."""
        with self._locked(card_id):
            self._decide(card_id, column, verdict, reason, actor)

    def _decide(self, card_id: str, column: str | None, verdict: str, reason: str, actor: str) -> None:
        st = self.state(card_id)
        state = self.card_state(card_id)
        column = column or state.column or "decomposition"
        problem = machine.decision_problem(state, column, verdict)
        if not self.condition(card_id, column, "ready", "card_waits_for_decision", problem is None,
                              verdict=verdict, detail=problem or "decision expected here"):
            raise Stop(f"{card_id}: no decision recorded: {problem}")
        release = column == "decomposition" and verdict == "approved"
        evidence = {"verdict": verdict}
        if state.halted and not release:
            evidence["halt"] = state.halt["cause"]
        self.log.write(
            "decision", card=card_id, column=column, actor=actor,
            commit=st.get("head") if column == "approval" else None,
            reason=reason, evidence=evidence,
        )
        if verdict == "rejected":
            # Rejected: the card is parked, the branch stays unmerged.
            self._move(card_id, "parked", actor="script", commit=st.get("head"),
                       reason=f"rejected in {column}")

    def _decision(self, card_id: str, column: str) -> dict | None:
        found = [e for e in self.events(card_id, "decision") if e.get("column") == column]
        return found[-1] if found else None

    def _gate_green(self, card_id: str, head: str | None) -> bool:
        """The card's last gate run applied to exactly this commit and had no finding."""
        last = [e for e in self.events(card_id, "condition_checked")
                if e.get("column") == "gate" and e["evidence"].get("condition") == "nothing_above_threshold"]
        return bool(head) and bool(last) and last[-1]["evidence"].get("commit") == head \
            and last[-1]["evidence"].get("ok") is True

    def _approval_state(self, card_id: str, head: str | None) -> dict:
        """What the log says about the approval of this commit.

        The decision only counts if the card is in approval with this commit
        and the decision was made afterwards.
        """
        events = self.events(card_id)
        moves = [i for i, e in enumerate(events) if e["event"] in machine.MOVES]
        last = events[moves[-1]] if moves else {}
        in_approval = bool(head) and last.get("column") == "approval" and last.get("commit") == head
        decisions = [i for i, e in enumerate(events) if e["event"] == "decision" and e.get("column") == "approval"]
        decision = events[decisions[-1]] if decisions else {}
        approved = in_approval and bool(decisions) and decisions[-1] > moves[-1] \
            and decision["evidence"].get("verdict") == "approved" \
            and decision.get("commit") == head and decision.get("actor") == "human"
        return {"in_approval": in_approval, "approved": approved, "gate_green": self._gate_green(card_id, head)}

    # ---------- Implementation

    def run(self, card_id: str, inject_fault: bool = False) -> None:
        """Starts a card from decomposition and takes it through to approval."""
        self._step = None  # until the command applies, no step runs and there is no halt
        self._guarded(card_id, lambda: self._start(card_id, inject_fault))

    def resume(self, card_id: str) -> None:
        """Resumes a halted card at the step the halt names."""
        self._step = None
        self._guarded(card_id, lambda: self._resume(card_id))

    def _start(self, card_id: str, inject_fault: bool) -> None:
        if not self.events(card_id, "card_created"):
            self._init_cards()
        card = self._card_checked(card_id)
        self._allowed(card_id, "run")
        self._step = "start"
        self._ready_implementation(card)
        st = {
            "sandbox": self.sandbox_name(card_id),
            "base": self.git("rev-parse", "HEAD"),
            "branch": card["branch"],
            "returns": {"gate": 0, "checks": 0},
            "round": 0,
            "step": "agent",
            # The pending agent run. It stays until the run has succeeded.
            "pending": {"prompt": self._task_prompt(card), "model": card["model"],
                        "effort": card["effort"], "resume": False},
            # Dry run: which fault is planted and whether it is currently pending.
            "fault_mode": card.get("dry_run_fault") if inject_fault else None,
            "inject_fault": bool(inject_fault and card.get("dry_run_fault") in DRY_RUN_FAULTS),
        }
        r = self.sbx("create", "--clone", "--pull", "never", "-t", WORK_TEMPLATE,
                     "--name", st["sandbox"], "claude", str(self.project))
        if not self.condition(card_id, "implementation", "ready", "work_sandbox_created", r.rc == 0,
                              sandbox=st["sandbox"], detail=(r.err or r.out).strip()[-300:]):
            raise Stop(f"{card_id}: work sandbox {st['sandbox']} could not be created.")
        self.save_state(card_id, st)
        self._move(
            card_id, "implementation", actor="script",
            model=card["model"], effort=card["effort"], sandbox=st["sandbox"], commit=st["base"],
            evidence={"route": card["route"], "template": WORK_TEMPLATE},
        )
        self._advance(card, st, "agent")

    def _resume(self, card_id: str) -> None:
        card = self._card_checked(card_id)
        st = self.state(card_id)
        state = self.card_state(card_id)
        if not state.halted and state.column in ("implementation", "gate"):
            # The card is in the middle of the flow, but no process holds it (the lock is
            # free) and no halt is in the log: the run was aborted. The step follows from
            # the column and from whether an agent run is pending.
            events = self.events(card_id)
            moved = max(i for i, e in enumerate(events) if e["event"] in machine.MOVES)
            at_limit = (events[moved].get("evidence") or {}).get("waiting_for") == "human"
            halted_since = any(e["event"] == "card_halted" for e in events[moved + 1:])
            if at_limit and not halted_since:
                # Aborted between the return at the loop limit and its halt: the card
                # waits for the human. If the halt is already in the log, the human has
                # decided and the extra round ran; then it is an abort.
                cause, step = "loop_limit", "agent"
            else:
                cause, step = "interrupted", self._fitting_step(card_id)
            self._halt(card_id, cause, step, "no process holds the card and no halt is logged")
            state = self.card_state(card_id)
        self._allowed(card_id, "resume")
        halt = state.halt
        ready = []
        if halt["waiting_for"] == "human":
            ready.append(self.condition(card_id, state.column, "ready", "human_decision_after_halt",
                                        machine.approved_after_halt(self.events(card_id)), cause=halt["cause"]))
        if halt["step"] in ("start", "agent"):  # these steps need the usage window
            ready.append(self._wip_free(card_id, state.column))
        if not all(ready):
            raise Stop(f"{card_id}: cannot resume; the card stays halted ({halt['cause']}).")
        self.log.write("card_resumed", card=card_id, column=state.column, actor="coordinator",
                       commit=st.get("head"), evidence={"cause": halt["cause"], "step": halt["step"]})
        self._step = halt["step"]
        if halt["step"] == "start":
            self._start(card_id, inject_fault=False)
            return
        # The human's consent at the loop limit applies to exactly one more round:
        # the next return is again above the limit and halts the card.
        self._advance(card, st, halt["step"])

    def _advance(self, card: dict, st: dict, step: str) -> None:
        """The sequence of steps from `step`: agent → verify → gate → approval. A finding
        leads back to agent. The running step is stored in the working state."""
        cid = card["id"]
        while True:
            self._step = st["step"] = step
            self.save_state(cid, st)
            if step == "agent":
                if st.get("pending"):  # without a pending run the agent is done
                    self._agent_run(card, st, **st["pending"])
                    st["pending"] = None
                    if st.get("fault_mode") == "secret-every-round":
                        st["inject_fault"] = True  # the recurring fault comes back after every agent run
                step = "verify"
            elif step == "verify":
                if st.get("inject_fault"):
                    self._inject_secret(card, st)
                    st["inject_fault"] = False  # once per agent run, even if the verification is resumed
                    self.save_state(cid, st)
                head, origin = self._fetch(card, st)
                if not self.condition(cid, "implementation", "done", "branch_fetched", bool(head),
                                      branch=card["branch"], detail=origin):
                    raise Halt(f"{cid}: branch {card['branch']} could not be fetched from the sandbox ({origin}).",
                               "fetch_failed")
                st["head"] = head
                self.save_state(cid, st)
                problems = self._done_implementation(card, st)
                if problems:
                    step = self._return(card, st, "checks", problems)
                else:
                    self._move(cid, "gate", actor="script", commit=head,
                               evidence={"template": SCAN_TEMPLATE, "run": st.get("gate_runs", 0) + 1})
                    step = "gate"
            elif step == "gate":
                findings = self._gate(card, st)
                if findings:
                    step = self._return(card, st, "gate", findings)
                else:
                    self._to_approval(card, st)
                    return
            else:
                raise Halt(f"{cid}: unknown step {step!r}.", "error", step="verify")

    def _return(self, card: dict, st: dict, source: str, findings: list[dict]) -> str:
        """Return to implementation. Stores the rework job as the pending agent run
        and returns the next step; at the loop limit the card halts."""
        cid, head = card["id"], st["head"]
        st["returns"][source] += 1
        total = sum(st["returns"].values())
        waits = total > MAX_RETURNS
        withdrawn = st.get("test_commit") if any(
            f.get("found_in") and f["found_in"] == st.get("test_commit") for f in findings) else None
        if withdrawn:
            # The secret is in the accepted test commit; it cannot be kept like this. The
            # acceptance is dropped: the rework rebuilds the branch, the tests are accepted anew.
            st["test_commit"] = None
        # First return: same implementer, resume the session. After that: fresh context, stronger model.
        first = total == 1
        st["pending"] = {
            "prompt": self._rework_prompt(card, st, source, findings),
            "model": card["model"] if first else ESCALATION["model"],
            "effort": card["effort"] if first else ESCALATION["effort"],
            "resume": first,
        }
        st["step"] = "agent"  # the next step, even if the card halts at the limit right away
        self.save_state(cid, st)
        self._move(
            cid, "implementation", "card_returned", actor="script",
            source=source, commit=head, sandbox=st["sandbox"],
            reason="waits for human: loop limit reached" if waits
                   else f"{len(findings)} finding(s) above the threshold of tier {self.tier}",
            evidence={"returns": dict(st["returns"]), "total": total, "waiting_for": "human" if waits else None,
                      "findings": [_brief(f, "tool", "rule", "file", "line", "severity") for f in findings],
                      **({"test_commit_withdrawn": withdrawn} if withdrawn else {})},
        )
        if waits:
            raise Halt(f"{cid}: loop limit reached, the card waits for the human.",
                       "loop_limit", step="agent")
        return "agent"

    def _ready_implementation(self, card: dict) -> None:
        cid = card["id"]
        agents = self.project / "AGENTS.md"
        dirty = self.git("status", "--porcelain")
        released = self._decision(cid, "decomposition")
        route = checks.route_problem(card.get("route", ""), self.tier, card["allowed_paths"], self.sensitive,
                                     self._names("ls-files"))
        results = [
            self.condition(cid, "implementation", "ready", "route_allowed", route is None,
                           route=card.get("route", ""), detail=route or "route allowed for this tier and these paths"),
            self.condition(cid, "implementation", "ready", "repository_committed", dirty == "",
                           detail=dirty[:200] or "working tree clean"),
            self.condition(cid, "implementation", "ready", "tier_set", self.tier in checks.TIER_THRESHOLD,
                           detail=self.tier),
            self.condition(cid, "implementation", "ready", "security_model_in_agents_md",
                           agents.exists() and "## Security model" in agents.read_text()),
            self.condition(cid, "implementation", "ready", "card_released",
                           bool(released) and released["evidence"].get("verdict") == "approved",
                           detail=(released or {}).get("ts", "no decision in log")),
            self._wip_free(cid, "implementation"),
        ]
        if not all(results):
            raise Stop(f"{cid}: ready conditions of implementation not met; no sandbox started.")

    def _task_prompt(self, card: dict) -> str:
        acceptance = "\n".join(f"- {a}" for a in card["acceptance"])
        return f"""You are the implementer for a work package in the project {self.name}. Read AGENTS.md first.

Work package {card['id']}: {card['title']}

Task: {card['task']}

Acceptance criteria:
{acceptance}

Allowed paths: {', '.join(card['allowed_paths'])}. Leave everything else untouched.

Procedure:
1. Create the branch `{card['branch']}` from `main` and work there.
2. `export UV_PROJECT_ENVIRONMENT=~/venv`, then `uv sync --locked`.
3. First commit: only the tests for the acceptance criteria, complete, under {', '.join(card.get('test_paths', []))}. They must fail; check this with `uv run --locked pytest -q`.
4. Then the implementation, in one or more commits, without any change under the test paths. At the end the whole suite must pass.
5. Do not push. No new packages. Leave the working directory clean.

At the end, reply with a short report: what is implemented, which commands you ran with which result, and what you did not check."""

    def _rework_prompt(self, card: dict, st: dict, source: str, findings: list[dict]) -> str:
        lines = []
        for i, f in enumerate(findings, 1):
            where = f.get("file") or "-"
            if f.get("line"):
                where += f", line {f['line']}"
            if f.get("found_in"):
                where += f", commit {f['found_in'][:10]}"
            lines.append(
                f"{i}. {where} ({f.get('tool', source)}, rule {f.get('rule', '-')}, "
                f"severity {f.get('severity', '-')}). Risk: {f.get('risk', '-')}. Required: {f.get('demand', '-')}"
            )
        # A secret in a commit of the card: another commit does not fix that.
        in_history = any(f.get("found_in") for f in findings)
        if st.get("test_commit") and in_history:
            rules = (f"- The package's tests are accepted: the test commit {st['test_commit'][:10]} stays "
                     f"unchanged as the first commit of the branch, no change under "
                     f"{', '.join(card.get('test_paths', []))}.\n"
                     "- A secret is in the branch's history. Another commit that removes it "
                     "is not enough. Replace the commits after the test commit (for example "
                     f"`git reset --soft {st['test_commit'][:10]}` and commit again), so that no commit "
                     "of the branch contains the secret any more, not in its message either, nor in the "
                     "author and committer details.")
        elif st.get("test_commit"):
            rules = (f"- The package's tests are accepted and stay unchanged: no change under "
                     f"{', '.join(card.get('test_paths', []))}, the test commit {st['test_commit'][:10]} stays.\n"
                     "- Fix the findings in a new commit on the same branch. No amend, no rebase.")
        else:
            rules = (f"- The package's tests are not yet accepted. Rebuild the branch `{card['branch']}` from "
                     "`main`: first commit only the tests, complete, which fail without the implementation; "
                     "then the implementation without any change to the tests. For this you may replace the "
                     "existing commits (reset, amend, rebase).\n"
                     f"- Tests are located under {', '.join(card.get('test_paths', []))}.")
            if in_history:
                rules += ("\n- No commit of the rebuilt branch may contain the reported secret, "
                          "not the test commit either, and no commit message either.")
        return f"""Rework for work package {card['id']} in the project {self.name}, branch `{card['branch']}`.
The external verification ({source}) rejected the state {st['head'][:10]}. Findings:

{chr(10).join(lines)}

Rules:
{rules}
- The whole suite must keep passing (`export UV_PROJECT_ENVIRONMENT=~/venv`, `uv run --locked pytest -q`).
- Only allowed paths: {', '.join(card['allowed_paths'])}. Do not push. Leave the working directory clean.

Reply with a short report: what was changed, what you checked and what you did not."""

    def _agent_run(self, card: dict, st: dict, prompt: str, model: str, effort: str, resume: bool) -> None:
        cid = card["id"]
        st["round"] += 1
        self.save_state(cid, st)  # an aborted run also counts as a round
        argv = ["exec", "-w", str(self.project), st["sandbox"], "claude",
                "--dangerously-skip-permissions", "--model", model, "--effort", effort,
                "--output-format", "json"]
        if resume and st.get("session_id"):
            argv += ["--resume", st["session_id"]]
        argv += ["-p", prompt]
        self.log.write(
            "run_started", card=cid, column="implementation", actor="implementer",
            model=model, effort=effort, sandbox=st["sandbox"],
            evidence={"round": st["round"], "resume": bool(resume and st.get("session_id")),
                      "prompt_chars": len(prompt)},
        )
        r = self.sbx(*argv, timeout=RUN_TIMEOUT)
        (self.run_dir / cid).mkdir(parents=True, exist_ok=True)
        (self.run_dir / cid / f"run-{st['round']}.stdout.json").write_text(r.out)
        try:
            data = json.loads(r.out.strip().splitlines()[-1]) if r.out.strip() else {}
        except json.JSONDecodeError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        usage = data.get("usage") or {}
        tokens = {
            "input": usage.get("input_tokens"),
            "output": usage.get("output_tokens"),
            "cache_read": usage.get("cache_read_input_tokens"),
            "cache_creation": usage.get("cache_creation_input_tokens"),
        }
        claim = str(data.get("result") or "")
        if data.get("session_id"):
            st["session_id"] = data["session_id"]
        self.save_state(cid, st)
        failed = r.rc != 0 or bool(data.get("is_error"))
        self.log.write(
            "run_ended", card=cid, column="implementation", actor="implementer",
            model=model, effort=effort, sandbox=st["sandbox"],
            tokens={k: v for k, v in tokens.items() if v is not None} or None,
            evidence={
                "round": st["round"], "exit_code": r.rc, "is_error": bool(data.get("is_error")),
                "subtype": data.get("subtype"), "num_turns": data.get("num_turns"),
                "duration_ms": data.get("duration_ms"), "session_id": data.get("session_id"),
                # The agent's statement at API prices, not the bill; only as a number.
                "cost_usd": cost_number(data.get("total_cost_usd")),
                # The agent's report: a claim, not an observed fact.
                "claim": claim[:2000],
            },
        )
        self.observe_network(cid, "implementation", st["sandbox"])
        if failed:
            text = (claim + " " + r.err + " " + r.out[-500:]).lower()
            cause = "agent_timeout" if r.rc == 124 else "agent_failed"
            if r.rc != 124 and "limit" in text:
                # Heuristic: exit code and field for a reached subscription limit are not documented.
                # The own timeout (124) does not count, even if its text contains "limit".
                cause = "limit_reached"
                self.log.write(
                    "limit_reached", card=cid, column="implementation", actor="script",
                    sandbox=st["sandbox"],
                    evidence={"exit_code": r.rc, "heuristic": True, "excerpt": (claim or r.err)[:300]},
                )
            # The pending run stays in the working state; `resume` runs it again.
            raise Halt(f"{cid}: agent run failed (exit code {r.rc}). See run-{st['round']}.stdout.json",
                       cause, step="agent")

    def _inject_secret(self, card: dict, st: dict) -> None:
        """Dry run: plants a made-up secret so that the gate has something to reject."""
        alphabet = string.ascii_letters + string.digits
        fake = "ghp_" + "".join(secrets.choice(alphabet) for _ in range(36))
        # The branch is passed to the shell as an argument ($1), not as text of the script.
        script = """set -eu
git checkout -q "$1"
cat > src/notiz_api/upstream.py <<EOF
\"\"\"Connection to the upstream service.\"\"\"

UPSTREAM_URL = "https://upstream.example.invalid/api"
UPSTREAM_TOKEN = "$FAULT_TOKEN"
EOF
git add src/notiz_api/upstream.py
git commit -q -m "Upstream connection with fixed token (planted fault of the dry run)"
git rev-parse HEAD
"""
        r = self.sbx("exec", "-w", str(self.project), "-e", f"FAULT_TOKEN={fake}",
                     st["sandbox"], "sh", "-c", script, "sh", card["branch"])
        if r.rc != 0:
            raise Halt(f"{card['id']}: fault could not be planted: {r.err.strip()[-300:]}",
                       "fault_injection_failed", step="verify")
        self.log.write(
            "fault_injected", card=card["id"], column="implementation", actor="script",
            sandbox=st["sandbox"], commit=r.out.strip().splitlines()[-1],
            reason="dry run: planted by the coordinator script, not written by the agent",
            evidence={"kind": "secret", "file": "src/notiz_api/upstream.py",
                      "note": "randomly generated string in the format of a GitHub token; never valid, not stored"},
        )

    # ---------- Fetching and external verification

    def _fetch(self, card: dict, st: dict) -> tuple[str | None, str]:
        """Fetches the branch from the sandbox. Returns the commit and where it comes from.

        If fetching fails, there is no commit: a ref from an earlier fetch would be
        an old state and must not count as the current one.
        """
        remote = f"sandbox-{st['sandbox']}"
        self.sbx("exec", st["sandbox"], "true")  # starts a stopped sandbox, otherwise the remote is missing
        # --no-tags: tags from the sandbox do not enter the project. A tag named `main`
        # or with the short form of a commit would take precedence over branch and commit in review.
        # --force: if the rework replaces commits (secret in the history, tests not yet
        # accepted), the sandbox's ref must be overwritten, even if the remote does not
        # allow this by itself. Only the refs of this sandbox are affected.
        r = self.sh.run(["git", "fetch", "--no-tags", "--force", remote], cwd=self.project)
        if r.rc != 0:
            return None, f"git fetch {remote} failed (exit {r.rc}): {(r.err or r.out).strip()[-200:]}"
        for ref in (f"refs/remotes/{remote}/{card['branch']}",
                    f"refs/sandboxes/{st['sandbox']}/{card['branch']}"):
            sha = self.git("rev-parse", "--verify", "-q", ref, check=False)
            if sha:
                return sha, ref
        return None, f"branch {card['branch']} not found on {remote}"

    def _done_implementation(self, card: dict, st: dict) -> list[dict]:
        """Done of implementation.

        The package's tests are complete in the first commit: after it, no commit
        changes anything under the test paths any more. So the tests that must be green
        at the state are the same ones that were red at the test commit without the
        implementation.

        The tests are accepted as soon as this holds for a submission (first commit only
        tests, red without the implementation, unchanged afterwards). From then on the
        test commit is fixed (`test_commit`): every later submission must carry it. Before
        that, the rework may rebuild the branch."""
        cid, base, head = card["id"], st["base"], st["head"]
        commits = self.git("rev-list", "--reverse", f"{base}..{head}").split()
        files = [self._names("diff-tree", "--no-commit-id", "--name-only", "-r", c) for c in commits]
        # --no-renames: a rename counts as a deletion at the old and a creation at the new path.
        # Otherwise git only shows the target path, and the old path escapes the path check.
        changed = self._names("diff", "--no-renames", "--name-only", base, head)
        test_paths = card.get("test_paths", [])
        problems: list[dict] = []

        def problem(rule: str, risk: str, demand: str, file: str = "") -> None:
            problems.append({"tool": "baseline", "rule": rule, "file": file, "line": None,
                             "severity": "high", "risk": risk, "demand": demand})

        test_first = checks.first_commit_is_test_only(files, test_paths)
        self.condition(cid, "implementation", "done", "test_commit_then_implementation", test_first,
                       commits=[c[:10] for c in commits])
        if not test_first:
            problem("test_commit_then_implementation",
                    "The package's first commit does not contain only tests, or there is only one commit",
                    "First a commit with only tests, then the implementation")
        offenders = checks.outside_allowed(changed, card["allowed_paths"], self.sensitive)
        self.condition(cid, "implementation", "done", "only_allowed_paths", not offenders,
                       changed=changed, offenders=offenders)
        for path in offenders:
            problem("only_allowed_paths", "Change outside the allowed paths",
                    "Revert the change to this path", file=path)

        frozen = st.get("test_commit")
        unchanged = True
        if commits and (test_first or frozen):
            same_commit = not frozen or commits[0] == frozen
            touched = [f for f in self._names("diff", "--no-renames", "--name-only", commits[0], head)
                       if checks.path_matches(f, test_paths)]
            unchanged = same_commit and not touched
            self.condition(cid, "implementation", "done", "tests_unchanged_since_test_commit", unchanged,
                           test_commit=commits[0][:10], accepted=(frozen or "")[:10] or "not yet",
                           same_commit=same_commit, touched=touched)
            if not same_commit:
                problem("tests_unchanged_since_test_commit",
                        "The accepted test commit was replaced",
                        f"Rebuild the branch on the test commit {frozen[:10]} without changing it")
            for path in touched:
                problem("tests_unchanged_since_test_commit",
                        "Tests were changed after the test commit; only the test commit was checked red",
                        "All tests belong in the first commit; after that no change under the test paths",
                        file=path)

        if test_first:
            results = self._run_tests(card, st, [commits[0], head])
            red = results.get(commits[0], {})
            green = results.get(head, {})
            # Without a result or without a built environment the tests did not run. That is
            # not a finding for the implementer: the card halts instead of using up a round.
            ran = checks.tests_ran(red) and checks.tests_ran(green)
            if not self.condition(cid, "implementation", "done", "tests_ran", ran, sandboxes=results["sandboxes"],
                                  test_commit=red or "no result", head=green or "no result"):
                self.save_state(cid, st)
                raise Halt(f"{cid}: the tests did not run in the check sandbox "
                           f"(test commit: {red or 'no result'}, state: {green or 'no result'}).",
                           "checks_incomplete", step="verify")
            # pytest: 1 = tests failed, 2 = abort during collection (for example a missing module)
            red_ok = red.get("sync") == 0 and red.get("pytest") in (1, 2)
            green_ok = green.get("sync") == 0 and green.get("pytest") == 0
            self.condition(cid, "implementation", "done", "test_commit_red", red_ok,
                           commit=commits[0][:10], sandbox=results["sandboxes"][0], **red)
            self.condition(cid, "implementation", "done", "suite_green", green_ok,
                           commit=head[:10], sandbox=results["sandboxes"][-1], **green)
            if not red_ok:
                problem("test_commit_red", "The tests of the test commit do not fail without the implementation",
                        "Write the tests so that they fail without the implementation")
            if not green_ok:
                problem("suite_green", f"The suite does not pass at the state {head[:10]}: {green.get('tail', '')}",
                        "Fix the implementation until the whole suite passes")
            if not frozen and red_ok and unchanged:
                st["test_commit"] = commits[0]  # tests accepted
        self.save_state(cid, st)
        return problems

    def _fresh_sandbox(self, card_id: str, st: dict, kind: str) -> str:
        st[f"{kind}_runs"] = st.get(f"{kind}_runs", 0) + 1
        name = f"{st['sandbox']}-{kind}-{st[f'{kind}_runs']}"
        # Counter and name are in the working state before the sandbox is created: if the
        # run aborts afterwards, `resume` takes a new name, and `cleanup` knows the old one.
        st.setdefault("helper_sandboxes", []).append(name)
        self.save_state(card_id, st)
        r = self.sbx("create", "--clone", "--pull", "never", "-t", SCAN_TEMPLATE,
                     "--name", name, "shell", str(self.project))
        if r.rc != 0:
            raise Halt(f"Sandbox {name} could not be created: {(r.err or r.out).strip()[-300:]}",
                       "sandbox_failed")
        return name

    def _run_tests(self, card: dict, st: dict, shas: list[str]) -> dict:
        """Tests per commit in a separate fresh sandbox without a model.

        One sandbox per commit: before the state is unpacked, no code from the checked
        state runs there, and the code of one commit cannot influence the result of the
        other. Per commit the first result line counts.
        """
        setup = self.cfg.get("setup_command", "uv sync --locked -q")
        test = self.cfg.get("test_command", "uv run --locked pytest -q")
        script = "set -u\n" + extract_snippet() + f"""sha="$1"; d="$HOME/check/$sha"
tail1() {{ tail -n 1 "$1" | tr -d '\\r' | cut -c1-200; }}
extract "$sha" "$d"; x=$?
if [ "$x" -ne 0 ]; then printf 'RESULT %s sync=%s pytest=-1\\n' "$sha" "$x"; exit 0; fi
cd "$d"; export UV_PROJECT_ENVIRONMENT="$HOME/venv-$sha"
{setup} > "$d.setup.log" 2>&1; s=$?
if [ "$s" -ne 0 ]; then
  printf 'RESULT %s sync=%s pytest=-1\\n' "$sha" "$s"; printf 'TAIL %s %s\\n' "$sha" "$(tail1 "$d.setup.log")"; exit 0
fi
{test} > "$d.test.log" 2>&1; p=$?
printf 'RESULT %s sync=0 pytest=%s\\n' "$sha" "$p"
printf 'TAIL %s %s\\n' "$sha" "$(tail1 "$d.test.log")"
"""
        results: dict = {"sandboxes": []}
        for sha in shas:
            name = self._fresh_sandbox(card["id"], st, "check")
            results["sandboxes"].append(name)
            r = self.sbx("exec", name, "sh", "-c", script, "sh", sha, timeout=900)
            self.observe_network(card["id"], "implementation", name)
            for line in r.out.split("\n"):
                parts = line.split(" ", 2)
                if len(parts) != 3 or parts[1] != sha:
                    continue
                if parts[0] == "RESULT" and sha not in results:
                    try:
                        kv = dict(item.split("=", 1) for item in parts[2].split())
                        results[sha] = {"sync": int(kv["sync"]), "pytest": int(kv["pytest"])}
                    except (KeyError, ValueError):
                        continue  # not a valid result line
                elif parts[0] == "TAIL" and sha in results and "tail" not in results[sha]:
                    results[sha]["tail"] = parts[2][:200]
        return results

    # ---------- Gate

    def _gate(self, card: dict, st: dict) -> list[dict]:
        cid, head = card["id"], st["head"]
        name = self._fresh_sandbox(cid, st, "gate")
        out_dir = self.run_dir / cid / f"gate-{st['gate_runs']}"
        out_dir.mkdir(parents=True, exist_ok=True)
        # The verify step puts the card into the gate column; a resumed gate does not move it again.
        self.log.write("run_started", card=cid, column="gate", actor="scanner", sandbox=name, commit=head,
                       evidence={"template": SCAN_TEMPLATE, "run": st["gate_runs"]})
        script = "set -u\n" + extract_snippet() + """sha="$1"; base="$2"; mkdir -p "$HOME/out"
extract "$sha" "$HOME/scan"; x=$?
[ "$x" -eq 0 ] || exit "$x"
""" + secrets_snippet() + """cd "$HOME/scan"
osv-scanner scan source -r . --offline-vulnerabilities --download-offline-databases --format json --output-file "$HOME/out/osv.json" > "$HOME/out/osv.log" 2>&1
echo "RESULT osv-scanner $?"
syft scan dir:. -q -o cyclonedx-json="$HOME/out/sbom.cdx.json" > "$HOME/out/syft.log" 2>&1
echo "RESULT syft $?"
sed 's/^/VERSION /' /usr/local/share/baseline-scan/versions.txt
"""
        r = self.sbx("exec", name, "sh", "-c", script, "sh", head, st["base"], timeout=900)
        codes, versions, seen = {}, {}, {}
        for line in r.out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0] == "RESULT":
                codes[parts[1]] = int(parts[2])
            elif len(parts) == 3 and parts[0] == "HISTORY" and parts[2].isdigit():
                seen[parts[1]] = int(parts[2])
            elif len(parts) >= 3 and parts[0] == "VERSION":
                versions[parts[1]] = parts[2]
        # The reports first go into a folder outside the project. For a finding in the commits,
        # Gitleaks also writes the commit's message and author into the report, unredacted; from
        # its reports only the fields without text from the checked code reach the project folder.
        with tempfile.TemporaryDirectory(prefix="baseline-gate-") as tmp:
            for fname in ("gitleaks.json", "gitleaks-history.json", "gitleaks-messages.json", "osv.json",
                          "sbom.cdx.json"):
                # A report from an earlier run must not count for this one.
                (out_dir / fname).unlink(missing_ok=True)
                fetched = Path(tmp) / fname
                self.sbx("cp", f"{name}:{SANDBOX_HOME}/out/{fname}", str(fetched))
                if not fetched.is_file():
                    continue
                if fname.startswith("gitleaks"):
                    safe = checks.gitleaks_report_without_text(fetched.read_text(errors="replace"))
                    if safe is not None:  # an unreadable report stays outside and counts as missing
                        (out_dir / fname).write_text(safe)
                else:
                    shutil.copyfile(fetched, out_dir / fname)
        self.observe_network(cid, "gate", name)

        def read(fname: str) -> str:
            path = out_dir / fname
            return path.read_text() if path.exists() else ""

        def report(fname: str, parse) -> list[dict] | None:
            """The findings from the report; None if it is missing, empty or unreadable."""
            text = read(fname)
            if not text.strip():
                return None
            try:
                return parse(text)
            except (json.JSONDecodeError, AttributeError, TypeError):
                return None

        reports = {"gitleaks": report("gitleaks.json", checks.parse_gitleaks),
                   "gitleaks-history": report("gitleaks-history.json",
                                              lambda text: checks.parse_gitleaks(text, history=True)),
                   "gitleaks-messages": report("gitleaks-messages.json", checks.parse_gitleaks_messages),
                   "osv-scanner": report("osv.json", checks.parse_osv)}
        lockfile = checks.has_lockfile(self._names("ls-tree", "-r", "--name-only", head))
        commits = int(self.git("rev-list", "--count", f"{st['base']}..{head}"))
        # Exit code and report must match: 0 = nothing found, 1 = findings in the report.
        # OSV-Scanner 128 = no packages; this only counts if there is no lockfile in the state.
        # Commits and their headers: between base and state the scan sandbox must see as many commits
        # and have written as many headers as the project has commits.
        ran = {
            "gitleaks": checks.scan_consistent(codes.get("gitleaks"), reports["gitleaks"]),
            "gitleaks-history": checks.scan_consistent(codes.get("gitleaks-history"), reports["gitleaks-history"])
                                and seen.get("commits") == commits,
            "gitleaks-messages": checks.scan_consistent(codes.get("gitleaks-messages"), reports["gitleaks-messages"])
                                 and seen.get("messages") == commits,
            "osv-scanner": checks.scan_consistent(codes.get("osv-scanner"), reports["osv-scanner"],
                                                  no_packages_code=128, packages_expected=lockfile),
            "syft": codes.get("syft") == 0 and (out_dir / "sbom.cdx.json").exists(),
        }
        for tool, ok in ran.items():
            detail = {}
            if tool in reports:
                detail = {"report_readable": reports[tool] is not None, "findings": len(reports[tool] or [])}
            if tool == "gitleaks-history":
                detail.update(base=st["base"], commits=commits, commits_seen=seen.get("commits"))
            if tool == "gitleaks-messages":
                detail.update(base=st["base"], commits=commits, messages_seen=seen.get("messages"))
            if tool == "osv-scanner":
                detail["lockfile_present"] = lockfile
            self.condition(cid, "gate", "done", f"{tool}_ran", ok, exit_code=codes.get(tool),
                           version=versions.get("gitleaks" if tool.startswith("gitleaks") else tool),
                           sandbox=name, **detail)
        findings: list[dict] = ((reports["gitleaks"] or []) + (reports["gitleaks-history"] or [])
                                + (reports["gitleaks-messages"] or []) + (reports["osv-scanner"] or []))
        try:
            sbom = json.loads(read("sbom.cdx.json") or "{}")
        except json.JSONDecodeError:
            sbom = {}
        self.condition(cid, "gate", "done", "sbom_created", sbom.get("bomFormat") == "CycloneDX",
                       path=str((out_dir / "sbom.cdx.json").relative_to(self.project)),
                       spec=sbom.get("specVersion"), components=len(sbom.get("components") or []))
        blocking = []
        for f in findings:
            f["above_threshold"] = checks.above_threshold(f["severity"], self.tier)
            self.log.write("finding", card=cid, column="gate", actor="scanner", source="gate",
                           commit=head, sandbox=name, reason=f["risk"],
                           evidence=_brief(f, "tool", "rule", "file", "line", "severity", "above_threshold",
                                           "demand"))
            if f["above_threshold"]:
                blocking.append(f)
        for tool, ok in ran.items():
            if not ok:
                blocking.append({"tool": tool, "rule": "scanner_did_not_run", "file": "", "line": None,
                                 "severity": "high", "risk": f"{tool} did not run",
                                 "demand": "Run the gate again; not a matter for the implementer"})
        self.condition(cid, "gate", "done", "nothing_above_threshold", not blocking,
                       commit=head, tier=self.tier, threshold=checks.TIER_THRESHOLD[self.tier],
                       findings=len(findings), blocking=len(blocking))
        self.log.write("run_ended", card=cid, column="gate", actor="scanner", sandbox=name, commit=head,
                       evidence={"exit_codes": codes, "versions": versions})
        self.save_state(cid, st)
        if any(not ok for ok in ran.values()):
            raise Halt(f"{cid}: gate incomplete, a scanner did not run ({codes}).",
                       "gate_incomplete", step="gate")
        return blocking

    # ---------- Approval and merge

    def _to_approval(self, card: dict, st: dict) -> None:
        cid, base, head = card["id"], st["base"], st["head"]
        report = self.run_dir / cid / "diff-report.md"
        changed = self._names("diff", "--no-renames", "--name-only", base, head)
        sensitive = [f for f in changed if checks.path_matches(f, self.sensitive)]
        ref = f"refs/sandboxes/{st['sandbox']}/{card['branch']}"
        text = [
            f"# Diff report {cid}: {card['title']}",
            "",
            # Full commit ids and `refs/heads/main`: short forms and the bare name `main`
            # would be ambiguous if there is a tag of the same name.
            f"- State: `{head}` on `{card['branch']}`, base `{base}`",
            f"- View: `git diff {base} {head}` or `git diff refs/heads/main {ref}`",
            f"- Returns: {st['returns']}",
            f"- Sensitive paths changed: {', '.join(sensitive) or 'none'}",
            f"- Gate run {st.get('gate_runs')}: reports and SBOM under `{(self.run_dir / cid).relative_to(self.project)}/gate-{st.get('gate_runs')}/`",
            "",
            "## Commits", "",
            "```", self.git("log", "--format=%h %an <%ae>%n    %s", f"{base}..{head}"), "```",
            "",
            "## Changed files", "",
            "```", self.git("diff", "--no-renames", "--stat", base, head), "```",
            "",
            "The commits come from a sandbox and are an external contribution. The agent's report",
            "is in the log under `run_ended` as a claim.",
        ]
        report.write_text("\n".join(text) + "\n")
        ready = [
            self.condition(cid, "approval", "ready", "gate_green", self._gate_green(cid, head),
                           commit=head[:10], run=st.get("gate_runs")),
            self.condition(cid, "approval", "ready", "diff_report_present", report.exists(),
                           path=str(report.relative_to(self.project))),
        ]
        if not all(ready):
            raise Halt(f"{cid}: ready conditions of approval not met.", "approval_not_ready", step="gate")
        self.save_state(cid, st)  # after the move into approval nothing else follows
        self._move(cid, "approval", actor="script", commit=head,
                   evidence={"waiting_for": "human", "returns": dict(st["returns"])})

    def merge(self, card_id: str) -> None:
        with self._locked(card_id):
            self._merge(card_id)

    def _merge(self, card_id: str) -> None:
        card, st = self._card_checked(card_id), self.state(card_id)
        head = st.get("head")
        approval = self._approval_state(card_id, head)
        clean = self.git("status", "--porcelain") == ""
        on_main = self.git("rev-parse", "--abbrev-ref", "HEAD") == "main"
        # If `main` already carries the commit, an earlier merge was aborted in the middle of
        # the tests without being rolled back. Then there would be nothing to roll back here.
        on_main_already = bool(head) and self.sh.run(
            ["git", "merge-base", "--is-ancestor", head, "HEAD"], cwd=self.project).rc == 0
        ok = [
            self.condition(card_id, "merged", "ready", "commit_not_yet_on_main", not on_main_already,
                           commit=(head or "")[:10], main=self.git("rev-parse", "HEAD")),
            self.condition(card_id, "merged", "ready", "card_in_approval_at_this_commit",
                           approval["in_approval"], commit=(head or "")[:10],
                           detail=self.column(card_id) or "no column"),
            self.condition(card_id, "merged", "ready", "gate_green_for_this_commit",
                           approval["gate_green"], commit=(head or "")[:10]),
            self.condition(card_id, "merged", "ready", "human_decision_for_this_commit",
                           approval["approved"], commit=(head or "")[:10]),
            self.condition(card_id, "merged", "ready", "main_checked_out_and_clean", clean and on_main),
        ]
        if not all(ok):
            raise Stop(f"{card_id}: no merge without a green gate and the human's approval for exactly this commit.")
        before = self.git("rev-parse", "HEAD")
        r = self.sh.run(["git", "merge", "--no-ff", "-m", f"Card {card_id}: {card['title']}", head],
                        cwd=self.project)
        merged = self.condition(card_id, "merged", "done", "merged", r.rc == 0, main_before=before,
                                detail=(r.err or r.out).strip()[-200:])
        if not merged:
            self.sh.run(["git", "merge", "--abort"], cwd=self.project)
            raise Stop(f"{card_id}: merge failed and aborted.")
        # Only after approval does the code run on the Mac. `main` is then either
        # merged and green or unchanged, even if the tests are aborted.
        try:
            t = self.sh.run(["sh", "-c", self.cfg.get("test_command", "uv run --locked pytest -q")],
                            cwd=self.project, timeout=900)
            green = self.condition(card_id, "merged", "done", "tests_green_on_host", t.rc == 0, exit_code=t.rc,
                                   tail=t.out.strip().splitlines()[-1][:200] if t.out.strip() else "")
        except BaseException as exc:
            self._roll_back_merge(card_id, head, before, f"host tests aborted ({type(exc).__name__})")
            raise
        if not green:
            rolled_back = self._roll_back_merge(card_id, head, before, "tests red on host after merge")
            raise Stop(f"{card_id}: tests red on the Mac after the merge (exit code {t.rc}). "
                       + ("Merge rolled back, `main` unchanged." if rolled_back
                          else "Rollback failed, `main` carries the merge.")
                       + " The card waits for the human.")
        self._move(card_id, "merged", actor="script", commit=self.git("rev-parse", "HEAD"))

    def _roll_back_merge(self, card_id: str, head: str, before: str, why: str) -> bool:
        """Resets `main` to the state before the merge. The working directory was clean
        before the merge; only the merge commit just created is discarded. The card is
        then back in approval, the previous decision no longer applies."""
        back = self.sh.run(["git", "reset", "--hard", before], cwd=self.project)
        rolled_back = self.condition(card_id, "merged", "done", "merge_rolled_back", back.rc == 0,
                                     main=before[:10], detail=back.err.strip()[-200:])
        self._move(card_id, "approval", actor="script", commit=head,
                   reason=f"{why}; merge rolled back" if rolled_back
                          else f"{why}; rollback failed, main holds the merge",
                   evidence={"waiting_for": "human"})
        return rolled_back

    def cleanup(self, card_id: str) -> list[str]:
        """Deletes the card's check and scan sandboxes. The work sandbox remains:
        it carries commits and session; the human decides about deleting it."""
        with self._locked(card_id):
            st = self.state(card_id)
            removed = []
            for name in list(st.get("helper_sandboxes", [])):
                if name == st.get("sandbox"):
                    continue
                if self.sbx("rm", "--force", name).rc == 0:
                    removed.append(name)
                    st["helper_sandboxes"].remove(name)
            self.save_state(card_id, st)
            return removed

    def status(self) -> list[str]:
        lines = []
        for cid in self.card_ids():
            st, state = self.state(cid), self.card_state(cid)
            line = (f"{cid}: {state.column or '-'}  head={(st.get('head') or '-')[:10]}  "
                    f"returns={st.get('returns', {})}  sandbox={st.get('sandbox', '-')}")
            if state.halted:
                line += (f"  HALTED: {state.halt['cause']}, continue at step {state.halt['step']}, "
                         f"waiting for: {state.halt['waiting_for']}")
            lines.append(line)
        return lines
