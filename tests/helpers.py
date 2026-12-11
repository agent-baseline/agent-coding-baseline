"""Building blocks for the tests of the cycle: a small project with one card
and a shell that really runs git and only plays `sbx`."""

from __future__ import annotations

import fcntl
import itertools
import json
import os
import subprocess
from pathlib import Path

from baseline.cycle import Cycle, Result, Sh

CARD = {
    "id": "K1", "title": "Demo", "route": "short", "branch": "card/k1",
    "model": "m", "effort": "medium", "allowed_paths": ["src/**", "tests/**"],
    "test_paths": ["tests/**"], "acceptance": ["A returns 1."], "task": "Create A.",
}

# Reports as the scanners write them.
CLEAN = {
    "gitleaks.json": "[]",
    "gitleaks-history.json": "[]",
    "gitleaks-messages.json": "[]",
    "osv.json": json.dumps({"results": []}),
    "sbom.cdx.json": json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
}
LEAK = json.dumps([{"RuleID": "github-pat", "Description": "Token", "File": "src/a.py", "StartLine": 1}])
VULN = json.dumps({"results": [{"source": {"path": "/home/agent/scan/uv.lock"}, "packages": [{
    "package": {"name": "jinja2", "version": "3.1.2", "ecosystem": "PyPI"},
    "vulnerabilities": [{"id": "GHSA-h5c8-rqwp-cp95", "summary": "Sandbox breakout"}],
    "groups": [{"ids": ["GHSA-h5c8-rqwp-cp95"], "max_severity": "8.4"}],
}]}]})
CODES = {"gitleaks": 0, "gitleaks-history": 0, "gitleaks-messages": 0, "osv-scanner": 0, "syft": 0}
GATE_CLEAN = (CODES, CLEAN)
GATE_LEAK = ({**CODES, "gitleaks": 1}, {**CLEAN, "gitleaks.json": LEAK})


def history_leak(commit: str, file: str = "src/a.py") -> tuple[dict, dict]:
    """A gate run in which only the scan of the card's commits reports something: the tree is clean."""
    report = json.dumps([{"RuleID": "github-pat", "Description": "Token", "File": file, "StartLine": 1,
                          "Commit": commit}])
    return {**CODES, "gitleaks-history": 1}, {**CLEAN, "gitleaks-history.json": report}


def git(cwd, *args):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout.strip()


class FakeSh(Sh):
    """`sbx` never runs; without a configured reply every `sbx` call succeeds without output.
    Everything else (git, sh) really runs, unless a reply is configured."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self._replies: list[tuple[tuple[str, ...], object]] = []

    def on(self, prefix, reply) -> None:
        """Reply for calls that start with `prefix`: a Result or a function(argv)."""
        self._replies.insert(0, (tuple(prefix), reply))

    def run(self, argv, cwd=None, timeout=None) -> Result:
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        for prefix, reply in self._replies:
            if tuple(argv[:len(prefix)]) == prefix:
                return reply(argv) if callable(reply) else reply
        if argv[0] == "sbx":
            return Result(0, "", "")
        return super().run(argv, cwd=cwd, timeout=timeout)

    def called(self, *prefix: str) -> bool:
        return any(tuple(c[:len(prefix)]) == prefix for c in self.calls)


def make_cycle(tmp_path: Path) -> Cycle:
    """Project `demo` on `main`. Card K1 has two commits on `card/k1`, first the test,
    then the implementation. The work state names the head of the branch as the fetched tree."""
    project = tmp_path / "demo"
    (project / ".baseline" / "jobs" / "j1" / "cards").mkdir(parents=True)
    (project / ".baseline" / "project.json").write_text(json.dumps({
        "project": "demo", "tier": "internal", "sensitive_paths": [".baseline/**", "uv.lock"],
        "test_command": "true",
    }))
    (project / ".baseline" / "jobs" / "j1" / "cards" / "K1.json").write_text(json.dumps(CARD))
    (project / "AGENTS.md").write_text("# Demo\n\n## Security model\n\nNothing.\n")
    (project / "uv.lock").write_text("version = 1\n")
    (project / ".gitignore").write_text(".baseline/runs/\n")
    git(project, "init", "-q", "-b", "main")
    git(project, "config", "user.name", "t")
    git(project, "config", "user.email", "t@example.invalid")
    git(project, "add", "-A")
    git(project, "commit", "-q", "-m", "start")
    git(project, "checkout", "-q", "-b", "card/k1")
    (project / "tests").mkdir()
    (project / "tests" / "test_a.py").write_text("from src.a import A\n\n\ndef test_a():\n    assert A == 1\n")
    git(project, "add", "-A")
    git(project, "commit", "-q", "-m", "test")
    (project / "src").mkdir()
    (project / "src" / "a.py").write_text("A = 1\n")
    git(project, "add", "-A")
    git(project, "commit", "-q", "-m", "card")
    head = git(project, "rev-parse", "HEAD")
    git(project, "checkout", "-q", "main")
    c = Cycle(project, "j1", sh=FakeSh())
    c.save_state("K1", {"sandbox": "x", "base": git(project, "rev-parse", "main"),
                        "branch": "card/k1", "head": head, "returns": {"gate": 0, "checks": 0}, "round": 1})
    return c


def set_card(cycle: Cycle, **changes) -> dict:
    """Changes the card and commits it on `main` so that the working directory stays clean."""
    card = {**CARD, **changes}
    path = cycle.project / ".baseline" / "jobs" / "j1" / "cards" / "K1.json"
    path.write_text(json.dumps(card))
    if git(cycle.project, "status", "--porcelain"):
        git(cycle.project, "commit", "-q", "-am", "card changed")
    return card


def rebase_branch(cycle: Cycle, branch: str = "card/k1") -> None:
    """Brings the card's branch up to the state of `main`. In the sandbox it is created
    from the tree at the start; after a new commit on `main` it has to follow here."""
    git(cycle.project, "checkout", "-q", branch)
    git(cycle.project, "rebase", "-q", "main")
    git(cycle.project, "checkout", "-q", "main")


def gate_result(cycle: Cycle, head: str, ok: bool = True) -> None:
    """Logs the result of a gate run for this commit, as `_gate` writes it."""
    cycle.condition("K1", "gate", "done", "nothing_above_threshold", ok, commit=head,
                    tier="internal", threshold="high", findings=0 if ok else 1, blocking=0 if ok else 1)


def to_approval(cycle: Cycle, gate_ok: bool = True) -> str:
    """Puts the card into the log the way `run` leaves it after a green gate."""
    head = cycle.state("K1")["head"]
    cycle.init()
    cycle.log.write("card_moved", card="K1", column="implementation", actor="script")
    cycle.log.write("card_moved", card="K1", column="gate", actor="script", commit=head)
    gate_result(cycle, head, ok=gate_ok)
    cycle.log.write("card_moved", card="K1", column="approval", actor="script", commit=head,
                    evidence={"waiting_for": "human"})
    return head


def release(cycle: Cycle) -> None:
    cycle.init()
    cycle.decide("K1", "decomposition", "approved", "yes")


class Sandboxes:
    """Plays the sandboxes of a whole run: agent, fetch, tests and scanners.

    Without presets everything succeeds: the agent reports done, the fetch returns the
    head of `card/k1`, the tests are red at the test commit and green at the tree, the
    scanners find nothing. The lists take presets for the next calls; an exception in
    the list is raised, a function is executed before the call.
    """

    def __init__(self, cycle: Cycle) -> None:
        self.cycle = cycle
        self.agent: list = []    # Result or exception per agent run
        self.tests: list = []    # (exit code at the test commit, exit code at the tree) or exception
        self.gate: list = []     # (exit codes, reports) per gate run
        self.fetch = Result(0, "", "")
        self.history_commits = None  # this many commits the scan sandbox sees; None: as many as there are
        self.message_files = None    # this many commit heads it wrote; None: as many as there are
        self.scanner = None          # function(base, head) -> (exit codes, reports), instead of the presets in `gate`
        self.agent_calls: list[dict] = []
        self.test_runs = 0
        self.gate_runs = 0
        self.faults = 0
        self._files = CLEAN
        self._verify = None  # preset of the running verification, between its two calls
        cycle.sh.on(("sbx", "exec"), self._exec)
        cycle.sh.on(("sbx", "cp"), self._cp)
        cycle.sh.on(("git", "fetch"), self._fetch)

    @staticmethod
    def _next(queue: list, default):
        """The next preset: an exception is raised, a function is called beforehand
        (for instance to create a commit), None stands for the normal case."""
        item = queue.pop(0) if queue else default
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            item()
            return default
        return default if item is None else item

    def _exec(self, argv):
        if "claude" in argv:
            self.agent_calls.append({
                "prompt": argv[argv.index("-p") + 1], "model": argv[argv.index("--model") + 1],
                "resume": "--resume" in argv,
            })
            done = json.dumps({"result": "done", "session_id": "s1", "usage": {"input_tokens": 1}})
            return self._next(self.agent, Result(0, done, ""))
        script = argv[argv.index("-c") + 1] if "-c" in argv else ""
        if "FAULT_TOKEN" in script:  # the dry run plants its fault and names the commit
            self.faults += 1
            return Result(0, f"{self.faults:040x}\n", "")
        if "gitleaks" in script:
            self.gate_runs += 1
            head, base = argv[-2], argv[-1]
            codes, self._files = self.scanner(base, head) if self.scanner else self._next(self.gate, GATE_CLEAN)
            commits = git(self.cycle.project, "rev-list", "--count", f"{base}..{head}")
            seen = commits if self.history_commits is None else self.history_commits
            written = commits if self.message_files is None else self.message_files
            return Result(0, "".join(f"RESULT {t} {c}\n" for t, c in codes.items())
                          + f"HISTORY commits {seen}\nHISTORY messages {written}\nVERSION gitleaks v8 x\n", "")
        if "pytest=" in script:
            # One call per commit in its own sandbox: first the test commit, then the tree.
            # A preset applies to both calls of one verification.
            if self._verify is None:
                self.test_runs += 1
                outcome, position = self._next(self.tests, (1, 0)), 0
                self._verify = outcome
            else:
                outcome, position, self._verify = self._verify, 1, None
            if isinstance(outcome, Result):  # the verification sandbox answers with something else
                return outcome
            return Result(0, f"RESULT {argv[-1]} sync=0 pytest={outcome[position]}\n", "")
        return Result(0, "", "")

    def _cp(self, argv):
        name = argv[-1].rsplit("/", 1)[-1]
        if name not in self._files:
            return Result(1, "", "no such file")
        Path(argv[-1]).write_text(self._files[name])
        return Result(0, "", "")

    def _fetch(self, argv):
        if self.fetch.rc == 0:
            head = git(self.cycle.project, "rev-parse", "card/k1")
            git(self.cycle.project, "update-ref", f"refs/remotes/{argv[-1]}/card/k1", head)  # the remote comes last
        return self.fetch


def moves(cycle: Cycle, card_id: str = "K1") -> list[str]:
    """The columns the card has passed through, in the order of the log."""
    return [e["column"] for e in cycle.events(card_id) if e["event"] in ("card_created", "card_moved", "card_returned")]


def halt(cycle: Cycle, card_id: str = "K1") -> dict | None:
    return cycle.card_state(card_id).halt


_worktrees = itertools.count(1)


def on_branch(cycle: Cycle, work, branch: str = "card/k1") -> str:
    """Changes the card's branch, as the agent does in the sandbox: `work(tree)` runs
    in its own worktree; `main` stays checked out and clean. Returns the new head."""
    tree = cycle.project.parent / f"worktree-{next(_worktrees)}"
    git(cycle.project, "worktree", "add", "-q", str(tree), branch)
    work(tree)
    git(cycle.project, "worktree", "remove", "--force", str(tree))
    return git(cycle.project, "rev-parse", branch)


def _commit(tree: Path, files: dict[str, str], message: str) -> None:
    for path, content in files.items():
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        (tree / path).write_text(content)
    git(tree, "add", "-A")
    git(tree, "commit", "-q", "-m", message)


def commit_on_branch(cycle: Cycle, path: str, content: str) -> str:
    """A new commit on the card's branch."""
    return on_branch(cycle, lambda tree: _commit(tree, {path: content}, f"changes {path}"))


def rename_on_branch(cycle: Cycle, old: str, new: str) -> str:
    def work(tree):
        (tree / new).parent.mkdir(parents=True, exist_ok=True)
        git(tree, "mv", old, new)
        git(tree, "commit", "-q", "-m", f"moves {old}")
    return on_branch(cycle, work)


def rebuild_branch(cycle: Cycle, *commits: dict[str, str]) -> str:
    """Rebuilds the branch from `main`, with one commit per set of files."""
    def work(tree):
        git(tree, "reset", "-q", "--hard", "main")
        for number, files in enumerate(commits, 1):
            _commit(tree, files, f"Commit {number}")
    return on_branch(cycle, work)


TEST_FILE = {"tests/test_a.py": "from src.a import A\n\n\ndef test_a():\n    assert A == 1\n"}
CODE_FILE = {"src/a.py": "A = 1\n"}


def hold_lock(cycle: Cycle, card_id: str = "K1") -> int:
    """Holds the card's lock, like another running process. Release with os.close."""
    path = cycle.run_dir / card_id / "lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.pwrite(fd, b"4711", 0)
    return fd


def lock_is_free(cycle: Cycle, card_id: str = "K1") -> bool:
    try:
        os.close(hold_lock(cycle, card_id))
    except OSError:
        return False
    return True


def killed(cycle: Cycle):
    """Context: the process dies without being able to write a halt."""
    class _Killed:
        def __enter__(self_inner):
            self_inner.write, cycle._halt = cycle._halt, lambda *args, **kwargs: False

        def __exit__(self_inner, *exc):
            cycle._halt = self_inner.write
            return False
    return _Killed()
