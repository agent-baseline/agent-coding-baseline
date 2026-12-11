#!/usr/bin/env python3
"""Tries out the gate's Gitleaks runs with real Gitleaks in a scan sandbox.

The project's tests stand in for Gitleaks with a dummy. Whether the Gitleaks and the
git of the scan template know the gate's invocations and read everything they are
supposed to read is shown only by a run in a scan sandbox. Repeat after every rebuild
of the scan template.

    python3 tools/gitleaks-probe/probe.py [--name gitleaks-probe] [--rm]

The script builds a throwaway repository outside the project with `build.sh`, creates
a scan sandbox from it, runs the gate's shell lines there (the same ones `baseline`
uses) and compares the reports with the expectation. Exit 0: everything as expected,
1: deviation, 2: sandbox or repository not created.

`sbx create` needs the unlocked keychain, so it runs in the terminal and not from an
agent session. Without `--rm` the sandbox and repository are kept; the script names
the commands for cleaning up.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from baseline.checks import gitleaks_report_without_text  # noqa: E402
from baseline.cycle import SCAN_TEMPLATE, extract_snippet, secrets_snippet  # noqa: E402

REPORTS = ("gitleaks", "gitleaks-history", "gitleaks-messages")


def gate_lines() -> str:
    """The gate's lines up to the last Gitleaks run; then one line per report."""
    return ("set -u\n" + extract_snippet()
            + 'sha="$1"; base="$2"; rm -rf "$HOME/scan" "$HOME/out"; mkdir -p "$HOME/out"\n'
            + 'extract "$sha" "$HOME/scan" || exit\n' + secrets_snippet()
            + 'for r in gitleaks gitleaks-history gitleaks-messages; do\n'
            + '  echo "REPORT $r $(tr -d \'\\n\' < "$HOME/out/$r.json")"\ndone\n'
            + 'echo "VERSION git $(git --version)"; echo "VERSION gitleaks $(gitleaks version)"\n')


def expectations(marks: dict[str, str]) -> list[dict]:
    """What the three runs should report per case: files, and commits for the headers."""
    return [
        {"title": "card: base without rules", "head": marks["head"], "base": marks["base"], "commits": 14,
         "gitleaks": {"src/keep.py"},
         "gitleaks-history": {"src/plain.py", "src/bin.dat", "src/attr.py", "src/allow.py", "src/merge.py",
                              "src/keep.py"},
         "gitleaks-messages": {marks["msg"]},
         "commit_of": {"src/merge.py": marks["merge"]}},
        {"title": "card2: base excludes src/keep.py, the card loosens the rules",
         "head": marks["head2"], "base": marks["head"], "commits": 1,
         "gitleaks": {"src/other.py"},
         "gitleaks-history": {"src/other.py"},
         "gitleaks-messages": {marks["head2"]},
         "commit_of": {}},
    ]


def parse(output: str) -> dict:
    """The output of the gate lines: exit codes, counters, findings per report, versions."""
    result = {"codes": {}, "seen": {}, "found": {}, "commit_of": {}, "versions": {}, "unreadable": [],
              "raw_with_token": [], "with_token": []}
    for line in output.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[0] == "RESULT" and parts[2].strip().lstrip("-").isdigit():
            result["codes"][parts[1]] = int(parts[2])
        elif len(parts) == 3 and parts[0] == "HISTORY" and parts[2].strip().isdigit():
            result["seen"][parts[1]] = int(parts[2])
        elif len(parts) == 3 and parts[0] == "VERSION":
            result["versions"][parts[1]] = parts[2].strip()
        elif len(parts) >= 2 and parts[0] == "REPORT":
            name = parts[1]
            # Gitleaks writes a commit's message and author unredacted into the report. Only what
            # the coordinator's filter leaves goes into the project folder.
            if "ghp_" in line:
                result["raw_with_token"].append(name)
            if len(parts) == 3 and "ghp_" in (gitleaks_report_without_text(parts[2]) or ""):
                result["with_token"].append(name)
            try:
                items = json.loads(parts[2]) if len(parts) == 3 else None
            except json.JSONDecodeError:
                items = None
            if not isinstance(items, list):
                result["unreadable"].append(name)
                continue
            files = {str(item.get("File", "")) for item in items}
            if name == "gitleaks-messages":
                files = {f.rsplit("/", 1)[-1] for f in files}  # one file per commit, named after the commit
            result["found"][name] = files
            if name == "gitleaks-history":
                result["commit_of"] = {str(item.get("File", "")): item.get("Commit", "") for item in items}
    return result


def deviations(case: dict, result: dict) -> list[str]:
    """Where the result deviates from the expectation; empty if everything matches."""
    problems = []
    for name in REPORTS:
        want = case[name]
        if name in result["unreadable"] or name not in result["found"]:
            problems.append(f"{name}: report missing or unreadable (exit {result['codes'].get(name)})")
            continue
        got = result["found"][name]
        if got - want:
            problems.append(f"{name}: unexpectedly reported {sorted(got - want)}")
        if want - got:
            problems.append(f"{name}: not reported {sorted(want - got)}")
        code = result["codes"].get(name)
        if code != int(bool(want)):
            problems.append(f"{name}: exit code {code}, expected {int(bool(want))}")
    for name in result["with_token"]:
        problems.append(f"{name}: the report still contains a plaintext token after the filter")
    for counter in ("commits", "messages"):
        if result["seen"].get(counter) != case["commits"]:
            problems.append(f"HISTORY {counter}: {result['seen'].get(counter)}, expected {case['commits']}")
    for path, commit in case["commit_of"].items():
        if path in result["commit_of"] and result["commit_of"][path] != commit:
            problems.append(f"gitleaks-history: {path} in commit {result['commit_of'][path]}, expected {commit}")
    return problems


def build(dest: Path) -> dict[str, str]:
    done = subprocess.run(["sh", str(HERE / "build.sh"), str(dest)], capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(f"build.sh failed: {done.stderr.strip()[-300:]}")
    return dict(line.split() for line in done.stdout.splitlines() if len(line.split()) == 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Try out the gate's Gitleaks runs in a scan sandbox.")
    parser.add_argument("--name", default="gitleaks-probe", help="name of the sandbox")
    parser.add_argument("--rm", action="store_true", help="delete sandbox and repository at the end")
    args = parser.parse_args(argv)

    work = Path(tempfile.mkdtemp(prefix="gitleaks-probe-"))
    repo = work / "repo"
    try:
        marks = build(repo)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"Repository: {repo}\nTemplate:   {SCAN_TEMPLATE}\nSandbox:    {args.name}")
    created = subprocess.run(["sbx", "create", "--clone", "--pull", "never", "-t", SCAN_TEMPLATE,
                              "--name", args.name, "shell", str(repo)], capture_output=True, text=True)
    if created.returncode != 0:
        print(f"Sandbox could not be created: {(created.stderr or created.stdout).strip()[-400:]}",
              file=sys.stderr)
        shutil.rmtree(work, ignore_errors=True)
        return 2

    failed, versions = False, {}
    for case in expectations(marks):
        ran = subprocess.run(["sbx", "exec", args.name, "sh", "-c", gate_lines(), "sh", case["head"], case["base"]],
                             capture_output=True, text=True)
        result = parse(ran.stdout)
        problems = deviations(case, result)
        if ran.returncode != 0:
            problems.insert(0, f"gate lines ended with exit {ran.returncode}: {ran.stderr.strip()[-300:]}")
        failed = failed or bool(problems)
        print(f"\n{case['title']}")
        for name in REPORTS:
            print(f"  {name}: {len(result['found'].get(name, []))} reported, expected {len(case[name])}")
        for name in result["raw_with_token"]:
            print(f"  Note: the raw report {name} carries a plaintext token (message or author of the "
                  "commit); the coordinator's filter removes it.")
        for problem in problems:
            print(f"  DEVIATION {problem}")
        versions = result["versions"]
    print(f"\nGitleaks {versions.get('gitleaks', '?')}, {versions.get('git', 'git ?')}")
    print("DEVIATIONS, see above." if failed else "All cases as expected.")

    if args.rm:
        subprocess.run(["sbx", "rm", "--force", args.name], capture_output=True, text=True)
        shutil.rmtree(work, ignore_errors=True)
    else:
        print(f"\nClean up:\n  sbx rm --force {args.name}\n  rm -rf {work}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
