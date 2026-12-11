# agent-coding-baseline

## Purpose

Security and quality baseline for projects developed with coding agents. The repository contains the concept (threat model, protection tiers, layers 0 to 3) and an executable workflow for it: an agent implements a work package in a sandbox, a script verifies the result from outside, scanners run in a separate sandbox, and merging happens after a human approves. The reference implementation is Claude Code with Docker Sandboxes (`sbx`).

## Stack & structure

- Documents in Markdown, the cycle script in Python (standard library only), the template build scripts in shell.
- `Konzept.md`: the security concept.
- `Workflow.md`: draft of the workflow. The introduction says what of it is built.
- `Kreislauf.md`: how to use the script and the format of the event log. The section on limits says what has been tried in real runs.
- `Sandbox-Arbeitsweise.md`: working with `sbx` (create, assign the job, fetch, verify, delete).
- `baseline/`: `events.py` (event log), `checks.py` (checks without side effects), `machine.py` (state machine with transition table), `cycle.py` (the cycle with `sbx`). `tests/`: tests for it.
- `tools/`: `sandbox-template-build.sh` with `sandbox-home/` (work template `baseline-claude:<tag>`), `scan-template-build.sh` (scan template `baseline-scan:<tag>`), `gitleaks-probe/` (probe of the gate's Gitleaks runs in a scan sandbox; repeat after every rebuild of the scan template).
- `examples/`: event logs and gate reports from two real runs, recorded with the earlier German version of the script.

## Commands

- Environment for the tests: `uv sync --locked`
- Tests: `uv run --locked pytest -q`; without the environment also `python3 -m pytest -q tests`
- Take a card through the cycle: `python3 -m baseline run --project <path> --job <job> --card <card>`; all commands are in `Kreislauf.md`.

## Conventions

- Documents, code, messages and commit messages in English.
- Do not commit to `main`; work on a branch. Commit, merge and push only after the human explicitly agrees.
- Commits by others and from a sandbox are external contributions: review the diff first (especially `CLAUDE.md`, `.claude/`, hooks, CI, `baseline/`, `tools/`, `tests/`, dependencies), then merge, check out or run them. Tests and scripts from unreviewed states run in a sandbox.
- No secrets in the project folder. A sandbox can read the whole folder, including files that are not checked in.
- Do not put a GitHub token into the `sbx` secret store. Push only from your own machine, never from a sandbox.
- Do not override cooldown or registry settings, do not bypass checks (`--no-verify`).
- Mark statements in the documents as verified only if they were actually executed; otherwise mark them as unverified or as checked against documentation only.

## For agents in the sandbox

- Work and commit on a branch of your own; do not push.
- Create Python environments outside the repository: `uv venv ~/venv`.
- Leave the working directory clean at the end.
