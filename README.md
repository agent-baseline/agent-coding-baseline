# agent-coding-baseline

A uniform security and quality standard for projects developed with coding agents. The project contains the concept and an executable procedure for it: an agent implements a work package in a sandbox, a script verifies the result from outside, scanners run in a sandbox of their own, and nothing is merged until a human has approved it.

This README is the entry point for contributors. `CLAUDE.md` is addressed to coding agents.

## Where to find what

| File or directory | Content |
| --- | --- |
| `Concept.md` | Threat model, protection tiers, layers 0 to 3 |
| `Workflow.md` | Draft of the procedure; the introduction says what of it is built |
| `Cycle.md` | Usage of the script, states and transitions, log format; the section "Limits" says what has been tried out in real runs |
| `Sandbox-Usage.md` | Working with `sbx`: create, job, fetch, verify, delete |
| `baseline/` | the script: `cycle.py` (procedure), `machine.py` (state machine), `checks.py` (checks), `events.py` (log) |
| `tests/` | Tests of the script; they simulate the sandboxes and do not need `sbx` |
| `tools/` | Build scripts of the two sandbox templates and their configuration, probe for Gitleaks in the scan template |
| `examples/` | Event logs and gate reports from two real runs |

## Requirements

- macOS or Linux, `git`, Python 3.12 or later and [uv](https://docs.astral.sh/uv/).
- That is enough for the tests. For a real run, additionally:
  - `sbx` (Docker Sandboxes) 0.54 or later, logged in with `sbx login`,
  - the network policy `balanced` of `sbx`,
  - opening addresses in the machine's browser switched off in `sbx`: `sbx settings set browser.enabled false` (the default allows it to processes in every sandbox),
  - a separate Claude Code login for the work sandbox (`/login` once in any sandbox) or an API key in the secret store of `sbx` (`sbx secret set anthropic`),
  - a project of your own as a Git repository with `AGENTS.md` and `.baseline/project.json` (see `Cycle.md`). The example project on which the runs under `examples/` were recorded is not published.

## Setup and tests

```bash
uv sync --locked
```

```bash
uv run --locked pytest -q
```

The environment comes from `uv.lock`. `uv.toml` sets the cooldown: no package version younger than seven days is used. Please do not override this setting or the lockfile.

The script itself needs only the standard library and also runs without the environment: `python3 -m baseline …`.

## Building the sandbox templates

Both templates are built locally from the standard image of `sbx`; they are not distributed. The tags must match what the script expects:

```bash
tools/sandbox-template-build.sh 2026-11-18-3
```

```bash
tools/scan-template-build.sh 2026-11-20
```

- **Work template** `baseline-claude:<tag>`: Claude Code, Node and npm, cooldown configuration for npm, uv and pip from `tools/sandbox-home/`. It contains no login.
- **Scan template** `baseline-scan:<tag>`: Gitleaks, OSV-Scanner and Syft, no model. The check sandboxes for the tests are also created from it.

If you build with other tags, pass them to the script via `BASELINE_WORK_TEMPLATE` and `BASELINE_SCAN_TEMPLATE`. Details are in `Cycle.md`, section "Building the templates".

## Taking a card through the cycle

```bash
python3 -m baseline run --project <path> --job <job> --card <card>
```

Before this comes the release of the card (`release`), afterwards the decision in the approval (`decide`) and the merge (`merge`). If a run aborts, `resume` resumes it at the same step. All commands, the states of a card and the log format are in `Cycle.md`.

What of this has been tried out in a real run and what is only backed by tests is stated in the section "Limits" of `Cycle.md`.

## Contributing

- **Branch and pull request:** do not commit to `main`. A pull request needs the approval of the code owner (`.github/CODEOWNERS`).
- **Verify external contributions:** read commits from others and from a sandbox first, then merge, check out or run them. Pay particular attention to `CLAUDE.md`, `.claude/`, `baseline/`, `tools/`, `tests/`, CI and dependencies. Tests and scripts from unverified states run in a sandbox, not on your own machine.
- **Tests first:** first the failing test, then the implementation. A fix gets a test that fails on the old state.
- **Verified means executed:** In the documents, something counts as verified only if it has actually run. Everything else is marked as unverified or as only checked against documentation.
- **No secrets in the project directory,** not even in files that are not checked in: a sandbox can read the whole directory.
- **No GitHub token in the secret store of `sbx`:** According to the help of `sbx`, the proxy adds whatever is stored there to the requests from every sandbox. `sbx secret import` takes over secrets from the machine's environment, so do not run it unchecked. Pushing happens only from your own machine, never from a sandbox.
- **Do not bypass checks:** no `--no-verify`; cooldown and registry settings stay as they are.
- **Language:** English for documents, code, messages and commit messages.

## Status and origin

The repository is derived from a private working repository and starts with a new history. The documents are dated working states; each says for itself what is built and what is only a draft. Names of machines and other projects have been replaced by generic terms.

## License

MIT, see `LICENSE`. The license applies to code and documents. The rights belong to the authors of the project; they are listed in `AUTHORS`. Anyone who contributes places their contribution under the same license and can add themselves there.
