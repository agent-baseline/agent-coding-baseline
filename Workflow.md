# Workflow for agentic development: draft

Draft of 2026-11-19, as of 2026-11-20. **Only the end-to-end slice without a user interface has been built and run once:** implementation, external verification, gate, return and approval for the route `short` (script `baseline/`, usage in `Cycle.md`). Analysis, review, board and everything else are draft. What has been tried out in real runs is listed in `Cycle.md` under "Limits".

The security concept is in `Concept.md`. This document describes how it becomes a procedure that checks quality and security for every work package, and how a Kanban board makes that procedure visible.

## Principles

1. **Separate contexts.** Each column has its own actor with its own prompt. Only defined artifacts (files, commits, structured findings) pass between columns, never conversation histories.
2. **Verification happens from outside.** An agent's report that it is done is a claim. A card only moves once a script on the Mac, another actor or the human has confirmed the conditions. A check must not be modifiable by the change it checks.
3. **The human decides at three points:** briefing, decomposition, approval. Merge and push stay on the Mac.
4. **Every column has to justify itself.** Each building block encodes an assumption about what a model cannot reliably do on its own. The board's metrics show whether the assumption still holds; this is checked with every model generation.

## Roles

| Role | Where | Task |
| --- | --- | --- |
| Human | everywhere | briefing, approval of the decomposition, approval to merge, exceptions |
| Coordinator | Claude Code on the Mac | creates sandboxes, hands over jobs, fetches results, checks conditions, writes the log |
| Implementer | work sandbox | analyzes and implements, commits in the clone |
| Reviewer | fresh work sandbox | reads the fetched state without the implementer's history |
| Scanner | scan sandbox | deterministic checks, no model, no login |

## Columns

| Column | Actor | Ready when | Done when | Checked by |
| --- | --- | --- | --- | --- |
| Briefing | human, coordinator | repository committed, protection tier set, security model in `AGENTS.md` | goal, boundaries and acceptance criteria in writing | human |
| Analysis | implementer, read-only | sandbox is up, baseline values measured (tests, coverage) | proposals backed by the code, stating what was checked and what was not; repository unchanged | script, coordinator re-reads the cited locations |
| Decomposition | coordinator, human | analysis complete or route without analysis | per package: acceptance criterion, allowed paths, model and effort, route | human |
| Implementation | implementer | package approved, WIP free, budget free | test commit red, implementation commit green, whole suite green, only allowed paths changed | script, tests in a fresh environment |
| Review | reviewer | commits fetched; repository at the commit, acceptance criteria and security model provided | no open finding above the threshold of the protection tier | coordinator by spot checks |
| Gate | scanner | review complete or route without review | all scanners ran, nothing above the threshold | script, exit codes |
| Approval | human | gate green, diff report available | decision with time and reason in the log | – |
| Merged | coordinator | decision available | merged, tests on the Mac green | script |

In addition there is a **parked** area for deferred items and for disputed findings.

### Definition of Ready and Definition of Done

- **Ready is the prompt's input contract.** The conditions determine what the column's actor receives. If something is missing, the script does not start the sandbox.
- **Done is the output contract.** The column's actor never checks it itself.
- An unmet Done condition triggers a return; the violated condition is recorded as the reason in the log.
- The protection tier changes the threshold, not the list (principle 4 in the concept).
- The conditions are versioned in the repository and count as a sensitive path, like `.claude/`.
- At most five conditions per column. Every condition that cannot be checked by machine costs time of the human or the coordinator.

Weakest link: the Done condition in review cannot be proven by a script.

## Cards

- **A card is a work package** with its own acceptance criterion and its own commits, like V1 to V8 in the pilot. The job is the bracket around them.
- **A subtask only becomes a card** if it gets its own commits or needs a decision by the human. Subagents within a run appear as an activity trail on the card (count, models, tokens).
- **Two commits per package:** first the test, then the implementation. This lets the script verify from outside that the test fails without the implementation and passes with it.
- **Color:** whose turn it is (agent working, scanner running, waiting for the human, blocked or limit reached).
- **Tags:** model and effort, sandbox and machine, protection tier, sensitive paths, source and severity of a finding, loop counter, route.

### Route

Not every card needs every column. The route is set during decomposition and approved by the human.

| Route | Columns | For |
| --- | --- | --- |
| `full` | all | packages touching sensitive paths, unclear packages, everything at `public` |
| `short` | without analysis and without review | small, clearly scoped packages without sensitive paths at `hobby` and `internal` |

The gate always runs. This matches the concept, which makes an independent review mandatory only at `public`.

## Loop and counters

In classic Kanban a card does not move backwards. Here the return is intended, because the rework has a different context and a different prompt than the check.

- Only structured findings go back: file, line, risk, required behavior.
- The counter is kept per source (review, gate, approval) and shown on the card as a total.
- **First return:** the same implementer, continuing the session (`--resume`).
- **Second return:** fresh context, stronger model.
- **After that:** the card waits for the human or goes back to decomposition, because the package was cut wrongly.
- During rework the package's tests are read-only; the script checks that the test commit is unchanged.
- Every rework is a new commit. Review and gate then run again in full.
- Only findings above the threshold of the protection tier trigger a return. The rest becomes a note on the card; style questions stay out.
- **No return in two cases:** a disputed finding is recorded as a test with `xfail(strict=True)` and gets a card in the parked area. If a finding calls the briefing into question, the human decides.

The share of cards without a return, per model and package type, is the metric for model choice.

### WIP limits

- Parallel sandboxes: limited by the subscription's usage window. Starting value 2.
- Approval column: limited by the human. Starting value 3. Implementation does not pull a new package while the limit is reached.

Both starting values are estimated, not measured.

## Model choice

Starting hypothesis, to be measured in the dry run:

| Task | Model | Effort |
| --- | --- | --- |
| Coordination | Opus 5.5 | `high` |
| Briefing and decomposition of difficult jobs | Fable 5.2 | `high` |
| Analysis | Opus 5.5 | `high` |
| Implementation, clearly scoped | Sonnet 5.5 | `medium` |
| Implementation, unclear or touching sensitive paths | Opus 5.5 | `high` |
| Review | at least as strong as the implementer, fresh context | `high` |

Tokens, turns, returns and findings are recorded per package. A rule backed by evidence is to be derived from this.

## Event log

The log is the contract between workflow and board. The workflow runs without a user interface and writes one file per job; the board only reads it.

- **Format:** JSON Lines, append-only, one line per event. Field names are English because the format is the interface to the board.
- **Written only on the Mac side,** from observed facts: git, exit codes, file comparisons. Agents' reports are attached to the card as a claim.
- **Decisions by the human** are recorded as events in the log. The board writes them there and has no write access to git. The coordinator only merges when the decision is present.

Event types in the first draft: `card_created`, `card_moved`, `card_returned`, `condition_checked`, `run_started`, `run_ended`, `subagent`, `finding`, `decision`, `limit_reached`.

Fields in the first draft: `ts`, `project`, `host`, `job`, `card`, `event`, `column`, `actor`, `model`, `effort`, `sandbox`, `commit`, `source`, `reason`, `evidence`, `tokens`.

Settled during the build on 2026-11-20: in the log the columns have English names (`decomposition`, `implementation`, `gate`, `approval`, `merged`). The agent's report is stored as `evidence.claim` on the `run_ended` event. New is the event type `fault_injected` for the dry run. `subagent` is not written yet. On 2026-11-21, `card_halted` and `card_resumed` were added for the state machine. The table of fields and events is in `Cycle.md`, an example under `examples/dry-run-1/`.

Added on 2026-11-21: the event type `network_observed`. After every run in a sandbox, the script writes the network destinations contacted, allowed and blocked, from `sbx policy log` into the log. Status: produced in real runs of the cycle since 2026-11-21, including with blocked destinations (runs `lauf-2` to `lauf-4`, recorded with the earlier German version, of which `lauf-3` is under `examples/run-3/`; also on a second machine). The example log under `examples/dry-run-1/` does not contain it.

## Sandbox templates

| Template | Contents | Purpose |
| --- | --- | --- |
| Work template | like `baseline-claude` today, plus compilers and `gitleaks` for the hook | analysis, implementation, review |
| Scan template | Gitleaks, OSV-Scanner, Semgrep, Syft; no Claude, no login | gate |

The scan template `baseline-scan:2026-11-20` has been built from the standard image of the agent `shell`, with Gitleaks 8.30.1, OSV-Scanner 2.7.1 and Syft 1.57.1 (`tools/scan-template-build.sh`). Semgrep is still missing. The same template is used to create the check sandbox in which the tests run; it includes uv and Python, but no model. The work template is unchanged.

The gate runs on the fetched commit in a fresh scan sandbox that the implementer has never touched. As a result, external code is never executed on the Mac, and the scanners themselves are isolated.

For now this local gate is the binding one. The GitHub workflow from layer 3 (`.github/workflows/security.yml`) implements the same thresholds independently and does not call the script.

## Board

- Small web app: FastAPI reads the log files, the user interface needs no build step. Each run can be exported as a standalone HTML page.
- Initially one project per board; the log already carries project and machine.
- A click on a card or tag opens a context menu with the column's functions and the checklist from Ready and Done.
- "Approve" writes a decision into the log, nothing more.
- The board does not call a model.

Decided (2026-11-22):

- **The basis will be a server from the standard library** that only reads the event log of one job. This drops FastAPI; the board stays free of dependencies.
- **The board stays read-only for now.** Decisions by the human continue to be recorded by `baseline decide`. A writing endpoint makes the browser part of the approval and needs its own protection; writing to the log is deferred, not rejected.

Decided (2026-11-23), changes the decision of 2026-11-22 in two points:

- **The board follows the design of a FastAPI variant** shown at the hackathon: server with FastAPI in its own environment under `board/`, user interface with React and Vite under `web/`, live stream via Server-Sent Events. FastAPI and a build step with npm are accepted for the board; `baseline/` stays free of dependencies and does not import `board/`.
- **Writing only on request.** Without `--actions` the board stays read-only. With `--actions` it calls `baseline release`, `decide`, `run` and `resume` as subprocesses; merge and push are not available from the browser. This deviates from two points above: "Approve" is then no longer the only action, and `run` and `resume` also start agent runs via `baseline`.

Decided (2026-12-11):

- **The board comes as a separate pull request into this repository.** It is reviewed like any external contribution and goes through the security gate.
- **Acceptance conditions for this pull request:** protection of the writing calls (session token, checking the Origin and Host headers), the npm packages go through the gate, `baseline/` does not import `board/`.
- The board's calls to `baseline` follow the package name after the switch of the core to English; that is why the pull request comes after this switch.

Status: the board is not built and is not part of this repository.

## Outlook: shippable and native software

As of 2026-11-19. None of this is built.

Today the workflow only reaches what the work template can build: Python and Node. The existing projects include three cases it does not reach: a Rust workspace, an Xcode app with Swift packages and a PlatformIO firmware. Only the build files have been looked at, not the code.

### Principle: building is executing

`build.rs`, proc macros, Gradle scripts and SwiftPM plugins run during compilation. Unlike npm install scripts (`ignore-scripts`), they cannot be switched off. A fetched branch is therefore never built on the Mac before approval, not even for tests.

### Expansion stages

| Stage | Contents | Unlocks |
| --- | --- | --- |
| 1 Toolchain templates | The template's build script gets a parameter and produces variants with Rust, JVM or PlatformIO. Each brings compilers, cooldown and a network rule. | Rust workspace, firmware build |
| 2 Core packages on Linux | Swift packages without Apple frameworks are built and tested in the Linux sandbox. Rule in `AGENTS.md`: logic in the package, thin platform shell. | the package part of the Xcode app |
| 3 macOS build VM as reviewer | A disposable VM with Xcode builds and tests following the pattern of the scan sandbox: commit in, exit codes out, no Apple ID and no signing keys inside. | Xcode projects |
| 4 Device test and release | Two columns for the human: device test (flashing, Bluetooth, USB, Metal performance) and release (signing, notarizing, SBOM from the built artifact). | shippable products |

Order as numbered. Stage 1 is known as an open item from the pilot; stage 4 first needs a product.

- **On stage 1:** `crates.io` is blocked in the `balanced` policy and needs its own rule. Like npm, Cargo accepts versions that are already in the lockfile; the malicious-package check in the gate remains necessary.
- **On stage 3:** Apple allows two macOS VMs per Mac at the same time. That becomes the WIP limit for this column. The images with Xcode are large and do not belong in the repository.
- **On stage 4:** the weekly scan then checks the SBOMs of the shipped versions, not just `main`, because customers run old versions.

### Product feature

Whether a project falls under the CRA does not depend on the protection tier. A separate feature in the briefing records it: is the software shipped as an installable product in return for payment?

| Project type | CRA | Reason |
| --- | --- | --- |
| Hobby, demo | no | no commercial activity |
| Internal tools | no | not made available on the market (own derivation from Art. 3 No. 22) |
| Websites, web APIs, SaaS | no | Recital 12 |
| Non-monetized open source software | no | Recital 18 |
| Software shipped for payment, including custom-made | in principle yes | Annex I Part I No. 2 (b), Recital 64 |

- If the feature is set, the release column becomes mandatory, the SBOM is retained per release and a reporting channel is named.
- The reporting obligation (Art. 14) has applied since 11 September 2026, also for products placed on the market before 11 December 2027 (Art. 69(3)). The remaining obligations apply from 11 December 2027.
- This is one reading of the regulation's text, not legal advice.

## Open decisions

- Whether the log is checked in. It currently lives under `.baseline/runs/<job>/events.jsonl` in the project and is excluded from Git there.
- Decided (2026-11-21): the gate also checks the card's commits between base and current state with Gitleaks. A finding there leads to a return, and the rework replaces the commits. Reason: in the dry run and in `lauf-3`, the planted token remained in an earlier commit of the branch after the rework. Rejected: squashing at merge. The gate would stay green, the secret would go unnoticed, and the approved commit would no longer be the merged one. Added (2026-11-22): the run also covers merge commits, files that git considers binary, and the commit headers (message, author, committer). Gitleaks rules and exceptions apply as they are in the base; `gitleaks:allow` in the checked code does not apply.
- Remote access: SSH session of the desktop app or Remote Control. Not tested.
- Extra usage of the subscription switched on or off.
- How the coordinator detects a reached limit in a headless run; exit code and field are not documented. For now the script assumes a failed run whose text contains "limit"; the case has not occurred.
- Semgrep needs rules from the network; the network policy for this is open. For OSV-Scanner the question is settled: the `balanced` policy blocks `api.osv.dev`, but allows downloading the offline database.
- Mutation testing as an additional criterion alongside coverage.
- Language of the user interface.

## Evidence

Checked on 2026-11-19 against Anthropic sources and other practice. The research was done with a summarizing tool; **the figures have not been checked against the originals.**

Supported:

- Separation of producer and reviewer, review in a fresh context ([Anthropic, Harness design](https://www.anthropic.com/engineering/harness-design-long-running-apps); [Cognition](https://cognition.com/blog/multi-agents-working))
- External verification, acceptance criteria before the code, loop limit with escalation ([Claude Code best practices](https://code.claude.com/docs/en/best-practices))
- Cheaper models for implementation; in Anthropic's measurement, Fable as orchestrator was more expensive for the same score ([Optimizing for cost and intelligence](https://platform.claude.com/docs/en/about-claude/models/optimizing-for-cost-and-intelligence))

Changed as a result compared to the first design:

- Opus instead of Fable as coordinator.
- The reviewer reads the whole repository, not just the diff: in a study on AI review, more than half of the comments were rejected, mostly due to missing context ([arXiv 2607.03316](https://www.alphaxiv.org/abs/2607.03316v1)).
- Loops limited and tests read-only during rework: more critical vulnerabilities over iterations ([Shukla et al.](https://arxiv.org/abs/2506.11022)), more test manipulation under repeated feedback ([ImpossibleBench](https://arxiv.org/abs/2510.20270)).
- Route per card instead of all columns for everything: for easy tasks a reviewer is pure overhead.
- Two commits per package, so that test-first can be verified from outside.

Without evidence:

- Review by a different model compared to the same model.
- Loop counters, share without return, and machine-checked Ready and Done conditions for agents.
- Upper bounds for loops and rework costs with mixed model choice.

Not retrievable were the OpenAI article on harness engineering and the DORA report 2025.
