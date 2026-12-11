# Cycle script: usage and log format

As of 2026-11-21. The script `baseline/` takes a card, without a user interface, through implementation, external verification, gate and approval, and writes the event log as it goes. The design behind it is in `Workflow.md`; what of it is built is stated in the introduction there. What has been tried out on real runs is listed below under "Limits".

## Requirements

- Mac or Linux with `sbx` 0.54 or later (signed in with `sbx login`), work template `baseline-claude:2026-11-18-3` and scan template `baseline-scan:2026-11-20`. You build both yourself, see "Building the templates".
- In `sbx`, `browser.enabled` is switched off (`sbx settings set browser.enabled false`). The default allows processes in any sandbox to open an address in the machine's browser.
- For the work sandbox, a separate sign-in to Claude Code: `/login` once in any sandbox, which then applies to all of them. Alternatively, an API key in the secret store of `sbx` (`sbx secret set anthropic`); used this way on a second machine, not tried out on the first.
- Python 3.12 or later for the script, without additional packages. The tests need `pytest`; the environment for them comes from the lockfile (`uv sync --locked`), the tests run with `uv run --locked pytest -q` and do not need `sbx`.
- The project is a Git repository with a clean working directory on `main`, with `AGENTS.md` (with a heading `## Security model`) and `.baseline/project.json`.

## Building the templates

Both templates are built locally from the standard image of `sbx`; they are not distributed. The tags must match what the script expects:

```bash
tools/sandbox-template-build.sh 2026-11-18-3
```

```bash
tools/scan-template-build.sh 2026-11-20
```

Without a tag, both scripts use today's date. If you build that way, tell the cycle the templates via the environment:

| Variable | Meaning | Default |
| --- | --- | --- |
| `BASELINE_WORK_TEMPLATE` | template of the work sandbox | `baseline-claude:2026-11-18-3` |
| `BASELINE_SCAN_TEMPLATE` | template of the check and scan sandbox | `baseline-scan:2026-11-20` |
| `BASELINE_WIP` | parallel cards in implementation | `2` |
| `BASELINE_RUN_TIMEOUT` | time limit of an agent run in seconds | `2400` |

The work template (`tools/sandbox-template-build.sh` with the configuration from `tools/sandbox-home/`) comes with Node and npm, each in the newest version that is at least seven days old, plus the cooldown for npm, uv and pip. It contains no credentials file.

Both scripts take the newest versions that are old enough. Two templates with the same tag, built on different days, can therefore differ in their versions. The scan template records its versions in `/usr/local/share/baseline-scan/versions.txt`; the gate writes them to the log.

On the scan template:

For each scanner, the script takes the newest release that is at least seven days old and verifies the checksum against the release's checksum file. The template contains Gitleaks, OSV-Scanner and Syft, but no Claude Code. Semgrep is still missing.

After every rebuild of the scan template, repeat the probe for Gitleaks:

```bash
python3 tools/gitleaks-probe/probe.py
```

The script builds a throwaway repository with made-up tokens outside the project (`tools/gitleaks-probe/build.sh`, new random values on every build), creates a scan sandbox from it, runs the gate's shell lines there and compares the three reports with the expectation. The project's tests stand in for Gitleaks with a dummy; only this probe shows whether the Gitleaks and the git of the template know the calls and read everything. Exit 0 means: all cases as expected. `sbx create` needs the unlocked keychain, so the script runs in the terminal. Without `--rm`, the sandbox and the repository remain, and the script names the commands for cleaning up.

## Files in the project

| File | Content |
| --- | --- |
| `.baseline/project.json` | protection tier (`tier`), sensitive paths (`sensitive_paths`), setup and test command (`setup_command`, `test_command`), prefix for sandbox names (`sandbox_prefix`) |
| `.baseline/jobs/<job>/briefing.md` | goal, boundaries, acceptance of the job |
| `.baseline/jobs/<job>/cards/<card>.json` | work package: id, title, route, branch, model, effort, allowed paths, test paths, acceptance criteria, task (`id`, `title`, `route`, `branch`, `model`, `effort`, `allowed_paths`, `test_paths`, `acceptance`, `task`). The branch is a plain name: letters, digits, `.`, `_`, `-`, parts separated by `/`, each part starting with a letter or digit. |
| `.baseline/runs/<job>/events.jsonl` | event log, append-only |
| `.baseline/runs/<job>/<card>/` | working state of the script (`state.json`), output of the agent runs, gate reports and SBOM per gate run, diff report |

`.baseline/runs/` is not checked in in the example project. Whether the log belongs in the repository is open.

## Commands

All commands run in the folder of this project. `P` is the project path, for example `~/Projects/my-project`.

| Command | Effect |
| --- | --- |
| `python3 -m baseline init --project P --job J` | adds the cards of the job to the log |
| `python3 -m baseline release --project P --job J --card K1 --reason "…"` | records the human's approval from decomposition |
| `python3 -m baseline run --project P --job J --card K1` | starts a card from decomposition and takes it as far as the approval column |
| `python3 -m baseline run … --inject-fault` | dry run: builds in the fault named in the card (`dry_run_fault`: `secret` once after the first agent run, `secret-every-round` after every agent run, so that the loop limit can be reached) |
| `python3 -m baseline decide --project P --job J --card K1 --verdict approved --reason "…"` | records the human's decision, in approval or on a halted card; with `rejected` the card goes to parked (`parked`) |
| `python3 -m baseline resume --project P --job J --card K1` | resumes a halted card at the step the halt names |
| `python3 -m baseline merge --project P --job J --card K1` | merges into `main` and runs the tests on the Mac; if they are red, it reverts the merge |
| `python3 -m baseline cleanup --project P --job J --card K1` | deletes the check and scan sandboxes of the card |
| `python3 -m baseline status --project P --job J` | shows column, commit, returns and an open halt per card |

`release` and `decide` record decisions of the human. The coordinator calls them only with the human's words as the reason. The script never deletes the work sandbox of a card; the human decides about that.

## States and transitions

The state of a card is its column and, if it has halted, the halt. Both follow solely from the log (`baseline/machine.py`). A column change exists only if it is in this table; the script writes every change through the same place and rejects everything else.

| From | To | Through |
| --- | --- | --- |
| – | `decomposition` | `init`: card created |
| `decomposition` | `implementation` | `run`: Ready met, work sandbox exists |
| `implementation` | `implementation` | return from external verification |
| `implementation` | `gate` | Done of implementation met |
| `gate` | `implementation` | return from the gate |
| `gate` | `approval` | gate without a finding |
| `approval` | `merged` | `merge`: merged, tests on the Mac green |
| `approval` | `approval` | `merge`: tests on the Mac red, merge reverted |
| `approval` | `parked` | `decide`: rejected in approval |
| `decomposition`, `implementation`, `gate` | `parked` | `decide`: halted card rejected |

Nothing leads out of `merged` and `parked`.

Which command applies in which state:

| Command | Applies when |
| --- | --- |
| `run` | the card is in `decomposition` and not halted |
| `resume` | the card is halted; if it is waiting for the human, only after the human's consent |
| `decide` | the card is in `approval` or halted; the human can consent on a halted card only if it is waiting for the human |
| `merge` | the card is in `approval` (further conditions under "What `merge` does") |

A command that does not apply moves nothing; the rejection is recorded as `condition_checked` in the log. Only one process ever works on a card: `run`, `resume`, `decide`, `merge` and `cleanup` hold an operating-system lock (`flock`) on `.baseline/runs/<job>/<card>/lock` for their duration. If the process dies, the lock is free; the file remains and names the last owner.

## Halt and resume

`run` and `resume` work through a sequence of steps: `start` (check Ready, create work sandbox), `agent` (execute the pending agent run), `verify` (fetch, check Done from outside), `gate` (scanners), then approval. A finding leads back to `agent`. If a step aborts, the script writes `card_halted` with cause and step; the column stays. `resume` writes `card_resumed` and continues at that step.

| Cause (`cause`) | What happened | `resume` continues at | Whose move |
| --- | --- | --- | --- |
| `agent_failed`, `agent_timeout`, `limit_reached` | agent run failed, hit the time limit or the subscription limit | `agent`: the same job once more | coordinator |
| `fetch_failed` | branch could not be fetched | `verify` | coordinator |
| `sandbox_failed` | check or scan sandbox could not be created | the step that was running | coordinator |
| `fault_injection_failed` | dry run: fault could not be built in | `verify` | coordinator |
| `checks_incomplete` | the tests did not run in the check sandbox | `verify` | coordinator |
| `gate_incomplete`, `approval_not_ready` | a scanner did not run or the commit did not arrive completely | `gate`: only the gate, on the same commit | coordinator |
| `loop_limit` | loop limit reached | `agent`: one more round, fresh context, Opus 5.5 | human |
| `error`, `illegal_transition` | unexpected error in the script | the step that was running | coordinator |
| `interrupted` | run aborted (Ctrl-C or killed process) | the step that was running | coordinator |

- **No halt without movement:** If Ready conditions are not met, the card is incomplete or the work sandbox cannot be created, the card stays unmoved in `decomposition`. Resuming means a new `run`.
- **Loop limit:** `decide --verdict approved` applies to exactly one more round; if it finds something again, the card halts again. `decide --verdict rejected` moves the card to parked.
- **Rejecting is always possible:** Every halted card can be moved to parked with `decide --verdict rejected`.
- **Killed process:** It no longer writes a halt. `resume` recognizes the case by the card being in `implementation` or `gate`, no halt being open and the lock being free, and records the halt `interrupted` after the fact. The step follows from the column and from whether an agent run is pending. If the abort fell between the return at the loop limit and its halt, the card keeps waiting for the human.
- **A halt always names a step that runs in the card's column.** Once the card is in approval, there is no halt any more. Check and scan sandboxes get a new name on every attempt, also after an abort.
- **Halted cards do not count against the WIP limit.** When resuming at `start` or `agent`, the limit is checked anew.
- **Merge:** There is no halt in approval. After a conflict the card stays there; after red or aborted tests it is placed there anew and needs a new decision.

The working state `state.json` records what `resume` needs: the running step, the pending agent run (`pending` with job, model, effort), the most recently rejected commit and the counters.

## What `run` does

1. **Check Ready of implementation:** First: the card is complete and its branch is a plain name (`card_valid`), and `run` applies in its state (`command_allowed`). Then: route allowed, repository committed, protection tier set, security model in `AGENTS.md`, card released, WIP free. If anything is missing, no sandbox starts. With the two preliminary conditions and `work_sandbox_created`, that makes nine conditions, more than the upper bound of five from `Workflow.md`. Only the route `short` is allowed, and only below `public` and if the allowed paths do not hit any checked-in file under the sensitive paths.
2. **Work sandbox:** create it in clone mode and hand the job to Claude Code (`--model`, `--effort`, `--output-format json`). The agent's report is recorded in the log as a claim.
3. **Fetch** with `git fetch --no-tags --force sandbox-<name>`. Tags from the sandbox do not enter the project: a tag named `main` or with the short form of a commit would take precedence over branch and commit during review. If fetching fails, the card halts; a ref from an earlier fetch does not count as the current commit. With `--force`, the fetch overwrites the sandbox's ref if the rework has replaced commits.
4. **Check Done of implementation from outside:** first commit tests only, only allowed paths changed, tests red at the test commit, whole suite green at the head commit. The tests run without a model, each commit in its own fresh check sandbox: the code of one commit cannot influence the result of the other. The fetched code does not run on the Mac.
   - **Path comparison without renames:** A rename counts as a deletion at the old path and a creation at the new path. A sensitive file therefore cannot be moved out of the tree unnoticed. The path lists come from git unchanged (`-z`), also for names with umlauts or special characters.
   - **Tests only in the first commit:** After the test commit, no commit changes anything under the test paths any more (`tests_unchanged_since_test_commit`), not by moving files or by a new `conftest.py` either. So the tests that must be green at the head commit are the same ones that were red at the test commit. This already applies to the first submission.
   - **Acceptance of the tests:** The tests are accepted as soon as a submission meets this (first commit tests only, red without the implementation, unchanged afterwards). From then on the test commit is fixed, and every later submission must contain it. Before that, the rework may rebuild the branch; the rework job says which case applies.
   - **Tests did not run:** If the result is missing, the commit did not arrive completely, the environment could not be set up or the test command ended with a shell exit code (126, 127, 128 and above), the card halts (`checks_incomplete`). This is not a finding for the implementer and does not use up a round. Per commit, only the first result line counts.
   - **Complete and unchanged commit:** Check and scan sandboxes unpack the commit in such a way that the attributes from the commit that omit files or change their content (`export-ignore`, `export-subst`, `ident`, `text`, `eol`, `working-tree-encoding`, `filter`) do not apply. After that, they independently check the number of entries and the object hash of every file against the commit's tree. Tests and scanners see the bytes that are in the repository. Unpacking happens before any code from the commit runs in the sandbox.
5. **Gate** in a fresh scan sandbox: Gitleaks on the head commit, over the card's commits and over their headers, OSV-Scanner on the lockfiles (database loaded offline), Syft produces the SBOM (CycloneDX). Reports and SBOM are stored next to the log. Exit code and report must match: if a scanner reports findings and the report is missing, unreadable or contains none, the gate counts as incomplete and the card halts. The same applies if OSV-Scanner finds no packages although a lockfile is present in the commit.
   - **The card's commits:** Gitleaks runs a second time over the commits between base and head (`gitleaks git` with `--log-opts`, report `gitleaks-history.json`). A finding there counts like a finding in the head commit, even if the head commit no longer contains the secret: otherwise the merge would bring the commit into `main`. The scan sandbox does not need its own repository with history for this. The auxiliary repository created during unpacking also reads the project's objects, and after fetching, all of the card's commits are there. The options for `git log` also show what it leaves out by itself: `--text` files that git considers binary or that an attribute excludes from the diff, `--diff-merges=first-parent` what a merge commit changes relative to its first parent; `--no-textconv` and `--no-ext-diff` let no filter in between. The run only counts as having run (`gitleaks-history_ran`) if exit code and report match and the sandbox sees as many commits between base and head as the project does.
   - **Headers of the commits:** `git log -p` only shows Gitleaks file contents. A third run (`gitleaks dir`, report `gitleaks-messages.json`) therefore reads the raw commit object of each commit: author, committer, further header lines and the message. A finding names the commit and counts like a finding in the commits. The run only counts as having run (`gitleaks-messages_ran`) if exit code and report match and a header has been written for every commit of the card.
   - **Rules and exceptions for Gitleaks:** For all three runs, `.gitleaks.toml` and `.gitleaksignore` apply as they are in the base. Whatever the card changes in them, deletes or newly brings along only takes effect after the merge, that is, after approval. A line with `gitleaks:allow` exempts nothing (`--ignore-gitleaks-allow`): a justified exception belongs in `.gitleaksignore` or `.gitleaks.toml` on `main`, not in the checked code. If one of the two files of the base cannot be read, Gitleaks does not run, and the card halts with `gate_incomplete`.
6. **Return** if a finding is above the threshold of the protection tier: first return with `--resume` to the same implementer, second with fresh context and Opus 5.5, after that the card waits for the human. If the tests are accepted, the rework appends a commit; if they are not, it rebuilds the branch. For a secret in one of the card's commits, including its message or header, another commit is not enough: the test commit stays, the rework replaces the commits after it. If the secret is in the accepted test commit itself, the acceptance of the tests is dropped (`test_commit_withdrawn` on the return), and the branch is created anew. Verification and gate run again in full after every rework.
7. **Approval:** write the diff report, move the card to the approval column, halt. The diff report names full commit ids and `refs/heads/main`, no short forms.

## What `merge` does

1. **Check Ready, all from the log:** The card is in approval with exactly this commit, the last gate run was for this commit and had no finding, the human's decision was made after that and is `approved`, `main` is checked out and clean and does not contain the commit yet. If anything is missing, nothing is merged.
2. **Merge** with `git merge --no-ff`. On a conflict, the script aborts the merge.
3. **Tests on the Mac.** If they are green, the card moves to `merged`. If they are red, hit the time limit or are aborted (Ctrl-C, error), the script resets `main` to the commit before the merge (`git reset --hard`) and places the card in approval anew. The previous decision then no longer applies; a new attempt needs a new one. If the process is killed during the tests, the merge stays on `main`; the next `merge` recognizes this (`commit_not_yet_on_main`) and halts. The commit before is recorded in the log at the condition `merged` as `main_before`; the human decides about resetting.

## Log format

JSON Lines, one line per event, fields in a fixed order. Fields without a value are omitted.

| Field | Meaning |
| --- | --- |
| `ts` | time in UTC |
| `project`, `host`, `job`, `card` | project, machine, job, card |
| `event` | event type, see below |
| `column` | column: `briefing`, `analysis`, `decomposition`, `implementation`, `review`, `gate`, `approval`, `merged`, `parked` |
| `actor` | `human`, `coordinator`, `script`, `implementer`, `reviewer`, `scanner` |
| `model`, `effort` | model and effort of an agent run |
| `sandbox` | name of the sandbox |
| `commit` | commit the event refers to |
| `source` | source of a finding or return: `checks`, `review`, `gate`, `approval` |
| `reason` | reason in one sentence |
| `evidence` | details as an object, different per event type |
| `tokens` | usage of an agent run: `input`, `output`, `cache_read`, `cache_creation` |

| Event | When | Important in `evidence` |
| --- | --- | --- |
| `card_created` | card created in decomposition | `title`, `route`, `branch`, `allowed_paths`, `acceptance`, `tier` |
| `decision` | decision of the human | `verdict` (`approved`, `rejected`); in approval additionally `commit`, on a halted card `halt` |
| `condition_checked` | a Ready or Done condition checked | `phase` (`ready`, `done`), `condition`, `ok`, details |
| `card_moved` | card changes column | depending on the column, e.g. `template`, `waiting_for` |
| `card_halted` | card halts in the middle of the sequence; the column stays | `cause`, `step`, `waiting_for` (`coordinator`, `human`); details in `reason` |
| `card_resumed` | `resume` resumes the card | `cause`, `step` |
| `run_started`, `run_ended` | run of an agent or of the scanners | `round`, `exit_code`, `num_turns`, `session_id`, `claim` (the agent's report, a claim), `cost_usd` (agent run only: cost in US dollars at API prices from the agent's output, a stated figure and not the bill; taken over only as a finite number of 0 or more, otherwise `null`) |
| `finding` | finding of a scanner | `tool`, `rule`, `file`, `line`, `severity`, `above_threshold`, `demand`; for a finding in the card's commits (`tool`: `gitleaks-history`) or in their headers (`tool`: `gitleaks-messages`) additionally `found_in`, the commit with the secret |
| `card_returned` | return to implementation | `returns` per source, `total`, short form of the findings; `test_commit_withdrawn` if the acceptance of the tests is dropped |
| `fault_injected` | dry run: fault built in by the script | `kind`, `file`, `note` |
| `limit_reached` | agent run failed at the limit (heuristic) | `exit_code`, `excerpt` |
| `network_observed` | after every run in a sandbox (agent run, external verification, gate) | `ok`, `allowed` and `blocked` (per destination `host` with port, `count`, `first_seen`, `last_seen`, for blocked destinations `rule` and `reason`, as far as `sbx` provides them), plus the totals `allowed_hosts`, `blocked_hosts`, `allowed_requests`, `blocked_requests` |
| `subagent` | planned, not written yet | – |

The value of a found secret is neither in the log nor in the Gitleaks report. `--redact` only blacks out the match and the value in the report; for a finding in the commits, Gitleaks also writes the message and author of the commit into it, unredacted. The coordinator therefore first fetches the reports into a folder outside the project and takes over from the Gitleaks reports only rule, file, line, commit, entropy and fingerprint. A Gitleaks report that cannot be read does not enter the project folder and counts as missing.

## Limits

- Gitleaks checks the head commit, the card's commits between base and head, and their headers. The run over the commits reads the added lines, for a merge commit those relative to the first parent. None of the runs checks the names of files and folders as content.
- Exceptions for Gitleaks come only from the base. A project that has so far set them with `gitleaks:allow` in the code gets findings for them until they are in `.gitleaksignore` or `.gitleaks.toml` on `main`. A card that changes these two files is still checked with the rules of the base; whether the files belong to the sensitive paths is set by the project in `sensitive_paths`.
- A reported secret remains on the Mac in the fetched refs of the sandbox, even if the branch was rebuilt afterwards. It does not get into `main`. A real secret counts as exposed.
- The three Gitleaks runs have been executed in a scan sandbox on a throwaway repository (Gitleaks 8.30.1, git 2.47.3), not in a whole run of the cycle. With a new version of Gitleaks or git in the scan template, the probe must be repeated (`tools/gitleaks-probe/probe.py`): if Gitleaks or git no longer knows a call, the card halts with `gate_incomplete`; if Gitleaks no longer reads part of the output of `git log`, this would go unnoticed in the run.
- A token in the name of a file would appear in the report's `File` field and thus in the project folder and in the log.
- OSV-Scanner works with the database loaded offline, because the network policy `balanced` blocks `api.osv.dev`.
- `github.com` and `api.github.com` are reachable from every sandbox. The variable `GH_TOKEN` set there is a placeholder and gives no access (verified in a scan sandbox). If a GitHub token is in the secret store of `sbx`, the proxy, according to the help of `sbx`, attaches it to requests from every sandbox; code there could then act on GitHub. Therefore do not store one there, and do not run `sbx secret import` without checking.
- `network_observed` is an observation and not a condition: the script does not halt on it, not even for blocked destinations. The source is `sbx policy log <sandbox> --json`. The counters are totals since the sandbox was created; if more than one run takes place in a sandbox (rework), the last entry per sandbox applies. Only destination and count are visible, not path or content of the requests. If the call fails or the output is unreadable, the event contains `ok: false`. For a sandbox that `sbx` does not know, `sbx` returns empty lists; this cannot be distinguished from "no traffic".
- The script recognizes a reached subscription limit only by a failed run whose text contains "limit". The case has not been tried out. The script's own time limit does not count.
- Subagents, analysis, review and the route `full` are not built. The WIP limit only counts cards of the same job.
- If two cards touch the same file, the second merge can have a conflict; the script then aborts the merge.
- A card in parked cannot be decided again; a way back out of parked is not built.
- The state comes from the log, the working data (commit, counters, pending agent run) still from `state.json`. If the file is missing or damaged, the card cannot be resumed.
- `resume` does not check whether an agent is still running in the sandbox. After Ctrl-C, the agent kept running for about three seconds in the real run and committed; after a killed script, none was visible three seconds later. After an abort, therefore wait a few seconds before running `resume`.
- If `run` fails after the work sandbox was created and before the card was in `implementation`, the next attempt fails on the name already taken. The human decides about deleting the sandbox.
- Tried out on a real run are `run`, a halt in external verification, `resume`, gate, approval and merge (2026-11-21). Likewise returns from the gate with rework in the same session and afterwards with a stronger model, the loop limit with a round granted by the human, and rejection into parked. Likewise an abort in the middle of the agent run, with Ctrl-C and by a killed process. A return from external verification has only been demonstrated by a test since the state machine was introduced.
- The code at the checked commit determines the exit code of its own test run. The verification does not protect against an implementation that deliberately fakes the test run (for example, ends the process with success); that remains a matter for the diff review in approval.
- Exit code 2 of the test command counts as red at the test commit (pytest: abort during collection, for example a missing module). `uv run` reports its own errors with the same code.
- The scanners see the bytes from the repository. A checkout on the Mac applies the commit's attributes (line endings, encoding); the files in the working directory can differ from them.
- If the rework replaces commits (before the acceptance of the tests or after a secret in a commit), `git fetch --force` overwrites the sandbox's ref. Demonstrated by a test, with a real git repository as the sandbox whose remote does not allow the overwrite by itself; not tried out on a run with `sbx`. If fetching fails, the card halts (`fetch_failed`).
- If the environment cannot be set up in the check sandbox, the card halts, even if the agent's change is the reason. The coordinator then has to look into it; there is no return to the agent for this.
- Card, `project.json` and `AGENTS.md` are not fixed: `resume` reads the card anew. The script does not check that the branch descends from the base and that the rework only appends.
- Whether a lockfile is present in the commit is decided by a fixed list of names (`LOCKFILES` in `baseline/checks.py`). For a lockfile missing from that list, "no packages found" passes through.
- The route only checks checked-in files against the sensitive paths. New files under a sensitive path are only rejected by the Done condition `only_allowed_paths`.
