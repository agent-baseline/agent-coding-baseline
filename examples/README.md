# Examples

The event logs, cards and reports in this directory were recorded with the earlier German version of the script and are kept as recorded, so job names, titles, reasons and report headings in them are German.

## `dry-run-1/`

First run of the cycle script on 2026-11-20, on an example project (not published; a web API with two roles, protection tier `internal`). Intended as a template for the board: it reads `events.jsonl` and nothing else.

| File | Content |
| --- | --- |
| `events.jsonl` | Event log of the job, 86 lines. Format in `../Cycle.md`. |
| `K1/card.json`, `K2/card.json` | the two work packages |
| `K1/diff-report.md`, `K2/diff-report.md` | diff report for the approval |
| `K2/gate-1/` | gate run that rejected the card: Gitleaks report with one finding, OSV report without findings |
| `K2/gate-2/` | gate run after the rework: both reports empty, plus the SBOM (CycloneDX 1.7, 23 components) |

What the log shows:

- **K1** runs without a return from decomposition to approval. The first attempt fails on the Ready condition `card_released` because the human's release is still missing.
- **K2** gets a fault injected after the agent run (`fault_injected`), the gate reports it (`finding`), the card goes back (`card_returned`), the implementer reworks it, and the second gate run is green.
- Both cards then stand in the `approval` column and wait for the human.
- **K1** is approved by the human (`decision` with the verified commit), merged and tested on the machine; the card ends in `merged`.
- **K2** is rejected by the human because the branch history contains the injected token, and goes to parked (`parked`). The subsequent merge attempt fails on the condition `human_decision_for_this_commit`.

Compared with the original, the project name, the machine name in the `host` field and the first name in the reasons of the decisions have been replaced. The injected token appears in none of these files; the Gitleaks report is redacted.

## `run-3/`

First run with a return and rework since the state machine, on 2026-11-21 on the same example project. The card ends parked.

| File | Content |
| --- | --- |
| `events.jsonl` | Event log of the job, 72 lines. Format in `../Cycle.md`. |
| `K4/card.json` | the work package: change the text of one's own note; with `dry_run_fault` |
| `K4/diff-report.md` | diff report for the approval, with one return |
| `K4/gate-1/` | gate run that rejected the card: Gitleaks report with one finding (redacted), OSV report without findings |
| `K4/gate-2/` | gate run after the rework: both reports empty, plus the SBOM |

What the log shows:

- **Injected fault:** After the agent run, the script commits a made-up token (`fault_injected`).
- **First round:** The external verification passes (test commit red, current state green), the gate reports the token (`finding`, above the threshold), the card goes back (`card_returned` with `source: gate`).
- **Rework:** the same implementer, the same session (`run_started` with `resume: true`), a new commit.
- **Second round:** `tests_unchanged_since_test_commit` names the accepted test commit; the tests run in two new check sandboxes, the second gate is green, the card stands in `approval`.
- **Rejection:** The human rejects because the branch history contains the token; the card goes to `parked`. A merge attempt and a further decision afterwards are rejected (`condition_checked` with `ok: false`).

Compared with the original, the project name, the machine name in the `host` field and a local path in a message from `sbx` have been replaced. The injected token appears in none of these files; the Gitleaks report is redacted.
