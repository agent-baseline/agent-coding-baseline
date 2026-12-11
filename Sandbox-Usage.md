# Working with sandboxes: a reminder

As of 2026-11-20 · `sbx` 0.54.0 · templates `baseline-claude:2026-11-18-3` and `baseline-scan:2026-11-20` · tried out on a pilot project and on an example project

## When to use a sandbox

| Work | Where |
| --- | --- |
| Interactive, you read along and confirm | directly on the Mac (app or CLI), as before |
| Autonomous without questions, third-party code, many new dependencies | sandbox |
| Xcode, Bluetooth, USB, Metal | does not work in the sandbox, stays on the Mac |
| Rust, Python packages without a prebuilt wheel | does not work with the current template (`gcc`, `cargo` are missing, `crates.io` is blocked) |

## Prerequisites

- The project is a Git repository.
- The current state is committed. The sandbox works on a clone and sees only what is checked in as its working state.
- There are no secrets in the project directory. The sandbox can read the whole directory, including `.env`.
- Whatever the agent in the sandbox needs to know is in the project's checked-in `CLAUDE.md` or in the job. A `CLAUDE.md` above the project directory does not arrive there.

## The procedure

Name of the sandbox: `<project>-<keyword>`, for example `myproject-search`.

**1. Create**

```bash
sbx create --clone --pull never -t baseline-claude:2026-11-18-3 --name <job> claude <project-path>
```

The new sandbox carries the Claude Code version from the day the template was built. If needed, update it right away (see "Keeping Claude Code up to date"):

```bash
sbx exec <job> claude update
```

**2. Let it work**, interactively in the terminal:

```bash
sbx run --name <job>
```

or without dialog, with a finished job:

```bash
sbx exec <job> sh -c 'cd <project-path> && claude --dangerously-skip-permissions -p "<job text>"'
```

The job should contain: branch name, "commit, do not push", and for Python "create the environment with `uv venv ~/venv`".

**3. Fetch**, in the project directory on the Mac, while the sandbox is running:

```bash
git fetch sandbox-<job>
```

```bash
git diff main sandbox-<job>/<branch>
```

**4. Verify and take over.** The commit is an external contribution. With the current template it carries the author `agent <agent@…docker.internal>`; with the old template it carried your name. Look in particular at:

- `.claude/`, Git hooks, CI workflows
- scripts in `package.json`, `Makefile`, build files
- new or changed dependencies and lockfiles
- new binary files

Then merge and push from the Mac. Nothing is ever pushed from the sandbox.

**5. Delete**

```bash
sbx rm --force <job>
```

## Two ways to drive it

**Through Claude in the app.** You give the job in the chat, for example: "Do X for this project in a sandbox and show me the diff." Claude on the Mac creates the sandbox, hands over the job, fetches the commit and shows you the change. You decide on the merge. Suitable for clearly scoped jobs.

**Yourself in the terminal.** You create the sandbox and connect with `sbx run --name <job>`. Suitable when you want to work in dialog with the agent in the sandbox. The app's terminal panel is enough for that.

## Model

- Claude Code in the sandbox uses Sonnet 5.5 by default.
- Fable without dialog: append `--model claude-fable-5-2` to the `claude` call (tried out).
- Fable in dialog: choose `/model` in the session, or at startup `sbx run --name <job> -- --model claude-fable-5-2` (according to the help, not tried out).
- Permanent default: according to the documentation, `model` and `effortLevel` can be set in the project's checked-in `.claude/settings.json`; `--model` on the call takes precedence (not tried out). Nothing persists in the sandbox's `~/.claude/settings.json`; `sbx` rewrites the file every time a sandbox is created.

## Keeping Claude Code up to date

Tried out on 2026-11-19 on a work sandbox, update from 2.1.327 to 2.1.328.

- **The version is frozen in the template.** Claude Code is a native binary under `~/.local/share/claude/versions/`. It comes from Docker's standard image; `sandbox-template-build.sh` does not change it. Every new sandbox starts with the state from the day the template was built.
- **In headless operation no update arrives by itself.** A run with `claude -p` did not load the available version. Whether an interactive session (`sbx run`) updates itself has not been tried out.
- **Updating takes one command**, in a new sandbox as well as in an existing one:

```bash
sbx exec <job> claude update
```

- **Nothing is lost in the process.** The `balanced` policy lets the download through (about 370 MB). The new version survives stopping and restarting the sandbox; sessions, settings and clone remain untouched. The warning "config install method is 'unknown'" does no harm.
- **No rebuild for an update.** A sandbox lives as long as its job, even over days or weeks. At the start of a working day the command above is enough. Rebuilding the template is only worthwhile after an `sbx` update or if new sandboxes should start up to date without loading an update.
- **Channel.** The default is `latest`. According to the documentation there is also `stable`, about a week old (on 2026-11-19: 2.1.311 versus 2.1.328), set with `"autoUpdatesChannel": "stable"` in a `settings.json`; `claude update` respects the channel. This fits the cooldown of seven days. Not tried out, nor for the case that the template already ships a newer version than `stable`.

## What is lost on deletion

| What | Where it is | After `sbx rm` |
| --- | --- | --- |
| Session history | `~/.claude/projects/<project-dir>/<session_id>.jsonl` in the sandbox | gone; copy it out beforehand if the session is to continue |
| Auto memory | `~/.claude/projects/<project-dir>/memory/` in the sandbox | gone; in the pilot the directory stayed empty |
| User settings | `~/.claude/settings.json`, `~/.claude.json` in the sandbox | gone; `sbx` rewrites them on creation |
| Python environment, caches | `~/venv`, `~/.cache` | gone; rebuilt in seconds |
| Commits not fetched | clone in the sandbox | gone; run `git fetch` beforehand |
| Project rules and settings | checked-in `CLAUDE.md` and `.claude/` | remain |
| Login, network policy | proxy and `sbx` on the Mac | remain |

`<project-dir>` is the project path with every character other than letters and digits replaced by `-`, for example `-Users-me-Projects-myproject`.

**Taking a session to a new sandbox** (tried out with a small session under the same Claude Code version):

```bash
sbx cp <old>:/home/agent/.claude/projects/<project-dir>/<session_id>.jsonl <storage>/
```

```bash
sbx exec <new> sh -c 'mkdir -p ~/.claude/projects/<project-dir>'
```

```bash
sbx cp <storage>/<session_id>.jsonl <new>:/home/agent/.claude/projects/<project-dir>/
```

```bash
sbx exec <new> sh -c 'sudo chown agent:agent ~/.claude/projects/<project-dir>/*.jsonl'
```

Then resume in the new sandbox from the same working directory as before with `--resume <session_id>`. Without the `chown` the file belongs to the wrong user, and Claude Code reports "No conversation found".

Session history and memory from a sandbox are text written by the agent. Like commits, they count as external contributions: do not place them unchecked in `~/.claude` on the Mac.

## Pitfalls

- **Fetching only while the sandbox is running.** After `sbx stop` the remote is missing. `sbx exec <job> true` starts it again.
- **The sandbox stops by itself when nothing is running any more.** The refs `sandbox-<job>/…` then disappear as well. The fetched state remains under `refs/sandboxes/<job>/<branch>`; use this name for the diff or create a local branch right away: `git branch <branch> refs/sandboxes/<job>/<branch>`.
- **Several rounds with the same agent:** start the first call with `--output-format json`, note the `session_id` and send follow-up jobs with `--resume <session_id>`. This way the agent keeps the context.
- **`sbx rm` deletes the clone and the session history.** Fetch beforehand. Fetched branches remain under `refs/sandboxes/<job>/`; the session can no longer be resumed with `--resume` afterwards (see "What is lost on deletion").
- **Login expired** ("OAuth session expired"): `/login` once in any sandbox; it then applies to all.
- **A host is blocked** (response 403): `sbx policy log` shows what was blocked. Grant exceptions deliberately and, where possible, only for the one sandbox.
- **After an `sbx` update** rebuild the template and update the tag: in `baseline/cycle.py` (`WORK_TEMPLATE`) and `Cycle.md`:

```bash
tools/sandbox-template-build.sh <tag>
```

- **Several sandboxes** for the same project at the same time are possible; each has its own clone and its own remote.

## Scan template and cycle script

Tried out on 2026-11-20 on an example project.

- **Scan template** `baseline-scan:2026-11-20`: Gitleaks, OSV-Scanner and Syft on the standard image of the `shell` agent, without Claude Code. Built with `tools/scan-template-build.sh` in this project. A sandbox from it:

```bash
sbx create --clone --pull never -t baseline-scan:2026-11-20 --name <name> shell <project-path>
```

- **Bringing a fetched commit into the scan sandbox:** The project directory is readable there under `/run/sandbox/source`, including `.git` and the fetched commits. `git -c safe.directory='*' --git-dir=/run/sandbox/source/.git archive <commit> | tar -x -C ~/scan` places exactly this state.
- **The OSV-Scanner needs offline mode** (`--offline-vulnerabilities --download-offline-databases`) because the `balanced` policy blocks `api.osv.dev`. Downloading the database takes a few seconds.
- **Passing a command with arguments:** `sbx exec -w <project-path> <job> claude … -p "<job text>"` saves the quoting of `sh -c`.
- **The whole procedure as a script:** `python3 -m baseline run …`, see `Cycle.md`. The script creates one work sandbox per card and fresh check and scan sandboxes. `cleanup` deletes only the check and scan sandboxes.

## Looking things up

```bash
sbx ls
```

```bash
sbx template ls
```

```bash
sbx exec <job> claude --version
```

Background and measurements are in `Concept.md` (Layer 1).
