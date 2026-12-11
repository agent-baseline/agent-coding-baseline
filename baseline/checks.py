"""Checks without side effects: paths, commits, thresholds, scanner reports."""

from __future__ import annotations

import json
import re
from typing import Iterable, Sequence

SEVERITIES = ("low", "medium", "high", "critical")

# The tier sets the threshold, not the scope (Concept.md, principle 4).
TIER_THRESHOLD = {"hobby": "critical", "internal": "high", "public": "high"}


def _pattern_to_regex(pattern: str) -> re.Pattern:
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def path_matches(path: str, patterns: Iterable[str]) -> bool:
    return any(_pattern_to_regex(p).match(path) for p in patterns)


def outside_allowed(
    changed: Iterable[str], allowed: Sequence[str], sensitive: Sequence[str] = ()
) -> list[str]:
    """Changed paths that are not allowed. Sensitive paths always stay blocked."""
    return [
        p for p in changed
        if not path_matches(p, allowed) or path_matches(p, sensitive)
    ]


def first_commit_is_test_only(
    commits: Sequence[Sequence[str]], test_patterns: Sequence[str]
) -> bool:
    """Two commits per package: the first changes only tests, the implementation follows."""
    if len(commits) < 2 or not commits[0]:
        return False
    return all(path_matches(p, test_patterns) for p in commits[0])


BUILT_ROUTES = ("short",)

# Files from which the OSV scanner reads packages. If one of them is in the tree,
# "no packages found" is not a valid result.
LOCKFILES = frozenset({
    "uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "requirements.txt",
    "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock",
    "Cargo.lock", "go.mod", "Gemfile.lock", "composer.lock", "gradle.lockfile",
})


def route_problem(
    route: str, tier: str, allowed: Sequence[str], sensitive: Sequence[str],
    tracked: Iterable[str] = (),
) -> str | None:
    """Why the card may not start with this route; None if it may.

    `short` applies only to packages without sensitive paths at `hobby` and `internal`
    (Workflow.md, Route). A route that is not built does not start.
    """
    if route not in BUILT_ROUTES:
        return f"route {route!r} is not built"
    if tier == "public":
        return "route short is not allowed for tier public"
    hit = sorted(p for p in tracked if path_matches(p, allowed) and path_matches(p, sensitive))
    if hit:
        return f"allowed paths cover sensitive paths: {', '.join(hit[:5])}"
    return None


_CARD_TEXT = ("id", "title", "route", "branch", "model", "effort", "task")
_CARD_LISTS = ("allowed_paths", "test_paths", "acceptance")
_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*\Z")


def branch_problem(name: str) -> str | None:
    """The card's branch appears in git refs, in shell commands in the sandbox and in the job
    for the agent. Only a plain name is therefore allowed: letters, digits, `.`, `_`, `-`,
    parts separated by `/`, each part starting with a letter or digit."""
    if not _BRANCH.match(name):
        return (f"branch {name!r} is not a plain branch name "
                "(letters, digits, '.', '_', '-', parts separated by '/')")
    if ".." in name or any(part.endswith((".", ".lock")) for part in name.split("/")):
        return f"branch {name!r} is not a valid git ref name"
    return None


def card_problems(card, card_id: str) -> list[str]:
    """What is missing from the card or does not fit. A card with gaps does not start."""
    if not isinstance(card, dict):
        return ["card is not a JSON object"]
    problems = []
    for name in _CARD_TEXT:
        if not isinstance(card.get(name), str) or not card[name].strip():
            problems.append(f"{name} missing or empty")
    for name in _CARD_LISTS:
        value = card.get(name)
        if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
            problems.append(f"{name} missing, empty or not a list of strings")
    if isinstance(card.get("id"), str) and card["id"] != card_id:
        problems.append(f"id {card['id']!r} does not match the file name {card_id!r}")
    if isinstance(card.get("branch"), str) and card["branch"].strip():
        problem = branch_problem(card["branch"])
        if problem:
            problems.append(problem)
    return problems


def tests_ran(result: dict) -> bool:
    """The test command ran for this commit and delivered a verdict.

    Did not run: no result, tree or environment not set up (`sync` not 0), or an exit
    code from the shell instead of the test command (126 not executable, 127 not found,
    128 and above terminated by a signal).
    """
    return result.get("sync") == 0 and isinstance(result.get("pytest"), int) and 0 <= result["pytest"] < 126


def has_lockfile(paths: Iterable[str]) -> bool:
    return any(p.rsplit("/", 1)[-1] in LOCKFILES for p in paths)


def scan_consistent(
    exit_code: int | None, findings: list | None, *,
    no_packages_code: int | None = None, packages_expected: bool = False,
) -> bool:
    """A scanner's exit code and report must agree.

    `findings` is the list of findings read, or None if the report is missing
    or unreadable. 0 = nothing found, 1 = findings. If the scanner reports
    findings but the report contains none, it counts as not having run.
    """
    if exit_code == 0:
        return findings is not None
    if exit_code == 1:
        return bool(findings)
    if no_packages_code is not None and exit_code == no_packages_code:
        return not packages_expected
    return False


def above_threshold(severity: str, tier: str) -> bool:
    threshold = TIER_THRESHOLD[tier]
    if severity not in SEVERITIES:
        severity = "high"  # unknown severity counts as high, to be safe
    return SEVERITIES.index(severity) >= SEVERITIES.index(threshold)


def severity_from_score(score) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    return "low"


def _load(text: str):
    text = (text or "").strip()
    if not text:
        return None
    return json.loads(text)


_GITLEAKS_SCOPES = {
    "tree": ("gitleaks", "",
             "Remove the secret from the code and read the value from an environment variable. "
             "A real secret counts as exposed and must be replaced."),
    "commits": ("gitleaks-history", " (in a commit of the card, even if the tree no longer contains it)",
                "Replace the branch's commits so that none contains the secret. "
                "Another commit that only removes it is not enough. A real "
                "secret counts as exposed and must be replaced."),
    "messages": ("gitleaks-messages", " (in the header or message of a commit of the card)",
                 "Replace the commit so that neither its message nor the author and committer "
                 "details contain the secret. Another commit does not fix this. A real "
                 "secret counts as exposed and must be replaced."),
}


def _gitleaks(report: str, scope: str) -> list[dict]:
    tool, where, demand = _GITLEAKS_SCOPES[scope]
    findings = []
    for item in _load(report) or []:
        finding = {
            "tool": tool,
            "rule": item.get("RuleID", ""),
            "file": item.get("File", ""),
            "line": item.get("StartLine"),
            "severity": "critical",
            "risk": item.get("Description", "Secret in the code") + where,
            "demand": demand,
        }
        if scope == "commits":
            finding["found_in"] = item.get("Commit", "")
        if scope == "messages":
            # One file per commit, named after the commit; the line counts in the raw commit object.
            finding.update(found_in=finding["file"].rsplit("/", 1)[-1],
                           file="(header or message of the commit)", line=None)
        findings.append(finding)
    return findings


# Fields of a Gitleaks finding that carry no text from the checked code or from a commit.
# Not included: `Match` and `Secret` (redacted with `--redact`) and the commit's `Message`,
# `Author`, `Email` and `Date`, which `--redact` does not redact.
_GITLEAKS_SAFE_FIELDS = ("RuleID", "Description", "File", "SymlinkFile", "StartLine", "EndLine",
                         "StartColumn", "EndColumn", "Commit", "Entropy", "Tags", "Fingerprint")


def gitleaks_report_without_text(report: str) -> str | None:
    """The report with only the fields allowed into the project folder; None if it is unreadable."""
    try:
        items = json.loads(report)
    except json.JSONDecodeError:
        return None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        return None
    kept = [{k: item[k] for k in _GITLEAKS_SAFE_FIELDS if k in item} for item in items]
    return json.dumps(kept, indent=1, ensure_ascii=False) + "\n"


def parse_gitleaks(report: str, history: bool = False) -> list[dict]:
    """A secret in the code is above the threshold in every tier. The value is not copied.

    With `history` the report comes from the run over the card's commits. The finding
    then names the commit (`found_in`), and another commit does not fix it: the secret
    would stay in the history and reach `main` with the merge."""
    return _gitleaks(report, "commits" if history else "tree")


def parse_gitleaks_messages(report: str) -> list[dict]:
    """Report of the run over the commit headers: one file per commit, named after the commit.

    It contains the raw commit object, i.e. author, committer, other header lines and the
    message. The finding names the commit (`found_in`) and counts like one in the history."""
    return _gitleaks(report, "messages")


def parse_osv(report: str) -> list[dict]:
    """One finding per vulnerability group. Malicious package entries (MAL-…) are always critical."""
    findings = []
    data = _load(report) or {}
    for result in data.get("results") or []:
        source = (result.get("source") or {}).get("path", "")
        lockfile = source.rsplit("/", 1)[-1]
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            summaries = {v.get("id"): v.get("summary", "") for v in pkg.get("vulnerabilities") or []}
            for group in pkg.get("groups") or []:
                ids = group.get("ids") or []
                if not ids:
                    continue
                malware = any(i.startswith("MAL-") for i in ids)
                severity = "critical" if malware else severity_from_score(group.get("max_severity"))
                name, version = info.get("name", "?"), info.get("version", "?")
                summary = next((summaries[i] for i in ids if summaries.get(i)), "")
                findings.append({
                    "tool": "osv-scanner",
                    "rule": ids[0],
                    "file": lockfile,
                    "line": None,
                    "severity": severity,
                    "risk": f"{name} {version} ({info.get('ecosystem', '?')}): {summary}".rstrip(": "),
                    "demand": "Remove the package and clarify its origin." if malware
                              else "Upgrade to a version without this vulnerability "
                                   "or have the human set the exception with a justification.",
                })
    return findings


_NET_KEYS = ("host", "count", "proxy_type", "rule", "reason", "first_seen", "last_seen")


def parse_policy_log(report: str, sandbox: str) -> dict:
    """Output of ``sbx policy log --json`` narrowed to one sandbox.

    Returns ``{"allowed": [...], "blocked": [...]}``, one destination per entry
    (``host`` with port) with its counter, sorted by ``host``. The counters are
    totals since the sandbox was created. An unreadable report is a
    ``ValueError``: no report does not mean "no traffic".
    """
    try:
        data = json.loads(report)
    except json.JSONDecodeError as exc:
        raise ValueError(f"network log is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("network log is not an object")
    result = {}
    for kind in ("allowed", "blocked"):
        entries = data.get(kind) or []
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise ValueError(f"network log: {kind} is not a list of entries")
        cleaned = []
        for e in entries:
            if e.get("sandbox_id") != sandbox:
                continue
            entry = {k: e[k] for k in _NET_KEYS if e.get(k) not in (None, "")}
            try:
                # The counter is summed; a value that is not a number makes the report unreadable.
                entry["count"] = int(e.get("count") or 0)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"network log: counter is not a number ({e.get('count')!r})") from exc
            cleaned.append(entry)
        result[kind] = sorted(cleaned, key=lambda e: str(e.get("host", "")))
    return result
