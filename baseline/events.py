"""Event log: JSON Lines, append-only, one line per event.

The log is the interface between workflow and board. Field names and event
types are therefore in English. It is written only on the Mac side, from
observed facts. What an agent reports is recorded as a claim under
``evidence.claim``.
"""

from __future__ import annotations

import json
import os
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# Order of the fields in every line (contract from Workflow.md).
FIELDS = (
    "ts", "project", "host", "job", "card", "event", "column", "actor",
    "model", "effort", "sandbox", "commit", "source", "reason", "evidence",
    "tokens",
)

EVENTS = frozenset({
    "card_created", "card_moved", "card_returned", "condition_checked",
    "run_started", "run_ended", "subagent", "finding", "decision",
    "limit_reached",
    # Added during the build: the dry run injects a fault. The event records
    # that the fault comes from the script and not from the agent.
    "fault_injected",
    # Added with the state machine: the card halts in the middle of the cycle
    # and is later resumed at the named step. The column stays.
    "card_halted", "card_resumed",
    # Added on 2026-11-21: network destinations a sandbox contacted,
    # allowed and blocked, from `sbx policy log`.
    "network_observed",
})

_FIXED = ("ts", "project", "host", "job", "event")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EventLog:
    def __init__(
        self,
        path: os.PathLike | str,
        project: str,
        job: str,
        host: str | None = None,
        clock: Callable[[], str] = utc_now,
    ) -> None:
        self.path = Path(path)
        self.project = project
        self.job = job
        self.host = host or socket.gethostname().split(".")[0]
        self._clock = clock

    def write(self, event: str, **fields: Any) -> dict:
        if event not in EVENTS:
            raise ValueError(f"unknown event type: {event}")
        for name in fields:
            if name in _FIXED:
                raise ValueError(f"field is set by the log: {name}")
            if name not in FIELDS:
                raise ValueError(f"unknown field: {name}")
        values = {
            "ts": self._clock(),
            "project": self.project,
            "host": self.host,
            "job": self.job,
            "event": event,
            **{k: v for k, v in fields.items() if v is not None},
        }
        record = {k: values[k] for k in FIELDS if k in values}
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return record

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        with open(self.path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]
