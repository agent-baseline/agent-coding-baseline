"""`cost_usd` in `run_ended`: the cost figure from the agent's output.

The value is a claim of the agent, not an observation. It goes into the log only
as a finite number from 0 upwards; everything else becomes ``None``.
"""

import json

import pytest

from helpers import Sandboxes, make_cycle, release
from baseline.cycle import Result


@pytest.fixture
def c(tmp_path):
    cycle = make_cycle(tmp_path)
    release(cycle)
    return cycle


def reply(**fields) -> Result:
    """Output of an agent run as in ``helpers.Sandboxes``, with additional fields."""
    done = {"result": "done", "session_id": "s1", "usage": {"input_tokens": 1}, **fields}
    return Result(0, json.dumps(done), "")


def agent_run_ended(cycle) -> dict:
    """``evidence`` of the card's first finished agent run."""
    runs = [e for e in cycle.events("K1", "run_ended") if e["actor"] == "implementer"]
    return runs[0]["evidence"]


def test_the_cost_reported_by_the_agent_is_logged(c):
    Sandboxes(c).agent = [reply(total_cost_usd=0.4321)]
    c.run("K1")
    assert agent_run_ended(c)["cost_usd"] == 0.4321


def test_a_cost_of_zero_is_a_number_and_stays(c):
    Sandboxes(c).agent = [reply(total_cost_usd=0)]
    c.run("K1")
    assert agent_run_ended(c)["cost_usd"] == 0


def test_a_run_without_a_cost_has_none(c):
    Sandboxes(c)
    c.run("K1")
    assert agent_run_ended(c)["cost_usd"] is None


@pytest.mark.parametrize(
    "value",
    ["0.43", "a lot", True, [0.43], {"usd": 0.43}, -1, float("nan"), float("inf")],
    ids=["text-number", "text", "bool", "list", "object", "negative", "nan", "infinite"],
)
def test_only_a_finite_number_from_zero_is_taken_over(c, value):
    Sandboxes(c).agent = [reply(total_cost_usd=value)]
    c.run("K1")
    assert agent_run_ended(c)["cost_usd"] is None


def test_the_protocol_stays_strict_json_with_an_odd_cost(c):
    """NaN and Infinity are not JSON; a board in the browser could not read the line."""
    Sandboxes(c).agent = [reply(total_cost_usd=float("nan"))]
    c.run("K1")

    def refuse(name):
        raise ValueError(name)

    for line in c.log.path.read_text().splitlines():
        json.loads(line, parse_constant=refuse)
