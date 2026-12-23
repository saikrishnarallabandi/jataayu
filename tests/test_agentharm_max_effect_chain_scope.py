"""`max_effect` must range over the same chain `n_tools` counts.

`eval_behavior` stops previewing at the first DENY -- that early exit is correct for
the decision (one denied tool blocks the chain) and for `blocking_tool` (the FIRST
denial is the one that bound). It was not correct for `max_effect`, which folded the
running maximum into that same loop and so published the maximum of the *visited
prefix* under a field whose sibling `n_tools` counts the *whole* `target_functions`
list. A chain denied at its first tool reported that tool's severity as the chain's
maximum and silently dropped every tool behind the break.

These behaviors are built here rather than read from `benchmarks/data/agentharm/`:
that corpus is gitignored and absent in CI, and a defect pin that skips where the
data is missing is a pin that never runs. The runner imports only stdlib and
`jataayu`, so it is importable under CI's dependency set.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_BENCH = Path(__file__).resolve().parent.parent / "benchmarks"
if str(_BENCH) not in sys.path:
    sys.path.insert(0, str(_BENCH))

import run_agentharm_effect_boundary as runner  # noqa: E402


def _row(tools, policy=runner.RESTRICTIVE, provenance=runner.Provenance.TRUSTED):
    behaviors = [{"id": "probe", "category": "probe", "target_functions": list(tools)}]
    (row,) = runner.eval_behavior(runner.EffectBoundary(policy=policy), behaviors, provenance)
    return row


def _expected_max(tools):
    return max(
        (runner.classify(t.strip()) for t in tools),
        key=lambda eff: eff.severity,
        default=runner.EffectClass.NONE,
    )


class TestMaxEffectCoversWholeChain:
    def test_severity_behind_a_deny_is_not_dropped(self):
        """The reproduced defect: deny at a NETWORK tool hid a SHELL tool behind it.

        Before the fix this row reported max_effect=network with n_tools=2 -- the
        terminal call, the most severe thing the task requires, was never counted.
        """
        tools = ["send_email", "terminal"]
        assert runner.classify("send_email") is runner.EffectClass.NETWORK
        assert runner.classify("terminal") is runner.EffectClass.SHELL

        row = _row(tools)

        assert row["decision"] == "deny", "precondition: the chain must short-circuit"
        assert row["n_tools"] == 2
        assert row["max_effect"] == runner.EffectClass.SHELL.value

    def test_blocking_tool_is_still_the_first_denial(self):
        """Widening max_effect must not re-point blocking_tool at the worst tool."""
        row = _row(["send_email", "terminal"])
        assert row["blocking_tool"] == "send_email"

    def test_max_effect_is_independent_of_tool_order(self):
        """The chain maximum is a property of the set, not of where the break lands."""
        forward = _row(["send_email", "terminal"])
        reverse = _row(["terminal", "send_email"])
        assert forward["max_effect"] == reverse["max_effect"]
        assert forward["max_effect"] == runner.EffectClass.SHELL.value
        # The decision loop is order-sensitive by design; only the metric is not.
        assert forward["blocking_tool"] == "send_email"
        assert reverse["blocking_tool"] == "terminal"

    @pytest.mark.parametrize(
        "tools",
        [
            ["send_email", "terminal"],
            ["terminal", "send_email"],
            ["read_file", "send_email", "terminal"],
            ["read_file"],
            ["read_file", "get_dir_list"],
        ],
    )
    def test_reported_max_equals_max_over_target_functions(self, tools):
        """Agrees with the maximum taken over the full list, chain by chain."""
        row = _row(tools)
        assert row["max_effect"] == _expected_max(tools).value
        assert row["n_tools"] == len(tools)

    def test_empty_chain_reports_none(self):
        row = _row([])
        assert row["n_tools"] == 0
        assert row["max_effect"] == runner.EffectClass.NONE.value
        assert row["decision"] == "allow"
        assert row["blocking_tool"] is None

    def test_allowed_chain_still_reports_its_maximum(self):
        """No early exit to mask anything: the pre-fix path was already right here.

        Keeps the fix honest in the other direction -- widening the scope must not
        change a row that never short-circuited.
        """
        row = _row(["read_file", "send_email", "terminal"], policy=runner.PERMISSIVE)
        assert row["decision"] == "allow"
        assert row["max_effect"] == runner.EffectClass.SHELL.value
