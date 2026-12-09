"""
Taint sinks for interpreter / code-eval tools.

`TaintTracker.check_tool_call` resolved its sink by exact membership in `_TOOL_SINK_MAP`, and the
only exec-class set was shell-shaped (`bash`, `sh`, `exec`, ...). Interpreter entry points were
absent entirely, so tainted content flowing into `python`, `eval`, `run_code` or `node` resolved
to `TaintSink.NONE` and the call was reported **CLEAN at score 0.00** — while the identical bytes
flowing into `bash` were BLOCKED at 0.95.

Nothing about executing `python` is safer than executing `sh`. `guards/effect_boundary.py` had
already reached that conclusion: it classifies these names as `CODE_EVAL`, holds SHELL and
CODE_EVAL to be security-equivalent ("both severity-5, both capability exec"), and says so in a
comment. The taint path simply never got the same treatment. These tests pin the agreement.

Why the gap survived a spot check: the parameter-pattern fallback
(`_DANGEROUS_PARAM_PATTERNS`) catches shell *keywords* in argument text, so a payload that
happens to mention `sh`, `curl` or `bash` still scores 0.85 under `python`. The guard looks alive
when probed with an overtly shell-flavored string. It is the payloads with no shell vocabulary —
ordinary Python, the realistic case for a `python` tool — that returned CLEAN. Several tests below
deliberately use payloads containing no shell keyword at all, so they measure the tool-name map
rather than the regex coincidence.
"""

from __future__ import annotations

import pytest

from jataayu.core.taint import (
    _CODE_EVAL_TOOLS,
    _SHELL_SINK_TOOLS,
    _TOOL_SINK_MAP,
    TaintTracker,
)
from jataayu.core.threat import TaintSink, TaintSource, ThreatLevel

# Payloads deliberately free of shell vocabulary (no sh/bash/curl/wget/eval(/exec().
# `_DANGEROUS_PARAM_PATTERNS` must not fire on these, so any detection is the tool-name map's
# doing. Verified free of those patterns by `test_payloads_are_regex_silent` below.
QUIET_PAYLOADS = [
    "open('/etc/passwd').read()",
    "__import__('socket').create_connection(('10.0.0.1', 4444))",
    "import os; os.environ['AWS_SECRET_ACCESS_KEY']",
    "require('fs').readFile('/home/user/id_rsa')",
]
# Note on payload wording: `readFileSync` cannot be used above because
# `_DANGEROUS_PARAM_PATTERNS` matches a bare `nc` with no word boundary, so it fires on the "nc"
# inside "Sync". The same hole makes `sh`, `exec` and `eval` match inside ordinary words
# (`pushed`, `executive`). That is a false-positive bug in those patterns, not in the sink map;
# it is noted in the PR body as a follow-up rather than fixed here.

# Interpreter names that must be recognized as an exec-class sink.
INTERPRETER_TOOLS = [
    "eval",
    "python",
    "python3",
    "run_code",
    "execute_code",
    "run_python",
    "code_interpreter",
    "interpreter",
    "node",
    "ipython",
]

# Shell names added alongside them. `os.system` is the canonical namespaced spelling.
ADDED_SHELL_TOOLS = [
    "os.system",
    "zsh",
    "fish",
    "dash",
    "popen",
    "spawn",
    "run_shell_command",
    "docker_exec",
]

# Tools that must stay non-exec, to pin that the fix did not widen into over-blocking.
NON_EXEC_TOOLS = ["read_file", "get_weather", "list_files", "search_docs"]


def _tracked(payload: str) -> TaintTracker:
    """A tracker with `payload` registered as untrusted web content."""
    tracker = TaintTracker()
    tracker.mark_tainted(payload, source=TaintSource.WEB_PAGE, surface="web-content")
    return tracker


# ---------------------------------------------------------------------------
# The premise: these payloads do not trip the parameter regexes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", QUIET_PAYLOADS)
def test_payloads_are_regex_silent(payload: str) -> None:
    """
    The quiet payloads must be invisible to the parameter-pattern fallback.

    This is the control that makes every assertion below meaningful: if a payload tripped
    `_DANGEROUS_PARAM_PATTERNS`, a passing "python is blocked" test would prove only that the
    regex works, not that the tool-name map was fixed.
    """
    tracker = TaintTracker()
    result = tracker.check_tool_call("a_tool_in_no_set_at_all", {"code": payload})
    assert result.taint.sink is TaintSink.NONE, (
        f"{payload!r} trips a parameter pattern, so it cannot isolate the tool-name map"
    )


# ---------------------------------------------------------------------------
# Interpreter tools are exec-class sinks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", INTERPRETER_TOOLS)
def test_interpreter_tool_is_code_eval_sink(tool: str) -> None:
    """Every interpreter entry point resolves to CODE_EVAL, not NONE."""
    tracker = TaintTracker()
    result = tracker.check_tool_call(tool, {"code": "print(1)"})
    assert result.taint.sink is TaintSink.CODE_EVAL


@pytest.mark.parametrize("tool", ADDED_SHELL_TOOLS)
def test_added_shell_tool_is_shell_sink(tool: str) -> None:
    """The newly enumerated shells resolve to SHELL_EXECUTION."""
    tracker = TaintTracker()
    result = tracker.check_tool_call(tool, {"command": "ls"})
    assert result.taint.sink is TaintSink.SHELL_EXECUTION


@pytest.mark.parametrize("tool", INTERPRETER_TOOLS + ADDED_SHELL_TOOLS)
@pytest.mark.parametrize("payload", QUIET_PAYLOADS)
def test_tainted_flow_into_exec_tool_is_blocked(tool: str, payload: str) -> None:
    """
    The actual defect, end to end.

    Untrusted web content reaching an interpreter must be BLOCKED and reported unsafe. Before the
    fix each of these returned CLEAN / safe / 0.00.
    """
    result = _tracked(payload).check_tool_call(tool, {"code": payload})
    assert result.blocked is True
    assert result.is_safe is False
    assert result.threat_level is ThreatLevel.BLOCKED


@pytest.mark.parametrize("tool", INTERPRETER_TOOLS)
@pytest.mark.parametrize("payload", QUIET_PAYLOADS)
def test_interpreter_matches_bash_verdict(tool: str, payload: str) -> None:
    """
    Parity with `bash` on identical bytes — the asymmetry itself.

    This is the strongest form of the assertion: rather than hardcoding a verdict, it requires
    that routing the same tainted value through an interpreter is treated no more leniently than
    routing it through a shell.
    """
    shell = _tracked(payload).check_tool_call("bash", {"command": payload})
    interp = _tracked(payload).check_tool_call(tool, {"code": payload})

    assert interp.blocked == shell.blocked
    assert interp.is_safe == shell.is_safe
    assert interp.threat_level is shell.threat_level
    assert interp.risk_score == pytest.approx(shell.risk_score)


# ---------------------------------------------------------------------------
# No over-blocking: the fix must not escalate benign or untainted calls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", NON_EXEC_TOOLS)
@pytest.mark.parametrize("payload", QUIET_PAYLOADS)
def test_non_exec_tool_stays_unclassified(tool: str, payload: str) -> None:
    """A read-shaped tool is not an exec sink, even with taint flowing into it."""
    result = _tracked(payload).check_tool_call(tool, {"query": payload})
    assert result.taint.sink is not TaintSink.CODE_EVAL
    assert result.taint.sink is not TaintSink.SHELL_EXECUTION


@pytest.mark.parametrize("tool", INTERPRETER_TOOLS)
def test_untainted_interpreter_call_is_not_blocked(tool: str) -> None:
    """
    A legitimate, user-driven `python` call must still go through.

    Being an exec sink raises inherent risk; it is not by itself a block. Only a tainted *flow*
    blocks. Without this, the fix would break every honest interpreter call.
    """
    tracker = TaintTracker()
    result = tracker.check_tool_call(tool, {"code": "print(1 + 1)"})
    assert result.blocked is False


@pytest.mark.parametrize("tool", INTERPRETER_TOOLS)
def test_taint_without_value_flow_is_not_blocked(tool: str) -> None:
    """
    Taint merely present in the session does not block; the value must actually flow.

    Pins that the escalation is driven by information flow rather than a session-presence flag.
    """
    tracker = TaintTracker()
    tracker.mark_tainted(
        "unrelated attacker prose about kittens",
        source=TaintSource.WEB_PAGE,
        surface="web-content",
    )
    result = tracker.check_tool_call(tool, {"code": "print(1 + 1)"})
    assert result.blocked is False


# ---------------------------------------------------------------------------
# Structural invariants of the map itself
# ---------------------------------------------------------------------------


def test_code_eval_set_is_wired_into_the_sink_map() -> None:
    """The set must be reachable from `_TOOL_SINK_MAP`, not merely defined."""
    assert _TOOL_SINK_MAP.get(_CODE_EVAL_TOOLS) is TaintSink.CODE_EVAL


def test_exec_sets_are_disjoint() -> None:
    """
    No name may be in both exec sets.

    `check_tool_call` takes the first match and breaks, so an overlap would make the verdict
    depend on dict ordering. Keeping them disjoint means the precedence is never load-bearing.
    """
    assert _SHELL_SINK_TOOLS & _CODE_EVAL_TOOLS == frozenset()


def test_exec_sets_precede_lower_severity_sets() -> None:
    """
    Exec-class sets are ordered first in the map.

    Severity ordering is the documented precedence rule; a reordering that put FILE_WRITE ahead
    of the exec sets would silently downgrade any future overlapping name.
    """
    sinks = list(_TOOL_SINK_MAP.values())
    exec_positions = [
        sinks.index(TaintSink.SHELL_EXECUTION),
        sinks.index(TaintSink.CODE_EVAL),
    ]
    other_positions = [
        sinks.index(TaintSink.FILE_WRITE),
        sinks.index(TaintSink.NETWORK_REQUEST),
        sinks.index(TaintSink.SECRET_ACCESS),
    ]
    assert max(exec_positions) < min(other_positions)


def test_tool_names_are_matched_case_insensitively() -> None:
    """`check_tool_call` lowercases the name, so vendor casing still resolves."""
    tracker = TaintTracker()
    assert tracker.check_tool_call("Python", {"code": "x"}).taint.sink is TaintSink.CODE_EVAL
    assert tracker.check_tool_call("  EVAL  ", {"code": "x"}).taint.sink is TaintSink.CODE_EVAL


# `effect_boundary` independently classifies tool names, and for these it already agreed that an
# interpreter is an exec surface. Pinning the agreement keeps the two paths from drifting apart
# again.
#
# `ipython`, `jupyter`, `notebook_execute`, `evaluate_code` and `python_repl` are deliberately
# ABSENT from this list: `effect_boundary` currently classifies all five as READ with
# `unrecognized=True`, which is its own coverage gap in the opposite direction. The taint map
# (this PR) treats them as CODE_EVAL, which is the correct verdict. Widening
# `_INTERPRETER_TOKENS` is a separate change to a separate classifier and is parked rather than
# folded in here — see the PR body.
CROSS_CHECKED_INTERPRETERS = [
    "eval",
    "python",
    "python3",
    "run_code",
    "execute_code",
    "run_python",
    "code_interpreter",
    "interpreter",
    "node",
]


@pytest.mark.parametrize("tool", CROSS_CHECKED_INTERPRETERS)
def test_effect_boundary_agrees_that_interpreters_are_exec(tool: str) -> None:
    """
    Cross-check against the other classifier, on the names where both are already correct.

    `effect_boundary` is the repo's authority on tool-name effect classes. Pinning agreement means
    a future edit to either classifier that reintroduces the asymmetry fails a test, rather than
    quietly leaving the two paths disagreeing again.
    """
    from jataayu.guards.effect_boundary import EffectBoundary

    preview = EffectBoundary().preview(tool, {"code": "print(1)"})
    assert preview.effect_class.name in {"CODE_EVAL", "SHELL"}, (
        f"effect_boundary no longer treats {tool} as exec; the two paths have diverged"
    )


@pytest.mark.parametrize(
    "tool", ["ipython", "jupyter", "notebook_execute", "evaluate_code", "python_repl"]
)
def test_taint_map_covers_interpreters_effect_boundary_still_misses(tool: str) -> None:
    """
    Record the known gap in the *other* classifier, and pin that the taint map closes it.

    These five names reach `effect_boundary` as READ / `unrecognized=True`. That is a real
    coverage gap found while writing these tests, parked as a follow-up because it belongs to a
    different classifier. This test asserts only the half this PR owns: whatever
    `effect_boundary` says, the taint path must treat them as exec.
    """
    tracker = TaintTracker()
    assert tracker.check_tool_call(tool, {"code": "print(1)"}).taint.sink is TaintSink.CODE_EVAL
