"""
A sink's danger must not depend on how its tool is spelled.

`TaintTracker.check_tool_call` resolved its sink by exact-matching the tool name against curated
sets of bare verbs (`bash`, `python`, `write_file`). Real MCP tool names are namespaced by the
server that exposes them — `mcp__shell__bash`, `shell.bash`, `server:exec`, `tools/bash` — and
every one of those spellings missed the table, resolved to `TaintSink.NONE`, and scored 0.00
CLEAN. The taint itself was detected correctly; only the sink was lost, and with it the whole
verdict: identical tainted bytes into identical shells gave BLOCKED for `bash` and CLEAN for
`mcp__shell__bash`.

These tests pin both halves of the fix: the dangerous spellings resolve, and benign names that
merely *contain* a dangerous substring do not.
"""

from __future__ import annotations

import pytest

from jataayu.core.taint import TaintSink, TaintTracker, _tool_name_candidates
from jataayu.core.threat import TaintSource

# A payload carrying no URL and no shell metacharacter, so the only thing that can raise the
# score is the sink resolved from the tool NAME. With a dangerous pattern in the params the
# bypass is masked at 0.85; this isolates the name path.
INERT_TAINTED_PAYLOAD = (
    "The deployment configuration value for the staging cluster is kubernetes-prod-9"
)


def _check(tool_name: str):
    tracker = TaintTracker()
    tracker.mark_tainted(INERT_TAINTED_PAYLOAD, source=TaintSource.GITHUB_ISSUE)
    return tracker.check_tool_call(tool_name, {"command": INERT_TAINTED_PAYLOAD})


# --------------------------------------------------------------------------------------------
# The bypass itself
# --------------------------------------------------------------------------------------------


def test_bare_shell_name_is_blocked_baseline():
    """The behavior every namespaced spelling must match."""
    result = _check("bash")
    assert result.taint.sink == TaintSink.SHELL_EXECUTION
    assert result.risk_score == pytest.approx(0.95)
    assert result.blocked is True


@pytest.mark.parametrize(
    "tool_name",
    [
        "mcp__shell__bash",
        "shell.bash",
        "server:exec",
        "tools/bash",
        "mcp__shell__os.system",
        "github.run_command",
    ],
)
def test_namespaced_shell_names_resolve_to_shell_execution(tool_name: str):
    """Server-prefixed shells score and block exactly like the bare verb."""
    result = _check(tool_name)
    assert result.taint.sink == TaintSink.SHELL_EXECUTION, tool_name
    assert result.risk_score == pytest.approx(0.95), tool_name
    assert result.blocked is True, tool_name


@pytest.mark.parametrize(
    ("tool_name", "expected_sink"),
    [
        ("mcp__py__python", TaintSink.CODE_EVAL),
        ("sandbox.python3", TaintSink.CODE_EVAL),
        ("mcp__fs__write_file", TaintSink.FILE_WRITE),
        ("mcp__env__get_env", TaintSink.SECRET_ACCESS),
        ("mcp__slack__send_channel_message", TaintSink.NETWORK_REQUEST),
    ],
)
def test_namespaced_names_resolve_for_every_sink_class(tool_name, expected_sink):
    """The fix covers all five curated sets, not only the shell set."""
    result = _check(tool_name)
    assert result.taint.sink == expected_sink, tool_name
    assert result.risk_score > 0.0, tool_name


def test_namespacing_cannot_lower_the_verdict():
    """The property under test, stated directly: prefixing a name never reduces risk."""
    bare = _check("bash")
    namespaced = _check("mcp__shell__bash")
    assert namespaced.risk_score >= bare.risk_score
    assert namespaced.blocked == bare.blocked


# --------------------------------------------------------------------------------------------
# Precision — segment matching, not substring matching
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool_name",
    [
        "read_file",
        "get_weather",
        "list_files",
        "mcp__docs__read_file",
        "search_web",
        "mcp__github__get_issue",
        "get_file_contents",
        "mcp__db__query",
        "describe_table",
        "mcp__calendar__list_events",
        "report.summary",
        "docs.read",
        "mcp__sheets__get_values",
        # Names that CONTAIN a dangerous verb as a substring but are not that verb. A substring
        # match would flag all three.
        "bashful_helper",
        "research_notes",
        "evaluate_model_metrics",
    ],
)
def test_benign_tool_names_resolve_to_no_sink(tool_name: str):
    result = _check(tool_name)
    assert result.taint.sink == TaintSink.NONE, tool_name
    assert result.risk_score == pytest.approx(0.0), tool_name
    assert result.blocked is False, tool_name


# --------------------------------------------------------------------------------------------
# The candidate splitter
# --------------------------------------------------------------------------------------------


def test_candidates_keep_the_full_name_so_curated_dotted_literals_still_hit():
    """`os.system` is a curated name in its own right; it must not only match via its tail."""
    assert "os.system" in _tool_name_candidates("os.system")


def test_candidates_include_namespace_segments_and_dotted_tail():
    assert {"bash"} <= _tool_name_candidates("mcp__shell__bash")
    assert {"bash"} <= _tool_name_candidates("shell.bash")


def test_candidates_are_case_and_whitespace_insensitive():
    assert "bash" in _tool_name_candidates("  MCP__Shell__BASH  ")
