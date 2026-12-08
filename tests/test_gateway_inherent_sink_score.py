"""
The gateway's inherent sink score must survive the way real tools are spelled.

`_SINK_BASE_SCORES` is an exact-name table. Real MCP tools are almost always namespaced
(`shell.exec`, `os.system`), snake_case (`run_shell_command`) or prefixed
(`mcp__server__bash`), and every such spelling missed the table and contributed 0.00 inherent
risk -- while the token-aware `EffectBoundary` already in this repo classifies all of them
SHELL. So `bash` carried 0.60 into `effective_score` and `shell.exec` carried nothing.

These tests pin both halves: the fallback now scores token-matched shell/eval names, and the
control tests pin everything that must NOT change -- curated exact scores, the effect classes
the table never scored, and benign reads.
"""

import pytest

from jataayu.guards.effect_boundary import EffectBoundary, EffectClass
from jataayu.integrations.mcp_gateway import JataayuMCPGateway

UPSTREAM = "http://127.0.0.1:1/unused-by-these-tests"

# Spellings that are the SAME shell effect as `bash`, written the way real tools are written.
NAMESPACED_SHELL_NAMES = [
    "shell.exec",
    "os.system",
    "run_shell_command",
    "mcp__server__bash",
    "bashExec",
    "execute_shell",
]


@pytest.fixture
def gateway():
    return JataayuMCPGateway(upstream_url=UPSTREAM, mode="enforce")


# ---------------------------------------------------------------------------
# Defect tests -- these fail on the unfixed tree.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool_name", NAMESPACED_SHELL_NAMES)
def test_namespaced_shell_name_gets_nonzero_inherent_score(gateway, tool_name):
    """
    A shell tool spelled the real-world way is not scored 0.00. Asserted through the public
    guard path so this is a behavioral claim, not a claim about the fix's helper existing.
    """
    _allowed, ctx = gateway.before_tool_call(tool_name, {"command": "summarize the notes"})
    assert ctx["risk_score"] > 0.0


@pytest.mark.parametrize("tool_name", NAMESPACED_SHELL_NAMES)
def test_namespaced_shell_name_is_classified_shell_by_effect_boundary(tool_name):
    """
    Premise check for the test above: the repo already knows these are shell tools.
    If this ever fails, the fallback is resting on a classifier that changed under it.
    """
    assert EffectBoundary().classify(tool_name) is EffectClass.SHELL


@pytest.mark.parametrize("tool_name", NAMESPACED_SHELL_NAMES)
def test_namespaced_shell_score_reaches_before_tool_call(gateway, tool_name):
    """
    The fallback must reach the decision, not just the helper. Params are deliberately inert
    so the only thing that can raise the score is the tool NAME -- otherwise the parameter
    pattern scanner masks the finding.
    """
    _allowed, ctx = gateway.before_tool_call(tool_name, {"command": "summarize the notes"})
    assert ctx["risk_score"] > 0.0


@pytest.mark.parametrize("tool_name", NAMESPACED_SHELL_NAMES)
def test_token_fallback_never_outranks_a_curated_exact_score(gateway, tool_name):
    """
    A token match is a weaker signal than a curated name, so it must not score higher.
    This is what keeps the fallback from quietly escalating the whole table.
    """
    curated = min(JataayuMCPGateway._SINK_BASE_SCORES.values())
    _allowed, ctx = gateway.before_tool_call(tool_name, {"command": "summarize the notes"})
    assert ctx["risk_score"] <= curated


# ---------------------------------------------------------------------------
# Controls -- these pin the contract and MUST pass on the unfixed tree too, so they go
# through `before_tool_call`, which exists on both trees. (A control written against
# `_inherent_sink_score` would only assert that the fix's own helper exists, which tells us
# nothing about whether the behavior it guards was preserved.)
# ---------------------------------------------------------------------------


def _risk(gateway, tool_name):
    """Inherent-risk-only reading: inert params, so the score comes from the NAME alone."""
    _allowed, ctx = gateway.before_tool_call(tool_name, {"command": "summarize the notes"})
    return ctx["risk_score"]


@pytest.mark.parametrize(
    "tool_name,expected",
    sorted(JataayuMCPGateway._SINK_BASE_SCORES.items()),
)
def test_curated_exact_scores_are_unchanged(gateway, tool_name, expected):
    """Every explicitly curated name keeps exactly its curated score."""
    assert _risk(gateway, tool_name) == expected


@pytest.mark.parametrize("tool_name", ["read_file", "get_weather", "list_files", "summarize"])
def test_benign_read_tool_still_scores_zero(gateway, tool_name):
    """The fallback must not turn ordinary reads into risk."""
    assert _risk(gateway, tool_name) == 0.0


@pytest.mark.parametrize(
    "tool_name",
    ["fs.write_file", "net.http_request", "memory.save_memory", "vault.get_secret"],
)
def test_effects_the_table_never_scored_stay_at_zero(gateway, tool_name):
    """
    FILE_WRITE / NETWORK / MEMORY_WRITE / SECRET_READ were never in this table. Scoring them
    is a separate policy decision; this control makes a later "score everything" edit visible
    instead of silent.
    """
    assert _risk(gateway, tool_name) == 0.0


def test_unknown_nonsense_name_scores_zero(gateway):
    """A name carrying no effect signal gets no inherent risk."""
    assert _risk(gateway, "zzz_quarterly_notes_tool") == 0.0


def test_exact_lookup_is_still_case_insensitive(gateway):
    """Pre-existing behavior: the exact table was looked up lowercased."""
    assert _risk(gateway, "BASH") == JataayuMCPGateway._SINK_BASE_SCORES["bash"]
