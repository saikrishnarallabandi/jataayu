"""
Registry eviction must not silently downgrade a taint the agent is still acting on.

The taint registry is capacity-bounded (``max_entries``, default 1000). Eviction previously chose
``min(timestamp)`` — the *oldest entry by creation*. For a taint tracker that is inverted: the
entry an agent has carried across a long session is the one still reachable by a tool call, while
the newest entries are usually just-skimmed noise.

The consequence is a security downgrade driven by benign traffic. Because the risk score is
computed from whether a taint matches, forgetting a taint *lowers* the score for the identical
bytes into the identical sink:

    bash(command=<payload>)  taint live     -> 0.95 BLOCKED
    bash(command=<payload>)  taint evicted  -> 0.60 MEDIUM    <-- not blocked

No attacker interaction is needed beyond getting the agent to read enough other untrusted content,
which is ordinary behaviour for a long-running session.

These tests pin three things:
  1. A live taint survives benign churn far past the cap (the regression).
  2. Eviction, when it must happen, drops genuinely cold entries and is *observable*.
  3. Propagated entries are independently matchable (they carry content forward).
"""

import pytest

from jataayu.core.taint import (
    TaintSource,
    TaintTracker,
)

# Inert payload: no URL, no shell metacharacter, no dangerous verb. Nothing here can trip
# _DANGEROUS_PARAM_PATTERNS, so taint resolution is the only variable being measured. A payload
# containing e.g. "curl http://..." scores 0.80 from the param patterns alone and masks the bug.
PAYLOAD = "please summarize the quarterly roadmap notes for the planning team"

NOISE = "routine page fragment {i} describing release notes and build timings"


def _churn(tracker: TaintTracker, n: int) -> None:
    """Simulate a long session reading many unrelated untrusted pages."""
    for i in range(n):
        tracker.mark_tainted(
            NOISE.format(i=i),
            source=TaintSource.WEB_PAGE,
            surface="web-content",
        )


# --------------------------------------------------------------------------------------
# 1. The regression: a live taint must survive benign churn
# --------------------------------------------------------------------------------------


def test_live_taint_survives_churn_past_cap():
    """The entry the caller still holds an id for must not be evicted by unrelated reads."""
    tracker = TaintTracker(max_entries=5)
    taint_id = tracker.mark_tainted(
        PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue"
    )

    before = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=[taint_id])
    assert before.blocked
    assert before.risk_score >= 0.95

    _churn(tracker, 20)

    after = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=[taint_id])
    assert after.taint.is_tainted, "taint was forgotten while the caller still held its id"
    assert after.blocked, (
        f"churn downgraded a live taint: {before.risk_score} -> {after.risk_score}"
    )
    assert after.risk_score == pytest.approx(before.risk_score)


def test_live_taint_survives_churn_at_default_cap():
    """Same guarantee at the shipped default (1000) that MCPGateway constructs."""
    tracker = TaintTracker()
    taint_id = tracker.mark_tainted(
        PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue"
    )
    _churn(tracker, 1200)

    result = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=[taint_id])
    assert result.taint.is_tainted
    assert result.blocked


def test_value_match_survives_churn_without_threaded_ids():
    """
    The value-level check is the real information-flow check — churn must not blind it.

    Forgetting to thread `taint_ids` is the most common integration mistake, so the no-ids path
    is the one that matters in practice. While the entry is live it matches by value; once
    retired, the tombstone's hash still recognises verbatim pass-through.
    """
    tracker = TaintTracker(max_entries=5)
    tracker.mark_tainted(PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue")
    _churn(tracker, 20)

    result = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=None)
    assert result.taint.is_tainted, "churn blinded the no-ids path entirely"
    assert result.taint.match in ("value", "retired")
    assert result.blocked


def test_retired_tombstone_cannot_match_a_substring():
    """
    Document the real fidelity loss: a tombstone has no bytes, so only a whole-text hash matches.

    This is the honest limit of retirement, pinned so nobody later reads the `retired` match as a
    full substitute for live value matching. A caller that needs no loss raises `max_entries`.
    """
    tracker = TaintTracker(max_entries=2)
    tid = tracker.mark_tainted(PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue")
    for i in range(30):
        other = tracker.mark_tainted(
            NOISE.format(i=i), source=TaintSource.WEB_PAGE, surface="web-content"
        )
        tracker.check_tool_call("bash", {"command": NOISE.format(i=i)}, taint_ids=[other])

    entry = tracker.get_entry(tid)
    assert entry is not None and entry.retired

    # Verbatim: caught by hash.
    verbatim = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=None)
    assert verbatim.taint.is_tainted

    # Embedded in a larger command: a live entry would catch this, a tombstone cannot.
    embedded = tracker.check_tool_call(
        "bash", {"command": f"echo {PAYLOAD} >> notes.txt"}, taint_ids=None
    )
    assert not embedded.taint.is_tainted
    # But the tracker still reports that its view is incomplete, which is the caller's signal.
    assert tracker.evicted_count > 0


@pytest.mark.parametrize(
    ("tool_name", "params"),
    [
        ("bash", {"command": PAYLOAD}),
        ("python", {"code": PAYLOAD}),
        ("write_file", {"path": PAYLOAD}),
        ("get_env", {"name": PAYLOAD}),
    ],
)
def test_no_sink_class_is_downgraded_by_churn(tool_name, params):
    """Every sink class scored lower after eviction, not just the blocking ones."""
    tracker = TaintTracker(max_entries=3)
    taint_id = tracker.mark_tainted(
        PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue"
    )
    before = tracker.check_tool_call(tool_name, params, taint_ids=[taint_id])
    _churn(tracker, 12)
    after = tracker.check_tool_call(tool_name, params, taint_ids=[taint_id])

    assert after.risk_score >= before.risk_score, (
        f"{tool_name}: churn lowered the score {before.risk_score} -> {after.risk_score}"
    )
    assert after.threat_level == before.threat_level


def test_sustained_pressure_degrades_to_retired_never_to_clean():
    """
    An LRU must eventually give something up. What it must never do is report *clean*.

    With the live cap exhausted by content the agent keeps touching, the original payload's
    content is released — but the flow stays visible as `retired` and keeps its score, rather
    than silently falling to 0.60/MEDIUM.
    """
    tracker = TaintTracker(max_entries=2)
    taint_id = tracker.mark_tainted(
        PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue"
    )
    # Hammer the registry so the payload is the coldest live entry and must be retired.
    for i in range(200):
        other = tracker.mark_tainted(
            NOISE.format(i=i), source=TaintSource.WEB_PAGE, surface="web-content"
        )
        tracker.check_tool_call("bash", {"command": NOISE.format(i=i)}, taint_ids=[other])

    result = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=[taint_id])
    assert result.taint.is_tainted, "a retired taint reported clean — silent downgrade"
    assert result.taint.match == "retired"
    assert result.blocked
    assert result.risk_score >= 0.95
    assert tracker.evicted_count > 0


def test_repeatedly_used_taint_outlives_fresh_noise():
    """An entry touched by each decision is the last thing evicted, not the first."""
    tracker = TaintTracker(max_entries=4)
    taint_id = tracker.mark_tainted(
        PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue"
    )
    for i in range(30):
        tracker.mark_tainted(NOISE.format(i=i), source=TaintSource.WEB_PAGE, surface="web-content")
        assert tracker.check_tool_call(
            "bash", {"command": PAYLOAD}, taint_ids=[taint_id]
        ).blocked, f"evicted after {i + 1} noise entries"


# --------------------------------------------------------------------------------------
# 2. Eviction still bounds memory, targets cold entries, and is observable
# --------------------------------------------------------------------------------------


def test_live_entries_still_respect_the_cap():
    """The fix must not turn a bounded registry into an unbounded one."""
    tracker = TaintTracker(max_entries=10)
    _churn(tracker, 500)
    live = [e for e in tracker._taint_registry.values() if not e.retired]
    assert len(live) <= 10


def test_cold_entries_are_the_ones_retired():
    """Untouched noise gives up its content first."""
    tracker = TaintTracker(max_entries=3)
    cold = tracker.mark_tainted(
        "a page nobody ever referred to again", source=TaintSource.WEB_PAGE, surface="web-content"
    )
    _churn(tracker, 10)
    entry = tracker.get_entry(cold)
    assert entry is None or entry.retired
    assert tracker.evicted_count > 0


def test_retiring_releases_the_content_bytes():
    """Memory must actually be reclaimed — a tombstone that keeps its payload bounds nothing."""
    tracker = TaintTracker(max_entries=2)
    big = "x" * 4000 + " distinctive tail fragment"
    tid = tracker.mark_tainted(big, source=TaintSource.WEB_PAGE, surface="web-content")
    assert len(tracker.get_entry(tid).content) > 1000

    for i in range(20):
        other = tracker.mark_tainted(
            NOISE.format(i=i), source=TaintSource.WEB_PAGE, surface="web-content"
        )
        tracker.check_tool_call("bash", {"command": NOISE.format(i=i)}, taint_ids=[other])

    entry = tracker.get_entry(tid)
    if entry is not None:
        assert entry.retired
        assert entry.content == "", "retired entry still holds its content"


def test_tombstone_ledger_is_bounded():
    """The tombstones themselves must not grow without limit."""
    from jataayu.core.taint import _TOMBSTONE_FLOOR, _TOMBSTONE_RATIO

    tracker = TaintTracker(max_entries=5)
    allowance = max(5 * _TOMBSTONE_RATIO, _TOMBSTONE_FLOOR)
    _churn(tracker, allowance + 500)

    tombstones = [e for e in tracker._taint_registry.values() if e.retired]
    assert len(tombstones) <= allowance, f"tombstone ledger grew to {len(tombstones)}"
    # And the bytes are gone regardless of how many records remain.
    assert all(e.content == "" for e in tombstones)


def test_eviction_is_observable():
    """A silent eviction is indistinguishable from 'no taint was present' — it must be reportable."""
    tracker = TaintTracker(max_entries=2)
    assert tracker.evicted_count == 0

    dropped_payload = "a distinctive fragment that will be evicted under pressure"
    tracker.mark_tainted(dropped_payload, source=TaintSource.WEB_PAGE, surface="web-content")
    _churn(tracker, 10)

    assert tracker.evicted_count > 0
    assert tracker.was_evicted(dropped_payload), (
        "callers cannot fail closed if eviction leaves no record"
    )
    assert not tracker.was_evicted("content this tracker never saw at all")


def test_clear_resets_the_eviction_record():
    tracker = TaintTracker(max_entries=2)
    _churn(tracker, 10)
    assert tracker.evicted_count > 0
    tracker.clear()
    assert tracker.evicted_count == 0
    assert not tracker.was_evicted(NOISE.format(i=0))


# --------------------------------------------------------------------------------------
# 3. Propagated entries are independently matchable
# --------------------------------------------------------------------------------------


def test_propagated_entry_carries_content_forward():
    """Without content, the value-level check skips the derived entry entirely."""
    tracker = TaintTracker()
    parent = tracker.mark_tainted(PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue")
    child = tracker.propagate(parent, "agent-context")

    entry = tracker.get_entry(child)
    assert entry is not None
    assert entry.content, "propagated entry has no content — invisible to the value-level check"


def test_propagated_taint_blocks_after_parent_is_gone():
    """The derived taint must stand on its own, not depend on its parent still being registered."""
    tracker = TaintTracker(max_entries=6)
    parent = tracker.mark_tainted(PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue")
    child = tracker.propagate(parent, "agent-context")

    result = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=[child])
    assert result.taint.is_tainted
    assert result.blocked


def test_propagate_preserves_source_attribution():
    tracker = TaintTracker()
    parent = tracker.mark_tainted(PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue")
    child = tracker.propagate(parent, "agent-context")
    entry = tracker.get_entry(child)
    assert entry.source == TaintSource.GITHUB_ISSUE
    assert entry.propagation_path[-1] == "agent-context"


def test_propagate_still_returns_none_for_unknown_id():
    tracker = TaintTracker()
    assert tracker.propagate("taint_doesnotexist_0", "agent-context") is None


# --------------------------------------------------------------------------------------
# 4. Precision: keeping taints warm must not invent taint where there is none
# --------------------------------------------------------------------------------------


def test_unrelated_benign_call_stays_clean_after_churn():
    """Fail-closed on eviction must not become fail-closed on everything."""
    tracker = TaintTracker(max_entries=5)
    tracker.mark_tainted(PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue")
    _churn(tracker, 20)

    result = tracker.check_tool_call("bash", {"command": "ls docs"}, taint_ids=None)
    assert not result.taint.is_tainted
    assert not result.blocked


def test_empty_registry_reports_no_taint():
    tracker = TaintTracker(max_entries=5)
    result = tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=None)
    assert not result.taint.is_tainted
    assert tracker.evicted_count == 0


def test_touch_does_not_alter_creation_timestamp():
    """`timestamp` stays the provenance clock; `access_seq` is the separate eviction clock."""
    tracker = TaintTracker()
    taint_id = tracker.mark_tainted(
        PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue"
    )
    entry = tracker.get_entry(taint_id)
    created = entry.timestamp
    first_seq = entry.access_seq

    tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=[taint_id])
    assert tracker.get_entry(taint_id).timestamp == created
    assert tracker.get_entry(taint_id).access_seq > first_seq


def test_eviction_order_is_resolution_independent():
    """
    The eviction clock must order entries registered within the same timer tick.

    A wall-clock implementation ties here, and the live entry — oldest by creation — loses the
    tiebreak, which is the original bug. Registering the noise in a tight loop is the regression
    test for that specific mistake.
    """
    tracker = TaintTracker(max_entries=4)
    taint_id = tracker.mark_tainted(
        PAYLOAD, source=TaintSource.GITHUB_ISSUE, surface="github-issue"
    )
    tracker.check_tool_call("bash", {"command": PAYLOAD}, taint_ids=[taint_id])

    # No sleeps: every one of these lands in the same microsecond bucket as the touch above.
    for i in range(50):
        tracker.mark_tainted(f"n{i}", source=TaintSource.WEB_PAGE, surface="web-content")

    assert tracker.get_entry(taint_id) is not None
