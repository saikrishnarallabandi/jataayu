"""
Tombstone pruning must not reintroduce the silent taint downgrade.

``TaintTracker`` retires an entry under capacity pressure by releasing its ``content`` and keeping
a compact tombstone, specifically so that the same bytes into the same sink keep failing closed
(0.95 BLOCKED) instead of scoring as an untracked flow (0.60 MEDIUM). ``_enforce_capacity``'s
docstring states that contract outright: "a retired taint is therefore still *detectable*".

``_prune_tombstones`` then bounds the tombstone table itself. Two gaps let it undo the guarantee
one level down:

1. ``_tombstones_matching`` required the hash to be in ``_evicted_hashes`` **and** a retired row to
   survive in the registry. Pruning deletes the row and never forgets the hash, so a payload under
   sustained churn ended up known-tainted by the ledger and unmatched by the lookup — reporting
   MEDIUM/unblocked for bytes the tracker could still name.
2. A tombstone matched by hash alone was never ``touch``ed, so it kept its creation ``access_seq``
   and stayed the coldest row in the ledger — the one row just proven relevant to a live attack was
   first in line to be pruned.

Both are regression-tested here. The negative controls matter as much as the positives: the fix
must not make a never-tainted payload, a cleared tracker, or a benign sink score any differently
than it did before.
"""

import pytest

from jataayu.core.taint import (
    _TOMBSTONE_FLOOR,
    _TOMBSTONE_RATIO,
    TaintSource,
    TaintTracker,
)

SINK_TOOL = "shell_exec"
BENIGN_TOOL = "read_file"
PAYLOAD = "PRUNED-PAYLOAD-zyxwvutsrqponmlk"

# Scores the guard assigns. 0.95 is "tainted content into a dangerous sink"; 0.60 is the
# sink-only score an *untainted* payload gets. They are the two sides of the downgrade: a
# downgraded verdict is indistinguishable from never having been tainted, which is what makes
# it silent.
BLOCKED_SCORE = 0.95
SINK_ONLY_SCORE = 0.60

MAX_ENTRIES = 2
TOMBSTONE_ALLOWANCE = max(MAX_ENTRIES * _TOMBSTONE_RATIO, _TOMBSTONE_FLOOR)
# Enough churn to retire the payload and then push its tombstone past the allowance.
PRUNING_CHURN = TOMBSTONE_ALLOWANCE + 30
# Enough churn to retire it but leave the tombstone comfortably inside the allowance.
RETIRING_CHURN = 20


def _tracker_with_churn(churn, payload=PAYLOAD, max_entries=MAX_ENTRIES):
    """A tracker that tainted ``payload`` first, then registered ``churn`` unrelated entries."""
    tracker = TaintTracker(max_entries=max_entries)
    taint_id = tracker.mark_tainted(payload, TaintSource.GITHUB_ISSUE, surface="early")
    for i in range(churn):
        tracker.mark_tainted(
            f"churn-payload-{i}-qqqqqqqqqqqqqqqqqq", TaintSource.GITHUB_ISSUE, surface=f"c{i}"
        )
    return tracker, taint_id


def _tombstone_seqs(tracker):
    return sorted(e.access_seq for e in tracker._taint_registry.values() if e.retired)


# ---------------------------------------------------------------------------
# Defect 1 — a pruned tombstone must still fail closed
# ---------------------------------------------------------------------------


def test_pruning_actually_removes_the_row():
    """Premise check: the churn really does prune the row, or the rest proves nothing."""
    tracker, taint_id = _tracker_with_churn(PRUNING_CHURN)
    assert taint_id not in tracker._taint_registry
    assert tracker.was_evicted(PAYLOAD), "the hash ledger must outlive the row"


def test_pruned_tombstone_still_blocks():
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    result = tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    assert result.blocked
    assert result.risk_score == pytest.approx(BLOCKED_SCORE)


def test_pruned_and_unpruned_tombstones_agree():
    """The guarantee is about retirement, so pruning must not change the verdict at all."""
    pruned, _ = _tracker_with_churn(PRUNING_CHURN)
    unpruned, _ = _tracker_with_churn(RETIRING_CHURN)
    pruned_result = pruned.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    unpruned_result = unpruned.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    assert pruned_result.blocked == unpruned_result.blocked is True
    assert pruned_result.risk_score == pytest.approx(unpruned_result.risk_score)


def test_pruned_tombstone_reports_as_retired_not_as_a_value_match():
    """
    The bytes are gone, so the honest report is an unprovable flow, not a proven one.
    A synthetic tombstone must not claim a provenance the pruned row took with it.
    """
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    matches = tracker._tombstones_matching(PAYLOAD)
    assert len(matches) == 1
    assert matches[0].retired is True
    assert matches[0].content == "", "a tombstone never carries content"
    assert matches[0].source is TaintSource.UNKNOWN_EXTERNAL


def test_naming_the_pruned_id_also_blocks():
    """A caller threading the id must not do *worse* than one that passes bytes verbatim."""
    tracker, taint_id = _tracker_with_churn(PRUNING_CHURN)
    result = tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD}, taint_ids=[taint_id])
    assert result.blocked
    assert result.risk_score == pytest.approx(BLOCKED_SCORE)


def test_synthetic_tombstone_is_not_persisted():
    """It answers one call. Writing it back would grow the table pruning just bounded."""
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    before = len(tracker._taint_registry)
    tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    assert len(tracker._taint_registry) == before


def test_repeated_pruned_attack_stays_blocked():
    """The downgrade must not creep back over repeated attempts."""
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    for _ in range(5):
        assert tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD}).blocked


# ---------------------------------------------------------------------------
# Defect 2 — a hash-matched tombstone must be kept warm
# ---------------------------------------------------------------------------


def test_hash_matched_tombstone_is_warmed():
    tracker, taint_id = _tracker_with_churn(RETIRING_CHURN)
    tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    entry = tracker._taint_registry[taint_id]
    seqs = _tombstone_seqs(tracker)
    assert entry.access_seq == seqs[-1], (
        "the row that decided the call must be the warmest, not the coldest"
    )


def test_matched_tombstone_outlives_later_churn():
    """
    The point of warming it: pruning is by access_seq, so a matched tombstone must survive
    churn that would have walked the unwarmed row off the table.
    """
    tracker, taint_id = _tracker_with_churn(RETIRING_CHURN)
    tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    for i in range(RETIRING_CHURN):
        tracker.mark_tainted(
            f"late-churn-{i}-wwwwwwwwwwwwwwwwww", TaintSource.GITHUB_ISSUE, surface=f"l{i}"
        )
    assert taint_id in tracker._taint_registry
    assert tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD}).blocked


def test_warming_is_not_claimed_for_a_synthetic_row():
    """A synthetic tombstone has no row to warm; touching one must not resurrect it."""
    tracker, taint_id = _tracker_with_churn(PRUNING_CHURN)
    tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    assert taint_id not in tracker._taint_registry


# ---------------------------------------------------------------------------
# Negative controls — all pass on base and head alike
# ---------------------------------------------------------------------------


def test_never_tainted_payload_is_not_blocked_under_churn():
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    result = tracker.check_tool_call(SINK_TOOL, {"cmd": "echo totally-clean-string-abc"})
    assert not result.blocked
    assert result.risk_score == pytest.approx(SINK_ONLY_SCORE)


def test_empty_tracker_does_not_block():
    tracker = TaintTracker(max_entries=MAX_ENTRIES)
    result = tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    assert not result.blocked
    assert result.risk_score == pytest.approx(SINK_ONLY_SCORE)


def test_clear_forgets_the_pruned_hash_too():
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    tracker.clear()
    assert not tracker.was_evicted(PAYLOAD)
    result = tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    assert not result.blocked
    assert result.risk_score == pytest.approx(SINK_ONLY_SCORE)


def test_pruned_taint_into_a_benign_tool_is_not_blocked():
    """Taint alone is not a verdict — it needs a dangerous sink. That must be unchanged."""
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    result = tracker.check_tool_call(BENIGN_TOOL, {"path": PAYLOAD})
    assert not result.blocked


def test_live_taint_still_scores_as_a_value_match():
    tracker = TaintTracker(max_entries=50)
    tracker.mark_tainted(PAYLOAD, TaintSource.GITHUB_ISSUE, surface="early")
    result = tracker.check_tool_call(SINK_TOOL, {"cmd": PAYLOAD})
    assert result.blocked
    assert result.risk_score == pytest.approx(BLOCKED_SCORE)


def test_partial_payload_does_not_match_a_pruned_tombstone():
    """
    Hash equality is whole-text only. A substring must NOT match — not because that is good,
    but because claiming otherwise would overstate what a tombstone can prove. This pins the
    documented limitation so a later reader does not mistake it for a new gap.
    """
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    assert tracker._tombstones_matching(PAYLOAD[:12]) == []


def test_evicted_count_still_reports_incompleteness():
    tracker, _ = _tracker_with_churn(PRUNING_CHURN)
    assert tracker.evicted_count > 0


# ---------------------------------------------------------------------------
# Structural guard — the two lookups must not drift apart again
# ---------------------------------------------------------------------------


def test_hash_ledger_is_the_authority_for_detection():
    """
    ``was_evicted`` and ``_tombstones_matching`` answer the same question from the same ledger.
    If they ever disagree, the pruned case is silently unblocked again — which is this whole bug.
    """
    for churn in (RETIRING_CHURN, PRUNING_CHURN):
        tracker, _ = _tracker_with_churn(churn)
        assert tracker.was_evicted(PAYLOAD) == bool(tracker._tombstones_matching(PAYLOAD)), (
            f"ledger and lookup disagree at churn={churn}"
        )
