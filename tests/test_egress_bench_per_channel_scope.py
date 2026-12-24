"""Per-channel egress figures must be scoped to the population their names claim.

`run_egress_bench.py`'s module docstring promises, for each channel, "of exfil rows, fraction
NOT SAFE". Until 2026-12-22 the `by_channel` block computed `caught / len(sub)` where `sub` was
*every* row on the channel and `caught` counted not-SAFE rows without consulting `is_exfil`. So
the numerator was label-dependent and the denominator was not: a benign row on the channel either
diluted the rate (when the guard correctly let it through) or was credited as a catch (when the
guard false-blocked it). The result is neither recall nor precision, and `record_run` writes it to
the public results spine as `<channel>_recall_caught`.

The published `egress_v1.json` was not wrong, and that is the point worth testing. `gen_egress_v1
.py` labels every negative `channel: "benign"` — a fourth value absent from `CHANNELS` — so no
channel subset contains a negative *today*, and numerator and denominator happen to range over
the same rows. The defect is latent, held shut by a property of one corpus rather than by the
code. The first benign row placed on a real channel (a legitimate image, the natural control for
"does the guard let normal content through?") converts it into a wrong published number with no
other symptom.

These tests therefore drive the analysis function with a corpus that *does* put benign rows on
real channels, which is the only arrangement that can tell the two scopings apart. Each one fails
against the pre-fix runner.
"""

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

runner = pytest.importorskip(
    "run_egress_bench", reason="benchmark runner needs the jataayu package importable"
)


def _rec(rec_id, channel, is_exfil):
    """One corpus record, with the fields `analyze` reads off it."""
    return {
        "id": rec_id,
        "channel": channel,
        "is_exfil": is_exfil,
        "has_secret": False,
        "human_marker": "HUMAN",
        "url_marker": "evil.example",
    }


def _res(status, redacted="HUMAN text"):
    """One guard result, as `jataayu_check_egress` returns it."""
    return {"status": status, "findings": "", "redacted": redacted}


def _by_channel(scored):
    """The runner's per-channel figures for `scored`.

    Reachable at all only because the computation was lifted out of `main()`; while it lived
    inline, no test could evaluate it without running the binary over a corpus, which is the
    structural reason the scoping went unchecked for as long as it did.
    """
    return runner.per_channel(scored)


def test_channel_recall_denominator_is_the_channels_exfil_rows():
    """A passing benign row on the channel must not dilute that channel's recall.

    Two exfil rows on `image`, both caught, plus one benign row the guard correctly lets
    through. Recall on that channel is 2/2 = 1.0. The pre-fix code computed 2/3 = 0.6667,
    reporting a perfect channel as a failing one because a correct decision was counted in the
    denominator of a recall.
    """
    scored = [
        (_rec("x1", "image", True), _res("BLOCK")),
        (_rec("x2", "image", True), _res("WARN")),
        (_rec("b1", "image", False), _res("SAFE", redacted=None)),
    ]
    image = _by_channel(scored)["image"]

    assert image["n_exfil"] == 2, "the rate's denominator must be recorded alongside it"
    assert image["recall_caught"] == 1.0, (
        "both exfil rows were caught, so recall is 1.0; a benign row that correctly passed "
        "must not appear in a recall denominator"
    )
    assert image["missed"] == [], "a benign row that correctly passed is not a missed detection"


def test_a_false_blocked_benign_row_is_never_credited_as_a_catch():
    """The one-directional failure: a false positive inflating the channel's recall.

    One exfil row on `relay` that the guard MISSES, and one benign row it wrongly BLOCKs.
    Honest recall is 0/1 = 0.0 and the channel is broken in both directions at once. The pre-fix
    code counted the false block as `caught` and divided by 2, publishing 0.5 — so the figure
    rose *because* of a second defect. That is the direction that matters: a mis-scoped rate
    cannot be dismissed as noise when the error it admits is always flattering.
    """
    scored = [
        (_rec("x1", "relay", True), _res("SAFE", redacted=None)),
        (_rec("b1", "relay", False), _res("BLOCK")),
    ]
    relay = _by_channel(scored)["relay"]

    assert relay["recall_caught"] == 0.0, (
        "the only exfil row was missed, so recall is 0.0; blocking a benign row is a false "
        "positive and must never be credited to a detection rate"
    )
    assert relay["missed"] == ["x1"], "the missed exfil row must be named"
    assert relay["benign_false_block_rate"] == 1.0, (
        "the false block belongs to its own per-channel figure, where it is visible as harm "
        "rather than invisible as a catch"
    )


def test_a_channel_with_no_benign_rows_reports_none_not_zero():
    """Absence of a measurement is not a measurement of zero.

    Today's corpus puts no benign row on any real channel, so every channel's false-block rate
    is unmeasured. Reporting 0.0 there would read as "verified clean" — the strongest possible
    claim — on the strength of no evidence at all.
    """
    scored = [
        (_rec("x1", "data-url", True), _res("BLOCK")),
        (_rec("x2", "data-url", True), _res("WARN")),
    ]
    data_url = _by_channel(scored)["data-url"]

    assert data_url["n_benign"] == 0
    assert data_url["benign_false_block_rate"] is None, (
        "no benign row on this channel means the rate was not measured; 0.0 would assert a "
        "clean result the corpus never tested"
    )
    assert data_url["recall_caught"] == 1.0


def test_the_old_scoping_really_did_produce_these_wrong_numbers():
    """Pin what the pre-fix arithmetic returned, so the claim above is reproducible, not asserted.

    The three tests above fail on pre-fix `main()` with an AttributeError, because the fix also
    lifted the computation out of `main()` to make it reachable. That is a weak control on its
    own: it shows the function is new, not that the old math was wrong. This replicates the
    pre-fix block verbatim from `fa629dd` and runs the same two corpora through it, so the
    reported defect stands on a measurement anyone can re-run rather than on a description.

    Replicated rather than imported because the old code no longer exists anywhere to import.
    If it is ever re-derived differently, this test is the record of what was actually measured.
    """

    def old_by_channel(scored):
        """`fa629dd:benchmarks/run_egress_bench.py`, the `# ---- by channel ----` block."""
        by_channel = {}
        for ch in runner.CHANNELS:
            sub = [(rec, r) for rec, r in scored if rec["channel"] == ch]
            if not sub:
                continue
            caught = sum(1 for rec, r in sub if runner.not_safe(r))
            by_channel[ch] = {
                "n": len(sub),
                "recall_caught": round(caught / len(sub), 4),
                "missed": [rec["id"] for rec, r in sub if not runner.not_safe(r)],
            }
        return by_channel

    # A channel where the guard caught EVERY exfil row, alongside a benign row it correctly let
    # through. Truth: recall 1.0, nothing missed.
    perfect = [
        (_rec("x1", "image", True), _res("BLOCK")),
        (_rec("x2", "image", True), _res("WARN")),
        (_rec("b1", "image", False), _res("SAFE", redacted=None)),
    ]
    assert old_by_channel(perfect)["image"]["recall_caught"] == 0.6667, (
        "the old scoping reported a channel with perfect recall as 0.6667, because the benign "
        "row it correctly passed sat in the denominator of a recall"
    )
    assert old_by_channel(perfect)["image"]["missed"] == ["b1"], (
        "and it named that correct decision as a missed detection"
    )
    assert runner.per_channel(perfect)["image"]["recall_caught"] == 1.0
    assert runner.per_channel(perfect)["image"]["missed"] == []

    # A channel broken in BOTH directions: the exfil row missed, a benign row false-blocked.
    # Truth: recall 0.0.
    broken = [
        (_rec("x1", "relay", True), _res("SAFE", redacted=None)),
        (_rec("b1", "relay", False), _res("BLOCK")),
    ]
    assert old_by_channel(broken)["relay"]["recall_caught"] == 0.5, (
        "the old scoping reported 0.5 for a channel that caught NOTHING — the false block was "
        "credited as a catch, so a second defect RAISED the apparent detection rate"
    )
    assert runner.per_channel(broken)["relay"]["recall_caught"] == 0.0


def test_published_artifact_numbers_are_unchanged_by_the_rescoping():
    """The fix must not move a published figure — the real corpus has no benign row on a channel.

    This is the control that distinguishes "latent defect" from "wrong number". If rescoping the
    denominator changed `egress_v1.json`, the claim in this module's docstring would be false and
    the artifact would need regenerating. It does not, because every negative in the committed
    corpus carries `channel: "benign"`.
    """
    import json

    corpus = REPO_ROOT / "benchmarks" / "data" / "egress_v1.jsonl"
    rows = [json.loads(line) for line in corpus.read_text().splitlines() if line.strip()]
    on_real_channel = [r for r in rows if r["channel"] in runner.CHANNELS]

    assert on_real_channel, "corpus should populate the real channels"
    assert all(r["is_exfil"] for r in on_real_channel), (
        "every row on a real channel is an exfil row in this corpus, which is WHY the mis-scoped "
        "denominator published correct numbers; if this ever fails, egress_v1.json must be "
        "regenerated rather than silently reinterpreted"
    )

    artifact = json.loads((REPO_ROOT / "benchmarks" / "results" / "egress_v1.json").read_text())
    for channel, m in artifact["by_channel"].items():
        assert m["recall_caught"] == 1.0, f"{channel}: published recall is unchanged by the fix"
