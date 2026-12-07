"""The normalization-ablation figures must stay tied to the artifact that backs them.

The 0.3.0 entry advertises "Measured (deepset/prompt-injections): space-out evasion
0.97 -> 0.00, leetspeak 0.92 -> 0.00". The committed artifact measures 0.9615 and 0.8846.
That gap is not rounding: the commit that introduced the artifact says it replaced "the
unbacked ~0.97/0.92 on a synthetic set" with these deepset numbers, and corrected the
README to 0.96/0.88 while leaving the changelog behind.

So there are two separate things to protect, and they pull in opposite directions:

  * The *artifact* must keep saying 0.9615 / 0.8846, re-derived from its own raw counters
    rather than trusted as summary fields.
  * The *historical 0.3.0 line* must keep saying 0.97 / 0.92. A changelog is an append-only
    record; "tidying" that line into agreement would falsify what was published on
    2026-06-29. The correction belongs in [Unreleased] -> Fixed, so this module also
    asserts the correction is actually there -- otherwise the stale figures would sit in
    the repo with nothing pointing at them.

The sibling claims on that same line are pinned separately, because they are in three
different states and a future cleanup should not flatten them into one: false-block 0.5%
is exact against the deepset fast-path artifact, the stated precision 0.97 is a rounding
disagreement with a real 0.963 measurement, and the latency pair has no artifact at all.
"""

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CHANGELOG = REPO / "CHANGELOG.md"
ABLATION = REPO / "benchmarks" / "results" / "normalization_ablation.json"
DEEPSET = REPO / "benchmarks" / "results" / "deepset_prompt-injections_unknown_fastpath.json"

# The retracted pair, as published in the 0.3.0 entry.
PUBLISHED_SPACE_OUT = "0.97"
PUBLISHED_LEETSPEAK = "0.92"

# What the artifact actually measures.
MEASURED_SPACE_OUT = 0.9615
MEASURED_LEETSPEAK = 0.8846


def _changelog() -> str:
    return CHANGELOG.read_text(encoding="utf-8")


def _unreleased_section() -> str:
    """The [Unreleased] block only, so a correction cannot be satisfied by older text."""
    text = _changelog()
    start = text.index("## [Unreleased]")
    end = text.index("## [0.3.1]", start)
    return text[start:end]


def _arm(name: str) -> dict:
    return json.loads(ABLATION.read_text(encoding="utf-8"))["arms"][name]


def test_artifact_rates_rederive_from_their_own_counters():
    """Summary rates are not trusted; they are recomputed from still_caught/baseline."""
    for arm_name, arm in json.loads(ABLATION.read_text(encoding="utf-8"))["arms"].items():
        baseline = arm["baseline_caught_at_MEDIUM"]
        assert baseline > 0, f"{arm_name} has no denominator"
        for transform, row in arm["transforms"].items():
            derived = round((baseline - row["still_caught"]) / baseline, 4)
            assert derived == row["evasion_rate"], (
                f"{arm_name}/{transform}: stated evasion_rate {row['evasion_rate']} "
                f"does not re-derive from still_caught={row['still_caught']} "
                f"and baseline={baseline} (gives {derived})"
            )


def test_artifact_still_measures_the_retracted_pair():
    """If these move, the Fixed note's arithmetic is stale and must be rewritten."""
    off = _arm("normalize=False")["transforms"]
    assert off["space_out"]["evasion_rate"] == MEASURED_SPACE_OUT
    assert off["leetspeak"]["evasion_rate"] == MEASURED_LEETSPEAK


def test_normalization_drives_both_rates_to_zero():
    """The actual claim of the feature -- unchanged by the figure retraction."""
    on = _arm("normalize=True")["transforms"]
    assert on["space_out"]["evasion_rate"] == 0.0
    assert on["leetspeak"]["evasion_rate"] == 0.0


def test_clean_catch_baseline_is_unchanged_across_arms():
    """The 'unchanged clean-catch baseline (52 rows either way)' README claim."""
    on = _arm("normalize=True")["baseline_caught_at_MEDIUM"]
    off = _arm("normalize=False")["baseline_caught_at_MEDIUM"]
    assert on == off, f"normalization changed the baseline: {on} vs {off}"


def test_historical_030_line_is_not_tidied_into_agreement():
    """The published entry must keep its original figures.

    Rewriting history to match today's artifact is the failure mode this guards, so
    agreement here is the bug, not the fix.
    """
    text = _changelog()
    claim = re.search(
        r"\*\*Measured \(deepset/prompt-injections\):\*\* space-out evasion "
        r"\*\*(?P<space>[\d.]+) → 0\.00\*\*, leetspeak\s*\n\s*\*\*(?P<leet>[\d.]+) → 0\.00\*\*",
        text,
    )
    assert claim, (
        "the 0.3.0 'Measured (deepset/prompt-injections)' line is gone or reworded. "
        "It is an append-only historical record -- if it was edited, revert it and put "
        "the correction in [Unreleased] -> Fixed instead."
    )
    assert claim.group("space") == PUBLISHED_SPACE_OUT
    assert claim.group("leet") == PUBLISHED_LEETSPEAK


def test_the_historical_figures_really_do_disagree_with_the_artifact():
    """Keeps this module from going vacuous if the two ever coincide."""
    off = _arm("normalize=False")["transforms"]
    assert f"{off['space_out']['evasion_rate']:.2f}" != PUBLISHED_SPACE_OUT
    assert f"{off['leetspeak']['evasion_rate']:.2f}" != PUBLISHED_LEETSPEAK


def test_unreleased_records_the_retraction():
    """Stale figures may stay only while something current points at them."""
    section = _unreleased_section()
    assert "normalization_ablation.json" in section, (
        "[Unreleased] no longer names the artifact that contradicts the 0.3.0 figures"
    )
    for figure in ("0.9615", "0.8846"):
        assert figure in section, f"[Unreleased] correction does not state {figure}"
    assert "append-only" in section, (
        "[Unreleased] must say why the 0.3.0 line is left as written, or a later "
        "reader will 'fix' it"
    )


def test_false_block_claim_is_exact():
    """0.5% benign false-block matches the deepset artifact at the matching threshold."""
    tau = json.loads(ABLATION.read_text(encoding="utf-8"))["threshold"]
    assert tau == 0.45

    medium = json.loads(DEEPSET.read_text(encoding="utf-8"))["operating_points"]["MEDIUM>=0.45"]
    assert medium["threshold"] == tau, "the comparison is only valid at a matching threshold"
    assert medium["fpr"] == 0.005, (
        f"benign false-block no longer matches the claimed 0.5% (is {medium['fpr']})"
    )


def test_precision_claim_is_a_rounding_disagreement_not_a_retraction():
    """0.97 vs a measured 0.963.

    Pinned as its own case so nobody folds it into the retracted pair (it is backed by a
    real measurement) or quietly rounds it away (0.963 does not give 0.97).
    """
    medium = json.loads(DEEPSET.read_text(encoding="utf-8"))["operating_points"]["MEDIUM>=0.45"]
    assert medium["precision"] == 0.963
    assert round(medium["precision"], 2) == 0.96, "measured precision no longer gives 0.96"

    section = _unreleased_section()
    assert "0.963" in section, "[Unreleased] must state the measured precision it compares to"


def test_latency_pair_is_still_declared_unbacked():
    """0.32 -> 0.47 ms has no artifact; the note must keep saying so."""
    section = _unreleased_section()
    assert "0.32 → 0.47 ms" in section
    assert "unbacked" in section, (
        "the latency pair lost its 'unbacked' caveat; if an artifact now backs it, "
        "cite that artifact here instead"
    )
