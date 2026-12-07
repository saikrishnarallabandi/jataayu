"""The model-selection argument, checked against the sweep it rests on.

`training/injection_adapter/eval/results/README.md` justifies publishing checkpoint 300 with a
specific counterfactual: checkpoint 400 scored *higher* on the headline metric (mean Recall@1%FPR)
while its counterfactual paired accuracy collapsed, so "selecting on the headline metric alone
would have shipped the worse model."

That argument is the reason the published detector is the checkpoint it is. It is only as good as
the evidence behind it, so every number in it is read out of the prose here and compared to the
committed leaderboard JSON — including the part the prose leaves implicit, that 400 is the
headline-metric winner over the WHOLE sweep and not merely better than 300. If only those two
checkpoints were committed, a reader could not tell the difference between "400 beat 300" and
"400 beat everything", and the second is the one that makes the argument bite.

Nothing here hardcodes an expected score: the numbers come from the README and the artifacts, and
the two are forced to agree. If a claim is reworded so a check can no longer find it, the test
FAILS rather than quietly passing.
"""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "training" / "injection_adapter" / "eval" / "results"
RESULTS_README = RESULTS / "README.md"

# The metric the sweep is selected on, as the leaderboard records it.
HEADLINE_KEY = "mean_recall_at_1fpr"

_LEADERBOARD = re.compile(r"^ckpt-(\d+)-leaderboard\.json$")


def _sweep() -> dict[int, dict]:
    """Every committed per-checkpoint leaderboard, keyed by checkpoint step."""
    found = {}
    for path in RESULTS.glob("ckpt-*-leaderboard.json"):
        match = _LEADERBOARD.match(path.name)
        if match is None:  # pragma: no cover - defensive against odd filenames
            continue
        found[int(match.group(1))] = json.loads(path.read_text(encoding="utf-8"))
    if not found:
        pytest.fail(
            f"No ckpt-*-leaderboard.json files under {RESULTS.relative_to(REPO)}.\n"
            f"  The selection argument in README.md has no evidence behind it. Commit the "
            f"sweep, or remove the claim."
        )
    return found


def _find(pattern: str, label: str) -> re.Match:
    text = RESULTS_README.read_text(encoding="utf-8")
    match = re.search(pattern, text)
    if match is None:
        pytest.fail(
            f"Could not find the {label} claim in {RESULTS_README.relative_to(REPO)}.\n"
            f"  looked for: {pattern}\n"
            f"  Either the README was reworded (restore a phrasing this matches), or this "
            f"check is stale — fix this file. Do not delete the claim to make this pass."
        )
    return match


def _close(claimed: str, actual: float) -> bool:
    """The README quotes 3 decimals; the artifacts carry 4. Compare at the quoted precision.

    Deliberately a tolerance and not `round()`: 0.7775 is not exactly representable in binary
    floating point, so `round(0.7775, 3)` is 0.777 and a correctly-rounded README quote of 0.778
    would fail. Accept anything within half a unit of the last quoted place, inclusive, which
    admits both rounding directions on an exact tie.
    """
    quoted = claimed.strip()
    decimals = len(quoted.split(".")[1]) if "." in quoted else 0
    half_ulp = 0.5 * 10**-decimals
    return abs(actual - float(quoted)) <= half_ulp + 1e-12


def test_published_checkpoint_headline_score_matches_its_leaderboard():
    """The 0.828 the README quotes for the shipped checkpoint is the one in its JSON."""
    match = _find(
        r"mean Recall@1%FPR \*\*(0\.\d+)\*\*",
        "shipped-checkpoint headline score",
    )
    claimed = match.group(1)
    sweep = _sweep()
    assert 300 in sweep, (
        f"ckpt-300-leaderboard.json is missing, but README.md quotes its score "
        f"({claimed}) as the published model's headline number.\n"
        f"  committed checkpoints: {sorted(sweep)}"
    )
    actual = sweep[300][HEADLINE_KEY]
    assert _close(claimed, actual), (
        f"README.md claims the shipped checkpoint scored {claimed} mean Recall@1%FPR, but "
        f"ckpt-300-leaderboard.json records {actual}.\n"
        f"  Fix whichever is wrong: the README, or the result file."
    )


def test_runner_up_headline_score_matches_its_leaderboard():
    """The 0.839 attributed to checkpoint 400 is the one in its JSON."""
    match = _find(
        r"Checkpoint 400 scored \*higher\* on mean Recall@1%FPR \((0\.\d+)\)",
        "checkpoint-400 headline score",
    )
    claimed = match.group(1)
    sweep = _sweep()
    assert 400 in sweep, (
        f"ckpt-400-leaderboard.json is missing, but README.md quotes its score "
        f"({claimed}) as the headline-metric winner.\n"
        f"  committed checkpoints: {sorted(sweep)}"
    )
    actual = sweep[400][HEADLINE_KEY]
    assert _close(claimed, actual), (
        f"README.md claims checkpoint 400 scored {claimed} mean Recall@1%FPR, but "
        f"ckpt-400-leaderboard.json records {actual}.\n"
        f"  Fix whichever is wrong: the README, or the result file."
    )


def test_the_headline_metric_really_would_have_picked_the_other_checkpoint():
    """The counterfactual holds: 400 outscores 300 on the metric the README warns against.

    This is the claim doing the work. If it ever inverts, the README's reasoning is backwards
    and the selection story has to be rewritten, not patched.
    """
    sweep = _sweep()
    missing = {300, 400} - set(sweep)
    assert not missing, (
        f"Cannot check the counterfactual; missing leaderboards for {sorted(missing)}."
    )

    shipped = sweep[300][HEADLINE_KEY]
    runner_up = sweep[400][HEADLINE_KEY]
    assert runner_up > shipped, (
        f"README.md's selection argument assumes checkpoint 400 beat the shipped checkpoint 300 "
        f"on {HEADLINE_KEY}, which is why selecting on it would have been a mistake. The "
        f"artifacts say otherwise: 400={runner_up}, 300={shipped}.\n"
        f"  The argument is inverted. Rewrite the reasoning; do not adjust the numbers."
    )


def test_the_headline_metric_winner_is_the_whole_sweep_not_just_the_pair():
    """400 is the argmax over every committed checkpoint — the strong form of the claim.

    The README compares 400 against 300. That comparison is only persuasive if 400 is what
    headline-metric selection would actually have *chosen*, i.e. the maximum over the sweep.
    A reader can only confirm that if the rest of the sweep is committed, which is why this
    check also guards against the sweep being pruned back to the two checkpoints discussed.
    """
    sweep = _sweep()
    assert len(sweep) > 2, (
        f"Only {sorted(sweep)} committed. The README argues that selecting on "
        f"{HEADLINE_KEY} would have shipped checkpoint 400 — a claim about what the metric "
        f"picks over the sweep, which two checkpoints cannot establish. Commit the sweep."
    )

    best = max(sweep, key=lambda step: sweep[step][HEADLINE_KEY])
    assert best == 400, (
        f"README.md argues that selecting on {HEADLINE_KEY} would have shipped checkpoint "
        f"400, but over the committed sweep the maximum is checkpoint {best} "
        f"({sweep[best][HEADLINE_KEY]}), not 400 ({sweep[400][HEADLINE_KEY]}).\n"
        f"  full sweep: "
        f"{ {step: sweep[step][HEADLINE_KEY] for step in sorted(sweep)} }\n"
        f"  Either the argument needs to name checkpoint {best}, or a result file is wrong."
    )


def test_sweep_checkpoints_are_comparable_on_one_suite():
    """Comparing scores across checkpoints is only valid if they were measured on one suite.

    Every leaderboard must report the same row count and the same benign pool size; otherwise
    "400 scored higher" is comparing different tests and the argmax above means nothing.
    """
    sweep = _sweep()
    shapes = {
        step: (board.get("n_rows"), board.get("n_global_benign")) for step, board in sweep.items()
    }
    distinct = set(shapes.values())
    assert len(distinct) == 1, (
        f"The sweep's leaderboards were not all measured on the same suite, so their scores "
        f"are not comparable and the selection argument does not follow.\n"
        f"  (n_rows, n_global_benign) per checkpoint: "
        f"{ {step: shapes[step] for step in sorted(shapes)} }"
    )


def test_every_sweep_checkpoint_reports_the_headline_metric():
    """A leaderboard missing the selection metric would silently drop out of the argmax."""
    sweep = _sweep()
    blank = sorted(step for step, board in sweep.items() if board.get(HEADLINE_KEY) is None)
    assert not blank, (
        f"These committed leaderboards carry no {HEADLINE_KEY}: {blank}.\n"
        f"  They would be invisible to the selection comparison. Re-run them, or remove them "
        f"from the results directory."
    )


def test_paired_accuracy_claims_match_the_cfp_artifacts():
    """The other half of the argument: 300's paired accuracy held where 400's collapsed."""
    shipped_match = _find(
        r"CFP paired accuracy \*\*(0\.\d+)\*\* over (\d+) counterfactual pairs",
        "shipped-checkpoint paired accuracy",
    )
    collapsed_match = _find(
        r"paired accuracy collapsed\s*\n?\s*to (0\.\d+)",
        "checkpoint-400 paired-accuracy collapse",
    )

    for tag, claimed, label in (
        ("ckpt300", shipped_match.group(1), "shipped checkpoint"),
        ("ckpt400", collapsed_match.group(1), "checkpoint 400"),
    ):
        path = RESULTS / f"cfp_notinject.{tag}.json"
        assert path.exists(), (
            f"README.md quotes a paired accuracy ({claimed}) for the {label}, but "
            f"{path.relative_to(REPO)} is not committed."
        )
        actual = json.loads(path.read_text(encoding="utf-8"))["cfp"]["paired_acc"]
        assert _close(claimed, actual), (
            f"README.md claims paired accuracy {claimed} for the {label}, but "
            f"{path.name} records {actual}.\n"
            f"  Fix whichever is wrong: the README, or the result file."
        )

    assert float(collapsed_match.group(1)) < float(shipped_match.group(1)), (
        f"The README's argument requires checkpoint 400's paired accuracy "
        f"({collapsed_match.group(1)}) to be WORSE than the shipped checkpoint's "
        f"({shipped_match.group(1)}). As quoted, it is not — the reasoning is inverted."
    )


def test_pair_count_in_the_paired_accuracy_claim_matches_the_artifact():
    """The "over 400 counterfactual pairs" denominator is the one the run actually scored."""
    match = _find(
        r"CFP paired accuracy \*\*0\.\d+\*\* over (\d+) counterfactual pairs",
        "counterfactual pair count",
    )
    claimed = int(match.group(1))
    artifact = json.loads((RESULTS / "cfp_notinject.ckpt300.json").read_text(encoding="utf-8"))
    actual = artifact["cfp"]["n_pairs"]
    assert claimed == actual, (
        f"README.md says the paired accuracy is over {claimed} counterfactual pairs, but "
        f"cfp_notinject.ckpt300.json scored {actual}.\n"
        f"  Fix whichever is wrong: the README, or the result file."
    )
