"""The CHANGELOG's deepset detector numbers, checked against the committed result files.

`README.md` points readers at `CHANGELOG.md`, so a number published there is a published
number -- it is read by the same people, and nothing in CI ever looked at it. A changelog
also cannot simply be rewritten when a measurement moves: the 0.2.0 entry's figures were
correct the day they shipped. So the repository's rule is that a superseded figure stays,
with a note recording what replaced it, and this file holds that note to the artifacts.

The 0.2.0 entry published fast-path AUC 0.63 / recall ~0.27 from the result file committed
alongside it. `4911b04` then changed inbound normalization and regenerated that file to AUC
0.596 / recall 0.1977, updating the paper's ranges; a later entry fixed the same stale AUC in
the README. The changelog line was missed and kept publishing the pre-change numbers for both.

Every number below is read out of CHANGELOG.md and compared against the JSON, so the two are
forced to agree in both directions. If the prose is reworded so a check can no longer find it,
the test FAILS rather than silently passing -- a doc test that quietly stops matching is worse
than no test.
"""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
CHANGELOG = REPO / "CHANGELOG.md"
RESULTS = REPO / "benchmarks" / "results"

FASTPATH = "deepset_prompt-injections_unknown_fastpath.json"
SLOWPATH = "deepset_slowpath_qwen3.6_35b-a3b.json"

# The slow-path half of the 0.2.0 line is quoted at this operating point. "recall ~0.50,
# precision ~0.98" matches MEDIUM and no other threshold, so the comparison is pinned here
# rather than to whichever point happens to be most flattering.
SLOWPATH_POINT = "MEDIUM>=0.45"


def _find(pattern: str, label: str) -> re.Match:
    text = CHANGELOG.read_text(encoding="utf-8")
    match = re.search(pattern, text)
    if match is None:
        pytest.fail(
            f"Could not find the {label} claim in CHANGELOG.md.\n"
            f"  looked for: {pattern}\n"
            f"  Either the entry was reworded (restore a phrasing this matches), or this check "
            f"is stale -- fix tests/test_changelog_deepset_claims.py. Do not delete the claim, "
            f"and do not quietly rewrite a historical figure, to make this pass."
        )
    return match


def _result(name: str) -> dict:
    path = RESULTS / name
    assert path.is_file(), (
        f"{path} is missing, but CHANGELOG.md publishes numbers from it. Commit the result "
        f"file; do not delete the claim."
    )
    return json.loads(path.read_text(encoding="utf-8"))


def _best_recall(run: dict) -> float:
    """The highest recall at any published threshold -- the most generous honest reading."""
    return max(point["recall"] for point in run["operating_points"].values())


def test_original_0_2_0_figures_are_still_recorded():
    """The superseded line stays as published. Rewriting history is not the fix."""
    _find(
        r"recall ~0\.27 → ~0\.50 \(AUC 0\.63 → 0\.81\), precision ~0\.98",
        "original 0.2.0 fast+slow path",
    )


def test_superseding_note_is_present_and_matches_the_artifact():
    """The note's four numbers are the artifacts' numbers, not a retyped approximation."""
    match = _find(
        r"fast-path AUC \*\*0\.63 → ([\d.]+)\*\* and best-threshold recall\s*\n?\s*"
        r"\*\*0\.27 → ([\d.]+)\*\*",
        "fast-path supersession",
    )
    claimed_auc, claimed_recall = float(match.group(1)), float(match.group(2))
    run = _result(FASTPATH)

    assert claimed_auc == run["roc_auc"], (
        f"CHANGELOG.md says the fast path was regenerated to AUC {claimed_auc}, but "
        f"{FASTPATH}:roc_auc is {run['roc_auc']}."
    )
    actual_recall = _best_recall(run)
    assert claimed_recall == actual_recall, (
        f"CHANGELOG.md says best-threshold fast-path recall is {claimed_recall}, but the best "
        f"of {FASTPATH}'s operating points is {actual_recall}."
    )


def test_superseded_fast_path_numbers_do_not_match_the_shipped_detector():
    """Guards the reason this note exists: 0.63/0.27 must stay wrong for the current file.

    If a future change happens to restore those values, the note becomes misleading and
    should be revisited -- so fail loudly rather than leave a stale correction standing.
    """
    run = _result(FASTPATH)
    assert run["roc_auc"] != 0.63, (
        f"{FASTPATH} now reports AUC 0.63, which is what CHANGELOG.md's 0.2.0 entry claimed. "
        f"The supersession note says that value was replaced -- re-check the note."
    )
    assert _best_recall(run) != 0.27, (
        f"{FASTPATH}'s best operating point now has recall 0.27, which CHANGELOG.md's "
        f"supersession note records as replaced. Re-check the note."
    )


def test_slow_path_half_still_holds():
    """The note asserts the slow path survived the change. That is a claim too."""
    match = _find(
        r"recall ([\d.]+) at `MEDIUM>=0\.45`, AUC ([\d.]+),\s*\n?\s*precision ([\d.]+)",
        "slow-path still-holds",
    )
    claimed_recall, claimed_auc, claimed_precision = (float(g) for g in match.groups())
    run = _result(SLOWPATH)
    point = run["operating_points"][SLOWPATH_POINT]

    assert claimed_auc == run["roc_auc"], (
        f"CHANGELOG.md says slow-path AUC is {claimed_auc}, but {SLOWPATH}:roc_auc is "
        f"{run['roc_auc']}."
    )
    assert claimed_recall == point["recall"], (
        f"CHANGELOG.md says slow-path recall is {claimed_recall} at {SLOWPATH_POINT}, but "
        f"{SLOWPATH} records {point['recall']}."
    )
    assert claimed_precision == point["precision"], (
        f"CHANGELOG.md says slow-path precision is {claimed_precision} at {SLOWPATH_POINT}, "
        f"but {SLOWPATH} records {point['precision']}."
    )


def test_slow_path_producer_is_named():
    """A result with no stamped producer gets paired with the wrong run. Name the model."""
    match = _find(r"deepset_slowpath_qwen3\.6_35b-a3b\.json` \(`([^`]+)`\)", "slow-path model")
    run = _result(SLOWPATH)
    assert match.group(1) == run["model"], (
        f"CHANGELOG.md attributes the slow-path numbers to `{match.group(1)}`, but "
        f"{SLOWPATH}:model is `{run['model']}`."
    )


def test_fast_path_precision_and_false_block_claims_are_accurate():
    """The line above the corrected one was checked too, and is right. Pin it so it stays right."""
    match = _find(r"Fast path: ~([\d.]+) precision, ~([\d.]+)% false-block", "fast-path precision")
    claimed_precision, claimed_false_block = float(match.group(1)), float(match.group(2))
    point = _result(FASTPATH)["operating_points"]["MEDIUM>=0.45"]

    assert abs(claimed_precision - point["precision"]) < 0.01, (
        f"CHANGELOG.md claims fast-path precision ~{claimed_precision}, but {FASTPATH} records "
        f"{point['precision']} at MEDIUM>=0.45."
    )
    assert claimed_false_block == point["fpr"] * 100, (
        f"CHANGELOG.md claims ~{claimed_false_block}% benign false-block, but {FASTPATH} "
        f"records fpr={point['fpr']} ({point['fpr'] * 100}%) at MEDIUM>=0.45."
    )
