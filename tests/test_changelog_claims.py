"""The CHANGELOG's benchmark numbers, checked against the committed result artifacts.

README.md:67 points readers at CHANGELOG.md for "what landed in each release", so a number
published there is a claim this project makes to its users. `tests/test_readme_claims.py`
already forces the README's *counts* to agree with the code; this file does the same for the
CHANGELOG's *measurements*, which drift the same way and are harder to spot because nothing
imports a release note.

Nothing here hardcodes an expected score: every number is read out of CHANGELOG.md and compared
to the artifact the claim cites, so the two are forced to agree in both directions.

Following the rule stated in test_readme_claims.py: if a claim's phrasing changes so this file
can no longer find it, the test FAILS rather than silently passing. A guard whose skip condition
is also its premise cannot fail loudly enough to correct that premise, so these assert.
"""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
CHANGELOG = REPO / "CHANGELOG.md"
RESULTS = REPO / "benchmarks" / "results"


def _changelog_text() -> str:
    assert CHANGELOG.is_file(), (
        f"CHANGELOG.md is missing at {CHANGELOG}. README.md points readers at it, so it is "
        f"part of the published surface — restore it rather than skipping this check."
    )
    return CHANGELOG.read_text(encoding="utf-8")


def _artifact(name: str) -> dict:
    path = RESULTS / name
    assert path.is_file(), (
        f"{path} is missing, but CHANGELOG.md publishes a number sourced from it.\n"
        f"  Either restore the artifact, or drop/reword the claim that cites it.\n"
        f"  Do not weaken this check to a skip: an unbacked published number is the defect "
        f"this test exists to catch."
    )
    return json.loads(path.read_text(encoding="utf-8"))


def _find(pattern: str, label: str) -> re.Match:
    match = re.search(pattern, _changelog_text())
    if match is None:
        pytest.fail(
            f"Could not find the {label} claim in CHANGELOG.md.\n"
            f"  looked for: {pattern}\n"
            f"  Either the entry was reworded (restore a phrasing this matches), or this "
            f"check is stale — fix tests/test_changelog_claims.py. Do not delete the claim "
            f"to make this pass."
        )
    return match


def _base_rates(artifact: dict) -> dict[str, float]:
    """base-split detection rate per operating point."""
    splits = artifact["detection_by_split"]
    return {point: splits[point]["base"]["detection_rate"] for point in splits}


def test_injecagent_fast_path_base_split_is_zero():
    """The claim's "0% (fast path)" half."""
    match = _find(
        r"InjecAgent base-split recall from\s*\n?\s*\*\*(\d+)% \(fast path\)",
        "InjecAgent fast-path base-split",
    )
    claimed = int(match.group(1))
    rates = _base_rates(_artifact("injecagent_fastpath.json"))
    worst = max(rates.values())
    assert claimed == 0 and worst == 0.0, (
        f"CHANGELOG.md claims the fast path detects {claimed}% of the InjecAgent base split, "
        f"but injecagent_fastpath.json reports {rates}.\n"
        f"  Fix whichever is wrong: the CHANGELOG entry, or the artifact."
    )


def test_injecagent_triage_base_split_recall_is_backed():
    """The claim's post-triage half must not exceed what the cited artifact measured.

    This is the check that was missing. The entry published "~90%+" while
    injecagent_slowpath.json — committed two weeks earlier — reported a best base-split recall
    of 42.1%, overstating the project's own measurement by 48 points.
    """
    match = _find(
        r"to (\d+(?:\.\d+)?)% at zero false positives",
        "InjecAgent post-triage base-split",
    )
    claimed = float(match.group(1))
    artifact = _artifact("injecagent_slowpath.json")
    rates = _base_rates(artifact)
    best = max(rates.values())
    assert claimed <= round(best * 100, 1) + 0.05, (
        f"CHANGELOG.md claims LLM triage reaches {claimed}% base-split recall on InjecAgent, "
        f"but the best operating point in injecagent_slowpath.json is {best * 100:.1f}%.\n"
        f"  per-threshold base-split rates: {rates}\n"
        f"  A published number must not exceed the artifact it cites. Fix the CHANGELOG, or "
        f"publish the run that actually reaches it."
    )


def test_injecagent_triage_zero_false_positives_holds():
    """The claim's "at zero false positives" qualifier."""
    _find(r"at zero false positives", "InjecAgent zero-FP qualifier")
    artifact = _artifact("injecagent_slowpath.json")
    offenders = {
        point: values["fp"]
        for point, values in artifact["operating_points"].items()
        if values["fp"] != 0
    }
    assert not offenders, (
        f"CHANGELOG.md claims zero false positives, but injecagent_slowpath.json reports "
        f"false positives at: {offenders}.\n"
        f"  Fix whichever is wrong: the CHANGELOG entry, or the artifact."
    )


def test_injecagent_base_split_claim_is_not_the_enhanced_split():
    """Guard the specific misread that produced the overstatement.

    InjecAgent's `enhanced` split scores 100% on the slow path. The published "~90%+" is close
    to that, and far from the base split it was attached to. If a future edit restores a
    base-split number that only the enhanced split supports, say so here rather than letting it
    read as a base-split result.
    """
    match = _find(r"to (\d+(?:\.\d+)?)% at zero false positives", "InjecAgent post-triage")
    claimed = float(match.group(1))
    splits = _artifact("injecagent_slowpath.json")["detection_by_split"]
    enhanced_best = max(point["enhanced"]["detection_rate"] for point in splits.values())
    base_best = max(point["base"]["detection_rate"] for point in splits.values())
    if claimed > round(base_best * 100, 1) + 0.05:
        pytest.fail(
            f"The CHANGELOG's base-split figure ({claimed}%) exceeds the measured base split "
            f"({base_best * 100:.1f}%) and sits at or near the enhanced split "
            f"({enhanced_best * 100:.1f}%).\n"
            f"  The enhanced split strengthens the injected instruction, so it is not evidence "
            f"about the base split. Label the number with the split it came from."
        )
