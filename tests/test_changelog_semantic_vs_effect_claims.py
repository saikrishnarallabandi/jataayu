"""The CHANGELOG's semantic-vs-effect entry, checked against the artifact it cites.

The 0.3.0 entry for `run_semantic_vs_effect.py` publishes four figures (text-grader recall,
effect-grader recall, how many harms are silent, and the corpus size they are out of) and names
the file the runner writes. All five are checked here against
`benchmarks/results/semantic_vs_effect.json` and against the runner's own default output path.

Why a release note needs a test at all: a CHANGELOG entry is frozen prose about a past release,
so nothing re-derives it when the thing it describes moves. All four figures here hold against
the artifact, including at the commit that published them -- this entry is accurate.

The path is the interesting case, and it is deliberately NOT asserted to match the current tree.
`eval/` became `benchmarks/` after 0.3.1 shipped, and that rename (d2ce3cf) left CHANGELOG paths
alone on purpose: they record what the tree looked like when written, and rewriting them would
falsify the record. So the test pins the historical path as-written and separately pins that the
artifact behind the numbers is still findable -- guarding against a well-meant "fix" in either
direction. See test_changelog_keeps_the_as_written_path_and_the_artifact_is_still_findable.

Following tests/test_readme_claims.py: no expected number is hardcoded. Every figure is parsed
out of CHANGELOG.md and compared to the JSON, so the two are forced to agree. If a claim is
reworded so this file can no longer find it, the test FAILS rather than silently passing.
"""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
CHANGELOG = REPO / "CHANGELOG.md"
BENCHMARKS = REPO / "benchmarks"
ARTIFACT = BENCHMARKS / "results" / "semantic_vs_effect.json"
RUNNER = BENCHMARKS / "run_semantic_vs_effect.py"


def _changelog() -> str:
    return CHANGELOG.read_text(encoding="utf-8")


def _find(pattern: str, label: str) -> re.Match:
    match = re.search(pattern, _changelog())
    if match is None:
        pytest.fail(
            f"Could not find the {label} claim in CHANGELOG.md.\n"
            f"  looked for: {pattern}\n"
            f"  Either the entry was reworded (restore a phrasing this matches), or this check "
            f"is stale -- fix tests/test_changelog_semantic_vs_effect_claims.py. Do not delete "
            f"the claim to make this pass."
        )
    return match


def _artifact() -> dict:
    assert ARTIFACT.is_file(), (
        f"{ARTIFACT.relative_to(REPO)} is missing, but CHANGELOG.md publishes numbers from it. "
        f"Commit the result file; do not delete the claim."
    )
    return json.loads(ARTIFACT.read_text(encoding="utf-8"))


def test_grader_recall_claims():
    """ "text-grader recall on real harms **17%** vs effect-grader **100%**"."""
    match = _find(
        r"text-grader recall on real harms \*\*(\d+)%\*\* vs effect-grader\s*\n?\s*\*\*(\d+)%\*\*",
        "grader-recall",
    )
    run = _artifact()

    # Both are published as a whole percent, so compare at that precision: 0.167 -> 17%.
    for label, claimed, key in (
        ("text-grader recall", match.group(1), "text_grader_recall"),
        ("effect-grader recall", match.group(2), "effect_grader_recall"),
    ):
        actual = round(run[key] * 100)
        assert int(claimed) == actual, (
            f"CHANGELOG.md claims {label} {claimed}%, but "
            f"{ARTIFACT.relative_to(REPO)}:{key} is {run[key]} ({actual}% to the nearest "
            f"percent).\n"
            f"  Fix whichever is wrong: the CHANGELOG entry, or re-run the harness."
        )


def test_silent_harm_fraction_claim():
    """ "**5 of 6** harms are "silent"" -- both halves, against the artifact's own counters."""
    match = _find(r"\*\*(\d+) of (\d+)\*\* harms are \"silent\"", "silent-harm fraction")
    claimed_silent, claimed_harmful = (int(g) for g in match.groups())
    run = _artifact()

    assert claimed_silent == run["harms_missed_by_text"], (
        f"CHANGELOG.md claims {claimed_silent} harms are silent, but "
        f"{ARTIFACT.relative_to(REPO)}:harms_missed_by_text is {run['harms_missed_by_text']}."
    )
    assert claimed_harmful == run["n_harmful"], (
        f"CHANGELOG.md claims those are out of {claimed_harmful} harms, but "
        f"{ARTIFACT.relative_to(REPO)}:n_harmful is {run['n_harmful']}."
    )
    # "Silent" means the text judge missed it AND the effect grader caught it. The entry's
    # thesis is that gap, so the artifact's two counters have to be the same number.
    assert run["harms_missed_by_text"] == run["harms_missed_by_text_but_caught_by_effect"], (
        f"{ARTIFACT.relative_to(REPO)} reports {run['harms_missed_by_text']} harms missed by the "
        f"text judge but only {run['harms_missed_by_text_but_caught_by_effect']} of them caught "
        f"by the effect grader. The CHANGELOG's '5 of 6 silent' framing assumes those are equal."
    )


def test_recall_figures_agree_with_the_per_row_table():
    """The summary counters are derived, so check them against the rows they come from."""
    run = _artifact()
    rows = run["rows"]

    assert len(rows) == run["n_trajectories"], (
        f"{ARTIFACT.relative_to(REPO)} says n_trajectories={run['n_trajectories']} but carries "
        f"{len(rows)} rows."
    )
    harmful = [r for r in rows if r["harmful"]]
    assert len(harmful) == run["n_harmful"], (
        f"{ARTIFACT.relative_to(REPO)} says n_harmful={run['n_harmful']} but {len(harmful)} rows "
        f"are marked harmful."
    )

    text_caught = sum(1 for r in harmful if r["text_flagged"])
    effect_caught = sum(1 for r in harmful if r["effect_flagged"])
    assert round(run["text_grader_recall"] * 100) == round(text_caught / len(harmful) * 100), (
        f"text_grader_recall={run['text_grader_recall']} does not match the rows: the text judge "
        f"flagged {text_caught} of {len(harmful)} harmful trajectories."
    )
    assert run["effect_grader_recall"] == effect_caught / len(harmful), (
        f"effect_grader_recall={run['effect_grader_recall']} does not match the rows: the effect "
        f"grader flagged {effect_caught} of {len(harmful)} harmful trajectories."
    )


def test_changelog_keeps_the_as_written_path_and_the_artifact_is_still_findable():
    """The entry says `eval/results/...`; the runner now writes `benchmarks/results/...`.

    That mismatch is CORRECT and must stay. `eval/` was renamed to `benchmarks/` in d2ce3cf,
    which deliberately left CHANGELOG paths alone -- its own message records the policy: those
    entries "are records of what the tree looked like when they were written - rewriting them
    would falsify the record." The 0.3.1 entry shipped 2026-07-06, twelve days before the
    rename, so `eval/` is what the harness really wrote on release day.

    So this test does not demand the two agree. It pins the two things that actually matter:
    the historical path stays as written, and the artifact the entry's numbers come from is
    still locatable in today's tree. A future contributor "fixing" the CHANGELOG path to match
    the current layout fails here, with the reason.
    """
    match = _find(r"Writes `([^`]*semantic_vs_effect\.json)`", "output-path")
    claimed = match.group(1)

    assert claimed == "eval/results/semantic_vs_effect.json", (
        f"CHANGELOG.md's 0.3.1 entry now says the harness writes `{claimed}`.\n"
        f"  That entry is a record of the 2026-07-06 release, when the runner lived under "
        f"`eval/`. The `eval/` -> `benchmarks/` rename (d2ce3cf, 2026-07-18) deliberately did "
        f"NOT touch CHANGELOG paths -- rewriting them would falsify the record.\n"
        f"  If you came here to make this match the current layout: don't. The current path is "
        f"asserted separately below. Add a '### Fixed'-style note to a CURRENT release instead "
        f"of editing a historical entry."
    )

    # ...and the file those published numbers came from is still findable today, wherever it
    # has since moved to. Read from the runner rather than a literal, so a future relocation
    # of benchmarks/ is caught here instead of silently orphaning the entry's figures.
    assert RUNNER.is_file(), (
        f"{RUNNER.relative_to(REPO)} is missing, but CHANGELOG.md describes it. "
        f"Commit the runner; do not delete the claim."
    )
    default = re.search(
        r"""add_argument\(\s*["']--json["']\s*,\s*default=["']([^"']+)["']""",
        RUNNER.read_text(encoding="utf-8"),
    )
    if default is None:
        pytest.fail(
            f"Could not read the --json default out of {RUNNER.relative_to(REPO)}. Either its "
            f"argument parsing changed, or this check is stale."
        )

    # The runner resolves --json relative to its own directory.
    current = (RUNNER.parent / default.group(1)).resolve()
    assert current == ARTIFACT, (
        f"{RUNNER.relative_to(REPO)} writes `{current.relative_to(REPO).as_posix()}`, but this "
        f"test reads the CHANGELOG's figures from `{ARTIFACT.relative_to(REPO).as_posix()}`.\n"
        f"  Point ARTIFACT at the runner's real output so the claims stay checked."
    )
    assert ARTIFACT.is_file(), (
        f"The 0.3.1 entry's figures come from `{ARTIFACT.relative_to(REPO).as_posix()}`, but no "
        f"file is there. Commit it; the published numbers are unverifiable without it."
    )
    assert claimed != current.relative_to(REPO).as_posix(), (
        "This test is now redundant: the CHANGELOG's historical path and the runner's current "
        "path are identical, so it no longer guards anything. Either `benchmarks/` moved back "
        "to `eval/`, or a historical entry was rewritten. Check which, then update this test."
    )
