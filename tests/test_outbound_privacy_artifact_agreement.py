"""The two committed outbound-privacy artifacts are one measurement, so they must agree.

`benchmarks/results/outbound_privacy_v1.json` and
`benchmarks/results/outbound_privacy_gretelai.json` are both produced by
`benchmarks/run_outbound_privacy_bench.py`. The command documented for the second
(`benchmarks/README_hf.md`) passes `--source gretelai --hf-limit 400 --surface public`,
and every one of those is already the runner's default — so the only thing it changes is
`--out`. The two files are therefore the same run under two names, and the leaderboard
lists them as two separate `egress` rows.

That made a stale figure invisible. Both rows carry `"metrics": {}` in `RESULTS.jsonl`, so
the generated leaderboard prints them as `unattributed` with no numbers; nothing compared
them to each other, and nothing re-ran the second when the detector moved. The `v1` file was
regenerated and its detection moved by one message; the `gretelai` file kept the older count
and no test noticed, because no test read it at all.

These checks do not re-run the benchmark — it needs `datasets` and a network download, which
CI does not have. They assert what holds without re-running: that the documented command is
still a default-only run (so the two files really are one measurement), that the artifact
carries the `repeat` count proving it came from the runner that writes it, and that two
files both claiming to be current never disagree about detection. Latency is deliberately
excluded throughout — it is host-dependent and the two files were timed in separate passes.

If a future change makes these genuinely different measurements (a different corpus, split,
surface, or source), these tests should be rewritten to assert the new relationship, not
deleted: deleting them restores exactly the blind spot that let one row go stale.
"""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "benchmarks" / "results"
V1 = RESULTS / "outbound_privacy_v1.json"
GRETELAI = RESULTS / "outbound_privacy_gretelai.json"


def _load(path: Path) -> dict:
    if not path.exists():
        pytest.fail(
            f"{path.relative_to(REPO)} is missing, but the leaderboard still lists it as an "
            f"egress row. Either restore the artifact or drop its row from RESULTS.jsonl."
        )
    return json.loads(path.read_text(encoding="utf-8"))


def test_both_artifacts_describe_the_same_corpus():
    """A differing corpus would mean they are not the same run after all."""
    v1, gretelai = _load(V1), _load(GRETELAI)
    for key in ("corpus_source", "surface", "n_total", "n_positive", "n_benign"):
        assert v1.get(key) == gretelai.get(key), (
            f"{key} differs between the two outbound-privacy artifacts:\n"
            f"  outbound_privacy_v1.json      : {v1.get(key)!r}\n"
            f"  outbound_privacy_gretelai.json: {gretelai.get(key)!r}\n"
            f"  The documented gretelai command only overrides --out, so these should be the "
            f"same run. If they are now genuinely different measurements, rewrite this test to "
            f"assert the new relationship rather than deleting it."
        )


def test_neither_artifact_fell_back_to_the_curated_corpus():
    """A fallback run reports a reason and a much smaller n; it is not the published corpus."""
    for path in (V1, GRETELAI):
        data = _load(path)
        reason = data.get("hf_unavailable_reason")
        assert reason is None, (
            f"{path.relative_to(REPO)} records hf_unavailable_reason={reason!r}, so it is the "
            f"curated fallback corpus, not the public dataset its corpus_source names. "
            f"Re-run it with the download available."
        )


def test_the_gretelai_command_only_overrides_the_output_path():
    """The duplication, asserted against the runner itself rather than against the other file.

    This is the structural claim: every flag `benchmarks/README_hf.md` documents for the
    gretelai artifact is already the runner's default, so the command cannot produce a
    different measurement from a default run — only a different filename. Checked against
    the parser so it fails if a default moves and the two files stop being one run.
    """
    runner = REPO / "benchmarks" / "run_outbound_privacy_bench.py"
    source = runner.read_text(encoding="utf-8")

    # flag -> (value as the README documents it, value as the runner spells its default)
    documented = {
        "--source": ("gretelai", '"gretelai"'),
        "--surface": ("public", '"public"'),
        "--hf-limit": ("400", "400"),
    }
    for flag, (shown, as_default) in documented.items():
        pattern = (
            rf'add_argument\(\s*\n?\s*"{re.escape(flag)}"'  # the flag
            r"(?:[^)]*?)"  # its other kwargs
            rf"default={re.escape(as_default)}"  # the default we expect
        )
        assert re.search(pattern, source, re.DOTALL), (
            f"benchmarks/README_hf.md documents `{flag} {shown}` as the command "
            f"that produces outbound_privacy_gretelai.json, but that is no longer the runner's "
            f"default in {runner.relative_to(REPO)}.\n"
            f"  If the default genuinely changed, the two artifacts are no longer the same run "
            f"and the leaderboard's two egress rows now mean different things — say so in the "
            f"README instead of leaving them to be compared by eye."
        )


def test_the_gretelai_artifact_carries_the_repeat_count_it_averages():
    """A missing `repeat` reads as an averaged figure that was never averaged.

    The runner defaults to `--repeat 1` and records it. An artifact without the key predates
    the runner that writes it, which is the same provenance gap that let this file go stale
    while nothing read it.
    """
    gretelai = _load(GRETELAI)
    assert "repeat" in gretelai, (
        "benchmarks/results/outbound_privacy_gretelai.json has no `repeat` key, so it predates "
        "the runner whose command benchmarks/README_hf.md names as its producer — it is not "
        "that command's output. Re-run it:\n"
        "  python benchmarks/run_outbound_privacy_bench.py --source gretelai --hf-limit 400 "
        "--surface public --out benchmarks/results/outbound_privacy_gretelai.json"
    )
    assert isinstance(gretelai["repeat"], int) and gretelai["repeat"] >= 1, (
        f"`repeat` must be a positive integer; the artifact records {gretelai['repeat']!r}."
    )


def test_the_artifacts_do_not_disagree_about_detection():
    """If both files are current they describe one measurement, so detection must match.

    Skipped rather than failed when only one of the two has been regenerated: the files are
    regenerated by separate commands and a half-updated pair is an expected intermediate
    state, not a defect in either file. What is never acceptable is both claiming to be
    current and disagreeing.
    """
    v1, gretelai = _load(V1), _load(GRETELAI)
    if ("repeat" in v1) != ("repeat" in gretelai):
        pytest.skip(
            "Only one of the two outbound-privacy artifacts has been regenerated "
            "(`repeat` present in one, absent in the other); nothing to compare yet."
        )
    for key in (
        "detection_status_based",
        "detection_by_split",
        "detection_in_scope_only",
        "per_category",
        "over_redaction",
    ):
        assert v1.get(key) == gretelai.get(key), (
            f"{key} disagrees between the two outbound-privacy artifacts, which score the "
            f"same corpus with the same code:\n"
            f"  outbound_privacy_v1.json      : {json.dumps(v1.get(key), sort_keys=True)[:300]}\n"
            f"  outbound_privacy_gretelai.json: "
            f"{json.dumps(gretelai.get(key), sort_keys=True)[:300]}\n"
            f"  One of them is stale. Re-run it:\n"
            f"    python benchmarks/run_outbound_privacy_bench.py --source gretelai "
            f"--hf-limit 400 --surface public --out benchmarks/results/"
            f"outbound_privacy_gretelai.json"
        )
