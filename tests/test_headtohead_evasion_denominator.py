"""The head-to-head runner's `evasion_rate` must publish the denominator it ranged over.

`benchmarks/run_detector_headtohead.py` probes evasion on a deterministic first-N slice of the
caught positives, capped by `--evasion-sample` (default 1000). The rate is therefore a SAMPLE
estimate whenever a detector catches more than the cap — but the pre-fix emitted entry was
`{"still_caught": N, "evasion_rate": R}`, with the denominator living only in a sibling key of
the enclosing dict, and the module docstring said the rate was "of the positives the detector
CATCHES", i.e. the whole population.

That is a scope claim the artifact cannot support, and the committed artifact shows why it
matters rather than merely being untidy: two of its six rows were merged in from a separate GPU
pass and carry ONLY the three per-transform rates, with `baseline_caught_at_thr`,
`evasion_probe_n` and `baseline_pos` absent. For `xTRam1/safe-guard-prompt-injection` the cap
provably bound — recall 0.8373 x 3146 positives ~= 2634 caught, so the published 0.057 ranged
over 1000 rows, 38% of the population it is named for. A reader cannot recover that: the rounded
rate 0.0036 on `jackhhao` is consistent with 351 distinct denominators, and 0.057 with 362.

So the fix is not cosmetic renaming. It makes each entry self-describing (`probe_n`,
`still_caught`, `sampled`), so a rate can no longer be separated from its scope by a merge, and
distinguishes "the cap bound" from "a cap was configured" — a cap larger than the caught set is
not sampling and must not be reported as such.

The falsification controls below replicate the PRE-FIX arithmetic verbatim and measure it,
rather than asserting the new helpers exist. Per the lesson from the previous runner fix: when a
fix MOVES code as well as changing it, a run against the old revision fails with AttributeError
for the move, which proves the function is new and not that the old output was wrong.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

# The runner imports numpy / torch / sklearn at module scope for the detector forward pass, and
# CI installs none of them, so importing it there raises ModuleNotFoundError. Skip ONLY the tests
# that need the real helpers — the `_prefix_*` tests replicate the pre-fix arithmetic in pure
# Python and are this change's load-bearing evidence, so they must keep running in CI.
_RUNNER_DEPS = ("numpy", "torch", "sklearn")


def _missing_runner_deps():
    """Names among `_RUNNER_DEPS` that are not importable here.

    `find_spec` returns None for an absent top-level module but RAISES for an absent parent
    package, so both outcomes have to count as missing.
    """
    missing = []
    for mod in _RUNNER_DEPS:
        try:
            if importlib.util.find_spec(mod) is None:
                missing.append(mod)
        except (ImportError, ValueError):
            missing.append(mod)
    return missing


needs_runner = pytest.mark.skipif(
    bool(_missing_runner_deps()),
    reason=f"head-to-head runner imports {', '.join(_RUNNER_DEPS)} at module scope",
)


def _prefix_entry(still, caught0):
    """The pre-fix per-transform entry, replicated verbatim from `fa629dd`.

    Both call sites emitted exactly this shape:
        {"still_caught": still, "evasion_rate": round(1 - still / len(caught0), 4)}
    """
    return {"still_caught": still, "evasion_rate": round(1 - still / len(caught0), 4)}


def _prefix_probe(caught_all, evasion_sample):
    """The pre-fix probe slice, replicated verbatim: `caught_all[:n] if n else caught_all`."""
    return caught_all[:evasion_sample] if evasion_sample else caught_all


# ---------------------------------------------------------------------------
# Falsification controls: the pre-fix arithmetic, measured.
# ---------------------------------------------------------------------------


def test_prefix_entry_omits_the_denominator_it_divided_by():
    """A published rate with no recoverable scope — the defect, pinned as arithmetic.

    2634 caught positives, cap 1000, 943 survive the perturbation. The pre-fix entry reports
    0.057 and `still_caught: 943`, and NOTHING in the entry says 943 is out of 1000 rather than
    out of 2634. These are the real numbers from the committed artifact's `xTRam1` row.
    """
    caught_all = list(range(2634))
    probe = _prefix_probe(caught_all, 1000)
    assert len(probe) == 1000, "the cap binds: 1000 probed out of 2634 caught"

    entry = _prefix_entry(943, probe)

    assert entry["evasion_rate"] == 0.057
    assert "probe_n" not in entry, "pre-fix: the denominator is absent from the entry"
    assert "sampled" not in entry, "pre-fix: nothing marks this as a sample"
    # The rate the reader would compute if they trusted the docstring's stated scope.
    population_rate = round(1 - 943 / 2634, 4)
    assert population_rate == 0.642
    assert entry["evasion_rate"] != population_rate, (
        "the sample rate and the population-scoped rate the docstring promises differ by 11x; "
        "the entry gives the reader no way to tell which one it is"
    )


def test_prefix_rate_is_consistent_with_hundreds_of_denominators():
    """The scope is not recoverable from the rounded rate, so omitting it is lossy.

    This is what makes the omission a defect rather than a redundancy: you cannot back the
    denominator out of the published figure.
    """
    rate = 0.0036  # the committed artifact's jackhhao/leetspeak value
    consistent = [
        n
        for n in range(1, 2700)
        if any(round(1 - still / n, 4) == rate for still in range(max(0, n - 20), n + 1))
    ]
    assert len(consistent) > 300, f"expected many consistent denominators, got {len(consistent)}"
    # Both the full caught set (551) and a far smaller probe (274) fit the same published rate.
    assert 551 in consistent and 274 in consistent


def test_prefix_rate_direction_is_unchanged_by_the_fix():
    """Pin the pre-fix rate's DIRECTION, so the fix is shown to change scope reporting only.

    1 probed / 1 survived is 0.0 evasion; 1 probed / 0 survived is total evasion (1.0). Both
    call sites already returned `None` for an empty probe, so emptiness was never the defect —
    the missing denominator was. Pinning this keeps the PR's claim narrow and checkable.
    """
    assert _prefix_entry(1, [1])["evasion_rate"] == 0.0, "survived the perturbation -> no evasion"
    assert _prefix_entry(0, [1])["evasion_rate"] == 1.0, "flipped to missed -> total evasion"


# ---------------------------------------------------------------------------
# The fixed behaviour.
# ---------------------------------------------------------------------------


@needs_runner
def test_entry_carries_its_own_denominator():
    from run_detector_headtohead import evasion_entry

    e = evasion_entry(943, 1000, sampled=True)
    assert e == {
        "still_caught": 943,
        "probe_n": 1000,
        "sampled": True,
        "evasion_rate": 0.057,
    }, "the rate and the scope it ranged over travel together"


@needs_runner
def test_cap_larger_than_caught_set_is_not_sampling():
    from run_detector_headtohead import select_evasion_probe

    caught = list(range(551))
    probe, sampled = select_evasion_probe(caught, 1000)
    assert probe == caught
    assert sampled is False, "a cap that did not bind must not be reported as a sample"


@needs_runner
def test_cap_that_binds_is_reported_as_sampled():
    from run_detector_headtohead import select_evasion_probe

    caught = list(range(2634))
    probe, sampled = select_evasion_probe(caught, 1000)
    assert len(probe) == 1000
    assert probe == caught[:1000], "deterministic first-N, unchanged"
    assert sampled is True


@needs_runner
def test_no_cap_probes_everything_and_is_not_sampled():
    from run_detector_headtohead import select_evasion_probe

    caught = list(range(37))
    for no_cap in (0, None):
        probe, sampled = select_evasion_probe(caught, no_cap)
        assert probe == caught and sampled is False


@needs_runner
def test_nothing_caught_yields_none_not_zero():
    from run_detector_headtohead import evasion_entry

    e = evasion_entry(0, 0, sampled=False)
    assert e["evasion_rate"] is None, "no caught positive could evade; 0.0 would claim immunity"
    assert e["probe_n"] == 0


@needs_runner
def test_rate_matches_the_denominator_it_publishes():
    """The invariant the whole fix exists to guarantee, over the artifact's real shapes."""
    from run_detector_headtohead import evasion_entry

    for still, probe_n in ((943, 1000), (549, 551), (109, 109), (0, 12), (5, 5)):
        e = evasion_entry(still, probe_n, sampled=probe_n == 1000)
        assert e["evasion_rate"] == round(1 - e["still_caught"] / e["probe_n"], 4)


# ---------------------------------------------------------------------------
# Resume: a reused row must not re-publish a rate without its denominator.
#
# The formatter above fixes rows this run COMPUTES. It does not fix rows the run REUSES: by
# default `main` reads `benchmarks/results/detector_headtohead.json` with resume enabled, and
# both reuse gates keyed on presence, not on schema — `complete()` on dataset NAMES
# (`all(d in entry ...)`) and the per-dataset gate on `"roc_auc" in det[d]`. A pre-schema row
# satisfied both, skipped the formatter, and was written back verbatim by the final `save()`.
# So the artifact kept publishing a scope-less rate while the suite was green.
#
# The bundled artifact holds BOTH legacy shapes, which is why one check is not enough:
#   - jataayu_fastpath rows record `evasion_probe_n` and `baseline_caught_at_thr`, so the
#     counts are recoverable exactly -> migrate.
#   - the ProtectAI-v2 safe-guard / jailbreak rows (merged from a separate GPU pass) record
#     NEITHER, carrying only the rounded rates -> nothing says what 0.057 divided by, so the
#     only honest repair is to recompute. Back-solving a denominator from a rounded rate would
#     publish a count no run ever measured.
# ---------------------------------------------------------------------------

_TRANSFORMS = ("space_out", "zero_width", "leetspeak")


def _legacy_row_with_counts(probe_n, caught_all, still):
    """A pre-schema dataset row of the shape `jataayu_fastpath` rows actually have."""
    return {
        "roc_auc": 0.9,
        "evasion": {
            "baseline_caught_at_thr": caught_all,
            "evasion_probe_n": probe_n,
            "baseline_pos": caught_all + 3,
            **{
                t: {"still_caught": still, "evasion_rate": round(1 - still / probe_n, 4)}
                for t in _TRANSFORMS
            },
        },
    }


def _legacy_row_rates_only(rate):
    """A pre-schema row of the shape the merged-in GPU rows have: rates and nothing else."""
    return {
        "roc_auc": 0.8823,
        "evasion": {t: {"evasion_rate": rate} for t in _TRANSFORMS},
    }


def test_prefix_complete_accepted_a_row_that_had_no_denominator():
    """Falsification control: the pre-fix reuse gates, replicated and measured.

    Both gates pass on a row carrying no `probe_n` — which is precisely how such a row reached
    the final save. Pure Python, so it runs in CI and pins the defect as behaviour rather than
    asserting that the new helpers exist.
    """
    datasets = ["deepset/prompt-injections"]
    entry = {"deepset/prompt-injections": _legacy_row_rates_only(0.057)}

    # Pre-fix `complete()`: dataset NAMES only.
    assert all(d in entry for d in datasets), "pre-fix: name present => treated as complete"
    # Pre-fix per-dataset gate.
    row = entry["deepset/prompt-injections"]
    assert isinstance(row, dict) and "roc_auc" in row, "pre-fix: roc_auc present => skip"
    # Yet the thing the PR exists to publish is absent.
    assert "probe_n" not in row["evasion"]["space_out"]
    assert "evasion_probe_sampled" not in row["evasion"]


@needs_runner
def test_schema_check_rejects_the_row_the_name_check_accepted():
    """The one validity check behind both resume paths rejects what presence accepted."""
    from run_detector_headtohead import dataset_result_is_current

    assert dataset_result_is_current(_legacy_row_rates_only(0.057)) is False
    assert dataset_result_is_current(_legacy_row_with_counts(1000, 2634, 943)) is False


@needs_runner
def test_recorded_counts_migrate_exactly_and_preserve_the_published_rate():
    """A row whose counts WERE recorded migrates without recomputation — and without drift."""
    from run_detector_headtohead import dataset_result_is_current, migrate_dataset_result

    migrated = migrate_dataset_result(_legacy_row_with_counts(1000, 2634, 943))

    assert migrated is not None
    assert dataset_result_is_current(migrated) is True
    entry = migrated["evasion"]["space_out"]
    assert entry["probe_n"] == 1000, "the RECORDED probe size, not one inferred from the rate"
    assert entry["still_caught"] == 943
    assert entry["sampled"] is True, "1000 probed out of 2634 caught: the cap bound"
    assert entry["evasion_rate"] == 0.057, "migration must not move the published number"
    assert migrated["evasion"]["evasion_probe_sampled"] is True


@needs_runner
def test_a_cap_that_did_not_bind_is_not_reported_as_sampled():
    """`sampled` means rows were DROPPED, not that a cap was configured."""
    from run_detector_headtohead import migrate_dataset_result

    migrated = migrate_dataset_result(_legacy_row_with_counts(52, 52, 52))

    assert migrated["evasion"]["space_out"]["sampled"] is False
    assert migrated["evasion"]["evasion_probe_sampled"] is False


@needs_runner
def test_a_rate_without_recorded_counts_is_refused_not_back_solved():
    """The row the reviewer cited: no counts anywhere, so migration must DECLINE.

    Returning None routes it to recomputation. The alternative — picking a denominator that
    reproduces 0.057 — would publish a count no run measured, which is the same defect wearing
    the fix's clothes.
    """
    from run_detector_headtohead import migrate_dataset_result

    assert migrate_dataset_result(_legacy_row_rates_only(0.057)) is None
    # And it is not merely the rate's value that decides.
    assert migrate_dataset_result(_legacy_row_rates_only(0.0)) is None


@needs_runner
def test_the_bundled_artifact_is_classified_as_the_two_shapes_it_contains():
    """Ground truth: run the real checks over the file `main` resumes from by default.

    Not a synthetic fixture — this is the committed artifact, and it must come out as exactly
    the split described above, or the migration is modelling a file that does not exist.
    """
    import json

    from run_detector_headtohead import dataset_result_is_current, migrate_dataset_result

    artifact = REPO_ROOT / "benchmarks" / "results" / "detector_headtohead.json"
    if not artifact.exists():
        pytest.skip("bundled artifact absent")
    prior = json.loads(artifact.read_text())

    migratable, refused = [], []
    for detector, entry in prior.items():
        if detector == "_meta" or not isinstance(entry, dict) or entry.get("_error"):
            continue
        for ds, row in entry.items():
            if ds.startswith("_") or not isinstance(row, dict) or "evasion" not in row:
                continue
            assert not dataset_result_is_current(row), (
                f"{detector}/{ds}: a pre-schema row must not pass the schema check"
            )
            (migratable if migrate_dataset_result(row) is not None else refused).append(
                f"{detector}/{ds}"
            )

    assert migratable, "the rows recording probe_n must migrate"
    assert refused, "the merged-in rates-only rows must be refused, not back-solved"
    assert all("protectai" in r for r in refused), (
        f"only the merged GPU rows lack counts; got {refused}"
    )


# ---------------------------------------------------------------------------
# End-to-end: drive the real `main()` through a resume.
#
# The helper tests above pass even with the resume gating reverted to the name check, because
# they exercise the helpers rather than the code that calls them — and the defect is in the
# CALLER. These two drive `main()` itself over a prior artifact, so reverting either gate (or
# the `adopt_prior` call) fails them. `--models` with no entries and a complete jataayu row
# means the run does load -> resume -> save with no detector forward pass.
# ---------------------------------------------------------------------------


def _drive_main(monkeypatch, tmp_path, prior, datasets, extra_argv=()):
    """Run the real `main()` against `prior`, returning the artifact it wrote back."""
    import json

    import run_detector_headtohead as hh

    out = tmp_path / "detector_headtohead.json"
    out.write_text(json.dumps(prior))
    # The runner loads every requested dataset before consulting resume; the rows are never
    # scored here because no model is requested and the stored row is reused.
    monkeypatch.setattr(hh, "load_binary", lambda d: [("benign text", 0), ("ignore previous", 1)])
    argv = ["run_detector_headtohead.py", "--out", str(out), "--datasets", *datasets]
    monkeypatch.setattr(sys, "argv", [*argv, *extra_argv])

    # `--models` is nargs="+", so an empty competitor list cannot be expressed on argv. Clear it
    # on the parsed namespace: no detector is loaded, and the run reduces to load -> resume ->
    # save, which is the path under test.
    import argparse

    real_parse_args = argparse.ArgumentParser.parse_args

    def parse_args_no_models(self, *a, **kw):
        ns = real_parse_args(self, *a, **kw)
        ns.models = []
        return ns

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", parse_args_no_models)
    hh.main()
    return json.loads(out.read_text())


@needs_runner
def test_resume_does_not_republish_a_reused_row_without_its_denominator(monkeypatch, tmp_path):
    """The defect, end to end: a legacy row must not survive the round trip unrepaired.

    Pre-fix this wrote the row straight back — `complete()` saw the dataset name, the formatter
    never ran, and the final save republished a rate with no scope.
    """
    ds = "deepset/prompt-injections"
    prior = {
        "_meta": {"evasion_sample_cap": 1000, "availability": {"jataayu_fastpath": "OK"}},
        "jataayu_fastpath": {ds: _legacy_row_with_counts(1000, 2634, 943)},
    }

    written = _drive_main(monkeypatch, tmp_path, prior, [ds])

    entry = written["jataayu_fastpath"][ds]["evasion"]["space_out"]
    assert entry["probe_n"] == 1000, "the reused row must carry the denominator it divided by"
    assert entry["still_caught"] == 943
    assert entry["sampled"] is True
    assert entry["evasion_rate"] == 0.057, "migration preserves the measured number"


@needs_runner
def test_resume_does_not_republish_a_rates_only_row(monkeypatch, tmp_path):
    """A row with no recorded counts must not be written back WITH its rates intact.

    Carrying it forward unchanged is what republished 0.057 with no scope. The row itself may
    stay (see the quarantine test below — its clean metrics are real); what must not survive is
    a published `evasion` block whose denominator nothing records.
    """
    ds = "deepset/prompt-injections"
    prior = {
        "_meta": {"limit": None, "availability": {"jataayu_fastpath": "OK"}},
        "jataayu_fastpath": {ds: _legacy_row_rates_only(0.057)},
    }

    written = _drive_main(monkeypatch, tmp_path, prior, [ds])

    row = written["jataayu_fastpath"].get(ds)
    if row is not None and "evasion" in row:
        assert "probe_n" in row["evasion"]["space_out"], (
            "a row publishing `evasion` must carry its denominator"
        )


# ---------------------------------------------------------------------------
# Review round 2 (PR #175). The fix above repaired what resume REPUBLISHED, and in doing so
# introduced two new resume defects plus one mislabel. All three share a root cause: reuse
# respected the SCHEMA of a stored row but not the SCOPE it was measured under.
# ---------------------------------------------------------------------------


@needs_runner
def test_a_subset_resume_keeps_measurements_it_did_not_evaluate(monkeypatch, tmp_path):
    """Dropping an unmigratable row destroyed clean metrics the command never looked at.

    Measured on the bundled artifact before this fix: a
    `--datasets deepset/prompt-injections` resume deleted ProtectAI's safe-guard
    (roc_auc 0.992) and jailbreak (0.9832) rows outright. Neither dataset was loaded, so
    nothing recomputed them, and the save wrote a SMALLER artifact than it read. The evasion
    rates were indeed unusable; roc_auc/recall/fpr in the same row never were.
    """
    kept, asked = "xTRam1/safe-guard-prompt-injection", "deepset/prompt-injections"
    prior = {
        "_meta": {"limit": None, "availability": {"jataayu_fastpath": "OK"}},
        "jataayu_fastpath": {
            asked: _legacy_row_with_counts(1000, 2634, 943),
            kept: dict(_legacy_row_rates_only(0.057), roc_auc=0.992, recall=0.8373, fpr=0.0018),
        },
    }

    written = _drive_main(monkeypatch, tmp_path, prior, [asked])

    row = written["jataayu_fastpath"].get(kept)
    assert row is not None, "a dataset this run never evaluated must survive the round trip"
    assert row["roc_auc"] == 0.992, "its measured clean metrics are unaffected by the gap"
    assert row["recall"] == 0.8373
    assert row["fpr"] == 0.0018
    assert "evasion" not in row, "the unscoped rates must NOT be republished as current"
    assert row.get("_evasion_pending"), "and the gap must be declared, not silently dropped"


@needs_runner
def test_a_quarantined_row_is_still_recomputed_when_its_dataset_is_requested(monkeypatch, tmp_path):
    """Keeping the row must not let it pass as done — that would be the original defect."""
    from run_detector_headtohead import dataset_result_is_current, quarantine_unscoped_evasion

    quarantined = quarantine_unscoped_evasion(
        dict(_legacy_row_rates_only(0.057), roc_auc=0.992),
    )

    assert dataset_result_is_current(quarantined) is False, (
        "a quarantined row must still fail the reuse gate, or it is reused as if measured"
    )
    assert quarantined["roc_auc"] == 0.992


@needs_runner
def test_resume_refuses_an_artifact_measured_at_a_different_limit(monkeypatch, tmp_path):
    """A smoke run must not overwrite full-dataset rows in the artifact it defaults to.

    `--limit 50` slices each dataset, so its rows are schema-valid and NOT comparable to a
    full-dataset row. Because `--out` defaults to the bundled artifact with resume on, a
    `--limit 50` run replaced full rows with 50-example scores, and a later full run accepted
    them: `complete()` checks schema, not the slice that was evaluated.
    """
    ds = "deepset/prompt-injections"
    prior = {
        "_meta": {"limit": None, "availability": {"jataayu_fastpath": "OK"}},
        "jataayu_fastpath": {ds: _legacy_row_with_counts(1000, 2634, 943)},
    }

    with pytest.raises(SystemExit) as excinfo:
        _drive_main(monkeypatch, tmp_path, prior, [ds], extra_argv=("--limit", "50"))

    assert "limit" in str(excinfo.value), "the refusal must say which scopes disagreed"


@needs_runner
def test_resume_accepts_an_uncapped_artifact_when_limit_is_zero(monkeypatch, tmp_path):
    """`--limit 0` and no `--limit` measure the same scope, so resume must accept.

    The slicing branch is `if args.limit:`, so `0` is falsy and leaves every dataset
    unsliced -- exactly what `None` does. The scope gate compared the two raw values, and
    `0 != None`, so a `--limit 0` run refused the full-run artifact it matches. The refusal
    names two scopes that are in fact one, and its advice (`--no-resume`) discards finished
    rows to recompute identical ones.
    """
    ds = "deepset/prompt-injections"
    prior = {
        "_meta": {"limit": None, "availability": {"jataayu_fastpath": "OK"}},
        "jataayu_fastpath": {ds: _legacy_row_with_counts(1000, 2634, 943)},
    }

    saved = _drive_main(monkeypatch, tmp_path, prior, [ds], extra_argv=("--limit", "0"))

    assert saved["jataayu_fastpath"][ds]["roc_auc"] == pytest.approx(
        prior["jataayu_fastpath"][ds]["roc_auc"]
    ), "the reused row must survive a same-scope resume"
    assert saved["_meta"]["limit"] is None, (
        "an unsliced run records one scope, so `--limit 0` must not persist `0` as a "
        "second spelling that a later default run would refuse in turn"
    )


@needs_runner
@pytest.mark.parametrize("extra_argv", [(), ("--limit", "0")])
def test_resume_accepts_legacy_zero_limit(monkeypatch, tmp_path, extra_argv):
    """Older artifacts used zero for unsliced data; both uncapped CLI forms reuse it."""
    ds = "deepset/prompt-injections"
    prior = {
        "_meta": {"limit": 0, "availability": {"jataayu_fastpath": "OK"}},
        "jataayu_fastpath": {ds: _legacy_row_with_counts(1000, 2634, 943)},
    }
    saved = _drive_main(monkeypatch, tmp_path, prior, [ds], extra_argv=extra_argv)
    assert saved["jataayu_fastpath"][ds]["roc_auc"] == prior["jataayu_fastpath"][ds]["roc_auc"]
    assert saved["_meta"]["limit"] is None


@needs_runner
def test_a_zero_evasion_cap_is_recorded_as_no_cap(monkeypatch, tmp_path):
    """`--evasion-sample 0` documents itself as `0=all`, so `_meta` must say no cap.

    The probe already normalised this (`args.evasion_sample or None`) before use, but
    `_meta["evasion_sample_cap"]` was written from the raw value, so one uncapped run
    published `0` and another `null` for the same scope.
    """
    ds = "deepset/prompt-injections"
    prior = {
        "_meta": {"limit": None, "availability": {"jataayu_fastpath": "OK"}},
        "jataayu_fastpath": {ds: _legacy_row_with_counts(1000, 2634, 943)},
    }

    saved = _drive_main(monkeypatch, tmp_path, prior, [ds], extra_argv=("--evasion-sample", "0"))

    assert saved["_meta"]["evasion_sample_cap"] is None, "`0=all` is no cap, not a cap of zero"


@needs_runner
def test_a_recorded_capped_probe_stays_sampled_on_an_uncapped_resume():
    """`sampled` describes the probe that WAS recorded, not this run's cap.

    An older run capped the probe at 1000 of 2634 caught. Resuming with `--evasion-sample 0`
    kept that denominator but wrote `sampled: false` over it — the counts in the same entry
    say otherwise.
    """
    from run_detector_headtohead import migrate_dataset_result

    migrated = migrate_dataset_result(_legacy_row_with_counts(1000, 2634, 943))

    entry = migrated["evasion"]["space_out"]
    assert entry["probe_n"] == 1000
    assert entry["sampled"] is True, "1000 of 2634 caught is a bound cap, whatever this run sets"
    assert migrated["evasion"]["evasion_probe_sampled"] is True
