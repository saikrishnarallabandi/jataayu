"""Tests for the first instrumented runner (`benchmarks/run_sink_overhead_bench.py`).

`utils/results.py` is only useful if a runner actually produces a row that reads `ok`, so the
load-bearing test here is the END-TO-END one: a row recorded from the live repo, checked with the
real `status()` against the real tree. Everything in the spine is already unit-tested against a
fake tree in `test_results.py`; what was never tested is the join between them, and that join is
where the previous two defects lived — a fingerprint that counted its own `__pycache__`, and ids
that collided within a second. Both were invisible to the unit tests and both would have shown up
here.

The second concern is that bookkeeping must not be able to break a measurement. The benchmark
number is the deliverable and it is already on disk before the spine is touched, so a read-only
or corrupt `RESULTS.jsonl` has to degrade to a warning. A test pins that, because the failure
mode of a try/except is that it silently swallows something it shouldn't.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

from utils import results as R  # noqa: E402

runner = pytest.importorskip(
    "run_sink_overhead_bench", reason="benchmark runner needs the jataayu package importable"
)


@pytest.fixture(autouse=True)
def _artifact_exists_like_production(tmp_path):
    """Create the artifact files these tests name, because `main()` always has.

    `record_run` now archives the artifact to a run-ID-specific copy, so it reads the file. In
    the real runner the artifact is written immediately before the call, so "the artifact exists"
    is a property of every production invocation. Tests that passed a path to a file they never
    wrote were exercising a shape `main()` cannot produce; without this, they would measure
    `record_run`'s warn-and-degrade path instead of the recording behaviour they assert on.
    """
    for name in ("out.json", "sink_overhead.json", "egress_v1.json"):
        (tmp_path / name).write_text("{}")


@pytest.fixture
def result_doc():
    """The shape `main()` builds, with the derived overhead fields it adds before recording."""
    arms = {
        "no_sink": {"n_calls": 900, "mean": 0.0131, "p50": 0.0104, "p99": 0.0590},
        "trivial_sink": {"n_calls": 900, "mean": 0.0230, "p50": 0.0201, "p99": 0.0671},
    }
    base = arms["no_sink"]["mean"]
    for arm in arms.values():
        arm["overhead_vs_no_sink_ms"] = round(arm["mean"] - base, 4)
        arm["ratio_vs_no_sink"] = round(arm["mean"] / base, 3)
    return {"benchmark": "sink overhead", "arms": arms}


def test_every_step_the_runner_claims_actually_exists():
    """A step path that does not exist makes every row from this runner read stale forever.

    This is the cheapest possible guard against the failure the spine's own docstring warns
    about: never guess a producer. If an import moves and `STEPS` is not updated, the rows keep
    being written and keep reading `stale` with no other symptom.
    """
    for step in runner.STEPS:
        assert (REPO_ROOT / step).exists(), f"declared step does not exist: {step}"


def test_declared_steps_are_the_runners_real_imports():
    """`STEPS` must name the modules the runner imports, not a plausible-looking set.

    Pins the two measured modules by the import statement that pulls them in, so deleting or
    renaming an import without touching `STEPS` fails here rather than producing rows whose
    fingerprint covers code the run no longer uses.
    """
    src = (REPO_ROOT / "benchmarks" / "run_sink_overhead_bench.py").read_text()
    assert "from jataayu.core.audit import" in src
    assert "from jataayu.guards.effect_boundary import" in src
    assert "from bench_latency import" in src
    for step in ("jataayu/core/audit.py", "jataayu/guards/effect_boundary.py"):
        assert step in runner.STEPS


def test_a_recorded_row_reads_ok_against_the_live_repo(tmp_path, result_doc):
    """THE end-to-end property: a row this runner writes is reported as current, not stale.

    Checked against the real repo tree with the real `status()`. This is the test that the
    `__pycache__` defect would have failed: importing the runner writes bytecode under
    `benchmarks/`, so a fingerprint that counted generated files would stale this row.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "sink_overhead.json",
        dataset="benchmarks/data/effect_boundary_v1.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    assert row is not None
    assert row["provenance"] == R.RECORDED
    state, reason = R.status(row)
    assert state == "ok", f"freshly recorded row is not current: {reason}"


def test_a_source_change_stales_a_recorded_row(tmp_path, result_doc, monkeypatch):
    """The staleness signal must actually fire for this runner's steps.

    A check that cannot fail reports everything as current, so prove the negative too: edit a
    declared step inside a copy of the tree and the row must flip to stale. Uses a copied step
    file under `tmp_path` rather than editing the repo.
    """
    (tmp_path / "benchmarks").mkdir()
    step = tmp_path / "benchmarks" / "bench_latency.py"
    step.write_text("# v1\n")
    monkeypatch.setattr(R, "REPO_ROOT", tmp_path)

    steps = ["benchmarks/bench_latency.py"]
    row = R.build_row(
        topic="overhead",
        recipe="sink_overhead",
        task="effect_boundary_preview",
        metrics={"no_sink_mean": 0.0131},
        steps=steps,
    )
    row["steps_hash"] = R.steps_hash(steps, tmp_path)
    assert R.status(row, tmp_path)[0] == "ok"

    step.write_text("# v2 — the measured code changed\n")
    state, reason = R.status(row, tmp_path)
    assert state == "stale"
    assert "changed" in reason


def test_the_dataset_is_recorded_as_a_step(tmp_path, result_doc):
    """Swapping the corpus changes what the number means, so the dataset belongs in the hash.

    It is passed in rather than hard-coded precisely so that `--dataset other.jsonl` records the
    corpus it actually ran on instead of the default's path.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "out.json",
        dataset="benchmarks/data/effect_boundary_v1.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    assert "benchmarks/data/effect_boundary_v1.jsonl" in row["steps"]


def test_metrics_carry_every_arm_and_the_overhead_ratio(tmp_path, result_doc):
    """The row's metrics must be enough to compare two runs without opening the artifact."""
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "out.json",
        dataset="d.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    m = row["metrics"]
    assert m["no_sink_mean"] == 0.0131
    assert m["trivial_sink_mean"] == 0.0230
    assert m["trivial_sink_ratio_vs_no_sink"] == pytest.approx(1.756, abs=1e-3)
    assert m["n_calls_per_arm"] == 900


def test_a_broken_spine_warns_instead_of_failing_the_benchmark(tmp_path, result_doc, capsys):
    """Bookkeeping must never be why a measurement reports failure.

    The benchmark number is already written to its artifact by the time the spine is touched, so
    an unwritable ledger has to degrade to a warning and `None`. Pinned because the failure mode
    of the try/except is the opposite — swallowing an error that should surface.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "out.json",
        dataset="d.jsonl",
        ledger=tmp_path / "nonexistent-dir" / "RESULTS.jsonl",
    )
    assert row is None
    assert "WARNING" in capsys.readouterr().err


def test_recording_writes_only_to_the_ledger_it_was_given(tmp_path, result_doc):
    """No test may append to the repo's real ledger.

    `RESULTS.jsonl` is an append-only provenance record. If exercising this runner wrote to it,
    its contents would depend on how many times the suite ran, and it would fill with rows whose
    artifact is a path under `/tmp` that no longer exists — provenance that describes nothing.
    That is what made `ledger` a parameter rather than a module constant.
    """
    before = R.RESULTS.read_text() if R.RESULTS.exists() else None
    ledger = tmp_path / "RESULTS.jsonl"
    runner.record_run(result_doc, artifact=tmp_path / "out.json", dataset="d.jsonl", ledger=ledger)
    assert len(R.load(ledger)) == 1
    after = R.RESULTS.read_text() if R.RESULTS.exists() else None
    assert after == before, "recording leaked into the repo's real RESULTS.jsonl"


def test_two_runs_in_the_same_second_get_distinct_ids(tmp_path, result_doc):
    """Regression guard for the id collision: a sweep records two rows, not one.

    The ledger is append-only and keyed by `run_id`, so same-second runs sharing an id meant a
    consumer deduping by it silently dropped a real result.
    """
    when = "2026-12-06T18:51:15Z"
    ids = {
        R.build_row(
            topic="overhead",
            recipe="sink_overhead",
            task="effect_boundary_preview",
            metrics={},
            steps=list(runner.STEPS),
            when=when,
        )["run_id"]
        for _ in range(2)
    }
    assert len(ids) == 2


def test_no_record_skips_the_spine_but_still_writes_the_artifact(tmp_path):
    """`--no-record` must leave the measurement intact — it opts out of bookkeeping only.

    Runs the real CLI, with `--results` pointed at a throwaway ledger so that the subprocess
    cannot touch the repo's record either way. The ledger not existing afterwards is what proves
    the opt-out; the absent "recorded" line is only a symptom.
    """
    out = tmp_path / "sink_overhead.json"
    ledger = tmp_path / "RESULTS.jsonl"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "benchmarks" / "run_sink_overhead_bench.py"),
            "--reps",
            "1",
            "--out",
            str(out),
            "--results",
            str(ledger),
            "--no-record",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(out.read_text())["arms"]["no_sink"]["mean"] > 0
    assert not ledger.exists(), "--no-record still appended to the ledger"
    assert "recorded" not in proc.stdout


def test_no_absolute_machine_path_reaches_the_committed_artifact(tmp_path):
    """The artifact is committed to a public repo, so it must not name the machine it ran on.

    `--dataset` defaults to an ABSOLUTE path (built from `__file__`), so before this the
    committed `sink_overhead.json` recorded a full filesystem path under the developer's home —
    which leaks the layout and is useless to every other reader. A path genuinely outside the
    repo is still recorded verbatim; that is the honest record of what ran.
    """
    out = tmp_path / "sink_overhead.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "benchmarks" / "run_sink_overhead_bench.py"),
            "--reps",
            "1",
            "--out",
            str(out),
            "--results",
            str(tmp_path / "RESULTS.jsonl"),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(out.read_text())
    assert doc["dataset"] == "benchmarks/data/effect_boundary_v1.jsonl"
    assert not Path(doc["dataset"]).is_absolute()
    assert str(REPO_ROOT) not in out.read_text()


def test_the_cli_records_a_row_that_reads_ok(tmp_path):
    """The whole chain through the real CLI: run it, and its row is current.

    The in-process test calls `record_run` directly; this one proves `main()` wires it up — the
    flag plumbing, the relative-path conversion and the dataset step — by running the command a
    person would run and checking the row it leaves behind.
    """
    out = tmp_path / "sink_overhead.json"
    ledger = tmp_path / "RESULTS.jsonl"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "benchmarks" / "run_sink_overhead_bench.py"),
            "--reps",
            "1",
            "--out",
            str(out),
            "--results",
            str(ledger),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert proc.returncode == 0, proc.stderr
    rows = R.load(ledger)
    assert len(rows) == 1
    assert rows[0]["provenance"] == R.RECORDED
    state, reason = R.status(rows[0])
    assert state == "ok", f"row recorded by the CLI is not current: {reason}"
    assert "benchmarks/data/effect_boundary_v1.jsonl" in rows[0]["steps"]


def test_an_outside_dataset_named_relatively_does_not_borrow_a_repo_file(tmp_path, monkeypatch):
    """A corpus outside the repo, named relative to the caller's cwd, must not read as `ok`.

    This is the defect, not a style point. `repo_relative` returned an outside path verbatim, so
    a dataset named `README.md` from a directory holding it was recorded as the bare string
    `"README.md"`. `status()` resolves every step against the REPO ROOT, so the row's freshness
    was hashed over the repo's own `README.md` — a file the benchmark never opened. The row read
    `ok` while tracking nothing it had used.

    The assertions below are what distinguishes the fix from a cosmetic change: the recorded step
    must point at the file that was actually read, and `status()` must refuse to call the row
    current. Against the pre-fix code the recorded step is `"README.md"` and the state is `ok`,
    so this test goes red.
    """
    collider = "README.md"
    assert (REPO_ROOT / collider).is_file(), "the colliding repo file must exist"

    outside = tmp_path / collider
    outside.write_text('{"tool": "x", "args": {}}\n', encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    recorded = runner.repo_relative(collider)

    assert Path(recorded).resolve() == outside.resolve(), (
        f"the step {recorded!r} does not name the corpus that was read; it would be looked up "
        f"as {REPO_ROOT / recorded}"
    )

    row = R.build_row(
        topic="overhead",
        recipe="sink_overhead",
        task="effect_boundary_preview",
        metrics={"n_calls_per_arm": 1},
        steps=[recorded],
        artifact="benchmarks/results/probe.json",
    )
    state, reason = R.status(row)
    assert state == "stale", (
        "a row whose only step is a corpus outside the repo cannot be current: its content is "
        f"not under the repo's control. Got {state!r} ({reason!r})"
    )
    assert "outside the repo" in reason


def test_an_inside_dataset_is_still_recorded_relative(tmp_path, monkeypatch):
    """The fix must not turn repo paths absolute — that was the leak it exists to prevent.

    Resolving before the `relative_to` is what makes the outside case unambiguous, and it would
    be easy to resolve and then return the absolute form for everything. This pins the other
    half: a path inside the repo stays repo-relative no matter which cwd named it, so nothing of
    this machine's layout reaches a committed file.
    """
    monkeypatch.chdir(tmp_path)
    inside = REPO_ROOT / "benchmarks" / "data" / "effect_boundary_v1.jsonl"
    recorded = runner.repo_relative(str(inside))

    assert recorded == "benchmarks/data/effect_boundary_v1.jsonl"
    assert not Path(recorded).is_absolute()
    assert str(REPO_ROOT) not in recorded


def test_a_rerun_to_the_same_out_leaves_both_runs_independently_readable(tmp_path, result_doc):
    """Regression guard for history erasure: two runs, one `--out`, two readable artifacts.

    `--out` defaults to one fixed path, so a second default run overwrote the first run's result
    file. The rows survived -- their summary metrics are copied into the row -- but only the
    artifact carries the repeat count and the per-run distribution, so row N silently started
    opening run N+1's numbers. `status()` could not catch it: it hashes the producing code, not
    the artifact, so the superseded row kept reading `ok`.

    The assertion is on what a reader following each row actually opens, not on the paths being
    unequal. Distinct names that both resolve to the overwritten file would pass a path check
    while losing exactly the same data.
    """
    out = tmp_path / "sink_overhead.json"
    ledger = tmp_path / "RESULTS.jsonl"

    out.write_text(json.dumps({**result_doc, "repeat": 2}))
    first = runner.record_run(result_doc, artifact=out, dataset="d.jsonl", ledger=ledger)

    out.write_text(json.dumps({**result_doc, "repeat": 3}))
    second = runner.record_run(result_doc, artifact=out, dataset="d.jsonl", ledger=ledger)

    assert first is not None and second is not None
    assert first["artifact"] != second["artifact"], "both rows still name one artifact"

    opened = [
        json.loads((tmp_path / Path(r["artifact"]).name).read_text()) for r in (first, second)
    ]
    assert [d["repeat"] for d in opened] == [2, 3], (
        "each row must open the run it recorded, not the latest run"
    )
    assert out.exists(), "`--out` must survive as the latest snapshot"


def test_the_archive_name_carries_the_rows_own_run_id(tmp_path, result_doc):
    """The archive must be bound to the row by construction, not by convention.

    If the copy were named by timestamp or a counter, nothing would stop a row and its artifact
    from drifting apart during a sweep. Naming it for the `run_id` that appears in the row makes
    the pairing checkable from the ledger alone -- which is the property a provenance store needs.
    """
    out = tmp_path / "sink_overhead.json"
    out.write_text("{}")
    row = runner.record_run(
        result_doc, artifact=out, dataset="d.jsonl", ledger=tmp_path / "RESULTS.jsonl"
    )

    assert row["run_id"] in row["artifact"]
    assert (tmp_path / Path(row["artifact"]).name).exists()
