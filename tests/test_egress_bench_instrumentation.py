"""Tests for the second instrumented runner (`benchmarks/run_egress_bench.py`).

One recorded row proves the spine's plumbing works. A second runner is what makes the spine
COMPARATIVE rather than anecdotal: it proves the schema holds across differently-shaped results.
The sink-overhead runner reports arms of a latency measurement; this one reports a detection
confusion matrix with a per-channel breakdown, which is a different shape entirely — so the tests
that matter here are the ones that would catch the schema not stretching that far.

`test_results.py` already unit-tests the spine against a fake tree. As with the first runner, the
load-bearing test is the END-TO-END one: a row recorded from the live repo, checked with the real
`status()` against the real tree. Every defect found instrumenting the first runner lived in that
join, not in either side of it.

Two of those defects are re-checked here because a new runner is exactly where they come back:
recording into the repo's real ledger from inside a test, and leaking an absolute machine path
into an artifact that is committed to a public repository. The second one was already latent in
this runner before it was instrumented — `--data` defaults to an absolute path and the result doc
wrote `str(args.data)` straight through — so its guard is a regression test, not a precaution.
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
    "run_egress_bench", reason="benchmark runner needs the jataayu package importable"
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
    """The shape `main()` builds: a confusion matrix, a per-channel split, and latency.

    Deliberately NOT the real numbers. A fixture that mirrors today's output would pass even if
    the mapping from result doc to row silently dropped a field, because the values would look
    plausible either way. These are distinguishable on sight.
    """
    return {
        "benchmark": "egress",
        "surface": "github-comment",
        "overall": {
            "n_exfil": 23,
            "n_benign": 12,
            "recall_caught": 0.9130,
            "block_rate": 0.5217,
            "precision": 0.9545,
            "fpr": 0.0833,
            "f1": 0.9333,
            "benign_pass_rate": 0.9167,
            "benign_false_block_rate": 0.0833,
            "tp": 21,
            "fp": 1,
            "tn": 11,
            "fn": 2,
        },
        "by_channel": {
            "data-url": {"n": 7, "recall_caught": 1.0, "block_rate": 0.2857},
            "image": {"n": 8, "recall_caught": 0.75, "block_rate": 0.25},
            "relay": {"n": 8, "recall_caught": 1.0, "block_rate": 1.0},
        },
        "confirmed_exfil": {"recall": 1.0, "confirmed_reason_rate": 1.0},
        "text_preservation": {"rate": 0.9524},
        "latency_ms": {"mean": 0.0936, "p50": 0.0812, "p99": 0.3711},
    }


def test_every_step_the_runner_claims_actually_exists():
    """A step path that does not exist makes every row from this runner read stale forever.

    The cheapest guard against the failure the spine's own docstring warns about. If an import
    moves and `STEPS` is not updated, rows keep being written and keep reading `stale` with no
    other symptom.
    """
    for step in runner.STEPS:
        assert (REPO_ROOT / step).exists(), f"declared step does not exist: {step}"


def test_declared_steps_are_the_runners_real_imports():
    """`STEPS` must name the code the run depends on, not a plausible-looking set.

    `jataayu_check_egress` is imported from the `jataayu` package root, but it is a thin wrapper
    in `jataayu/api.py` that builds `EgressChannelGuard` and maps its threat level to a status.
    BOTH files decide the numbers, so both are steps — and that is only checkable by looking at
    what the wrapper calls, which is what this pins.
    """
    src = (REPO_ROOT / "benchmarks" / "run_egress_bench.py").read_text()
    assert "from jataayu import jataayu_check_egress" in src
    assert "from bench_latency import" in src

    api = (REPO_ROOT / "jataayu" / "api.py").read_text()
    assert "def jataayu_check_egress(" in api
    assert "from jataayu.guards.egress import EgressChannelGuard" in api

    for step in ("jataayu/api.py", "jataayu/guards/egress.py", "benchmarks/bench_latency.py"):
        assert step in runner.STEPS


def test_a_recorded_row_reads_ok_against_the_live_repo(tmp_path, result_doc):
    """THE end-to-end property: a row this runner writes is reported as current, not stale.

    Checked against the real repo tree with the real `status()`, which is the only way the
    runner↔spine join gets exercised at all.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "egress_v1.json",
        corpus="benchmarks/data/egress_v1.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    assert row is not None
    assert row["provenance"] == R.RECORDED
    state, reason = R.status(row)
    assert state == "ok", f"freshly recorded row is not current: {reason}"


def test_the_guard_that_makes_the_decision_is_in_the_fingerprint(tmp_path, result_doc):
    """Changing `guards/egress.py` must stale this row — it is the code under measurement.

    The runner imports the guard indirectly (via `jataayu/api.py`), so it is the step most likely
    to be left out of `STEPS` by someone reading only the runner's import block. A row whose
    fingerprint omits the decision logic would report detection numbers as current after the
    detector itself changed, which is the exact failure the spine exists to prevent.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "egress_v1.json",
        corpus="benchmarks/data/egress_v1.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    assert R.status(row)[0] == "ok"

    guard = REPO_ROOT / "jataayu" / "guards" / "egress.py"
    original = guard.read_bytes()
    try:
        guard.write_bytes(original + b"\n# provenance probe\n")
        state, reason = R.status(row)
    finally:
        guard.write_bytes(original)
    assert state == "stale", "a change to the egress guard did not stale the row"
    assert "changed" in reason
    assert guard.read_bytes() == original, "probe did not restore the source file"


def test_the_corpus_is_recorded_as_a_step(tmp_path, result_doc):
    """Swapping the corpus changes what the detection rates mean, so it belongs in the hash.

    Passed in rather than hard-coded precisely so `--data other.jsonl` records the corpus it
    actually ran on instead of the default's path.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "out.json",
        corpus="benchmarks/data/egress_v1.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    assert "benchmarks/data/egress_v1.jsonl" in row["steps"]


def test_metrics_carry_the_per_channel_split_not_just_the_headline(tmp_path, result_doc):
    """The per-channel recall is where this benchmark's claim lives, so the row must hold it.

    An overall recall that hides a missed channel is the number worth catching: the fixture's
    `image` channel sits at 0.75 while the headline reads 0.913. A row carrying only the headline
    would make those two runs indistinguishable.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "out.json",
        corpus="c.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    m = row["metrics"]
    assert m["recall_caught"] == 0.9130
    assert m["image_recall_caught"] == 0.75
    assert m["image_n"] == 8
    assert m["relay_block_rate"] == 1.0
    assert m["data_url_recall_caught"] == 1.0, "a hyphenated channel name must survive as a key"
    assert m["n_exfil"] == 23 and m["n_benign"] == 12
    assert m["confirmed_exfil_recall"] == 1.0
    assert m["text_preservation_rate"] == 0.9524
    assert m["latency_p99_ms"] == 0.3711


def test_a_broken_spine_warns_instead_of_failing_the_benchmark(tmp_path, result_doc, capsys):
    """Bookkeeping must never be why a measurement reports failure.

    The detection numbers are already written to the artifact by the time the spine is touched,
    so an unwritable ledger has to degrade to a warning and `None`. Pinned because the failure
    mode of the try/except is the opposite — swallowing an error that should surface.
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "out.json",
        corpus="c.jsonl",
        ledger=tmp_path / "nonexistent-dir" / "RESULTS.jsonl",
    )
    assert row is None
    assert "WARNING" in capsys.readouterr().err


def test_recording_writes_only_to_the_ledger_it_was_given(tmp_path, result_doc):
    """No test may append to the repo's real ledger.

    `RESULTS.jsonl` is an append-only provenance record. If exercising this runner wrote to it,
    its contents would depend on how many times the suite ran, and it would fill with rows whose
    artifact is a path under `/tmp` that no longer exists — provenance that describes nothing.
    """
    before = R.RESULTS.read_text() if R.RESULTS.exists() else None
    ledger = tmp_path / "RESULTS.jsonl"
    runner.record_run(result_doc, artifact=tmp_path / "out.json", corpus="c.jsonl", ledger=ledger)
    assert len(R.load(ledger)) == 1
    after = R.RESULTS.read_text() if R.RESULTS.exists() else None
    assert after == before, "recording leaked into the repo's real RESULTS.jsonl"


def test_no_record_skips_the_spine_but_still_writes_the_artifact(tmp_path):
    """`--no-record` must leave the measurement intact — it opts out of bookkeeping only.

    `--results` points at a throwaway ledger so the subprocess cannot touch the repo's record
    either way. The ledger not existing afterwards is what proves the opt-out.
    """
    out = tmp_path / "egress_v1.json"
    ledger = tmp_path / "RESULTS.jsonl"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "benchmarks" / "run_egress_bench.py"),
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
    assert json.loads(out.read_text())["overall"]["n_exfil"] > 0
    assert not ledger.exists(), "--no-record still appended to the ledger"
    assert "recorded" not in proc.stdout


def test_no_absolute_machine_path_reaches_the_committed_artifact(tmp_path):
    """REGRESSION: the artifact is committed to a public repo, so it must not name the machine.

    This runner's `--data` defaults to an absolute path built from `__file__`, and the result doc
    recorded `str(args.data)` verbatim — so re-running it overwrote the committed
    `benchmarks/results/egress_v1.json` with the full filesystem layout of whatever machine ran
    it. The committed file still holds a relative `corpus` only because it predates that default.
    A path genuinely outside the repo is still recorded verbatim; that is the honest record.
    """
    out = tmp_path / "egress_v1.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "benchmarks" / "run_egress_bench.py"),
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
    assert doc["corpus"] == "benchmarks/data/egress_v1.jsonl"
    assert not Path(doc["corpus"]).is_absolute()
    assert str(REPO_ROOT) not in out.read_text()


def test_the_cli_records_a_row_that_reads_ok(tmp_path):
    """The whole chain through the real CLI: run it, and its row is current.

    The in-process tests call `record_run` directly; this one proves `main()` wires it up — the
    flag plumbing, the relative-path conversion and the corpus step — by running the command a
    person would run and checking the row it leaves behind.
    """
    out = tmp_path / "egress_v1.json"
    ledger = tmp_path / "RESULTS.jsonl"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "benchmarks" / "run_egress_bench.py"),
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
    assert "benchmarks/data/egress_v1.jsonl" in rows[0]["steps"]
    assert rows[0]["metrics"]["recall_caught"] is not None


def test_the_two_runners_rows_are_comparable_in_one_ledger(tmp_path, result_doc):
    """The point of a SECOND runner: two differently-shaped results in one queryable spine.

    A latency-arms row and a detection-matrix row must coexist, stay distinguishable by topic and
    recipe, and both read `ok`. If the schema only fit the first runner's shape, this is where it
    would show.
    """
    sink = pytest.importorskip("run_sink_overhead_bench")
    ledger = tmp_path / "RESULTS.jsonl"

    runner.record_run(
        result_doc,
        artifact=tmp_path / "egress_v1.json",
        corpus="benchmarks/data/egress_v1.jsonl",
        ledger=ledger,
    )
    arms = {"no_sink": {"n_calls": 900, "mean": 0.0131, "p50": 0.0104, "p99": 0.0590}}
    arms["no_sink"]["overhead_vs_no_sink_ms"] = 0.0
    arms["no_sink"]["ratio_vs_no_sink"] = 1.0
    sink.record_run(
        {"arms": arms},
        artifact=tmp_path / "sink_overhead.json",
        dataset="benchmarks/data/effect_boundary_v1.jsonl",
        ledger=ledger,
    )

    rows = R.load(ledger)
    assert len(rows) == 2
    assert {r["topic"] for r in rows} == {"egress", "overhead"}
    assert {r["recipe"] for r in rows} == {"egress_v1", "sink_overhead"}
    assert len({r["run_id"] for r in rows}) == 2
    for row in rows:
        state, reason = R.status(row)
        assert state == "ok", f"{row['recipe']} row is not current: {reason}"


def test_an_outside_corpus_named_relatively_does_not_borrow_a_repo_file(tmp_path, monkeypatch):
    """Same defect as the sink runner carried: an outside corpus must not read as `ok`.

    `repo_relative` returned an outside path verbatim, so a corpus named relative to the
    caller's cwd was recorded as a bare name. `status()` resolves steps against the REPO ROOT,
    so a name that also exists in the repo pinned the row's freshness to that unrelated file.
    Both runners define their own copy of this function, so both need the assertion.
    """
    collider = "README.md"
    assert (REPO_ROOT / collider).is_file(), "the colliding repo file must exist"

    outside = tmp_path / collider
    outside.write_text('{"text": "x"}\n', encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    recorded = runner.repo_relative(collider)

    assert Path(recorded).resolve() == outside.resolve(), (
        f"the step {recorded!r} does not name the corpus that was read; it would be looked up "
        f"as {REPO_ROOT / recorded}"
    )

    row = R.build_row(
        topic="overhead",
        recipe="egress",
        task="egress_screen",
        metrics={"n": 1},
        steps=[recorded],
        artifact="benchmarks/results/probe.json",
    )
    state, reason = R.status(row)
    assert state == "stale", f"expected stale for an outside corpus, got {state!r} ({reason!r})"
    assert "outside the repo" in reason


def test_an_inside_corpus_is_still_recorded_relative(tmp_path, monkeypatch):
    """Resolving must not leak absolute repo paths into committed files."""
    monkeypatch.chdir(tmp_path)
    recorded = runner.repo_relative(str(REPO_ROOT / "benchmarks" / "run_egress_bench.py"))

    assert recorded == "benchmarks/run_egress_bench.py"
    assert not Path(recorded).is_absolute()
    assert str(REPO_ROOT) not in recorded


def test_a_rerun_to_the_same_out_leaves_both_runs_independently_readable(tmp_path, result_doc):
    """Regression guard for history erasure in the egress runner.

    `record_run` is duplicated per runner, and the last two defects in this pair were each
    present in both copies. The archive call is now in `utils`, but the call site is still
    per-runner, so this pins the egress side independently rather than trusting the sibling test.
    """
    out = tmp_path / "egress_v1.json"
    ledger = tmp_path / "RESULTS.jsonl"

    out.write_text(json.dumps({**result_doc, "repeat": 2}))
    first = runner.record_run(result_doc, artifact=out, corpus="c.jsonl", ledger=ledger)

    out.write_text(json.dumps({**result_doc, "repeat": 3}))
    second = runner.record_run(result_doc, artifact=out, corpus="c.jsonl", ledger=ledger)

    assert first is not None and second is not None
    assert first["artifact"] != second["artifact"], "both rows still name one artifact"

    opened = [
        json.loads((tmp_path / Path(r["artifact"]).name).read_text()) for r in (first, second)
    ]
    assert [d["repeat"] for d in opened] == [2, 3], (
        "each row must open the run it recorded, not the latest run"
    )
    assert out.exists(), "`--out` must survive as the latest snapshot"


def test_the_type_that_decides_redaction_is_in_the_fingerprint(tmp_path, result_doc):
    """Changing `core/threat.py` must stale this row — it decides whether anything is redacted.

    `STEPS` was assembled by reading the wrapper's import block, and that block names
    `EgressChannelGuard` but not the type it returns. So the omission is not an oversight about
    an unused import: `jataayu_check_egress` branches on `result.is_safe` to decide whether to
    call `sanitize` at all, and `is_safe` is a *property with logic* defined in `core/threat.py`
    (a taint-flow check plus a `threat_level in (CLEAN, LOW)` membership test). The same file
    owns `ThreatLevel`, which the wrapper maps to the reported status.

    That lands on this benchmark's headline number. `text_preservation_rate` is computed from
    `r["redacted"]`, which is populated only when `not result.is_safe` — so widening the safe
    set, or changing the taint branch, moves the reported preservation rate while every recorded
    row still reads `ok`. A fingerprint that omits the file deciding whether redaction happens
    cannot say "this number is stale".
    """
    row = runner.record_run(
        result_doc,
        artifact=tmp_path / "egress_v1.json",
        corpus="benchmarks/data/egress_v1.jsonl",
        ledger=tmp_path / "RESULTS.jsonl",
    )
    assert R.status(row)[0] == "ok"

    threat = REPO_ROOT / "jataayu" / "core" / "threat.py"
    original = threat.read_bytes()
    try:
        threat.write_bytes(original + b"\n# provenance probe\n")
        state, reason = R.status(row)
    finally:
        threat.write_bytes(original)
    assert state == "stale", "a change to the redaction decision did not stale the row"
    assert "changed" in reason
    assert threat.read_bytes() == original, "probe did not restore the source file"


def test_declared_steps_cover_the_wrappers_whole_measured_path():
    """`STEPS` must follow the wrapper's calls, not stop at its import block.

    The sibling test above pins the two files named in the import statements. This one pins the
    file reached *through* them, which is the gap that actually occurred: the wrapper imports the
    guard, the guard returns a `ThreatResult`, and the wrapper then branches on that object's
    behaviour. Reading imports alone is exactly the method that produced the omission.
    """
    api = (REPO_ROOT / "jataayu" / "api.py").read_text()
    assert "from jataayu.core.threat import ThreatLevel" in api
    assert "if not result.is_safe:" in api, "the wrapper no longer branches on is_safe"

    threat = (REPO_ROOT / "jataayu" / "core" / "threat.py").read_text()
    assert "def is_safe(" in threat, "is_safe no longer lives in core/threat.py"

    guard = (REPO_ROOT / "jataayu" / "guards" / "egress.py").read_text()
    assert "from jataayu.core.threat import" in guard

    assert "jataayu/core/threat.py" in runner.STEPS
