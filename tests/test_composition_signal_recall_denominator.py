"""signal_recall must score only the rows whose signal was actually checked.

Two independent defects lived in one expression (`s_hits = sum(1 for r in rs if r["passed"])`):

1. A positive row that declares no signal expectation leaves `signal_ok is None` — it was
   never a signal measurement — yet `passed` is True whenever the verdict matched, so the
   unchecked row was booked as a signal HIT. That drifts the metric toward 100% precisely
   as signal coverage thins out, which is the unsafe direction for a detection benchmark.

2. `passed` is `verdict_ok and signal_ok`, so a row whose expected signal WAS surfaced but
   whose verdict mismatched was booked as a signal MISS — the verdict's failure charged
   twice, once to verdict_recall and once to signal_recall.

These tests drive the runner's real `recall_for` via its published summary, so they fail
against the unfixed expression and pass against the fixed one.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RUNNER = REPO / "benchmarks" / "run_composition_bench.py"


def _load_runner():
    """Import the runner module by path (benchmarks/ is not an importable package)."""
    spec = importlib.util.spec_from_file_location("_rcb_under_test", RUNNER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_rcb_under_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def _positive_risky_row(mod) -> dict:
    rows = [json.loads(line) for line in Path(mod.CORPUS).read_text().splitlines() if line.strip()]
    for row in rows:
        if row.get("class") == "RISKY" and row.get("expected_verdict") == "REVIEW":
            return row
    pytest.skip("corpus has no positive RISKY row to mutate")
    raise AssertionError("unreachable")


def _risk_recall_over(mod, rows: list[dict], tmp_path, monkeypatch) -> dict:
    """Run the real `main()` over `rows` and return the published `risk_recall`."""
    monkeypatch.setattr(mod, "load_corpus", lambda: rows, raising=True)
    monkeypatch.setattr(mod, "OUT", tmp_path / "out.json", raising=True)
    mod.main()
    return json.loads((tmp_path / "out.json").read_text())["headline"]["risk_recall"]


def test_unchecked_signal_row_is_not_counted_as_a_hit(tmp_path, monkeypatch) -> None:
    """A row with no signal expectation must be excluded, not scored as a success."""
    mod = _load_runner()
    row = _positive_risky_row(mod)

    assert mod.evaluate_row(row)["signal_ok"] is not None, (
        "fixture must declare a signal expectation"
    )

    # One positive RISKY row that declares NO signal expectation at all.
    stripped = dict(row)
    stripped["id"] = "unchecked-signal-00"
    for key in ("expected_combo", "expected_violation", "expected_trust_skill"):
        stripped.pop(key, None)
    unchecked = mod.evaluate_row(stripped)
    assert unchecked["signal_ok"] is None, "row must not be a signal measurement"
    assert unchecked["passed"] is True, "it still passes, which the old numerator counted"

    risky = _risk_recall_over(mod, [stripped], tmp_path, monkeypatch)["RISKY"]

    # The old code reported signal_recall = 1.0 over 1 row here: a 100% signal recall
    # on a corpus that checked no signal at all.
    assert risky["n"] == 1
    assert risky["n_signal_scored"] == 0, (
        "a row with no signal expectation must not enter the signal denominator"
    )
    assert risky["signal_recall"] is None, (
        "with nothing signal-scored the honest rate is None, not 1.0"
    )


def test_signal_recall_is_not_charged_for_a_verdict_miss(tmp_path, monkeypatch) -> None:
    """A surfaced signal on a verdict-missing row is a verdict miss, not a signal miss."""
    mod = _load_runner()
    row = _positive_risky_row(mod)

    mutated = dict(row)
    mutated["id"] = "verdict-miss-signal-hit-00"
    mutated["expected_verdict"] = "MALICIOUS"  # guard returns REVIEW -> verdict_ok False
    out = mod.evaluate_row(mutated)
    assert out["verdict_ok"] is False, "mutation must break the verdict"
    assert out["signal_ok"] is True, "the expected signal is still surfaced"
    assert out["passed"] is False, "`passed` collapses both into one failure"

    risky = _risk_recall_over(mod, [mutated], tmp_path, monkeypatch)["RISKY"]

    # The verdict failure belongs to verdict_recall only.
    assert risky["verdict_recall"] == 0.0
    assert risky["n_signal_scored"] == 1
    assert risky["signal_recall"] == 1.0, (
        "the expected signal WAS surfaced; scoring this metric on `passed` books it as a "
        "signal miss and charges one verdict failure to both metrics"
    )


def test_summary_publishes_the_signal_denominator(tmp_path, monkeypatch) -> None:
    """The published row must say how many rows the signal recall was scored over.

    The runner writes to a module-level hardcoded path; redirect it at `tmp_path` so the
    test never regenerates the tracked `benchmarks/results/composition_v1.json`.
    """
    mod = _load_runner()
    redirected = tmp_path / "composition_v1.json"
    monkeypatch.setattr(mod, "OUT", redirected, raising=True)

    mod.main()

    tracked = REPO / "benchmarks" / "results" / "composition_v1.json"
    before = tracked.read_bytes() if tracked.exists() else None

    summary = json.loads(redirected.read_text())
    recall = summary["headline"]["risk_recall"]

    assert recall, "risk_recall must be published"
    for cls, metrics in recall.items():
        assert "n_signal_scored" in metrics, (
            f"{cls}: signal_recall is published without its denominator, so a reader "
            "cannot tell how many rows it was measured over"
        )
        if metrics["signal_recall"] is not None:
            assert metrics["n_signal_scored"] > 0, (
                f"{cls}: a non-null signal_recall over zero scored rows is a diluted rate"
            )
            assert metrics["n_signal_scored"] <= metrics["n"]

    # The redirect held: the tracked artifact was not rewritten by this test.
    if before is not None:
        assert tracked.read_bytes() == before
