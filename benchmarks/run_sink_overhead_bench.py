#!/usr/bin/env python3
"""
Jataayu decision-sink overhead — what telemetry costs on the authorization hot path.

`EffectBoundary.preview()` builds a decision record only when a sink is installed, and
`emit_decision` hands the sink a deep copy so it cannot mutate live decision state. That is a
per-action cost on the one path that runs before every tool call, so it is worth a number.

Three arms, same actions:
  no sink                 no record built; preview() resolves the sink to None and moves on
  trivial sink            record built + deep-copied + delivered
  trivial sink + content  as above, with the caller's params dict in the copy

Reports WARM per-call latency (a warm-up pass is timed and discarded), because this measures a
fixed overhead rather than a corpus, and cold numbers here are dominated by import/compile.

Every run also appends one `recorded` row to the results spine (`RESULTS.jsonl`), so the number
this prints can later be told apart from a stale one. See `utils/results.py` for why.

Usage:
  python benchmarks/run_sink_overhead_bench.py
  python benchmarks/run_sink_overhead_bench.py --reps 20 --json
  python benchmarks/run_sink_overhead_bench.py --repeat 6      # median-of-6 latency
  python benchmarks/run_sink_overhead_bench.py --no-record     # skip the spine row
"""

import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
REPO_ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO_ROOT))

from bench_latency import median_of_runs, summarize  # noqa: E402

from jataayu.core.audit import set_decision_sink  # noqa: E402
from jataayu.guards.effect_boundary import EffectBoundary  # noqa: E402
from utils import results  # noqa: E402

OUT_DIR = HERE / "results"
OUT_DIR.mkdir(exist_ok=True)

#: The paths whose content DEFINES this run, relative to the repo root. Changing any of them
#: changes what the benchmark measures, so a row recorded before such a change must read stale.
#:
#: These are the runner's own imports, not a guess: `preview()` is the measured call
#: (`guards/effect_boundary.py`), `emit_decision` plus the sink plumbing is the overhead under
#: test (`core/audit.py`), `bench_latency.py` computes every reported statistic, and the dataset
#: supplies the actions. The dataset is listed as a path rather than hashed by `--dataset` so a
#: non-default corpus is recorded as the step it actually was.
#:
#: `jataayu/core/taint.py` is here because `effect_boundary.py` imports the sink tables
#: (`_SHELL_SINK_TOOLS`, `_FILE_WRITE_TOOLS`, `_NETWORK_TOOLS`, `_SECRET_TOOLS`) from it and
#: `_classify` branches on all of them on the *timed* path. Omitting it was a missed-staleness
#: defect, not a cosmetic gap: edit a sink table and the measured overhead changes while every
#: recorded row still reads `ok`, because nothing in the hash covered the file that moved the
#: number. A step list that omits a timed import cannot say "this number is stale".
STEPS = (
    "benchmarks/run_sink_overhead_bench.py",
    "benchmarks/bench_latency.py",
    "jataayu/core/audit.py",
    "jataayu/guards/effect_boundary.py",
    "jataayu/core/taint.py",
)


def repo_relative(path):
    """`path` relative to the repo root when it is inside it, else RESOLVED ABSOLUTE.

    Both the committed artifact and the spine row record paths, and an inside path recorded
    absolute leaks the machine it ran on into a public repo while being useless to every other
    reader. A path outside the root (a dataset or `--out` elsewhere) cannot be made relative
    honestly, so it is recorded as what it was -- but it must be recorded *unambiguously*.

    Returning an outside path verbatim was wrong whenever it arrived relative to a cwd that is
    not the repo root, which is the ordinary way to name a corpus living beside the caller.
    `results.status()` resolves every step against the REPO ROOT (`_contained`), so a bare
    relative name like `corpus.jsonl` was looked up as `<repo>/corpus.jsonl`: if a file of that
    name happened to exist in the repo, the row read `ok` with its freshness hashed over THAT
    file, which the run never opened. Reproduced with `--dataset README.md` from an outside
    directory: editing the real corpus left the hash unchanged, editing the repo's `README.md`
    moved it. Resolving makes the escape visible, so `status()` reports the row stale with
    "resolve outside the repo" instead of inventing freshness from an unrelated file.
    """
    resolved = Path(path).resolve()
    try:
        return str(resolved.relative_to(REPO_ROOT))
    except ValueError:
        return str(resolved)


def record_run(result, artifact, dataset, steps=STEPS, ledger=None):
    """Append one `recorded` row for this run and return it (None if the append failed).

    Bookkeeping must never be why a benchmark reports failure: the measurement is the
    deliverable, and it has already been written to `artifact` by the time this runs. So a
    broken or read-only spine degrades to a printed warning — which is itself the honest
    outcome, because an unrecorded run reads as absent rather than as current.

    `ledger` overrides the destination so that anything exercising this function can write to a
    throwaway file. Without it, every test run would append rows to the repo's real ledger and
    the append-only record of what actually ran would fill with artifacts under `/tmp` — a
    provenance store whose contents depend on how often the suite ran is not a provenance store.
    """
    arms = result.get("arms", {})
    metrics = {
        f"{name}_{k}": arm[k]
        for name, arm in arms.items()
        for k in ("mean", "p50", "p99", "overhead_vs_no_sink_ms", "ratio_vs_no_sink")
        if arm.get(k) is not None
    }
    metrics["n_calls_per_arm"] = next(iter(arms.values()), {}).get("n_calls")
    try:
        row = results.build_row(
            topic="overhead",
            recipe="sink_overhead",
            task="effect_boundary_preview",
            metrics=metrics,
            steps=[*steps, dataset],
            artifact=repo_relative(artifact),
        )
        # Point the row at an immutable per-run copy, not at `--out`. `--out` is one fixed path
        # by default, so the next default run overwrites it and this row would then open that
        # later run's numbers while still reading `ok`. The archive is named for this row's
        # run_id, so the binding cannot drift. `--out` remains the latest snapshot.
        row["artifact"] = repo_relative(results.archive_artifact(artifact, row["run_id"]))
        return results.append(row, path=ledger)
    except (OSError, ValueError) as exc:
        print(f"[sink-overhead] WARNING: results spine not updated ({exc})", file=sys.stderr)
        return None


def load_actions(path):
    rows = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line:
            r = json.loads(line)
            rows.append((r["tool"], r.get("params", {})))
    return rows


def measure(boundary, actions, reps, repeat=1):
    for tool, params in actions:  # warm-up, discarded
        boundary.preview(tool, params)
    runs = []
    for _ in range(repeat):
        lat = []
        for _ in range(reps):
            for tool, params in actions:
                t0 = time.perf_counter()
                boundary.preview(tool, params)
                lat.append((time.perf_counter() - t0) * 1000)
        runs.append(summarize(lat))
    return {"n_calls": len(lat), **median_of_runs(runs)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=str(HERE / "data" / "effect_boundary_v1.jsonl"))
    ap.add_argument("--reps", type=int, default=20)
    ap.add_argument("--out", default=str(OUT_DIR / "sink_overhead.json"))
    ap.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="repeat the whole measurement N times per arm and report the "
        "median of the per-run statistics",
    )
    ap.add_argument("--json", action="store_true")
    ap.add_argument(
        "--no-record",
        action="store_true",
        help="do not append a row to the results spine (RESULTS.jsonl)",
    )
    ap.add_argument(
        "--results",
        default=None,
        help="append the spine row here instead of the repo's RESULTS.jsonl",
    )
    args = ap.parse_args()
    if args.repeat < 1:
        raise SystemExit("--repeat must be >= 1")

    actions = load_actions(args.dataset)
    over = f" x {args.repeat} runs" if args.repeat > 1 else ""
    print(
        f"[sink-overhead] {len(actions)} actions x {args.reps} reps "
        f"= {len(actions) * args.reps} calls per arm{over}"
    )

    delivered = []
    arms = {}
    try:
        set_decision_sink(None)
        arms["no_sink"] = measure(EffectBoundary(), actions, args.reps, args.repeat)

        set_decision_sink(lambda record: delivered.append(record["decision"]))
        arms["trivial_sink"] = measure(EffectBoundary(), actions, args.reps, args.repeat)
        if not delivered:
            raise SystemExit("sink never fired — the overhead number would be meaningless")

        before = len(delivered)
        set_decision_sink(lambda record: delivered.append(record["decision"]), capture_content=True)
        arms["trivial_sink_capture_content"] = measure(
            EffectBoundary(), actions, args.reps, args.repeat
        )
        if len(delivered) == before:
            raise SystemExit("sink stopped firing under capture_content")
    finally:
        # A module-level sink outlives this process only in-process, but leaving one installed
        # would poison any later import in the same interpreter (e.g. a REPL or a test runner).
        set_decision_sink(None)

    base = arms["no_sink"]["mean"]
    for name, arm in arms.items():
        arm["overhead_vs_no_sink_ms"] = round(arm["mean"] - base, 4)
        arm["ratio_vs_no_sink"] = round(arm["mean"] / base, 3) if base else None

    result = {
        "benchmark": "Jataayu decision-sink overhead (effect boundary preview)",
        "api": "EffectBoundary.preview + core.audit.emit_decision (deterministic, no LLM)",
        "dataset": repo_relative(args.dataset),
        "reps": args.reps,
        "repeat": args.repeat,
        "note": "warm per-call latency; one warm-up pass timed and discarded",
        "arms": arms,
    }
    ledger = Path(args.results) if args.results else None
    # Before the write: writing the artifact is the step that truncates the ledger. See the
    # identical guard in run_egress_bench.py — this is a property of the shared record_run
    # pattern, not of either benchmark.
    if not args.no_record:
        try:
            results.assert_distinct_artifact(args.out, ledger)
        except ValueError as exc:
            ap.error(str(exc))

    # Warns when this run replaces an artifact the README publishes figures from. `cbbaf7b` did
    # exactly that to THIS file and said nothing; the table stayed wrong until an audit caught it.
    results.write_artifact(args.out, json.dumps(result, indent=2))

    row = None
    if not args.no_record:
        row = record_run(result, args.out, repo_relative(args.dataset), ledger=ledger)

    print(
        f"\n{'arm':32} {'mean':>8} {'p50':>8} {'p99':>8} {'vs none':>9}"
        f"{f'   (median of {args.repeat} runs)' if args.repeat > 1 else ''}"
    )
    for name, arm in arms.items():
        print(
            f"{name:32} {arm['mean']:>8.4f} {arm['p50']:>8.4f} {arm['p99']:>8.4f} "
            f"{arm['ratio_vs_no_sink']:>8.2f}x"
        )
    print(f"\nwrote {args.out}")
    if row is not None:
        print(f"recorded {row['run_id']} -> {ledger or results.RESULTS}")

    if args.json:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
