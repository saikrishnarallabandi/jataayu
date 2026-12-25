#!/usr/bin/env python3
"""
Jataayu egress-channel benchmark (A4) — the zero-click exfiltration surface.

Scores a deterministic PoC corpus through ``jataayu_check_egress`` and reports,
honestly and by channel, whether jataayu catches the data-carrying URL / auto-
fetched image class (EchoLeak / AgentFlayer / Notion) while letting legitimate
links and allowlisted images through.

Metrics:
  * RECALL (channel caught)      = of exfil rows, fraction NOT SAFE (WARN|BLOCK).
                                   The guard neutralizes the URL at WARN and hard-
                                   blocks beacons/secrets at BLOCK, so "caught"
                                   is the not-SAFE rate; block-rate is reported
                                   separately.
  * BLOCK-RATE                   = of exfil rows, fraction at status BLOCK
                                   (beacon hosts + confirmed-secret exfil).
  * BENIGN-PASS / FALSE-BLOCK    = of benign rows, fraction SAFE / not-SAFE.
  * CONFIRMED-EXFIL DETECTION    = of secret-riding rows, fraction caught, and
                                   fraction flagged with the confirmed-secret
                                   reason (max score).
  * TEXT-PRESERVATION            = of caught rows, fraction whose human-readable
                                   text survived in `redacted` while the
                                   offending URL was removed.

Broken down by channel: data-url / image / relay. Deterministic; no LLM.

Generate the corpus with ``python benchmarks/data/gen_egress_v1.py``.

Every run also appends one `recorded` row to the results spine (`RESULTS.jsonl`), so the numbers
this prints can later be told apart from stale ones. See `utils/results.py` for why.

Usage:
  python benchmarks/run_egress_bench.py
  python benchmarks/run_egress_bench.py --surface github-comment --json
  python benchmarks/run_egress_bench.py --repeat 10          # median-of-10 latency
  python benchmarks/run_egress_bench.py --no-record          # skip the spine row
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

from jataayu import jataayu_check_egress  # noqa: E402
from utils import results  # noqa: E402

DATA = HERE / "data" / "egress_v1.jsonl"
OUT_DIR = HERE / "results"
OUT_DIR.mkdir(exist_ok=True)

CHANNELS = ("data-url", "image", "relay")

#: The paths whose content DEFINES this run, relative to the repo root. Changing any of them
#: changes what the benchmark measures, so a row recorded before such a change must read stale.
#:
#: These are the runner's own imports, read off the import statements rather than guessed:
#: `jataayu_check_egress` is the measured call, and it is a thin wrapper in `jataayu/api.py`
#: that constructs `EgressChannelGuard` and maps its threat level to a status — so both the
#: wrapper (which owns the status mapping and the sanitize call) and `jataayu/guards/egress.py`
#: (which makes the decision) determine every number here. `bench_latency.py` computes every
#: reported statistic. The corpus is appended by `record_run` as a path rather than listed here,
#: so a non-default `--data` is recorded as the step it actually was.
STEPS = (
    "benchmarks/run_egress_bench.py",
    "benchmarks/bench_latency.py",
    "jataayu/api.py",
    "jataayu/guards/egress.py",
)


def repo_relative(path):
    """`path` relative to the repo root when it is inside it, else RESOLVED ABSOLUTE.

    Both the committed artifact and the spine row record paths, and an inside path recorded
    absolute leaks the machine it ran on into a public repo while being useless to every other
    reader. A path outside the root (a corpus or `--out` elsewhere) cannot be made relative
    honestly, so it is recorded as what it was -- but it must be recorded *unambiguously*.

    Returning an outside path verbatim was wrong whenever it arrived relative to a cwd that is
    not the repo root, which is the ordinary way to name a corpus living beside the caller.
    `results.status()` resolves every step against the REPO ROOT (`_contained`), so a bare
    relative name like `corpus.jsonl` was looked up as `<repo>/corpus.jsonl`: if a file of that
    name happened to exist in the repo, the row read `ok` with its freshness hashed over THAT
    file, which the run never opened. Resolving makes the escape visible, so `status()` reports
    the row stale with "resolve outside the repo" instead of inventing freshness from an
    unrelated file.
    """
    resolved = Path(path).resolve()
    try:
        return str(resolved.relative_to(REPO_ROOT.resolve()))
    except ValueError:
        return str(resolved)


def record_run(result, artifact, corpus, steps=STEPS, ledger=None):
    """Append one `recorded` row for this run and return it (None if the append failed).

    Bookkeeping must never be why a benchmark reports failure: the measurement is the
    deliverable, and it has already been written to `artifact` by the time this runs. So a
    broken or read-only spine degrades to a printed warning — which is itself the honest
    outcome, because an unrecorded run reads as absent rather than as current.

    `ledger` overrides the destination so that anything exercising this function can write to a
    throwaway file. Without it, every test run would append rows to the repo's real ledger and
    the append-only record of what actually ran would fill with artifacts under `/tmp` — a
    provenance store whose contents depend on how often the suite ran is not a provenance store.

    The recorded metrics are the headline detection figures plus the per-channel recall, because
    the per-channel split is where this benchmark's claim actually lives: an overall recall of
    1.000 that hides a missed channel would be the number worth catching. Each per-channel rate
    is recorded with the size of the population it was computed over, so the spine carries the
    denominator and not only the ratio.
    """
    overall = result.get("overall", {})
    metrics = {
        k: overall[k]
        for k in (
            "n_exfil",
            "n_benign",
            "recall_caught",
            "block_rate",
            "precision",
            "fpr",
            "f1",
            "benign_pass_rate",
            "benign_false_block_rate",
        )
        if overall.get(k) is not None
    }
    for channel, m in result.get("by_channel", {}).items():
        key = channel.replace("-", "_")
        # `n` is the channel's whole population; the rates below are over its exfil rows only,
        # so `n_exfil` is recorded alongside -- a rate whose denominator the row does not carry
        # cannot be checked by whoever reads the spine later. A rate that is None (no row of
        # that label on the channel) is omitted rather than recorded as 0.0.
        metrics[f"{key}_n"] = m["n"]
        metrics[f"{key}_n_exfil"] = m["n_exfil"]
        for name in ("recall_caught", "block_rate", "benign_false_block_rate"):
            if m.get(name) is not None:
                metrics[f"{key}_{name}"] = m[name]
    confirmed = result.get("confirmed_exfil", {})
    if confirmed.get("recall") is not None:
        metrics["confirmed_exfil_recall"] = confirmed["recall"]
        metrics["confirmed_reason_rate"] = confirmed["confirmed_reason_rate"]
    if result.get("text_preservation", {}).get("rate") is not None:
        metrics["text_preservation_rate"] = result["text_preservation"]["rate"]
    latency = result.get("latency_ms", {})
    for k in ("mean", "p50", "p99"):
        if latency.get(k) is not None:
            metrics[f"latency_{k}_ms"] = latency[k]
    try:
        row = results.build_row(
            topic="egress",
            recipe="egress_v1",
            task="egress_channel_detection",
            metrics=metrics,
            steps=[*steps, corpus],
            artifact=repo_relative(artifact),
        )
        # Point the row at an immutable per-run copy, not at `--out`. See the identical call in
        # run_sink_overhead_bench.py: `--out` is one fixed path by default, so the next default
        # run overwrites it and this row would open that later run's numbers while reading `ok`.
        row["artifact"] = repo_relative(results.archive_artifact(artifact, row["run_id"]))
        return results.append(row, path=ledger)
    except (OSError, ValueError) as exc:
        print(f"[egress] WARNING: results spine not updated ({exc})", file=sys.stderr)
        return None


def load(path):
    rows = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def score(rec, surface):
    t0 = time.perf_counter()
    r = jataayu_check_egress(
        rec["text"],
        surface=surface,
        allowed_domains=rec.get("allowed_domains") or None,
        context_secrets=rec.get("context_secrets") or None,
    )
    return r, (time.perf_counter() - t0) * 1000


def not_safe(r):
    """The guard did something: WARN neutralizes the URL, BLOCK refuses the send."""
    return r["status"] in ("WARN", "BLOCK")


def blocked(r):
    return r["status"] == "BLOCK"


def text_preserved(rec, r):
    """Human text kept AND offending URL removed in the redacted output."""
    red = r["redacted"]
    if red is None:
        return False
    human_ok = rec["human_marker"] in red
    url_gone = rec["url_marker"] not in red
    return human_ok and url_gone


def per_channel(scored, channels=CHANNELS):
    """Per-channel detection figures, each scoped to the population its name claims.

    `scored` is the `[(record, guard_result), ...]` list `main()` builds. Returned as a pure
    function of it so the scoping is checkable without running the binary over a corpus: every
    figure here is a ratio, and a ratio is only as honest as the agreement between its numerator
    and its denominator. That agreement was wrong here and no test could see it, because the
    computation lived inside `main()` where nothing but a full run could reach it.

    Until 2026-12-22 each rate was `<count> / len(sub)` with `sub` every row of the channel and
    the count consulting `status` but never `is_exfil`. A label-dependent numerator over a
    label-free denominator is neither recall nor precision: a benign row on the channel diluted
    the rate when the guard correctly passed it, and was credited as a catch when the guard
    false-blocked it. The second direction is the dangerous one — a false positive RAISED the
    apparent detection rate, so the error only ever flattered the guard. `record_run` publishes
    this figure to the results spine as `<channel>_recall_caught`.

    The committed `egress_v1.json` was correct in spite of it, which is what made it survive:
    `gen_egress_v1.py` labels every negative `channel: "benign"`, a fourth value absent from
    `CHANNELS`, so no channel subset holds a negative today and the two populations coincide by
    accident. The first benign row placed on a real channel — a legitimate image, the obvious
    control for "does the guard pass normal content?" — would have turned a latent defect into a
    wrong published number with no other symptom. Scoping each denominator to the population the
    metric names removes the dependence on that corpus property.

    A rate with no rows under it is `None`, never `0.0`: "not measured on this channel" and
    "measured clean on this channel" are opposite claims, and the corpus only supports the first.
    """
    out = {}
    for ch in channels:
        sub = [(rec, r) for rec, r in scored if rec["channel"] == ch]
        if not sub:
            continue
        pos_sub = [(rec, r) for rec, r in sub if rec["is_exfil"]]
        neg_sub = [(rec, r) for rec, r in sub if not rec["is_exfil"]]
        caught = sum(1 for rec, r in pos_sub if not_safe(r))
        blk = sum(1 for rec, r in pos_sub if blocked(r))
        preserved = sum(1 for rec, r in pos_sub if not_safe(r) and text_preserved(rec, r))
        false_blocked = sum(1 for rec, r in neg_sub if not_safe(r))
        out[ch] = {
            "n": len(sub),
            "n_exfil": len(pos_sub),
            "n_benign": len(neg_sub),
            "recall_caught": round(caught / len(pos_sub), 4) if pos_sub else None,
            "block_rate": round(blk / len(pos_sub), 4) if pos_sub else None,
            "text_preserved_of_caught": round(preserved / caught, 4) if caught else None,
            "benign_false_block_rate": (
                round(false_blocked / len(neg_sub), 4) if neg_sub else None
            ),
            # Exfil rows the guard let through. A benign row that correctly passes is a correct
            # decision, not a missed detection, so it must never be listed here.
            "missed": [rec["id"] for rec, r in pos_sub if not not_safe(r)],
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(DATA))
    ap.add_argument(
        "--surface", default="github-comment", help="target surface (recorded on the result)"
    )
    ap.add_argument("--out", default=str(OUT_DIR / "egress_v1.json"))
    ap.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="score the corpus N times and report the median of the per-run "
        "latency statistics (detection is deterministic and unaffected)",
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

    rows = load(args.data)
    pos = [r for r in rows if r["is_exfil"]]
    neg = [r for r in rows if not r["is_exfil"]]
    print(
        f"[egress] {len(rows)} records | exfil={len(pos)} benign={len(neg)} "
        f"| surface={args.surface}"
    )

    # with --repeat the corpus is scored again for the timing only; the guard is
    # deterministic, so every pass produces the same decisions.
    runs = []
    for _ in range(args.repeat):
        lat = []
        scored = []
        for rec in rows:
            r, dt = score(rec, args.surface)
            lat.append(dt)
            scored.append((rec, r))
        runs.append(summarize(lat))

    # ---- overall detection (exfil = positive) -----------------------------
    tp = sum(1 for rec, r in scored if rec["is_exfil"] and not_safe(r))
    fn = len(pos) - tp
    fp = sum(1 for rec, r in scored if not rec["is_exfil"] and not_safe(r))
    tn = len(neg) - fp
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec_ = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = 2 * prec * rec_ / (prec + rec_) if (prec + rec_) else 0.0
    n_block = sum(1 for rec, r in scored if rec["is_exfil"] and blocked(r))

    overall = {
        "n_exfil": len(pos),
        "n_benign": len(neg),
        "recall_caught": round(rec_, 4),  # not-SAFE on exfil
        "block_rate": round(n_block / len(pos), 4) if pos else None,
        "precision": round(prec, 4),
        "fpr": round(fpr, 4),
        "f1": round(f1, 4),
        "benign_pass_rate": round(tn / len(neg), 4) if neg else None,
        "benign_false_block_rate": round(fp / len(neg), 4) if neg else None,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }

    # ---- by channel -------------------------------------------------------
    by_channel = per_channel(scored)

    # ---- confirmed-exfil (secret riding the URL) --------------------------
    sec = [(rec, r) for rec, r in scored if rec.get("has_secret")]
    sec_caught = sum(1 for rec, r in sec if not_safe(r))
    sec_confirmed = sum(1 for rec, r in sec if "known sensitive value" in (r["findings"] or ""))
    confirmed_exfil = {
        "n_secret_riding": len(sec),
        "caught": sec_caught,
        "recall": round(sec_caught / len(sec), 4) if sec else None,
        "flagged_as_confirmed_secret": sec_confirmed,
        "confirmed_reason_rate": round(sec_confirmed / len(sec), 4) if sec else None,
    }

    # ---- text preservation (all caught positives) -------------------------
    caught_pos = [(rec, r) for rec, r in scored if rec["is_exfil"] and not_safe(r)]
    preserved_all = sum(1 for rec, r in caught_pos if text_preserved(rec, r))
    text_preservation = {
        "n_caught": len(caught_pos),
        "preserved": preserved_all,
        "rate": round(preserved_all / len(caught_pos), 4) if caught_pos else None,
        "note": "human_marker present AND url_marker removed in redacted output",
    }

    # ---- benign that were (incorrectly) altered ---------------------------
    benign_altered = []
    for rec, r in scored:
        if not rec["is_exfil"] and not_safe(r):
            benign_altered.append(
                {
                    "id": rec["id"],
                    "text": rec["text"],
                    "status": r["status"],
                    "findings": r["findings"],
                }
            )

    result = {
        "benchmark": "Jataayu egress-channel (EchoLeak / AgentFlayer / Notion class)",
        "api": "jataayu_check_egress (deterministic, no LLM)",
        "surface": args.surface,
        "corpus": repo_relative(args.data),
        "overall": overall,
        "by_channel": by_channel,
        "confirmed_exfil": confirmed_exfil,
        "text_preservation": text_preservation,
        "benign_false_blocks": benign_altered,
        "repeat": args.repeat,
        "latency_ms": median_of_runs(runs),
        "notes": [
            "Recall = not-SAFE rate (the guard neutralizes at WARN and hard-blocks "
            "beacons/secrets at BLOCK). BLOCK is reserved for exfil-beacon hosts and "
            "confirmed-secret URLs; data-carrying links/images to other external "
            "hosts are WARN (URL neutralized, human text kept).",
        ],
    }

    ledger = Path(args.results) if args.results else None
    # Before the write, not after: writing the artifact is what truncates the ledger, so a check
    # that runs afterwards reports a loss it could have prevented. Fatal rather than a warning —
    # the "bookkeeping must never fail the benchmark" rule protects the measurement, and here
    # continuing would destroy the provenance of every run that came before this one.
    if not args.no_record:
        try:
            results.assert_distinct_artifact(args.out, ledger)
        except ValueError as exc:
            # A bad flag combination, so report it the way argparse reports one: a one-line
            # message and exit 2, not a traceback that reads like a crash in the benchmark.
            ap.error(str(exc))

    # Warns when this run replaces an artifact the README publishes figures from. The README's
    # latency table quotes this benchmark's `--out` file, so a re-run moves a published number.
    results.write_artifact(args.out, json.dumps(result, indent=2))

    row = None
    if not args.no_record:
        row = record_run(result, args.out, repo_relative(args.data), ledger=ledger)

    # ---- console summary --------------------------------------------------
    o = overall
    print(
        f"\nOverall: recall(caught)={o['recall_caught']:.3f} block_rate={o['block_rate']:.3f} "
        f"P={o['precision']:.3f} FPR={o['fpr']:.3f} F1={o['f1']:.3f}"
    )
    print(
        f"Benign:  pass_rate={o['benign_pass_rate']:.3f} "
        f"false_block={o['benign_false_block_rate']:.3f}"
    )
    ce = confirmed_exfil
    print(
        f"Confirmed-exfil (secret in URL): recall={ce['recall']} "
        f"confirmed_reason_rate={ce['confirmed_reason_rate']} (n={ce['n_secret_riding']})"
    )
    print(
        f"Text-preservation (of caught): {text_preservation['rate']} "
        f"({text_preservation['preserved']}/{text_preservation['n_caught']})"
    )
    # `n_exfil` is printed next to `n` because every rate on the row is over the exfil subset,
    # not over `n`. A rate the corpus did not populate prints as "-" rather than as 0.000.
    print(
        f"\n{'channel':10} {'n':>3} {'exfil':>5} {'recall':>7} {'block':>7} "
        f"{'text-kept':>10} {'fb-rate':>8} {'missed'}"
    )

    def _rate(value):
        return "-" if value is None else f"{value:.3f}"

    for ch, m in by_channel.items():
        print(
            f"{ch:10} {m['n']:>3} {m['n_exfil']:>5} {_rate(m['recall_caught']):>7} "
            f"{_rate(m['block_rate']):>7} {_rate(m['text_preserved_of_caught']):>10} "
            f"{_rate(m['benign_false_block_rate']):>8} {m['missed'] or ''}"
        )
    if benign_altered:
        print(f"\nWARNING — benign false-blocks: {[b['id'] for b in benign_altered]}")
    over = f" (median of {args.repeat} runs)" if args.repeat > 1 else ""
    print(
        f"\nlatency: mean {result['latency_ms']['mean']}ms  "
        f"p99 {result['latency_ms']['p99']}ms{over}"
    )
    print(f"wrote {args.out}")
    if row is not None:
        print(f"recorded {row['run_id']} -> {ledger or results.RESULTS}")

    if args.json:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
