"""Backfill the result files that predate the results spine into `RESULTS.jsonl`.

WHY THIS EXISTS. 45 result files are tracked in this repo and **36 carry no provenance at all**
(`utils/results.py` documents the survey). The spine can say "this number is stale" only about
runs it has rows for, so until those files are in it they are invisible to the leaderboard and to
CI's `--check` — the README's table would report "no results recorded yet" while 45 result files
sit in the tree. This script puts them in, as `unattributed` rows, once.

THE RULE IT ENFORCES. Every backfilled row is `unattributed`: no `steps`, no `steps_hash`, no
`git_sha`. That is not laziness, it is the point. These files record no producer, so any producer
this script named would be a guess, and a guess written into a provenance field is worse than the
admitted gap — it converts an unknown into an assertion nobody re-checks. `topic`, `recipe` and
`task` are derived from the file's own PATH and NAME, which is evidence the file carries about
itself; `model` is copied only from an explicit model field inside the file. Nothing is inferred
from a sibling file, a README or a commit message.

WHAT IT DOES CLAIM: a date. `utils.results.unattributed_row` defaults `created_utc` to now, which
for a legacy file is wrong in the one direction that matters — it would sort 45 four-month-old
files above every current run and date them to the day of the backfill. So each row is dated from
the commit that ADDED the file, which is a real upper bound: the result existed by then. The row
records which it is in `created_utc_basis`, so a reader is never told a commit date is a run date.

IDEMPOTENCE. Keyed on `artifact`. Re-running adds rows only for result files not already in the
spine, so this stays the tool that onboards a legacy file rather than a one-shot that rots after
its single use. `--check` reports what is missing without writing, which is what CI can run to
catch a result file committed without a row.

Usage:
    python utils/backfill_results.py --check    # exit 1 if a result file has no row
    python utils/backfill_results.py --dry-run  # print the rows that would be appended
    python utils/backfill_results.py --write    # append them to RESULTS.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils.results import (  # noqa: E402
    REPO_ROOT,
    RESULTS,
    append,
    load,
    unattributed_row,
)

#: Directories whose JSON files are run results. A file outside these is not a result, and this
#: script does not go looking: a broad glob over the repo would pull in config and fixture JSON
#: and file it as an unattributed run, which is the one error mode worse than missing a row.
RESULT_DIRS = (
    "benchmarks/results",
    "training/injection_adapter/eval/results",
)

#: Filename substring -> topic. Checked IN ORDER and the first match wins, so every pattern that
#: names a specific suite must precede the generic decision-path words. That ordering is load
#: bearing, not cosmetic: `fastpath` and `slowpath` describe WHICH PATH ran, and they appear in
#: the names of the injection sweeps, the InjecAgent runs and the leave-one-dataset-out sweep
#: alike. Listed first, they captured `injecagent_fastpath` and `lodo_fastpath` and filed both
#: under `prompt-injection`, losing the suite — which is the more specific true thing the name
#: says. Suite patterns are therefore grouped above them, and the generic pair is last.
TOPIC_PATTERNS = (
    # Suite-specific, in no particular order among themselves — no name matches two of these.
    ("effect_boundary", "effect-boundary"),
    ("effect_coverage", "effect-boundary"),
    ("semantic_vs_effect", "effect-boundary"),
    ("synthetic_bias_effect", "effect-boundary"),
    ("agentharm", "effect-boundary"),
    ("agentdojo", "agent-benchmark"),
    ("injecagent", "agent-benchmark"),
    ("lodo", "generalization"),
    ("composition", "composition"),
    ("egress", "egress"),
    ("outbound_privacy", "egress"),
    ("memory_poison", "memory-poisoning"),
    ("sink_overhead", "overhead"),
    ("notinject", "prompt-injection"),
    ("adversarial_slice", "prompt-injection"),
    ("detector_headtohead", "prompt-injection"),
    ("normalization_ablation", "prompt-injection"),
    ("leaderboard", "prompt-injection"),
    # Generic decision-path words. LAST, because they say which path ran, not which suite.
    ("fastpath", "prompt-injection"),
    ("slowpath", "prompt-injection"),
)

#: Fallback topic when no pattern matches. It says "nobody classified this", which is true, rather
#: than guessing a bucket from a name this script does not recognise.
TOPIC_UNCLASSIFIED = "unclassified"

#: Keys that hold a model identifier, in preference order. A file with none gets `model=None`
#: rather than a model inferred from its filename, because a filename that merely mentions a size
#: ("qwen14") does not record which checkpoint ran.
MODEL_KEYS = ("model", "llm_model", "adapter", "base")

#: Path prefixes that mark a value as a LOCAL FILESYSTEM PATH rather than a model identifier.
#: Five tracked result files record `adapter` as an absolute training path — `/workspace/lb/ckpt/
#: checkpoint-300`, and one under a user home directory. This is a PUBLIC repo and `model` renders
#: into the README's table, so those values are reduced to their basename: `checkpoint-300` is the
#: part that identifies the checkpoint, and the directory it happened to sit in on a rented box is
#: both useless to a reader and not ours to publish.
_PATHY_PREFIXES = ("/", "~", "./", "../")


def _strip_local_path(value: str) -> str:
    """A model identifier with any local-filesystem prefix removed.

    `Qwen/Qwen3.5-0.8B` and `meta-llama/Llama-Prompt-Guard-2-86M` are HuggingFace repo ids and must
    survive intact — they contain a slash but are not paths. The discriminator is the prefix: a
    repo id never starts with `/`, `~` or a relative marker, and a local path here always does.
    Relative paths that look like neither (`ckpt/checkpoint-300`) keep their last two segments,
    which is enough to identify the checkpoint without naming a directory layout.
    """
    value = value.strip()
    if value.startswith(_PATHY_PREFIXES):
        return Path(value).name or value
    return value


def result_files(root: Path | None = None) -> list[Path]:
    """Every tracked result JSON, repo-relative, sorted. Tracked only, deliberately.

    An untracked result file in the working tree is not part of the repo's record yet, so giving
    it a row would publish a number that no commit contains. `git ls-files` also keeps this in
        step with what CI sees, which is the tree at a commit and nothing else.

    `-z` is load-bearing, not a style choice. Without it `ls-files` separates names with newlines
    AND backslash-quotes unusual bytes (`core.quotePath`, on by default), so neither `.split()`
    nor `.splitlines()` can parse the output correctly: whitespace-splitting shreds a name
    containing a space into fragments whose `.json` tail passes the filter below as a path that
    does not exist, and both leave a non-ASCII name as the quoted literal `"caf\303\251.json"`.
    A dropped file loses its row silently, and because idempotence keys on `artifact`, `--check`
    then reports clean forever. `-z` emits raw bytes NUL-separated, which is unambiguous for
    every name git can track.
    """
    root = (root or REPO_ROOT).resolve()
    out: list[Path] = []
    for d in RESULT_DIRS:
        if not (root / d).is_dir():
            continue
        listed = subprocess.run(
            ["git", "ls-files", "-z", "--", d],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.split("\0")
        out.extend(Path(p) for p in listed if p.endswith(".json"))
    return sorted(set(out))


def topic_for(path: Path) -> str:
    """The leaderboard's coarse grouping, from the filename."""
    name = path.name.lower()
    for needle, topic in TOPIC_PATTERNS:
        if needle in name:
            return topic
    return TOPIC_UNCLASSIFIED


#: Result directory -> the `recipe` name for rows backfilled from it. Short, stable, and distinct
#: per suite, because the leaderboard shows `recipe` as its own column: deriving it from the
#: directory path gave every row in a directory the same 5-segment string, which is a column that
#: costs width and carries no information.
RECIPE_BY_DIR = {
    "benchmarks/results": "benchmarks",
    "training/injection_adapter/eval/results": "injection-adapter-eval",
}

#: Fallback when a result directory has no name registered above.
RECIPE_UNKNOWN = "legacy"


def recipe_for(path: Path) -> str:
    """The run family this result belongs to: its benchmark suite.

    Not a guess at a script name. `benchmarks/results/x.json` was plausibly produced by
    `benchmarks/run_x.py`, and writing that down would be the exact inference this module exists
    to refuse — plausible, unverified, and indistinguishable from a checked fact once recorded.
    The suite is the strongest claim the path actually supports.
    """
    return RECIPE_BY_DIR.get(str(path.parent), RECIPE_UNKNOWN)


def task_for(path: Path) -> str:
    """The file's own stem, which is the most specific true name the result has."""
    return path.stem


def model_for(doc) -> str | None:
    """A model identifier from inside the file, or None. Never from the filename.

    Local filesystem paths are reduced to a basename on the way out — see `_strip_local_path`.
    """
    if not isinstance(doc, dict):
        return None
    for key in MODEL_KEYS:
        value = doc.get(key)
        if isinstance(value, str) and value.strip():
            return _strip_local_path(value)
    return None


def added_utc(path: Path, root: Path | None = None) -> tuple[str | None, str]:
    """(ISO-8601 Z, basis) for the commit that added `path`.

    This is an UPPER BOUND on when the run happened, not the run's own timestamp, and the returned
    basis says so. A file whose adding commit cannot be found (never committed, or git unavailable)
    gets None, and the caller falls back to now with that recorded as the basis — a date the row
    does not pretend is historical.
    """
    root = (root or REPO_ROOT).resolve()
    # `%cd` with an explicit UTC `--date` rather than `%cI`, so the stored stamp matches the
    # spine's `utc_now()` format exactly. A row whose timestamp carries an offset would sort
    # lexically against the Z-suffixed ones, and `rows_with_status` sorts on the raw string.
    try:
        out = subprocess.run(
            [
                "git",
                "log",
                "--diff-filter=A",
                "--format=%cd",
                "--date=format-local:%Y-%m-%dT%H:%M:%SZ",
                "-1",
                "--",
                str(path),
            ],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "TZ": "UTC"},
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None, "backfill-run-time"
    if not out:
        return None, "backfill-run-time"
    return out.splitlines()[0].strip(), "git-commit-added"


def row_for(path: Path, root: Path | None = None) -> dict:
    """The `unattributed` row for one legacy result file."""
    root = (root or REPO_ROOT).resolve()
    try:
        doc = json.loads((root / path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # An unreadable or malformed result file still gets a row. Skipping it would leave the one
        # kind of file most in need of a flag invisible to the leaderboard; the row records the
        # gap in `parse_ok`, and `model` falls back to None because nothing could be read.
        doc = None
    when, basis = added_utc(path, root)
    # `metrics` is deliberately NOT passed, so every backfilled row carries `{}` whether or not
    # the file parsed. The split is the spine's: the artifact carries the numbers, the row carries
    # identity and provenance. There is no headline key these files agree on — `composition_v1`
    # keys its rates under `headline`, `lodo_fastpath` under `per_held_out`, `memory_poison_v1`
    # under `write_vs_read` — so any subset this script lifted would be a per-file guess about
    # which number is THE number, published into the README's one metric column. The row links the
    # artifact instead, which is the evidence; see the matching test in `tests/
    # test_backfill_results.py::test_metrics_stay_empty_because_the_spine_does_not_normalise_them`.
    row = unattributed_row(
        topic=topic_for(path),
        recipe=recipe_for(path),
        task=task_for(path),
        artifact=str(path),
        model=model_for(doc),
        when=when,
    )
    row["created_utc_basis"] = basis
    row["parse_ok"] = doc is not None
    return row


def missing(rows=None, files=None, root: Path | None = None) -> list[Path]:
    """Result files with no row in the spine, keyed on `artifact`."""
    rows = load() if rows is None else rows
    known = {str(r.get("artifact")) for r in rows if r.get("artifact")}
    files = result_files(root) if files is None else files
    return [p for p in files if str(p) not in known]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="append the missing rows")
    ap.add_argument("--check", action="store_true", help="exit 1 if a result file has no row")
    ap.add_argument("--dry-run", action="store_true", help="print the rows that would be appended")
    ap.add_argument("--results", type=Path, default=RESULTS)
    args = ap.parse_args(argv)

    gaps = missing(load(args.results))

    if not gaps:
        print(f"backfill: every tracked result file already has a row in {args.results.name}.")
        return 0

    if args.check:
        print(
            f"backfill: {len(gaps)} result file(s) have no row in {args.results.name}:",
            file=sys.stderr,
        )
        for p in gaps:
            print(f"  {p}", file=sys.stderr)
        print(
            "Run `python utils/backfill_results.py --write` and commit the result.",
            file=sys.stderr,
        )
        return 1

    rows = [row_for(p) for p in gaps]

    if args.dry_run or not args.write:
        for row in rows:
            print(json.dumps(row, sort_keys=True))
        print(
            f"\nbackfill: {len(rows)} row(s) would be appended to {args.results.name}.",
            file=sys.stderr,
        )
        return 0

    for row in rows:
        append(row, args.results)
    print(f"backfill: appended {len(rows)} row(s) to {args.results.name}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
