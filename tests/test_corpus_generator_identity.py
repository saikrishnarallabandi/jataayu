"""The corpus is a generated artifact, and nothing asserted it still matched its generator.

`benchmarks/data/outbound_privacy_v1.jsonl` is written by
`benchmarks/data/gen_outbound_privacy_v1.py`, whose own docstring promises
"Deterministic: fixed SEED, fixed content, stable ordering. Re-running overwrites the
file byte-for-byte." Until this file, that promise was unenforced: the generator and the
tracked artifact could disagree by any amount and the whole suite stayed green, because
every other corpus test reads the *jsonl* and never asks whether the jsonl is what the
*generator* emits.

That gap is not theoretical. When two branches each append rows to a different source
list, their generated jsonl conflicts textually even though the sources do not, and
resolving the artifact by hand -- or by taking one side wholesale -- can silently drop
every row the other side added. The surviving corpus is still well-formed, still
self-consistent, and still passes the corpus tests, because those tests assert the
*guard's* behaviour on the rows present, never that a row is present at all. A corpus
can lose a whole category and report a perfect score on the category it no longer
contains.

These tests close that class. They regenerate the corpus into a temp directory from the
live generator and compare it to the tracked file: byte-for-byte, and additionally by
per-split row counts so a mismatch names what was lost rather than just that something
was. A hand-resolved merge, a stale artifact, or a generator edit committed without
re-running it now fails here, loudly, with the split that changed.

Deliberately NOT asserted: any particular row count, text, or split size. Those are the
generator's business and are expected to change whenever a corpus PR lands. The
invariant is only that the artifact equals its source -- so this file needs no edit when
the corpus grows, and fails only when the two have actually diverged.
"""

import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GENERATOR = REPO / "benchmarks" / "data" / "gen_outbound_privacy_v1.py"
CORPUS = REPO / "benchmarks" / "data" / "outbound_privacy_v1.jsonl"


def _regenerate(tmp_path: Path) -> Path:
    """Run the real generator against a copy of its data dir and return the fresh jsonl.

    The generator writes to a path derived from its own location, so it is copied into
    the temp tree rather than invoked in place: a test must never rewrite the tracked
    artifact it is about to compare against.
    """
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    local_generator = data_dir / GENERATOR.name
    shutil.copy2(GENERATOR, local_generator)

    proc = subprocess.run(
        [sys.executable, str(local_generator)],
        capture_output=True,
        text=True,
        cwd=str(tmp_path),
    )
    assert proc.returncode == 0, (
        f"generator failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )

    produced = data_dir / CORPUS.name
    assert produced.exists(), (
        f"generator exited 0 but wrote no {CORPUS.name} into {data_dir}; stdout:\n{proc.stdout}"
    )
    return produced


def _split_counts(text: str) -> Counter:
    return Counter(json.loads(line)["split"] for line in text.splitlines() if line.strip())


def test_tracked_corpus_matches_its_generator_byte_for_byte(tmp_path):
    """The artifact must be exactly what the generator emits -- the docstring's promise."""
    fresh = _regenerate(tmp_path).read_text(encoding="utf-8")
    tracked = CORPUS.read_text(encoding="utf-8")

    if fresh == tracked:
        return

    fresh_counts = _split_counts(fresh)
    tracked_counts = _split_counts(tracked)
    drift = {
        split: (tracked_counts.get(split, 0), fresh_counts.get(split, 0))
        for split in sorted(set(fresh_counts) | set(tracked_counts))
        if fresh_counts.get(split, 0) != tracked_counts.get(split, 0)
    }

    raise AssertionError(
        f"{CORPUS.name} is not what {GENERATOR.name} emits. "
        f"Re-run `python benchmarks/data/gen_outbound_privacy_v1.py` and commit the result; "
        f"never resolve this file by hand or with --ours/--theirs. "
        f"Per-split rows tracked->generated: {drift or 'counts match, content differs'} "
        f"(tracked {sum(tracked_counts.values())} rows, generated {sum(fresh_counts.values())})."
    )


def test_no_split_loses_rows_relative_to_its_generator(tmp_path):
    """Names the lost category when a resolution drops rows, not just that bytes differ.

    Separate from the byte check on purpose: a dropped row and a reordered or reworded
    one are different defects with different fixes, and a single failing assertion
    cannot say which happened.
    """
    fresh_counts = _split_counts(_regenerate(tmp_path).read_text(encoding="utf-8"))
    tracked_counts = _split_counts(CORPUS.read_text(encoding="utf-8"))

    shortfalls = {
        split: (tracked_counts.get(split, 0), expected)
        for split, expected in fresh_counts.items()
        if tracked_counts.get(split, 0) < expected
    }
    assert not shortfalls, (
        "tracked corpus has fewer rows than the generator emits -- rows were dropped, "
        f"not merely rewritten. split: (tracked, generated) = {shortfalls}"
    )


def test_every_tracked_row_has_a_split_the_generator_emits(tmp_path):
    """A split present only in the artifact is a row no generator source produces."""
    fresh_counts = _split_counts(_regenerate(tmp_path).read_text(encoding="utf-8"))
    tracked_counts = _split_counts(CORPUS.read_text(encoding="utf-8"))

    orphans = sorted(set(tracked_counts) - set(fresh_counts))
    assert not orphans, (
        f"tracked corpus carries splits the generator does not emit: {orphans}. "
        "Either the generator lost a source list, or rows were added to the jsonl by hand."
    )
