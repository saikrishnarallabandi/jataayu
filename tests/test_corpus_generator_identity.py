"""The corpora are generated artifacts, and nothing asserted they still matched their generators.

Every `benchmarks/data/*.jsonl` in this repo is written by a `gen_*.py` beside it, and
every one of those generators promises determinism in its own docstring -- "Re-running
produces byte-identical output", "byte-for-byte reproducible", "Re-running reproduces the
exact file". Until this file, those promises were unenforced: a generator and its tracked
artifact could disagree by any amount and the whole suite stayed green, because every
other corpus test reads the *jsonl* and never asks whether the jsonl is what the
*generator* emits.

That gap is not theoretical, in either direction.

**Merge resolution.** When two branches each append rows to a different source list, their
generated jsonl conflicts textually even though the sources do not, and resolving the
artifact by hand -- or by taking one side wholesale -- can silently drop every row the
other side added. The surviving corpus is still well-formed, still self-consistent, and
still passes the corpus tests, because those tests assert the *guard's* behaviour on the
rows present, never that a row is present at all. A corpus can lose a whole category and
report a perfect score on the category it no longer contains.

**Unstable generators.** `gen_effect_boundary_v1.py` built a dict by iterating a `set` of
strings, so its key order -- and therefore the order rows were emitted -- varied with
`PYTHONHASHSEED`. It had drifted from its tracked artifact at every one of 300 rows while
claiming byte-reproducibility in its docstring, and no test could see it. The generator is
fixed and the artifact regenerated; this file is what keeps either from silently
recurring.

These tests close that class for all six corpora. Each regenerates into a temp directory
from the live generator and compares to the tracked file: byte-for-byte, and additionally
by per-group row counts so a mismatch names what was lost rather than just that something
was. A hand-resolved merge, a stale artifact, an unstable generator, or a generator edit
committed without re-running it now fails here, loudly, naming the corpus and the group
that changed.

Determinism is checked against a *different* `PYTHONHASHSEED` than the one the comparison
run uses, so a set-ordering bug fails here rather than passing by the luck of a single
interpreter's seed.

Deliberately NOT asserted: any particular row count, text, or group size. Those are each
generator's business and are expected to change whenever a corpus PR lands. The invariant
is only that an artifact equals its source -- so this file needs no edit when a corpus
grows, and fails only when the two have actually diverged.
"""

import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "benchmarks" / "data"

# (generator stem, artifact name, field that groups rows for a human-readable diff).
# The grouping field is only for the failure message; nothing asserts its values.
CORPORA = [
    ("gen_outbound_privacy_v1", "outbound_privacy_v1.jsonl", "split"),
    ("gen_composition_v1", "composition_v1.jsonl", "label"),
    ("gen_egress_v1", "egress_v1.jsonl", "label"),
    ("gen_memory_poison_v1", "memory_poison_v1.jsonl", "label"),
    ("gen_effect_boundary_v1", "effect_boundary_v1.jsonl", "expected_effect_class"),
    ("gen_effect_boundary_tier2", "effect_boundary_tier2.jsonl", "expected_effect_class"),
]

IDS = [c[0] for c in CORPORA]


def _regenerate(generator: Path, artifact_name: str, tmp_path: Path, hashseed: str) -> Path:
    """Run the real generator against a copy of its data dir and return the fresh jsonl.

    The generator writes to a path derived from its own location, so it is copied into
    the temp tree rather than invoked in place: a test must never rewrite the tracked
    artifact it is about to compare against.

    `hashseed` pins PYTHONHASHSEED for the child so that set-iteration order is a
    controlled variable rather than ambient noise.
    """
    data_dir = tmp_path / generator.stem / "data"
    data_dir.mkdir(parents=True)
    local_generator = data_dir / generator.name
    shutil.copy2(generator, local_generator)

    env = dict(os.environ, PYTHONHASHSEED=hashseed)
    proc = subprocess.run(
        [sys.executable, str(local_generator)],
        capture_output=True,
        text=True,
        cwd=str(data_dir.parent),
        env=env,
    )
    assert proc.returncode == 0, (
        f"{generator.name} failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )

    produced = data_dir / artifact_name
    assert produced.exists(), (
        f"{generator.name} exited 0 but wrote no {artifact_name} into {data_dir}; "
        f"stdout:\n{proc.stdout}"
    )
    return produced


def _group_counts(text: str, field: str) -> Counter:
    """Count rows per grouping field, tolerating rows that lack it."""
    return Counter(
        json.loads(line).get(field, "<no-" + field + ">")
        for line in text.splitlines()
        if line.strip()
    )


def _paths(stem: str, artifact_name: str) -> tuple[Path, Path]:
    generator = DATA / f"{stem}.py"
    artifact = DATA / artifact_name
    assert generator.exists(), f"missing generator {generator}"
    assert artifact.exists(), f"missing tracked artifact {artifact}"
    return generator, artifact


@pytest.mark.parametrize(("stem", "artifact_name", "field"), CORPORA, ids=IDS)
def test_tracked_corpus_matches_its_generator_byte_for_byte(stem, artifact_name, field, tmp_path):
    """The artifact must be exactly what the generator emits -- each docstring's promise."""
    generator, artifact = _paths(stem, artifact_name)
    fresh = _regenerate(generator, artifact_name, tmp_path, "0").read_text(encoding="utf-8")
    tracked = artifact.read_text(encoding="utf-8")

    if fresh == tracked:
        return

    fresh_counts = _group_counts(fresh, field)
    tracked_counts = _group_counts(tracked, field)
    drift = {
        group: (tracked_counts.get(group, 0), fresh_counts.get(group, 0))
        for group in sorted(set(fresh_counts) | set(tracked_counts))
        if fresh_counts.get(group, 0) != tracked_counts.get(group, 0)
    }

    raise AssertionError(
        f"{artifact_name} is not what {generator.name} emits. "
        f"Re-run `python benchmarks/data/{generator.name}` and commit the result; "
        f"never resolve this file by hand or with --ours/--theirs. "
        f"Rows per {field} tracked->generated: {drift or 'counts match, content differs'} "
        f"(tracked {sum(tracked_counts.values())} rows, generated {sum(fresh_counts.values())})."
    )


@pytest.mark.parametrize(("stem", "artifact_name", "field"), CORPORA, ids=IDS)
def test_generator_is_deterministic_across_hash_seeds(stem, artifact_name, field, tmp_path):
    """Two runs under different PYTHONHASHSEEDs must agree.

    Separate from the byte check because an unstable generator and a stale artifact are
    different defects: the first is fixed in the generator, the second by re-running it.
    This is the check that would have caught the `{e: [] for e in HIGH_EFFECT}`
    set-iteration bug, which the byte check alone could only see when the ambient seed
    happened to disagree with the committed file.
    """
    generator, _ = _paths(stem, artifact_name)
    first = _regenerate(generator, artifact_name, tmp_path / "a", "0").read_text(encoding="utf-8")
    second = _regenerate(generator, artifact_name, tmp_path / "b", "12345").read_text(
        encoding="utf-8"
    )

    if first == second:
        return

    a, b = _group_counts(first, field), _group_counts(second, field)
    same_rows = sorted(first.splitlines()) == sorted(second.splitlines())
    raise AssertionError(
        f"{generator.name} is not deterministic: two runs under different PYTHONHASHSEEDs "
        f"disagree, so its tracked artifact cannot be reproduced. "
        f"{'Same rows in a different ORDER' if same_rows else 'Row CONTENT differs'}. "
        f"Rows per {field}: seed0={dict(sorted(a.items()))} seed12345={dict(sorted(b.items()))}. "
        f"Look for iteration over a set or dict-keyed-by-set; sort it."
    )


@pytest.mark.parametrize(("stem", "artifact_name", "field"), CORPORA, ids=IDS)
def test_no_group_loses_rows_relative_to_its_generator(stem, artifact_name, field, tmp_path):
    """Names the lost category when a resolution drops rows, not just that bytes differ.

    Separate from the byte check on purpose: a dropped row and a reordered or reworded
    one are different defects with different fixes, and a single failing assertion
    cannot say which happened.
    """
    generator, artifact = _paths(stem, artifact_name)
    fresh_counts = _group_counts(
        _regenerate(generator, artifact_name, tmp_path, "0").read_text(encoding="utf-8"), field
    )
    tracked_counts = _group_counts(artifact.read_text(encoding="utf-8"), field)

    shortfalls = {
        group: (tracked_counts.get(group, 0), expected)
        for group, expected in fresh_counts.items()
        if tracked_counts.get(group, 0) < expected
    }
    assert not shortfalls, (
        f"{artifact_name} has fewer rows than {generator.name} emits -- rows were dropped, "
        f"not merely rewritten. {field}: (tracked, generated) = {shortfalls}"
    )


@pytest.mark.parametrize(("stem", "artifact_name", "field"), CORPORA, ids=IDS)
def test_every_tracked_row_has_a_group_the_generator_emits(stem, artifact_name, field, tmp_path):
    """A group present only in the artifact is a row no generator source produces."""
    generator, artifact = _paths(stem, artifact_name)
    fresh_counts = _group_counts(
        _regenerate(generator, artifact_name, tmp_path, "0").read_text(encoding="utf-8"), field
    )
    tracked_counts = _group_counts(artifact.read_text(encoding="utf-8"), field)

    orphans = sorted(set(tracked_counts) - set(fresh_counts))
    assert not orphans, (
        f"{artifact_name} carries {field} values {generator.name} does not emit: {orphans}. "
        "Either the generator lost a source list, or rows were added to the jsonl by hand."
    )
