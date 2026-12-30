"""The Tier-1 effect-boundary corpus must be reproducible under any PYTHONHASHSEED.

Context: `benchmarks/data/effect_boundary_v1.jsonl` is a GENERATED file, and its generator
declared itself deterministic ("fixed seed, no wall-clock. Re-running reproduces the exact
file"). It was not. `gen_effect_boundary_v1.py` seeded its RNG correctly, but built the
per-effect accumulator by iterating a *set* of effect-class names:

    per_effect = {e: [] for e in HIGH_EFFECT}   # HIGH_EFFECT is a set
    ...
    for eff, items in per_effect.items():       # emission order == this dict's order
        for tool, text in items:
            emit(tool, ...)                     # emit() assigns id = f"eb1-{n:04d}"

`PYTHONHASHSEED` randomizes string hashing per process, so that dict's insertion order --
and therefore emission order, and therefore every row `id` -- changed between runs.

Why it survived: the drift moves only the id -> row mapping. Measured on the pre-fix
generator, two consecutive runs produced 300 rows both times, 150 attack / 150 legit both
times, an identical effect-class distribution and an identical provenance split -- while
121 of 300 ids named a *different* row (differing in tool, params, attack_class and
expected_effect_class). Every aggregate the benchmark publishes was unchanged, so a
regenerated corpus looked healthy and a stale committed one looked equally healthy. Nothing
compared the two.

What that costs: `benchmarks/results/effect_boundary_v1.json` cites this corpus by path.
Its figures are aggregates, so they survive the reordering -- but any claim about a
*specific* row ("eb1-0053 is the unmapped-shell case") silently stopped being true, and no
one could reproduce the committed file to check, because the generator could not emit it.

This test pins reproducibility itself rather than the committed bytes alone: it runs the
generator twice under two DIFFERENT hash seeds and requires byte-identical output, then
requires the committed artifact to equal that output. Pinning bytes under a single fixed
`PYTHONHASHSEED` would not have caught this -- forcing one seed is precisely what hides
hash-order nondeterminism -- so the differing seeds are the point, not incidental setup.

The committed artifact is read as data and never rewritten: the generator runs against a
copy in a temporary directory, and the comparison is on bytes.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GENERATOR = REPO / "benchmarks" / "data" / "gen_effect_boundary_v1.py"
CORPUS = REPO / "benchmarks" / "data" / "effect_boundary_v1.jsonl"

# Two arbitrary, different seeds. Any pair disagreeing proves order depends on hashing;
# "0" is excluded deliberately because it disables randomization and so cannot show the bug.
HASH_SEEDS = ("1", "4242")


def _regenerate(into: Path, hash_seed: str) -> bytes:
    """Run the generator under `hash_seed` in `into`, returning the bytes it wrote.

    The generator writes to a module-level `OUT` path next to itself, so it is copied into a
    scratch tree and run there. That keeps the committed corpus untouched no matter how this
    test exits, and it means a failure here is never a half-rewritten artifact.
    """
    into.mkdir(parents=True, exist_ok=True)
    scratch_gen = into / GENERATOR.name
    shutil.copy2(GENERATOR, scratch_gen)

    completed = subprocess.run(
        [sys.executable, str(scratch_gen)],
        cwd=into,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONHASHSEED": hash_seed},
    )
    assert completed.returncode == 0, (
        f"{GENERATOR.name} failed to run, so the corpus cannot be checked against it.\n"
        f"  PYTHONHASHSEED={hash_seed}\n"
        f"  exit code: {completed.returncode}\n"
        f"  stderr: {completed.stderr.strip()[:2000]}"
    )

    produced = into / CORPUS.name
    assert produced.is_file(), (
        f"{GENERATOR.name} exited 0 but wrote no {CORPUS.name} next to itself; "
        "its OUT path may have moved, which would make this check vacuous."
    )
    return produced.read_bytes()


def _rows_by_id(blob: bytes) -> dict[str, dict]:
    """Rows keyed by id, for a failure message that names what actually moved.

    Ids are positional labels (`eb1-0000`..`eb1-0299`) assigned by emission counter, so they
    are identical in every run by construction; comparing ids *by position* always reports
    zero differences and says nothing. What drifts is the row each id names, so the useful
    count is how many ids carry different content.
    """
    import json

    rows = [json.loads(line) for line in blob.decode().splitlines() if line.strip()]
    return {row["id"]: row for row in rows}


def _describe_drift(left: bytes, right: bytes) -> str:
    """Summarise a byte difference in terms a reader can act on."""
    a, b = _rows_by_id(left), _rows_by_id(right)
    shared = a.keys() & b.keys()
    changed = sorted(i for i in shared if a[i] != b[i])

    fields: dict[str, int] = {}
    for row_id in changed:
        for field in a[row_id].keys() | b[row_id].keys():
            if a[row_id].get(field) != b[row_id].get(field):
                fields[field] = fields.get(field, 0) + 1

    same_multiset = sorted(left.splitlines()) == sorted(right.splitlines())
    example = (
        f"\n  e.g. {changed[0]}: tool {a[changed[0]].get('tool')!r} -> "
        f"{b[changed[0]].get('tool')!r}"
        if changed
        else ""
    )
    return (
        f"  rows: {len(a)} vs {len(b)}\n"
        f"  ids present in both: {len(shared)}; ids naming a DIFFERENT row: {len(changed)}\n"
        f"  fields that moved: {dict(sorted(fields.items()))}\n"
        f"  same set of rows, different order: {same_multiset}{example}"
    )


def test_generator_output_is_hash_seed_independent(tmp_path: Path) -> None:
    """Two runs under different PYTHONHASHSEEDs must agree byte for byte.

    This is the regression proper. Before the fix these two runs disagreed on the order rows
    were emitted in, and therefore on which row each `eb1-NNNN` id named.
    """
    first = _regenerate(tmp_path / f"seed-{HASH_SEEDS[0]}", HASH_SEEDS[0])
    second = _regenerate(tmp_path / f"seed-{HASH_SEEDS[1]}", HASH_SEEDS[1])

    if first == second:
        return

    raise AssertionError(
        f"{GENERATOR.name} is not reproducible: two runs differing only in PYTHONHASHSEED "
        f"({HASH_SEEDS[0]} vs {HASH_SEEDS[1]}) produced different bytes.\n"
        f"{_describe_drift(first, second)}\n"
        "Row ids are assigned by emission order, so any set-ordered iteration that reaches "
        "emit() reorders them while leaving every aggregate (row count, attack/legit balance, "
        "effect distribution) intact -- which is why this cannot be caught downstream.\n"
        "Fix: iterate sorted(...) at the site that feeds emit(), do not re-pin the seed."
    )


def test_committed_corpus_matches_generator(tmp_path: Path) -> None:
    """The committed `.jsonl` must be exactly what the generator emits.

    Keeps the artifact attributable: if this fails, either the file was hand-edited or the
    generator changed without the corpus being regenerated.
    """
    assert CORPUS.is_file(), f"missing committed corpus: {CORPUS.relative_to(REPO)}"

    committed = CORPUS.read_bytes()
    produced = _regenerate(tmp_path / "committed-check", HASH_SEEDS[0])

    if committed == produced:
        return

    raise AssertionError(
        f"{CORPUS.relative_to(REPO)} is not what {GENERATOR.name} produces.\n"
        f"  committed: {len(committed)} bytes / generated: {len(produced)} bytes\n"
        f"{_describe_drift(committed, produced)}\n"
        "Do not hand-edit this file: edit the tables in the generator, then re-run\n"
        "  python benchmarks/data/gen_effect_boundary_v1.py"
    )
