"""The outbound-privacy corpus must be exactly what its generator produces.

Context: `benchmarks/data/outbound_privacy_v1.jsonl` is a GENERATED file -- every row comes from
the static tables in `benchmarks/data/gen_outbound_privacy_v1.py`. Two separate changes to that
corpus (one adding filesystem-path rows, one adding benign rows) conflict in the `.jsonl`, because
both append to the same region of the same generated file. A `.jsonl` conflict presents as a list
of lines, which invites hand-resolution, and hand-resolution is how rows disappear: taking one
side of the conflict wholesale drops every row the other side added, and nothing in the suite
mentions those rows, so the deletion is silent.

That is not hypothetical. Resolving the conflict between the two changes by taking one side
yielded a 110-row corpus with ZERO filesystem-path rows -- the exact regression the path rows
were added to catch -- while 132 tests covering that corpus still passed. A corpus that has
quietly lost its only coverage of a category scores a perfect 1.0000 on that category, so the
loss does not merely go unnoticed: it reads as success.

This test closes that path by pinning the one invariant that makes the corpus attributable: the
committed bytes equal the generator's output. Any hand-edit fails here, whichever rows it drops
and whatever the conflict looked like, and the failure names the fix -- re-run the generator.
It is deliberately not a test about filesystem paths; a check for the specific rows that went
missing would have to be extended by hand for every future category, which is the same manual
step that failed in the first place.

The committed artifact is read as data and never rewritten: the generator runs against a copy in
a temporary directory, and the comparison is on bytes.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
GENERATOR = REPO / "benchmarks" / "data" / "gen_outbound_privacy_v1.py"
CORPUS = REPO / "benchmarks" / "data" / "outbound_privacy_v1.jsonl"


def _regenerate(into: Path) -> bytes:
    """Run the generator with its output redirected into `into`, return the bytes it wrote.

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
        env={**os.environ, "PYTHONHASHSEED": "0"},
    )
    assert completed.returncode == 0, (
        f"{GENERATOR.name} failed to run, so the corpus cannot be checked against it.\n"
        f"  exit code: {completed.returncode}\n"
        f"  stderr: {completed.stderr.strip()[:2000]}"
    )

    written = sorted(p for p in into.glob("*.jsonl"))
    assert len(written) == 1, (
        f"Expected {GENERATOR.name} to write exactly one .jsonl file, got {len(written)}: "
        f"{[p.name for p in written]}. If the generator now writes several corpora, this test "
        f"needs to learn which one corresponds to {CORPUS.name}."
    )
    assert written[0].name == CORPUS.name, (
        f"{GENERATOR.name} wrote {written[0].name}, but this test checks {CORPUS.name}. "
        f"If the corpus was renamed, update CORPUS here to match."
    )
    return written[0].read_bytes()


def test_corpus_is_exactly_its_generator_output(tmp_path: Path) -> None:
    committed = CORPUS.read_bytes()
    regenerated = _regenerate(tmp_path)

    if committed == regenerated:
        return

    committed_lines = committed.decode("utf-8").splitlines()
    regenerated_lines = regenerated.decode("utf-8").splitlines()
    only_committed = [line for line in committed_lines if line not in set(regenerated_lines)]
    only_regenerated = [line for line in regenerated_lines if line not in set(committed_lines)]

    def _ids(lines: list[str], limit: int = 10) -> str:
        import json

        out = []
        for line in lines[:limit]:
            try:
                out.append(json.loads(line).get("id", "<no id>"))
            except (ValueError, AttributeError):
                out.append(f"<unparseable: {line[:60]}>")
        if len(lines) > limit:
            out.append(f"... and {len(lines) - limit} more")
        return ", ".join(out) or "(none)"

    pytest.fail(
        f"{CORPUS.relative_to(REPO)} is not what {GENERATOR.name} produces, so its rows are no "
        f"longer attributable to the generator.\n"
        f"  committed rows:   {len(committed_lines)}\n"
        f"  regenerated rows: {len(regenerated_lines)}\n"
        f"  in the committed file only:   {_ids(only_committed)}\n"
        f"  in the generator output only: {_ids(only_regenerated)}\n"
        f"\n"
        f"The usual cause is a merge conflict in the .jsonl resolved by hand, which drops the "
        f"rows added by whichever side was not taken. Do NOT edit the .jsonl to match: resolve "
        f"the conflict in {GENERATOR.name} (keeping BOTH sides' table entries), then re-run\n"
        f"    python {GENERATOR.relative_to(REPO)}\n"
        f"and commit the regenerated corpus. If the generator itself changed on purpose, this "
        f"failure is the reminder to regenerate."
    )


def test_generator_is_deterministic(tmp_path: Path) -> None:
    """Two runs agree, so a mismatch above is a stale corpus and never generator nondeterminism.

    Without this, a failure in the test above has two possible causes and the reader cannot tell
    which, so "re-run the generator" would be advice that sometimes silently makes things worse.
    """
    first = _regenerate(tmp_path / "run1")
    second = _regenerate(tmp_path / "run2")
    assert first == second, (
        f"{GENERATOR.name} produced different bytes on two consecutive runs, so the committed "
        f"corpus cannot be pinned to it. Find the nondeterminism (unseeded sampling, dict or set "
        f"ordering, a timestamp) before trusting any comparison against this generator."
    )


@pytest.fixture(autouse=True)
def _corpus_untouched():
    """The committed corpus is input to this module; fail loudly if a run modified it."""
    before = CORPUS.read_bytes()
    yield
    assert CORPUS.read_bytes() == before, (
        f"{CORPUS.relative_to(REPO)} was modified while this test ran. It is read as data and "
        f"must never be rewritten by the suite."
    )
