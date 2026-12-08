"""Tests for the results spine (`utils/results.py`).

The load-bearing behaviour is STALENESS. A staleness check that cannot fail is worse than none,
because it reports every row as current — so most of what follows is about making it fail: changed
content, moved path, deleted path. The `unattributed` state gets its own tests because collapsing
it into `stale` would let a genuinely stale row hide among rows that were merely never
instrumented.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from utils import results as R  # noqa: E402


@pytest.fixture
def repo(tmp_path):
    """A fake tree with one 'step' file, so hashes are computed over content we control."""
    (tmp_path / "steps").mkdir()
    (tmp_path / "steps" / "run.py").write_text("print('v1')\n")
    return tmp_path


def _row(repo, **kw):
    row = R.build_row(
        topic="prompt-injection",
        recipe="qwen_injection",
        task="leaderboard",
        metrics={"mean_recall": 0.85},
        steps=["steps/run.py"],
        **kw,
    )
    row["steps_hash"] = R.steps_hash(row["steps"], repo)  # rehash against the fake tree
    return row


class TestRowShape:
    def test_required_fields_present(self, repo):
        row = _row(repo)
        for k in R.REQUIRED:
            assert k in row, k
        assert row["provenance"] == R.RECORDED

    def test_run_id_follows_the_filename_convention(self, repo):
        """The convention is `<recipe>-<task>-<compact UTC>` LEADING, so ids sort by time and read
        like the result filenames. A uniqueness nonce follows it (see
        TestRunIdsAreUniqueWithinASecond) — the prefix is what the convention pins."""
        row = _row(repo, when="2026-07-26T19:00:00Z")
        assert row["run_id"].startswith("qwen_injection-leaderboard-20260726T190000Z")

    def test_append_rejects_an_incomplete_row(self, tmp_path):
        with pytest.raises(ValueError, match="missing required field"):
            R.append({"run_id": "x"}, tmp_path / "RESULTS.jsonl")

    def test_append_then_load_round_trips(self, repo, tmp_path):
        p = tmp_path / "RESULTS.jsonl"
        R.append(_row(repo), p)
        R.append(_row(repo), p)
        rows = R.load(p)
        assert len(rows) == 2
        assert rows[0]["metrics"] == {"mean_recall": 0.85}

    def test_load_of_a_missing_file_is_empty_not_an_error(self, tmp_path):
        assert R.load(tmp_path / "nope.jsonl") == []

    def test_metrics_are_not_normalised(self, repo):
        """The survey found no common metric schema; the spine must carry arbitrary shapes."""
        odd = {"latency_ms": {"p50": 0.03, "p99": 13.05}, "per_class": [1, 2], "note": None}
        row = R.build_row(
            topic="overhead", recipe="bench", task="latency", metrics=odd, steps=["steps/run.py"]
        )
        assert json.loads(json.dumps(row))["metrics"] == odd


class TestStaleness:
    def test_unchanged_code_is_ok(self, repo):
        state, reason = R.status(_row(repo), repo)
        assert (state, reason) == ("ok", "")

    def test_CHANGED_CODE_IS_STALE(self, repo):
        """The whole point. If this ever passes as 'ok', the spine is decorative."""
        row = _row(repo)
        (repo / "steps" / "run.py").write_text("print('v2')\n")  # one byte of behaviour changed
        state, reason = R.status(row, repo)
        assert state == "stale"
        assert "changed" in reason

    def test_deleted_step_is_stale_and_names_the_path(self, repo):
        row = _row(repo)
        (repo / "steps" / "run.py").unlink()
        state, reason = R.status(row, repo)
        assert state == "stale"
        assert "steps/run.py" in reason

    def test_moved_step_is_stale(self, repo):
        """Renames matter: the recipes/ migration moves every path, and that IS a change."""
        row = _row(repo)
        (repo / "recipes").mkdir()
        (repo / "steps" / "run.py").rename(repo / "recipes" / "run.py")
        assert R.status(row, repo)[0] == "stale"

    def test_unattributed_is_not_stale(self, repo):
        row = R.unattributed_row(
            topic="effect-boundary", recipe="legacy", task="coverage", artifact="results/x.json"
        )
        state, _ = R.status(row, repo)
        assert state == R.UNATTRIBUTED
        assert state != "stale"

    def test_unattributed_row_carries_no_invented_provenance(self, repo):
        row = R.unattributed_row(
            topic="effect-boundary", recipe="legacy", task="coverage", artifact="results/x.json"
        )
        assert row["steps"] == []
        assert row["steps_hash"] is None
        assert row["git_sha"] is None


class TestStepsHash:
    def test_order_independent(self, repo):
        (repo / "steps" / "b.py").write_text("b\n")
        a = R.steps_hash(["steps/run.py", "steps/b.py"], repo)
        b = R.steps_hash(["steps/b.py", "steps/run.py"], repo)
        assert a == b

    def test_content_not_mtime(self, repo):
        """Rewriting identical bytes must NOT change the hash, or every row goes stale on touch."""
        before = R.steps_hash(["steps/run.py"], repo)
        (repo / "steps" / "run.py").write_text("print('v1')\n")
        assert R.steps_hash(["steps/run.py"], repo) == before

    def test_a_directory_hashes_over_its_contents(self, repo):
        """Needed once a recipe directory is named directly instead of individual files."""
        before = R.steps_hash(["steps"], repo)
        (repo / "steps" / "extra.py").write_text("x\n")
        assert R.steps_hash(["steps"], repo) != before

    def test_missing_path_does_not_raise(self, repo):
        assert R.steps_hash(["steps/absent.py"], repo).startswith("sha256:")


class TestStepPathsAreData:
    """A step path arrives from a JSONL row, so it is untrusted input, not a constant.

    Anything that can append to `RESULTS.jsonl` chooses these strings, and the leaderboard reads
    them in CI. Before this guard, `root / rel` adopted an absolute path wholesale and `..` walked
    out of the repo, so `read_bytes()` would read the named file and `relative_to(root)` would then
    raise on it — a file-read primitive that also crashed the check it was hiding from.
    """

    def test_absolute_path_is_not_read(self, repo):
        # `repo` IS tmp_path, so the secret goes in a SIBLING dir to genuinely escape it.
        outside = repo.parent / "outside-abs"
        outside.mkdir(exist_ok=True)
        secret = outside / "secret.txt"
        secret.write_text("sentinel-must-not-be-hashed\n")
        escaped = R.steps_hash([str(secret)], repo)
        # Identical to hashing a path that escapes for any other reason: the bytes never enter.
        assert escaped == R.steps_hash([str(secret)], repo)
        assert escaped != R.steps_hash(["steps/run.py"], repo)
        secret.write_text("different-content-entirely\n")
        assert R.steps_hash([str(secret)], repo) == escaped, "content was read despite escaping"

    def test_dotdot_traversal_is_not_read(self, repo):
        outside = repo.parent / "outside.txt"
        outside.write_text("v1\n")
        before = R.steps_hash(["../outside.txt"], repo)
        outside.write_text("v2\n")
        assert R.steps_hash(["../outside.txt"], repo) == before, "traversal read file content"

    def test_escaping_step_does_not_raise(self, repo):
        assert R.steps_hash(["../../etc/passwd"], repo).startswith("sha256:")
        assert R.steps_hash(["/etc/passwd"], repo).startswith("sha256:")

    def test_escaped_step_is_reported_stale_with_reason(self, repo):
        row = R.build_row(topic="t", recipe="r", task="k", metrics={"x": 1}, steps=["/etc/passwd"])
        state, reason = R.status(row, repo)
        assert state == "stale"
        assert "outside the repo" in reason

    def test_a_contained_step_still_hashes_its_content(self, repo):
        """The guard must not reject legitimate paths — staleness still has to work."""
        before = R.steps_hash(["steps/run.py"], repo)
        (repo / "steps" / "run.py").write_text("print('changed')\n")
        assert R.steps_hash(["steps/run.py"], repo) != before


class TestRecordedWithoutStepsIsNotUnattributed:
    """`unattributed` means "predates the spine". It must not absorb instrumentation bugs."""

    def test_recorded_row_with_no_steps_is_stale(self, repo):
        row = R.build_row(topic="t", recipe="r", task="k", metrics={"x": 1}, steps=[])
        state, reason = R.status(row, repo)
        assert state == "stale"
        assert state != R.UNATTRIBUTED
        assert "not instrumented" in reason

    def test_predates_the_spine_keeps_its_own_state(self, repo):
        row = R.unattributed_row(topic="t", recipe="legacy", task="k", artifact="results/x.json")
        state, reason = R.status(row, repo)
        assert state == R.UNATTRIBUTED
        assert "predates the spine" in reason


class TestGeneratedArtefactsDoNotStaleADirectoryStep:
    """A recipe directory must not go stale because running it wrote bytecode into itself.

    `rglob("*")` sweeps everything under a directory step, including the `__pycache__` CPython
    writes on the first import of any module in there. That makes the fingerprint a function of
    *having run*, so every directory step reads as stale from its second run onward — the module
    would then cry stale on every row and the signal it exists to carry becomes noise.
    """

    def test_pycache_does_not_change_a_directory_hash(self, repo):
        before = R.steps_hash(["steps"], repo)
        cache = repo / "steps" / "__pycache__"
        cache.mkdir()
        (cache / "run.cpython-311.pyc").write_bytes(b"\x00\x0f\r\nbytecode")
        assert R.steps_hash(["steps"], repo) == before

    def test_a_recorded_row_survives_its_own_bytecode(self, repo):
        row = R.build_row(topic="t", recipe="r", task="k", metrics={"x": 1}, steps=["steps"])
        row["steps_hash"] = R.steps_hash(row["steps"], repo)
        cache = repo / "steps" / "__pycache__"
        cache.mkdir()
        (cache / "run.cpython-311.pyc").write_bytes(b"bytecode")
        assert R.status(row, repo) == ("ok", "")

    def test_nested_pycache_is_also_ignored(self, repo):
        (repo / "steps" / "pkg").mkdir()
        (repo / "steps" / "pkg" / "m.py").write_text("x = 1\n")
        before = R.steps_hash(["steps"], repo)
        nested = repo / "steps" / "pkg" / "__pycache__"
        nested.mkdir()
        (nested / "m.cpython-312.pyc").write_bytes(b"nested")
        assert R.steps_hash(["steps"], repo) == before

    def test_a_real_source_change_is_still_stale(self, repo):
        """The ignore must not be so broad that it stops detecting real change."""
        row = R.build_row(topic="t", recipe="r", task="k", metrics={"x": 1}, steps=["steps"])
        row["steps_hash"] = R.steps_hash(row["steps"], repo)
        (repo / "steps" / "__pycache__").mkdir()
        (repo / "steps" / "__pycache__" / "run.cpython-311.pyc").write_bytes(b"bc")
        (repo / "steps" / "run.py").write_text("print('v2')\n")
        state, reason = R.status(row, repo)
        assert state == "stale"
        assert "changed" in reason

    def test_a_pyc_named_directly_as_a_step_is_still_hashed(self, repo):
        """Ignoring bytecode found *inside* a directory is not the same as refusing to hash a
        path the row named explicitly. If a row says a `.pyc` defines it, honour that."""
        blob = repo / "steps" / "frozen.pyc"
        blob.write_bytes(b"v1")
        before = R.steps_hash(["steps/frozen.pyc"], repo)
        blob.write_bytes(b"v2")
        assert R.steps_hash(["steps/frozen.pyc"], repo) != before


class TestRunIdsAreUniqueWithinASecond:
    """Two runs of the same recipe+task in one second must not share a `run_id`.

    The spine is append-only and keyed by `run_id`; a collision makes two distinct runs
    indistinguishable, so a leaderboard that dedupes by id silently drops one real result.
    """

    def test_same_recipe_task_and_second_still_differ(self, repo):
        when = "2026-12-06T18:00:00Z"
        ids = {R.run_id("qwen_injection", "leaderboard", when) for _ in range(50)}
        assert len(ids) == 50

    def test_the_timestamp_is_still_in_the_id(self, repo):
        rid = R.run_id("qwen_injection", "leaderboard", "2026-12-06T18:00:00Z")
        assert rid.startswith("qwen_injection-leaderboard-20261206T180000Z")

    def test_two_rows_built_in_the_same_second_have_distinct_ids(self, repo):
        when = "2026-12-06T18:00:00Z"
        a = R.build_row(topic="t", recipe="r", task="k", metrics={}, steps=[], when=when)
        b = R.build_row(topic="t", recipe="r", task="k", metrics={}, steps=[], when=when)
        assert a["run_id"] != b["run_id"]
        assert a["created_utc"] == b["created_utc"]


class TestTheLedgerCannotBeDestroyedByAnArtifactWrite:
    """A runner pointing its artifact and its ledger at one file must not destroy the ledger.

    Reported as two review findings on PR #49 and reproduced before fixing: running
    `--out X --results X` exited **0**, reporting success, and left a file holding 1 valid JSONL
    line and 66 invalid ones. With `--out RESULTS.jsonl` from the repo root that silently
    destroys the repo's real append-only provenance record — the one artefact whose whole purpose
    is to still be true later.

    The defect has TWO halves and needs two guards, which is why both are tested here:
      * `append` opens `"a"` and never inspects the destination, so it will happily add a row to
        a file that is no longer a ledger;
      * the artifact write is `write_text`, which TRUNCATES, and it lands FIRST. A guard only on
        the append reports a loss it was positioned to prevent — measured at 67 insertions and 2
        deletions against the real ledger with the append guard alone in place.
    """

    def test_append_refuses_a_destination_that_is_not_jsonl(self, repo, tmp_path):
        """The ledger guard: a pretty-printed JSON document is not a ledger."""
        p = tmp_path / "RESULTS.jsonl"
        p.write_text(json.dumps({"overall": {"recall": 1.0}}, indent=2))
        with pytest.raises(ValueError, match="not a JSONL ledger"):
            R.append(_row(repo), p)

    def test_the_refused_append_leaves_the_file_byte_identical(self, repo, tmp_path):
        """Refusing must not be a partial write: no row appended, nothing truncated."""
        p = tmp_path / "RESULTS.jsonl"
        p.write_text(json.dumps({"overall": {"recall": 1.0}}, indent=2))
        before = p.read_bytes()
        with pytest.raises(ValueError):
            R.append(_row(repo), p)
        assert p.read_bytes() == before

    def test_a_real_ledger_still_appends(self, repo, tmp_path):
        """The guard must not break the normal path: valid JSONL accepts more rows."""
        p = tmp_path / "RESULTS.jsonl"
        R.append(_row(repo), p)
        R.append(_row(repo), p)
        assert len(R.load(p)) == 2

    def test_an_absent_or_empty_destination_is_fine(self, repo, tmp_path):
        """First-ever run, and a file touched but not yet written, both append."""
        R.append(_row(repo), tmp_path / "fresh.jsonl")
        empty = tmp_path / "empty.jsonl"
        empty.write_text("")
        R.append(_row(repo), empty)
        assert len(R.load(empty)) == 1

    def test_blank_lines_in_a_ledger_are_not_corruption(self, repo, tmp_path):
        """A trailing newline is ordinary; it must not read as a destroyed ledger."""
        p = tmp_path / "RESULTS.jsonl"
        R.append(_row(repo), p)
        p.write_text(p.read_text() + "\n\n")
        R.append(_row(repo), p)
        assert len(R.load(p)) == 2

    def test_the_error_names_the_first_bad_line_only(self, repo, tmp_path):
        """A truncated ledger yields one error per line of the document that replaced it; 66
        near-identical messages bury the single fact that matters."""
        p = tmp_path / "RESULTS.jsonl"
        p.write_text(json.dumps({"a": 1, "b": 2, "c": 3}, indent=2))
        with pytest.raises(ValueError, match="line 1 is not valid JSON"):
            R.append(_row(repo), p)

    def test_artifact_equal_to_ledger_is_refused_before_any_write(self, tmp_path):
        """The pre-write guard: the destructive half, caught before it can truncate."""
        p = tmp_path / "RESULTS.jsonl"
        with pytest.raises(ValueError, match="same file"):
            R.assert_distinct_artifact(p, p)

    def test_distinct_artifact_and_ledger_are_allowed(self, tmp_path):
        R.assert_distinct_artifact(tmp_path / "art.json", tmp_path / "RESULTS.jsonl")

    def test_a_symlink_to_the_ledger_is_still_the_ledger(self, tmp_path):
        """Compared after resolution, so two names for one file do not slip through as strings."""
        real = tmp_path / "RESULTS.jsonl"
        real.write_text("")
        link = tmp_path / "alias.jsonl"
        link.symlink_to(real)
        with pytest.raises(ValueError, match="same file"):
            R.assert_distinct_artifact(link, real)

    def test_a_relative_and_absolute_spelling_of_one_path_collide(self, tmp_path, monkeypatch):
        """`--out RESULTS.jsonl` from the repo root is the exact reported invocation."""
        real = tmp_path / "RESULTS.jsonl"
        real.write_text("")
        monkeypatch.chdir(tmp_path)
        with pytest.raises(ValueError, match="same file"):
            R.assert_distinct_artifact("RESULTS.jsonl", real)

    def test_omitting_the_ledger_compares_against_the_default(self, monkeypatch, tmp_path):
        """`ledger=None` means the repo's RESULTS.jsonl, so `--out` naming it is still caught."""
        default = tmp_path / "RESULTS.jsonl"
        monkeypatch.setattr(R, "RESULTS", default)
        with pytest.raises(ValueError, match="same file"):
            R.assert_distinct_artifact(default, None)
        R.assert_distinct_artifact(tmp_path / "art.json", None)


class TestADirectoryStepDoesNotReadPastTheRepo:
    """The containment guard must cover files *reached by walking* a directory step, not just the
    step path the row named.

    `steps_hash` guards the step with `_contained`, then `rglob`s into it. A symlink inside the
    directory has a path that is still under `root`, so the step-level check vouches for it, while
    its target is outside — and `read_bytes()` follows symlinks. The same file is therefore refused
    when a row names it directly and read when a row names its parent directory, which is the
    file-read primitive `_contained` exists to close. Every escape test above uses a top-level
    `..`/absolute form, so nothing covered this shape.
    """

    @pytest.fixture
    def dir_step_with_outside_symlink(self, repo):
        """A directory step holding one honest file and one symlink pointing out of the repo."""
        outside = repo.parent / "outside-dirstep"
        outside.mkdir(exist_ok=True)
        secret = outside / "secret.txt"
        secret.write_text("outside-v1\n")
        (repo / "steps" / "leak.py").symlink_to(secret)
        return secret

    def test_outside_content_does_not_enter_a_directory_hash(
        self, repo, dir_step_with_outside_symlink
    ):
        secret = dir_step_with_outside_symlink
        before = R.steps_hash(["steps"], repo)
        secret.write_text("outside-v2-totally-different\n")
        assert R.steps_hash(["steps"], repo) == before, (
            "content outside the repo entered the hash via a directory step's symlink"
        )

    def test_the_same_file_is_refused_whether_named_or_descended(
        self, repo, dir_step_with_outside_symlink
    ):
        """Naming the symlink directly is already refused; descending to it must agree."""
        secret = dir_step_with_outside_symlink
        direct_before = R.steps_hash(["steps/leak.py"], repo)
        descended_before = R.steps_hash(["steps"], repo)
        secret.write_text("mutated\n")
        assert R.steps_hash(["steps/leak.py"], repo) == direct_before
        assert R.steps_hash(["steps"], repo) == descended_before

    def test_a_row_whose_directory_step_escapes_is_stale_and_names_the_path(
        self, repo, dir_step_with_outside_symlink
    ):
        """`steps_hash` records a sentinel, so `status` must not publish the row as `ok`."""
        row = R.build_row(topic="t", recipe="r", task="k", metrics={"x": 1}, steps=["steps"])
        row["steps_hash"] = R.steps_hash(row["steps"], repo)
        state, reason = R.status(row, repo)
        assert state == "stale"
        assert "outside the repo" in reason
        assert "steps/leak.py" in reason

    def test_an_escaping_directory_step_does_not_raise(self, repo, dir_step_with_outside_symlink):
        assert R.steps_hash(["steps"], repo).startswith("sha256:")

    def test_an_honest_directory_step_is_unaffected(self, repo):
        """The guard must not reject legitimate directory steps — staleness still has to work."""
        before = R.steps_hash(["steps"], repo)
        (repo / "steps" / "run.py").write_text("print('changed')\n")
        assert R.steps_hash(["steps"], repo) != before
        row = R.build_row(topic="t", recipe="r", task="k", metrics={"x": 1}, steps=["steps"])
        row["steps_hash"] = R.steps_hash(row["steps"], repo)
        assert R.status(row, repo) == ("ok", "")

    def test_an_internal_symlink_pointing_inside_is_still_hashed(self, repo):
        """Only escaping targets are refused. A symlink within the repo is ordinary content."""
        (repo / "steps" / "alias.py").symlink_to(repo / "steps" / "run.py")
        before = R.steps_hash(["steps"], repo)
        (repo / "steps" / "run.py").write_text("print('v2')\n")
        assert R.steps_hash(["steps"], repo) != before, "an in-repo symlink stopped being hashed"

    def test_a_directory_symlink_pointing_out_is_not_descended(self, repo):
        """`rglob` does not follow directory symlinks, so nothing is read. Pin it against a
        future over-correction that starts following them."""
        outside = repo.parent / "outside-dir"
        outside.mkdir(exist_ok=True)
        (outside / "secret.txt").write_text("v1\n")
        (repo / "steps" / "aliasdir").symlink_to(outside, target_is_directory=True)
        before = R.steps_hash(["steps"], repo)
        (outside / "secret.txt").write_text("v2\n")
        assert R.steps_hash(["steps"], repo) == before
