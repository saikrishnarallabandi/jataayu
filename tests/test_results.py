"""Tests for the results spine (`utils/results.py`).

The load-bearing behaviour is STALENESS. A staleness check that cannot fail is worse than none,
because it reports every row as current — so most of what follows is about making it fail: changed
content, moved path, deleted path. The `unattributed` state gets its own tests because collapsing
it into `stale` would let a genuinely stale row hide among rows that were merely never
instrumented.
"""

import json
import os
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

    def test_a_hard_link_to_the_ledger_is_still_the_ledger(self, tmp_path):
        """The case `resolve()` could not see: one inode, two names, two resolved strings.

        `Path.resolve()` collapses symlinks but not hard links, so the path comparison this
        guard used to do let a hard-linked `--out` through and the artifact write truncated the
        append-only ledger. Asserted on identity — `(st_dev, st_ino)` — the alias is caught.
        """
        real = tmp_path / "RESULTS.jsonl"
        real.write_text('{"ok": 1}\n')
        link = tmp_path / "alias.jsonl"
        os.link(real, link)
        # The precondition that makes this test non-trivial: the old check would have passed.
        assert link.resolve() != real.resolve()
        assert link.stat().st_ino == real.stat().st_ino
        with pytest.raises(ValueError, match="same file"):
            R.assert_distinct_artifact(link, real)

    def test_an_artifact_that_does_not_exist_yet_is_allowed(self, tmp_path):
        """The ordinary pre-write case: a path with no inode cannot alias the ledger."""
        real = tmp_path / "RESULTS.jsonl"
        real.write_text("")
        R.assert_distinct_artifact(tmp_path / "not-written-yet.json", real)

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


class TestArchiveArtifact:
    """`archive_artifact` is what keeps a rerun from erasing the previous run's numbers."""

    def test_the_copy_is_independent_of_the_original(self, tmp_path):
        """A copy that tracked `--out` would preserve nothing -- that is the whole defect.

        Overwriting `--out` is the normal case, not an edge case: it is what the default path
        guarantees on the second run. So the archive is only worth anything if it holds its own
        bytes afterwards.
        """
        art = tmp_path / "bench.json"
        art.write_text(json.dumps({"repeat": 2}))
        archive = R.archive_artifact(art, "recipe-task-20261206T000000Z-abcd1234")

        art.write_text(json.dumps({"repeat": 3}))

        assert json.loads(archive.read_text())["repeat"] == 2
        assert json.loads(art.read_text())["repeat"] == 3

    def test_the_archive_name_contains_the_run_id_and_keeps_the_suffix(self, tmp_path):
        """Named for the run, next to the original, still a `.json` file to anything reading it."""
        art = tmp_path / "bench.json"
        art.write_text("{}")
        run = "recipe-task-20261206T000000Z-abcd1234"
        archive = R.archive_artifact(art, run)

        assert archive.parent == art.parent
        assert run in archive.name
        assert archive.suffix == ".json"

    def test_reusing_a_run_id_is_refused_rather_than_clobbered(self, tmp_path):
        """Silently overwriting an archive would recreate the defect inside the fix.

        A `run_id` carries a UUID suffix, so a collision means the caller invented one instead of
        taking it from `build_row`. Failing loudly is the only outcome that cannot lose a run.
        """
        art = tmp_path / "bench.json"
        art.write_text(json.dumps({"repeat": 2}))
        run = "recipe-task-20261206T000000Z-abcd1234"
        R.archive_artifact(art, run)

        art.write_text(json.dumps({"repeat": 3}))
        with pytest.raises(ValueError, match="not unique"):
            R.archive_artifact(art, run)

        archive = art.with_name(f"bench.{run}.json")
        assert json.loads(archive.read_text())["repeat"] == 2, "the first run's copy was clobbered"


class TestPublishedArtifactWarning:
    """A run that invalidates a published figure must say so.

    THE DEFECT THIS CLOSES. `cbbaf7b` re-ran the sink-overhead benchmark, rewrote
    `benchmarks/results/sink_overhead.json` with slower numbers, and exited 0. The README kept
    publishing the previous run's figures — every cell understated, p99 by up to 3.1x — and the
    drift survived 140 days until an audit read the two side by side. The same failure mode had
    already forced a second table to be withdrawn entirely.

    The run is the only moment anyone is looking at both the artifact and the README, and it was
    silent. These tests are about making it speak — and, just as load-bearing, about staying quiet
    on the three shapes that are not the defect, since a warning that fires on every run is a
    warning nobody reads.
    """

    @pytest.fixture
    def published(self, tmp_path):
        """A fake repo whose README cites one artifact and ignores another."""
        (tmp_path / "benchmarks" / "results").mkdir(parents=True)
        cited = tmp_path / "benchmarks" / "results" / "cited.json"
        cited.write_text(json.dumps({"mean": 0.0104}))
        uncited = tmp_path / "benchmarks" / "results" / "uncited.json"
        uncited.write_text(json.dumps({"mean": 0.5}))
        (tmp_path / "README.md").write_text(
            "mean is **0.0104 ms** ([saved result](benchmarks/results/cited.json))\n"
        )
        return tmp_path, cited, uncited

    def _warn(self, repo_root, artifact, content):
        return R.warn_if_published_artifact_changed(
            artifact, content, readme=repo_root / "README.md", root=repo_root
        )

    def test_changing_a_cited_artifact_warns(self, published):
        """The historical defect, reproduced: new numbers under an unchanged README."""
        root, cited, _ = published
        warning = self._warn(root, cited, json.dumps({"mean": 0.0145}))
        assert warning is not None, "a re-run that moved a published number said nothing"
        assert "benchmarks/results/cited.json" in warning
        assert "README" in warning

    def test_identical_content_is_silent(self, published):
        """A confirming re-run publishes nothing new, so it must not cry wolf."""
        root, cited, _ = published
        assert self._warn(root, cited, json.dumps({"mean": 0.0104})) is None

    def test_uncited_artifact_is_silent(self, published):
        """Most artifacts are not published. Warning on those trains the reader to ignore it."""
        root, _, uncited = published
        assert self._warn(root, uncited, json.dumps({"mean": 9.9})) is None

    def test_first_run_is_silent(self, published):
        """Nothing is invalidated by creating a file the README cannot yet be quoting."""
        root, cited, _ = published
        assert self._warn(root, cited.with_name("brand_new.json"), "{}") is None

    def test_artifact_outside_the_repo_is_silent(self, published, tmp_path):
        """`--out /tmp/x.json` cannot be what the README cites, and must not be guessed at."""
        root, _, _ = published
        outside = tmp_path / "elsewhere.json"
        outside.write_text("{}")
        assert self._warn(root, outside, '{"a": 1}') is None

    def test_both_citation_forms_are_recognized(self, tmp_path):
        """Neither form subsumes the other, and knowing only one is how the drift survived.

        The latency table carries its producing command inline with `--out`; the sink-overhead
        section links the saved file as prose and gives a command with no `--out` at all. The
        existing README gate matched only the command form, which is precisely why the sink table
        was structurally invisible to it.
        """
        (tmp_path / "README.md").write_text(
            "run `python b.py --out benchmarks/results/from_cmd.json`\n"
            "and see ([saved result](benchmarks/results/from_link.json))\n"
        )
        cited = R.readme_cited_artifacts(tmp_path / "README.md")
        assert cited == {
            "benchmarks/results/from_cmd.json",
            "benchmarks/results/from_link.json",
        }

    def test_write_artifact_writes_even_when_it_warns(self, published, capsys):
        """The measurement is the deliverable; the warning must not cost it.

        A runner that failed here would punish the correct act of re-running a benchmark. The
        bytes land, the warning goes to stderr, and the human decides.
        """
        root, cited, _ = published
        new = json.dumps({"mean": 0.0145})
        warning = R.write_artifact(
            cited, new, readme=root / "README.md", root=root, stream=sys.stderr
        )
        assert warning is not None
        assert json.loads(cited.read_text())["mean"] == 0.0145, "the measurement was lost"
        assert "WARNING" in capsys.readouterr().err

    def test_the_real_readme_cites_artifacts_that_exist(self):
        """Against the REAL repo, not a fixture.

        Every test above runs on a synthetic tree, so the extractor's logic could be flawless
        while matching nothing in the actual README — a gate well covered and never fired. This
        asserts the extraction works on the file it ships against, and that each path it claims
        the README publishes is a real file. A citation pointing at nothing means either the
        pattern drifted or the artifact was deleted out from under a published number.
        """
        cited = R.readme_cited_artifacts()
        assert cited, "extracted no citations from the real README; the patterns match nothing"
        missing = sorted(c for c in cited if not (R.REPO_ROOT / c).exists())
        assert not missing, f"README cites artifact(s) that do not exist: {missing}"


class TestRunnersAreWired:
    """The gate's logic being correct is not evidence any runner calls it.

    `write_artifact` shipped fully unit-tested while every runner but two still wrote its
    artifact with a bare `Path(args.out).write_text(...)` — so re-running those runners moved a
    published figure in silence, which is the entire defect the gate exists to catch. These tests
    assert the wiring itself: a runner that produces a README-cited artifact must route its write
    through the spine. They read source rather than execute, because several runners need a GPU,
    a dataset download, or minutes of compute that do not belong in the unit suite.
    """

    #: Runner -> the README-cited artifact it produces, by `--out` default.
    WIRED = {
        "run_sink_overhead_bench.py": "sink_overhead.json",
        "run_egress_bench.py": "egress_v1.json",
        "run_effect_boundary_bench.py": "effect_boundary_v1.json",
        "run_normalization_ablation.py": "normalization_ablation.json",
        "run_outbound_privacy_bench.py": "outbound_privacy_v1.json",
    }

    def _source(self, runner: str) -> str:
        path = R.REPO_ROOT / "benchmarks" / runner
        assert path.exists(), f"{runner} has moved or been renamed; update this test"
        return path.read_text(encoding="utf-8")

    @pytest.mark.parametrize("runner", sorted(WIRED))
    def test_runner_writes_through_the_spine(self, runner):
        """The write goes through `write_artifact`, not a bare `write_text`."""
        src = self._source(runner)
        assert "write_artifact(" in src, (
            f"{runner} produces a README-cited artifact but does not call write_artifact; "
            "a re-run moves a published figure silently"
        )
        assert "Path(args.out).write_text" not in src, (
            f"{runner} still writes its artifact directly, bypassing the published-figure check"
        )

    @pytest.mark.parametrize("runner,artifact", sorted(WIRED.items()))
    def test_each_wired_runner_targets_a_cited_artifact(self, runner, artifact):
        """Wiring an uncited runner adds noise, not coverage — so assert the citation is real.

        This is the check the handoff called for before wiring any further runner: the warning is
        only meaningful if the README actually publishes from the file being replaced.
        """
        src = self._source(runner)
        assert artifact in src, f"{runner} no longer defaults --out to {artifact}"
        cited = R.readme_cited_artifacts()
        assert any(c.endswith(artifact) for c in cited), (
            f"{artifact} is not cited by the real README, so wiring {runner} guards nothing"
        )

    def test_every_cited_benchmark_artifact_has_a_wired_producer(self):
        """The set of guarded runners keeps pace with what the README publishes.

        Without this, adding a new measured table to the README silently reopens the gap: the new
        artifact is published, its runner writes directly, and nothing warns. Scoped to
        `benchmarks/` because training-checkpoint artifacts are produced by a separate pipeline.
        """
        cited = {
            Path(c).name for c in R.readme_cited_artifacts() if c.startswith("benchmarks/results/")
        }
        unguarded = sorted(cited - set(self.WIRED.values()))
        assert not unguarded, (
            "README publishes figures from benchmark artifact(s) whose runner is not wired to "
            f"write_artifact: {unguarded}. Wire the producing runner, then add it to WIRED."
        )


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

    def test_an_in_repo_symlink_across_directories_is_content_not_an_escape(self, repo):
        """The trust boundary is the REPO, not the step directory the walk happened to start in."""
        (repo / "shared").mkdir()
        (repo / "shared" / "lib.py").write_text("LIB-v1\n")
        (repo / "steps" / "lib.py").symlink_to(repo / "shared" / "lib.py")

        before = R.steps_hash(["steps"], repo)
        (repo / "shared" / "lib.py").write_text("LIB-v2-entirely-different\n")
        assert R.steps_hash(["steps"], repo) != before, (
            "in-repo content reached through a cross-directory symlink must still be hashed"
        )

        row = R.build_row(topic="t", recipe="r", task="k", metrics={"x": 1}, steps=["steps"])
        row["steps_hash"] = R.steps_hash(row["steps"], repo)
        assert R.status(row, repo) == ("ok", "")


class TestEveryCitedArtifactIsWrittenThroughTheGuard:
    """`write_artifact` only protects a runner that calls it, and nothing checked that they do.

    WHY THIS EXISTS. `warn_if_published_artifact_changed` was added because `cbbaf7b` re-ran the
    sink-overhead benchmark, rewrote a README-cited artifact with slower numbers, and exited 0 --
    the drift survived until a later audit read artifact and prose side by side. `write_artifact`
    wraps that check so "every runner gets the check by construction instead of by remembering to
    ask" (its own docstring).

    By construction is the claim, and it was untested. The check is per-call, so a runner that
    writes its artifact with a bare `Path(...).write_text(...)` silently has no guard at all --
    the exact pre-`cbbaf7b` behaviour the wrapper exists to retire. Of the 20 files this class
    globs (`benchmarks/*.py`, of which 19 are `run_*`), 5 route through the guard and 13 write
    bare; the remaining 2 publish no artifact. That is currently harmless ONLY because none of
    the bare writers' default artifacts is one the README cites; the protection rests on a
    coincidence nobody is watching, and the moment a README gains a figure from one of those
    files the regression is silent and total.

    So this pins the property that actually matters -- a cited artifact is written through the
    guard -- rather than the incidental one (how many runners use it). It fails when a README
    starts citing an artifact written by a bare writer, which is the only moment the omission
    becomes real and the only moment anyone can still act on it cheaply.
    """

    # Resolved through the module under test so the test tracks the real repo, not a copy of its
    # layout: a guard asserted against a fixture would pass while the repo it describes regressed.
    BENCH = Path(R.__file__).resolve().parent.parent / "benchmarks"

    def _writers_of(self, artifact_name):
        """Runner files that mention `artifact_name`, i.e. plausibly write it."""
        return [
            p
            for p in sorted(self.BENCH.glob("*.py"))
            if artifact_name in p.read_text(encoding="utf-8")
        ]

    @staticmethod
    def _guarded(source):
        """True when the file routes a write through the spine's guard.

        Matched on the ATTRIBUTE, not on a `results.` prefix: runners import the spine under
        several names (`from utils import results`, `results as results_spine`), and keying on one
        spelling silently scores an aliased caller as unguarded -- a false finding that wastes the
        reader's trust before it wastes their time.
        """
        return ".write_artifact(" in source

    def test_the_readme_cites_at_least_one_artifact(self):
        """Guard the guard: an empty cited set would make every assertion below vacuous."""
        assert R.readme_cited_artifacts(), (
            "no cited artifacts resolved -- the citation patterns or the README moved, and this "
            "whole class is now passing without checking anything"
        )

    def test_every_readme_cited_benchmark_artifact_is_written_through_write_artifact(self):
        """A file the README publishes figures from must not be written by a bare `write_text`."""
        unguarded = {}
        for rel in sorted(R.readme_cited_artifacts()):
            if not rel.startswith("benchmarks/"):
                continue  # trained/eval artifacts are not produced by a benchmark runner
            name = rel.rsplit("/", 1)[-1]
            writers = self._writers_of(name)
            bare = [p.name for p in writers if not self._guarded(p.read_text(encoding="utf-8"))]
            if writers and bare:
                unguarded[rel] = bare
        assert not unguarded, (
            "README-cited artifacts written without the published-artifact guard: "
            f"{unguarded}. Re-running one of these replaces a number the README quotes and says "
            "nothing -- route the write through `results.write_artifact`."
        )
