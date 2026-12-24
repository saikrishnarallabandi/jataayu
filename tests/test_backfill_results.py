"""Tests for the legacy-result backfill.

The property under test throughout is that a backfilled row ADMITS what it does not know. Every
assertion about `provenance`, `steps`, `steps_hash` and `created_utc_basis` is guarding against the
same failure: a row that looks attributed because the backfill filled a field in with a guess.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from utils import backfill_results as B
from utils import leaderboard as L
from utils import results as R


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A throwaway git repo with two result files committed, mirroring the real layout."""
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=tmp_path, check=True)
    d = tmp_path / "benchmarks" / "results"
    d.mkdir(parents=True)
    (d / "effect_boundary_v1.json").write_text(json.dumps({"n_total": 10}), encoding="utf-8")
    (d / "injecagent_fastpath.json").write_text(
        json.dumps({"model": "qwen3:14b"}), encoding="utf-8"
    )
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", "results"],
        cwd=tmp_path,
        check=True,
        env={
            "GIT_AUTHOR_DATE": "2026-07-18T18:06:33-05:00",
            "GIT_COMMITTER_DATE": "2026-07-18T18:06:33-05:00",
            "PATH": __import__("os").environ["PATH"],
            "HOME": str(tmp_path),
        },
    )
    return tmp_path


# --- classification: derived from the path, never invented -------------------------------------


@pytest.mark.parametrize(
    "name,topic",
    [
        ("deepset_prompt-injections_unknown_fastpath.json", "prompt-injection"),
        ("deepset_slowpath_qwen3.6_35b-a3b.json", "prompt-injection"),
        ("ckpt-300-leaderboard.json", "prompt-injection"),
        ("cfp_notinject.ckpt300.json", "prompt-injection"),
        ("adversarial_slice.v0.1.json", "prompt-injection"),
        ("effect_boundary_v1.json", "effect-boundary"),
        ("effect_coverage.json", "effect-boundary"),
        ("semantic_vs_effect.json", "effect-boundary"),
        ("agentharm_effect_boundary.json", "effect-boundary"),
        ("agentdojo_workspace_qwen35b_medium_full_20260709T082201Z.json", "agent-benchmark"),
        ("injecagent_fastpath.json", "agent-benchmark"),
        ("lodo_fastpath.json", "generalization"),
        ("egress_v1.json", "egress"),
        ("outbound_privacy_v1.json", "egress"),
        ("memory_poison_v1.json", "memory-poisoning"),
        ("sink_overhead.json", "overhead"),
    ],
)
def test_topic_comes_from_the_filename(name, topic):
    assert B.topic_for(Path("benchmarks/results") / name) == topic


def test_an_unrecognised_name_says_unclassified_rather_than_guessing():
    # The fallback must not land in a real topic. A file nobody classified reading as
    # 'prompt-injection' would put an unknown result under a claim about what it measures.
    assert B.topic_for(Path("benchmarks/results/brand_new_thing.json")) == "unclassified"


@pytest.mark.parametrize(
    "name,topic",
    [
        ("injecagent_fastpath.json", "agent-benchmark"),
        ("injecagent_slowpath.json", "agent-benchmark"),
        ("lodo_fastpath.json", "generalization"),
        ("deepset_slowpath_qwen3.6_35b-a3b.json", "prompt-injection"),
    ],
)
def test_a_suite_pattern_wins_over_the_generic_path_words(name, topic):
    """The ordering contract, which the data violated once already.

    `fastpath`/`slowpath` name the decision path, not the suite, and they occur inside the
    InjecAgent and leave-one-dataset-out filenames too. Listed before the suite patterns they
    captured both and filed them under `prompt-injection`.
    """
    assert B.topic_for(Path("benchmarks/results") / name) == topic


def test_recipe_is_the_suite_not_the_directory_path():
    # Deriving recipe from the path gave every row in a directory the same long string.
    assert B.recipe_for(Path("benchmarks/results/x.json")) == "benchmarks"
    assert (
        B.recipe_for(Path("training/injection_adapter/eval/results/x.json"))
        == "injection-adapter-eval"
    )


def test_an_unregistered_result_directory_falls_back_to_legacy():
    assert B.recipe_for(Path("some/other/dir/x.json")) == B.RECIPE_UNKNOWN


def test_task_is_the_file_stem():
    assert B.task_for(Path("benchmarks/results/effect_boundary_v1.json")) == "effect_boundary_v1"


# --- the model field must not publish a local path ----------------------------------------------


def test_a_huggingface_repo_id_survives_intact():
    # Contains a slash but is not a path. Truncating it would destroy the identifier.
    assert B.model_for({"model": "meta-llama/Llama-Prompt-Guard-2-86M"}) == (
        "meta-llama/Llama-Prompt-Guard-2-86M"
    )
    assert B.model_for({"base": "Qwen/Qwen3.5-0.8B"}) == "Qwen/Qwen3.5-0.8B"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("/workspace/lb/ckpt/checkpoint-300", "checkpoint-300"),
        (
            "/home/user/projects/jataayu/training/release/Jataayu.promptinjection.v0.1",
            "Jataayu.promptinjection.v0.1",
        ),
        ("~/ckpt/checkpoint-400", "checkpoint-400"),
        ("./local/ckpt-50", "ckpt-50"),
    ],
)
def test_an_absolute_or_relative_path_is_reduced_to_its_basename(raw, expected):
    # This is a PUBLIC repo and `model` renders into the README table. Five tracked result files
    # record `adapter` as an absolute training path, one of them under a user home directory.
    assert B.model_for({"adapter": raw}) == expected


def test_no_backfilled_model_from_the_real_repo_is_a_local_path():
    """The end-to-end guard: run the real classification over the real tree."""
    rows = [B.row_for(p) for p in B.result_files()]
    leaked = [r["model"] for r in rows if r["model"] and r["model"].startswith(("/", "~"))]
    assert leaked == [], f"local paths would render into the public README: {leaked}"


def test_model_prefers_an_explicit_model_key_over_an_adapter_path():
    doc = {"adapter": "/workspace/ckpt/checkpoint-300", "model": "qwen3:14b"}
    assert B.model_for(doc) == "qwen3:14b"


def test_model_is_none_when_the_file_names_no_model():
    assert B.model_for({"n_total": 10}) is None
    assert B.model_for(None) is None
    assert B.model_for([1, 2, 3]) is None


def test_a_blank_model_string_is_not_treated_as_a_model():
    assert B.model_for({"model": "   "}) is None


# --- rows admit what they do not know -----------------------------------------------------------


def test_every_backfilled_row_is_unattributed_with_no_steps(repo):
    for p in B.result_files(repo):
        row = B.row_for(p, repo)
        assert row["provenance"] == R.UNATTRIBUTED
        assert row["steps"] == []
        assert row["steps_hash"] is None
        assert row["git_sha"] is None


def test_a_backfilled_row_reads_as_unattributed_through_the_spine(repo):
    row = B.row_for(Path("benchmarks/results/effect_boundary_v1.json"), repo)
    state, reason = R.status(row, repo)
    assert state == R.UNATTRIBUTED
    assert "predates the spine" in reason


def test_a_row_carries_the_required_fields_so_append_accepts_it(repo, tmp_path):
    row = B.row_for(Path("benchmarks/results/effect_boundary_v1.json"), repo)
    out = tmp_path / "RESULTS.jsonl"
    R.append(row, out)  # raises if a REQUIRED field is missing
    assert len(R.load(out)) == 1


def test_metrics_stay_empty_because_the_spine_does_not_normalise_them(repo):
    # The artifact carries the numbers; the spine carries identity and provenance.
    row = B.row_for(Path("benchmarks/results/effect_boundary_v1.json"), repo)
    assert row["metrics"] == {}
    assert row["artifact"] == "benchmarks/results/effect_boundary_v1.json"


def test_metrics_are_empty_for_a_file_that_parsed_and_carries_numbers(repo):
    """Emptiness is the spine's split of concerns, NOT a read failure.

    `row_for`'s except-branch used to say `metrics` stayed empty "because nothing could be read",
    which reads as a consequence of the parse failing. It is not: `row_for` never passes `metrics`
    at all, so the field is `{}` on every row whether the file parsed or not — true for all 52
    unattributed rows in the committed ledger, every one of which has `parse_ok: true`. A comment
    naming the wrong cause invites the "fix" of lifting numbers out of each artifact, which is the
    per-file guess about which number is THE number that the spine exists to refuse.
    """
    d = repo / "benchmarks" / "results"
    (d / "composition_v1.json").write_text(
        json.dumps({"headline": {"overall_pass_rate": 1.0, "total_sets": 57}}), encoding="utf-8"
    )
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)

    row = B.row_for(Path("benchmarks/results/composition_v1.json"), repo)

    assert row["parse_ok"] is True, "the fixture must parse, or this proves nothing"
    assert row["metrics"] == {}

    # Same field, same value, on a row where reading DID fail — so readability is not the cause.
    (d / "truncated.json").write_text('{"overall_pass_rate": 1.0', encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    unreadable = B.row_for(Path("benchmarks/results/truncated.json"), repo)

    assert unreadable["parse_ok"] is False
    assert unreadable["metrics"] == row["metrics"] == {}


# --- the date is a commit date, and says so -----------------------------------------------------


def test_the_row_is_dated_from_the_commit_that_added_the_file(repo):
    when, basis = B.added_utc(Path("benchmarks/results/effect_boundary_v1.json"), repo)
    assert basis == "git-commit-added"
    assert when == "2026-07-18T23:06:33Z"  # the -05:00 commit time, in UTC


def test_the_timestamp_format_matches_the_spine_so_rows_sort_against_each_other(repo):
    when, _ = B.added_utc(Path("benchmarks/results/effect_boundary_v1.json"), repo)
    # `rows_with_status` sorts on the raw string, so an offset-bearing stamp would mis-sort.
    assert when.endswith("Z")
    assert len(when) == len(R.utc_now())


def test_an_uncommitted_file_falls_back_to_now_and_records_that_basis(repo):
    (repo / "benchmarks" / "results" / "brand_new.json").write_text("{}", encoding="utf-8")
    when, basis = B.added_utc(Path("benchmarks/results/brand_new.json"), repo)
    assert when is None
    assert basis == "backfill-run-time"
    row = B.row_for(Path("benchmarks/results/brand_new.json"), repo)
    # The row still gets a date — the spine requires one — but never claims it is historical.
    assert row["created_utc_basis"] == "backfill-run-time"
    assert row["created_utc"]


def test_the_basis_field_is_present_on_every_row_so_a_date_is_never_bare(repo):
    for p in B.result_files(repo):
        assert B.row_for(p, repo)["created_utc_basis"] in {
            "git-commit-added",
            "backfill-run-time",
        }


# --- a malformed result file gets a row rather than being skipped --------------------------------


def test_an_unparseable_result_file_still_gets_a_row_flagged_parse_ok_false(repo):
    bad = repo / "benchmarks" / "results" / "truncated.json"
    bad.write_text('{"n_total": 10', encoding="utf-8")  # no closing brace
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    row = B.row_for(Path("benchmarks/results/truncated.json"), repo)
    assert row["parse_ok"] is False
    assert row["model"] is None
    assert row["metrics"] == {}
    # Skipping it would make the file most in need of a flag the one the leaderboard cannot see.
    assert row["artifact"] == "benchmarks/results/truncated.json"


# --- discovery is tracked-files-only ------------------------------------------------------------


def test_discovery_finds_the_committed_result_files(repo):
    found = {str(p) for p in B.result_files(repo)}
    assert found == {
        "benchmarks/results/effect_boundary_v1.json",
        "benchmarks/results/injecagent_fastpath.json",
    }


def test_an_untracked_result_file_is_not_discovered(repo):
    (repo / "benchmarks" / "results" / "untracked.json").write_text("{}", encoding="utf-8")
    # An untracked file is not in the repo's record, so a row for it would publish a number no
    # commit contains.
    assert "benchmarks/results/untracked.json" not in {str(p) for p in B.result_files(repo)}


def test_non_json_files_are_not_discovered(repo):
    (repo / "benchmarks" / "results" / "notes.md").write_text("# notes", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", "notes"],
        cwd=repo,
        check=True,
        env={"PATH": __import__("os").environ["PATH"], "HOME": str(repo)},
    )
    assert all(p.suffix == ".json" for p in B.result_files(repo))


def test_a_missing_result_directory_is_not_an_error(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    assert B.result_files(tmp_path) == []


# --- discovery parses every name `git ls-files` can emit ----------------------------------------
# Every fixture above is space-free and ASCII, so none of them exercises the parser itself. These
# cover what the PRODUCER can emit: `git ls-files` is NUL- or newline-delimited, never
# whitespace-delimited, and by default (`core.quotePath`) it backslash-quotes unusual bytes.


def _commit_named(repo: Path, name: str) -> None:
    """Commit one result file called `name` into the repo's results directory."""
    (repo / "benchmarks" / "results" / name).write_text(json.dumps({"n": 1}), encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", "add"],
        cwd=repo,
        check=True,
        env={"PATH": __import__("os").environ["PATH"], "HOME": str(repo)},
    )


def test_a_result_filename_containing_a_space_is_discovered_whole(repo):
    # Whitespace-splitting `ls-files` shreds this name into "benchmarks/results/a" + "b.json".
    # The fragment ending in .json survives the suffix filter, so the real file silently loses
    # its row and a phantom row is written for a path that does not exist.
    _commit_named(repo, "a b.json")
    assert "benchmarks/results/a b.json" in {str(p) for p in B.result_files(repo)}


def test_discovery_never_reports_a_path_that_is_not_on_disk(repo):
    # The property that matters: a row is only honest if its artifact exists. Any parse that can
    # invent a path can publish a row about a file no commit contains.
    _commit_named(repo, "a b.json")
    assert [p for p in B.result_files(repo) if not (repo / p).exists()] == []


def test_a_non_ascii_result_filename_is_discovered(repo):
    # `ls-files` returns this as the quoted literal "benchmarks/results/caf\303\251.json" —
    # a string that is not a path on disk and does not even end in `.json`, so splitting on
    # newlines (the plausible fix) still drops the file entirely. Only `-z` is correct.
    _commit_named(repo, "café.json")
    found = {str(p) for p in B.result_files(repo)}
    assert "benchmarks/results/café.json" in found


def test_a_spacey_result_file_is_reported_missing_rather_than_silently_skipped(repo):
    # End-to-end through the gate: if discovery drops the file, `--check` has nothing to report
    # and passes, so CI confirms the gap instead of catching it.
    _commit_named(repo, "a b.json")
    files = B.result_files(repo)
    gaps = {str(p) for p in B.missing(rows=[], files=files, root=repo)}
    assert "benchmarks/results/a b.json" in gaps


# --- idempotence ---------------------------------------------------------------------------------


def test_missing_reports_files_with_no_row(repo):
    files = B.result_files(repo)
    assert len(B.missing(rows=[], files=files, root=repo)) == 2


def test_a_file_already_in_the_spine_is_not_reported_again(repo):
    files = B.result_files(repo)
    rows = [B.row_for(files[0], repo)]
    gaps = B.missing(rows=rows, files=files, root=repo)
    assert [str(p) for p in gaps] == [str(files[1])]


def test_nothing_is_missing_once_every_file_has_a_row(repo):
    files = B.result_files(repo)
    rows = [B.row_for(p, repo) for p in files]
    assert B.missing(rows=rows, files=files, root=repo) == []


def test_a_row_whose_artifact_is_absent_does_not_mask_a_gap(repo):
    files = B.result_files(repo)
    rows = [{"artifact": None}, {"topic": "x"}]
    assert len(B.missing(rows=rows, files=files, root=repo)) == 2


# --- CLI ------------------------------------------------------------------------------------------


def test_check_exits_1_and_names_the_missing_files(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(B, "result_files", lambda root=None: [Path("benchmarks/results/a.json")])
    empty = tmp_path / "RESULTS.jsonl"
    assert B.main(["--check", "--results", str(empty)]) == 1
    assert "benchmarks/results/a.json" in capsys.readouterr().err


def test_check_exits_0_when_the_spine_is_complete(tmp_path, capsys, monkeypatch):
    art = "benchmarks/results/a.json"
    monkeypatch.setattr(B, "result_files", lambda root=None: [Path(art)])
    out = tmp_path / "RESULTS.jsonl"
    R.append(R.unattributed_row(topic="t", recipe="r", task="a", artifact=art), out)
    assert B.main(["--check", "--results", str(out)]) == 0
    assert "already has a row" in capsys.readouterr().out


def test_dry_run_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(B, "result_files", lambda root=None: [Path("benchmarks/results/a.json")])
    monkeypatch.setattr(
        B,
        "row_for",
        lambda p, root=None: R.unattributed_row(topic="t", recipe="r", task="a", artifact=str(p)),
    )
    out = tmp_path / "RESULTS.jsonl"
    assert B.main(["--dry-run", "--results", str(out)]) == 0
    assert not out.exists()


def test_write_appends_and_a_second_write_is_a_no_op(tmp_path, monkeypatch):
    monkeypatch.setattr(B, "result_files", lambda root=None: [Path("benchmarks/results/a.json")])
    monkeypatch.setattr(
        B,
        "row_for",
        lambda p, root=None: R.unattributed_row(topic="t", recipe="r", task="a", artifact=str(p)),
    )
    out = tmp_path / "RESULTS.jsonl"
    assert B.main(["--write", "--results", str(out)]) == 0
    assert len(R.load(out)) == 1
    assert B.main(["--write", "--results", str(out)]) == 0
    assert len(R.load(out)) == 1, "a re-run must not duplicate a row"


# --- the rows render ------------------------------------------------------------------------------


def test_the_backfilled_rows_render_as_unattributed_and_show_no_numbers(repo):
    rows = [B.row_for(p, repo) for p in B.result_files(repo)]
    table = L.render(rows, repo)
    assert "_unattributed_" in table
    assert "2 unattributed, of 2 rows" in table
    assert "0 current" in table


def test_the_real_tree_backfills_into_a_table_that_renders(repo):
    """End-to-end over the actual 45 files: classification, dating and rendering all hold."""
    rows = [B.row_for(p) for p in B.result_files()]
    assert len(rows) >= 45
    table = L.render(rows)
    assert table.count("\n") >= len(rows)
    assert f"{len(rows)} unattributed, of {len(rows)} rows" in table
    # No row may claim to be current or stale. Asserted per CELL, not over the whole table: the
    # render summary explains what STALE means in prose, so a substring check over the table
    # matches that explanation and passes vacuously.
    body = [ln for ln in table.splitlines() if ln.startswith("| ")][2:]
    assert body, "expected rendered rows"
    assert all(L.UNATTRIBUTED_CELL in ln for ln in body)
    assert not any(L.STALE_CELL in ln for ln in body)
