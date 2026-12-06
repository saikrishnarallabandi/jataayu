"""The staleness gate: what fails the build, what does not, and what may be acknowledged."""

from __future__ import annotations

import json

import pytest

from utils.results import build_row, steps_hash, unattributed_row
from utils.staleness import ACK_FIELD, ack_of, classify, main, report


@pytest.fixture
def repo(tmp_path):
    """A throwaway repo root with one runner file the rows can point at."""
    (tmp_path / "code").mkdir()
    (tmp_path / "code" / "runner.py").write_text("v1\n")
    return tmp_path


def recorded(repo, **kw):
    """A `recorded` row whose hash is taken over `repo`, not over the real repository."""
    steps = kw.pop("steps", ["code/runner.py"])
    row = build_row(
        topic=kw.pop("topic", "injection"),
        recipe=kw.pop("recipe", "effect-boundary"),
        task=kw.pop("task", "v2"),
        metrics=kw.pop("metrics", {"auc": 0.9}),
        steps=steps,
    )
    row["steps_hash"] = steps_hash(steps, repo)
    row.update(kw)
    return row


def write(repo, rows):
    p = repo / "R.jsonl"
    p.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    return p


def run(repo, rows, *argv):
    """`main()` over `rows`, returning its exit code."""
    return main([*argv, "--results", str(write(repo, rows)), "--root", str(repo)])


# --- what the gate must NOT fail on -------------------------------------------------------------


def test_current_row_passes(repo):
    assert run(repo, [recorded(repo)], "--check") == 0


def test_unattributed_rows_never_fail(repo):
    """The 45 backfilled rows must not fail CI. Their code is unknown, not known-changed, so
    there is nothing to re-run — a gate that fires on them is one that gets switched off."""
    rows = [
        unattributed_row(topic="t", recipe="r", task=f"k{i}", artifact=f"a{i}.json")
        for i in range(45)
    ]
    assert run(repo, rows, "--check") == 0
    assert len(classify(rows, repo)["unattributed"]) == 45


def test_empty_results_passes(repo):
    assert run(repo, [], "--check") == 0
    assert "no rows" in report(classify([], repo))


# --- what the gate MUST fail on -----------------------------------------------------------------


def test_changed_step_content_fails(repo):
    row = recorded(repo)
    (repo / "code" / "runner.py").write_text("v2 — changed\n")
    assert run(repo, [row], "--check") == 1


def test_deleted_step_fails(repo):
    row = recorded(repo)
    (repo / "code" / "runner.py").unlink()
    assert run(repo, [row], "--check") == 1


def test_recorded_row_without_steps_fails(repo):
    """An instrumentation bug, not a legacy gap: it claims `recorded` and recorded nothing."""
    row = recorded(repo)
    row["steps"], row["steps_hash"] = [], None
    assert run(repo, [row], "--check") == 1


def test_out_of_root_step_fails_and_does_not_read_the_file(repo, tmp_path):
    """A crafted row must not be able to make CI hash a file outside the repo."""
    secret = tmp_path.parent / "outside-the-repo.txt"
    secret.write_text("private\n")
    row = recorded(repo, steps=["../outside-the-repo.txt"])
    assert run(repo, [row], "--check") == 1
    assert secret.read_text() == "private\n"


def test_one_stale_row_among_current_ones_still_fails(repo):
    """The gate reports on the table, but fails on the row. A single stale row is enough."""
    (repo / "code" / "other.py").write_text("x\n")
    fresh = recorded(repo, steps=["code/other.py"], task="fresh")
    stale = recorded(repo, task="stale")
    (repo / "code" / "runner.py").write_text("moved on\n")
    assert run(repo, [fresh, stale], "--check", "--allow-acked") == 1
    buckets = classify([fresh, stale], repo)
    assert len(buckets["ok"]) == 1 and len(buckets["stale"]) == 1


# --- the acknowledgement ------------------------------------------------------------------------


def test_acked_row_passes_only_with_allow_acked(repo):
    """`--allow-acked` is what CI runs; a bare `--check` stays strict for anyone who wants it."""
    row = recorded(
        repo, **{ACK_FIELD: {"reason": "moved to recipes/", "since": "2026-12-06T00:00:00Z"}}
    )
    (repo / "code" / "runner.py").write_text("moved\n")
    assert run(repo, [row], "--check", "--allow-acked") == 0
    assert run(repo, [row], "--check") == 1


def test_ack_reason_appears_in_the_report(repo):
    """The reason is the entire value of the field — it has to be visible where CI prints."""
    row = recorded(repo, **{ACK_FIELD: {"reason": "paths moved, computation identical"}})
    (repo / "code" / "runner.py").write_text("moved\n")
    assert "paths moved, computation identical" in report(classify([row], repo))


@pytest.mark.parametrize(
    "ack",
    [
        True,  # a bare boolean must not suppress the gate
        {},  # nor an empty object
        {"since": "2026-12-06T00:00:00Z"},  # nor one with everything except a reason
        {"reason": ""},  # nor an empty reason
        {"reason": "   "},  # nor a whitespace one
        {"reason": 42},  # nor a non-string
        "moved to recipes/",  # nor a bare string where an object belongs
    ],
    ids=["bool", "empty", "no-reason", "empty-reason", "blank-reason", "non-string", "bare-string"],
)
def test_ack_without_a_real_reason_is_not_an_ack(repo, ack):
    """Being strict is what stops the field degrading into a boolean that turns CI off."""
    row = recorded(repo, **{ACK_FIELD: ack})
    (repo / "code" / "runner.py").write_text("moved\n")
    assert ack_of(row) is None
    assert run(repo, [row], "--check", "--allow-acked") == 1


def test_ack_on_a_current_row_changes_nothing(repo):
    """An ack is not a claim about the row's numbers; a current row stays current."""
    row = recorded(repo, **{ACK_FIELD: {"reason": "left over from an earlier move"}})
    assert run(repo, [row], "--check") == 0
    assert len(classify([row], repo)["ok"]) == 1


def test_ack_does_not_make_the_row_look_current(repo):
    """An acknowledged row is still STALE: the README must keep withholding its numbers, or the
    ack becomes a way to publish a number whose code has moved on."""
    from utils.leaderboard import STALE_CELL, render

    row = recorded(repo, **{ACK_FIELD: {"reason": "moved to recipes/"}})
    (repo / "code" / "runner.py").write_text("moved\n")
    table = render([row], repo)
    assert STALE_CELL in table
    assert "0.9" not in table


# --- the report ---------------------------------------------------------------------------------


def test_report_counts_every_bucket(repo):
    (repo / "code" / "other.py").write_text("x\n")
    rows = [
        recorded(repo, steps=["code/other.py"], task="fresh"),
        recorded(repo, task="stale"),
        recorded(repo, task="acked", **{ACK_FIELD: {"reason": "moved"}}),
        unattributed_row(topic="t", recipe="r", task="legacy", artifact="a.json"),
    ]
    (repo / "code" / "runner.py").write_text("moved on\n")
    text = report(classify(rows, repo))
    assert "1 current" in text
    assert "1 stale ·" in text
    assert "1 stale (acknowledged)" in text
    assert "1 unattributed, of 4 rows" in text


def test_no_check_flag_reports_without_failing(repo):
    """The no-argument form is a report, so it stays usable on a tree that has stale rows."""
    row = recorded(repo)
    (repo / "code" / "runner.py").write_text("moved\n")
    assert run(repo, [row]) == 0
