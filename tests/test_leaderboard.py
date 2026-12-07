"""Tests for the leaderboard renderer (`utils/leaderboard.py`).

The load-bearing behaviour is WITHHOLDING. The spine can tell that a row is stale; this module is
only worth having if that verdict reaches the reader, and the way it reaches the reader is by the
number not being there. So most of what follows asserts an absence: that a stale row's metrics do
not appear in the rendered table. A renderer that prints the figure with a warning beside it would
pass a weaker test and still let a stale number get quoted.

The rest covers the two ways this can silently stop working: `--check` passing when the README has
drifted, and a crafted row raising instead of rendering.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from utils import leaderboard as L  # noqa: E402
from utils import results as R  # noqa: E402


@pytest.fixture
def repo(tmp_path):
    """A fake tree with one 'step' file, so hashes are computed over content we control."""
    (tmp_path / "steps").mkdir()
    (tmp_path / "steps" / "run.py").write_text("print('v1')\n")
    return tmp_path


def _unescaped_pipes(line: str) -> int:
    """Count the pipes that Markdown will read as cell separators.

    A `\\|` is a literal pipe inside a cell, not a separator, so it must not be counted — which is
    the whole distinction these tests are checking.
    """
    return sum(1 for i, ch in enumerate(line) if ch == "|" and (i == 0 or line[i - 1] != "\\"))


def _cells(line: str) -> list[str]:
    """The line's cells, splitting on separators only — a `\\|` stays inside its cell.

    This is what Markdown does, and it is the difference between seeing an extra column and
    seeing a literal pipe in the text.
    """
    out, cur = [], ""
    for i, ch in enumerate(line):
        if ch == "|" and (i == 0 or line[i - 1] != "\\"):
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [c.strip() for c in out[1:-1]]


def _body_row(table: str) -> str:
    """The single data row of a one-row table: past the header and the `|---|` divider."""
    rows = [ln for ln in table.splitlines() if ln.startswith("| ") and "---" not in ln]
    assert len(rows) == 2, f"expected a header and one body row, got {len(rows)}"
    return rows[1]


def _row(repo, **kw):
    """A `recorded` row whose steps_hash matches the fake tree, i.e. a CURRENT row."""
    metrics = kw.pop("metrics", {"recall": 0.828})
    row = R.build_row(
        topic=kw.pop("topic", "prompt-injection"),
        recipe=kw.pop("recipe", "qwen_injection"),
        task=kw.pop("task", "held-out"),
        metrics=metrics,
        steps=kw.pop("steps", ["steps/run.py"]),
        **kw,
    )
    row["steps_hash"] = R.steps_hash(row["steps"], repo)
    return row


class TestStaleRowsWithholdTheirNumbers:
    """The whole point. A row whose code changed must not present a number as current."""

    def test_a_current_row_shows_its_metric(self, repo):
        table = L.render([_row(repo)], repo)
        assert "recall=0.828" in table
        assert L.STALE_CELL not in table

    def test_changed_step_content_withholds_the_metric(self, repo):
        row = _row(repo)
        (repo / "steps" / "run.py").write_text("print('v2')  # the code moved on\n")
        table = L.render([row], repo)
        assert L.STALE_CELL in table
        assert "0.828" not in table, "a stale row's number must not be rendered at all"

    def test_deleted_step_withholds_the_metric(self, repo):
        row = _row(repo)
        (repo / "steps" / "run.py").unlink()
        table = L.render([row], repo)
        assert L.STALE_CELL in table
        assert "0.828" not in table

    def test_stale_row_keeps_its_identity(self, repo):
        """Withholding the number must not withhold which run it was — that is the next re-run."""
        row = _row(repo)
        (repo / "steps" / "run.py").write_text("changed\n")
        table = L.render([row], repo)
        assert "prompt-injection" in table
        assert "qwen_injection" in table
        assert "held-out" in table

    def test_stale_row_states_its_reason(self, repo):
        row = _row(repo)
        (repo / "steps" / "run.py").write_text("changed\n")
        assert "producing code changed" in L.render([row], repo)

    def test_stale_row_hides_its_artifact_link(self, repo):
        """A link labelled 'result' next to a withheld number re-offers the stale figure."""
        row = _row(repo, artifact="benchmarks/results/x.json")
        (repo / "steps" / "run.py").write_text("changed\n")
        table = L.render([row], repo)
        assert "benchmarks/results/x.json" not in table

    def test_a_recorded_row_with_no_steps_is_stale_not_unattributed(self, repo):
        """Mirrors the spine: an uninstrumented runner is a bug, not legacy backfill."""
        row = _row(repo, steps=[])
        table = L.render([row], repo)
        assert L.STALE_CELL in table
        assert L.UNATTRIBUTED_CELL not in table
        assert "0.828" not in table


class TestUnattributedRows:
    def test_rendered_as_its_own_state_not_as_stale(self, repo):
        row = R.unattributed_row(
            topic="prompt-injection",
            recipe="legacy",
            task="deepset",
            artifact="benchmarks/results/legacy.json",
            metrics={"roc_auc": 0.596},
        )
        table = L.render([row], repo)
        assert L.UNATTRIBUTED_CELL in table
        assert L.STALE_CELL not in table

    def test_its_metrics_are_also_withheld(self, repo):
        """Its producer is unknown, so its number is not a current claim either."""
        row = R.unattributed_row(
            topic="prompt-injection",
            recipe="legacy",
            task="deepset",
            artifact="benchmarks/results/legacy.json",
            metrics={"roc_auc": 0.596},
        )
        assert "0.596" not in L.render([row], repo)

    def test_it_still_links_its_artifact(self, repo):
        """The file is the only lineage it has; the table must point at it."""
        row = R.unattributed_row(
            topic="t", recipe="legacy", task="x", artifact="benchmarks/results/legacy.json"
        )
        assert "benchmarks/results/legacy.json" in L.render([row], repo)


class TestArtifactPathsAreUntrustedToo:
    """`artifact` comes out of `RESULTS.jsonl` exactly like `steps`, but it was the one
    field turned into a live link for a reader without being checked on either count
    `steps` is checked on.

    The serious case is a row whose `status()` is `ok`: steps verified clean, so the
    metric is published as CURRENT, next to a link that 404s or points outside the repo.
    The module's rule is that untrustworthy backing costs a row its numbers rather than
    showing them with a caveat — and that rule was bypassed via `artifact`.
    """

    ESCAPING = ["../../../etc/passwd", "/etc/passwd", "steps/../../outside.json"]

    @pytest.mark.parametrize("artifact", ESCAPING)
    def test_a_path_escaping_the_repo_is_never_a_link(self, repo, artifact):
        row = _row(repo, artifact=artifact)
        table = L.render([row], repo)
        assert "[result](" not in table
        assert L.ARTIFACT_OUTSIDE_REPO in table

    @pytest.mark.parametrize("artifact", ESCAPING)
    def test_it_agrees_with_step_escapes_root(self, repo, artifact):
        """One decision point: the helper that exists so consumers cannot disagree."""
        assert R.step_escapes_root(artifact, repo) is True

    def test_a_missing_in_repo_path_is_not_a_link(self, repo):
        """The Phase 2 case. Moving training/injection_adapter/ into recipes/ turns 11
        live rows' artifacts into 404s; none of them changes state, so nothing notices."""
        row = _row(repo, artifact="recipes/prompt-injection/ckpt-300-leaderboard.json")
        table = L.render([row], repo)
        assert "[result](" not in table
        assert L.ARTIFACT_MISSING in table

    def test_the_path_is_still_named_so_the_row_stays_diagnosable(self, repo):
        """Dropping the path would make the row un-debuggable — worse than an ugly cell."""
        row = _row(repo, artifact="recipes/prompt-injection/ckpt-300-leaderboard.json")
        assert "recipes/prompt-injection/ckpt-300-leaderboard.json" in L.render([row], repo)

    def test_an_existing_path_still_links(self, repo):
        """The regression guard: the fix must not withhold every artifact."""
        (repo / "out.json").write_text("{}\n")
        row = _row(repo, artifact="out.json")
        assert "[result](out.json)" in L.render([row], repo)

    def test_a_current_rows_metric_is_unaffected(self, repo):
        """Only the link is withheld. The steps are clean, so the number is still current
        — withholding it would be the opposite error."""
        row = _row(repo, artifact="/etc/passwd", metrics={"recall": 0.828})
        assert "0.828" in L.render([row], repo)

    def test_an_unattributed_row_is_checked_too(self, repo):
        """Both branches of the cell went through the same unchecked link."""
        row = R.unattributed_row(topic="t", recipe="legacy", task="x", artifact="/etc/passwd")
        table = L.render([row], repo)
        assert "[result](" not in table
        assert L.ARTIFACT_OUTSIDE_REPO in table

    def test_a_row_with_no_artifact_renders_unchanged(self, repo):
        row = _row(repo, artifact=None)
        table = L.render([row], repo)
        assert "artifact missing" not in table
        assert "0.828" in table

    def test_a_pipe_in_a_rejected_path_cannot_split_the_row(self, repo):
        """The rejected path is now rendered as cell TEXT, so it needs the same escaping
        every other text cell gets."""
        row = _row(repo, artifact="/etc/pa|sswd")
        line = _body_row(L.render([row], repo))
        assert _unescaped_pipes(line) == len(L.COLUMNS) + 1


class TestSummaryLine:
    def test_counts_each_state(self, repo):
        current = _row(repo, task="current")
        stale = _row(repo, task="stale-one")
        stale["steps_hash"] = "sha256:deadbeef"
        legacy = R.unattributed_row(topic="t", recipe="legacy", task="x", artifact="a.json")
        table = L.render([current, stale, legacy], repo)
        assert "1 current · 1 stale · 1 unattributed, of 3 rows" in table

    def test_empty_results_say_so_rather_than_rendering_an_empty_table(self, repo):
        out = L.render([], repo)
        assert "No results recorded yet" in out
        assert "|---" not in out


class TestOrdering:
    def test_newest_run_first(self, repo):
        old = _row(repo, task="older", when="2026-01-01T00:00:00Z")
        new = _row(repo, task="newer", when="2026-12-01T00:00:00Z")
        table = L.render([old, new], repo)
        assert table.index("newer") < table.index("older")


class TestMetricFormatting:
    def test_floats_are_fixed_width_and_ints_are_not_padded(self, repo):
        row = _row(repo, metrics={"acc": 0.9681234, "n": 4101})
        table = L.render([row], repo)
        assert "acc=0.968" in table
        assert "n=4101" in table

    def test_nested_and_list_metrics_do_not_blow_up_the_cell(self, repo):
        row = _row(repo, metrics={"latency_ms": {"p50": 0.03, "p99": 13.05}})
        table = L.render([row], repo)
        assert "p50=0.030" in table and "p99=13.050" in table

    def test_many_metrics_are_truncated_with_a_count(self, repo):
        n = L.METRIC_LIMIT + 3
        row = _row(repo, metrics={f"m{i}": float(i) for i in range(n)})
        table = L.render([row], repo)
        assert "+3 more" in table

    def test_a_realistic_metric_set_is_shown_whole(self, repo):
        """A cap that shows `spaceout_after` and hides `spaceout_before` reads as a flat zero."""
        row = _row(
            repo,
            metrics={
                "roc_auc": 0.596,
                "n": 263,
                "spaceout_before": 0.96,
                "spaceout_after": 0.00,
                "leet_before": 0.88,
                "leet_after": 0.00,
            },
        )
        table = L.render([row], repo)
        assert "spaceout_before=0.960" in table and "spaceout_after=0.000" in table
        assert "leet_before=0.880" in table and "leet_after=0.000" in table
        assert "more" not in table

    def test_key_order_is_stable_so_check_does_not_flap(self, repo):
        a = _row(repo, metrics={"z": 1.0, "a": 2.0, "m": 3.0})
        b = _row(repo, metrics={"a": 2.0, "m": 3.0, "z": 1.0})
        assert L.render([a], repo).splitlines()[2] == L.render([b], repo).splitlines()[2]

    def test_a_pipe_in_a_value_cannot_split_the_row(self, repo):
        row = _row(repo, task="a|b", model="x|y")
        table = L.render([row], repo)
        body = _body_row(table)
        assert "a\\|b" in body and "x\\|y" in body
        assert _unescaped_pipes(body) == len(L.COLUMNS) + 1

    def test_a_pipe_in_a_metric_value_cannot_split_the_row(self, repo):
        """The identity columns were escaped; `metrics` — the one free-form field — was not.

        This is not a hypothetical shape. `benchmarks/results/normalization_ablation.json`, the
        very file `METRIC_LIMIT` was sized from, carries
        `"api": "InboundGuard(normalize=True|False).check (fast path, no LLM)"`, so a row built
        from that artifact's scalar fields renders an extra cell.
        """
        row = _row(repo, metrics={"api": "InboundGuard(normalize=True|False).check"})
        body = _body_row(L.render([row], repo))
        assert _unescaped_pipes(body) == len(L.COLUMNS) + 1

    def test_a_pipe_in_a_metric_KEY_cannot_split_the_row(self, repo):
        """Keys come from a producer's `json.dump` too, and are rendered as `key=value`."""
        row = _row(repo, metrics={"normalize=True|False": 0.5})
        body = _body_row(L.render([row], repo))
        assert _unescaped_pipes(body) == len(L.COLUMNS) + 1

    def test_an_extra_cell_would_shift_every_later_column(self, repo):
        """Why the count above is the assertion to make, and not a cosmetic nicety.

        Markdown reads cells positionally, so one unescaped pipe does not render as a visible
        break — it moves `when` under `provenance` and drops the last column. The reader gets a
        plausible wrong answer, which is the failure mode this module exists to prevent.
        """
        row = _row(repo, metrics={"api": "a|b"})
        cells = _cells(_body_row(L.render([row], repo)))
        assert len(cells) == len(L.COLUMNS)
        assert cells[L.COLUMNS.index("provenance")].startswith("`")


class TestMalformedMetricsRenderInsteadOfRaising:
    """`metrics` is free-form, so the spine never checked that it is a mapping."""

    def test_a_list_valued_metrics_does_not_crash_the_table(self, repo):
        """`benchmarks/results/qwen_injection_leaderboard.json` is a top-level JSON list, so a
        backfill carrying an artifact's content through as `metrics` lands one here."""
        row = _row(repo, metrics=[{"a": 1}, {"b": 2}])
        table = L.render([row], repo)
        assert "malformed metrics" in table
        assert _unescaped_pipes(_body_row(table)) == len(L.COLUMNS) + 1

    def test_a_string_valued_metrics_does_not_crash_the_table(self, repo):
        table = L.render([_row(repo, metrics="0.97")], repo)
        assert "malformed metrics" in table

    def test_a_malformed_metrics_row_publishes_no_number(self, repo):
        """The withholding rule applies here too: an unreadable shape is not a result."""
        table = L.render([_row(repo, metrics=[0.9712345])], repo)
        assert "0.971" not in table

    def test_mixed_type_metric_keys_sort_without_raising(self, repo):
        """`sorted()` on heterogeneous keys raises; the renderer sorts on `str(key)` instead."""
        table = L.render([_row(repo, metrics={"a": 1, 2: 3, None: 4})], repo)
        assert _unescaped_pipes(_body_row(table)) == len(L.COLUMNS) + 1


class TestCraftedRowsRenderInsteadOfRaising:
    """`RESULTS.jsonl` is data a backfill, a contributor or a merge can write."""

    def test_a_step_escaping_the_repo_is_stale_not_an_exception(self, repo):
        row = _row(repo, steps=["../../../etc/passwd"])
        table = L.render([row], repo)
        assert L.STALE_CELL in table
        assert "outside the repo" in table

    def test_a_row_missing_every_optional_field_still_renders(self, repo):
        table = L.render([{"provenance": R.UNATTRIBUTED}], repo)
        assert L.UNATTRIBUTED_CELL in table

    def test_a_reason_containing_a_pipe_cannot_split_the_row(self, repo):
        """The staleness reason quotes the step path, so a crafted path reaches the table."""
        row = _row(repo, steps=["steps/a|b.py"])
        table = L.render([row], repo)
        body = _body_row(table)
        assert "a\\|b.py" in body
        assert _unescaped_pipes(body) == len(L.COLUMNS) + 1


class TestSplice:
    def test_replaces_only_what_is_between_the_markers(self):
        text = f"before\n\n{L.START}\n\nold table\n\n{L.END}\n\nafter\n"
        out = L.splice(text, "new table")
        assert "before" in out and "after" in out
        assert "new table" in out
        assert "old table" not in out

    def test_is_idempotent(self):
        text = f"a\n{L.START}\n\nx\n\n{L.END}\nb\n"
        once = L.splice(text, "T")
        assert L.splice(once, "T") == once

    def test_a_missing_marker_is_an_error_not_a_silent_no_op(self):
        with pytest.raises(ValueError, match="missing the"):
            L.splice("no markers here\n", "T")

    def test_markers_in_the_wrong_order_are_an_error(self):
        with pytest.raises(ValueError, match="before"):
            L.splice(f"{L.END}\n{L.START}\n", "T")


class TestCli:
    def _readme(self, tmp_path, body="x"):
        p = tmp_path / "README.md"
        p.write_text(f"intro\n\n{L.START}\n\n{body}\n\n{L.END}\n\noutro\n", encoding="utf-8")
        return p

    def _results(self, tmp_path, rows):
        p = tmp_path / "RESULTS.jsonl"
        for r in rows:
            R.append(r, p)
        return p

    def test_check_fails_when_the_readme_has_drifted(self, repo, tmp_path, capsys):
        readme = self._readme(tmp_path)
        results = self._results(tmp_path, [_row(repo)])
        code = L.main(["--check", "--results", str(results), "--readme", str(readme)])
        assert code == 1
        assert "out of date" in capsys.readouterr().err

    def test_write_then_check_passes(self, repo, tmp_path):
        readme = self._readme(tmp_path)
        results = self._results(tmp_path, [_row(repo)])
        argv = ["--results", str(results), "--readme", str(readme)]
        assert L.main(["--write", *argv]) == 0
        assert L.main(["--check", *argv]) == 0

    def test_write_is_idempotent(self, repo, tmp_path):
        readme = self._readme(tmp_path)
        results = self._results(tmp_path, [_row(repo)])
        argv = ["--write", "--results", str(results), "--readme", str(readme)]
        L.main(argv)
        first = readme.read_text(encoding="utf-8")
        L.main(argv)
        assert readme.read_text(encoding="utf-8") == first

    def test_a_missing_marker_pair_exits_2_rather_than_rewriting_the_file(self, repo, tmp_path):
        readme = tmp_path / "README.md"
        readme.write_text("no markers\n", encoding="utf-8")
        results = self._results(tmp_path, [_row(repo)])
        code = L.main(["--write", "--results", str(results), "--readme", str(readme)])
        assert code == 2
        assert readme.read_text(encoding="utf-8") == "no markers\n"

    def test_a_missing_results_file_renders_the_empty_notice(self, tmp_path, capsys):
        code = L.main(["--results", str(tmp_path / "nope.jsonl")])
        assert code == 0
        assert "No results recorded yet" in capsys.readouterr().out
