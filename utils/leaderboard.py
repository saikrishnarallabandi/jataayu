"""Render the README's results table from `RESULTS.jsonl`, and say which rows are stale.

WHY THIS EXISTS. The spine (`utils/results.py`) records, per run, the paths whose content defines
it and a hash over them, so "has the producing code changed since this number was measured?" is
answerable. That answer is worth nothing while the README is hand-maintained, because a hand-typed
number cannot go stale — it just silently stops being true. This module is the half that makes the
spine's staleness visible: it generates the table, and a row whose code moved on is rendered as
STALE instead of as a number.

THE ONE RULE. A stale row's metrics are NOT printed. Printing them with a warning beside them
asks every reader to notice the warning, and the failure mode of that design is a stale figure
getting quoted in a paper, a README badge or a PR. So staleness replaces the value: the row keeps
its identity (topic, recipe, task, when it ran) and loses its numbers, with the reason stated. An
`unattributed` row is rendered as its own state and never as a number either, for the same reason
— but it is kept distinct from stale, because its code is unknown rather than known-changed.

HOW IT LANDS IN THE README. Between a `<!-- LEADERBOARD:START -->` / `<!-- LEADERBOARD:END -->`
marker pair, matching the convention already used in sibling projects. `render()` returns the
table, `splice()` puts it between the markers, and `--check` reports whether the file on disk is
what this module would write — which is what a CI job runs so the table cannot drift away from
the rows that back it.

Usage:
    python utils/leaderboard.py                 # print the table
    python utils/leaderboard.py --write         # splice it into README.md
    python utils/leaderboard.py --check         # exit 1 if README.md is out of date
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils.results import (  # noqa: E402
    REPO_ROOT,
    RESULTS,
    UNATTRIBUTED,
    _contained,
    load,
    status,
)

START = "<!-- LEADERBOARD:START -->"
END = "<!-- LEADERBOARD:END -->"

#: Rendered in the metric column in place of the numbers, per state.
STALE_CELL = "**STALE** — re-run needed"
UNATTRIBUTED_CELL = "_unattributed_ — producer unknown"
#: Rendered in place of a link when `artifact` is not a usable in-repo path.
ARTIFACT_OUTSIDE_REPO = "artifact missing: outside the repo"
ARTIFACT_MISSING = "artifact missing"

COLUMNS = ("topic", "recipe", "task", "model", "result", "when", "provenance")


def _fmt_metric(key: str, value) -> str:
    """One `key=value` fragment. Floats are shown to 3 dp; everything else verbatim."""
    if isinstance(value, bool):
        return f"{key}={str(value).lower()}"
    if isinstance(value, float):
        return f"{key}={value:.3f}"
    if isinstance(value, int):
        return f"{key}={value}"
    if isinstance(value, dict):
        inner = ", ".join(_fmt_metric(k, v) for k, v in sorted(value.items()))
        return f"{key}=({inner})"
    if isinstance(value, (list, tuple)):
        return f"{key}=[{len(value)} values]"
    if value is None:
        return f"{key}=n/a"
    return f"{key}={value}"


#: How many metrics a cell shows before it truncates. Set from the widest real metric dict in the
#: repo (the normalization ablation's 6), because truncation can MISLEAD here, not just abbreviate:
#: keys sort alphabetically, so a cap of 3 showed `spaceout_after=0.000` and hid
#: `spaceout_before=0.96` — half of a before/after pair, which reads as a flat zero. A cell that
#: shows every metric or none is honest; one that shows an arbitrary half is not.
METRIC_LIMIT = 8


def format_metrics(metrics, limit: int = METRIC_LIMIT) -> str:
    """The row's numbers, in a stable order, capped so the table stays readable.

    `metrics` is free-form by design (the spine does not normalise it), so there is no "headline"
    field to privilege and no way to rank by significance. Sorted keys give a stable, diffable
    order instead of one that depends on dict insertion — a table that reorders itself between
    runs makes `--check` fail for no reason.

    When the cap does bite, the cell says how many it dropped and the artifact link carries the
    full result file, so the reader knows the cell is partial rather than complete.

    A non-mapping `metrics` is rendered, not raised on. Free-form means the spine never validated
    the shape, and a tracked artifact in this repo is already a top-level JSON list — so a backfill
    that carries one through lands a list here. The leaderboard's job is to say what a row is,
    including that its metrics are malformed; crashing takes the whole table down over one row.
    """
    if not metrics:
        return "—"
    if not isinstance(metrics, dict):
        return f"_malformed metrics_ — expected an object, got {type(metrics).__name__}"
    items = sorted(metrics.items(), key=lambda kv: str(kv[0]))
    shown = [_fmt_metric(k, v) for k, v in items[:limit]]
    if len(items) > limit:
        shown.append(f"+{len(items) - limit} more")
    return "<br>".join(shown)


def _escape(cell: str) -> str:
    """Keep a value containing a pipe from splitting the Markdown row it sits in."""
    return str(cell).replace("|", "\\|")


def _artifact_link(row: dict, root: Path | None = None) -> str:
    """The `<br>[result](...)` suffix for a row's artifact, or a reason it is not a link.

    `artifact` comes out of `RESULTS.jsonl` exactly like `steps` does, so it is untrusted
    input by the same argument — but it is the only field this module turns into a live
    link for a reader. `steps` is checked on two counts (escapes the repo, no longer
    exists) and `artifact` was checked on neither: `/etc/passwd` and a path deleted by a
    migration both rendered as working links, next to a published metric.

    So it answers `step_escapes_root()` too — the helper whose docstring says it exists so
    the module's consumers "cannot disagree about which paths count". The path is named
    either way, because a row a reader cannot diagnose is worse than an ugly one.
    """
    artifact = row.get("artifact")
    if not artifact:
        return ""
    if _contained(artifact, root or REPO_ROOT) is None:
        return f"<br>{ARTIFACT_OUTSIDE_REPO}: {_escape(artifact)}"
    if not ((root or REPO_ROOT) / str(artifact)).exists():
        return f"<br>{ARTIFACT_MISSING}: {_escape(artifact)}"
    return f"<br>[result]({artifact})"


def _artifact_cell(row: dict, state: str, root: Path | None = None) -> str:
    """The result column: metrics when the row is current, the state when it is not.

    The metrics text is escaped HERE rather than inside `format_metrics`, so that every string
    reaching this column passes through `_escape` exactly once regardless of which branch built
    it. `metrics` is the row's one free-form field — its keys and values come straight from a
    producer's `json.dump` — and an unescaped pipe in either does not merely look wrong: it adds
    a cell, which shifts every later column left. A reader then sees the `when` value under
    `provenance`, i.e. a plausible wrong answer rather than a visible break.
    """
    if state == "stale":
        return STALE_CELL
    if state == UNATTRIBUTED:
        return UNATTRIBUTED_CELL + _artifact_link(row, root)
    return _escape(format_metrics(row.get("metrics") or {})) + _artifact_link(row, root)


def _provenance_cell(row: dict, state: str, reason: str) -> str:
    """Why this row reads the way it does. A stale row states its reason in the table itself."""
    if state == "stale":
        return _escape(reason or "producing code changed since this run")
    if state == UNATTRIBUTED:
        return "no steps recorded"
    sha = (row.get("git_sha") or "")[:7]
    dirty = " (dirty tree)" if row.get("git_dirty") else ""
    return f"`{sha}`{dirty}" if sha else "recorded"


def _when(row: dict) -> str:
    """Date only. The full timestamp is in the row; a table does not need the seconds."""
    created = str(row.get("created_utc") or "")
    return created.split("T")[0] or "—"


def rows_with_status(rows=None, root: Path | None = None):
    """[(row, state, reason)], newest run first, so the current numbers are at the top."""
    rows = list(rows if rows is not None else load())
    rows.sort(key=lambda r: str(r.get("created_utc") or ""), reverse=True)
    return [(r, *status(r, root)) for r in rows]


def render(rows=None, root: Path | None = None) -> str:
    """The Markdown table, plus a one-line summary of how many rows are current.

    The summary exists so the table cannot be read as "all of this is live". A reader who sees
    "7 current · 2 stale" knows to look; a reader who sees nine rows assumes nine numbers.
    """
    triples = rows_with_status(rows, root)
    if not triples:
        return (
            "_No results recorded yet._ Runners append rows to `RESULTS.jsonl` via "
            "`utils.results.append`; this table is generated from them by "
            "`utils/leaderboard.py`."
        )

    lines = [
        "| " + " | ".join(c.capitalize() for c in COLUMNS) + " |",
        "|" + "|".join(["---"] * len(COLUMNS)) + "|",
    ]
    counts = {"ok": 0, "stale": 0, UNATTRIBUTED: 0}
    for row, state, reason in triples:
        counts[state] = counts.get(state, 0) + 1
        lines.append(
            "| "
            + " | ".join(
                [
                    _escape(row.get("topic") or "—"),
                    f"`{_escape(row.get('recipe'))}`" if row.get("recipe") else "—",
                    _escape(row.get("task") or "—"),
                    _escape(row.get("model") or "—"),
                    _artifact_cell(row, state, root),
                    _when(row),
                    _provenance_cell(row, state, reason),
                ]
            )
            + " |"
        )

    summary = (
        f"{counts['ok']} current · {counts['stale']} stale · "
        f"{counts[UNATTRIBUTED]} unattributed, of {len(triples)} rows. "
        "A **STALE** row's numbers are withheld, not shown with a caveat: its producing code has "
        "changed since it was measured, so the figure is not a current claim. An _unattributed_ "
        "row predates the results spine and has no recorded producer."
    )
    return "\n".join(lines) + "\n\n" + summary


def splice(text: str, table: str) -> str:
    """Replace whatever is between the markers with `table`. Raises if a marker is missing."""
    start, end = text.find(START), text.find(END)
    if start == -1 or end == -1:
        raise ValueError(f"README is missing the {START} / {END} marker pair")
    if end < start:
        raise ValueError(f"{END} appears before {START}")
    return text[: start + len(START)] + "\n\n" + table + "\n\n" + text[end:]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="splice the table into the README")
    ap.add_argument("--check", action="store_true", help="exit 1 if the README is out of date")
    ap.add_argument("--results", type=Path, default=RESULTS, help="path to RESULTS.jsonl")
    ap.add_argument("--readme", type=Path, default=REPO_ROOT / "README.md")
    args = ap.parse_args(argv)

    table = render(load(args.results))

    if not (args.write or args.check):
        print(table)
        return 0

    text = args.readme.read_text(encoding="utf-8")
    try:
        updated = splice(text, table)
    except ValueError as exc:
        print(f"leaderboard: {exc}", file=sys.stderr)
        return 2

    if args.check:
        if updated != text:
            print(
                f"leaderboard: {args.readme.name} is out of date. "
                "Run `python utils/leaderboard.py --write` and commit the result.",
                file=sys.stderr,
            )
            return 1
        print(f"leaderboard: {args.readme.name} is up to date.")
        return 0

    args.readme.write_text(updated, encoding="utf-8")
    print(f"leaderboard: wrote the table into {args.readme.name}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
