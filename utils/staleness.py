"""Fail the build when a row's producing code changed and nobody re-ran it.

WHY THIS EXISTS. The spine records, per run, the paths that define it and a hash over them
(`utils/results.py`), and the leaderboard withholds a stale row's numbers rather than printing
them with a caveat (`utils/leaderboard.py`). Both are passive: they describe the state of the
world accurately and change nothing about it. A row can therefore go stale in a PR that touches
its code, get rendered as **STALE**, and merge — the README loses a number and nothing says so.
The result is a table that decays toward empty while every check stays green.

This is the active half. It is the step that makes staleness cost something at the moment it is
introduced, which is the only moment the person who introduced it knows why.

WHAT IT DOES NOT DO. It does not fail on `unattributed` rows. Their code is unknown, not
known-changed, so there is nothing to re-run and no author to ask; they were backfilled
deliberately (`utils/backfill_results.py`) and a gate that fires on them is a gate that gets
switched off in its first week. Staleness is computable only for a `recorded` row, so only a
`recorded` row can fail here.

For how many that is, run the report — it prints the live tally per provenance and is the only
figure that cannot be wrong. This paragraph used to assert "45 of them", which was never right:
`RESULTS.jsonl` already held 52 unattributed rows at the commit that wrote the sentence (`e5aee74`),
and the 45 was carried over from `backfill_results.py`, where it counts tracked result FILES, not
spine rows. Two different quantities, one number, and the gap grows with every row added. A module
whose subject is figures that quietly stop being true should not hardcode a census of its own
input, so this one no longer does.

THE ACKNOWLEDGEMENT, AND WHY IT HAS TO EXIST. Phase 2/3 moves every runner into `recipes/<topic>/`.
That rewrites every `steps` path at once, so every `recorded` row goes stale in a single commit —
correctly, because the code really did move. A gate whose only remedy is "re-run it" would block
that migration behind re-running the entire benchmark suite, and the predictable outcome is not a
re-run: it is `--check` being dropped from CI. So a row may instead carry

    "stale_ack": {"reason": "<why this is not a re-run>", "since": "<ISO-8601 Z>"}

and the gate reports it as acknowledged rather than failing. This is deliberately a WORSE outcome
than re-running and is designed to look like one: the row still renders as **STALE** in the
README, its numbers are still withheld, and the acknowledgement shows up as an added field in the
diff with a reason a reviewer reads. It converts "a number quietly stopped being true" into "a
human wrote down, in the commit that broke it, why they are not re-running it" — which is the
most this layer can honestly ask for, and it is reviewable. What it must never become is a field
a runner sets by default; nothing in this repo writes it automatically.

The `since` is read for the report, not for validity: the reason is what a reviewer acts on, and
an ack written in the same commit as the move it describes already has its date in the commit
metadata. But an ack is a claim about a specific moment, so the report prints that moment — or
says the `since` is not valid when the field is absent or unparseable. An ack nobody can date
is a weaker claim than one naming its migration, and the gate should say which it is holding.

A bare `--check` fails on an acknowledged row too, so the gate degrades to strict mode for anyone
who wants it; CI runs `--check --allow-acked`.

Usage:
    python utils/staleness.py                      # report every row's state
    python utils/staleness.py --check              # exit 1 on ANY stale row
    python utils/staleness.py --check --allow-acked  # exit 1 only on UNacknowledged stale rows
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils.results import (  # noqa: E402
    REPO_ROOT,
    RESULTS,
    UNATTRIBUTED,
    load,
    status,
)

#: The field a row uses to say "this is stale and here is why it is not being re-run".
ACK_FIELD = "stale_ack"


def ack_of(row: dict) -> dict | None:
    """The row's acknowledgement, or None when it carries none that means anything.

    An ack with no `reason` is not an ack. The whole value of the field is the sentence a reviewer
    reads in the diff, so `{"stale_ack": {}}` — or `{"stale_ack": true}`, or a reason that is only
    whitespace — is treated as absent rather than as a silent pass. Being strict here is what
    keeps the field from degrading into a boolean that suppresses the gate.
    """
    ack = row.get(ACK_FIELD)
    if not isinstance(ack, dict):
        return None
    reason = ack.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return None
    return ack


def since_of(ack: dict) -> str | None:
    """The ack's `since` timestamp when it is a usable ISO-8601 Z instant, else None.

    This deliberately does NOT affect whether the ack is valid. The reason is what a reviewer
    acts on, and several acks are written in the same commit as the move they describe, where the
    date is already in the commit metadata. Requiring `since` would make the gate fail on acks
    that are doing their job.

    What it is for is the report. An ack is supposed to record a specific moment — the migration
    that moved the paths — and an ack whose moment is unknown or unparseable is a weaker claim
    than one that names it. Printing the distinction is what lets a reviewer ask "is this ack
    from the migration it cites, or has it been suppressing this row for a year?", which is the
    question the field exists to answer and which nothing could ask while the value was accepted,
    unread, and never displayed.
    """
    raw = ack.get("since")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return raw.strip()


def classify(rows=None, root: Path | None = None) -> dict:
    """Partition the rows by what this gate does about each.

    Four buckets, because they call for four different actions: `ok` needs nothing, `unattributed`
    cannot be acted on at all, `acked` has been accounted for by a human, and `stale` is the one
    that fails the build. Returning all four (rather than just the failures) is what lets the
    no-argument report say how much of the table is actually live.
    """
    rows = list(rows if rows is not None else load())
    out: dict[str, list] = {"ok": [], "stale": [], "acked": [], UNATTRIBUTED: []}
    for row in rows:
        state, reason = status(row, root)
        if state == UNATTRIBUTED:
            out[UNATTRIBUTED].append((row, reason))
        elif state == "stale":
            bucket = "acked" if ack_of(row) else "stale"
            out[bucket].append((row, reason))
        else:
            out["ok"].append((row, reason))
    return out


def _line(row: dict, reason: str) -> str:
    return f"  {row.get('run_id') or '<no run_id>'}: {reason}"


def report(buckets: dict) -> str:
    """The human-readable summary printed with or without `--check`."""
    total = sum(len(v) for v in buckets.values())
    if not total:
        return "staleness: RESULTS.jsonl has no rows."
    lines = [
        f"staleness: {len(buckets['ok'])} current · {len(buckets['stale'])} stale · "
        f"{len(buckets['acked'])} stale (acknowledged) · "
        f"{len(buckets[UNATTRIBUTED])} unattributed, of {total} rows."
    ]
    for row, reason in buckets["stale"]:
        lines.append(_line(row, reason))
    for row, reason in buckets["acked"]:
        ack = ack_of(row) or {}
        since = since_of(ack)
        when = since if since else "no valid `since`"
        lines.append(_line(row, f"{reason} — acknowledged ({when}): {ack.get('reason')}"))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when a row is stale")
    ap.add_argument(
        "--allow-acked",
        action="store_true",
        help=f"with --check, do not fail on a row carrying a reasoned `{ACK_FIELD}`",
    )
    ap.add_argument("--results", type=Path, default=RESULTS, help="path to RESULTS.jsonl")
    ap.add_argument("--root", type=Path, default=REPO_ROOT, help="repo root the steps resolve in")
    args = ap.parse_args(argv)

    buckets = classify(load(args.results), args.root)

    if not args.check:
        print(report(buckets))
        return 0

    failing = list(buckets["stale"])
    if not args.allow_acked:
        failing += buckets["acked"]

    if not failing:
        print(report(buckets))
        return 0

    print(report(buckets), file=sys.stderr)
    print(
        f"\nstaleness: {len(failing)} row(s) are stale and not accounted for.\n"
        "The producing code changed after these runs, so their numbers are no longer current "
        "claims and the README withholds them.\n"
        "Either re-run the recipe and append a fresh row, or — if the change moved the code "
        f"without altering what it computes — add a `{ACK_FIELD}` "
        '{"reason": "...", "since": "<ISO-8601 Z>"} to the row saying why, which a reviewer '
        "will read in the diff.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
