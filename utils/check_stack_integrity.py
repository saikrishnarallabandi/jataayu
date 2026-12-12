#!/usr/bin/env python3
"""Check that a chain of stacked pull requests still composes.

A stacked PR is reviewed and merged against its *base branch*, and GitHub reports it
mergeable whenever it conflicts-free against that base. That check is local: it says
nothing about whether the base branch still contains the commits the PR was written on
top of. Force-push the bottom of a stack -- a review fix, a rebase, an amend -- and every
PR above it keeps showing green while the stack as a whole silently stops containing the
bottom PR's work.

The failure is quiet in the worst way: merging the chain in PR order produces a tree that
is internally consistent and fully tested, but is missing commits nobody removed. Only an
ancestry check over adjacent links can see it.

Usage::

    python utils/check_stack_integrity.py main feat/base judith/mid judith/tip
    python utils/check_stack_integrity.py --known-stacks

Exits 0 when every adjacent link holds, 1 when any link is broken, printing the commits
that the child no longer contains.

Naming the refs by hand only audits a stack someone remembered to audit. ``KNOWN_STACKS``
records the chains this repository actually has, so ``--known-stacks`` checks all of them
in one run; a chain that is not listed is a chain that drifts unobserved.
"""

from __future__ import annotations

import subprocess
import sys

# The stacked-PR chains in this repository, bottom-first -- the order they must merge in.
# Keep this current when a stack is opened, retargeted or merged: an omitted chain is
# never audited, and that is how a six-commit drift sat unnoticed for months while every
# pull request in the stack reported itself mergeable.
KNOWN_STACKS: dict[str, list[str]] = {
    "phase1-results-spine": [
        "origin/main",
        "origin/feat/phase1-results-spine",
        "origin/judith/results-spine-step-paths-v2-2026-12-06",
        "origin/judith/leaderboard-render-2026-12-06",
        "origin/judith/results-backfill-2026-12-06",
        "origin/judith/staleness-gate-2026-12-06",
    ],
    "codex-security": [
        "origin/main",
        "origin/feat/phase1-results-spine",
        "origin/codex/security-boundaries",
        "origin/codex/shared-agent-adapters",
        "origin/codex/decision-receipts",
        "origin/codex/awaited-tool-screening",
        "origin/codex/live-screening-reuse",
    ],
}


def _git(*args: str) -> str:
    """Run a git command and return stdout, raising on a non-zero exit."""
    out = subprocess.run(["git", *args], capture_output=True, text=True, check=True)
    return out.stdout.strip()


def _contains(ancestor: str, descendant: str) -> bool:
    """True when `descendant` has `ancestor` in its history."""
    rc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", ancestor, descendant],
        capture_output=True,
    ).returncode
    return rc == 0


def check_chain(refs: list[str]) -> list[tuple[str, str, list[str]]]:
    """Return one entry per broken link: (parent, child, commits the child dropped).

    The chain is given bottom-first, the order the PRs are meant to merge in. Each ref
    must contain the one before it; where it does not, the link is broken and the commits
    reachable from the parent but not the child are the work that a merge in PR order
    would silently drop.
    """
    broken: list[tuple[str, str, list[str]]] = []
    for parent, child in zip(refs, refs[1:]):
        if _contains(parent, child):
            continue
        dropped = _git("log", "--oneline", parent, "--not", child).splitlines()
        broken.append((parent, child, dropped))
    return broken


def _report(refs: list[str], broken: list[tuple[str, str, list[str]]]) -> None:
    """Print one chain's verdict, naming every commit a merge in order would drop."""
    if not broken:
        print(f"stack intact: {len(refs) - 1} link(s) hold")
        return
    for parent, child, dropped in broken:
        print(f"BROKEN: {child} does not contain {parent}")
        for line in dropped:
            print(f"    dropped: {line}")
    print(f"{len(broken)} of {len(refs) - 1} link(s) broken", file=sys.stderr)


def main(argv: list[str]) -> int:
    refs = argv[1:]

    if refs[:1] == ["--known-stacks"]:
        if len(refs) > 1:
            print(f"usage: {argv[0]} --known-stacks", file=sys.stderr)
            return 2
        worst = 0
        for name, chain in KNOWN_STACKS.items():
            print(f"== {name} ==")
            broken = check_chain(chain)
            _report(chain, broken)
            if broken:
                worst = 1
        return worst

    if len(refs) < 2:
        print(
            f"usage: {argv[0]} <bottom-ref> <next-ref> [...<tip-ref>]\n"
            f"       {argv[0]} --known-stacks",
            file=sys.stderr,
        )
        return 2

    broken = check_chain(refs)
    _report(refs, broken)
    return 1 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
