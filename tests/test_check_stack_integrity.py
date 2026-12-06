"""The stack-integrity check must catch a drifted link, not just a conflicting one.

These build real throwaway repositories, because the bug being guarded against is a
property of git ancestry: a mock would only re-assert the thing under test.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from utils.check_stack_integrity import KNOWN_STACKS, check_chain, main  # noqa: E402


def _run(repo: Path, *args: str) -> str:
    out = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return out.stdout.strip()


def _commit(repo: Path, name: str, body: str) -> None:
    (repo / name).write_text(body)
    _run(repo, "add", name)
    _run(repo, "commit", "-m", f"add {name}")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repo with `base` and a `mid` branch stacked on top of it."""
    r = tmp_path / "repo"
    r.mkdir()
    _run(r, "init", "-q", "-b", "main")
    _run(r, "config", "user.email", "t@example.com")
    _run(r, "config", "user.name", "T")
    _commit(r, "root.txt", "root\n")

    _run(r, "checkout", "-q", "-b", "base")
    _commit(r, "base.txt", "base\n")

    _run(r, "checkout", "-q", "-b", "mid")
    _commit(r, "mid.txt", "mid\n")
    return r


def test_intact_chain_reports_no_breaks(repo: Path, monkeypatch) -> None:
    monkeypatch.chdir(repo)
    assert check_chain(["main", "base", "mid"]) == []


def test_amended_base_breaks_the_link_above_it(repo: Path, monkeypatch) -> None:
    """Amending the bottom of the stack orphans the child, with no conflict anywhere.

    This is the real-world shape: a review fix on the bottom PR is pushed as an amend or
    rebase, so its old commit leaves history. The child branch still merges cleanly into
    the base's *branch name*, and GitHub keeps calling it mergeable -- but the child no
    longer contains the base's current commit, so merging the chain in order drops it.
    """
    monkeypatch.chdir(repo)

    _run(repo, "checkout", "-q", "base")
    (repo / "base.txt").write_text("base, revised after review\n")
    _run(repo, "add", "base.txt")
    _run(repo, "commit", "-q", "--amend", "-m", "add base.txt (review fix)")

    broken = check_chain(["main", "base", "mid"])
    assert len(broken) == 1
    parent, child, dropped = broken[0]
    assert (parent, child) == ("base", "mid")
    # The dropped commit is named, so the report says which work would vanish.
    assert any("review fix" in line for line in dropped)


def test_a_clean_merge_is_not_enough_to_call_a_stack_intact(repo: Path, monkeypatch) -> None:
    """Guards the exact misreading that hid this defect: mergeable != composed.

    After the amend the child merges into the base without a single conflict, which is
    precisely why the drift went unnoticed. Integrity has to be asserted over ancestry.
    """
    monkeypatch.chdir(repo)

    _run(repo, "checkout", "-q", "base")
    (repo / "unrelated.txt").write_text("touched\n")
    _run(repo, "add", "unrelated.txt")
    _run(repo, "commit", "-q", "--amend", "-m", "base.txt plus an unrelated file")

    _run(repo, "checkout", "-q", "-b", "probe", "mid")
    merge = subprocess.run(
        ["git", "merge", "--no-edit", "base"], cwd=repo, capture_output=True, text=True
    )
    assert merge.returncode == 0, "expected a clean merge, which is the trap"

    assert check_chain(["main", "base", "mid"]), "ancestry must still report the break"


def test_known_stacks_are_declared_bottom_first_and_rooted_at_main() -> None:
    """The registry is the audit's only input, so its shape is part of the contract.

    ``--known-stacks`` walks each chain with the same adjacency rule as a hand-written
    invocation. A chain recorded tip-first, or one that forgets its trunk, would report
    breaks that are an artifact of the declaration rather than real drift -- and a noisy
    audit is one that gets ignored, which is the failure this file exists to prevent.
    """
    assert KNOWN_STACKS, "an empty registry audits nothing"
    for name, chain in KNOWN_STACKS.items():
        assert len(chain) >= 2, f"{name}: a chain needs at least one link"
        assert chain[0] == "origin/main", f"{name}: chains must start at the trunk"
        assert len(set(chain)) == len(chain), f"{name}: a ref repeats in the chain"


def test_known_stacks_mode_checks_every_chain_and_fails_on_any_break(monkeypatch, capsys) -> None:
    """One broken chain must fail the run even when the others are intact.

    The codex stack drifted while the phase-1 chain above it was fine, so an audit that
    reported only the first chain, or exited 0 because something passed, would have kept
    the defect hidden.
    """
    monkeypatch.setattr(
        "utils.check_stack_integrity.KNOWN_STACKS",
        {"good": ["origin/main", "origin/a"], "bad": ["origin/main", "origin/b"]},
    )
    monkeypatch.setattr(
        "utils.check_stack_integrity.check_chain",
        lambda chain: [] if chain[1] == "origin/a" else [("origin/main", "origin/b", ["c0ffee x"])],
    )

    rc = main(["prog", "--known-stacks"])
    out = capsys.readouterr().out

    assert rc == 1, "a break anywhere must fail the audit"
    assert "== good ==" in out and "== bad ==" in out, "every chain must be reported"
    assert "c0ffee x" in out, "the dropped commit must be named"


def test_known_stacks_rejects_extra_arguments(capsys) -> None:
    """Refs passed alongside --known-stacks would be silently ignored, auditing the wrong thing."""
    assert main(["prog", "--known-stacks", "origin/main"]) == 2
