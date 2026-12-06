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

from utils.check_stack_integrity import check_chain  # noqa: E402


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
