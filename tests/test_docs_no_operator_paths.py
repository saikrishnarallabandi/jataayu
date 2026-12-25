"""Published docs must not name the operator's filesystem layout.

Jataayu is a public repository. An absolute path under a home root that names a
real account -- `/home2/<account>/projects/...` -- publishes three things at once:
the operator's username, the private directory layout of the host, and the names
of unrelated sibling projects that happen to live beside this one. None of those
are needed to follow a document, and none can be unpublished once pushed.

This is a *recurrence* guard, not a one-off cleanup. The leak it covers reached
`main` through an automated documentation commit, which is precisely the path a
human review is worst at catching: the paths are plausible, consistent, and read
as helpful precision. The only durable defence is a test that fails the build.

What counts as a leak here is narrow on purpose. A home root followed by one
segment is a real account name. The library's own docstrings and corpora are
*full* of such paths deliberately -- they are the redaction behaviour under
test -- so the rule applies only to prose documents, and only to segments that
are not a documented placeholder. The placeholders are fictional and portable;
that is what makes them the correct thing to write in a document.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Directories of human-authored prose. Library source, tests, benchmark corpora
# and result artifacts are excluded: paths there are fixtures for the redaction
# code, and asserting on them would test the corpus rather than the docs.
PROSE_DIRS = ("notes",)

# Home roots the outbound guard itself treats as account-revealing; see
# `jataayu/guards/outbound.py`, which strips exactly these to a basename.
HOME_ROOT = r"/(?:home2|home|data2|Users)/"

# Fictional accounts used throughout the docs and docstrings as examples. These
# are the *correct* thing to write in a document -- portable and attributable to
# nobody -- so a document using one is passing, not merely tolerated.
PLACEHOLDER_ACCOUNTS = frozenset({"alice", "bob", "user", "you", "someone", "example"})

OPERATOR_PATH = re.compile(HOME_ROOT + r"(?P<account>[A-Za-z0-9._-]+)")

# `notes/sop-v0.5.0.md` is excluded while its own fix is in review (PR #180,
# branch `judith/users-path-not-redacted-2026-12-24`), which converts every path
# in it to a `$JATAAYU_*` variable. The exemption is written to EXPIRE BY
# FAILING: `test_exemption_is_still_warranted` below asserts the file still
# leaks, so whichever lands first, the next run tells you to delete this line
# rather than letting a stale exemption hide a future regression.
KNOWN_UNFIXED = {"notes/sop-v0.5.0.md"}


def _prose_files() -> list[Path]:
    files: list[Path] = []
    for directory in PROSE_DIRS:
        files.extend(sorted((REPO_ROOT / directory).rglob("*.md")))
    return files


def _leaks_in(text: str) -> list[str]:
    """Absolute paths naming a non-placeholder account, as written."""
    return [
        match.group(0)
        for match in OPERATOR_PATH.finditer(text)
        if match.group("account").lower() not in PLACEHOLDER_ACCOUNTS
    ]


def test_prose_docs_name_no_operator_filesystem_path() -> None:
    offenders: dict[str, list[str]] = {}
    for path in _prose_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel in KNOWN_UNFIXED:
            continue
        leaks = _leaks_in(path.read_text(encoding="utf-8"))
        if leaks:
            offenders[rel] = leaks

    assert not offenders, (
        "Published docs name the operator's filesystem layout:\n"
        + "\n".join(f"  {rel}: {sorted(set(found))}" for rel, found in sorted(offenders.items()))
        + "\n\nWrite a repo-relative path (./notes/x.md, ../jataayu/x.py) for a file in this "
        "repo, a bare repo name for a sibling project, or a $VARIABLE the reader sets per host. "
        "An absolute path publishes an account name and a private directory layout, and it does "
        "not resolve as a link on GitHub either."
    )


def test_exemption_is_still_warranted() -> None:
    """Delete a `KNOWN_UNFIXED` entry once its file is clean -- this says when.

    A permanent exemption is indistinguishable from no test at all. Asserting
    that each exempted file *does* still leak means the exemption cannot outlive
    the defect: the moment the fix lands, this fails and names the line to drop.
    """
    for rel in sorted(KNOWN_UNFIXED):
        path = REPO_ROOT / rel
        if not path.exists():
            continue
        assert _leaks_in(path.read_text(encoding="utf-8")), (
            f"{rel} is listed in KNOWN_UNFIXED but no longer leaks an operator path. "
            "Its fix has landed -- remove it from KNOWN_UNFIXED so the file is guarded "
            "against regressing."
        )


def test_placeholder_accounts_are_not_flagged() -> None:
    """The rule must not punish a doc for using a portable example path."""
    assert _leaks_in("scaffolding is in /home/alice/projects/foo") == []
    assert _leaks_in("cd /home/user/projects/jataayu") == []
    assert _leaks_in("see /Users/bob/notes") == []


def test_real_account_paths_are_flagged() -> None:
    """Guard the guard: the pattern must catch the shape that actually leaked."""
    assert _leaks_in("`/home2/jdoe/projects/sangraha`") == ["/home2/jdoe"]
    assert _leaks_in("git -C /data2/jdoe/projects/jataayu fetch") == ["/data2/jdoe"]
    assert _leaks_in("- **Path:** `/home/jdoe/.jataayu`") == ["/home/jdoe"]
