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

import pytest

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
# in it to a `$JATAAYU_*` variable.
#
# An exemption here is a statement about a file that is *known to still leak*, and
# it grants no permission once that stops being true: `_exempt` below consults the
# file rather than this set, so the moment the fix lands the file is guarded again
# with no edit to this line. That ordering property matters because the fix and
# this guard are separate pull requests -- an exemption that had to be deleted in
# lockstep with the fix would turn the merge order into a tripwire, failing `main`
# for whoever merged the two in the wrong sequence.
#
# The line is still meant to be deleted, and `test_exemptions_are_not_stale` says
# when: it skips with the entry named the moment the entry goes stale, so the CI
# log carries the instruction. It does not fail the build, because a stale
# exemption is now inert rather than dangerous -- the cost of leaving it is a
# misleading comment, not a missed leak.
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


def _exempt(rel: str, leaks: list[str]) -> bool:
    """Whether a still-leaking file is excused from failing the build.

    An exemption describes a defect that is already known and already being
    fixed; it is not a licence for the file. So it applies only while the file
    actually leaks. A clean file is guarded like any other, which is what lets
    the fix land before, after, or alongside this guard without breaking `main`.
    """
    return bool(leaks) and rel in KNOWN_UNFIXED


def test_prose_docs_name_no_operator_filesystem_path() -> None:
    offenders: dict[str, list[str]] = {}
    for path in _prose_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        leaks = _leaks_in(path.read_text(encoding="utf-8"))
        if leaks and not _exempt(rel, leaks):
            offenders[rel] = leaks

    assert not offenders, (
        "Published docs name the operator's filesystem layout:\n"
        + "\n".join(f"  {rel}: {sorted(set(found))}" for rel, found in sorted(offenders.items()))
        + "\n\nWrite a repo-relative path (./notes/x.md, ../jataayu/x.py) for a file in this "
        "repo, a bare repo name for a sibling project, or a $VARIABLE the reader sets per host. "
        "An absolute path publishes an account name and a private directory layout, and it does "
        "not resolve as a link on GitHub either."
    )


def _stale_exemptions() -> list[str]:
    """Exempted files that no longer leak, so no longer need the exemption."""
    return [
        rel
        for rel in sorted(KNOWN_UNFIXED)
        if (REPO_ROOT / rel).exists()
        and not _leaks_in((REPO_ROOT / rel).read_text(encoding="utf-8"))
    ]


def test_exemptions_are_not_stale() -> None:
    """Report a `KNOWN_UNFIXED` entry whose file is already clean.

    A permanent exemption is indistinguishable from no test at all, so staleness
    has to surface somewhere. It surfaces as a skip rather than a failure:
    because `_exempt` consults the file, a stale entry no longer excuses
    anything, and failing the build over an inert comment would make the merge
    order of the fix and the guard load-bearing.

    A skip is the right channel because it is *reported* -- `-rs` and the short
    summary print the reason, so the line to delete is named in the CI log. A
    `warnings.warn` here would be captured by pytest's own warning plugin and,
    in a suite that does not surface warnings, would say nothing to anybody.
    """
    stale = _stale_exemptions()
    if stale:
        pytest.skip(
            "KNOWN_UNFIXED is stale; drop "
            + ", ".join(stale)
            + " -- the fix has landed and the file is guarded either way."
        )


def test_exemption_does_not_excuse_a_clean_file() -> None:
    """The property that decouples this guard from the fix's merge order.

    If an exemption were keyed on the filename alone, the fix landing first
    would leave the file silently unguarded, and the staleness check failing
    would take `main` red with it. Keying on the leak makes both impossible.
    """
    assert _exempt("notes/sop-v0.5.0.md", ["/home2/jdoe"]) is True
    assert _exempt("notes/sop-v0.5.0.md", []) is False
    assert _exempt("notes/some-other-doc.md", ["/home2/jdoe"]) is False


def test_exempted_file_regressing_is_still_caught_elsewhere() -> None:
    """An exemption covers one known file, never the shape in general."""
    assert _leaks_in("see /home2/jdoe/projects/jataayu") == ["/home2/jdoe"]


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
