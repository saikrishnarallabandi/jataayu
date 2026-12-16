"""The internal-context path rule must key on "is this an absolute local path", not on a
two-entry allowlist of filesystem roots.

`_INTERNAL_CONTEXT_PATTERNS`' "Absolute local filesystem path" row covered `/home` and `/home2`
only. Every other absolute root a real deployment writes scored 0.00 on `check()`, and -- because
the same row drives `_regex_redact` via `_basename_only` -- `sanitize()` echoed the entire
directory tree back onto the wire. The rule's own comment states that the directory tree is the
private part, so the roots it does not list are a false-negative surface rather than a scope.

Two asymmetries are pinned here so neither can drift back:

1.  Detection and the `_HOME_ROOT_ONLY` leaf exception must share one root alternation. If a root
    can be detected but its one-segment form cannot reach the exception, `_basename_only` keeps
    the leaf and publishes the account or deployment name -- the exact leak the exception exists
    to stop.
2.  Widening the roots made a URL-path guard mandatory. `/home/` is vanishingly rare inside a URL,
    so the two-root rule was immune to URLs by accident; `/var/`, `/Users/`, `/opt/` and `/media/`
    are ordinary URL segments. An accidental exemption is not a designed one, so the lookbehinds
    are asserted directly.
"""

import re

import pytest

from jataayu.guards.outbound import _HOME_ROOT_ONLY, OutboundGuard

# Roots a real deployment writes. `/home` and `/home2` were the only two the rule carried.
ROOTS = [
    "home",
    "home2",
    "data",
    "data2",
    "Users",
    "opt",
    "srv",
    "var",
    "etc",
    "mnt",
    "media",
    "export",
    "root",
    "tmp",
]

PATH_FINDING = "Absolute local filesystem path"


@pytest.fixture
def guard():
    return OutboundGuard()


def _path_hit(result):
    return any(PATH_FINDING in p for p in result.matched_patterns)


@pytest.mark.parametrize("root", ROOTS)
def test_absolute_path_is_detected_for_every_root(guard, root):
    """A deep path under any real root is an internal-context leak."""
    text = f"the guard lives in /{root}/alice/projects/acme/guards/outbound.py"
    result = guard.check(text, surface="github-pr")
    assert _path_hit(result), f"/{root}/... scored {result.risk_score:.2f} with no path finding"
    assert result.blocked


@pytest.mark.parametrize("root", ROOTS)
def test_sanitize_removes_the_directory_tree_for_every_root(guard, root):
    """The redaction span is a contract: the tree must not survive sanitisation.

    This is the half that made the gap a disclosure rather than a missed alert -- an undetected
    path is not merely unflagged, it is re-emitted verbatim by `sanitize()`.
    """
    text = f"the guard lives in /{root}/alice/projects/acme/guards/outbound.py"
    sanitized = guard.sanitize(text, surface="github-pr")
    assert f"/{root}/alice" not in sanitized, f"tree still published: {sanitized!r}"
    assert "projects/acme" not in sanitized
    assert "outbound.py" in sanitized, "the basename should survive; only the tree is private"


@pytest.mark.parametrize("root", ROOTS)
def test_root_plus_one_segment_collapses_instead_of_keeping_the_leaf(guard, root):
    """`/opt/acme-internal` has no filename -- its one segment IS the secret.

    Keeping the leaf would emit the account or deployment name, so these collapse to the generic
    marker for every root the detector can match.
    """
    text = f"see /{root}/alice for details"
    sanitized = guard.sanitize(text, surface="github-pr")
    assert "alice" not in sanitized, f"account name leaked via the leaf rule: {sanitized!r}"
    assert "[local path]" in sanitized


def test_detection_and_leaf_exception_share_one_root_alternation():
    """Pin asymmetry (1) by name, so a future widening of one side fails loudly.

    A root the detector matches but the exception does not would re-introduce the account-name
    leak. Asserted behaviourally, per the project's drift-guard convention: compare what the two
    rules *do* on a one-segment path, not their regex text.
    """
    for root in ROOTS:
        one_segment = f"/{root}/alice"
        assert _HOME_ROOT_ONLY.match(one_segment), (
            f"{one_segment} is detectable but cannot reach the leaf exception"
        )


@pytest.mark.parametrize(
    "text",
    [
        "see https://example.com/var/docs/guide for details",
        "see https://api.example.com/Users/me endpoint",
        "GET https://example.com/opt/in to subscribe",
        "fetch http://cdn.example.com/media/logo.png now",
    ],
)
def test_url_paths_are_not_local_filesystem_paths(guard, text):
    """Pin asymmetry (2): widening the roots made the URL guard load-bearing.

    Without the `(?<!\\w)(?<!//)` lookbehinds these score 0.95 and `_basename_only` rewrites the
    URL's path to a bare segment -- a published link mangled into nonsense.
    """
    result = guard.check(text, surface="github-pr")
    assert not _path_hit(result), f"URL misread as a local path: {result.matched_patterns}"
    assert guard.sanitize(text, surface="github-pr") == text


@pytest.mark.parametrize(
    "text",
    [
        "the variance lives in var/model.py relative to root",
        "mount it at mnt/data without the leading slash",
        "the root cause was a race in the scheduler",
        "social media posts are screened on the group surface",
        "we export the metrics to the dashboard nightly",
        "a tmp buffer is reused between calls",
        "handles json, yaml, toml, etc. without a schema",
        "the file is at ~/projects/acme/outbound.py",
        "a path starting with / is absolute",
    ],
)
def test_prose_and_relative_paths_do_not_match(guard, text):
    """A root word in prose, or a relative path, names no machine layout.

    The leading "/" is mandatory and `~/...` is deliberately out of scope.
    """
    result = guard.check(text, surface="github-pr")
    assert not _path_hit(result), f"false positive on prose: {result.matched_patterns}"


def test_embedded_home_no_longer_starts_the_span_mid_path(guard):
    """`/export/home/alice` used to match only its embedded `/home/...`.

    The span started mid-path, so redaction left `/export` behind -- the laundering failure the
    row's comment describes, reached through the root list rather than the character class.
    """
    text = "dumped /export/home/alice/notes.md"
    sanitized = guard.sanitize(text, surface="github-pr")
    assert "/export" not in sanitized, f"span started mid-path: {sanitized!r}"
    assert "notes.md" in sanitized


def test_markdown_link_to_an_absolute_path_still_flags(guard):
    """A webroot in a markdown link is an absolute local path, and was always treated as one.

    `[docs](/home/www/html)` flags before this change; `[docs](/var/www/html)` flags after it.
    That is the rule's existing behaviour applied uniformly, recorded as a positive control so a
    later reader does not mistake it for a regression and exempt brackets wholesale.
    """
    result = guard.check("[docs](/var/www/html) is a webroot", surface="github-pr")
    assert _path_hit(result)


def test_windows_and_unc_roots_remain_out_of_scope(guard):
    """Backslash roots need a different span and basename rule; folding them in would hand
    `_basename_only` a span it cannot split. Recorded as a known, deliberate limit."""
    for text in [
        "the file is at C:\\Users\\alice\\projects\\acme\\outbound.py",
        "the file is at \\\\fileserver\\internal\\projects\\notes.md",
    ]:
        result = guard.check(text, surface="github-pr")
        assert not _path_hit(result)


def test_root_alternation_is_anchored_to_a_path_separator():
    """A root must be followed by "/" -- "/vary/..." is not "/var/...".

    Guards against a future edit dropping the trailing separator from the alternation.
    """
    guard = OutboundGuard()
    result = guard.check("the setting is in /variants/alice/config.yaml", surface="github-pr")
    assert not _path_hit(result)


def test_longest_root_alternative_is_not_stranded():
    """`home2` and `data2` must not be shadowed by `home`/`data` matching first.

    The alternation relies on the trailing "/" to force the longer spelling; this asserts the
    resulting behaviour rather than the ordering.
    """
    guard = OutboundGuard()
    for root in ("home2", "data2"):
        text = f"see /{root}/alice/projects/acme/outbound.py"
        assert _path_hit(guard.check(text, surface="github-pr")), root
        assert re.search(rf"/{root}/", guard.sanitize(text, surface="github-pr")) is None
