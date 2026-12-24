"""The local-path rule must redact a leaked path without breaking the text around it.

Widening the filesystem roots (#144) made the "Absolute local filesystem path" row reachable by
four kinds of text it should never have touched, and unreachable by one it must always catch. All
five were reported as review findings on that PR and all five are asserted here through
`recover()` -- not just `check()` -- because `recover()` is what actually goes on the wire, and
the failure mode in every case was `action="send"` with mangled or leaking content.

The rule is dual-use: `_scan` only needs it to FIRE, but `_regex_redact` substitutes over its match
span via `_basename_only`. So the SPAN is the contract, and a span that is one character too wide
publishes a broken reference while a span one character too narrow publishes a leak.

1.  A path-valued QUERY PARAMETER inside a remote URL. `?asset=/media/logo.png` scored 0.95 and
    recovery shipped `?asset=[local path]` -- a link that no longer points at the resource.
2.  A dot- or tilde-RELATIVE reference (`./var/...`, `../var/...`, `~/var/...`). These name no
    machine layout, and recovery left `.app.log` / `..app.log` / `~app.log` behind -- a command
    rewritten to read a different file.
3.  A MARKDOWN link touching a local path, on either side. As a label, the span ran through `](`
    and the destination, so `_basename_only` took the last slash in the whole span and published
    `See [guide) for details.` As a destination, shortening to a basename leaves a live link --
    Markdown reads a bare filename there as a relative URL. Both are handled by a pre-pass with a
    real scanner. Two cheaper attempts are pinned against here: bounding the bare-path span at `](`
    was itself a leak, since a directory name may contain `](`
    (`test_brackets_inside_a_directory_name_stay_inside_the_span`), and a whole-link regex parsed
    `[label](dest)` but not Markdown's grammar -- titles, balanced parentheses, angle-bracketed
    destinations, prose labels and root-only labels each broke it (section 3b).
4.  A `file://` URL under a home directory -- the one FALSE NEGATIVE. `(?<!//)` was carrying both
    "skip remote URLs" and nothing else, so it suppressed this leak as collateral and `recover()`
    returned the account name and full directory tree unchanged.

The fix replaced the `(?<!//)` lookbehind with a consuming remote-URL branch, because one
lookbehind cannot both skip `https://example.com/var/...` and catch `file:///home/alice/...`.
Hence `test_remote_url_skip_branch_is_not_a_finding`: the skip branch must never be reported as a
finding on its own, or every published link becomes a block.
"""

import pytest

from jataayu.guards.outbound import OutboundGuard, PrivacyConfig

PATH_FINDING = "Absolute local filesystem path"


@pytest.fixture
def guard():
    # Deterministic only: these assert the regex span and `_basename_only`, and an LLM repair pass
    # would mask which of the two produced the output.
    return OutboundGuard(PrivacyConfig(use_llm=False))


def _path_hit(result):
    return any(PATH_FINDING in p for p in result.matched_patterns)


# --- 1. path-valued query parameters inside a remote URL --------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Download it from https://example.com/download?asset=/media/logo.png please.",
        "Fetch https://example.com/get?path=/var/cache/x.json now.",
        "See https://example.com/a?from=/opt/x&to=/srv/y for the diff.",
    ],
)
def test_path_valued_query_parameter_is_not_a_local_path(guard, text):
    """A slash after `=` is still inside the URL.

    `(?<!\\w)` accepts the slash following `=`, so the value matched as an absolute path and
    deterministic recovery substituted over it, leaving a link to nowhere.
    """
    result = guard.check(text, surface="github-pr")
    assert not _path_hit(result), f"query value misread as a local path: {result.matched_patterns}"
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == text


def test_url_path_after_punctuation_is_not_a_local_path(guard):
    """A parenthesised URL is still a URL; the skip branch must survive the leading `(`."""
    text = "See (https://example.com/var/docs/guide) for details."
    assert not _path_hit(guard.check(text, surface="github-pr"))
    assert guard.recover(text, surface="github-pr").text == text


def test_remote_url_skip_branch_is_not_a_finding(guard):
    """The skip branch is a span, not a leak.

    It is an alternative inside the path rule's own regex, so a naive `pattern.search()` reports
    the rule as fired on text that contains nothing but a published link. `_scan` must look for a
    match that is NOT the skip branch.
    """
    text = "Docs at https://example.com/var/docs/guide are public."
    result = guard.check(text, surface="github-pr")
    assert not _path_hit(result)
    assert result.risk_score == 0.0


def test_a_real_leak_beside_a_url_still_fires(guard):
    """The skip branch must not swallow a leak that shares the sentence with a link."""
    text = "See https://example.com/var/docs and also /home/bob/key.txt here."
    assert _path_hit(guard.check(text, surface="github-pr"))
    recovered = guard.recover(text, surface="github-pr")
    assert "https://example.com/var/docs" in recovered.text
    assert "/home/bob" not in recovered.text
    assert "key.txt" in recovered.text


# --- 2. dot- and tilde-relative references -----------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Run `cat ./var/log/app.log` from the checkout.",
        "Run `cat ../var/log/app.log` now.",
        "Open ~/var/log/app.log to see.",
        "Config lives in ./etc/app/conf.yml here.",
    ],
)
def test_relative_references_are_not_absolute_paths(guard, text):
    """A relative reference names no machine layout, so there is nothing to redact.

    Recovery previously replaced everything after the prefix, leaving `.app.log` / `..app.log` /
    `~app.log` -- a command that now reads a different file. Bare `~/...` is excluded from the rule
    for the same reason.
    """
    result = guard.check(text, surface="github-pr")
    assert not _path_hit(result), f"relative path misread as absolute: {result.matched_patterns}"
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == text


def test_absolute_path_still_fires_when_a_relative_one_is_nearby(guard):
    """The relative-prefix guard must not disarm the rule for a genuine absolute path."""
    text = "Copy ./conf.yml over /etc/app/conf.yml on the box."
    assert _path_hit(guard.check(text, surface="github-pr"))
    recovered = guard.recover(text, surface="github-pr")
    assert "/etc/app" not in recovered.text
    assert "./conf.yml" in recovered.text


# --- 3. Markdown links -------------------------------------------------------------------------


def test_markdown_link_label_redacts_without_eating_the_destination(guard):
    """A path used as the LABEL loses the path; the published destination survives.

    Without the whole-link branch the bare span ran through the label's close AND the destination,
    so `_basename_only` used the last slash in that combined span and published
    `See [guide) for details.` -- the link destroyed.
    """
    text = "See [/var/log/syslog](https://example.com/guide) for details."
    assert _path_hit(guard.check(text, surface="github-pr"))
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == "See [syslog](https://example.com/guide) for details."


@pytest.mark.parametrize(
    "text,expected",
    [
        ("See [the report](file:///var/reports/q3.pdf).", "See the report."),
        ("See [the report](/var/reports/q3.pdf).", "See the report."),
        ("See [the report](<file:///var/reports/q3.pdf>).", "See the report."),
    ],
)
def test_markdown_link_with_a_local_destination_loses_the_destination(guard, text, expected):
    """A local DESTINATION must be removed, not shortened to a basename.

    Markdown reads a bare filename in the destination position as a *relative URL*, so collapsing
    `[the report](file:///var/reports/q3.pdf)` to `[the report](q3.pdf)` leaves a live link that
    resolves against whatever page it was published on -- a working link to the wrong resource,
    which is worse than plain text. Angle-bracketed destinations are the same construct.
    """
    assert _path_hit(guard.check(text, surface="github-pr"))
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == expected
    assert "](" not in recovered.text


def test_markdown_link_to_a_bare_home_directory_keeps_its_label(guard):
    """A home-directory destination is dropped; the author's label is not the account name."""
    recovered = guard.recover("See [home](/home/alice).", surface="github-pr")
    assert recovered.text == "See home."
    assert "alice" not in recovered.text


def test_markdown_link_whose_destination_is_remote_is_untouched(guard):
    """The link branch must only fire when a side is actually a local path."""
    text = "See [the guide](https://example.com/var/docs/guide) ok."
    assert not _path_hit(guard.check(text, surface="github-pr"))
    assert guard.recover(text, surface="github-pr").text == text


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Config at /opt/my[beta]/conf.yml here.", "Config at conf.yml here."),
        ("Config at /opt/my](secret)/conf.yml here.", "Config at conf.yml here."),
        ("Path /home/alice/proj](x)/private/key.txt leaks.", "Path key.txt leaks."),
    ],
)
def test_brackets_inside_a_directory_name_stay_inside_the_span(guard, text, expected):
    """The bare-path arm carries NO `]`-based boundary, because a directory name may contain one.

    Bounding the bare span at `](` -- the first attempt at the label case above -- handed
    `_basename_only` only the prefix of `/home/alice/proj](x)/private/key.txt` and published
    `proj](x)/private/key.txt`: a laundered leak, since the leftover no longer matches the rule and
    re-screening scores it CLEAN. Markdown is handled by a pre-pass instead, which leaves this arm
    free to consume brackets.
    """
    assert _path_hit(guard.check(text, surface="github-pr"))
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == expected


# --- 3b. Markdown's own delimiter rules --------------------------------------------------------
#
# A regex alternative parsed `[label](dest)` but not Markdown. Each case below broke a different
# one of its grammar rules, and all five were reported in review; they are why link handling is a
# scanner (`_parse_markdown_destination`) rather than a pattern in the rule list.


def test_root_only_label_does_not_withhold_the_draft(guard):
    """Detection and replacement must agree that a root-only path is in scope.

    This is the worst failure of the five, because it is not a broken link but a LOST MESSAGE. With
    a `+` tail the pre-pass did not see `/var/` as a path-bearing label, so the link fell through
    to the bare-path arm. On the root-only form the redaction then left the match in place,
    `recover()` re-screened, found the same 0.95 finding and returned `action="withhold"` with no
    text at all -- one unredactable label silently costing the entire draft.
    """
    recovered = guard.recover("See [/var/](https://example.com/guide) for details.", surface="x")
    assert recovered.action == "send"
    assert recovered.text == "See [var](https://example.com/guide) for details."


def test_link_title_markup_survives_label_redaction(guard):
    """An optional title follows the destination and is not part of it.

    The regex could not parse `[x](url "title")`, so the whole link was replaced by the generic
    marker and the destination was discarded.
    """
    text = '[/var/log/syslog](https://example.com/guide "System logs")'
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == '[syslog](https://example.com/guide "System logs")'


@pytest.mark.parametrize(
    "text,expected",
    [
        (
            "[system log /var/log/syslog](https://example.com/guide)",
            "[system log syslog](https://example.com/guide)",
        ),
        (
            "[`/var/log/syslog`](https://example.com/guide)",
            "[`syslog`](https://example.com/guide)",
        ),
    ],
)
def test_label_that_merely_contains_a_path_keeps_its_prose_and_destination(guard, text, expected):
    """The label is rewritten in place, so surrounding prose and formatting survive.

    The regex branch recognised only a standalone path as a label. When it missed, the bare-path
    arm started inside the label and ran into the destination, publishing `[system log guide)`.
    """
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == expected


def test_balanced_parentheses_in_a_local_destination_are_part_of_it(guard):
    """A bare Markdown destination may contain balanced parentheses.

    Treating the first `)` as the terminator left the destination's tail stranded in the prose:
    `[the report](file:///var/reports/q3(2026).pdf)` published `the report.pdf)`.
    """
    recovered = guard.recover("[the report](file:///var/reports/q3(2026).pdf)", surface="x")
    assert recovered.action == "send"
    assert recovered.text == "the report"


def test_angle_bracketed_destination_may_contain_parentheses(guard):
    """An angle-bracketed destination runs to the matching `>`, parentheses included.

    Stopping at the first `)` left a stray `>` and an unbalanced paren in the published link.
    """
    text = "[/var/log/syslog](<https://example.com/docs(archive)/guide>)"
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == "[syslog](https://example.com/docs(archive)/guide)"


def test_bracketed_text_that_is_not_a_link_is_left_alone(guard):
    """A `[...]` with no destination after it is prose, and the path beside it still redacts."""
    recovered = guard.recover("See [brackets] and /var/log/x.txt here.", surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == "See [brackets] and x.txt here."


# --- 3c. a public destination must survive redaction intact ------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        (
            r"See [/var/log/syslog](https://example.com/syslog\(legacy) for details.",
            r"See [syslog](https://example.com/syslog\(legacy) for details.",
        ),
        (
            r"[/var/log/syslog](https://example.com/a\)b)",
            r"[syslog](https://example.com/a\)b)",
        ),
    ],
)
def test_escaped_parenthesis_in_a_destination_is_literal(guard, text, expected):
    """Markdown reads `\\(` as a literal, so it opens no group a later `)` must close.

    Counting an escaped delimiter as depth left the depth stuck above zero, so the scanner
    rejected a well-formed link and the pre-pass passed raw link syntax to the bare-path arm.
    That arm read label and destination as ONE filesystem path and published
    `[syslog\\(legacy)` -- the label consumed and the public URL destroyed.
    """
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == expected


def test_unescaped_balanced_parentheses_still_delimit_a_destination(guard):
    """The escape branch must not disturb the balanced-parenthesis rule it sits beside."""
    text = "See [/var/log/syslog](https://example.com/syslog(legacy)) for details."
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == "See [syslog](https://example.com/syslog(legacy)) for details."


@pytest.mark.parametrize(
    "text,expected",
    [
        (
            '[https://example.com/#/media/icons/logo.png](/var/reports/q3.pdf "/var/reports/q3.pdf")',
            "https://example.com/#/media/icons/logo.png",
        ),
        (
            "[https://example.com/var/guide](https://example.com/docs)",
            "[https://example.com/var/guide](https://example.com/docs)",
        ),
    ],
)
def test_a_public_url_in_a_label_is_published_verbatim(guard, text, expected):
    """A path-looking component of a public URL is part of that URL, not a local path.

    The pattern-list arm consumes a remote URL before considering a local path, which is why
    `https://example.com/media/icons/logo.png` is left alone in prose. The label matcher had no
    such branch, so the path arm bit INSIDE the URL and republished a DIFFERENT address:
    `https://example.com/#logo.png`. Removing a local destination must not rewrite the public
    address the author meant to link.
    """
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == expected


def test_a_label_mixing_a_public_url_and_a_local_path_redacts_only_the_path(guard):
    """Scanning around a URL must still find the leak beside it."""
    text = "[see https://example.com/var/doc and /var/log/syslog](https://example.com/guide)"
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == (
        "[see https://example.com/var/doc and syslog](https://example.com/guide)"
    )


# --- 4. file:// URLs: the false negative -------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        (
            "The report is at file:///home/alice/reports/q3.pdf today.",
            "The report is at q3.pdf today.",
        ),
        ("See <file:///var/log/syslog> now.", "See <syslog> now."),
        ("FILE:///home/bob/x.txt caps.", "x.txt caps."),
    ],
)
def test_file_url_path_is_a_local_path(guard, text, expected):
    """A `file://` URL's path IS a local path and must redact.

    This is the security half of the finding: `(?<!//)` rejected the slash after ANY `//`, so it
    suppressed this leak while skipping remote URLs, and `recover()` returned the account name and
    the whole directory tree unchanged. The scheme is consumed as part of the span so the whole
    reference is replaced together -- redacting the path alone left a malformed `file://q3.pdf`.
    """
    assert _path_hit(guard.check(text, surface="github-pr"))
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == expected


def test_file_url_to_a_bare_home_directory_hides_the_account_name(guard):
    """The `_HOME_ROOT_ONLY` leaf exception must survive the consumed scheme.

    `file:///home/alice` does not start with "/", so the home-root test fails against the raw span
    and `_basename_only` keeps the leaf -- publishing the account name, which is the exact leak the
    exception exists to stop. The scheme is stripped before that test.
    """
    recovered = guard.recover("file:///home/alice is the root.", surface="github-pr")
    assert recovered.text == "[local path] is the root."
    assert "alice" not in recovered.text
