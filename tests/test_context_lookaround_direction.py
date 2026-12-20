"""Context lookarounds must not be direction-blind.

A pattern can use a lookaround two very different ways, and only one of them is a hazard:

* **Boundary assertion / value-side filter** — the lookaround constrains the characters
  *immediately* adjacent to the span. `(?<![\\w.-])`, `(?![\"']?[$])`, a placeholder-word
  rejection sitting right after `[:=]\\s*`. Direction is inherent to what it tests: the value
  follows the delimiter, so a value-side filter looks forward and nothing else would mean
  anything. These are correct by construction.

* **Context test** — the lookaround's body traverses arbitrary distance (`.*`) hunting for a
  keyword *somewhere* in the surrounding text. Direction here is an accident of where `re`
  evaluates the assertion, and `.*` inside a lookahead can only ever scan text that FOLLOWS the
  match. If the keyword legitimately appears on either side, a forward-only context test misses
  every input that puts it first.

CRED_002b was exactly that bug. `(?=.*aws|.*secret)` is evaluated at the end of the 40-char
match, so the canonical arrangement every AWS config file, SDK snippet and `.env` uses --

    aws_secret_access_key = wJalr...EYab

-- was the one arrangement that did not fire, while the rare trailing-context prose form did.
Detection and redaction failed together: nothing matched, so `matched_patterns` came back empty,
`_regex_redact` had nothing to strip, and a live 40-char secret shipped at CLEAN with no finding
for anyone to review.

These tests pin the sweep that followed. Two separate guarantees:

1. `test_no_rule_uses_a_direction_blind_context_test` is the **enforcement**. It scans all three
   catalogs mechanically, so a future rule that adds a bare one-directional `(?=.*keyword)` fails
   here instead of shipping a silent hole. It asserts the property -- "no `.*` context test lacks
   a both-sides form" -- not a rule inventory, so legitimate catalog growth does not break it.

2. The behavioural tests prove the classification empirically rather than by reading the regex.
   The one context test fires on both arrangements, and the value-side filters are shown to be
   correctly directional: a placeholder word on the far side does NOT suppress a real leak.

That second point is the part worth keeping. A sweep that only counted lookarounds would have
reported CRED_007 and CRED_011 as five-and-four-lookaround suspects; executing them shows their
direction is load-bearing and right.
"""

from __future__ import annotations

import re

import pytest

from jataayu.guards.outbound import (
    _CREDENTIAL_PATTERNS,
    _INTERNAL_CONTEXT_PATTERNS,
    _PII_PATTERNS,
    OutboundGuard,
    PrivacyConfig,
)

# A lookaround whose body can traverse arbitrary distance. `.*` is the tell: it is what turns an
# assertion about the adjacent character into a search of the whole surrounding string.
_CONTEXT_TEST = re.compile(r"\(\?<?[=!].{0,40}?\.\*")

# Any lookaround at all, context test or boundary assertion.
_ANY_LOOKAROUND = re.compile(r"\(\?<?[=!]")

_CATALOGS = (
    ("PII", _PII_PATTERNS),
    ("CRED", _CREDENTIAL_PATTERNS),
    ("INTERNAL", _INTERNAL_CONTEXT_PATTERNS),
)

# A 40-char run that satisfies CRED_002b's own charset and length constraints. Built from the
# pattern rather than from memory: an earlier probe round reported a false "detect-only" gap
# purely because a `/` had broken the run to 39 characters.
_AWS_SECRET = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYa"[:39] + "b"


@pytest.fixture
def guard() -> OutboundGuard:
    return OutboundGuard(PrivacyConfig())


def _fires(guard: OutboundGuard, text: str) -> bool:
    """Did anything in the catalog match? Through the public API, not the pattern table.

    An empty `matched_patterns` is the signature of the CRED_002b failure mode, so the check
    deliberately goes through `check()` and reads the verdict a caller would see.
    """
    return guard.check(text, "twitter").risk_score > 0.0


def test_no_rule_uses_a_direction_blind_context_test() -> None:
    """Enforcement: every `.*` context test must accept the keyword on either side.

    A rule may legitimately use a distant context test -- CRED_002b still does, and that `.*`
    lookahead is what keeps a bare 40-char run from firing. What it may not do is offer only the
    forward form. The both-sides shape is an alternation: one branch consuming a leading label,
    one branch with the trailing lookahead.

    The check is structural on purpose. A behavioural sweep cannot enumerate the arrangements a
    rule not yet written will mishandle, but it can insist that new rules declare both.
    """
    offenders = []

    for catalog, rules in _CATALOGS:
        for rule in rules:
            pattern = rule[0]
            rule_id = rule[4] if len(rule) > 4 else rule[3]

            if not _CONTEXT_TEST.search(pattern):
                continue

            # A both-sides rule alternates a leading-context branch against the trailing
            # lookahead branch, so the pattern carries a top-level `|` *and* text before the
            # lookaround that can match the label. A lone forward-only context test does not.
            before_lookaround = pattern[: _CONTEXT_TEST.search(pattern).start()]
            has_alternation = "|" in before_lookaround

            if not has_alternation:
                offenders.append(f"{catalog}/{rule_id}")

    assert not offenders, (
        "these rules use a `.*` context test with no leading-context branch, so the keyword "
        f"only counts when it FOLLOWS the match (the CRED_002b bug): {offenders}"
    )


def test_catalog_lookaround_inventory_is_small_and_known() -> None:
    """The sweep's scope, pinned so a silent catalog change is visible.

    Not a frozen rule list -- an assertion on the *shape* of the inventory. If a future rule adds
    a context test, the enforcement test above is what judges it; this one simply keeps the claim
    "only one rule in the catalog uses a distant context test" from quietly going stale.
    """
    context_tests = []
    for catalog, rules in _CATALOGS:
        for rule in rules:
            pattern = rule[0]
            rule_id = rule[4] if len(rule) > 4 else rule[3]
            if _CONTEXT_TEST.search(pattern):
                context_tests.append(f"{catalog}/{rule_id}")

    assert context_tests == ["CRED/CRED_002b"], (
        f"the set of distant context tests changed: {context_tests}. Each new entry needs a "
        "both-sides form and a behavioural test proving both arrangements fire."
    )


@pytest.mark.parametrize(
    ("label", "text"),
    [
        ("leading context (config/.env/SDK form)", f"aws_secret_access_key = {_AWS_SECRET}"),
        ("trailing context (prose form)", f"{_AWS_SECRET} is the aws key"),
    ],
)
def test_context_test_fires_on_both_arrangements(
    guard: OutboundGuard, label: str, text: str
) -> None:
    """The one context test in the catalog must not care which side the keyword is on.

    The leading form is the regression: it is what shipped CLEAN before the fix, and it is the
    arrangement real credentials actually appear in.
    """
    assert _fires(guard, text), f"{label}: a live 40-char secret did not fire -- {text!r}"


def test_context_test_still_requires_context(guard: OutboundGuard) -> None:
    """The false-positive guard the rule's 0.85 score depends on.

    Both-sides matching must not become "any 40-char run is a secret". A bare base64-ish token
    with no `aws`/`secret` anywhere is how plenty of benign content looks.
    """
    assert not _fires(guard, f"value: {_AWS_SECRET}"), (
        "a 40-char run with no aws/secret context anywhere now fires; the false-positive guard "
        "that justifies this rule's score is gone"
    )


@pytest.mark.parametrize(
    ("label", "leak", "placeholder_elsewhere"),
    [
        (
            "CRED_007 hardcoded password",
            "password = Tr0ub4dor&3xKq",
            "PLACEHOLDER password = Tr0ub4dor&3xKq",
        ),
        (
            "CRED_011 shell export",
            "export API_KEY=A1b2C3d4E5f6G7h8i9",
            "# CHANGEME\nexport API_KEY=A1b2C3d4E5f6G7h8i9",
        ),
    ],
)
def test_value_side_filters_are_correctly_directional(
    guard: OutboundGuard, label: str, leak: str, placeholder_elsewhere: str
) -> None:
    """A placeholder word on the far side must not suppress a real leak.

    This is the inverse of CRED_002b and the reason these rules are not defects despite carrying
    five and four lookaheads each. Their assertions test the *value*, which by construction
    follows the delimiter. Looking only forward is not a blind spot here -- it is the point.

    If one of these were direction-blind in the hazardous sense, a placeholder word appearing
    anywhere nearby would exempt the line, and a real secret would ship.
    """
    assert _fires(guard, leak), f"{label}: real literal did not fire -- {leak!r}"
    assert _fires(guard, placeholder_elsewhere), (
        f"{label}: a placeholder word elsewhere in the text suppressed a real leak -- "
        f"{placeholder_elsewhere!r}"
    )


@pytest.mark.parametrize(
    ("label", "placeholder_value"),
    [
        ("CRED_007 hardcoded password", "password = CHANGEME_NOW"),
        ("CRED_011 shell export", "export API_KEY=CHANGEME"),
    ],
)
def test_value_side_filters_still_exempt_placeholder_values(
    guard: OutboundGuard, label: str, placeholder_value: str
) -> None:
    """The exemption these filters exist for, pinned alongside the leak case.

    Documentation, templates and config samples are *supposed* to write this line. Asserting the
    leak case alone would pass just as well with the lookaheads deleted entirely.
    """
    assert not _fires(guard, placeholder_value), (
        f"{label}: a placeholder value now fires, which is the false positive the value-side "
        f"filters were added to prevent -- {placeholder_value!r}"
    )
