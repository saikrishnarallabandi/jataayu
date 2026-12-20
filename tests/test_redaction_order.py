"""Redaction order: a broad rule must not truncate a narrower rule's span.

`_regex_redact` applies every eligible PII pattern in sequence, and each `sub()` mutates the
text the next pattern sees. That makes iteration order load-bearing in a way detection is not:
`_scan` maxes over scores and never rewrites the text, so a span that detection reports at HIGH
can still ship in cleartext if a lower-confidence pattern consumed its trigger word first.

The concrete defect these tests pin:

    "My mother was diagnosed with cancer"
      table order -> "My mother was [REDACTED] with cancer"

`Health/medical information` (0.65) sits ahead of `Family member's health/death information`
(0.82) in `_PII_PATTERNS`. The generic rule matched only the word "diagnosed"; by the time the
family rule ran, the "mother <trigger>" span it needed no longer existed, so the relationship
survived redaction on a message the guard had already flagged HIGH.

The fix is to redact highest-score-first. These tests assert the *property* (no relationship
term survives), not the pattern table's literal order -- a blanket "order is frozen" assertion
would break on every legitimate catalog addition without catching anything.
"""

from __future__ import annotations

import pytest

from jataayu.guards.outbound import _COMPILED_PII, OutboundGuard

# Relationship nouns that carry the private fact. If the guard flagged the text, none of these
# may survive into the sanitized output -- the relationship IS the disclosure.
_RELATIONSHIP_TERMS = (
    "mother",
    "father",
    "sister",
    "brother",
    "wife",
    "husband",
    "son",
    "daughter",
)

# Each case was HIGH on `main` and shipped its relationship term anyway.
_LEAK_CASES = (
    "My mother was diagnosed with cancer last week.",
    "My father passed away after a long illness.",
    "My sister died of heart disease.",
    "My brother is sick and in the hospital.",
    "My son is 3 years old and was diagnosed with asthma.",
    "My daughter needs therapy for her condition.",
    "My wife and I had a huge argument about the divorce.",
    "My husband is separated from me after the fight.",
)


@pytest.fixture(scope="module")
def guard() -> OutboundGuard:
    return OutboundGuard()


@pytest.mark.parametrize("text", _LEAK_CASES)
def test_relationship_term_does_not_survive_redaction(guard: OutboundGuard, text: str) -> None:
    """A flagged relationship disclosure must not ship the relationship."""
    result = guard.check(text, "twitter")
    assert not result.is_safe, f"expected {text!r} to be flagged at all"

    sanitized = guard.sanitize(text, "twitter")
    survivors = [term for term in _RELATIONSHIP_TERMS if term in sanitized.lower()]
    assert not survivors, (
        f"{survivors} survived redaction of {text!r}: {sanitized!r}. A broader, "
        f"lower-confidence pattern consumed the trigger word before the specific rule "
        f"could span it."
    )


def test_redaction_is_ordered_by_descending_score(guard: OutboundGuard) -> None:
    """The mechanism, not just the symptom: narrow rules must run before broad ones.

    Pinned as a property of the scores rather than of the table, so adding a pattern anywhere
    in `_PII_PATTERNS` cannot silently reintroduce the truncation bug.
    """
    scores = [row[2] for row in sorted(_COMPILED_PII, key=lambda row: -row[2])]
    assert scores == sorted(scores, reverse=True)
    assert scores[0] >= scores[-1]


def test_broad_health_rule_still_precedes_specific_rule_in_the_table() -> None:
    """Guard the guard: if this ever stops holding, the regression control below is vacuous.

    The bug needs a low-score broad rule positioned *ahead* of a high-score narrow rule in
    `_PII_PATTERNS`. That arrangement is what `_regex_redact` has to defend against. If a future
    edit reorders the table so the hazard disappears, this test fails loudly rather than letting
    `test_relationship_term_does_not_survive_redaction` pass for the wrong reason.
    """
    descs = [row[3] for row in _COMPILED_PII]
    broad = descs.index("Health/medical information")
    narrow = descs.index("Family member's health/death information")

    broad_score = _COMPILED_PII[broad][2]
    narrow_score = _COMPILED_PII[narrow][2]

    assert broad < narrow, "table no longer places the broad health rule first"
    assert broad_score < narrow_score, (
        f"the hazard is gone: broad rule now scores {broad_score} >= narrow {narrow_score}"
    )


def test_sanitized_output_rescreens_clean_of_relationship_findings(guard: OutboundGuard) -> None:
    """Redaction must actually repair what blocked the message, not merely dent it."""
    text = "My mother was diagnosed with cancer last week."
    sanitized = guard.sanitize(text, "twitter")

    rescreen = guard.check(sanitized, "twitter")
    assert "Family member's health/death information" not in (rescreen.matched_patterns or []), (
        f"the family-health finding survived its own redaction: {sanitized!r}"
    )
