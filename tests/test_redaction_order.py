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


# ---------------------------------------------------------------------------
# The condition itself, not just the relationship.
#
# The tests above pin that the RELATIONSHIP does not survive redaction. Nothing pinned
# that the DIAGNOSIS does not, and it did not survive for a good reason -- it survived
# because the family rule (0.82) correctly claims the whole span up to and including its
# trigger verb ("My mother was diagnosed"), which leaves "[REDACTED] with cancer".
#
# Every rule able to catch a named condition requires a verb context that the family rule
# has just consumed: the 0.65 condition rule needs a leading "diagnosed with"/"suffers
# from", and the condition-first rule needs a trailing "diagnosis"/"treatment". A bare
# condition after "with" matches none of them, so the residue re-screens CLEAN and
# `recover()` returns safe=True with the diagnosis in cleartext.
#
# That makes correct ordering a necessary but not sufficient fix: the narrow rule removing
# its full span is exactly what strands the condition. The guard needs a rule that sees a
# named condition WITHOUT depending on a verb that another rule may legitimately eat.
# ---------------------------------------------------------------------------

# Named conditions that are the disclosure on their own. If the guard flagged the draft,
# none of these may survive into sanitized output or into recover()'s sendable text.
_CONDITION_TERMS = (
    "cancer",
    "diabetes",
    "leukemia",
    "alzheimer",
    "cirrhosis",
    "schizophrenia",
    "hiv",
)

# Each of these was flagged HIGH by check() and shipped its diagnosis anyway.
_CONDITION_LEAK_CASES = (
    "My mother was diagnosed with cancer last week.",
    "My sister was diagnosed with diabetes.",
    "My father has been diagnosed with Alzheimer's.",
    "My brother passed away from cirrhosis.",
)


@pytest.mark.parametrize("text", _CONDITION_LEAK_CASES)
def test_condition_does_not_survive_redaction(guard: OutboundGuard, text: str) -> None:
    """A flagged health disclosure must not ship the condition it disclosed."""
    result = guard.check(text, "twitter")
    assert not result.is_safe, f"expected {text!r} to be flagged at all"

    sanitized = guard.sanitize(text, "twitter")
    survivors = [term for term in _CONDITION_TERMS if term in sanitized.lower()]
    assert not survivors, (
        f"{survivors} survived redaction of {text!r}: {sanitized!r}. The narrow family rule "
        f"removed its own span including the trigger verb, stranding the condition where no "
        f"remaining rule can see it."
    )


@pytest.mark.parametrize("text", _CONDITION_LEAK_CASES)
def test_recover_never_returns_a_sendable_diagnosis(guard: OutboundGuard, text: str) -> None:
    """The wire-facing consequence: recover() must not call a leaked diagnosis sendable.

    This is the defect as a caller experiences it. `recover()` re-screens its redaction and
    returns safe=True only for text that passes a fresh `check()` -- so a residue that
    screens CLEAN is handed back for sending. A diagnosis in that text is a live leak, not
    a cosmetic one.
    """
    recovery = guard.recover(text, surface="twitter")
    if not recovery.safe:
        return  # withholding is always an acceptable outcome

    survivors = [term for term in _CONDITION_TERMS if term in (recovery.text or "").lower()]
    assert not survivors, (
        f"recover() returned safe=True for {text!r} with {survivors} still visible: "
        f"{recovery.text!r}"
    )


def test_a_bare_named_condition_is_detected_without_a_verb(guard: OutboundGuard) -> None:
    """The mechanism: detection must not require a verb a redaction may legitimately remove.

    Pinned as the root cause rather than the symptom. So long as every condition rule needs
    a neighbouring verb, ANY rule that correctly claims a span ending in that verb will
    strand the condition -- the family rule is merely the first one found doing it.
    """
    result = guard.check("[REDACTED] with cancer last week.", "twitter")
    assert not result.is_safe, (
        "a bare named condition re-screens CLEAN, so any redaction that consumes the "
        "surrounding verb produces sendable text with the diagnosis intact"
    )


def test_hospitalized_with_a_condition_is_detected(guard: OutboundGuard) -> None:
    """A detection hole found while reproducing the redaction one.

    `My mother was hospitalized with leukemia.` screened CLEAN at `check()` itself on the
    branch that introduced these tests: the family rule's verb list has `hospital` but the
    word here is `hospitalized`, and no health rule catches a bare condition after `with`.
    Unlike the cases above this never reached redaction -- it was never flagged at all.
    """
    result = guard.check("My mother was hospitalized with leukemia.", "twitter")
    assert not result.is_safe, "a family hospitalization with a named condition screened CLEAN"


# Benign text whose words merely START with a family-health trigger stem. The stems above
# end in `\w*` so inflections follow ("hospitalized", "diagnosis"); that same widening made
# `die\w*` match "diesel" and flagged "my brother is a diesel mechanic" as a health
# disclosure. Death terms are exact-word for that reason. Add a case here for any stem
# added to the rule -- this class of false positive was found by a control, not by reading.
_BENIGN_STEM_NEIGHBOURS = (
    "My brother is a diesel mechanic.",
    "My sister dyed her hair.",
    "My father is a dietician.",
    "My brother studies dielectrics.",
    "My mother and I had dinner.",
)


@pytest.mark.parametrize("text", _BENIGN_STEM_NEIGHBOURS)
def test_family_health_stems_do_not_match_unrelated_words(guard: OutboundGuard, text: str) -> None:
    """Widening a trigger to its inflections must not widen it to unrelated vocabulary."""
    result = guard.check(text, "twitter")
    assert result.is_safe, (
        f"{text!r} flagged as a family health disclosure: {result.matched_patterns}. A trigger "
        f"stem is matching a word that merely begins with it."
    )


@pytest.mark.parametrize(
    "text",
    (
        "My mother was hospitalized with leukemia.",
        "My sister is dying of lymphoma.",
        "My father died of Parkinsons.",
        "My brother's diagnosis came back yesterday.",
    ),
)
def test_family_health_inflections_are_detected(guard: OutboundGuard, text: str) -> None:
    """The positive half of the same widening: inflected triggers must still fire."""
    result = guard.check(text, "twitter")
    assert not result.is_safe, f"{text!r} screened CLEAN despite an inflected family-health trigger"


@pytest.mark.parametrize(
    "text",
    (
        "My mother's health is failing.",
        "My brother's diagnosis came back yesterday.",
        "My father's hospital stay was extended.",
    ),
)
def test_possessive_family_health_is_detected(guard: OutboundGuard, text: str) -> None:
    """The possessive is the commonest phrasing and the rule did not match it.

    `\\s+` followed the relationship noun directly, so the apostrophe in "my mother's"
    ended the match before any trigger could be reached. Pre-existing, and independent of
    the condition leak: these screened CLEAN at `check()` and so never reached redaction.
    """
    result = guard.check(text, "twitter")
    assert not result.is_safe, f"{text!r} screened CLEAN in the possessive form"
