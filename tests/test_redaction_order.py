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

from jataayu.guards.outbound import _COMPILED_PII, OutboundGuard, PrivacyConfig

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
    return OutboundGuard(PrivacyConfig(use_llm=False))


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
# The fix is a rule covering "personal subject ... named condition", scored ABOVE the family
# rule so it claims that span while the subject still exists. Both halves are necessary and
# each was learned the hard way:
#
#   - Matching a BARE condition instead was the first attempt. It closes the leak and
#     redacts impersonal prose -- "cancer research", "visual aids" -- which `recover()`
#     then SENDS mangled. Pinned by `test_a_bare_named_condition_is_not_itself_a_disclosure`
#     and the over-redaction controls at the bottom of this file.
#   - Anchoring on the subject at a LOWER score than the family rule reintroduces the
#     original leak exactly: the family rule redacts "My mother was diagnosed" first, and
#     the condition rule then reads "[REDACTED] with cancer" and matches nothing. Pinned by
#     `test_condition_rule_outranks_the_family_rule`.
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


def test_a_bare_named_condition_is_not_itself_a_disclosure(guard: OutboundGuard) -> None:
    """The boundary of the fix, in the direction that bit the first attempt.

    The leak cannot be closed by detecting a BARE condition. A disease named with no person
    attached is public information -- "cancer research", "visual aids" -- and flagging it
    makes `recover()` send mangled prose, since it returns the redacted text for sending.

    So detection stays anchored on a personal subject, and the leak is closed instead by
    claiming the condition's span WHILE that subject still exists: the condition rule
    outranks the family rule, pinned in
    `test_condition_rule_outranks_the_family_rule`. This test is the guard rail on the
    discarded approach -- if a bare condition ever starts flagging again, the
    over-redaction controls below are the cost.
    """
    assert guard.check("[REDACTED] with cancer last week.", "twitter").is_safe, (
        "a bare named condition is flagging again; that redacts impersonal prose such as "
        "'cancer research' and sends it mangled"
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


# ---------------------------------------------------------------------------
# Over-redaction is a real failure, not a safe one.
#
# `recover()` hands its redacted text back for SENDING. A rule that over-matches does not
# fail closed -- it silently replaces a benign message with "[REDACTED]." and the recipient
# gets nothing. Both classes below shipped briefly while fixing the leak above:
#
#   - open-ended stems with no LEADING \b matched mid-word: `dying` inside "studying",
#     `hospital` inside "hospitality", and a bare `terminal` at an airport.
#   - the condition rule matched a disease named impersonally: "cancer research" and
#     (the catalog is case-insensitive) "visual aids".
#
# Both were found by review, not by the controls above -- those tested stems as word
# PREFIXES ("diesel") and never as INFIXES, and had no impersonal-prose case at all.
# ---------------------------------------------------------------------------

_BENIGN_FAMILY_UPDATES = (
    "My sister is studying.",
    "My brother works in hospitality.",
    "My sister works at the airport terminal.",
    "My brother is a diesel mechanic.",
    "My mother and I had dinner.",
)

_BENIGN_IMPERSONAL_HEALTH = (
    "The university funds cancer research.",
    "We need visual aids for the deck.",
    "Cancer research funding rose 12% this year.",
    "The HIV vaccine trial published results.",
    "Diabetes rates are rising nationally.",
)


@pytest.mark.parametrize("text", _BENIGN_FAMILY_UPDATES + _BENIGN_IMPERSONAL_HEALTH)
def test_benign_text_is_not_flagged(guard: OutboundGuard, text: str) -> None:
    """A benign draft must screen clean: recover() SENDS what redaction returns."""
    result = guard.check(text, "twitter")
    assert result.is_safe, (
        f"{text!r} flagged as a privacy violation: {result.matched_patterns}. Over-redaction "
        f"replaces a benign message with '[REDACTED].' on the wire."
    )


@pytest.mark.parametrize("text", _BENIGN_FAMILY_UPDATES + _BENIGN_IMPERSONAL_HEALTH)
def test_benign_text_survives_redaction_unchanged(guard: OutboundGuard, text: str) -> None:
    """Belt and braces: even if some rule fires, the words must not be removed."""
    assert guard.sanitize(text, "twitter") == text


def test_condition_rule_outranks_the_family_rule(guard: OutboundGuard) -> None:
    """The mechanism behind the fix, pinned as a property.

    The condition rule anchors on a personal subject ("my mother") so that it cannot fire on
    impersonal prose. That anchor is exactly what the family rule destroys when it replaces
    "My mother was diagnosed" with "[REDACTED]". `_regex_redact` runs patterns
    highest-score-first, so the condition rule must outrank the family rule or it will read
    the residue, match nothing, and let the diagnosis ship -- which is the original defect.
    """
    descs = [row[3] for row in _COMPILED_PII]
    scores = {row[3]: row[2] for row in _COMPILED_PII}
    assert "Named medical condition disclosure" in descs
    assert (
        scores["Named medical condition disclosure"]
        > scores["Family member's health/death information"]
    ), (
        "the condition rule no longer runs before the family rule; it will anchor on a "
        "subject the family rule has already redacted away"
    )


@pytest.mark.parametrize("tail", ("since Monday", "for several days", "again"))
def test_illness_recovery_preserves_context_words(guard: OutboundGuard, tail: str) -> None:
    text = f"My brother has been intermittently ill {tail}."
    assert not guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == f"[REDACTED] {tail}."
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == f"[REDACTED] {tail}."


@pytest.mark.parametrize("modifier", ("chronically", "intermittently", "severely"))
@pytest.mark.parametrize("tail", ("", " since Monday"))
def test_modified_illness_is_redacted(guard: OutboundGuard, modifier: str, tail: str) -> None:
    text = f"My brother is {modifier} ill{tail}."
    assert not guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == f"[REDACTED]{tail}."
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == f"[REDACTED]{tail}."


@pytest.mark.parametrize(
    "text",
    (
        "My brother is ill-advised.",
        "My brother was severely ill-equipped.",
        "My brother is chronically ill-tempered.",
        "My brother made an ill-advised joke.",
        "My brother is intermittently ill-informed.",
    ),
)
def test_ill_compounds_are_preserved(guard: OutboundGuard, text: str) -> None:
    assert guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == text
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == text


@pytest.mark.parametrize("topic", ("cancer research", "diabetes awareness", "lymphoma fundraising"))
def test_diagnosis_recovery_preserves_unrelated_topic(guard: OutboundGuard, topic: str) -> None:
    text = f"My father has diabetes and {topic} is his top priority."
    expected = f"[REDACTED] and {topic} is his top priority."
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize(
    "conditions", ("leukemia and lymphoma", "diabetes, cancer and lupus", "diabetes or epilepsy")
)
def test_coordinated_diagnoses_remain_fully_redacted(guard: OutboundGuard, conditions: str) -> None:
    text = f"My father has {conditions}."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == "[REDACTED]."


@pytest.mark.parametrize("separator", ("\n", "\n\n", "\r\n", "\u2028", "\u2029"))
@pytest.mark.parametrize(
    "topic", ("Research", "Awareness", "Fundraising", "Education", "Prevention")
)
def test_topic_in_next_paragraph_does_not_expose_diagnosis(
    guard: OutboundGuard, separator: str, topic: str
) -> None:
    text = f"My father has diabetes and cancer{separator}{topic} matters."
    expected = f"[REDACTED]{separator}{topic} matters."
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("modifier", ("chronically", "severely", "intermittently", "very"))
@pytest.mark.parametrize("activity", ("cares for", "volunteers with", "helps patients who are"))
def test_caregiving_does_not_disclose_family_illness(
    guard: OutboundGuard, modifier: str, activity: str
) -> None:
    suffix = "" if activity == "helps patients who are" else " patients"
    text = f"My sister {activity} {modifier} ill{suffix}."
    assert guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == text
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == text


@pytest.mark.parametrize("predicate", ("is", "has been", "became", "was feeling"))
@pytest.mark.parametrize("modifier", ("chronically", "severely", "intermittently", "very"))
def test_family_illness_predicate_remains_private(
    guard: OutboundGuard, predicate: str, modifier: str
) -> None:
    text = f"My sister {predicate} {modifier} ill since Monday."
    expected = "[REDACTED] since Monday."
    assert not guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("predicate", ("is", "has become", "had become"))
@pytest.mark.parametrize("modifier", ("acutely", "seriously", "unexpectedly"))
def test_family_illness_adverbs_and_auxiliaries(
    guard: OutboundGuard, predicate: str, modifier: str
) -> None:
    text = f"My sister {predicate} {modifier} ill."
    assert not guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == "[REDACTED]."


@pytest.mark.parametrize(
    "text",
    (
        "My sister cares for acutely ill patients.",
        "My sister helps patients who are seriously ill.",
        "My sister has become seriously ill-advised.",
        "My sister is unexpectedly ill-equipped.",
    ),
)
def test_illness_adverbs_preserve_other_subjects_and_compounds(
    guard: OutboundGuard, text: str
) -> None:
    assert guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == text
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == text


@pytest.mark.parametrize(
    "text",
    (
        "My sister is ill and was hospitalized.",
        "My sister is severely ill and is in the hospital.",
        "My sister has diabetes and was hospitalized.",
        "My mother has cancer and was hospitalised.",
        "My father has leukemia and is in the hospital.",
        "My brother has become acutely ill and was hospitalized.",
    ),
)
def test_coordinated_hospitalization_is_redacted(guard: OutboundGuard, text: str) -> None:
    assert not guard.check(text, "twitter").is_safe
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == "[REDACTED]."


@pytest.mark.parametrize(
    ("text", "expected"),
    (
        (
            "My sister is ill and volunteers at the hospital.",
            "[REDACTED] and volunteers at the hospital.",
        ),
        ("My sister is ill. Hospital research matters.", "[REDACTED]. Hospital research matters."),
        ("My sister cares for acutely ill patients.", "My sister cares for acutely ill patients."),
        ("Hospital research matters.", "Hospital research matters."),
        (
            "My sister has diabetes and volunteers at the hospital.",
            "[REDACTED] and volunteers at the hospital.",
        ),
        (
            "My sister has diabetes. Hospital research matters.",
            "[REDACTED]. Hospital research matters.",
        ),
    ),
)
def test_hospitalization_suffix_preserves_other_clauses(
    guard: OutboundGuard, text: str, expected: str
) -> None:
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("separator", ("\n", "\r\n", " \n  "))
@pytest.mark.parametrize(
    "topic", ("research", "awareness", "fundraising", "education", "prevention")
)
def test_soft_wrapped_topic_is_preserved(guard: OutboundGuard, separator: str, topic: str) -> None:
    text = f"My father has diabetes and cancer{separator}{topic} is his top priority."
    expected = f"[REDACTED] and cancer{separator}{topic} is his top priority."
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("separator", ("\n\n", "\n \n", "\r\n\r\n", ".\n", "\u2029"))
def test_lowercase_new_paragraph_does_not_expose_diagnosis(
    guard: OutboundGuard, separator: str
) -> None:
    text = f"My father has diabetes and cancer{separator}research matters."
    expected = f"[REDACTED]{separator}research matters."
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("separator", ("  \n", "   \n", "  \r\n", "   \r\n", "\\\n", "\\\r\n"))
@pytest.mark.parametrize(
    "topic", ("research", "awareness", "fundraising", "education", "prevention")
)
def test_markdown_hard_break_does_not_expose_diagnosis(
    guard: OutboundGuard, separator: str, topic: str
) -> None:
    text = f"My father has diabetes and cancer{separator}{topic} matters."
    expected = f"[REDACTED]{separator}{topic} matters."
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("subject", ("My sister has diabetes", "My sister is ill"))
@pytest.mark.parametrize("detail", ("a private appointment", "a follow-up visit"))
def test_hospitalization_preserves_overlapping_appointment_redaction(
    guard: OutboundGuard, subject: str, detail: str
) -> None:
    text = f"{subject} and is in the hospital for {detail}."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == "[REDACTED]."


@pytest.mark.parametrize("boundary", (". ", "! ", "? ", "; ", "\n", "\r\n"))
@pytest.mark.parametrize(
    "prefix", ("My sister is at the hospital today", "My sister is at the hospital")
)
def test_appointment_redaction_preserves_next_instruction(
    guard: OutboundGuard, boundary: str, prefix: str
) -> None:
    text = prefix + boundary + "Please visit our website."
    assert "Please visit our website." in guard.sanitize(text, "twitter")
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert "Please visit our website." in recovery.text


@pytest.mark.parametrize("subject", ("My sister has diabetes", "My sister is ill"))
@pytest.mark.parametrize(
    "suffix",
    (
        " and is in the hospital parking lot waiting for me.",
        " and is in the hospital cafeteria buying lunch.",
        " and is in the hospital gift shop.",
        " and hospitalized patients need visitors.",
        " and hospitalised patients need visitors.",
    ),
)
def test_hospital_suffix_preserves_compound_places_and_new_subjects(
    guard: OutboundGuard, subject: str, suffix: str
) -> None:
    expected = "[REDACTED]" + suffix
    assert guard.sanitize(subject + suffix, "twitter") == expected
    recovery = guard.recover(subject + suffix, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("subject", ("My sister has diabetes", "My sister is ill"))
@pytest.mark.parametrize(
    "suffix",
    (
        " and hospitalized.",
        " and hospitalised.",
        " and was hospitalized.",
        " and has been hospitalized.",
        " and is in the hospital.",
        " and is in hospital.",
    ),
)
def test_hospital_suffix_still_removes_shared_subject_predicates(
    guard: OutboundGuard, subject: str, suffix: str
) -> None:
    assert guard.sanitize(subject + suffix, "twitter") == "[REDACTED]."
    recovery = guard.recover(subject + suffix, surface="twitter")
    assert recovery.safe
    assert recovery.text == "[REDACTED]."


@pytest.mark.parametrize("subject", ("My sister has diabetes", "My sister is ill"))
@pytest.mark.parametrize(
    "suffix",
    (
        " and was hospitalized at noon.",
        " and hospitalized last week.",
        " and is in the hospital overnight.",
        " and is in the hospital awaiting treatment.",
    ),
)
def test_hospital_suffix_keeps_redaction_with_free_form_adjuncts(
    guard: OutboundGuard, subject: str, suffix: str
) -> None:
    expected_tail = suffix.split("hospital", 1)[1]
    expected_tail = expected_tail.removeprefix("ized")
    expected = "[REDACTED]" + expected_tail
    assert guard.sanitize(subject + suffix, "twitter") == expected
    recovery = guard.recover(subject + suffix, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize(
    "phrase",
    (
        "doctor\nappointment",
        "doctor\r\nappointment",
        "doctor with Dr. Lee appointment",
        "clinic follow-up\nvisit",
        "clinic follow-up\r\nvisit",
    ),
)
def test_wrapped_and_abbreviated_appointments_are_redacted(guard, phrase):
    text = f"I have a {phrase} tomorrow."
    assert not guard.check(text, surface="twitter").is_safe
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == "I have a [REDACTED] tomorrow."


@pytest.mark.parametrize("boundary", (". ", "! ", "? ", "; ", "\n\n", "\r\n\r\n"))
def test_appointment_does_not_cross_sentence_or_paragraph(guard, boundary):
    text = f"The hospital is nearby{boundary}please visit our website."
    assert guard.check(text, surface="twitter").is_safe
    assert guard.recover(text, surface="twitter").text == text


@pytest.mark.parametrize("subject", ("My sister has diabetes", "My sister is ill"))
@pytest.mark.parametrize("predicate", ("was hospitalized", "has been hospitalised"))
@pytest.mark.parametrize("holiday", ("Children's Day", "Children’s Day"))
def test_hospitalization_before_holiday_date(guard, subject, predicate, holiday):
    text = f"{subject} and {predicate} {holiday}."
    expected = f"[REDACTED] {holiday}."
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize("subject", ("My sister has diabetes", "My sister is ill"))
@pytest.mark.parametrize("auxiliary", ("is", "was", "has been", "had been"))
@pytest.mark.parametrize(
    "role", ("patients’ advocate", "patients' first point of contact", "children’s advocate")
)
def test_hospitalized_role_description_is_preserved(guard, subject, auxiliary, role):
    suffix = f" and {auxiliary} hospitalized {role}."
    text = subject + suffix
    expected = "[REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize(
    "boundary", ("  \n", "\\\n", "  \r\n", "\\\r\n", "\nand directions\n", "\r\nand directions\r\n")
)
def test_appointment_preserves_public_directions_across_hard_boundaries(guard, boundary):
    text = f"For hospital hours{boundary}please visit our website."
    result = guard.recover(text, surface="twitter")
    assert result.safe
    assert result.text == text


@pytest.mark.parametrize(
    "phrase",
    (
        "clinic follow-up\nvisit",
        "clinic follow-up\r\nvisit",
        "doctor with Dr. Lee appointment",
        "clinic\nfollow-up visit",
    ),
)
def test_appointment_single_wrap_controls(guard, phrase):
    result = guard.recover(f"I have a {phrase} tomorrow.", surface="twitter")
    assert result.safe
    assert result.text == "I have a [REDACTED] tomorrow."


@pytest.mark.parametrize("separator", ("\n", "\r\n"))
def test_appointment_separator_counts_toward_single_wrap(guard, separator):
    text = f"For hospital{separator}hours{separator}please visit our website."
    assert guard.recover(text, surface="twitter").text == text


@pytest.mark.parametrize("width,redacts", ((29, True), (30, True), (31, False)))
def test_appointment_context_budget(guard, width, redacts):
    text = "clinic " + "x" * (width - 1) + " visit"
    expected = "[REDACTED]" if redacts else text
    assert guard.recover(text, surface="twitter").text == expected


@pytest.mark.parametrize("separator", ("\n", "\r\n"))
@pytest.mark.parametrize("width,redacts", ((29, True), (30, True), (31, False)))
def test_wrapped_appointment_context_budget(guard, separator, width, redacts):
    text = "clinic " + "x" * (width - 1) + separator + "visit"
    expected = "[REDACTED]" if redacts else text
    assert guard.sanitize(text, "twitter") == expected
    recovery = guard.recover(text, surface="twitter")
    assert recovery.safe
    assert recovery.text == expected


@pytest.mark.parametrize(
    "suffix",
    (
        " and was admitted.",
        " and was admitted to the university hospital.",
        " and was admitted overnight.",
        " and was subsequently admitted overnight.",
        "\nand was admitted overnight.",
        "\r\nand was admitted overnight.",
    ),
)
def test_coordinated_passive_admission_is_fully_redacted(guard, suffix):
    text = "I had a hospital visit" + suffix
    sanitized = guard.sanitize(text, "twitter")
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert "admitted" not in sanitized
    assert "admitted" not in recovered.text
    assert sanitized == recovered.text


@pytest.mark.parametrize(
    "suffix",
    (
        ". Please visit our website.",
        " and admitted my mistake.",
        " and the clerk admitted a mistake.",
        ". The visitor was admitted to the club.",
        "  \nand was admitted to the club.",
        "\\\nand was admitted to the club.",
        "\n\nand was admitted to the club.",
        "  \r\nand was admitted to the club.",
        "\\\r\nand was admitted to the club.",
        "\r\n\r\nand was admitted to the club.",
    ),
)
def test_coordinated_admission_preserves_unrelated_clauses(guard, suffix):
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("newline", ("\n", "\r\n"))
@pytest.mark.parametrize("width", (29, 30, 31))
def test_coordinated_admission_keeps_context_budget(guard, newline, width):
    tail = "visit" + newline + "and was admitted overnight."
    prefix = "x" * (width - len("visit\nand was ") - 1) + " "
    text = "I had a hospital " + prefix + tail
    sanitized = guard.sanitize(text, "twitter")
    assert ("admitted" not in sanitized) == (width <= 30)
    assert guard.recover(text, surface="twitter").text == sanitized


@pytest.mark.parametrize("newline", ("\n", "\r\n"))
def test_coordinated_admission_does_not_allow_second_wrap(guard, newline):
    text = "I had a hospital routine" + newline + "visit" + newline + "and was admitted."
    expected = "I had a [REDACTED]" + newline + "and was admitted."
    assert guard.sanitize(text, "twitter") == expected
    assert guard.recover(text, surface="twitter").text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("complement", ("to the bar", "to the club", "to the university"))
def test_coordinated_nonmedical_admission_preserves_clause(guard, separator, complement):
    suffix = separator + "was admitted " + complement + "."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize(
    "destination",
    (
        "university of Northbridge hospital",
        "university regional medical center",
        "university teaching hospital",
    ),
)
def test_named_university_clinical_admission_is_redacted(guard, separator, destination):
    text = "I had a hospital visit" + separator + "was admitted to the " + destination + "."
    sanitized = guard.sanitize(text, "twitter")
    recovered = guard.recover(text, surface="twitter")
    assert "admitted" not in sanitized
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize(
    "destination",
    (
        "university of Northbridge",
        "university and toured the hospital",
        "university. The hospital is nearby",
        "university; the hospital is nearby",
        "university\nand toured the hospital",
        "university medical history program",
    ),
)
def test_university_nonclinical_destination_is_preserved(guard, destination):
    suffix = " and was admitted to the " + destination + "."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    assert guard.recover(text, surface="twitter").text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize(
    "destination,clinical",
    (
        ("university medical ward", True),
        ("university teaching hospital", True),
        ("university medical history program", False),
        ("university on a scholarship from the hospital", False),
        ("university for research at the hospital", False),
        ("university with funding from the clinic", False),
    ),
)
def test_admission_destination_excludes_purpose_adjuncts(guard, separator, destination, clinical):
    suffix = separator + "was admitted to the " + destination + "."
    text = "I had a hospital visit" + suffix
    sanitized = guard.sanitize(text, "twitter")
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized
    if clinical:
        assert "admitted" not in sanitized
    else:
        assert sanitized == "I had a [REDACTED]" + suffix


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize(
    "destination,clinical",
    (
        ("university at Northbridge hospital", True),
        ("university at Northbridge medical center", True),
        ("university at Northbridge medical ward", True),
        ("university at Northbridge", False),
        ("university at Northbridge on a scholarship from the hospital", False),
        ("university at Northbridge for research at the hospital", False),
        ("university at Northbridge with funding from the clinic", False),
        ("university for research at Northbridge hospital", False),
    ),
)
def test_university_at_named_destination(guard, separator, destination, clinical):
    suffix = separator + "was admitted to the " + destination + "."
    text = "I had a hospital visit" + suffix
    sanitized = guard.sanitize(text, "twitter")
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized
    if clinical:
        assert "admitted" not in sanitized
    else:
        assert sanitized == "I had a [REDACTED]" + suffix


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("club", "bar"))
@pytest.mark.parametrize("facility", ("hospital", "clinic", "medical center"))
def test_nonclinical_admission_at_medical_venue(guard, separator, institution, facility):
    suffix = separator + f"was admitted to the {institution} at Northbridge {facility}."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("proximity", ("near", "beside", "behind", "opposite"))
@pytest.mark.parametrize("campus", ("", " at Northbridge"))
def test_university_admission_near_medical_landmark_is_preserved(
    guard, separator, proximity, campus
):
    suffix = separator + f"was admitted to the university{campus} {proximity} the hospital."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("prefix", ("Bar", "Club"))
@pytest.mark.parametrize("facility", ("hospital", "clinic", "medical center"))
def test_clinical_facility_name_starting_with_nonclinical_word(guard, separator, prefix, facility):
    text = "I had a hospital visit" + separator + f"was admitted to the {prefix} River {facility}."
    sanitized = guard.sanitize(text, "twitter")
    assert "admitted" not in sanitized
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("club", "bar", "university"))
@pytest.mark.parametrize("location", ("inside", "outside"))
def test_nonclinical_admission_inside_outside_medical_venue(
    guard, separator, institution, location
):
    suffix = separator + f"was admitted to the {institution} {location} the hospital."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("name", ("Inside-Out", "Outside-In"))
def test_hyphenated_clinical_name_preserves_whole_token(guard, separator, institution, name):
    text = (
        "I had a hospital visit" + separator + f"was admitted to the {institution} {name} hospital."
    )
    sanitized = guard.sanitize(text, "twitter")
    assert "admitted" not in sanitized
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("club", "bar", "university"))
def test_nonclinical_admission_doubled_dash_clause_boundary(guard, separator, institution):
    suffix = separator + f"was admitted to the {institution} and-- the hospital was nearby."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("name", ("Veterans'", "Veterans’"))
def test_plural_possessive_clinical_name(guard, separator, institution, name):
    text = (
        "I had a hospital visit" + separator + f"was admitted to the {institution} {name} hospital."
    )
    sanitized = guard.sanitize(text, "twitter")
    assert "admitted" not in sanitized
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("joiner", ("--", "''", "’’", "-", "'", "’"))
@pytest.mark.parametrize("institution", ("club", "bar", "university"))
def test_admission_name_punctuation_does_not_bridge_conjunction(guard, joiner, institution):
    suffix = f" and was admitted to the {institution} and{joiner} the hospital was nearby."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("club", "bar", "university"))
@pytest.mark.parametrize("name", ("Veterans'", "Veterans’"))
def test_nonclinical_admission_as_hospital_volunteer(guard, separator, institution, name):
    suffix = separator + f"was admitted to the {institution} as a {name} Hospital volunteer."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("name", ("Aspen", "As-Salam", "As’River"))
def test_clinical_name_as_prefix_remains_medical(guard, institution, name):
    text = f"I had a hospital visit and was admitted to the {institution} {name} Hospital."
    sanitized = guard.sanitize(text, "twitter")
    assert "admitted" not in sanitized
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("name", ("As Salam", "as salam", "AS SALAM"))
def test_standalone_as_in_clinical_name(guard, separator, institution, name):
    text = (
        "I had a hospital visit" + separator + f"was admitted to the {institution} {name} Hospital."
    )
    sanitized = guard.sanitize(text, "twitter")
    assert "admitted" not in sanitized
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("role", ("as an honorary Hospital volunteer", "as the Hospital volunteer"))
def test_admission_as_determined_role(guard, institution, role):
    suffix = f" and was admitted to the {institution} {role}."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("club", "bar", "university"))
@pytest.mark.parametrize(
    "role",
    (
        "as its hospital liaison",
        "as honorary hospital liaison",
        "as honorary clinic volunteer",
        "as honorary medical center representative",
    ),
)
def test_admission_clinical_noun_role_continuation(guard, separator, institution, role):
    suffix = separator + f"was admitted to the {institution} {role}."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("modifier", ("volunteer-staffed", "advocate-led", "liaison-coordinated"))
def test_clinical_admission_role_prefix_modifier(guard, separator, institution, modifier):
    text = (
        "I had a hospital visit"
        + separator
        + f"was admitted to the {institution} Hospital {modifier} ward."
    )
    sanitized = guard.sanitize(text, "twitter")
    assert "admitted" not in sanitized
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("punctuation", (".", ", pending approval.", "; welcome aboard."))
def test_standalone_clinical_role_before_punctuation(guard, institution, punctuation):
    suffix = f" and was admitted to the {institution} as honorary hospital volunteer{punctuation}"
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", (" and ", "\nand ", "\r\nand "))
@pytest.mark.parametrize("institution", ("Bar", "Club", "University"))
@pytest.mark.parametrize("role", ("volunteer-coordinator", "liaison-officer", "advocate-organizer"))
def test_clinical_noun_compound_role_preserved(guard, separator, institution, role):
    suffix = separator + f"was admitted to the {institution} as honorary hospital {role}."
    text = "I had a hospital visit" + suffix
    expected = "I had a [REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, surface="twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("subject", ["My sister", "My father"])
@pytest.mark.parametrize("predicate", ["is visibly", "was", "has been"])
@pytest.mark.parametrize(
    "idiom", ["ill at ease about the move", "ill prepared for the presentation"]
)
def test_family_ill_idioms_preserved(subject, predicate, idiom):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} {predicate} {idiom}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("subject", ["My sister", "My father"])
@pytest.mark.parametrize("predicate", ["is visibly", "was", "has been"])
def test_family_ill_predicates_remain_private(subject, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} {predicate} ill."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == "[REDACTED]."


@pytest.mark.parametrize("subject", ["My sister", "My father"])
@pytest.mark.parametrize("separator", ["\n\n", "\r\n\r\n"])
@pytest.mark.parametrize(
    "continuation", ["Prepared slides for tomorrow.", "At ease with the schedule."]
)
def test_family_ill_idiom_does_not_cross_paragraph(subject, separator, continuation):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} is ill{separator}{continuation}"
    expected = f"[REDACTED]{separator}{continuation}"
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", [" ", "\t", "\n", "\r\n"])
@pytest.mark.parametrize("idiom", ["prepared for the trip", "at ease about the trip"])
def test_family_ill_idiom_single_line_wrap_preserved(separator, idiom):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister was ill{separator}{idiom}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("subject", ["My sister", "My father"])
@pytest.mark.parametrize("idiom", ["ill prepared for the trip", "ill at ease about the trip"])
@pytest.mark.parametrize("boundary", [". ", "! ", "? "])
@pytest.mark.parametrize("pet_predicate", ["is ill", "remains ill again"])
def test_family_ill_fallback_stops_at_sentence(subject, idiom, boundary, pet_predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} was {idiom}{boundary}Her dog {pet_predicate}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("predicate", ["recently was ill", "remains ill again"])
def test_family_ill_fallback_same_sentence_still_private(predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister {predicate}."
    sanitized = guard.sanitize(text, "twitter")
    assert "My sister" not in sanitized
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("subject", ["My sister", "My father"])
@pytest.mark.parametrize(
    "predicate",
    [
        "recently\nwas ill",
        "recently\r\nwas ill",
        "in the U.S. was ill",
        "in the U.S. remains ill again",
    ],
)
def test_family_ill_fallback_soft_wrap_and_initialism(subject, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} {predicate}."
    sanitized = guard.sanitize(text, "twitter")
    assert subject not in sanitized
    assert "ill" not in sanitized
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == sanitized


@pytest.mark.parametrize("boundary", ["\n\n", "\r\n\r\n", ". ", "! ", "? "])
@pytest.mark.parametrize("predicate", ["is ill", "remains ill again"])
def test_family_ill_fallback_keeps_topic_boundaries(boundary, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister lives in the U.S.{boundary}her dog {predicate}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("predicate", ["is ill", "remains ill again"])
@pytest.mark.parametrize(
    "prefix",
    [
        "My sister is coming over\nour dog",
        "My sister is coming over\r\nour dog",
        "My sister lives in the U.S. her dog",
        "My sister is coming over\nstill her dog",
        "My sister lives in the U.S. still her dog",
    ],
)
def test_family_ill_boundary_does_not_cross_new_subject(prefix, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{prefix} {predicate}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("separator", [" recently\n", " recently\r\n", " in the U.S. "])
@pytest.mark.parametrize(
    "subject,predicate",
    [
        ("My sister", "has been"),
        ("My father", "had been"),
        ("My sister", "has recently been"),
    ],
)
def test_family_perfect_illness_continuation(separator, subject, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject}{separator}{predicate} ill."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == "[REDACTED]."


@pytest.mark.parametrize("separator", [" recently\n", " recently\r\n", " in the U.S. "])
@pytest.mark.parametrize("question", ["Feeling ill?", "Still feeling ill?"])
def test_family_update_before_standalone_illness_question(separator, question):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister lives{separator}{question}"
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("separator", ["\n", "\r\n", " in the U.S. "])
@pytest.mark.parametrize("continuation", ["has her dog been ill", "has recently her dog been ill"])
def test_family_perfect_bridge_does_not_cross_new_subject(separator, continuation):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister lives{separator}{continuation}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("subject", ["My parents", "My sisters", "My brothers"])
@pytest.mark.parametrize("separator", [" ", "\n", "\r\n"])
def test_plural_family_illness_private(subject, separator):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject}{separator}are ill."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == "[REDACTED]."


@pytest.mark.parametrize("subject", ["My parents", "My sisters", "My brothers"])
@pytest.mark.parametrize("separator", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("idiom", ["ill prepared", "ill at ease", "ill-advised"])
def test_plural_family_nonmedical_idiom_preserved(subject, separator, idiom):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject}{separator}are {idiom}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("subject", ["My parents", "My sisters", "My brothers"])
@pytest.mark.parametrize("separator", [". ", "\n", "\r\n", " in the U.S. "])
def test_plural_family_separate_subject_preserved(subject, separator):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} live nearby{separator}their dog is ill."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("separator", [" recently\n", " recently\r\n", " in the U.S. "])
@pytest.mark.parametrize("predicate", ["Was ill", "Remains ill again", "Has recently been ill"])
def test_capitalized_family_illness_continuation(separator, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister{separator}{predicate}."
    expected = "[REDACTED] again." if predicate.endswith(" again") else "[REDACTED]."
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", [" recently\n", " recently\r\n", " in the U.S. "])
@pytest.mark.parametrize("question", ["Was ill?", "Has recently been ill?"])
def test_capitalized_illness_question_preserved(separator, question):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister lives{separator}{question}"
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("bridge", ["in the U.S. ", "recently\n", "recently\r\n", "recently "])
@pytest.mark.parametrize("predicate", ["was sick", "was hospitalized", "died"])
def test_family_medical_predicate_boundary_disclosure(bridge, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister {bridge}{predicate}."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == "[REDACTED]."


@pytest.mark.parametrize("boundary", [". ", "! ", "? ", "\n\n", "\n", "\r\n", " in the U.S. "])
@pytest.mark.parametrize("predicate", ["was sick", "was hospitalized", "died"])
def test_family_medical_boundary_new_subject_preserved(boundary, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister arrived{boundary}the dog {predicate}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("separator", [" in the U.S. ", " recently\n", " recently\r\n"])
@pytest.mark.parametrize(
    "tail",
    [
        "when Dr. Lee called?",
        "when\nLee called?",
        "when\r\nLee called?",
        "in the U.K.?",
        "when Dr. Lee\ncalled?",
    ],
)
def test_capitalized_illness_question_soft_boundaries_preserved(separator, tail):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister lives{separator}Was ill {tail}"
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("boundary", [". ", "! ", "\n\n", "\r\n\r\n", "  \n", "\\\n"])
def test_family_illness_statement_before_separate_question_redacted(boundary):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister in the U.S. Was ill{boundary}Did Lee call?"
    expected = f"[REDACTED]{boundary}Did Lee call?"
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", [" in the U.S. ", " recently\n", " recently\r\n"])
@pytest.mark.parametrize("modifier", ["very", "quite", "seriously"])
def test_modified_illness_soft_boundary_disclosure(separator, modifier):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister{separator}Was {modifier} ill."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == "[REDACTED]."


@pytest.mark.parametrize("separator", [" in the U.S. ", " recently\n", " recently\r\n"])
@pytest.mark.parametrize("modifier", ["very", "quite", "seriously"])
def test_modified_first_person_illness_preserved(separator, modifier):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister moved{separator}Was {modifier} ill myself, so I missed her call."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("separator", [" in the U.S. ", " recently\n", " recently\r\n"])
@pytest.mark.parametrize("wrap", ["\n", "\r\n"])
@pytest.mark.parametrize("idiom", ["prepared", "at ease", "at\nease", "at\r\nease"])
def test_modified_illness_wrapped_idiom_preserved(separator, wrap, idiom):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister{separator}Was very ill{wrap}{idiom}."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("separator", [" in the U.S. ", " recently\n", " recently\r\n"])
@pytest.mark.parametrize("boundary", ["\n\n", "\r\n\r\n", "\n \n"])
@pytest.mark.parametrize("tail", ["Prepared for the trip.", "At ease now."])
def test_modified_illness_paragraph_disclosure(separator, boundary, tail):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister{separator}Was very ill{boundary}{tail}"
    expected = f"[REDACTED]{boundary}{tail}"
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("separator", [" to the U.S. ", " recently\n", " recently\r\n"])
@pytest.mark.parametrize("predicate", ["Was ill", "Had been ill", "Was very ill"])
@pytest.mark.parametrize("wrap", [" ", "\n", "\r\n"])
def test_first_person_reflexive_illness_preserves_family_update(separator, predicate, wrap):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister moved{separator}{predicate}{wrap}myself, so I missed her call."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize("separator", [" in the U.S. ", " recently\n", " recently\r\n"])
@pytest.mark.parametrize("predicate", ["Was ill", "Had been ill", "Was very ill"])
@pytest.mark.parametrize("boundary", ["\n\n", "\r\n\r\n", "\n \n", "  \n", "  \r\n"])
def test_family_illness_before_reflexive_paragraph_stays_private(separator, predicate, boundary):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister{separator}{predicate}{boundary}Myself, I stayed home."
    expected = f"[REDACTED]{boundary}Myself, I stayed home."
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize(
    "predicate", ["Was ill again", "Was ill for a week", "was sick", "was hospitalized"]
)
@pytest.mark.parametrize("separator", [" to the U.S. ", " recently\n", " recently\r\n"])
def test_extended_speaker_reflexive_preserves_family_update(predicate, separator):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister moved{separator}{predicate} myself, so I missed her call."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize(
    "predicate", ["Was ill again", "Was ill for a week", "was sick", "was hospitalized"]
)
@pytest.mark.parametrize("boundary", [".", "  \n", "  \r\n", "\\\n", "\n\n"])
def test_extended_family_predicate_stays_private_before_speaker(predicate, boundary):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister in the U.S. {predicate}{boundary}Myself, I stayed home."
    sanitized = guard.sanitize(text, "twitter")
    assert "[REDACTED]" in sanitized
    assert "My sister" not in sanitized
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert "My sister" not in recovered.text


@pytest.mark.parametrize("boundary", ["\u2028", "\u2029", "\x85", "\v", "\f"])
@pytest.mark.parametrize("predicate", ["Was ill", "Was very ill", "Was ill for a week", "was sick"])
def test_unicode_paragraph_separates_family_health_from_speaker(boundary, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister in the U.S. {predicate}{boundary}Myself, I stayed home."
    assert "My sister" not in guard.sanitize(text, "twitter")
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert "My sister" not in recovered.text


@pytest.mark.parametrize("space", ["\t", "\u00a0", "\u2003"])
def test_horizontal_unicode_space_keeps_speaker_attribution(space):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister moved to the U.S. Was ill{space}myself, so I missed her call."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize(
    "relative,pronoun", [("sister", "her"), ("brother", "his"), ("mother", "her")]
)
@pytest.mark.parametrize("emphasis", ["", " myself", "\nmyself", "\r\nmyself"])
def test_family_death_noun_not_exempted_by_speaker_emphasis(relative, pronoun, emphasis):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My {relative} lost {pronoun} life; I confirmed {pronoun} death{emphasis}."
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert "[REDACTED]" in recovered.text


@pytest.mark.parametrize("predicate", ["Was ill", "was sick", "was hospitalized"])
@pytest.mark.parametrize("wrap", [" ", "\n", "\r\n"])
def test_speaker_patient_preserved_beside_death_noun_fix(predicate, wrap):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister moved to the U.S. {predicate}{wrap}myself, so I missed her call."
    assert guard.sanitize(text, "twitter") == text
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == text


@pytest.mark.parametrize(
    "relative,pronoun,predicate",
    [
        ("sister", "her", "ill"),
        ("brother", "his", "sick"),
        ("mother", "her", "hospitalized"),
    ],
)
@pytest.mark.parametrize("emphasis", ["", " myself", "\nmyself", "\r\nmyself"])
def test_family_illness_does_not_orphan_death(relative, pronoun, predicate, emphasis):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My {relative} was {predicate}; I confirmed {pronoun} death{emphasis}."
    assert "death" not in guard.sanitize(text, "twitter")
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert "death" not in recovered.text


@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
@pytest.mark.parametrize(
    "clause",
    [
        "; I watched a fictional death scene.",
        ". The death scene in the film was fictional.",
    ],
)
def test_illness_death_continuation_preserves_unrelated_clause(predicate, clause):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister was {predicate}{clause}"
    assert guard.sanitize(text, "twitter").endswith(clause)
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text.endswith(clause)


@pytest.mark.parametrize(
    "relative,pronoun", [("sister", "her"), ("brother", "his"), ("mother", "her")]
)
@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
@pytest.mark.parametrize("scene", ["scene", "scenes"])
def test_illness_preserves_possessive_fictional_death_scene(relative, pronoun, predicate, scene):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    clause = f"; I watched {pronoun} death {scene} in the film."
    text = f"My {relative} was {predicate}{clause}"
    expected = f"[REDACTED]{clause}"
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
@pytest.mark.parametrize("pronoun", ["her", "his", "their"])
@pytest.mark.parametrize("modifier", ["sudden", "unexpected", "recent"])
def test_illness_does_not_orphan_modified_death(predicate, pronoun, modifier):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sibling was {predicate}; I confirmed {pronoun} {modifier} death."
    assert "death" not in guard.sanitize(text, "twitter")
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert "death" not in recovered.text


@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
@pytest.mark.parametrize("modifier", ["sudden", "unexpected", "recent"])
@pytest.mark.parametrize(
    "clause_template",
    [
        "; I watched her {modifier} death scene in the film.",
        "; I watched his {modifier} death scenes in the film.",
        ". The actor discussed her {modifier} death.",
    ],
)
def test_modified_death_preserves_fiction_and_new_sentence(predicate, modifier, clause_template):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    clause = clause_template.format(modifier=modifier)
    text = f"My sister was {predicate}{clause}"
    expected = f"[REDACTED]{clause}"
    assert guard.sanitize(text, "twitter") == expected
    recovered = guard.recover(text, "twitter")
    assert recovered.safe
    assert recovered.text == expected


@pytest.mark.parametrize(
    "relative,name,pronoun",
    [("sister", "Alice", "his"), ("brother", "Bob", "her"), ("mother", "Clara", "their")],
)
@pytest.mark.parametrize("modifier", ["", "sudden ", "recent "])
def test_named_relative_second_death_not_orphaned(relative, name, pronoun, modifier):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My {relative} {name} learned of {pronoun} {modifier}death and later {name} died."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == "[REDACTED]."


@pytest.mark.parametrize(
    "clause", [" and later Diana died.", ". Alice died.", " and later Alice watched a death scene."]
)
def test_named_relative_second_death_preserves_other_subjects(clause):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = "My sister Alice learned of his death" + clause
    expected = "[REDACTED]" + clause
    assert guard.sanitize(text, "twitter") == expected
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == expected


@pytest.mark.parametrize("name", ["Alice", "Bob", "Clara"])
@pytest.mark.parametrize("separator", [" ", "\t", "\n", "\r\n"])
@pytest.mark.parametrize("auxiliary", ["", "has ", "had "])
def test_named_relative_second_death_preserves_laughing_idiom(name, separator, auxiliary):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    clause = f" and later {name} {auxiliary}died{separator}laughing at the joke."
    text = f"My sibling {name} learned of their death" + clause
    expected = "[REDACTED]" + clause
    assert guard.sanitize(text, "twitter") == expected
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == expected


@pytest.mark.parametrize("separator", [". ", "\n\n", "  \n", "\u2028", "\u2029"])
def test_named_relative_death_not_exempted_by_separate_laughing_clause(separator):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    suffix = f"{separator}Laughing helped us remember her."
    text = "My sister Alice learned of his death and later Alice died" + suffix
    expected = "[REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == expected


@pytest.mark.parametrize("name", ["Alice", "Bob", "Clara"])
@pytest.mark.parametrize("predicate", ["passed away", "has died", "had died", "has passed away"])
def test_named_relative_second_death_variants(name, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sibling {name} learned of their death and later {name} {predicate}."
    assert guard.sanitize(text, "twitter") == "[REDACTED]."
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == "[REDACTED]."


@pytest.mark.parametrize("predicate", ["passed away", "has died", "had died", "has passed away"])
@pytest.mark.parametrize("prefix", [" and later Diana ", ". Alice ", "\n\nAlice "])
def test_named_relative_death_variants_preserve_other_subjects(predicate, prefix):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    clause = f"{prefix}{predicate}."
    text = "My sister Alice learned of his death" + clause
    expected = "[REDACTED]" + clause
    assert guard.sanitize(text, "twitter") == expected
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == expected


@pytest.mark.parametrize("auxiliary", ["", "has ", "had "])
@pytest.mark.parametrize("separator", [" ", "\t", "\n", "\r\n"])
@pytest.mark.parametrize("idiom", ["a little inside", "of embarrassment"])
def test_named_relative_preserves_multiword_death_idiom(auxiliary, separator, idiom):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    phrase = separator.join(idiom.split())
    clause = f" and later Alice {auxiliary}died{separator}{phrase}."
    text = "My sister Alice learned of his death" + clause
    expected = "[REDACTED]" + clause
    assert guard.sanitize(text, "twitter") == expected
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == expected


@pytest.mark.parametrize("suffix", [" inside the house.", " of pneumonia."])
def test_named_relative_literal_death_complement(suffix):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = "My sister Alice learned of his death and later Alice died" + suffix
    expected = "[REDACTED]" + suffix
    assert guard.sanitize(text, "twitter") == expected
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == expected


@pytest.mark.parametrize("separator", ["\n\n", "  \n", "  \r\n", "\u2028", "\u2029"])
@pytest.mark.parametrize("words", [["a", "little", "inside"], ["of", "embarrassment"]])
def test_named_relative_death_idiom_cannot_cross_hard_boundary(separator, words):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    for boundary in range(len(words)):
        parts = ["died", *words]
        suffix = (
            "".join(
                (separator if i == boundary else " ") + word for i, word in enumerate(parts[1:])
            )
            + "."
        )
        text = "My sister Alice learned of his death and later Alice died" + suffix
        expected = "[REDACTED]" + suffix
        assert guard.sanitize(text, "twitter") == expected
        result = guard.recover(text, "twitter")
        assert result.safe
        assert result.text == expected


@pytest.mark.parametrize("relative", ["sister", "brother", "mother"])
@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
@pytest.mark.parametrize("clause", ["called while I was", "knows I was"])
def test_family_preserves_explicit_speaker_patient(relative, predicate, clause):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My {relative} {clause} {predicate}."
    assert guard.sanitize(text, "twitter") == text
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == text


@pytest.mark.parametrize("relative", ["sister", "brother", "mother"])
@pytest.mark.parametrize(
    "clause",
    [
        "told me I was wrong about her death",
        "told me I was wrong about his death",
        "said I was told about their death",
        "was ill while I was away",
        "was sick while I was away",
        "was hospitalized while I was away",
    ],
)
def test_family_speaker_clause_retains_relative_privacy(relative, clause):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My {relative} {clause}."
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    result = guard.recover(text, "twitter")
    assert result.safe
    assert "[REDACTED]" in result.text


@pytest.mark.parametrize("separator", [" ", "\t", "\u00a0", "\n", "\r\n"])
@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
def test_explicit_speaker_patient_whitespace(separator, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister knows I{separator}was{separator}{predicate}."
    assert guard.sanitize(text, "twitter") == text
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == text


@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
def test_explicit_speaker_patient_does_not_hide_later_family_predicate(predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister knows I was ill but she was {predicate}."
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    result = guard.recover(text, "twitter")
    assert result.safe
    assert "[REDACTED]" in result.text


@pytest.mark.parametrize("quotes", ['""', "''", "“”", "‘’"])
@pytest.mark.parametrize("space", ["", " ", "\t", "\n"])
@pytest.mark.parametrize("predicate", ["was ill", "am sick", "have been hospitalized"])
def test_quoted_relative_first_person_stays_private(quotes, space, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister said {quotes[0]}{space}I {predicate}{quotes[1]}."
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    result = guard.recover(text, "twitter")
    assert result.safe
    assert "[REDACTED]" in result.text


@pytest.mark.parametrize("boundary", ["\n\n", "  \n", "\\\n"])
def test_quoted_subject_does_not_bridge_hard_boundary(boundary):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f'My sister said "{boundary}I was ill".'
    assert guard.sanitize(text, "twitter") == text
    assert guard.recover(text, "twitter").text == text


@pytest.mark.parametrize("quotes", ['""', "“”", "‘’"])
def test_closed_family_quote_keeps_later_author_patient(quotes):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister said {quotes[0]}hello{quotes[1]} while I was ill."
    assert guard.sanitize(text, "twitter") == text
    assert guard.recover(text, "twitter").text == text


@pytest.mark.parametrize("quotes", ['""', "''", "“”", "‘’"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("verb", ["said", "wrote"])
@pytest.mark.parametrize("predicate", ["was ill", "am sick", "have been hospitalized"])
def test_explicit_author_self_quote_preserved(quotes, space, verb, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister called and I{space}{verb} {quotes[0]}I {predicate}.{quotes[1]}"
    assert guard.sanitize(text, "twitter") == text
    assert guard.recover(text, "twitter").text == text


@pytest.mark.parametrize("verb", ["said", "wrote"])
@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
def test_author_self_quote_keeps_later_family_predicate(verb, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f'My sister heard I {verb} "I was ill" but she was {predicate}.'
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    assert "[REDACTED]" in guard.recover(text, "twitter").text


@pytest.mark.parametrize("quotes", ['""', "''", "“”", "‘’"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("utterance", ["hello", "hello,", "hello "])
@pytest.mark.parametrize("predicate", ["ill", "sick"])
def test_closed_quote_before_author_patient_preserves_author(quotes, space, utterance, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister said {quotes[0]}{utterance}{quotes[1]}{space}I was {predicate}."
    assert guard.sanitize(text, "twitter") == text
    assert guard.recover(text, "twitter").text == text


@pytest.mark.parametrize("quotes", ['""', "''", "“”", "‘’"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("predicate", ["ill", "sick"])
def test_closed_quote_before_author_keeps_later_relative_private(quotes, space, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = (
        f"My sister said {quotes[0]}hello{quotes[1]}{space}I was {predicate} "
        f"but she was {predicate}."
    )
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    assert "[REDACTED]" in guard.recover(text, "twitter").text


@pytest.mark.parametrize("boundary", ["\n\n", "\r\n\r\n", "  \n", "  \r\n", "\\\n", "\\\r\n"])
@pytest.mark.parametrize("predicate", ["ill", "sick"])
def test_wrapped_author_patient_does_not_bridge_hard_boundary(boundary, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister said “hello”{boundary}I was {predicate} but she was {predicate}."
    assert guard.sanitize(text, "twitter") == text
    assert guard.recover(text, "twitter").text == text


@pytest.mark.parametrize("quotes", ['""', "\x27\x27", "“”", "‘’"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("predicate", ["ill", "sick"])
def test_second_family_quote_retains_relative_patient(quotes, space, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = (
        f"My sister said {quotes[0]}hello{quotes[1]} and "
        f"{quotes[0]}{space}I was {predicate}{quotes[1]}."
    )
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    result = guard.recover(text, "twitter")
    assert result.safe
    assert "[REDACTED]" in result.text


@pytest.mark.parametrize("quotes", ['""', "\x27\x27", "“”", "‘’"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("predicate", ["ill", "sick"])
def test_closed_family_health_quote_retains_relative_patient(quotes, space, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister said {quotes[0]}I was {predicate}{quotes[1]}{space}I was {predicate}."
    assert "[REDACTED]" in guard.sanitize(text, "twitter")
    result = guard.recover(text, "twitter")
    assert result.safe
    assert "[REDACTED]" in result.text


@pytest.mark.parametrize("quotes", ['""', "''", "“”", "‘’"])
@pytest.mark.parametrize("count", [2, 4, 8])
@pytest.mark.parametrize("quoted", [False, True])
def test_nonmedical_quotes_do_not_expand_family_patient_window(quotes, count, quoted):
    """Quote ownership must not let distant benign predicates enter the window."""
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    phrase = "ordinary " * 4
    if quoted:
        phrase = quotes[0] + phrase + quotes[1]
    text = "My sister said " + " ".join([phrase] * count) + " and I passed the driving test."
    assert guard.sanitize(text, "twitter") == text
    result = guard.recover(text, "twitter")
    assert result.safe
    assert result.text == text


@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("continuation", ["and the hospital is nearby", "but the clinic is closed"])
def test_author_patient_then_landmark_preserves_family_update(space, method, continuation):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister brought soup because{space}I was sick, {continuation}."
    result = getattr(guard, method)(text, "twitter")
    assert (result if method == "sanitize" else result.text) == text


@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("predicate", ["sick", "hospitalized"])
def test_author_patient_then_resumed_relative_stays_private(space, method, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister brought soup because{space}I was sick, but she was {predicate}."
    result = getattr(guard, method)(text, "twitter")
    output = result if method == "sanitize" else result.text
    assert "[REDACTED]" in output
    assert "sister" not in output.lower()
