"""Medical keywords in a new sentence must not claim a preceding family update."""

import pytest

from jataayu.guards.outbound import OutboundGuard, PrivacyConfig


@pytest.mark.parametrize("subject", ["My mother", "My parents", "My siblings"])
@pytest.mark.parametrize("boundary", [".", "!", "?"])
@pytest.mark.parametrize(
    "update", ["The hospital opens tomorrow.", "The clinic reports no deaths."]
)
def test_unrelated_medical_sentence_preserves_family_update(subject, boundary, update):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} arrived{boundary} {update}"
    assert guard.sanitize(text, surface="github-pr") == text
    recovered = guard.recover(text, surface="github-pr")
    assert recovered.action == "send"
    assert recovered.text == text


@pytest.mark.parametrize("subject", ["My mother", "My parents", "My siblings"])
@pytest.mark.parametrize(
    "predicate", ["received a diagnosis", "went to hospital", "reported sickness"]
)
def test_same_sentence_family_medical_information_still_redacts(subject, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"{subject} {predicate}."
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("marker", ["#", "###", "-", "+", "*", "1.", "2)", ">"])
def test_author_illness_stops_at_markdown_block(newline, marker):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister visited while I was sick{newline}{marker} Our hospital fundraiser"
    assert guard.sanitize(text, surface="github-pr") == text
    assert guard.recover(text, surface="github-pr").text == text


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_author_illness_soft_wrap_retains_relative_patient(newline):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister visited while I was sick{newline}and she was hospitalized."
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize("predicate", ["sick", "hospitalized", "ill"])
@pytest.mark.parametrize("join", [" and ", ", but "])
@pytest.mark.parametrize("subject_kind", ["named-relative", "pronoun", "unrelated"])
def test_named_relative_resumes_after_author_patient(name, predicate, join, subject_kind):
    """A repeated relative name restores ownership; an unrelated name does not."""
    subject = {"named-relative": name, "pronoun": "she", "unrelated": "Zoe"}[subject_kind]
    text = f"My sister {name} visited while I was sick{join}{subject} was {predicate}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr")
    if subject_kind == "unrelated":
        assert sanitized == text
        assert recovered.text == text
        assert recovered.action == "send"
        assert recovered.safe
    else:
        assert sanitized != text
        assert recovered.text != text


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize("predicate", ["ill", "sick", "hospitalized"])
@pytest.mark.parametrize("clause_kind", ["reporting", "relative", "unrelated"])
def test_named_resumption_requires_patient_predicate(name, predicate, clause_kind):
    clause = {
        "reporting": f"{name} said Zoe was {predicate}",
        "relative": f"{name} was {predicate}",
        "unrelated": f"Zoe was {predicate}",
    }[clause_kind]
    text = f"My sister {name} came; I was ill; {clause}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr")
    if clause_kind == "relative":
        assert sanitized != text
        assert recovered.text != text
    else:
        assert sanitized == text
        assert recovered.text == text
        assert recovered.action == "send"
        assert recovered.safe


@pytest.mark.parametrize("predicate", ["was ill", "has been ill", "was very ill", "was sick"])
@pytest.mark.parametrize("subject", ["Mira", "she"])
def test_resumed_patient_keeps_auxiliaries_and_modifiers(predicate, subject):
    text = f"My sister Mira came; I was ill; {subject} {predicate}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize("subject", ["Mira", "she"])
@pytest.mark.parametrize("modifier", ["very", "quite", "still", "seriously"])
@pytest.mark.parametrize("kind", ["relative", "reporting", "unrelated", "idiom"])
def test_resumed_modified_illness_preserves_patient_ownership(subject, modifier, kind):
    clause = {
        "relative": f"{subject} was {modifier} ill",
        "reporting": f"{subject} said Zoe was {modifier} ill",
        "unrelated": f"Zoe was {modifier} ill",
        "idiom": f"{subject} was {modifier} ill prepared",
    }[kind]
    text = f"My sister Mira came; I was ill; {clause}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr")
    if kind == "relative":
        assert sanitized != text
        assert recovered.text != text
    else:
        assert sanitized == text
        assert recovered.text == text


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize("predicate", ["passed away", "went to hospital"])
@pytest.mark.parametrize("kind", ["relative", "pronoun", "reporting", "unrelated"])
def test_named_resumption_keeps_death_and_hospital_predicates(name, predicate, kind):
    clause = {
        "relative": f"{name} {predicate}",
        "pronoun": f"she {predicate}",
        "reporting": f"{name} said Zoe {predicate}",
        "unrelated": f"Zoe {predicate}",
    }[kind]
    text = f"My sister {name} came; I was ill; {clause}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr")
    if kind in {"relative", "pronoun"}:
        assert sanitized != text
        assert recovered.text != text
    else:
        assert sanitized == text
        assert recovered.text == text
        assert recovered.safe
        assert recovered.action == "send"


@pytest.mark.parametrize(
    "predicate", ["passed the test", "went past the hospital", "went to hospital road"]
)
def test_named_resumption_preserves_nonmedical_predicates(predicate):
    text = f"My sister Mira came; I was ill; Mira {predicate}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    assert guard.recover(text, surface="github-pr").text == text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize("predicate", ["she was hospitalized.", "she was ill.", "she died."])
def test_plain_dash_continuation_retains_relative_disclosure(join, predicate):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = "My sister visited while I was sick" + join + predicate
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert predicate not in recovered.text
    assert guard.sanitize(text, surface="github-pr") != text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize(
    "clause", ["Our hospital fundraiser", "Zoe was hospitalized.", "she sold hospital maps."]
)
def test_plain_dash_continuation_preserves_unrelated_updates(join, clause):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = "My sister visited while I was sick" + join + clause
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert recovered.text == text
    assert recovered.action == "send"


@pytest.mark.parametrize("boundary", ["\n\n", "  \n", "\\\n", "\r\n\r\n", "  \r\n"])
def test_dash_relative_does_not_cross_hard_boundary(boundary):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister visited while I was sick{boundary}- she was hospitalized."
    assert guard.sanitize(text, surface="github-pr") == text
    assert guard.recover(text, surface="github-pr", input_format="plain").text == text


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize(
    "continuation",
    [", where she works.", ", where she volunteers.", ", for her shift.", ".", ", as a patient."],
)
def test_named_hospital_trip_distinguishes_explicit_work(name, continuation):
    text = f"My sister {name} came; I was ill; {name} went to the hospital{continuation}"
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr")
    if continuation in {".", ", as a patient."}:
        assert sanitized != text
        assert recovered.text != text
    else:
        assert sanitized == text
        assert recovered.text == text
        assert recovered.action == "send"


@pytest.mark.parametrize("boundary", [". ", "\n\n", "  \n", "\r\n\r\n"])
def test_hospital_trip_work_exception_does_not_cross_hard_boundary(boundary):
    text = f"My sister Mira came; I was ill; Mira went to the hospital{boundary}where she works."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize("work", ["where she works", "where she volunteers", "for her shift"])
@pytest.mark.parametrize("purpose", ["as a patient", "for treatment"])
def test_explicit_patient_purpose_overrides_hospital_work_context(name, work, purpose):
    text = f"My sister {name} came; I was ill; {name} went to the hospital, {work}, {purpose}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize(
    "tail",
    [
        ", as a patient advocate.",
        ", for treatment research.",
        ". As a patient.",
        "\n\nAs a patient.",
    ],
)
def test_hospital_work_context_preserves_nonpatient_purpose(tail):
    text = f"My sister Mira came; I was ill; Mira went to the hospital, where she works{tail}"
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    assert guard.recover(text, surface="github-pr").text == text


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize("work", ["where she works", "where she volunteers", "for her shift"])
@pytest.mark.parametrize("comma", [",", ""])
def test_compound_patient_advocate_title_preserves_work_context(name, work, comma):
    text = (
        f"My sister {name} came; I was ill; {name} went to the hospital, {work}, "
        f"as a patient, family{comma} and caregiver advocate."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    assert guard.recover(text, surface="github-pr").text == text


@pytest.mark.parametrize("work", ["where she works", "where she volunteers", "for her shift"])
@pytest.mark.parametrize("tail", [", for treatment.", ", family and caregiver present.", "."])
def test_patient_purpose_punctuation_is_not_a_job_title(work, tail):
    text = f"My sister Mira came; I was ill; Mira went to the hospital, {work}, as a patient{tail}"
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize(
    "clause",
    [
        "she died laughing at the demo.",
        "she died a little inside.",
        "she died of embarrassment.",
        "she was sick of waiting.",
        "she was ill prepared.",
        "she was ill at ease.",
    ],
)
def test_dash_continuation_preserves_nonmedical_idioms(join, clause):
    text = "My sister visited while I was sick" + join + clause
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert recovered.text == text
    assert recovered.action == "send"


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize("clause", ["she died at home.", "she was sick with flu."])
def test_dash_continuation_keeps_literal_illness_controls(join, clause):
    text = "My sister visited while I was sick" + join + clause
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr", input_format="plain").text != text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize(
    "clause",
    [
        "she was sick of waiting and was hospitalized.",
        "she died laughing but was ill.",
    ],
)
def test_dash_idiom_does_not_hide_later_literal_relative_predicate(join, clause):
    text = "My sister visited while I was sick" + join + clause
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    literal = clause.split(" and ")[-1] if " and " in clause else clause.split(" but ")[-1]
    assert literal not in sanitized
    assert literal not in recovered.text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize(
    "clause",
    [
        "she was sick of waiting.",
        "she died laughing.",
        "she was sick of waiting and the dog was ill.",
        "she died laughing but the dog was ill.",
    ],
)
def test_dash_idiom_later_predicate_preserves_unrelated_subject(join, clause):
    text = "My sister visited while I was sick" + join + clause
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert recovered.text == text
    assert recovered.safe
    assert recovered.action == "send"


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize("work", ["where she works", "where she volunteers", "for her shift"])
@pytest.mark.parametrize("comma", [",", ""])
@pytest.mark.parametrize("predicate", ["arrived", "was present"])
def test_advocate_independent_predicate_does_not_exempt_patient(name, work, comma, predicate):
    text = (
        f"My sister {name} came; I was ill; {name} went to the hospital, {work}, "
        f"as a patient, family{comma} and caregiver advocate {predicate}."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize("name", ["Mira", "Nora", "Lena"])
@pytest.mark.parametrize("work", ["where she works", "where she volunteers", "for her shift"])
@pytest.mark.parametrize("comma", [",", ""])
@pytest.mark.parametrize("employer", ["for the hospital", "at the hospital"])
def test_advocate_employer_modifier_preserves_work_context(name, work, comma, employer):
    text = (
        f"My sister {name} came; I was ill; {name} went to the hospital, {work}, "
        f"as a patient, family{comma} and caregiver advocate {employer}."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    assert guard.recover(text, surface="github-pr").text == text


@pytest.mark.parametrize("employer", ["for the hospital", "at the hospital"])
@pytest.mark.parametrize("predicate", ["arrived", "was present"])
def test_advocate_employer_independent_predicate_retains_patient(employer, predicate):
    text = (
        "My sister Mira came; I was ill; Mira went to the hospital, where she works, "
        f"as a patient, family and caregiver advocate {employer} {predicate}."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") != text
    assert guard.recover(text, surface="github-pr").text != text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize("complement", ["equipped for the hike", "suited for the role"])
def test_dash_coordinated_ill_complements_preserve_nonmedical_meaning(join, complement):
    text = f"My sister visited while I was sick{join}she died laughing but was ill {complement}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert recovered.text == text
    assert recovered.safe
    assert recovered.action == "send"


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize("predicate", ["ill with flu", "hospitalized"])
def test_dash_coordinated_literal_predicate_remains_redacted(join, predicate):
    text = f"My sister visited while I was sick{join}she died laughing but was {predicate}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert predicate not in guard.sanitize(text, surface="github-pr")
    assert predicate not in guard.recover(text, surface="github-pr", input_format="plain").text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize("complement", ["equipped", "suited"])
def test_dash_ill_complement_keeps_later_hospitalization(join, complement):
    text = f"My sister visited while I was sick{join}she was ill {complement} but was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert "hospitalized" not in guard.sanitize(text, surface="github-pr")
    assert "hospitalized" not in guard.recover(text, surface="github-pr", input_format="plain").text


@pytest.mark.parametrize("join", ["\n- ", "\r\n- ", "\n- and "])
@pytest.mark.parametrize("complement", ["equipped", "suited"])
@pytest.mark.parametrize("ending", [".", " but the dog was hospitalized."])
def test_dash_ill_complement_preserves_nonmedical_subject(join, complement, ending):
    text = f"My sister visited while I was sick{join}she was ill {complement}{ending}"
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert recovered.text == text
    assert recovered.safe
    assert recovered.action == "send"


@pytest.mark.parametrize("join", ["\n\n- ", "  \n- ", "\\\n- "])
@pytest.mark.parametrize("complement", ["equipped", "suited"])
def test_dash_ill_complement_respects_hard_boundary(join, complement):
    text = f"My sister visited while I was sick{join}she was ill {complement} but was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    assert guard.recover(text, surface="github-pr", input_format="plain").text == text


@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize(
    "template", ["ill{space}prepared", "ill{space}at ease", "ill at{space}ease"]
)
def test_coordinated_second_idiom_preserves_soft_wrap(space, template):
    text = "My sister was ill at ease and was " + template.format(space=space) + "."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert recovered.text == text
    assert recovered.safe
    assert recovered.action == "send"


@pytest.mark.parametrize("space", ["\n\n", "\r\n\r\n", "  \n", "\\\n"])
@pytest.mark.parametrize("tail", ["prepared", "at ease"])
def test_coordinated_second_illness_not_exempted_across_hard_boundary(space, tail):
    text = f"My sister was ill at ease and was ill{space}{tail}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert "was ill" not in guard.sanitize(text, surface="github-pr")
    assert "was ill" not in guard.recover(text, surface="github-pr", input_format="plain").text


@pytest.mark.parametrize("predicate", ["hospitalized", "ill with flu", "ill since yesterday"])
def test_coordinated_second_literal_illness_still_redacts(predicate):
    text = f"My sister was ill at ease and was {predicate}."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert predicate not in guard.sanitize(text, surface="github-pr")
    assert predicate not in guard.recover(text, surface="github-pr", input_format="plain").text


@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize(
    "template", ["ill{space}prepared", "ill{space}at ease", "ill at{space}ease"]
)
@pytest.mark.parametrize("ending", [" but was hospitalized.", " but the dog was hospitalized."])
def test_wrapped_second_idiom_keeps_later_patient_ownership(space, template, ending):
    text = "My sister was ill at ease and was " + template.format(space=space) + ending
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    if ending == " but was hospitalized.":
        assert "hospitalized" not in sanitized
        assert "hospitalized" not in recovered.text
    else:
        assert sanitized == text
        assert recovered.text == text


@pytest.mark.parametrize("space", ["\n\n", "\r\n\r\n", "  \n", "\\\n"])
@pytest.mark.parametrize(
    "template", ["ill{space}prepared", "ill{space}at ease", "ill at{space}ease"]
)
def test_wrapped_second_idiom_later_patient_stops_at_hard_boundary(space, template):
    text = (
        "My sister was ill at ease and was "
        + template.format(space=space)
        + " but was hospitalized."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert "hospitalized" in guard.sanitize(text, surface="github-pr")
    assert "hospitalized" in guard.recover(text, surface="github-pr", input_format="plain").text


@pytest.mark.parametrize("separator", [" ", "\u00a0", "\n", "\r\n"])
@pytest.mark.parametrize(
    ("ending", "marker", "preserve"),
    [
        (" and was hospitalized and later died.", "died", False),
        (" and was hospitalized; she later died.", "died", False),
        (" and was hospitalized before her death.", "death", False),
        (" and was hospitalized.", "hospitalized", False),
        (
            " and was hospitalized. The fictional character died.",
            "The fictional character died.",
            True,
        ),
        (
            " and was hospitalized before her death scene rehearsal.",
            "her death scene rehearsal",
            True,
        ),
    ],
)
def test_coordinated_hospitalization_retains_death_ownership(separator, ending, marker, preserve):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My sister was ill{separator}at{separator}ease{ending}"
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr")
    assert (marker in sanitized) == preserve
    assert (marker in recovered.text) == preserve


@pytest.mark.parametrize(
    "ending",
    [
        " and the fictional character died.",
        " and later died laughing.",
        " and later died of embarrassment.",
        ". She later died.",
        "; the fictional character died.",
    ],
)
def test_coordinated_hospitalization_death_extension_preserves_other_clauses(ending):
    text = "My sister was ill at ease and was hospitalized" + ending
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert ending in guard.sanitize(text, surface="github-pr")
    assert ending in guard.recover(text, surface="github-pr").text


@pytest.mark.parametrize(
    "idiom",
    [
        "ill prepared",
        "ill at ease",
        "ill\nprepared",
        "ill\nat ease",
        "ill at\nease",
        "ill\r\nprepared",
        "ill\r\nat ease",
        "ill at\r\nease",
    ],
)
@pytest.mark.parametrize("patient", ["pet_before", "relative", "pet_after"])
def test_coordinated_idiom_hospitalization_belongs_to_its_patient(idiom, patient):
    if patient == "pet_before":
        text = f"My sister said the dog was {idiom} and was hospitalized."
    elif patient == "pet_after":
        text = f"My sister was {idiom} and the dog was hospitalized."
    else:
        text = f"My sister was {idiom} and was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    sanitized = guard.sanitize(text, surface="github-pr")
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    if patient == "relative":
        assert "hospitalized" not in sanitized
        assert "hospitalized" not in recovered.text
    else:
        assert sanitized == text
        assert recovered.text == text
        assert recovered.safe
        assert recovered.action == "send"


@pytest.mark.parametrize("animal", ["dog", "cat", "pet"])
@pytest.mark.parametrize("separator", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("long_continuation", [False, True])
def test_pet_patient_continuation_preserves_relative_resumption(
    animal, separator, method, long_continuation
):
    # Keep the out-of-budget disclosure visible as a failing control. The
    # short case independently tests resumption within the existing budget.
    text = f"My sister said the {animal} was ill"
    if long_continuation:
        text += f"{separator}prepared and was hospitalized"
    text += "; she was hospitalized."
    if not long_continuation:
        text = text.replace("; she", f";{separator}she")
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert not output.endswith("she was hospitalized.")


@pytest.mark.parametrize("animal", ["dog", "cat", "pet"])
@pytest.mark.parametrize("separator", [" ", "\n", "\r\n"])
def test_pet_patient_coordinated_predicate_preserves_nonrelative(animal, separator):
    text = f"My sister said the {animal} was ill{separator}prepared and was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == text
    recovered = guard.recover(text, surface="github-pr", input_format="plain")
    assert recovered.text == text
    assert recovered.safe


@pytest.mark.parametrize("name", ["Dana", "Morgan", "Casey"])
@pytest.mark.parametrize("separator", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
def test_pet_resumption_does_not_inherit_independent_reporter(name, separator, method):
    text = f"My sister said the dog was ill; {name} said{separator}she was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert output == text


@pytest.mark.parametrize("verb", ["says", "writes", "reported", "explained"])
@pytest.mark.parametrize("separator", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("independent", [False, True])
def test_reporter_verb_variants_keep_patient_ownership(verb, separator, method, independent):
    text = "My sister said the dog was ill; "
    if independent:
        text += f"Dana {verb}{separator}she was hospitalized."
    else:
        text += f"{separator}she was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if independent:
        assert output == text
    else:
        assert not output.endswith("she was hospitalized.")


@pytest.mark.parametrize("name", ["dana", "morgan", "casey"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("independent", [False, True])
def test_lowercase_reporter_keeps_patient_ownership(name, method, independent):
    """Capitalization must not transfer a reporter's patient to the family."""
    text = "My sister said the dog was ill; "
    if independent:
        text += f"{name} said she was hospitalized."
    else:
        text += "she was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if independent:
        assert output == text
    else:
        assert not output.endswith("she was hospitalized.")


@pytest.mark.parametrize("subject", ["my sister", "our mother", "she", "he", "they"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
def test_explicit_relative_reporter_retains_patient_ownership(subject, method):
    text = f"My sister said the dog was ill; {subject} said she was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert not output.endswith("she was hospitalized.")


@pytest.mark.parametrize("separator", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize(
    "continuation,redact",
    [
        ("; my sister was hospitalized.", True),
        ("; our mother was hospitalized.", True),
        ("; Dana said she was hospitalized.", False),
        ("; dana said she was hospitalized.", False),
        (". She was hospitalized.", False),
        ("\n\nShe was hospitalized.", False),
    ],
)
def test_long_pet_continuation_requires_new_relative_anchor(
    separator, method, continuation, redact
):
    """A new family anchor is distinct from extending the old endpoint budget."""
    text = f"My sister said the dog was ill{separator}prepared and was hospitalized" + continuation
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if redact:
        assert not output.endswith(continuation)
    else:
        assert output == text


@pytest.mark.parametrize("idiom", ["prepared", "equipped", "suited", "at ease"])
@pytest.mark.parametrize("subject", ["she", "he", "they"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
def test_bounded_pet_report_resumes_relative(idiom, subject, method):
    text = (
        f"My sister reported the cat was ill {idiom} but was hospitalised; "
        f"{subject} was hospitalised."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert not output.endswith(f"{subject} was hospitalised.")


@pytest.mark.parametrize("boundary", ["\n\n", "  \n", "\\\n", ". ", " Dana said "])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
def test_bounded_pet_report_preserves_ownership_boundaries(boundary, method):
    text = (
        "My sister reported the cat was ill prepared but was hospitalised;"
        f"{boundary}she was hospitalised."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert output == text


@pytest.mark.parametrize("relative", ["sister", "brother", "mother"])
@pytest.mark.parametrize("space", [" ", "\n", "\u00a0"])
@pytest.mark.parametrize("cause", ["laughter", "embarrassment", None])
def test_coordinated_death_preserves_figurative_causes(relative, space, cause):
    ending = "and later died" + (f" of{space}{cause}" if cause else "")
    text = f"My {relative} was ill at ease and was hospitalized {ending}."
    expected = f"[REDACTED] {ending}." if cause else "[REDACTED]."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    assert guard.sanitize(text, surface="github-pr") == expected
    assert guard.recover(text, surface="github-pr", input_format="plain").text == expected


@pytest.mark.parametrize(
    "relative,other,same_pronoun,other_pronoun",
    [("brother", "wife", "he", "she"), ("sister", "husband", "she", "he")],
)
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("clause", ["independent", "same_subject", "subjectless", "sentence"])
def test_coordinated_semicolon_death_subject_attribution(
    relative, other, same_pronoun, other_pronoun, space, method, clause
):
    """Undeclared pronouns remain ambiguous regardless of kinship stereotypes."""
    prefix = f"I was caring for my {relative} while their {other} waited at home. "
    endings = {
        "independent": f"; {other_pronoun} later died.",
        "same_subject": f"; {same_pronoun} later died.",
        "subjectless": " and later died.",
        "sentence": f". {other_pronoun.capitalize()} later died.",
    }
    ending = endings[clause]
    text = prefix + f"My {relative} was ill{space}at{space}ease and was hospitalized" + ending
    expected = prefix + "[REDACTED]"
    expected += ending if clause == "sentence" else "."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        recovered = guard.recover(text, surface="github-pr", input_format="plain")
        assert recovered.safe
        assert recovered.action == "send"
        output = recovered.text
    assert output == expected


@pytest.mark.parametrize("verb", ["texted", "added", "confirmed"])
@pytest.mark.parametrize("name", ["Dana", "dana"])
@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("relative_reporter", [False, True])
def test_pet_report_common_reporting_predicates(verb, name, method, relative_reporter):
    if relative_reporter:
        text = f"My sister {verb} that she was hospitalized."
    else:
        text = f"My sister said the dog was ill; {name} {verb} that she was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if relative_reporter:
        assert "hospitalized" not in output
    else:
        assert output == text


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("subject", ["Alex", "Morgan", "my sister", "the neighbor"])
def test_coordinated_semicolon_explicit_subject_identity(method, space, subject):
    """An explicit repeated name, not pronoun gender, identifies the family patient."""
    text = f"My sister Alex was ill{space}at{space}ease and was hospitalized; {subject} later died."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert "hospitalized" not in output
    if subject in {"Alex", "my sister"}:
        assert "later died" not in output
    else:
        assert output.endswith(f"; {subject} later died.")


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize(
    "destination", ["at the vet", "at the veterinary clinic", "at the hospital"]
)
def test_pet_report_resumption_respects_veterinary_destination(method, space, destination):
    text = (
        "My sister said our dog was ill at ease and was hospitalized; "
        f"she was hospitalized{space}{destination}."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if destination == "at the hospital":
        assert "hospitalized" not in output
    else:
        assert output == text


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("name", ["Dana", "Morgan", "Casey"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("independent", [False, True])
def test_initial_named_relative_reporter(method, name, space, independent):
    if independent:
        text = f"My sister said the dog was ill; {name} said{space}she was hospitalized."
    else:
        text = f"My sister {name} said{space}she was hospitalized."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if independent:
        assert output == text
    else:
        assert "hospitalized" not in output


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize(
    "space,verb,reporter",
    [
        (space, verb, reporter)
        for space in (" ", "\n", "\r\n")
        for verb in ("said", "added", "confirmed")
        for reporter in ("Dana", "Morgan")
        if (space, verb, reporter) != ("\r\n", "confirmed", "Dana")
    ],
)
def test_repeated_named_relative_reporter_after_pet(method, space, verb, reporter):
    """Within-budget relative reports redact; independent reports preserve."""
    text = f"My sister Dana said the cat was ill; {reporter} {verb}{space}she was hospitalized."
    endpoint = text[len("My sister ") :].index("hospitalized")
    if reporter == "Dana":
        assert endpoint <= 50
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if reporter == "Dana":
        assert "hospitalized" not in output
    else:
        assert output == text


@pytest.mark.parametrize("method", ["sanitize", "recover"])
def test_repeated_relative_reporter_beyond_budget_privacy_gap(method):
    """Retain the known privacy failure without widening the character budget."""
    text = "My sister Dana said the cat was ill; Dana confirmed\r\nshe was hospitalized."
    assert text[len("My sister ") :].index("hospitalized") == 51
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert "hospitalized" not in output


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("relative_pronoun,neighbor_pronoun", [("he", "she"), ("she", "he")])
@pytest.mark.parametrize("patient", ["relative", "neighbor"])
def test_semicolon_death_uses_declared_identity_context(
    method, space, relative_pronoun, neighbor_pronoun, patient
):
    """Declared pronouns, not the kinship noun, establish the intended referent."""
    prefix = (
        f"My sister Alex uses {relative_pronoun}/"
        f"{'him' if relative_pronoun == 'he' else 'her'} pronouns. "
        f"The neighbor Morgan uses {neighbor_pronoun}/"
        f"{'him' if neighbor_pronoun == 'he' else 'her'} pronouns. "
    )
    pronoun = relative_pronoun if patient == "relative" else neighbor_pronoun
    ending = f"; {pronoun} later died."
    text = prefix + f"My sister Alex was ill{space}at{space}ease and was hospitalized" + ending
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    expected = prefix + "[REDACTED]" + ("." if patient == "relative" else ending)
    assert output == expected


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("boundary", [" ", "\n", "\r\n", "\n\n", ". "])
@pytest.mark.parametrize("reporter", ["Dana", "Morgan"])
def test_named_pet_report_resumption_bounds(method, boundary, reporter):
    text = (
        f"My sister Dana said the cat was ill; {reporter} confirmed{boundary}she was hospitalized."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if reporter == "Dana" and boundary in {" ", "\n", "\r\n"}:
        assert "hospitalized" not in output
    else:
        assert output == text


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("destination", ["the vet", "the veterinary clinic", "the hospital"])
def test_named_pet_report_resumption_destination(method, space, destination):
    text = (
        "My sister Dana said the cat was ill; Dana confirmed\r\n"
        f"she was hospitalized at{space}{destination}."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if destination == "the hospital":
        assert "hospitalized" not in output
    else:
        assert output == text


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("verb", ["said", "added", "confirmed"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize("destination", ["the vet", "the veterinary clinic", "the hospital"])
def test_short_named_pet_report_destination(method, verb, space, destination):
    text = (
        f"My sister Dana said the cat was ill; Dana {verb}{space}"
        f"she was hospitalized at {destination}."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    if destination == "the hospital":
        assert "hospitalized" not in output
    else:
        assert output == text
