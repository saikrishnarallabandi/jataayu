"""Conservative identity evidence and production context-selection controls."""

import pytest

from jataayu.guards._family_identity import declared_family_owner

RELATIVE = "My sister Alex uses he/him pronouns. "
NEIGHBOR = "The neighbor Morgan uses she/her pronouns. "


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("pronoun,expected", [("he", "relative"), ("she", "neighbor")])
def test_explicit_identity_not_kinship_gender(reverse, pronoun, expected):
    prefix = NEIGHBOR + RELATIVE if reverse else RELATIVE + NEIGHBOR
    assert declared_family_owner(prefix, relative_name="Alex", pronoun=pronoun) == expected


@pytest.mark.parametrize(
    "prefix",
    [
        "",
        RELATIVE,
        NEIGHBOR,
        RELATIVE + NEIGHBOR + "My sister Alex uses she/her pronouns. ",
        "My sister Alex uses she/her pronouns. " + RELATIVE + NEIGHBOR,
        RELATIVE + NEIGHBOR + "The neighbor Morgan uses he/him pronouns. ",
        "The neighbor Morgan uses he/him pronouns. " + RELATIVE + NEIGHBOR,
        RELATIVE.replace("he/him", "she/her") + NEIGHBOR,
        RELATIVE + NEIGHBOR.replace("Morgan", "Alex"),
        RELATIVE + NEIGHBOR + "The neighbor Casey uses they/them pronouns. ",
        RELATIVE + "\n\n" + NEIGHBOR,
        "Someone said: " + RELATIVE + NEIGHBOR,
        RELATIVE + NEIGHBOR + "That was incorrect. ",
        RELATIVE + NEIGHBOR + " " * 512,
    ],
)
def test_incomplete_or_ambiguous_context_stays_unknown(prefix):
    assert declared_family_owner(prefix, relative_name="Alex", pronoun="she") == "unknown"


@pytest.mark.parametrize("name,pronoun", [("Casey", "she"), ("Alex", "it"), ("Morgan", "she")])
def test_unbound_reference_stays_unknown(name, pronoun):
    assert (
        declared_family_owner(RELATIVE + NEIGHBOR, relative_name=name, pronoun=pronoun) == "unknown"
    )


def test_they_and_duplicate_consistent_declarations():
    prefix = RELATIVE + RELATIVE + NEIGHBOR.replace("she/her", "they/them")
    assert declared_family_owner(prefix, relative_name="alex", pronoun="THEY") == "neighbor"


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize(
    "prefix",
    [
        "Someone said: " + RELATIVE + NEIGHBOR,
        RELATIVE + NEIGHBOR + "That was incorrect. ",
        RELATIVE + NEIGHBOR.replace("Morgan", "Alex"),
        RELATIVE + NEIGHBOR + "The neighbor Casey uses she/her pronouns. ",
    ],
)
def test_unsupported_original_context_cannot_preserve_death(prefix, method):
    from jataayu import OutboundGuard, PrivacyConfig

    text = prefix + "My sister Alex was hospitalized; she later died."
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert "hospitalized" not in output
    assert "later died" not in output
