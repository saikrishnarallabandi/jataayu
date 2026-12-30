"""Privacy controls for a future context-aware semicolon span selector.

Ambiguous declarations must not relax the existing death redaction. These tests
retain current behavior, not a claim that a pronoun has a uniquely known owner.
"""

import pytest

from jataayu import OutboundGuard, PrivacyConfig


@pytest.mark.parametrize("method", ["sanitize", "recover"])
@pytest.mark.parametrize("space", [" ", "\n", "\r\n"])
@pytest.mark.parametrize(
    "prefix",
    [
        "My sister Alex uses she/her pronouns. The neighbor Morgan uses she/her pronouns. ",
        "My sister Alex uses he/him pronouns. My sister Alex uses she/her pronouns. "
        "The neighbor Morgan uses she/her pronouns. ",
        "My sister Alex uses she/her pronouns. My sister Alex uses he/him pronouns. "
        "The neighbor Morgan uses she/her pronouns. ",
        "The neighbor Morgan uses she/her pronouns. ",
        "My sister Alex uses he/him pronouns. The neighbor Morgan uses she/her pronouns. "
        "The neighbor Morgan uses he/him pronouns. ",
        "My sister Alex uses he/him pronouns. The neighbor Morgan uses he/him pronouns. "
        "The neighbor Morgan uses she/her pronouns. ",
    ],
    ids=[
        "shared-pronoun",
        "conflicting-relative",
        "conflicting-relative-reversed",
        "missing-relative",
        "conflicting-neighbor",
        "conflicting-neighbor-reversed",
    ],
)
def test_ambiguous_declarations_do_not_relax_death_redaction(method, space, prefix):
    text = (
        prefix + f"My sister Alex was ill{space}at{space}ease and was hospitalized; she later died."
    )
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert output == prefix + "[REDACTED]."


@pytest.mark.parametrize("method", ["sanitize", "recover"])
def test_redacted_declarations_do_not_relax_death_redaction(method):
    prefix = "My sister Alex uses he/him pronouns. The neighbor Morgan uses she/her pronouns. "
    text = prefix + "My sister Alex was ill at ease and was hospitalized; she later died."
    guard = OutboundGuard(PrivacyConfig(use_llm=False, protected_names=["Morgan"]))
    if method == "sanitize":
        output = guard.sanitize(text, surface="github-pr")
    else:
        output = guard.recover(text, surface="github-pr", input_format="plain").text
    assert "Morgan" not in output
    assert "died" not in output
