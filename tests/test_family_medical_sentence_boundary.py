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
