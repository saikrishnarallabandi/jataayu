"""Source format is explicit and independent of the destination surface."""

import sys

import pytest

from jataayu.api import jataayu_recover_outbound
from jataayu.guards.outbound import OutboundGuard, PrivacyConfig
from jataayu.integrations.cli import main


@pytest.mark.parametrize("surface", ["email", "twitter", "github-comment"])
@pytest.mark.parametrize("separator", ["  \n", "   \n", "  \r\n", "   \r\n"])
@pytest.mark.parametrize(
    "topic", ["research", "awareness", "fundraising", "education", "prevention"]
)
def test_padded_topic_wraps(surface, separator, topic):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My father has diabetes and cancer{separator}{topic} is his top priority."
    plain = f"[REDACTED] and cancer{separator}{topic} is his top priority."
    markdown = f"[REDACTED]{separator}{topic} is his top priority."
    for kwargs, expected in [
        ({}, markdown),
        ({"input_format": "markdown"}, markdown),
        ({"input_format": "plain"}, plain),
    ]:
        assert guard.check(text, surface, **kwargs).sanitized_text == expected
        assert guard.sanitize(text, surface, **kwargs) == expected
        recovered = guard.recover(text, surface, **kwargs)
        assert recovered.safe and recovered.text == expected


@pytest.mark.parametrize("method", ["check", "recover", "sanitize"])
@pytest.mark.parametrize("text", ["", "Ordinary text"])
def test_invalid_format(method, text):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    with pytest.raises(ValueError, match="input_format"):
        getattr(guard, method)(text, input_format="html")


@pytest.mark.parametrize("separator", ["  \n\n", "  \r\n\r\n", "  \n"])
def test_plain_keeps_paragraph_and_capitalized_boundaries(separator):
    guard = OutboundGuard(PrivacyConfig(use_llm=False))
    text = f"My father has diabetes and cancer{separator}Research continues."
    assert guard.sanitize(text, input_format="plain") == f"[REDACTED]{separator}Research continues."


def test_public_wrapper():
    result = jataayu_recover_outbound(
        "My father has diabetes and cancer  \nresearch continues.",
        surface="email",
        use_llm=False,
        input_format="plain",
    )
    assert result["text"] == "[REDACTED] and cancer  \nresearch continues."


@pytest.mark.parametrize(
    "input_format,expected",
    [
        ("plain", "[REDACTED] and cancer  \nresearch continues."),
        ("markdown", "[REDACTED]  \nresearch continues."),
    ],
)
def test_cli(monkeypatch, capsys, input_format, expected):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "jataayu",
            "sanitize",
            "My father has diabetes and cancer  \nresearch continues.",
            "--no-llm",
            "--input-format",
            input_format,
        ],
    )
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    assert capsys.readouterr().out.rstrip("\n") == expected


def test_llm_recheck_uses_source_format(monkeypatch):
    guard = OutboundGuard(PrivacyConfig(use_llm=True))
    monkeypatch.setattr(guard, "_llm_recover", lambda *args: "A clean rewrite.")
    original = guard.check
    seen = []

    def record(text, surface, *, input_format="markdown"):
        seen.append(input_format)
        return original(text, surface, input_format=input_format)

    monkeypatch.setattr(guard, "check", record)
    monkeypatch.setattr(guard, "_slow_path_check", lambda text, surface, result: result)
    assert guard.recover("My father has diabetes.", input_format="plain").safe
    assert seen == ["plain", "plain"]
