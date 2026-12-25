"""CRED_002b: an AWS secret access key must be caught with its context word on EITHER side.

The rule is "40-char base64 near 'aws'/'secret'", and "near" has two sides. Its lookahead
`(?=.*aws|.*secret)` is evaluated at the END of the key's match, so `.*` could only ever scan
text that FOLLOWS the key. That made the canonical arrangement -- the one every AWS config file,
SDK snippet and `.env` uses, with the label before the value -- the single arrangement that did
not fire, while the rare trailing-context prose form did:

    "aws_secret_access_key = wJalr...EYab"  -> CLEAN, score 0.00, key shipped
    "wJalr...EYab is the aws key"           -> BLOCKED, score 1.00

Detection and redaction failed together, which is why this was silent: nothing fired, so
`matched_patterns` stayed empty, `_regex_redact` had nothing to strip, and a live 40-char secret
left at CLEAN with no finding to review.

These tests assert the PROPERTY (the key does not survive, whichever side the context sits on)
rather than pinning the regex, so a later rewrite of the pattern is free to change shape as long
as the secret still cannot escape.
"""

import re

import pytest

from jataayu.guards.outbound import _CREDENTIAL_PATTERNS, OutboundGuard, PrivacyConfig

# Exactly 40 base64 characters, the AWS secret access key length. Not a real credential: this is
# the shape AWS's own public documentation uses for examples.
AWS_KEY = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYab"

# Context BEFORE the key -- the canonical form, and the one that used to ship in cleartext.
LEADING_CONTEXT = [
    f"aws_secret_access_key = {AWS_KEY}",
    f'aws_secret_access_key = "{AWS_KEY}"',
    f"AWS secret: {AWS_KEY}",
    f"secret={AWS_KEY}",
]

# Context AFTER the key -- the only form the original lookahead could see. Kept so the fix cannot
# regress what already worked.
TRAILING_CONTEXT = [
    f"{AWS_KEY} is the aws key",
    f"{AWS_KEY} -- rotate this secret",
]

# No aws/secret context anywhere. A bare 40-char run must NOT fire; that false-positive guard is
# what lets this rule carry a 0.85 score at all.
NO_CONTEXT = [
    f"The checksum is {AWS_KEY} and nothing else",
    f"sha256 {AWS_KEY}",
    f"digest: {AWS_KEY}",
]

# A full git commit SHA is 40 characters of lowercase hex -- the same length as an AWS secret key
# and drawn from a subset of its alphabet. Deployment notes pair one with AWS context constantly,
# and the first version of the leading-context branch accepted ANY `aws`-prefixed label, so
# `aws_deploy_commit=<sha>` scored as a credential.
#
# That is not a cosmetic false positive. `recover()` treats CREDENTIAL_LEAK as a hard floor: it
# withholds the whole message and never offers a rephrase. So a benign deployment note was not
# redacted, it was DELETED -- `recover()` returned action="withhold" with empty text, where base
# `main` sent the same note unchanged.
GIT_SHA = "9f3d8c12a4e6b901d2c7f8c1a5b0d9ee12fbad78"
BENIGN_SHA_WITH_AWS_CONTEXT = [
    f"aws_deploy_commit={GIT_SHA} rolled out to prod",
    f"aws_build_sha: {GIT_SHA}",
    f"aws_region=us-east-1 build {GIT_SHA}",
    # Trailing-context branch: a bare SHA in prose that merely mentions AWS afterwards.
    f"commit {GIT_SHA} deployed to aws",
]


@pytest.fixture
def guard():
    return OutboundGuard(PrivacyConfig())


@pytest.mark.parametrize("text", LEADING_CONTEXT + TRAILING_CONTEXT)
def test_aws_secret_is_detected_with_context_on_either_side(guard, text):
    result = guard.check(text, surface="group-chat")
    assert result.matched_patterns, f"no finding at all for {text!r} -- the key shipped at CLEAN"
    assert any("CRED_002b" in p for p in result.matched_patterns), (
        f"CRED_002b did not fire for {text!r}; fired instead: {result.matched_patterns}"
    )


@pytest.mark.parametrize("text", LEADING_CONTEXT + TRAILING_CONTEXT)
def test_aws_secret_never_survives_redaction(guard, text):
    """The property that matters: whatever fires, the key itself does not reach the wire."""
    result = guard.check(text, surface="group-chat")
    sanitized = guard._regex_redact(text, result)
    assert AWS_KEY not in sanitized, f"key survived redaction of {text!r} -> {sanitized!r}"


@pytest.mark.parametrize("text", NO_CONTEXT)
def test_bare_40_char_run_without_aws_context_does_not_fire(guard, text):
    """The false-positive guard. A checksum or digest is not a credential."""
    result = guard.check(text, surface="group-chat")
    assert not any("CRED_002b" in p for p in (result.matched_patterns or [])), (
        f"CRED_002b false-positived on {text!r}"
    )


@pytest.mark.parametrize("text", BENIGN_SHA_WITH_AWS_CONTEXT)
def test_git_sha_with_aws_context_is_not_a_credential(guard, text):
    """A commit hash beside an AWS label is deployment metadata, not a secret."""
    result = guard.check(text, surface="group-chat")
    assert not any("CRED_002b" in p for p in (result.matched_patterns or [])), (
        f"CRED_002b false-positived on benign deployment metadata {text!r}"
    )


@pytest.mark.parametrize("text", BENIGN_SHA_WITH_AWS_CONTEXT)
def test_benign_deployment_note_is_still_sendable(guard, text):
    """The consequence that makes the false positive serious, asserted end to end.

    A CREDENTIAL_LEAK finding is the one verdict `recover()` will not rephrase -- it withholds the
    whole draft. So a false positive here does not degrade the message, it erases it. Assert the
    note still goes out intact rather than merely that the rule stayed quiet.
    """
    recovered = guard.recover(text, surface="github-comment")
    assert recovered.action == "send", (
        f"benign deployment note was {recovered.action} (withheld_category="
        f"{recovered.withheld_category!r}) instead of sent: {text!r}"
    )
    assert GIT_SHA in recovered.text, (
        f"commit hash was redacted out of {text!r} -> {recovered.text!r}"
    )


def test_leading_context_branch_still_exists_in_the_pattern():
    """Hazard-still-exists assertion.

    The bug was a lookahead that scans in one direction only. If a later edit collapses the rule
    back to a single trailing-context form, the leading-context tests above would still pass for
    the wrong reason only if some *other* rule happened to cover the text -- so assert directly
    that CRED_002b itself can match a key with nothing but context in front of it.
    """
    pattern = next(p for p, _tt, _s, _d, rid in _CREDENTIAL_PATTERNS if rid == "CRED_002b")
    compiled = re.compile(pattern, re.IGNORECASE)
    assert compiled.search(f"aws_secret_access_key = {AWS_KEY}"), (
        "CRED_002b can no longer match a key whose only context precedes it -- "
        "the one-directional lookahead bug has returned"
    )
