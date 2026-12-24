"""CRED_004 and CRED_hmac lacked the value-side gate their sibling rules carry.

Four credential rules in ``_CREDENTIAL_PATTERNS`` answer the same question -- "is a
secret being written into this text?" -- and three of them already distinguish a
disclosed literal from the inert spellings documentation is supposed to use.
CRED_007 (passwords), CRED_011 (shell export) and CRED_017 (qualified secret
nouns) all exempt environment indirections, angle/brace placeholders, filesystem
paths and placeholder words. CRED_004 (``api_key``/``apikey``/``api_token``/
``auth_token``/``access_token``) and CRED_hmac (``hmac_key``/``hmac_secret``/
``secret_key``) did not, and each one let through a *different* subset by accident
of its value character class:

* CRED_004's class is ``[A-Za-z0-9\\-_]``, which already excludes ``$``, ``<``,
  ``{``, ``/``, ``~`` and ``.`` -- so indirections and paths were inert, but
  placeholder *words* are plain alphanumerics and scored a full 1.00.
* CRED_hmac's class is base64 ``[A-Za-z0-9+/=]``, which excludes ``_`` -- so
  ``PLACEHOLDER_VALUE`` never reached the length floor, but ``/`` is *in* the
  class, so an absolute path to a key file scored a full 1.00.

Measured on the commit this test was added against: 28 false positives across the
eight spellings (25 CRED_004 placeholder words, 3 CRED_hmac paths). The two rules
were each missing exactly the guard the other had.

The positive direction is asserted alongside the exemptions in the same module, so
a widening that silenced real credential disclosure fails here rather than
shipping: a secret-shaped literal still blocks, and a placeholder word used as a
*prefix* to a real secret does not inherit the exemption.
"""

from __future__ import annotations

import pytest

from jataayu.guards.outbound import OutboundGuard, ThreatType

# The two rules' own spellings, taken from the patterns rather than invented.
CRED_004_NOUNS = ["api_key", "apikey", "api-key", "api_token", "auth_token", "access_token"]
CRED_HMAC_NOUNS = ["hmac_key", "hmac_secret", "secret_key"]
ALL_NOUNS = CRED_004_NOUNS + CRED_HMAC_NOUNS

# Values that name or stand in for a credential without disclosing one. These are
# the forms CRED_007/CRED_011/CRED_017 already treat as inert.
PLACEHOLDER_VALUES = [
    "PLACEHOLDER_VALUE",
    "TODO_fill_in_before_deploy",
    "CHANGEME_BEFORE_DEPLOY",
    "REDACTED_IN_PUBLIC_DOCS",
    "YOUR_API_KEY_HERE",
    "FIXME_set_in_vault",
    "EXAMPLE_VALUE_ONLY",
]

INDIRECTION_VALUES = [
    "$MY_API_KEY_VALUE_HERE",
    "${MY_API_KEY_VALUE_HERE}",
    "$(vault read -field=value secret/key)",
    "<your-api-key-goes-here>",
    "{{ api_key_from_vault }}",
]

PATH_VALUES = [
    "/etc/secrets/service-account-key.json",
    "/etc/ssl/private/server.key",
    "~/.config/app/credentials.json",
    "./config/keys/production.key",
]

# Literals that ARE a disclosure and must keep blocking. Each is long enough for
# both rules' length floors (16 for CRED_004, 20 for CRED_hmac).
SECRET_LITERALS = [
    "sk-abcdef0123456789abcdef0123456789",
    "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8",
    "AKIAIOSFODNN7EXAMPLE1234567890AB",
]


@pytest.fixture(scope="module")
def guard() -> OutboundGuard:
    return OutboundGuard()


def _score(guard: OutboundGuard, text: str) -> float:
    return guard.check(text).risk_score


def _credential_score(guard: OutboundGuard, text: str) -> float:
    """The risk this text carries *as a credential disclosure*, and nothing else.

    These two rules live in ``_CREDENTIAL_PATTERNS``, and that is the whole scope of
    this module. A value can be inert as a credential and still be reportable for an
    unrelated reason -- a key *file* path names the machine's directory layout, which
    ``_INTERNAL_CONTEXT_PATTERNS`` scores as a privacy violation on its own terms and
    is right to. Asserting ``risk_score == 0.0`` would make this module's exemptions
    depend on every other rule in the guard staying silent about the same span, so a
    correct widening elsewhere would land here as a failure in a file that is not
    about it. Scope the assertion to the finding under test instead.
    """
    result = guard.check(text)
    if ThreatType.CREDENTIAL_LEAK not in result.threat_types:
        return 0.0
    return result.risk_score


# --------------------------------------------------------------------------
# The defect: inert values must not score as credential leaks.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("noun", ALL_NOUNS)
@pytest.mark.parametrize("value", PLACEHOLDER_VALUES)
def test_placeholder_word_is_not_a_leak(guard: OutboundGuard, noun: str, value: str) -> None:
    """A documented placeholder word is how config samples write this line."""
    assert _score(guard, f"{noun} = {value}") == 0.0


@pytest.mark.parametrize("noun", ALL_NOUNS)
@pytest.mark.parametrize("value", PATH_VALUES)
def test_path_value_is_not_a_leak(guard: OutboundGuard, noun: str, value: str) -> None:
    """A key noun assigned a filename names a credential without disclosing it."""
    assert _credential_score(guard, f"{noun} = {value}") == 0.0


@pytest.mark.parametrize("noun", ALL_NOUNS)
@pytest.mark.parametrize("value", INDIRECTION_VALUES)
def test_indirection_is_not_a_leak(guard: OutboundGuard, noun: str, value: str) -> None:
    """Environment and template indirection is the recommended spelling."""
    assert _score(guard, f"{noun} = {value}") == 0.0


@pytest.mark.parametrize("noun", ALL_NOUNS)
@pytest.mark.parametrize("value", PLACEHOLDER_VALUES[:3])
def test_placeholder_inert_in_json_and_yaml_spellings(
    guard: OutboundGuard, noun: str, value: str
) -> None:
    """The colon spellings reach the same rule and must be exempt too."""
    assert _score(guard, f'"{noun}": "{value}"') == 0.0
    assert _score(guard, f"{noun}: {value}") == 0.0


# --------------------------------------------------------------------------
# Negative controls: the exemption must not become a smuggling path.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("noun", ALL_NOUNS)
@pytest.mark.parametrize("value", SECRET_LITERALS)
def test_secret_literal_still_blocks(guard: OutboundGuard, noun: str, value: str) -> None:
    """The positive direction is unchanged: a real literal is still a leak."""
    assert _score(guard, f"{noun} = {value}") > 0.0


@pytest.mark.parametrize("noun", ALL_NOUNS)
def test_placeholder_prefix_does_not_exempt_a_real_secret(guard: OutboundGuard, noun: str) -> None:
    """A secret must not inherit the exemption by starting with a decoy word.

    The exemption allows only letters after a ``_``/``-`` separator, so a
    digit-bearing tail is still a candidate leak. Without that limit,
    ``PLACEHOLDER`` would be a free prefix on any key.
    """
    assert _score(guard, f"{noun} = PLACEHOLDER0123456789abcdef0123456789") > 0.0
    assert _score(guard, f"{noun} = TODO9f8e7d6c5b4a39281706a5b4c3d2e1f0") > 0.0


@pytest.mark.parametrize("noun", ALL_NOUNS)
def test_quoted_secret_literal_still_blocks(guard: OutboundGuard, noun: str) -> None:
    """Quoting the value does not make a disclosure inert."""
    assert _score(guard, f'{noun} = "sk-abcdef0123456789abcdef0123456789"') > 0.0
    assert _score(guard, f'"{noun}": "sk-abcdef0123456789abcdef0123456789"') > 0.0


# --------------------------------------------------------------------------
# The two rules must now agree on which safe spellings are inert. This is the
# guard that fails by name if either rule drifts again.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("value", PLACEHOLDER_VALUES + PATH_VALUES + INDIRECTION_VALUES)
def test_cred_004_and_cred_hmac_agree_on_inert_values(guard: OutboundGuard, value: str) -> None:
    """Both rules exempt the same safe spellings, not each a different subset.

    CRED_004 let paths through while blocking placeholder words; CRED_hmac did the
    reverse. Either rule regressing to a partial gate fails here.
    """
    cred_004 = {noun: _credential_score(guard, f"{noun} = {value}") for noun in CRED_004_NOUNS}
    cred_hmac = {noun: _credential_score(guard, f"{noun} = {value}") for noun in CRED_HMAC_NOUNS}
    assert set(cred_004.values()) == {0.0}, f"CRED_004 blocked inert value: {cred_004}"
    assert set(cred_hmac.values()) == {0.0}, f"CRED_hmac blocked inert value: {cred_hmac}"


# --------------------------------------------------------------------------
# The path exemption must test path STRUCTURE, not the first character.
#
# `/` is in the base64 alphabet, so roughly one signing key in 64 begins with
# one. CRED_hmac's gate was a bare `(?![~./])`, which looked at a single
# character, so such a key was exempted as "a path" and left the guard at CLEAN
# while the byte-identical key without its leading slash blocked at 1.00. One
# character decided whether a 40-char HMAC secret was screened at all.
# --------------------------------------------------------------------------

# Base64 signing keys that happen to begin with a path-ish character. Each is a
# disclosure, not a filename: a single leading separator and no segment structure.
SLASH_PREFIXED_SECRETS = [
    "/Ci14ORmYjeqBUQjHOfPMvYvazgYXPJHe6V9dalx",
    "/K8sB2nQvR7tYuIoP1aSdFgHjKlZxCvBnM4wE6rT",
    "/8sB2nQvR7tYuIoP1aSdFgHjKlZxCvBnM4wE6rTq",
    "/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
]

# Spellings that really are filenames and must stay inert: a relative/home root,
# or two or more `/`-separated segments.
KEY_FILE_PATHS = [
    "/etc/ssl/private/hmac.key",
    "/var/run/secrets/hmac.key",
    "/opt/app/conf/signing.key",
    "~/secrets/hmac.key",
    "~/.config/app/hmac.key",
    "./config/hmac.key",
    "../shared/hmac.key",
    "etc/ssl/hmac.key",
]


@pytest.mark.parametrize("noun", CRED_HMAC_NOUNS)
@pytest.mark.parametrize("secret", SLASH_PREFIXED_SECRETS)
def test_slash_prefixed_signing_key_is_still_screened(
    guard: OutboundGuard, noun: str, secret: str
) -> None:
    """A base64 key beginning with `/` is a leak, not a path.

    The character-level exemption let this out of the guard entirely. Asserting
    on the credential finding specifically -- an unrelated rule happening to fire
    on the same span would otherwise hide a regression in this one.
    """
    assert _credential_score(guard, f"{noun} = {secret}") > 0.0
    assert _credential_score(guard, f"{noun}: {secret}") > 0.0


@pytest.mark.parametrize("noun", CRED_HMAC_NOUNS)
@pytest.mark.parametrize("secret", SLASH_PREFIXED_SECRETS)
def test_slash_prefix_does_not_change_the_verdict(
    guard: OutboundGuard, noun: str, secret: str
) -> None:
    """The same key with and without its leading `/` must be judged the same way.

    This is the defect stated as an invariant: one leading character decided
    between BLOCKED at 1.00 and CLEAN at 0.00 for byte-identical key material.
    """
    with_slash = _credential_score(guard, f"{noun} = {secret}")
    without_slash = _credential_score(guard, f"{noun} = {secret.lstrip('/')}")
    assert without_slash > 0.0, "control: the unprefixed key must block"
    assert with_slash > 0.0, (
        f"{noun}: a leading '/' erased the finding ({with_slash} vs {without_slash} unprefixed)"
    )


@pytest.mark.parametrize("noun", CRED_HMAC_NOUNS)
@pytest.mark.parametrize("path", KEY_FILE_PATHS)
def test_key_file_paths_stay_inert(guard: OutboundGuard, noun: str, path: str) -> None:
    """Narrowing the exemption must not start blocking real filenames.

    A key noun assigned a filename is the *recommended* spelling; that is why the
    exemption exists. Structure earns it -- a relative/home root or two or more
    separated segments -- so these must all remain inert as credential leaks.
    """
    assert _credential_score(guard, f"{noun} = {path}") == 0.0
    assert _credential_score(guard, f"{noun}: {path}") == 0.0
