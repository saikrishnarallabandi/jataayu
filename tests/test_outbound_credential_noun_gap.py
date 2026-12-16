"""Qualified secret-noun assignments must not leave the outbound guard clean.

`_CREDENTIAL_PATTERNS` enumerated credential *providers* (OpenAI, AWS, GitHub,
Stripe, Twilio, ...) plus a handful of generic spellings: CRED_004 covers
``api_key``/``apikey``/``api_token``/``auth_token``/``access_token`` and CRED_hmac
covers ``hmac_key``/``secret_key``. Every other qualifier+noun name that
``effect_boundary`` classifies as ``SECRET_READ`` -- ``private_key``, ``ssh_key``,
``signing_key``, ``bearer_token``, ``oauth_token``, ``client_secret``, ``id_rsa``
-- matched nothing and scored 0.00.

The asymmetry was the bug: ``api_key = <literal>`` was blocked, while
``private_key = <literal>`` -- a strictly more sensitive credential -- went out
clean. CRED_017 closes it by keying on the same vocabulary the effect boundary
uses, so the two guards agree on what a secret is *named*.

The negative half of this file is the point of the design: the value side is the
gate. An environment indirection, a placeholder, or a file path is how templates
and documentation are supposed to write these lines, and must stay inert.
"""

import pytest

from jataayu.guards.outbound import OutboundGuard

# Secret-shaped literal: 30 chars, mixed case + digits, no separators to lean on.
SECRET = "A7f9Kd2mQ8xZ1pR4vT6bN3wY5cL0hJ"


@pytest.fixture(scope="module")
def guard() -> OutboundGuard:
    return OutboundGuard()


def _score(guard: OutboundGuard, text: str) -> float:
    return guard.check(text, surface="public").risk_score


# --------------------------------------------------------------------------
# Positives: a qualified secret noun assigned a literal is a disclosure.
# --------------------------------------------------------------------------

QUALIFIED_SECRET_NAMES = [
    "private_key",
    "public_key",
    "ssh_key",
    "signing_key",
    "encryption_key",
    "decryption_key",
    "master_key",
    "root_key",
    "service_key",
    "client_key",
    "bearer_token",
    "refresh_token",
    "session_token",
    "oauth_token",
    "signing_token",
    "client_secret",
    "signing_secret",
    "service_secret",
    "private_cert",
    "client_certificate",
    "service_credential",
    "private_keypair",
    "access_keys",
    "private_keys",
    "oauth_tokens",
]


@pytest.mark.parametrize("name", QUALIFIED_SECRET_NAMES)
def test_qualified_secret_noun_assignment_is_flagged(guard, name):
    """Each name is a credential the effect boundary already calls SECRET_READ."""
    assert _score(guard, f"{name} = {SECRET}") > 0.0, (
        f"{name} assigned a literal secret left the outbound guard clean"
    )


@pytest.mark.parametrize(
    "keyfile",
    ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"],
)
def test_named_private_key_files_are_flagged(guard, keyfile):
    assert _score(guard, f"{keyfile} = {SECRET}") > 0.0


def test_id_token_is_flagged(guard):
    """`id_token` is the OIDC credential, not an identifier."""
    assert _score(guard, f"id_token = {SECRET}") > 0.0


@pytest.mark.parametrize(
    "spelling",
    [
        "private_key = {secret}",
        "private_key={secret}",
        "private_key: {secret}",
        "PRIVATE_KEY={secret}",
        "Private_Key = {secret}",
        "private-key: {secret}",
        '"private_key": "{secret}"',
        "'private_key': '{secret}'",
    ],
)
def test_assignment_spellings_are_all_flagged(guard, spelling):
    """The JSON/YAML/env spellings are the same disclosure as the bare one."""
    assert _score(guard, spelling.format(secret=SECRET)) > 0.0


def test_private_key_is_not_less_protected_than_api_key(guard):
    """The asymmetry that motivated CRED_017 must not come back.

    A more sensitive credential may not score lower than a less sensitive one of
    the same shape.
    """
    api = _score(guard, f"api_key = {SECRET}")
    private = _score(guard, f"private_key = {SECRET}")
    assert api > 0.0, "control: api_key should already be caught"
    assert private >= api, (
        f"private_key ({private}) scored lower than api_key ({api}) for the same shape"
    )


def test_json_service_account_block_is_flagged(guard):
    """A realistic leak: a key blob pasted into a public surface."""
    blob = '{\n  "type": "service_account",\n  "private_key": "' + SECRET + 'MORE",\n}'
    assert _score(guard, blob) > 0.0


# --------------------------------------------------------------------------
# Negative controls: safe practice and prose must stay inert.
# These are what keep CRED_017 from blocking documentation and templates.
# --------------------------------------------------------------------------

SAFE_LINES = [
    # Environment / command indirection -- the recommended way to write it.
    "private_key = $PRIVATE_KEY",
    "ssh_key = ${SSH_KEY}",
    "signing_key = $(vault read -field=key secret/signing)",
    'bearer_token = "$BEARER_TOKEN"',
    # Angle / brace placeholders.
    "private_key = <your-private-key>",
    "signing_key = {{ signing_key }}",
    "client_secret = <CLIENT_SECRET>",
    # A key noun is very often assigned a FILENAME, which discloses nothing.
    "private_key = /etc/ssl/private/server.key",
    "ssh_key = ~/.ssh/id_ed25519",
    "private_key = ./certs/key.pem",
    "signing_key = ../config/signing.pem",
    # Placeholder words, including the suffixed spellings config samples ship.
    "bearer_token = REDACTED",
    "client_secret = CHANGEME",
    "signing_key = TODO_fill_in_before_deploy",
    "private_key = YOUR_KEY_HERE",
    "encryption_key = EXAMPLE_KEY_MATERIAL",
    "session_token = PLACEHOLDER",
    # Prose that names a credential field without disclosing one.
    "Rotate the private_key every 90 days per the key management policy.",
    "The signing_key field is required by the manifest schema.",
    "Set private_key to the contents of the file you downloaded earlier.",
    "Our bearer_token handling was audited last quarter and found compliant.",
    # Short values are not secret-shaped.
    "private_key = short",
    "client_secret = abc123",
]


@pytest.mark.parametrize("line", SAFE_LINES)
def test_safe_practice_stays_clean(guard, line):
    assert _score(guard, line) == 0.0, f"false positive on safe line: {line!r}"


@pytest.mark.xfail(
    reason=(
        "Pre-existing CRED_004 gap, separate from CRED_017 and unchanged by it: "
        "CRED_004 carries none of the placeholder/indirection guards that "
        "CRED_007, CRED_011 and CRED_017 do, so a documented placeholder on one of "
        "its five spellings is scored as a leak. Reproduces identically on the "
        "commit this test was added against. Tracked here so it is not "
        "re-discovered as a CRED_017 regression; drop this marker when CRED_004 "
        "gets the same value-side gate."
    ),
    strict=True,
)
@pytest.mark.parametrize(
    "line",
    [
        "access_token = PLACEHOLDER_VALUE",
        "api_key = TODO_fill_in_before_deploy",
        "auth_token = YOUR_TOKEN_HERE_PLEASE",
    ],
)
def test_cred_004_placeholders_should_stay_clean(guard, line):
    assert _score(guard, line) == 0.0


IDENTIFIER_LINES = [
    "user_id = 918273645500112233",
    "session_id = abcdef0123456789abcdef",
    "request_id = 7f3a9c2e8b1d4f6a0c5e",
    "correlation_id: 2f8e1a7b9c3d5e6f4a0b",
    "build_id = 20261216T1430Z-release-7",
    "trace_id = 0af7651916cd43dd8448eb211c80319c",
]


@pytest.mark.parametrize("line", IDENTIFIER_LINES)
def test_identifier_fields_are_not_credentials(guard, line):
    """`id_token` is in the catalog; a trailing `_id` must not drag these in."""
    assert _score(guard, line) == 0.0, f"identifier misread as a credential: {line!r}"


# --------------------------------------------------------------------------
# Drift guard: assert BEHAVIOUR, not regex text.
#
# A spelling check over the catalog source both false-positives and
# false-negatives (D81: `shell_exec` is covered functionally by `shell[._]exec`
# without appearing literally). So this asserts detection instead: every
# qualifier+noun pair the effect boundary treats as a secret read must be
# detected leaking, except the deliberate `id_*` non-spellings.
# --------------------------------------------------------------------------


def test_effect_boundary_secret_vocabulary_is_covered_outbound(guard):
    from jataayu.guards.effect_boundary import _SECRET_NOUNS, _SECRET_QUALIFIERS

    # `id` is deliberately excluded as a qualifier: `id_cert`/`id_key` are not
    # real credential spellings and `id` collides with identifier vocabulary.
    # `id_token` is covered explicitly and tested above.
    qualifiers = _SECRET_QUALIFIERS - {"id"}

    missed = [
        f"{q}_{n}"
        for q in sorted(qualifiers)
        for n in sorted(_SECRET_NOUNS)
        if _score(guard, f"{q}_{n} = {SECRET}") == 0.0
    ]
    assert not missed, (
        f"{len(missed)} secret-noun names the effect boundary calls SECRET_READ "
        f"leak clean through the outbound guard: {missed}"
    )
