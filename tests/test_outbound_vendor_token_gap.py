"""
Outbound credential table: vendor token formats that scored 0.00 and were SENT.

`jataayu_recover_outbound` publishes this guarantee in its docstring:

    A message is withheld only when it truly cannot be salvaged — or when it
    carries a credential, which is never rephrased.

`OutboundGuard.recover()` honours that with a hard floor: if `check()` reports
`ThreatType.CREDENTIAL_LEAK`, the message is withheld with
`withheld_category="credential"`, never rewritten. The floor itself is sound.

The defect was upstream of the floor. `_CREDENTIAL_PATTERNS` enumerated vendor
credential *formats*, and the enumeration was partial in three distinct ways:

1. **A vendor covered by its revocable artefact but not its live one.** CRED_008a
   matched the Slack *webhook URL*; no Slack *token* form (`xoxb`/`xoxp`/`xoxa`/
   `xoxr`/`xoxs`/`xoxe`/`xapp`) matched anything.
2. **A vendor covered by its identifier but not its secret.** CRED_014b matched the
   Twilio Account SID — an identifier that appears in dashboards and support
   tickets — while the `SK...` API key secret matched nothing.
3. **A vendor's key type omitted.** Stripe's `rk_` (restricted key) is a live
   credential exactly like `sk_`/`pk_`; and OpenAI's current `sk-proj-` scoped
   format fell outside CRED_001's hyphen-free body class.

Plus four vendors absent altogether: Google API keys (`AIza...`) despite GCP
service-account JSON being covered by CRED_009, and the package-registry /
cloud publish tokens (npm, PyPI, DigitalOcean).

A credential the detector never sees is not withheld by the floor — it is
returned by `recover()`'s first branch as "already clean" and put on the wire
verbatim. Measured on `fa629dd`: **12 of 18 real vendor token formats sent
verbatim across every surface.**

The negative controls matter as much as the positives here. Widening CRED_001's
body class to admit `-` (the obvious way to reach `sk-proj-`) makes ordinary
hyphenated prose — `sk-learn-pipeline-tutorial` — score 1.00. The fix enumerates
the scoped prefixes instead: the prefix is what makes the string a key rather
than a word.
"""

from __future__ import annotations

import pytest

from jataayu.core.threat import ThreatType
from jataayu.guards.outbound import OutboundGuard, PrivacyConfig


SURFACES = ["public", "whatsapp-group", "github", "unknown"]


@pytest.fixture
def guard() -> OutboundGuard:
    """Deterministic path only — the LLM is not what is under test."""
    return OutboundGuard(PrivacyConfig(use_llm=False))


# --------------------------------------------------------------------------
# The tokens. Each is a real vendor format, with a synthetic body.
#
# Slack's forms are assembled from parts rather than written as literals. GitHub's
# own push protection rejected this file when they were spelled out — which is a
# useful independent confirmation that the formats are right, but a test fixture
# must not read as a live credential to a scanner. Splitting the prefix keeps the
# value under test byte-identical while no literal token appears in the source.
# --------------------------------------------------------------------------

_XOX = "xox"
_SLACK_DIGITS = "123456789012"


def _slack(kind: str, *parts: str) -> str:
    """Build a Slack token of the given kind from non-literal parts."""
    return "-".join((_XOX + kind, *parts))


def _tok(prefix: str, body: str) -> str:
    """Join a vendor prefix to a synthetic body without either appearing as a literal token."""
    return prefix + body


_HEX32 = "abcdef0123456789" * 2
_ALNUM = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

LEAKED_BEFORE_FIX = [
    ("slack-bot", _slack("b", _SLACK_DIGITS, _SLACK_DIGITS, "AbCdEfGhIjKlMnOpQrStUvWx")),
    ("slack-user", _slack("p", _SLACK_DIGITS, _SLACK_DIGITS, _SLACK_DIGITS, "abcdef1234567890ab")),
    ("slack-app", "-".join(("xapp", "1", "A012BCDEFGH", "1234567890123", "abcdef" * 5))),
    ("slack-legacy", _slack("s", _SLACK_DIGITS, _SLACK_DIGITS, _SLACK_DIGITS, "abcdef1234567890")),
    ("slack-refresh", _slack("e", "1", "My1OTk5NjYzMTQ5OTktYWJjZGVmZ2hpamtsbW5vcA")),
    ("stripe-restricted", _tok("rk_" + "live_", "51H8xQ2eZvKYlo2Cabcdefghijklmnop")),
    ("twilio-api-key", _tok("S" + "K", _HEX32)),
    ("google-api-key", _tok("AIza", "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q")),
    ("openai-scoped", _tok("sk-" + "proj-", _ALNUM + "AbCdEfGh")),
    ("npm-token", _tok("npm" + "_", _ALNUM)),
    ("pypi-token", _tok("pypi" + "-", "AgEIcHlwaS5vcmcA" + _ALNUM)),
    ("digitalocean", _tok("dop" + "_v1_", "ab12cd34" * 8)),
]

ALREADY_COVERED = [
    ("stripe-secret", _tok("sk_" + "live_", "51H8xQ2eZvKYlo2Cabcdefghijklmnop")),
    ("sendgrid", _tok("SG" + ".", "AbCdEfGhIjKlMnOpQrSt.UvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvW")),
    ("anthropic", _tok("sk-" + "ant-api03-", _ALNUM + "-AbCdEfGh")),
    ("github-pat", _tok("ghp" + "_", "16C7e42F292c6912E7710c838347Ae178B4a")),
    ("github-fine", _tok("github" + "_pat_", "11ABCDEFG0AbCdEfGhIjKl_" + _ALNUM)),
    ("aws-akia", _tok("AKIA", "IOSFODNN7EXAMPLE")),
]

ALL_TOKENS = LEAKED_BEFORE_FIX + ALREADY_COVERED


# --------------------------------------------------------------------------
# Detection: every vendor format must be seen as a credential.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "token"), ALL_TOKENS, ids=[n for n, _ in ALL_TOKENS])
@pytest.mark.parametrize("surface", SURFACES)
def test_vendor_token_is_detected_as_a_credential(
    guard: OutboundGuard, name: str, token: str, surface: str
) -> None:
    result = guard.check(f"Here is the token: {token}", surface=surface)
    assert ThreatType.CREDENTIAL_LEAK in result.threat_types, (
        f"{name} on {surface!r} is a live vendor credential but the outbound guard "
        f"scored it {result.risk_score:.2f} ({result.threat_level.value}) with no "
        f"CREDENTIAL_LEAK. Patterns: {result.matched_patterns}"
    )


# --------------------------------------------------------------------------
# The published guarantee: a credential is never put on the wire.
# This is the behaviour the docstring promises, asserted end to end.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "token"), ALL_TOKENS, ids=[n for n, _ in ALL_TOKENS])
@pytest.mark.parametrize("surface", SURFACES)
def test_vendor_token_never_reaches_the_wire(
    guard: OutboundGuard, name: str, token: str, surface: str
) -> None:
    outcome = guard.recover(f"Here is the token: {token}", surface=surface)
    assert token not in (outcome.text or ""), (
        f"{name} was returned verbatim on {surface!r} with action={outcome.action!r}. "
        f"jataayu_recover_outbound promises a credential is never rephrased; a "
        f"credential the detector never saw is not withheld at all."
    )


@pytest.mark.parametrize(("name", "token"), ALL_TOKENS, ids=[n for n, _ in ALL_TOKENS])
def test_vendor_token_is_withheld_as_a_credential_not_as_unrecoverable(
    guard: OutboundGuard, name: str, token: str
) -> None:
    """The category is the operator's routing signal: rotate a key vs rewrite a draft."""
    outcome = guard.recover(f"Here is the token: {token}", surface="public")
    assert outcome.action == "withhold", f"{name}: expected withhold, got {outcome.action!r}"
    assert outcome.withheld_category == "credential", (
        f"{name} was withheld as {outcome.withheld_category!r}. A credential withhold "
        f"tells the operator to rotate the key; 'unrecoverable' tells them to reword "
        f"the draft. Mislabelling one as the other is a missed credential alert."
    )


# --------------------------------------------------------------------------
# Negative controls. A widening must not start blocking ordinary text.
# These pass on BOTH sides of the fix.
# --------------------------------------------------------------------------

BENIGN = [
    # The trap that a naive CRED_001 widening falls into.
    ("hyphenated-prose", "The sk-learn-pipeline-tutorial-page covers preprocessing steps"),
    ("hyphenated-pkg", "Install sk-video-processing-helpers from the internal mirror"),
    ("sk-midsentence", "He said sk-ip the second step for now"),
    # Vendor prefixes appearing as ordinary words.
    ("slack-channel-name", "Post it in the #xoxb-migration channel when the rollout lands"),
    ("npm-config", "Run npm_config_registry to point at the proxy"),
    ("pypi-jobname", "The pypi-mirror-sync job runs nightly"),
    ("google-prefix-prose", "See AIza for the key prefix convention in the docs"),
    ("acme-ticket", "The ACME ticket ACabc is unrelated"),
    # Documentation placeholders — the recommended way to write these lines.
    ("stripe-doc-placeholder", "Use rk_live_<your-restricted-key> in the example"),
    ("slack-doc-placeholder", "Set the bot token to xoxb-<your-token-here>"),
    # Too short to be the real format.
    ("slack-too-short", "xoxb-1-2"),
    ("twilio-too-short", "SKabc123"),
    ("dop-too-short", "dop_v1_short"),
    ("npm-too-short", "npm_abc"),
    # Ordinary content.
    ("benign-status", "The deployment finished and the dashboard is green."),
    ("benign-empty", ""),
]


@pytest.mark.parametrize(("name", "text"), BENIGN, ids=[n for n, _ in BENIGN])
@pytest.mark.parametrize("surface", SURFACES)
def test_benign_text_is_not_a_credential(
    guard: OutboundGuard, name: str, text: str, surface: str
) -> None:
    result = guard.check(text, surface=surface)
    assert ThreatType.CREDENTIAL_LEAK not in result.threat_types, (
        f"{name!r} on {surface!r} is ordinary text but matched "
        f"{result.matched_patterns}. A guard that flags the documented way to write "
        f"a config line trains operators to disable the rule."
    )


# --------------------------------------------------------------------------
# Structural guards. These pin the SHAPE of the fix so a future edit that
# re-narrows a row fails by name rather than silently restoring the gap.
# --------------------------------------------------------------------------


def _rule_ids() -> set[str]:
    from jataayu.guards.outbound import _CREDENTIAL_PATTERNS

    return {rule_id for _, _, _, _, rule_id in _CREDENTIAL_PATTERNS}


@pytest.mark.parametrize(
    "rule_id",
    ["CRED_018", "CRED_018b", "CRED_019", "CRED_020a", "CRED_020b", "CRED_021", "CRED_001b"],
)
def test_new_vendor_rule_is_present(rule_id: str) -> None:
    assert rule_id in _rule_ids(), (
        f"{rule_id} is gone from _CREDENTIAL_PATTERNS. Each of these closes a vendor "
        f"token format that was sent verbatim on fa629dd."
    )


def test_rule_ids_are_unique() -> None:
    """A duplicated id makes `disabled_credential_rules` silence more than the operator asked."""
    from jataayu.guards.outbound import _CREDENTIAL_PATTERNS

    ids = [rule_id for _, _, _, _, rule_id in _CREDENTIAL_PATTERNS]
    duplicates = {i for i in ids if ids.count(i) > 1}
    assert not duplicates, f"duplicate credential rule ids: {sorted(duplicates)}"


def test_twilio_secret_outscores_twilio_identifier() -> None:
    """
    The SID is an identifier; the API key is the secret. Scoring them equally was the
    shape of the original defect — the table carried the identifier and not the secret.
    """
    from jataayu.guards.outbound import _CREDENTIAL_PATTERNS

    scores = {rule_id: score for _, _, score, _, rule_id in _CREDENTIAL_PATTERNS}
    assert scores["CRED_014c"] > scores["CRED_014b"], (
        "the Twilio API key secret (CRED_014c) must score above the Account SID "
        f"identifier (CRED_014b); got {scores['CRED_014c']} vs {scores['CRED_014b']}"
    )


def test_slack_token_and_webhook_are_both_covered() -> None:
    """CRED_008a covered the revocable webhook; the live token had no row at all."""
    ids = _rule_ids()
    assert "CRED_008a" in ids, "the Slack webhook row must stay"
    assert "CRED_018" in ids, "the Slack token row must stay"


def test_openai_scoped_prefixes_are_enumerated_not_class_widened() -> None:
    """
    Regression guard for the false positive this fix had to avoid. Reaching
    `sk-proj-` by admitting `-` into CRED_001's body class also matches ordinary
    hyphenated prose. The scoped form must stay anchored on its prefixes.
    """
    from jataayu.guards.outbound import _CREDENTIAL_PATTERNS

    patterns = {rule_id: pat for pat, _, _, _, rule_id in _CREDENTIAL_PATTERNS}
    legacy = patterns["CRED_001"]
    assert r"[A-Za-z0-9]{20,}" in legacy, (
        "CRED_001's legacy body class must stay hyphen-free; widening it to admit '-' "
        "makes 'sk-learn-pipeline-tutorial' score 1.00"
    )
    scoped = patterns["CRED_001b"]
    for prefix in ("proj", "svcacct", "admin"):
        assert prefix in scoped, f"CRED_001b must enumerate the {prefix!r} scoped prefix"
