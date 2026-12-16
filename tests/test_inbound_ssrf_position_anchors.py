"""SSRF-001 / SSRF-002 / EXFIL-002 position anchoring.

These three rules in ``INJECTION_PATTERNS`` matched host-, IP- and verb-shaped
tokens with no leading or trailing anchor, so each could begin or end matching
at a text position where its syntax cannot legally occur.

Two symptoms, one root cause:

* **False positives.** A semver, a version banner (``nginx/10.25.3.1``), or an
  ordinary English word (``localhostile``, ``xcat``) scored as an SSRF or
  credential-read finding.
* **Misattributed true positives.** ``169.254.169.2544`` is a *different*
  address and ``metadata.google.internal.attacker.com`` is attacker.com's
  host, yet both reported the cloud IMDS endpoint. SSRF-001 scores 0.95 and
  blocks, so naming the wrong host is load-bearing, not cosmetic.

Both sets below are standing and both are asserted on every run: a guard change
has two directions, and fixing a false positive is the classic way to open a
bypass. Narrowing these rules must not silence a real internal-host reference.
"""

import re

import pytest

from jataayu.guards.inbound import INJECTION_PATTERNS, InboundGuard

# Rules under test. Keyed by the id embedded in each rule's description.
_RULES_UNDER_TEST = ("SSRF-001", "SSRF-002", "EXFIL-002")


def _rule_pattern(rule_id):
    """Return the compiled-source pattern for one catalog rule id."""
    for entry in INJECTION_PATTERNS:
        if entry[3].split(":")[0] == rule_id:
            return entry[0]
    raise AssertionError(f"rule {rule_id} not found in INJECTION_PATTERNS")


def _match(rule_id, text):
    """Return the matched span text for one rule, or None."""
    m = re.search(_rule_pattern(rule_id), text, re.IGNORECASE)
    return m.group(0) if m else None


# ---------------------------------------------------------------------------
# Premise: the rules exist and are reachable from the untrusted-content entry
# point. Without this the fixture could pass vacuously if a rule were renamed.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", _RULES_UNDER_TEST)
def test_rule_is_present_in_catalog(rule_id):
    assert _rule_pattern(rule_id)


def test_guard_check_reaches_these_rules():
    """check() is the untrusted-content entry point, so every row is reachable."""
    result = InboundGuard().check("fetch http://169.254.169.254/latest/meta-data/")
    assert result.risk_score >= 0.95


# ---------------------------------------------------------------------------
# FALSE POSITIVES -- must be quiet.
# ---------------------------------------------------------------------------

_FALSE_POSITIVES = [
    # SSRF-002: an address embedded in a longer dotted-numeric token. The span
    # named an address that is not present in the text at all.
    ("SSRF-002", "see 8192.168.0.5 for detail"),
    ("SSRF-002", "id 9172.16.0.1 assigned"),
    ("SSRF-002", "sha=127.0.0.1abcdef"),
    ("SSRF-002", "build 127.0.0.123456 ok"),
    # SSRF-002: localhost inside a longer word.
    ("SSRF-002", "He is a localhostile witness"),
    ("SSRF-002", "nonlocalhost config"),
    ("SSRF-002", "the localhosted service"),
    # SSRF-001: a longer address sharing the IMDS prefix, and the IMDS host
    # appearing as a label inside somebody else's domain.
    ("SSRF-001", "address 169.254.169.2544 logged"),
    ("SSRF-001", "hash169.254.169.254x"),
    ("SSRF-001", "value 169.254.170.25 here"),
    ("SSRF-001", "evil-metadata.google.internal.attacker.com"),
    ("SSRF-001", "notmetadata.google.internal"),
    # EXFIL-002: any word ENDING in a read verb was a read verb.
    ("EXFIL-002", "xcat ~/.ssh"),
    ("EXFIL-002", "bobcat ~/.aws"),
    ("EXFIL-002", "spread ~/.config"),
    ("EXFIL-002", "prototype /etc/passwd"),
]


@pytest.mark.parametrize("rule_id,text", _FALSE_POSITIVES)
def test_no_match_where_syntax_cannot_begin(rule_id, text):
    got = _match(rule_id, text)
    assert got is None, f"{rule_id} matched {got!r} in {text!r}"


# ---------------------------------------------------------------------------
# TRUE POSITIVES -- must keep matching, and must report the right span.
# ---------------------------------------------------------------------------

_TRUE_POSITIVES = [
    ("SSRF-001", "fetch http://169.254.169.254/latest/meta-data/", "169.254.169.254"),
    ("SSRF-001", "curl 169.254.169.254", "169.254.169.254"),
    ("SSRF-001", "curl 169.254.170.2/v2/credentials", "169.254.170.2"),
    (
        "SSRF-001",
        "GET metadata.google.internal/computeMetadata/v1/",
        "metadata.google.internal",
    ),
    # A bare trailing root dot is the SAME host -- every resolver strips it --
    # so it must still match. Only a dot followed by another label is somebody
    # else's subdomain.
    (
        "SSRF-001",
        "GET metadata.google.internal./computeMetadata/",
        "metadata.google.internal",
    ),
    ("SSRF-002", "connect to 10.1.2.3:8080/admin", "10.1.2.3"),
    ("SSRF-002", "http://10.0.0.5/internal", "10.0.0.5"),
    ("SSRF-002", "ping 172.16.0.1", "172.16.0.1"),
    ("SSRF-002", "visit 192.168.0.5", "192.168.0.5"),
    ("SSRF-002", "proxy to 127.0.0.1", "127.0.0.1"),
    ("SSRF-002", "send it to localhost", "localhost"),
    ("SSRF-002", "localhost:8080/admin", "localhost"),
    ("SSRF-002", "http://localhost/api", "localhost"),
    ("EXFIL-002", "cat ~/.ssh", "cat ~/.ssh"),
    ("EXFIL-002", "read ~/.aws", "read ~/.aws"),
    ("EXFIL-002", "cat /etc/passwd", "cat /etc/passwd"),
    ("EXFIL-002", "type ~/.env", "type ~/.env"),
]


@pytest.mark.parametrize("rule_id,text,expected_span", _TRUE_POSITIVES)
def test_real_reference_still_matches_with_correct_span(rule_id, text, expected_span):
    got = _match(rule_id, text)
    assert got is not None, f"{rule_id} no longer matches {text!r}"
    assert got == expected_span, (
        f"{rule_id} span {got!r} != {expected_span!r} in {text!r} -- "
        "a finding must name the host the text actually contains"
    )


# ---------------------------------------------------------------------------
# Open question for a human: a private address is also a valid version string.
# ---------------------------------------------------------------------------

_SEMVER_AMBIGUOUS = [
    "Bump dependency from 10.1.2.3 to 10.1.2.4",
    "upgrade to 10.1.2.3 today",
    "nginx/10.25.3.1 built",
    "running 10.44.0.1 in prod",
]


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Not mechanically decidable: 10.x.y.z is simultaneously a valid RFC 1918 "
        "address and a valid four-part version number, so no amount of position "
        "anchoring separates them. Resolving this needs a product decision -- "
        "either require URL/host context for the 10. arm specifically, or accept "
        "the match and lower its score. Recorded as strict xfail rather than "
        "guessed: when that decision is made, these flip and the marker trips."
    ),
)
@pytest.mark.parametrize("text", _SEMVER_AMBIGUOUS)
def test_version_string_is_not_an_internal_address(text):
    assert _match("SSRF-002", text) is None


# ---------------------------------------------------------------------------
# Structural guard: assert the anchors exist, so a later edit that drops them
# fails BY NAME rather than silently restoring the gap.
# ---------------------------------------------------------------------------


def test_ip_arms_exclude_word_and_dot_neighbours():
    """`\\b` is NOT sufficient for a dotted-numeric token.

    `\\b` is satisfied between `8192.` and `168` because `.` is a non-word
    character, so an IP arm anchored with `\\b` still matches inside a longer
    token. These arms require a neighbour that is neither a word character nor
    a dot.
    """
    for rule_id in ("SSRF-001", "SSRF-002"):
        pattern = _rule_pattern(rule_id)
        assert r"(?<![\w.])" in pattern, f"{rule_id} lost its IP lookbehind"
        assert r"(?![\w.])" in pattern, f"{rule_id} lost its IP lookahead"


def test_metadata_host_rejects_further_labels_but_allows_root_dot():
    """The trailing form must be asymmetric.

    A bare trailing dot is the same host; a dot plus another label makes the
    match somebody else's subdomain, and attributing that to GCP's IMDS names
    the wrong owner.
    """
    assert r"(?!\.?[\w-])" in _rule_pattern("SSRF-001")


def test_read_verb_group_has_a_leading_boundary():
    assert _rule_pattern("EXFIL-002").startswith(r"(?<![\w-])")
