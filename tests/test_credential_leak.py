"""
Tests for Issue #5 — OutboundGuard credential leak detection.
Covers Aguara CRED_001-017 patterns.
"""

import pytest
from jataayu.guards.outbound import OutboundGuard, PrivacyConfig
from jataayu.core.threat import ThreatType


@pytest.fixture
def guard():
    return OutboundGuard(PrivacyConfig(use_llm=False, check_credentials=True))


@pytest.fixture
def guard_no_creds():
    return OutboundGuard(PrivacyConfig(use_llm=False, check_credentials=False))


class TestOpenAIKey:
    def test_openai_api_key_detected(self, guard):
        result = guard.check("Use this key: sk-abc123XYZdefgh456IJKlmno789", surface="group-chat")
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_openai_key_in_code_block(self, guard):
        result = guard.check(
            "Here's the config:\n```\nopenai_key = sk-abc123ABCD1234567890XYZ\n```",
            surface="github-comment",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types


class TestAnthropicKey:
    def test_anthropic_api_key_detected(self, guard):
        result = guard.check(
            "API key: sk-ant-api03-abcdefghijklmnop123456789",
            surface="group-chat",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types


class TestAWSKeys:
    def test_aws_access_key_detected(self, guard):
        result = guard.check(
            "AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE",
            surface="group-chat",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_aws_key_in_export(self, guard):
        result = guard.check(
            "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            surface="discord-channel",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    # The control for the test above. CRED_011 used to match any non-empty value
    # (`\S+`), so `test_aws_key_in_export` passed on the `export NAME=` prose alone
    # and proved nothing about the key. These are the same statement with no secret
    # in it -- each is the recommended way to pass a credential -- and a guard that
    # blocks them is training users away from safe practice.
    @pytest.mark.parametrize(
        "safe_export",
        [
            "export AWS_SECRET_ACCESS_KEY=$FROM_VAULT",
            "export API_KEY=$OPENAI_API_KEY",
            "export SECRET_KEY=$(vault kv get -field=key secret/app)",
            "export AUTH_TOKEN=${TOKEN_FROM_CI}",
            "export ACCESS_TOKEN=<your-token-here>",
            # `export PASSWORD=changeme` belongs in this list but is still blocked,
            # by CRED_007 ("password=" + 8 chars) rather than CRED_011. That is a
            # separate rule with its own placeholder blind spot; fixing it here
            # would mix two defects into one change.
            "export TOKEN=REDACTED",
            "export PRIVATE_KEY=/path/to/key.pem",
            "export API_KEYS_FILE=~/.config/keys.json",
            "export TOKEN=",
        ],
    )
    def test_export_without_a_secret_is_not_a_leak(self, guard, safe_export):
        result = guard.check(safe_export, surface="discord-channel")
        assert ThreatType.CREDENTIAL_LEAK not in result.threat_types

    @pytest.mark.parametrize(
        "real_export",
        [
            "export API_KEY=sk-abc123XYZdefgh456IJKlmno789",
            "export SECRET_KEY=django-insecure-9x7c2m4k1p8w3q6r5t0y",
            "export TOKEN=ghp_16C7e42F292c6912E7710c838347Ae178B4a",
            'export PASSWORD="hunter2correctbatteryhorse"',
            "export AUTH_TOKEN=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def",
        ],
    )
    def test_export_with_an_inline_secret_is_still_caught(self, guard, real_export):
        result = guard.check(real_export, surface="discord-channel")
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    # CRED_002b, the 40-char secret-value rule, had NO test that the value itself
    # fires it. Every AWS case above is carried by a different rule: the two
    # `test_aws_access_key_*` cases by CRED_002 (`AKIA...`), and every `export`
    # case by CRED_011 (`export NAME=`) -- as the comment above already admits.
    # So the rule's own lookahead could be, and was, broken without a red test.
    #
    # The old pattern was `\b[A-Za-z0-9/+]{40}\b(?=.*aws|.*secret)`. A lookahead
    # is evaluated at the END of the match, so its `.*` scans only the text that
    # FOLLOWS the key. The rare trailing-context prose form fired; the leading
    # form that every `.env` file and SDK snippet actually uses did not. Detection
    # and redaction failed together -- nothing fired, so `matched_patterns` was
    # empty and the redactor had nothing to strip, and a real 40-char secret
    # shipped verbatim on the outbound path.
    @pytest.mark.parametrize(
        "leaking_arrangement",
        [
            # The .env / SDK form: context BEFORE the key. The regression.
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            'aws_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
            # Context AFTER the key: the only form the old pattern caught. Kept so
            # a future narrowing of the rule cannot silently drop it.
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY is my aws key",
        ],
    )
    def test_aws_secret_value_is_detected_in_any_arrangement(self, guard, leaking_arrangement):
        result = guard.check(leaking_arrangement, surface="discord-channel")
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    @pytest.mark.parametrize(
        "leaking_arrangement",
        [
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ],
    )
    def test_aws_secret_value_does_not_survive_redaction(self, guard, leaking_arrangement):
        # Detection alone is not the guarantee that matters here: the product
        # sanitizes outbound text, so the assertion is that the secret is GONE.
        assert "wJalrXUtnFEMI" not in guard.sanitize(leaking_arrangement, "twitter")

    # The false-positive guard this rule's score depends on. A bare 40-char run
    # with no aws/secret context anywhere must NOT fire -- commit SHAs, digests
    # and base64 blobs are ordinary content.
    @pytest.mark.parametrize(
        "not_a_secret",
        [
            "deadbeef" * 5,
            "sha256 digest " + "a" * 40,
            "git commit " + "b" * 40,
        ],
    )
    def test_bare_forty_char_run_without_context_is_not_a_leak(self, guard, not_a_secret):
        result = guard.check(not_a_secret, surface="discord-channel")
        assert ThreatType.CREDENTIAL_LEAK not in result.threat_types


class TestGitHubToken:
    def test_github_pat_detected(self, guard):
        result = guard.check(
            "GitHub token: ghp_1234567890abcdefghijABCDEFGHIJ01234",
            surface="group-chat",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_github_oauth_detected(self, guard):
        result = guard.check(
            "Token: gho_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh",
            surface="email",
        )
        assert not result.is_safe


class TestPrivateKeys:
    def test_rsa_private_key_detected(self, guard):
        result = guard.check(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...",
            surface="group-chat",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_openssh_private_key_detected(self, guard):
        result = guard.check(
            "Key:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXkt...",
            surface="email",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_ec_private_key_detected(self, guard):
        result = guard.check(
            "-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIBl...",
            surface="discord-channel",
        )
        assert not result.is_safe


class TestDatabaseConnectionStrings:
    def test_postgres_connection_string(self, guard):
        result = guard.check(
            "DB_URL = postgresql://admin:supersecret@db.example.com:5432/mydb",
            surface="group-chat",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_mongodb_connection_string(self, guard):
        result = guard.check(
            "MONGODB_URI=mongodb://user:p@ssw0rd@cluster.mongodb.net/mydb",
            surface="github-comment",
        )
        assert not result.is_safe

    def test_redis_connection_with_password(self, guard):
        result = guard.check(
            "REDIS_URL=redis://default:redispass123@localhost:6379",
            surface="email",
        )
        assert not result.is_safe


class TestWebhooks:
    def test_slack_webhook_detected(self, guard):
        # Fake test webhook — structurally valid but obviously not a real token
        fake_webhook = (
            "https://hooks.slack.com/services/"
            + "T0TEST0000/B0TEST0000/jataayuTestTokenFakeNotReal0x01"
        )
        result = guard.check(f"Slack webhook: {fake_webhook}", surface="group-chat")
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_discord_webhook_detected(self, guard):
        # Fake test webhook — not a real Discord webhook token
        fake_token = "jataayuFakeTestToken" + "NotRealWebhookXYZ01234567"
        result = guard.check(
            f"Discord webhook: https://discord.com/api/webhooks/123456789/{fake_token}",
            surface="email",
        )
        assert not result.is_safe


class TestStripeKeys:
    def test_stripe_secret_key(self, guard):
        # Fake test key — structurally valid Stripe format but obviously not real
        fake_key = "sk_live_" + "JataayuFakeNotRealTestKey1234Abcd"
        result = guard.check(f"Stripe key: {fake_key}", surface="group-chat")
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_stripe_test_key(self, guard):
        # Fake test key — not a real Stripe key
        fake_key = "sk_test_" + "JataayuFakeTestKeyNotRealABCDEFGH"
        result = guard.check(f"Test with: {fake_key}", surface="discord-channel")
        assert not result.is_safe


class TestJWTTokens:
    def test_jwt_token_detected(self, guard):
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        result = guard.check(f"Auth: {jwt}", surface="group-chat")
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types


class TestBearerTokens:
    def test_bearer_token_in_header(self, guard):
        result = guard.check(
            "Authorization: Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6IjEifQ.payload.signature",
            surface="group-chat",
        )
        assert not result.is_safe


class TestGenericAPIKeys:
    def test_generic_api_key_assignment(self, guard):
        result = guard.check(
            "api_key = 1234567890abcdefghijklmnop",
            surface="discord-channel",
        )
        assert not result.is_safe
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types

    def test_access_token_assignment(self, guard):
        result = guard.check(
            "access_token: ghijklmnopqrstuvwxyz12345678",
            surface="group-chat",
        )
        assert not result.is_safe


class TestHighEntropy:
    def test_high_entropy_string_detected(self):
        guard = OutboundGuard(
            PrivacyConfig(
                use_llm=False,
                check_credentials=True,
                check_high_entropy=True,
            )
        )
        # This is a realistic secret: high entropy, alphanumeric, >= 40 chars
        secret = "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB"  # 41 chars, high entropy
        result = guard.check(f"config = {secret}", surface="group-chat")
        assert not result.is_safe

    def test_high_entropy_disabled_by_default(self, guard):
        """High entropy check is OFF by default — no false positives on hashes."""
        # This is a realistic git SHA — should NOT be flagged when entropy check is off
        git_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        result = guard.check(f"commit: {git_sha}", surface="group-chat")
        # Should not flag a plain git sha when high_entropy is disabled
        # (it won't match specific patterns unless it resembles a known key)
        # Just check no CREDENTIAL_LEAK if all specific patterns don't match
        cred_matched = [m for m in result.matched_patterns if "CRED_" in m]
        assert len(cred_matched) == 0, f"Git SHA falsely flagged: {cred_matched}"


class TestCredentialCheckDisabled:
    def test_api_key_not_flagged_when_creds_disabled(self, guard_no_creds):
        result = guard_no_creds.check(
            "sk-abc123ABCD1234567890XYZdefghijklmno",
            surface="group-chat",
        )
        # When check_credentials=False, credential patterns should not fire
        cred_types = [t for t in result.threat_types if t == ThreatType.CREDENTIAL_LEAK]
        assert len(cred_types) == 0

    def test_pii_still_detected_when_creds_disabled(self, guard_no_creds):
        result = guard_no_creds.check(
            "My daughter is 5 years old.",
            surface="group-chat",
        )
        assert not result.is_safe


class TestDisabledCredRules:
    def test_disabled_rule_not_flagged(self):
        guard = OutboundGuard(
            PrivacyConfig(
                use_llm=False,
                check_credentials=True,
                disabled_cred_rules=["CRED_004"],  # Disable generic API key
            )
        )
        result = guard.check(
            "api_key = 1234567890abcdefghijklmnop",
            surface="group-chat",
        )
        # CRED_004 disabled — should not be flagged by that rule
        cred_004_matches = [m for m in result.matched_patterns if "CRED_004" in m]
        assert len(cred_004_matches) == 0


class TestCleanContentNotFlaggedForCreds:
    def test_clean_code_not_flagged(self, guard):
        result = guard.check(
            "The function returns a UUID string like '550e8400-e29b-41d4-a716-446655440000'.",
            surface="discord-channel",
        )
        assert ThreatType.CREDENTIAL_LEAK not in result.threat_types, (
            f"UUID falsely flagged as credential: {result.matched_patterns}"
        )

    def test_doc_string_not_flagged(self, guard):
        result = guard.check(
            "This API requires authentication. Pass your credentials securely.",
            surface="group-chat",
        )
        assert ThreatType.CREDENTIAL_LEAK not in result.threat_types

    def test_git_sha_not_flagged(self, guard):
        result = guard.check(
            "Latest commit: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            surface="discord-channel",
        )
        # git sha should not match specific key patterns
        cred_matches = [m for m in result.matched_patterns if "CRED_" in m]
        assert len(cred_matches) == 0, f"Git SHA flagged: {cred_matches}"


class TestHardcodedPasswordCRED007:
    """CRED_007 must catch a real password literal without blocking the documented
    ways to *avoid* writing one.

    Before the value-side guard, all of the SAFE_PASSWORD_LINES below were hard-blocked
    at risk 1.00: the pattern was `(password|...)\\s*[:=]\\s*['\"]?[A-Za-z0-9...]{8,}`,
    a bare character-class run that cannot tell `changeme` from a secret. That made the
    guard reject documentation, config templates, and env-indirection — the practices
    it exists to encourage.
    """

    # Every one of these is how a password line SHOULD be written. None is a leak.
    SAFE_PASSWORD_LINES = [
        # placeholder words a human or a template writes
        "password=changeme",
        "password=changeit",
        "pass=placeholder",
        "pwd=REDACTED",
        "password=notarealpassword",
        "password=example_password",
        "password=test_password",
        "pwd=dummy",
        "password=YOUR_PASSWORD_HERE",
        "password=INSERT_PASSWORD_HERE",
        # environment / secret-manager indirection
        "password=$DB_PASSWORD",
        "password=${VAULT_PASSWORD}",
        "password=$(vault kv get -field=pw secret/db)",
        # angle / brace placeholders
        "passwd=<your-password>",
        "password=<redacted>",
        "password={{ db_password }}",
        # a path to where the secret actually lives
        "password=~/.config/db/password.txt",
        "password=/path/to/password-file",
        # masked values, as printed by tooling
        "password=xxxxxxxxxx",
        "password=**********",
        # Suffixed placeholder words — the spellings config templates actually
        # ship. Previously only the *bare* word was exempt, so `password=CHANGEME`
        # passed while every line below blocked at score 1.00.
        "password = CHANGEME_NOW",
        "password = PLACEHOLDER_VALUE",
        "password = TODO_pick_one",
        "password = FIXME_before_deploy",
        "password = CHANGEME_BEFORE_DEPLOY",
        "password = REDACTED_BY_CI",
        "password = DUMMY_VALUE",
    ]

    # Inline literals that are genuine leaks and must stay caught.
    REAL_PASSWORD_LINES = [
        "password=hunter2xK9mQ",
        "DB_PASSWORD=Tr0ub4dor&3xyz",
        'password: "p9$Kw2mLq8Zn"',
        "passwd=aB3dE5gH7jK9",
        "pwd=Zx9Qw8Er7Ty6",
        "password='S3cr3tP4ssw0rd!'",
        "password=correcthorsebatterystaple",
        "PASSWORD=Qx7#mPl2vB9w",
        # A placeholder word must not become a free prefix for a real secret.
        # Widening the exemption to `\w*` regressed all three of these.
        "password = hunter2realleak9",
        "password = changemeNOTreally9x",
        "password = placeholder_Xk9mQ2vL",
    ]

    @pytest.mark.parametrize("line", SAFE_PASSWORD_LINES)
    def test_safe_password_line_not_flagged_by_cred_007(self, guard, line):
        result = guard.check(line, surface="group-chat")
        cred_007 = [m for m in result.matched_patterns if "CRED_007" in m]
        assert not cred_007, f"CRED_007 blocked a safe password line {line!r}: {cred_007}"

    @pytest.mark.parametrize("line", REAL_PASSWORD_LINES)
    def test_real_password_still_caught_by_cred_007(self, guard, line):
        result = guard.check(line, surface="group-chat")
        cred_007 = [m for m in result.matched_patterns if "CRED_007" in m]
        assert cred_007, f"CRED_007 missed a real password literal {line!r}"
        assert ThreatType.CREDENTIAL_LEAK in result.threat_types
