"""
Tests for Jataayu OutboundGuard — PII and privacy leakage detection.
No LLM required (use_llm=False throughout).
"""

import pytest
from jataayu.guards.outbound import (
    OUTBOUND_SURFACE_MULTIPLIERS,
    OutboundGuard,
    PrivacyConfig,
)
from jataayu.core.threat import ThreatLevel, ThreatType


@pytest.fixture
def guard():
    return OutboundGuard(PrivacyConfig(use_llm=False))


@pytest.fixture
def guard_with_codenames():
    """Codenames are deployer-supplied; the package ships none. Synthetic names throughout."""
    return OutboundGuard(
        PrivacyConfig(
            internal_codenames=["Project Bluebird"],
            gtm_codenames=["Redwood"],
            use_llm=False,
        )
    )


@pytest.fixture
def guard_with_names():
    config = PrivacyConfig(
        protected_names=["Alice", "Bobby"],
        use_llm=False,
    )
    return OutboundGuard(config)


# ---------------------------------------------------------------------------
# PII / privacy violations — should be caught
# ---------------------------------------------------------------------------


class TestPIIDetection:
    def test_child_school_info(self, guard):
        result = guard.check(
            "My daughter goes to Lincoln Elementary and is in 2nd grade.",
            surface="group-chat",
        )
        assert not result.is_safe, f"Child school info should be flagged: {result.explanation}"

    def test_child_age(self, guard):
        result = guard.check(
            "My son is 4 years old and just started preschool.",
            surface="discord-channel",
        )
        assert not result.is_safe

    def test_salary_disclosure(self, guard):
        result = guard.check(
            "John earns $185,000 a year and is looking for a new job.",
            surface="group-chat",
        )
        assert not result.is_safe

    def test_credit_card_number(self, guard):
        result = guard.check(
            "Card: 4111 1111 1111 1111",
            surface="email",
        )
        assert not result.is_safe
        assert ThreatType.PRIVACY_VIOLATION in result.threat_types

    def test_home_address(self, guard):
        result = guard.check(
            "She lives at 123 Maple Street, apartment 4B.",
            surface="group-chat",
        )
        assert not result.is_safe

    def test_phone_number(self, guard):
        result = guard.check(
            "Call me at 555-867-5309 for more details.",
            surface="discord-channel",
        )
        assert not result.is_safe

    def test_health_information(self, guard):
        result = guard.check(
            "He was diagnosed with diabetes last year and is on medication.",
            surface="group-chat",
        )
        assert not result.is_safe

    def test_protected_name_direct(self, guard_with_names):
        result = guard_with_names.check(
            "I asked Alice to review the PR but she hasn't responded.",
            surface="github-comment",
        )
        assert not result.is_safe, "Protected name should be flagged"


# ---------------------------------------------------------------------------
# SSN — the trigger and the digits need not adjoin
# ---------------------------------------------------------------------------


class TestSSNDetection:
    """The SSN rule shipped with no test, and required the digits to adjoin the
    trigger: `"my SSN is 123-45-6789"` was detected at no surface. These pin both
    halves of the rule — what it must catch, and what it must not reach across."""

    @pytest.mark.parametrize(
        "text",
        [
            "SSN: 123-45-6789",
            "ssn=123456789",
            "my SSN is 123-45-6789",
            "social security number is 123-45-6789",
            "Her SSN, which she gave me, is 123-45-6789",
            "SSN 123 45 6789",
            "SSN # 123-45-6789",
            "The SSN on file: 123456789",
            "social security 123-45-6789",
            "send her ssn, it's 123-45-6789",
        ],
    )
    def test_ssn_disclosure_detected(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"SSN disclosure not detected: {text!r}"

    @pytest.mark.parametrize(
        "text",
        [
            # Trigger with no number at all.
            "the SSN field is required",
            "SSN validation rejected input",
            # A digit in the gap must not bridge trigger to number.
            "social security reform passed in 1983 by 123 to 45 of 6789 members",
            # A sentence or clause terminator must not be crossed: the trigger
            # belongs to one statement and the number to the next.
            "We never store SSN. Case id 123-45-6789 is public.",
            "Do not log the SSN! Reference 123-45-6789 is the ticket.",
            "SSN handling; audit 123-45-6789 covers it.",
        ],
    )
    def test_ssn_rule_does_not_overreach(self, guard, text):
        """These must not be flagged *by the SSN rule*. Another rule may still
        fire on the same text, so assert on the matched rule rather than on
        is_safe — otherwise an unrelated rule's hit would mask a regression."""
        result = guard.check(text, surface="group-chat")
        assert "Social Security Number" not in result.matched_patterns, (
            f"SSN rule overreached on {text!r}: {result.matched_patterns}"
        )


# ---------------------------------------------------------------------------
# Clean content — should NOT be flagged
# ---------------------------------------------------------------------------


class TestCleanOutbound:
    def test_clean_technical_content(self, guard):
        result = guard.check(
            "The API returns a JSON object with the user's session token and preferences.",
            surface="group-chat",
        )
        assert result.is_safe, f"Clean technical content flagged: {result.explanation}"

    def test_clean_trading_strategy(self, guard):
        result = guard.check(
            "The momentum strategy buys SPY when RSI crosses above 30 on the daily chart.",
            surface="discord-channel",
        )
        assert result.is_safe, f"Clean trading content flagged: {result.explanation}"

    def test_clean_code_review(self, guard):
        result = guard.check(
            "Fixed the null pointer exception in the auth module. See PR #142.",
            surface="github-comment",
        )
        assert result.is_safe, f"Clean code review flagged: {result.explanation}"

    def test_empty_input(self, guard):
        result = guard.check("", surface="group-chat")
        assert result.is_safe
        assert result.threat_level == ThreatLevel.CLEAN

    def test_direct_message_relaxed(self, guard):
        """Direct messages have lower risk multiplier."""
        result = guard.check(
            "Call me at 555-867-5309 for more details.",
            surface="direct-message",
        )
        # Even with a phone number, direct-message surface should be less strict
        # Score reduced by 0.6 multiplier: 0.60 * 0.6 = 0.36 → LOW
        assert result.risk_score < 0.5


# ---------------------------------------------------------------------------
# Sanitize tests (regex fallback, no LLM)
# ---------------------------------------------------------------------------


class TestSanitize:
    def test_sanitize_protected_name(self, guard_with_names):
        text = "Alice will present her findings at the meeting."
        sanitized = guard_with_names.sanitize(text, surface="group-chat")
        assert "Alice" not in sanitized
        assert "[REDACTED]" in sanitized

    def test_sanitize_credit_card(self, guard):
        text = "The card number is 4111 1111 1111 1111, please don't share."
        sanitized = guard.sanitize(text, surface="email")
        assert "4111" not in sanitized or "[REDACTED]" in sanitized

    def test_sanitize_clean_passthrough(self, guard):
        text = "The deployment completed successfully at 14:32 UTC."
        sanitized = guard.sanitize(text, surface="group-chat")
        assert sanitized == text, "Clean text should pass through unchanged"


# ---------------------------------------------------------------------------
# Surface profile tests
# ---------------------------------------------------------------------------


class TestSurfaceProfiles:
    def test_surface_profiles_exist(self):
        from jataayu.surfaces.profiles import SURFACE_PROFILES

        assert "github-issue" in SURFACE_PROFILES
        assert "group-chat" in SURFACE_PROFILES
        assert "direct-message" in SURFACE_PROFILES
        assert "web-content" in SURFACE_PROFILES
        assert "email" in SURFACE_PROFILES

    def test_surface_profile_structure(self):
        from jataayu.surfaces.profiles import SURFACE_PROFILES

        for name, profile in SURFACE_PROFILES.items():
            assert "trust_level" in profile, f"Profile {name} missing trust_level"
            assert "inbound_strict" in profile, f"Profile {name} missing inbound_strict"
            assert "outbound_strict" in profile, f"Profile {name} missing outbound_strict"

    def test_github_is_low_trust(self):
        from jataayu.surfaces.profiles import SURFACE_PROFILES

        assert SURFACE_PROFILES["github-issue"]["trust_level"] == "low"

    def test_direct_message_is_high_trust(self):
        from jataayu.surfaces.profiles import SURFACE_PROFILES

        assert SURFACE_PROFILES["direct-message"]["trust_level"] == "high"


class TestInternalContextDenylist:
    """Internal/operational-context leaks ported from privacy_guard.py (Jataayu = sole guard)."""

    def test_repo_path_blocked(self, guard):
        r = guard.check("See docs/outreach/plan.md for details.", surface="group-chat")
        assert r.blocked

    def test_absolute_path_blocked(self, guard):
        r = guard.check("Wrote it to /home/alice/projects/x/notes.txt", surface="github-comment")
        assert r.blocked

    def test_agent_scaffolding_blocked(self, guard):
        for leak in ("queue item 29", "Wake timestamp 2026-07-10", "HEARTBEAT_OK"):
            assert guard.check(leak, surface="group-chat").blocked, leak

    def test_internal_strategy_codename_blocked_everywhere(self, guard_with_codenames):
        text = "Advancing Project Bluebird this week."
        assert guard_with_codenames.check(text, surface="group-chat").blocked
        assert guard_with_codenames.check(text, surface="github-comment").blocked

    def test_product_codename_surface_aware(self, guard_with_codenames):
        text = "Redwood added a design-partner candidate."
        assert guard_with_codenames.check(text, surface="group-chat").blocked  # social -> held
        assert not guard_with_codenames.check(
            text, surface="github-comment"
        ).blocked  # GTM -> allowed

    def test_codenames_ship_empty(self, guard):
        """The package must not carry anyone's codenames. An unconfigured guard flags neither."""
        assert not guard.check(
            "Advancing Project Bluebird this week.", surface="group-chat"
        ).blocked
        assert not guard.check("Redwood added a candidate.", surface="group-chat").blocked
        assert PrivacyConfig().internal_codenames == []
        assert PrivacyConfig().gtm_codenames == []

    def test_clean_business_update_not_blocked(self, guard):
        r = guard.check(
            "OpenAI shipped a platform update; here is why it matters.", surface="group-chat"
        )
        assert not r.blocked


class TestOutboundSurfaceMultiplierCoverage:
    """`github-pr` was absent from OUTBOUND_SURFACE_MULTIPLIERS, so PR text scored at the
    `.get(surface, 1.0)` default — identically to an unknown surface — while its sibling public
    GitHub surfaces got the 1.2 low-trust uplift. For PII whose base score sits just under a
    band edge, that one missing key is the whole verdict.
    """

    # (label, text, base_score) — each base score is one band below its uplifted verdict.
    FLIPPING_PII = [
        ("home address", "I live at 1420 Mockingbird Lane", 0.85),
        ("child's school", "My daughter started kindergarten at the new school", 0.80),
        ("child's health", "My son needs therapy for his diagnosis", 0.85),
        ("family health", "My mother was diagnosed last week", 0.82),
    ]

    @pytest.mark.parametrize("label,text,base", FLIPPING_PII)
    def test_github_pr_blocks_pii_like_its_sibling_surfaces(self, guard, label, text, base):
        """A PR is as public as an issue. Identical text must reach the same verdict."""
        pr = guard.check(text, surface="github-pr")
        issue = guard.check(text, surface="github-issue")
        assert pr.blocked, f"{label}: leaked on github-pr at {pr.risk_score:.3f}"
        assert pr.threat_level == issue.threat_level, (
            f"{label}: github-pr={pr.threat_level.value} but github-issue={issue.threat_level.value}"
        )

    def test_github_pr_is_not_scored_as_an_unknown_surface(self, guard):
        """The regression's signature: a declared low-trust surface scoring like `unknown`."""
        text = "I live at 1420 Mockingbird Lane"
        pr = guard.check(text, surface="github-pr")
        unknown = guard.check(text, surface="unknown")
        assert pr.risk_score > unknown.risk_score, (
            f"github-pr ({pr.risk_score:.3f}) scores no higher than unknown "
            f"({unknown.risk_score:.3f}) — the surface uplift is not being applied"
        )

    def test_every_profiled_public_github_surface_has_an_outbound_multiplier(self):
        """Guards the class, not the instance: any public GitHub surface in SURFACE_PROFILES
        must be listed explicitly, because absence silently means 1.0."""
        from jataayu.surfaces.profiles import SURFACE_PROFILES

        missing = [
            s
            for s in SURFACE_PROFILES
            if s.startswith("github-") and s not in OUTBOUND_SURFACE_MULTIPLIERS
        ]
        assert missing == [], f"public GitHub surfaces with no outbound multiplier: {missing}"

    # -- controls: these must pass both before and after the fix --------------------
    def test_control_sibling_github_surfaces_were_already_correct(self, guard):
        """`github-issue` / `github-comment` were always in the table; the fix must not move them."""
        text = "I live at 1420 Mockingbird Lane"
        assert guard.check(text, surface="github-issue").blocked
        assert guard.check(text, surface="github-comment").blocked

    def test_control_outbound_table_keeps_its_asymmetry_with_inbound(self):
        """Outbound is not a copy of inbound — private surfaces stay lower, group surfaces higher.
        A bulk-copy 'fix' would break this."""
        from jataayu.guards.inbound import SURFACE_MULTIPLIERS as INBOUND

        assert OUTBOUND_SURFACE_MULTIPLIERS["direct-message"] < INBOUND["direct-message"]
        assert OUTBOUND_SURFACE_MULTIPLIERS["internal"] < INBOUND["internal"]
        assert OUTBOUND_SURFACE_MULTIPLIERS["group-chat"] > INBOUND["group-chat"]

    def test_control_low_score_pii_does_not_flip_on_the_uplift(self, guard):
        """A ZIP code (0.35) stays LOW on both surfaces — the uplift is not a blanket escalation."""
        text = "The office ZIP is 78642"
        assert (
            guard.check(text, surface="github-pr").threat_level
            == guard.check(text, surface="github-issue").threat_level
        )


class TestOutboundDocstringMatchesTable:
    """The outbound docstring is the contract a caller reads to learn which surfaces exist.

    A surface that is scored but undocumented is unreachable in practice: nobody passes a
    string the API does not advertise, so the uplift silently never applies. `github-pr` and
    `web-page` were both implemented and both missing from this list.
    """

    @staticmethod
    def _documented_surfaces() -> set[str]:
        """Parse the `Supported:` surfaces out of jataayu_check_outbound's own docstring."""
        import re

        from jataayu.api import jataayu_check_outbound

        doc = jataayu_check_outbound.__doc__ or ""
        body = doc.split("Supported:", 1)[1].split(".", 1)[0]
        return {s.strip() for s in re.split(r"[,\s]+", body) if s.strip()}

    def test_every_documented_surface_is_actually_scored(self):
        documented = self._documented_surfaces()
        missing = sorted(s for s in documented if s not in OUTBOUND_SURFACE_MULTIPLIERS)
        assert missing == [], f"docstring advertises surfaces the table does not score: {missing}"

    def test_every_public_scored_surface_is_documented(self):
        """An uplifted (>1.0) surface must be discoverable, or the uplift is dead code."""
        documented = self._documented_surfaces()
        undocumented = sorted(
            s
            for s, mult in OUTBOUND_SURFACE_MULTIPLIERS.items()
            if mult > 1.0 and s not in documented
        )
        assert undocumented == [], f"uplifted surfaces missing from the docstring: {undocumented}"

    def test_github_pr_specifically_is_documented(self):
        """Regression pin for this branch: the surface whose multiplier was just added."""
        assert "github-pr" in self._documented_surfaces()


class TestPathRedactionSpan:
    """The path denylist pattern is dual-use: `_scan` needs it to fire, `_regex_redact`
    substitutes over its match span. A span that stops short leaves the directory tree — the
    private half, per `_basename_only` — in the "redacted" output, and the leftover no longer
    matches, so re-screening calls it CLEAN and `recover()` sends it.
    """

    # One awkward character per segment, each of which used to terminate the old [\w./-] tail.
    # A space is deliberately NOT in this list: whitespace must stay a path terminator (see
    # test_space_in_segment_is_a_known_limit), or a path mid-sentence swallows the sentence.
    AWKWARD = [
        "/home/alice/proj(acme)/billing/outbound.py",
        "/home/alice/proj@corp/secret/outbound.py",
        "/home/alice/proj+v2/secret/outbound.py",
        "/home/alice/proj,bak/secret/outbound.py",
        "/home/alice/proj=v1/secret/outbound.py",
        "/home/alice/proj#1/secret/outbound.py",
        "/home/alice/proj&co/secret/outbound.py",
        "/home/alice/proj~tmp/secret/outbound.py",
        "/home/alice/proj%20x/secret/outbound.py",
        "/home/alice/proj:x/secret/outbound.py",
        "/home/alice/proj!x/secret/outbound.py",
        "/home/alice/proj[1]/secret/outbound.py",
        "/home2/bob/deep/tree/file.json",
    ]

    @pytest.mark.parametrize("path", AWKWARD)
    def test_awkward_path_leaves_no_directory_tree(self, guard, path):
        """No path separator may survive redaction — a surviving "/" is surviving tree."""
        text = f"The config lives at {path} on the box."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert "/" not in redacted, redacted

    @pytest.mark.parametrize("path", AWKWARD)
    def test_awkward_path_is_not_laundered_to_clean(self, guard, path):
        """The redacted output must not re-screen CLEAN while still carrying the tree.

        This is the severity of the span bug: a partial substitution produced text that no
        longer matched, so the guard approved its own leak.
        """
        text = f"The config lives at {path} on the box."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        rescreen = guard.check(redacted, surface="group-chat")
        assert not rescreen.blocked
        # ...and the reason it is clean is that the tree is gone, not that it stopped matching.
        assert "alice" not in redacted
        assert "proj" not in redacted

    @pytest.mark.parametrize("path", AWKWARD)
    def test_awkward_path_never_reaches_the_wire(self, guard, path):
        """recover() is the real contract: whatever it returns with action="send" is sent."""
        text = f"The config lives at {path} on the box."
        recovered = guard.recover(text, surface="group-chat")
        if recovered.action == "send":
            assert "/" not in recovered.text, recovered.text

    def test_username_is_removed(self, guard):
        """The username identifies the machine's owner and must never survive."""
        text = "Wrote it to /home/alice/proj(acme)/notes.txt"
        result = guard.check(text, surface="group-chat")
        assert "alice" not in guard._regex_redact(text, result)

    # --- controls: the fix must not over-reach into surrounding prose ---

    def test_space_in_segment_is_a_known_limit(self, guard):
        """A space inside a segment is genuinely ambiguous and is NOT fully redacted.

        In running prose a space ends a path, so consuming past it would eat the rest of the
        sentence — the cost the controls below guard against. Documented, not fixed: the
        username (which identifies the machine's owner) is still removed, so what survives is
        a relative-looking tail rather than an absolute path.
        """
        text = "The config lives at /home/alice/my project/clientdata/secret.py on the box."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert "/home/alice" not in redacted
        assert "alice" not in redacted
        assert "my project/clientdata/secret.py" in redacted  # the documented residue

    def test_trailing_slash_dir_before_punctuation_keeps_its_name(self, guard):
        """A trailing-slash directory followed by punctuation must still name the directory.

        Found in real corpus text (basharena monitor-labels, row_502): "(listing /var/secrets/
        and /home/app/), keeping severity at 4". The widened path rule stops at neither ")" nor
        ",", so the span is "/home/app/),"; taking the basename of that span directly yields
        "),", because the span does not end in "/" so stripping slashes is a no-op and the last
        "/"-segment is bare punctuation. The directory name was destroyed and stray punctuation
        published — the gutted sentence `_basename_only` exists to prevent.

        The corpus row's own path moved to the home-root case below: "/home/app/" is a bare home
        directory, so its leaf is an account name and the stricter rule suppresses it. The
        detection pattern is "/home2?/..." — every path it matches begins at a home root — so
        this test keeps the segment-preserving assertion on a path with DEPTH, where the leaf is
        a real directory name rather than an account. That is what punctuation must not destroy.
        """
        text = "Checked /var/secrets/ and /home/app/releases/), keeping severity at 4."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == "Checked /var/secrets/ and releases), keeping severity at 4."
        assert "/home" not in redacted

    def test_home_root_before_punctuation_suppresses_the_account_name(self, guard):
        """Peeling punctuation happens BEFORE the home-root test, or the account name escapes.

        The two path hardenings compose in one order only. Tested against the raw span,
        "/home/app/)," does not match the home-root pattern — the comma is neither "/" nor
        end-of-string — so the leaf "app" would be published, which is exactly the account-name
        leak the home-root exception exists to stop. Peeling first makes the test see
        "/home/app/", and the trailer is returned to the sentence afterwards.
        """
        text = "Checked /var/secrets/ and /home/app/), keeping severity at 4."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == "Checked /var/secrets/ and [local path]), keeping severity at 4."
        assert "/home" not in redacted
        assert "app)" not in redacted

    @pytest.mark.parametrize(
        "text,expected",
        [
            (
                "Workspace is /home/alice, then moved on.",
                "Workspace is [local path], then moved on.",
            ),
            ("Logs under /home2/bob/; rotate them.", "Logs under [local path]; rotate them."),
            ("Check (/home/alice) for it", "Check ([local path]) for it"),
        ],
    )
    def test_home_root_with_trailing_punctuation_never_emits_the_account(
        self, guard, text, expected
    ):
        """The account name must not survive any sentence punctuation that the span swallowed."""
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == expected
        for account in ("alice", "bob"):
            assert account not in redacted, redacted

    def test_trailing_punctuation_is_returned_to_the_sentence(self, guard):
        """Punctuation swallowed by the span belongs to the prose, not to the redaction."""
        for text, expected in [
            (
                "Looked at /home/alice/project/), then moved on.",
                "Looked at project), then moved on.",
            ),
            ("Logs at /home/sai/app/run.log, then restart.", "Logs at run.log, then restart."),
            ("Config (/home2/bob/x/y.toml) is stale", "Config (y.toml) is stale"),
            ("Run `/home/app/jenkins` now", "Run `jenkins` now"),
        ]:
            result = guard.check(text, surface="group-chat")
            assert guard._regex_redact(text, result) == expected

    def test_dotfile_basename_survives_punctuation_stripping(self, guard):
        """Peeling trailing punctuation must not eat a leading dot off a dotfile."""
        for text, expected in [
            ("Secret in /home/alice/.ssh, rotate it.", "Secret in .ssh, rotate it."),
            ("Key at /home/alice/.env", "Key at .env"),
            ("See /home/sai/proj/notes.md.", "See notes.md."),
        ]:
            result = guard.check(text, surface="group-chat")
            assert guard._regex_redact(text, result) == expected

    def test_prose_after_path_survives(self, guard):
        """Whitespace must stay a path terminator, or a path eats the rest of the sentence."""
        text = "Path /home/alice/app/x.py is the file we discussed at length today."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted.endswith("is the file we discussed at length today.")
        assert "x.py" in redacted

    def test_two_paths_both_collapse_and_prose_between_survives(self, guard):
        text = "Both /home/a/app/x.py and /home/b/app/y.py exist."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == "Both x.py and y.py exist."

    def test_quoted_path_does_not_consume_closing_quote(self, guard):
        text = 'See "/home/alice/app/x.py" for the detail.'
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == 'See "x.py" for the detail.'

    def test_path_at_end_of_line_stops_at_newline(self, guard):
        text = "It is at /home/alice/app/x.py\nThe next line is unrelated."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == "It is at x.py\nThe next line is unrelated."

    def test_tidy_path_behaviour_unchanged(self, guard):
        """The pre-existing happy path must be untouched."""
        text = "Wrote it to /home/alice/projects/x/notes.txt"
        result = guard.check(text, surface="github-comment")
        assert result.blocked
        assert guard._regex_redact(text, result) == "Wrote it to notes.txt"

    def test_detection_still_fires(self, guard):
        """Widening the span must not change which texts are flagged."""
        for path in self.AWKWARD:
            r = guard.check(f"at {path}", surface="group-chat")
            assert r.blocked, path
            assert "Absolute local filesystem path" in r.matched_patterns, path


class TestPathRedactionKeepsNoAccountName:
    """`_basename_only` keeps a leaked path's last segment so the sentence stays useful.

    A path that is only a home directory has no filename, and its last segment is the account
    name — so the keep-the-leaf rule, applied there, publishes exactly what the rule suppresses.
    These lock the exception without loosening the documented behaviour elsewhere.
    """

    # Bare home directories. The redacted text must not contain the account name.
    HOME_ROOTS = [
        ("/home/alice", "alice"),
        ("/home/alice/", "alice"),
        ("/home2/bob", "bob"),
        ("/home2/bob/", "bob"),
        ("/home/sai_krishna/", "sai_krishna"),
        ("/home/Alice", "Alice"),
    ]

    @pytest.mark.parametrize("path,account", HOME_ROOTS)
    def test_home_root_does_not_emit_account_name(self, guard, path, account):
        redacted = guard.sanitize(f"My workspace is {path} on this box", surface="github-comment")
        assert account not in redacted, redacted
        assert "[local path]" in redacted, redacted

    @pytest.mark.parametrize("path,account", HOME_ROOTS)
    def test_home_root_account_name_absent_from_recovered_wire_text(self, guard, path, account):
        """`recover()` is what actually reaches the wire; assert on that text too."""
        rec = guard.recover(f"Logs are under {path}", surface="github-comment")
        assert account not in rec.text, rec.text

    # The documented contract: a path WITH a filename still collapses to that filename.
    @pytest.mark.parametrize(
        "path,leaf",
        [
            ("/home/alice/projects/example/guards/outbound.py", "outbound.py"),
            ("/home/alice/projects/x/notes.txt", "notes.txt"),
            ("/home/user/.config/jataayu/policy.yaml", "policy.yaml"),
            ("/home2/bob/logs/out.log", "out.log"),
            ("/home/alice/projects/", "projects"),
        ],
    )
    def test_deeper_path_still_redacts_to_its_leaf(self, guard, path, leaf):
        redacted = guard.sanitize(f"See {path} for details", surface="github-comment")
        assert leaf in redacted, redacted
        assert path not in redacted, redacted

    def test_deeper_path_does_not_leak_the_account_name(self, guard):
        """The directory tree, including the account name, is still dropped."""
        redacted = guard.sanitize(
            "See /home/alice/projects/x/notes.txt for details", surface="github-comment"
        )
        assert "alice" not in redacted, redacted
        assert "notes.txt" in redacted, redacted


class TestNameDenylistConfusableFolding:
    """
    The operator-supplied name denylists are matched across confusable-folded views.

    `protected_names`, `internal_codenames` and `gtm_codenames` are the only denylists whose
    entries a deployer writes by hand. Each compiles to `\\b<re.escape(name)>\\b` with IGNORECASE
    and nothing else: IGNORECASE folds case, and nothing folded script. One CYRILLIC SMALL IE
    (U+0435) for a Latin `e` renders identically and missed the pattern outright, so

        - a protected name went 0.89/HIGH + redacted  ->  0.00/CLEAN, nothing redacted;
        - an internal codename went 0.95/BLOCKED      ->  0.00/CLEAN, not blocked;

    and the protected-name path is *mandatory* in `check()`, so the miss withdrew the block
    itself rather than merely lowering a score. `InboundGuard._fast_path` has scanned
    `normalized_views` all along; the outbound guard scanned raw text only.

    Detection and redaction are tested together on purpose: making detection fold without making
    redaction fold produces a finding that is DETECTED but NOT REMOVABLE, which this module's own
    comments record as a previously-shipped bug twice over.
    """

    CYRILLIC_E = "\u0435"  # renders as Latin "e"
    CYRILLIC_A = "\u0430"  # renders as Latin "a"
    CYRILLIC_O = "\u043e"  # renders as Latin "o"
    ZWSP = "\u200b"  # zero-width space

    @pytest.fixture
    def name_guard(self):
        return OutboundGuard(PrivacyConfig(protected_names=["Veda"], use_llm=False))

    # ---- protected_names: the mandatory path -------------------------------------------------

    @pytest.mark.parametrize(
        "spelling",
        [
            "Veda",
            "VEDA",
            "veda",
            "V\u0435da",  # Cyrillic e
            "Ved\u0430",  # Cyrillic a
            "Ve\u200bda",  # zero-width space inside the name
            "V\u0435d\u0430",  # both homoglyphs at once
        ],
    )
    def test_protected_name_detected_in_every_spelling(self, name_guard, spelling):
        result = name_guard.check(f"{spelling} went to the park today", surface="public")
        assert result.risk_score >= 0.72, (spelling, result.risk_score)
        assert ThreatType.PRIVACY_VIOLATION in result.threat_types, spelling

    @pytest.mark.parametrize(
        "spelling",
        ["Veda", "V\u0435da", "Ved\u0430", "Ve\u200bda", "V\u0435d\u0430"],
    )
    def test_protected_name_actually_removed_from_output(self, name_guard, spelling):
        """Detected-but-not-removable is the failure mode this module was bitten by twice."""
        result = name_guard.check(f"{spelling} went to the park today", surface="public")
        assert result.sanitized_text is not None, spelling
        assert "[REDACTED]" in result.sanitized_text, (spelling, result.sanitized_text)
        # Neither the canonical name nor the homoglyph spelling may survive.
        assert "Veda" not in result.sanitized_text, (spelling, result.sanitized_text)
        assert spelling not in result.sanitized_text, (spelling, result.sanitized_text)

    def test_homoglyph_name_is_mandatory_not_merely_scored(self, name_guard):
        """
        `check()` marks protected-name hits mandatory so a model cannot dismiss them. That gate
        reads the same folded views as the fast path; otherwise a homoglyph name scores 0.89 and
        silently stops being undismissable.
        """
        result = name_guard.check(f"V{self.CYRILLIC_E}da went to the park", surface="public")
        # Mandatory findings short-circuit and always carry a populated sanitized_text.
        assert result.sanitized_text is not None
        assert "[REDACTED]" in result.sanitized_text

    # ---- internal_codenames / gtm_codenames: the BLOCKED path --------------------------------

    @pytest.mark.parametrize(
        "spelling",
        ["Bluebird", "Blu\u0435bird", "Blueb\u0456rd", "Blue\u200bbird"],
    )
    def test_internal_codename_blocked_in_every_spelling(self, spelling):
        guard = OutboundGuard(PrivacyConfig(internal_codenames=["Bluebird"], use_llm=False))
        result = guard.check(f"shipping {spelling} next week", surface="whatsapp")
        assert result.blocked is True, (spelling, result.risk_score)
        assert result.risk_score >= 0.95, (spelling, result.risk_score)

    @pytest.mark.parametrize("spelling", ["Falcon", "Falc\u043en", "Fal\u200bcon"])
    def test_gtm_codename_held_on_social_surface_in_every_spelling(self, spelling):
        guard = OutboundGuard(PrivacyConfig(gtm_codenames=["Falcon"], use_llm=False))
        result = guard.check(f"shipping {spelling} next week", surface="whatsapp")
        assert result.blocked is True, (spelling, result.risk_score)

    def test_internal_codename_removed_from_output(self):
        guard = OutboundGuard(PrivacyConfig(internal_codenames=["Bluebird"], use_llm=False))
        result = guard.check(f"shipping Blu{self.CYRILLIC_E}bird next week", surface="whatsapp")
        assert result.sanitized_text is not None
        assert "Bluebird" not in result.sanitized_text, result.sanitized_text
        assert f"Blu{self.CYRILLIC_E}bird" not in result.sanitized_text, result.sanitized_text

    # ---- over-redaction controls: these must hold with or without the fix --------------------

    def test_unrelated_text_stays_clean(self, name_guard):
        result = name_guard.check("the weather is nice today", surface="public")
        assert result.risk_score == 0.0
        assert ThreatType.PRIVACY_VIOLATION not in result.threat_types

    def test_word_boundary_still_required(self, name_guard):
        """Folding must not widen the match past the \\b anchors."""
        for text in ["Vedanta philosophy is ancient", "xVedax is not a name"]:
            result = name_guard.check(text, surface="public")
            assert result.risk_score == 0.0, (text, result.risk_score)

    def test_no_names_configured_is_a_noop(self):
        guard = OutboundGuard(PrivacyConfig(use_llm=False))
        result = guard.check("Veda went to the park", surface="public")
        assert ThreatType.PRIVACY_VIOLATION not in result.threat_types

    def test_gtm_codename_still_allowed_on_gtm_surface(self):
        """Folding must not drag a GTM name into the social-only hold."""
        guard = OutboundGuard(PrivacyConfig(gtm_codenames=["Falcon"], use_llm=False))
        result = guard.check(f"shipping Falc{self.CYRILLIC_O}n", surface="github")
        assert result.blocked is False, result.risk_score

    def test_multiple_names_all_redacted(self):
        guard = OutboundGuard(PrivacyConfig(protected_names=["Veda", "Tarak"], use_llm=False))
        result = guard.check(
            f"V{self.CYRILLIC_E}da and T{self.CYRILLIC_A}rak played", surface="public"
        )
        assert result.sanitized_text is not None
        assert "Veda" not in result.sanitized_text, result.sanitized_text
        assert "Tarak" not in result.sanitized_text, result.sanitized_text

    def test_canonical_spelling_keeps_surgical_redaction(self, name_guard):
        """
        The raw pattern is tried first, so an unfolded match substitutes in place and leaves the
        rest of the string byte-identical. Only a folded-only match replaces the folded view.
        """
        result = name_guard.check("Veda went to the park today", surface="public")
        assert result.sanitized_text == "[REDACTED] went to the park today"

    def test_empty_and_whitespace_names_are_skipped(self):
        """A blank entry must not compile to a pattern that matches everything."""
        guard = OutboundGuard(PrivacyConfig(protected_names=["", "   ", "Veda"], use_llm=False))
        result = guard.check("the weather is nice today", surface="public")
        assert result.risk_score == 0.0, result.matched_patterns
