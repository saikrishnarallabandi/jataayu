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
