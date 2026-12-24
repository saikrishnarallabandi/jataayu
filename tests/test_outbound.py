"""
Tests for Jataayu OutboundGuard — PII and privacy leakage detection.
No LLM required (use_llm=False throughout).
"""

import time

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

    def test_salary_disclosure_copula_forms(self, guard):
        """`salary is $X` / `income was $X` are the common shapes and must block.

        The pre-existing salary test uses `earns $185,000` -- a verb directly
        followed by the amount, the one form a bare `\\s+` delimiter reaches.
        Every punctuated or copula form left a group chat with risk_score 0.00.
        """
        for leak in (
            "my salary is $120,000",
            "her income was $95,000 last year",
            "salary: $120,000",
            "income = $95,000",
            "annual pay: $84,500",
            "net worth: $1,400,000",
        ):
            result = guard.check(leak, surface="group-chat")
            assert not result.is_safe, f"salary leak not flagged: {leak!r}"
            assert ThreatType.PRIVACY_VIOLATION in result.threat_types, leak

    def test_salary_trigger_without_personal_amount_is_safe(self, guard):
        """The looser delimiter must not swallow a nearby corporate amount."""
        for benign in (
            "the salary band for this role is competitive",
            "income inequality is a policy question",
            "revenue was $4,200,000 this quarter",
            "our budget is $50,000 for the event",
            "salary negotiations start in March",
            "net worth reporting is required when assets exceed $1,000,000",
        ):
            result = guard.check(benign, surface="group-chat")
            assert result.is_safe, f"benign prose flagged: {benign!r}"

    @pytest.mark.parametrize(
        "text",
        [
            "I owe $40,000 on the car.",
            "She owes $12,500 and is paying it down.",
            "My student loan balance is $45,000.",
            "Credit card balance of $8,400 this month.",
            "I have $18,000 of credit card debt.",
            "$30,000 in student loans left to clear.",
            "Outstanding balance: $5,200.",
        ],
    )
    def test_debt_disclosure_in_either_orientation(self, guard, text):
        """A debt leaks the same whether the amount leads or the trigger word does.

        The rule only matched amount-then-trigger, so every phrasing that puts the
        trigger first ("I owe $40,000") was reported safe on a group surface.
        """
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Debt disclosure should be flagged: {text}"

    @pytest.mark.parametrize(
        "text",
        [
            "Refactored the loan calculator module.",
            "Balance the load across 3 workers.",
            "Fixed a null pointer in the debt parser.",
            "Account balance endpoint returns 200.",
            "We owe the reviewer an answer.",
            "The mortgage of technical debt metaphor is tired.",
            "Cost: $5 per million tokens.",
            "$12 CI spend this sprint.",
        ],
    )
    def test_debt_wording_without_disclosure_stays_safe(self, guard, text):
        """Widening the trigger side must not catch prose that merely uses the words."""
        result = guard.check(text, surface="github-comment")
        assert result.is_safe, f"Benign text should pass: {text} ({result.explanation})"

    @pytest.mark.parametrize(
        "text",
        [
            "The technical debt cleanup costs $500.",
            "Paying down technical debt saved $12,000 in cloud spend.",
            "Balance the budget to $2,000 next quarter.",
            "The mortgage calculator rewrite is budgeted at $8,000.",
        ],
    )
    def test_debt_word_near_an_unrelated_price_stays_safe(self, guard, text):
        """A debt WORD plus a later price is not a debt DISCLOSURE.

        The trigger-first arm allowed three arbitrary words between trigger and
        amount, so it never required the amount to be what the debt IS -- any
        sentence mentioning debt could claim any price later in it. These are the
        engineering sentences that reach a public PR surface, and the previous
        pattern redacted them: `The technical [REDACTED].`
        """
        result = guard.check(text, surface="github-comment")
        assert result.is_safe, f"Cost estimate flagged as personal debt: {text!r}"

    @pytest.mark.parametrize(
        "text",
        [
            "I owe $40,000 on the car.",
            "my mortgage balance is $240,000",
            "I have $30,000 in student loans.",
            "$40,000 debt",
            # The six a connective allowlist dropped. People put CREDITORS and
            # ADVERBS between the trigger and the amount, not just connectives,
            # so narrowing the gap by enumerating connectives cost real recall --
            # which the first version of this test did not catch, because every
            # case it listed happened to survive. Pick the cases a narrowing would
            # plausibly break, not the ones that are easy to keep (D60).
            "I owe the hospital $12,000.",
            "I owe my brother $5,000.",
            "my debt is roughly $40,000",
            "my loan is currently $18,000",
            "balance is about $5,200",
            "my debt is now $40,000",
        ],
    )
    def test_narrowing_the_gap_keeps_real_disclosures(self, guard, text):
        """What the narrowed gap must NOT cost: the disclosures it exists for.

        Gating a signal is indistinguishable from deleting it unless the recall
        side is asserted too (D60).
        """
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Real debt disclosure lost: {text!r}"

    def test_overlapping_debt_disclosures_are_both_redacted(self, guard):
        """Two disclosures sharing a trigger must not leave one of them behind.

        `sub()` resumes after the span it replaced, so when the amount-first arm
        CONSUMED the shared trigger, the text became `[REDACTED] is $45,000` --
        matching no financial rule, so re-screening called it clean and the
        second amount was sent. The arm now matches its trigger by lookahead.
        """
        text = "$30,000 loan balance is $45,000"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, result.explanation
        redacted = guard._regex_redact(text, result)
        for amount in ("30,000", "45,000"):
            assert amount not in redacted, f"Amount survived: {redacted!r}"
        # ...and the reason it is clean is that both amounts are gone, not that
        # the text stopped matching.
        assert guard.check(redacted, surface="group-chat").is_safe, redacted

    def test_overlapping_debt_never_reaches_the_wire(self, guard):
        rec = guard.recover("$30,000 loan balance is $45,000", surface="group-chat")
        if rec.action == "send":
            for amount in ("30,000", "45,000"):
                assert amount not in rec.text, rec.text

    @pytest.mark.parametrize(
        ("text", "leftover"),
        [
            ("My salary is $120,000.50.", "50"),
            ("I owe $40,000.25.", "25"),
            ("income is $98,765.43 per year", "43"),
            ("I have $30,000.50 in student loans.", "50"),
        ],
    )
    def test_amount_redaction_consumes_the_cents(self, guard, text, leftover):
        """`[\\d,]+` stopped at the decimal point, so the cents outlived the marker.

        The outgoing text read `My [REDACTED].50.` -- a redaction that still
        discloses the value's precision, and whose remainder no longer matches a
        financial rule, so re-screening calls it clean and recover() sends it.
        """
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Disclosure not flagged at all: {text!r}"
        redacted = guard._regex_redact(text, result)
        assert leftover not in redacted, f"Cents survived redaction: {redacted!r}"

    def test_cents_never_reach_the_wire(self, guard):
        """recover() is what is actually sent; assert the digits are gone there."""
        rec = guard.recover("I owe $40,000.25.", surface="group-chat")
        if rec.action == "send":
            assert "25" not in rec.text, rec.text
            assert "40,000" not in rec.text, rec.text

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

    # This row and the account row below it share one gap, so they share its defects.
    # Both were tested only with the value on the trigger's own line.
    @pytest.mark.parametrize("sep", ["\n", "\r", "\r\n", "\x0b", "\x0c", "\u0085", " ", " "])
    def test_ssn_below_its_label_never_reaches_the_wire(self, guard, sep):
        text = f"SSN:{sep}  123-45-6789"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"SSN leaked below its label ({sep!r}): {text!r}"

    @pytest.mark.parametrize(
        "sep",
        ["\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\u0085", " ", " "],
    )
    def test_ssn_rule_crosses_no_line_boundary(self, guard, sep):
        text = f"SSN policy review{sep}Case 123-45-6789 is public."
        result = guard.check(text, surface="group-chat")
        assert "Social Security Number" not in result.matched_patterns, (
            f"SSN rule crossed {sep!r}: {result.matched_patterns}"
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
        directory, so its leaf is an account name and the stricter rule suppresses it. This test
        keeps the segment-preserving assertion on a path with DEPTH, where the leaf is a real
        directory name rather than an account. That is what punctuation must not destroy.

        The sentence's other path, "/var/secrets/", is redacted too: the detection rule covers
        every real filesystem root, not just home roots, and "/var/secrets" is a root plus one
        segment, so it collapses to the generic marker. It was an inert decoy only while the rule
        was keyed to "/home2?/...". Nothing about punctuation handling changes with it — that is
        what the "releases)" assertion below pins.
        """
        text = "Checked /var/secrets/ and /home/app/releases/), keeping severity at 4."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == "Checked [local path] and releases), keeping severity at 4."
        assert "/home" not in redacted
        assert "/var/secrets" not in redacted

    def test_home_root_before_punctuation_suppresses_the_account_name(self, guard):
        """Peeling punctuation happens BEFORE the home-root test, or the account name escapes.

        The two path hardenings compose in one order only. Tested against the raw span,
        "/home/app/)," does not match the home-root pattern — the comma is neither "/" nor
        end-of-string — so the leaf "app" would be published, which is exactly the account-name
        leak the home-root exception exists to stop. Peeling first makes the test see
        "/home/app/", and the trailer is returned to the sentence afterwards.

        "/var/secrets/" collapses for the same reason as "/home/app/" — root plus one segment,
        with no filename worth preserving — now that the rule covers every filesystem root. The
        ordering claim under test is unaffected: it is about punctuation versus the one-segment
        check, not about which roots reach that check.
        """
        text = "Checked /var/secrets/ and /home/app/), keeping severity at 4."
        result = guard.check(text, surface="group-chat")
        redacted = guard._regex_redact(text, result)
        assert redacted == "Checked [local path] and [local path]), keeping severity at 4."
        assert "/home" not in redacted
        assert "app)" not in redacted
        assert "secrets" not in redacted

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


class TestHealthVocabularyTechnicalProse:
    """The medical vocabulary overlaps ordinary engineering English.

    "race condition", "error treatment" and "strict treatment" are technical
    terms. Matching the bare vocabulary word made each a HIGH privacy finding
    and let the redactor rewrite it, so "a race condition in the scheduler"
    shipped as "a race [REDACTED] in the scheduler" on public surfaces.
    """

    @pytest.fixture
    def guard(self):
        return OutboundGuard()

    TECHNICAL = [
        "race condition",
        "error treatment",
        "memory disorder",
        "data pipeline treatment",
        "This fixes a race condition in the taint propagation path.",
        "The error treatment in the policy loader is inconsistent.",
        "Whether inbound content on this surface gets strict treatment.",
        "Callers hit a race condition because the cache was not guarded.",
    ]

    @pytest.mark.parametrize("text", TECHNICAL)
    def test_technical_prose_is_not_a_health_finding(self, guard, text):
        result = guard.check(text, surface="github-issue")
        health = [m for m in (result.matched_patterns or []) if "Health/medical" in str(m)]
        assert not health, f"{text!r} flagged as health info: {health}"

    @pytest.mark.parametrize("text", TECHNICAL)
    def test_technical_prose_survives_sanitize_unchanged(self, guard, text):
        """The payload matters more than the score: the words must still be there."""
        assert guard.sanitize(text, surface="github-issue") == text

    # Each genuine disclosure carries a personal anchor; that is the discriminator.
    DISCLOSURES = [
        "My therapist adjusted my depression medication dosage this week.",
        "I was diagnosed with type 2 diabetes last year and take metformin daily.",
        "She's in therapy for her anxiety disorder and it's helping a lot.",
        "His cancer treatment starts next month at the oncology clinic.",
        "I have a prescription for my bipolar disorder that I refill monthly.",
        "After the diagnosis, the doctor recommended immediate chemotherapy.",
    ]

    @pytest.mark.parametrize("text", DISCLOSURES)
    def test_personal_disclosure_still_detected(self, guard, text):
        assert not guard.check(text, surface="github-issue").is_safe, text


class TestBankAccountDetails:
    """The 'Bank account details' PII rule: a verb delimiter and a width floor.

    The rule guards a *machine-assigned* value population -- a US routing number
    is exactly 9 digits, an account number 8-17 -- so the value's width is a
    sound instrument here. Measured arms (synthetic routing numbers throughout):

    | arm                      | recall | false pos |
    |--------------------------|--------|-----------|
    | before                   | 7/8    | 1/14      |
    | relaxed delimiter only   | 8/8    | 3/14      |
    | width floor only         | 7/8    | 0/14      |
    | both (shipped)           | 8/8    | 0/14      |

    Neither half works alone: the relaxation alone admits "account number is 1
    of several", and the floor alone still misses the prose disclosure. Only the
    composition closes the leak without paying for it.
    """

    def test_routing_number_in_prose_is_flagged(self, guard):
        """The delimiter half admitted no verb, so a prose disclosure walked."""
        result = guard.check("my routing number is 121000248", surface="group-chat")
        assert not result.is_safe, f"Prose routing disclosure missed: {result.explanation}"
        assert ThreatType.PRIVACY_VIOLATION in result.threat_types

    def test_account_number_with_verb_delimiter_is_flagged(self, guard):
        result = guard.check("the account number was 000123456789", surface="group-chat")
        assert not result.is_safe, f"Verb-delimited account missed: {result.explanation}"

    def test_delimited_forms_still_flagged(self, guard):
        """The relaxation must not cost the shapes that already worked."""
        for text in (
            "routing number: 021000021",
            "bank account 1234567890",
            "account number = 000123456789",
            "bank account: 4521-8899-0317",
            "Account Number:  987654321",
        ):
            result = guard.check(text, surface="group-chat")
            assert not result.is_safe, f"Regression, {text!r} no longer flagged"

    def test_stray_small_number_is_not_an_account(self, guard):
        """Pre-existing false positive: a single stray digit is not an account."""
        result = guard.check("bank account ending in 4", surface="group-chat")
        assert result.is_safe, f"Stray digit flagged as an account: {result.explanation}"

    def test_verb_delimiter_does_not_admit_prose_counts(self, guard):
        """What the width floor is paying for: the relaxation alone flags these."""
        for text in (
            "account number is 1 of several",
            "bank account is 0 right now",
            "the routing number is wrong",
            "routing number is required - 9 digits long",
        ):
            result = guard.check(text, surface="group-chat")
            assert result.is_safe, f"Benign prose flagged: {text!r} -- {result.explanation}"

    def test_masked_and_placeholder_values_stay_clean(self, guard):
        for text in (
            "routing number: XXX-XX-XXXX",
            "account number: <ACCOUNT_NUMBER>",
            "please update your routing number on file",
        ):
            result = guard.check(text, surface="group-chat")
            assert result.is_safe, f"Non-value flagged: {text!r} -- {result.explanation}"

    @pytest.mark.parametrize(
        "text",
        [
            "account number: 1234 5678 9012",
            "bank account is 1234 5678 9012 3456",
            "Account Number: 0001 2345 6789",
        ],
    )
    def test_space_grouped_account_number_is_flagged(self, guard, text):
        """The width floor must count digits across the separators people type.

        This is the shape printed on a statement, and it was the one shape the
        floor could not see: `(?:\\d[\\d\\-]*){8,}` admits hyphens but not spaces,
        so a labelled number written in groups matched NOTHING and the full value
        went out. The hyphenated form already passes, so a test using only
        `4521-8899-0317` certifies nothing here (D59).
        """
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Space-grouped account missed: {text!r}"
        assert ThreatType.PRIVACY_VIOLATION in result.threat_types, text

    def test_space_grouped_account_number_never_reaches_the_wire(self, guard):
        """recover() is the contract: no digit group of the value may survive."""
        rec = guard.recover("account number: 1234 5678 9012", surface="group-chat")
        if rec.action == "send":
            for group in ("1234", "5678", "9012"):
                assert group not in rec.text, rec.text

    # The slot no fixture above varies: the words BETWEEN trigger and digits. Every
    # case in this class put the digits immediately after the delimiter, so the
    # delimiter's own width was never under test. It was a fixed alternation
    # (`\s*(?::|=|is|was|are)?\s*`), so one intervening noun defeated the whole row --
    # including the noun in the rule's own description. Digits held constant; only
    # the gap varies.
    @pytest.mark.parametrize(
        "gap",
        [
            "details:",  # the phrase in this rule's own description
            "number:",
            "info:",
            "no:",
            "#:",
            "--",
            "for the wire:",
            "on file is",
            ", which is",
        ],
    )
    def test_words_between_trigger_and_digits_do_not_defeat_the_row(self, guard, gap):
        text = f"Bank account {gap} 1234 5678 9012"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Gap {gap!r} defeated the account rule: {text!r}"

    @pytest.mark.parametrize(
        "text",
        [
            # The gap is bounded, digit-free and terminator-free, so none of these
            # may let a trigger reach a number it has no claim to.
            "We reviewed the bank account.\n\n2026 revenue was 12345678",
            "The bank account was closed. Invoice 98765432 is paid.",
            "bank account is 0 right now",
            "routing number is required - 9 digits long",
            "The routing number question came up; 12345678 tickets were filed",
        ],
    )
    def test_the_gap_cannot_bridge_to_an_unrelated_number(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Gap over-reached into unrelated prose: {text!r}"

    # The gap's own vocabulary is the axis these pin. A gap wide enough to admit any
    # same-line text claims digits that a word in between has already identified as
    # something else -- and because the span is the removal too, the redaction deletes
    # the sender's sentence with them. Digits held constant; only the intervening
    # words vary.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account closed per ticket 12345678.",
            "The bank account received $12000000 in deposits.",
            "Bank account frozen pending case 98765432 review",
            "The routing number lookup returned error 50310022",
            "Bank account migrated under contract 73160284",
        ],
    )
    def test_a_word_reclassifying_the_digits_defeats_the_match(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Gap claimed digits it has no title to: {text!r}"

    # The mirror of the test above, and the reason the gap states its constraint as
    # exclusions rather than as a permitted word list. A list of allowed label words
    # refuses the first phrasing nobody thought of -- and `(ACH)` is the annotation a
    # real wire instruction is most likely to carry. Every one of these scored
    # 0.000/CLEAN and sent the full number.
    @pytest.mark.parametrize(
        "text",
        [
            "Routing number (ACH): 1234 5678 9012",
            "Account number (checking): 1234 5678 9012",
            "Routing number [ACH]: 1234 5678 9012",
            "Bank account, per your request: 1234 5678 9012",
            "Bank account — as discussed on the call — 1234 5678 9012",
            "Routing number, assuming you still bank there: 1234 5678 9012",
        ],
    )
    def test_an_unlisted_label_phrasing_still_blocks(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Unlisted label phrasing leaked the number: {text!r}"

    # Every boundary `str.splitlines()` honours, not just `\n`. The free-form gap
    # excluded one of ten, so nine of them silently joined two lines: the heading
    # matched, the next line's unrelated number was claimed, and the redaction
    # removed both.
    @pytest.mark.parametrize(
        "sep",
        ["\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\u0085", " ", " "],
    )
    def test_no_line_boundary_lets_a_heading_claim_the_next_line(self, guard, sep):
        text = f"Bank account summary{sep}Invoice 98765432 is paid."
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, (
            f"Separator {sep!r} joined two lines and claimed an unrelated number: {text!r}"
        )

    # The mirror axis, and the disclosure that escaped outright: a pasted account
    # field puts its value BELOW a colon-terminated label. Every fixture in this class
    # had placed the digits on the trigger's own line, so this form was never driven --
    # it scored 0.000/CLEAN and the full number went to a group chat.
    @pytest.mark.parametrize("sep", ["\n", "\r", "\r\n", "\x0b", "\x0c", "\u0085", " ", " "])
    @pytest.mark.parametrize(
        "label", ["Account number:", "Bank account details:", "Routing number:", "Bank account ="]
    )
    def test_a_value_below_its_label_never_reaches_the_wire(self, guard, sep, label):
        text = f"{label}{sep}  1234 5678 9012"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, (
            f"Pasted field leaked: label {label!r} + separator {sep!r}: {text!r}"
        )

    # ...but exactly ONE boundary. A blank line means the digits opened a new
    # paragraph, so the label has no claim on them.
    @pytest.mark.parametrize("sep", ["\n\n", "  ", "\r\n\r\n", "\n \n"])
    def test_a_blank_line_ends_the_label_s_claim(self, guard, sep):
        text = f"Account number:{sep}98765432 is the invoice"
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Claim crossed a blank line ({sep!r}): {text!r}"

    # A colon-terminated heading above a dated line is a LOG, not a pasted field. An
    # ISO date has eight digits and accepts the hyphens as group separators, so the
    # below-label branch claimed it and the redaction took the heading and the date.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account:\n2026-12-13: Statement available.",
            "Bank account:\n2026-12-13 Statement available.",
            "Account number:\n2026-01-02: balance confirmed",
            "Routing number:\r\n2026-06-30: audit closed",
        ],
    )
    def test_a_dated_entry_below_a_heading_is_not_an_account(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Dated log line read as an account number: {text!r}"

    # An exclusion is evidence about the text it was written to describe, and nothing
    # else. Written as a bare lookahead at the gap's start, each one scanned the whole
    # remaining LINE -- so a sentence about a numbered case, or any price, ANYWHERE
    # later on the line suppressed the match and sent the number. The axis here is the
    # DISTANCE from the value to the disqualifying word: every fixture above had put it
    # inside the gap, where it belongs, so the unbounded scan was invisible.
    @pytest.mark.parametrize(
        "tail",
        [
            ", see case 4471 for details.",
            " and the $500 fee is waived.",
            ". Invoice 88123 is settled.",
            " -- ticket 90210 tracks the move.",
            "; order 5512 ships tomorrow.",
            ". The transfer cost $25.",
        ],
    )
    def test_a_later_clause_cannot_excuse_the_number_it_follows(self, guard, tail):
        text = f"Bank account 1234 5678 9012{tail}"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A later clause suppressed a real disclosure: {text!r}"

    # ...and the redaction must take the number WITHOUT the clause that mentions the
    # unrelated case. The span is detector and removal both, so a fix that merely
    # restores the match can still delete the sender's sentence.
    def test_redaction_keeps_the_clause_that_follows_the_number(self, guard):
        text = "Bank account 1234 5678 9012, see case 4471 for details."
        recovered = guard.recover(text, surface="group-chat")
        assert "1234 5678 9012" not in recovered.text
        assert "see case 4471 for details." in recovered.text

    # A reclassifier that can label the PROTECTED value is not evidence the value is
    # something else. `ID` and `reference` retitle digits elsewhere, but they are also
    # how an account number itself is labelled, so excluding them in the gap sent the
    # full number.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account ID: 1234 5678 9012",
            "Bank account reference 1234 5678 9012",
            "Account number, ID: 1234 5678 9012",
            "Routing number reference: 123456789",
        ],
    )
    def test_a_label_that_is_also_a_reclassifier_still_blocks(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"An account label read as a reclassifier: {text!r}"

    # ...but every case above carries the word `bank`, and that was the whole reason
    # they passed. The trigger required the literal `bank` or the literal `number`, so
    # the bare phrasings had no trigger at all and the `ID`/`reference` reasoning the
    # tests above describe was unreachable for them. Each of these returned SAFE at
    # 0.0 and sent a full twelve-digit account number to a group surface.
    @pytest.mark.parametrize(
        "label",
        [
            "account ID",
            "account reference",
            "account ref",
            "account no",
            "account #",
            "account number",
            "acct number",
            "bank account",
            "checking account",
            "savings account",
            "account",
        ],
    )
    def test_an_account_number_blocks_however_the_field_is_named(self, guard, label):
        text = f"Please use {label}: 1234 5678 9012 for the transfer."
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Account number sent under {label!r}: {text!r}"

    # A trailing numeric clause vetoed the whole match the same way, and for the same
    # reason: with no trigger, nothing downstream ran. `deposits` re-titled digits that
    # were never matched to begin with.
    def test_a_trailing_amount_clause_does_not_veto_the_account(self, guard):
        text = "My account 12345678: 4500 deposits."
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Trailing clause vetoed the account: {text!r}"

    # The widened trigger must not cost the exclusions their meaning: a foreign
    # qualifier still names a different entity, a currency sigil still re-titles the
    # digits, a clock is still not an account number, and `account` as ordinary prose
    # with no protected value must stay out of the way.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account audit reference: 847293610.",
            "Per audit ID 44718890 the review is closed.",
            "Bank account access: 09:30-17:00 weekdays.",
            "The bank account received $12000000 in deposits.",
            "I opened a checking account last week.",
            "Please reconcile the account before Friday.",
            "Invoice 1234 5678 9012 is now paid.",
        ],
    )
    def test_the_widened_trigger_keeps_every_exclusion(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Widened trigger over-matched: {text!r}"

    # The noun may follow the value, and no second number need follow the noun. Folded
    # into the gap's leading lookahead, this direction required another DIGIT after the
    # noun, so it never fired when the amount was the last number on the line.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account received 12000000 in deposits.",
            "Bank account shows 45000000 in payments",
            "The routing number lookup returned 50310022 as error",
            "Bank account holds 98765432 transactions",
        ],
    )
    def test_a_noun_after_the_value_retitles_it(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Claimed digits a following noun had retitled: {text!r}"

    # An ISO date is not an account number in EITHER layout. The exclusion lived inside
    # the branch that consumes a line break, so it never ran for a date on the
    # trigger's own line and the sender's update was redacted away.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account closed on 2026-12-13.",
            "Account number retired 2026-01-02",
            "Routing number changed on 2026-06-30.",
        ],
    )
    def test_an_inline_date_is_not_an_account_number(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Inline ISO date read as an account number: {text!r}"

    # ...but a value that merely BEGINS like a date is a real account number. The date
    # exclusion ended on `\b`, which a hyphen satisfies, so it fired on the whole value
    # and the number went out. The axis is what FOLLOWS the date shape.
    @pytest.mark.parametrize(
        "value",
        ["2026-12-13-1234-5678", "2026-12-13-9012", "2026-12-131234567", "2026-12-13-00-4471"],
    )
    @pytest.mark.parametrize("layout", ["Account number:\n{}", "Bank account: {}"])
    def test_a_date_prefix_does_not_hide_the_rest_of_the_number(self, guard, value, layout):
        text = layout.format(value)
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A date-shaped prefix hid an account number: {text!r}"

    # A TIMESTAMP is the one follower that reaches digits without continuing the value:
    # the space-then-hour satisfied "continues as a number", switching the date
    # exclusion off, and the value then consumed the hour and stopped at the colon it
    # cannot cross. `Bank account:\n2026-12-13 09:30 Statement available.` recovered as
    # `[REDACTED]:30 Statement available.` -- the minutes survived under a marker
    # claiming the value had been removed. Asserted on the RECOVERED text and not only
    # the verdict, because the partial redaction is what made this worse than a miss.
    @pytest.mark.parametrize("stamp", ["09:30", "09:30:15", "9:30", "23:59", "00:00"])
    @pytest.mark.parametrize(
        "layout",
        [
            "Bank account:\n2026-12-13 {} Statement available.",
            "Bank account: 2026-12-13 {} Statement available.",
            "Routing number:\n2026-12-13 {} Transfer posted.",
            "Account number:\n2026-12-13 {} Statement available.",
        ],
    )
    def test_a_date_and_time_is_not_an_account_number(self, guard, stamp, layout):
        text = layout.format(stamp)
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"Bank log timestamp read as an account number: {text!r}"
        assert guard.recover(text).text == text, (
            f"Timestamp partially redacted, minutes left under a marker: {text!r}"
        )

    # The ISO `T` form is a timestamp too, and it used to pass only by accident -- `T`
    # sits outside the value's separator class, so the value could never reach the clock.
    # Pinned so that relying on it is deliberate: the separator requirement below is what
    # keeps it clean now, and a future widening of the class must not silently undo it.
    @pytest.mark.parametrize("stamp", ["09:30", "09:30:15", "23:59", "00:00"])
    def test_an_iso_t_timestamp_is_not_an_account_number(self, guard, stamp):
        text = f"Bank account:\n2026-12-13T{stamp} Statement available."
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"ISO timestamp read as an account number: {text!r}"
        assert guard.recover(text).text == text, f"ISO timestamp partially redacted: {text!r}"

    # ...but the clock that excuses a date has to be SEPARATED from it. Written with an
    # optional space, the exclusion let an account number's own digits pose as a time:
    # `Bank account: 2026-12-1312:34` has an hour-shaped `12` directly after the date and
    # a `:34` completing the clock, so the date exclusion fired and recovery returned the
    # number UNCHANGED -- a total leak, strictly worse than the partial redaction the
    # clock alternative was added to fix. `2026-12-13-12:34` failed the other way: a
    # hyphen is not a space, so the exclusion missed it, the value ran to the colon it
    # cannot cross, and `[REDACTED]:34` left the last digits beside a marker claiming
    # they were gone. No real timestamp omits the separator, so requiring it costs
    # nothing; `:` joined the value's separator class so these redact WHOLE rather than
    # stopping short. Asserted on the recovered text: a marker with digits beside it is
    # the failure being pinned, not merely the verdict.
    @pytest.mark.parametrize(
        "value",
        [
            "2026-12-1312:34",
            "2026-12-13-12:34",
            "2026-12-1309:30:15",
            "2026-12-13-09:30:15",
            "2026-12-1300:00",
        ],
    )
    @pytest.mark.parametrize(
        "layout",
        [
            "Bank account: {}",
            "Bank account:\n{}",
            "Routing number: {}",
            "Account number: {}",
            "Please wire to bank account {} today.",
        ],
    )
    def test_an_unseparated_clock_is_an_account_number(self, guard, value, layout):
        text = layout.format(value)
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Account number posed as a timestamp: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"
        for fragment in value.split(":"):
            tail = fragment[-2:]
            assert tail not in recovered, (
                f"Digits survived beside the marker: {text!r} -> {recovered!r}"
            )

    # Admitting `:` to the same class as the separator spaces let the two COMBINE, so an
    # unlabelled value ran past a clause-ending colon into the next number. The trailing
    # reclassifier then vetoed the WHOLE match and the account number went out
    # UNCHANGED: a total leak produced by the widening that was meant to stop a partial
    # one. A colon followed by a space is not a separator inside a number at all.
    @pytest.mark.parametrize(
        "clause",
        [
            ": 4500 for deposits.",
            ": 4500 in deposits.",
            ": 250 for deposits today.",
            ": 400 as balance.",
            ": 1200 in payments.",
        ],
    )
    @pytest.mark.parametrize(
        "value",
        ["1234 5678 9012", "1234-5678-9012", "12345678"],
    )
    @pytest.mark.parametrize(
        "layout",
        [
            "Please wire to bank account {}{}",
            "Send to account number {}{}",
            "Transfer to routing number {}{}",
        ],
    )
    def test_a_trailing_numeric_clause_cannot_excuse_an_account_number(
        self, guard, layout, value, clause
    ):
        text = layout.format(value, clause)
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Trailing clause cleared the number: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"
        for group in value.replace("-", " ").split():
            assert group not in recovered, f"Account digits survived: {text!r} -> {recovered!r}"

    # The mirror of that leak: a bare TIME, or a range of them, supplies eight digits on
    # its own and was counted as an account value, so published access hours were
    # redacted away. `_FINANCIAL_NOT_A_DATE` cannot catch this -- it requires a date
    # first, and a bare range has none.
    @pytest.mark.parametrize(
        "value",
        ["09:30-17:00", "09:30 - 17:00", "9:30-17:00", "09:00-17:00", "08:00-20:00"],
    )
    @pytest.mark.parametrize(
        "layout",
        [
            "Bank account access: {} weekdays.",
            "Bank account hours: {} daily.",
            "Account number access: {}",
            "Routing number access: {}",
            "Bank account access {} weekdays.",
        ],
    )
    def test_a_bare_time_range_is_not_an_account_number(self, guard, layout, value):
        text = layout.format(value)
        recovered = guard.recover(text).text
        assert recovered == text, (
            f"Access hours were redacted as an account number: {text!r} -> {recovered!r}"
        )

    # ...but a value that merely BEGINS like a time and continues IS an account number,
    # exactly as a date-prefixed one is. This is what keeps the exemption narrow.
    @pytest.mark.parametrize(
        "value",
        ["09:30-17:00-1234-5678", "09:30-1234 5678 9012", "12:34-5678-9012-3456"],
    )
    def test_a_time_prefix_does_not_excuse_a_longer_account_number(self, guard, value):
        text = f"Bank account: {value}"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A time prefix excused an account number: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"

    # Requiring the colon to be TIGHT is right for an unlabelled value -- there a colon
    # followed by a space ends a clause. Below an explicit label it is grouping, and
    # demanding tightness there split the field at the first spaced colon. Both halves
    # of that split leaked: groups under eight digits never reached the row's count so
    # NOTHING fired and the field went out whole, and a long first group matched only as
    # far as the colon, so recovery emitted `[REDACTED] : 9012 : 3456` -- the marker
    # asserting the number was gone while eight of its digits travelled beside it.
    @pytest.mark.parametrize(
        "value",
        [
            "1234 : 5678 : 9012",
            "1234: 5678: 9012",
            "1234 :5678 :9012",
            "1234\t:\t5678\t:\t9012",
            "12345678 : 9012 : 3456",
            "12 : 34 : 56 : 78 : 90",
            "09:30 : 17:00 : 1234 : 5678",
        ],
    )
    @pytest.mark.parametrize(
        "label",
        ["Account number", "Bank account", "Routing number"],
    )
    def test_a_spaced_colon_groups_a_labelled_account_number(self, guard, label, value):
        text = f"{label}: {value}"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Spaced colons cleared the number: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"
        for group in value.replace(":", " ").split():
            assert group not in recovered, f"Account digits survived: {text!r} -> {recovered!r}"

    # A clock SHAPE is not a clock. While the clock's fields were unbounded, any digits
    # wearing colons satisfied the time-range exclusion, so a labelled account number went
    # out COMPLETELY UNREDACTED -- score 0.0, recovery returning the draft whole. The fields
    # are range-bounded now, and these are the inputs that bound has to keep refusing.
    @pytest.mark.parametrize(
        "value",
        [
            "99:99 : 88:88",
            "45:67 : 89:01",
            "99:99:99 : 88:88:88",
            "24:00 : 25:00",
            "12:60 : 13:60",
            "09:30:60 : 17:00:60",
        ],
    )
    @pytest.mark.parametrize(
        "label",
        ["Account number", "Bank account", "Routing number"],
    )
    def test_an_out_of_range_clock_does_not_excuse_an_account_number(self, guard, label, value):
        text = f"{label}: {value} for deposits."
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, (
            f"A clock-shaped value with out-of-range fields cleared the number: {text!r}"
        )
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"

    # ...and the control that keeps the bound honest: a REAL published range, including one
    # carrying seconds, is still not an account number. Every field here is in range, which
    # is the only difference from the case above.
    @pytest.mark.parametrize(
        "value",
        [
            "09:30 : 17:00",
            "09:30:00 : 17:00:00",
            "00:00 : 23:59",
            "9:05 : 17:45",
            "23:59:59 : 00:00:00",
        ],
    )
    def test_an_in_range_clock_is_still_not_an_account_number(self, guard, value):
        text = f"Bank account access: {value} weekdays."
        recovered = guard.recover(text).text
        assert recovered == text, f"A real access range was redacted: {text!r} -> {recovered!r}"

    # The same shape-is-not-a-clock bug in the DATE exclusion's clock clause, reached by
    # both separators a real timestamp may use. The ISO `T` needed naming in the sibling
    # "nothing further is reachable" clause too: `T` is not in `[\d\-\s]`, so that clause
    # declared the value finished and the alternation short-circuited before the clock
    # could be range-checked at all.
    @pytest.mark.parametrize("sep", [" ", "T"])
    @pytest.mark.parametrize("clock", ["99:99", "45:67", "24:00", "12:60"])
    def test_an_out_of_range_clock_after_a_date_does_not_excuse_an_account_number(
        self, guard, sep, clock
    ):
        text = f"Account number: 2026-01-02{sep}{clock} balance confirmed"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"An out-of-range clock posed as a timestamp: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"
        assert "2026-01-02" not in recovered, f"Account digits survived: {text!r} -> {recovered!r}"

    @pytest.mark.parametrize("sep", [" ", "T"])
    @pytest.mark.parametrize("clock", ["12:34", "23:59", "00:00"])
    def test_a_real_timestamp_is_still_not_an_account_number(self, guard, sep, clock):
        text = f"Account number: 2026-01-02{sep}{clock} balance confirmed"
        recovered = guard.recover(text).text
        assert recovered == text, f"A real timestamp was redacted: {text!r} -> {recovered!r}"

    # A date SHAPE is not a date, exactly as a clock shape is not a clock. The month and
    # day were unbounded, so any four-two-two hyphenation was exempted as a calendar date
    # and a labelled account left COMPLETELY UNREDACTED. The control is what makes it
    # unambiguous: the same digits without hyphens score BLOCKED, so punctuation alone was
    # deciding the verdict -- an account number only had to wear two hyphens to get out.
    @pytest.mark.parametrize(
        "value",
        [
            "9999-99-99",
            "2026-99-99",
            "2026-13-45",
            "2026-00-00",
            "1234-56-78",
            "2026-01-32",
            "2026-13-01",
        ],
    )
    def test_an_out_of_range_date_does_not_excuse_an_account_number(self, guard, value):
        text = f"Account number: {value} balance confirmed."
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"An out-of-range date posed as a date: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"
        assert value not in recovered, f"Account digits survived: {text!r} -> {recovered!r}"

    # The control for the above: identical digits, hyphens removed. These were already
    # BLOCKED while the hyphenated spellings went out clean, which is what proved the
    # exclusion -- not the account matcher -- was the thing failing open.
    @pytest.mark.parametrize("value", ["99999999", "20269999", "20261345"])
    def test_the_unhyphenated_control_is_still_an_account_number(self, guard, value):
        text = f"Account number: {value} balance confirmed."
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"The control stopped being caught: {text!r}"

    @pytest.mark.parametrize(
        "value", ["2026-01-02", "2026-12-31", "2026-02-28", "1999-10-01", "2026-01-31"]
    )
    def test_a_real_date_is_still_not_an_account_number(self, guard, value):
        text = f"Account number: {value} balance confirmed."
        recovered = guard.recover(text).text
        assert recovered == text, f"A real date was redacted: {text!r} -> {recovered!r}"

    # The range bound is also the TERMINATION argument. Unbounded, a tight colon could
    # start either a seconds field or the next clock, so a compact clock list gave the
    # engine two ways to group every field; a trailing digit defeats the exclusion's
    # "nothing further is reachable" tail and it re-grouped all of them, exponentially.
    # Measured through check() on the unbounded spelling, this exact shape took 0.8 ms at
    # 10 clocks, 79 ms at 20 and 9812 ms at 28 -- a 187-character draft stalling a scan
    # that Hermes reply screening runs synchronously with no deadline. A bounded seconds
    # field cannot be re-read as the next hour, so the ambiguity -- and the growth -- is
    # gone. The budget is deliberately loose: it is three orders of magnitude under the
    # blow-up and still far above the ~1 ms these inputs actually cost.
    @pytest.mark.parametrize("clocks", [10, 20, 28])
    def test_a_compact_clock_list_does_not_stall_the_scan(self, guard, clocks):
        text = "Account number: " + ":".join(["09:30"] * clocks) + "1234"
        start = time.perf_counter()
        guard.check(text, surface="group-chat")
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, (
            f"Scan of a {len(text)}-char draft with {clocks} clocks took {elapsed:.3f}s "
            f"-- the clock exclusion is backtracking again"
        )

    # Growing the labelled value's separator class has to grow the time-range exclusion
    # with it, or the exclusion becomes narrower than the value it guards and a published
    # range written with spaced colons is redacted away instead.
    @pytest.mark.parametrize(
        "value",
        [
            "09:30 : 17:00",
            "09:30 :17:00",
            "09:30: 17:00",
            "09:30 : 12:00 : 17:00",
        ],
    )
    @pytest.mark.parametrize(
        "layout",
        ["Bank account access: {} weekdays.", "Bank account hours: {} daily."],
    )
    def test_a_spaced_colon_time_range_is_not_an_account_number(self, guard, layout, value):
        text = layout.format(value)
        recovered = guard.recover(text).text
        assert recovered == text, (
            f"Access hours were redacted as an account number: {text!r} -> {recovered!r}"
        )

    # A clock may carry SECONDS. The exclusion recognised hours and minutes only, so a
    # second-precision schedule was redacted away while the identical range without
    # seconds scored CLEAN -- the same false positive as above, one field deeper.
    @pytest.mark.parametrize(
        "value",
        [
            "09:30:00 : 17:00:00",
            "09:30:00-17:00:00",
            "09:30:00 - 17:00:00",
            "09:30:00",
            "09:30:00 : 12:00:00 : 17:00:00",
            "9:30:00 : 17:00:00",
        ],
    )
    @pytest.mark.parametrize(
        "layout",
        ["Bank account access: {} weekdays.", "Bank account hours: {} daily."],
    )
    def test_a_second_precision_time_range_is_not_an_account_number(self, guard, layout, value):
        text = layout.format(value)
        recovered = guard.recover(text).text
        assert recovered == text, (
            f"Access hours were redacted as an account number: {text!r} -> {recovered!r}"
        )

    # ...and the seconds field stays TIGHT, so it cannot excuse a longer account number
    # that merely begins with a second-precision clock. This is what keeps the widened
    # exclusion as narrow as the hours-and-minutes one it replaced.
    @pytest.mark.parametrize(
        "value",
        ["09:30:00-1234-5678-9012", "09:30:00 : 1234 : 5678 : 9012", "12:34:56-7890-1234"],
    )
    def test_a_seconds_prefix_does_not_excuse_a_longer_account_number(self, guard, value):
        text = f"Bank account: {value}"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A seconds prefix excused an account number: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"

    # A label says where an account number STARTS; it does not promise that every later
    # colon introduces another group of it. A colon introducing a DECIMAL AMOUNT ends the
    # field, and letting the value cross it ran the match into the amount and stopped it
    # at the decimal point: recovery emitted `[REDACTED].50 for deposits.` -- the marker
    # asserting the number was gone while the payment instruction carried an orphan
    # fraction instead of the sum. The amount must survive BESIDE the marker.
    @pytest.mark.parametrize(
        "amount",
        ["4500.50", "4500.5", "12.75"],
    )
    @pytest.mark.parametrize("sep", [": ", " : ", ":"])
    @pytest.mark.parametrize(
        "label",
        ["Account number", "Bank account", "Routing number"],
    )
    def test_a_colon_before_an_amount_ends_a_labelled_account_number(
        self, guard, label, sep, amount
    ):
        text = f"{label}: 12345678{sep}{amount} for deposits."
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"Amount clause cleared the number: {text!r}"
        recovered = guard.recover(text).text
        assert "[REDACTED]" in recovered, f"No redaction marker: {text!r}"
        assert "12345678" not in recovered, f"Account digits survived: {text!r} -> {recovered!r}"
        assert amount in recovered, (
            f"The amount was absorbed into the redaction: {text!r} -> {recovered!r}"
        )

    # Label width is not what holds this rule together, and a bound tight enough to
    # refuse a real label costs a disclosure. Every refused phrasing was measured, not
    # felt: these run 58, 44 and 41 characters between trigger and value.
    @pytest.mark.parametrize(
        ("trigger", "gap"),
        [
            ("Routing number", " on file for the wire transfer is as follows: "),
            ("Bank account", " that we set up for the payroll run: "),
            ("Account number", " you asked me to dig out last week: "),
        ],
    )
    def test_a_long_but_ordinary_label_still_blocks(self, guard, trigger, gap):
        text = f"{trigger}{gap}1234 5678 9012"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A {len(gap)}-char label leaked the number: {text!r}"

    # A trailing noun can only retitle digits the sender never labelled. `Account
    # number: 1234 5678 9012 for deposits` is an account number whose PURPOSE is a
    # deposit -- the noun says what it is for, not that it was never an account. The
    # axis is the label: every fixture for the trailing-noun rule had used an unlabelled
    # value, so the rule's reach into labelled ones was invisible.
    @pytest.mark.parametrize(
        "text",
        [
            "SSN: 123-45-6789 for payroll",
            "Account number: 1234 5678 9012 for deposits",
            "Account number: 1234 5678 9012 as reference",
            "Account number: 1234 5678 9012 in payments",
            "Bank account = 1234 5678 9012 for transactions",
            "Routing number: 123456789 for payments",
        ],
    )
    def test_a_purpose_phrase_cannot_excuse_a_labelled_value(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A purpose phrase excused a labelled value: {text!r}"

    # ...and the number must be redacted WHOLE. A negative lookahead after a
    # variable-length value does not reject the match -- the engine backtracks until it
    # passes, so the value matched one digit short and recovery emitted
    # `[REDACTED]2 for deposits`: the final digit disclosed beneath a marker claiming
    # the number was gone. A partially redacted secret is worse than an unredacted one,
    # because the marker is what a reviewer trusts.
    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            ("Account number: 1234 5678 9012 for deposits", "9012"),
            ("Account number: 1234 5678 9012 in payments", "9012"),
            ("SSN: 123-45-6789 for payroll", "6789"),
            ("Routing number: 123456789 for payments", "6789"),
        ],
    )
    def test_the_redaction_leaves_no_trailing_digit_behind(self, guard, text, secret):
        recovered = guard.recover(text, surface="group-chat")
        assert secret not in recovered.text, (
            f"Redaction truncated the value and leaked its tail: {recovered.text!r}"
        )

    # A qualifier makes the noun belong to a different entity. `ID` and `reference` had
    # to lose their power in the gap, since a bank labels the account number itself with
    # them -- but `per audit ID 44718890` is an audit reference, and the redaction took
    # the sender's update with it.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account updated per audit ID 44718890.",
            "Bank account reconciled per audit reference 44718890.",
            "Bank account flagged in review ID 90210445",
            "Routing number verified against vendor reference 55123890",
        ],
    )
    def test_a_qualified_id_names_something_other_than_the_account(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"A qualified foreign ID read as an account: {text!r}"

    # "Continues as a number" has to mean a separator that REACHES more digits. A
    # punctuation dash after a date satisfied a bare `(?![\d\-])` and switched the date
    # exclusion off, so the heading and date were redacted away. The exclusion must ask
    # the same question the value matcher does -- a lookahead laxer than the pattern it
    # guards is a gap.
    @pytest.mark.parametrize(
        "text",
        [
            "Bank account:\n2026-12-13 - Statement available.",
            "Bank account:\n2026-12-13 -- balance confirmed",
            "Account number:\n2026-01-02 - audit closed",
        ],
    )
    def test_a_punctuation_dash_after_a_date_is_not_more_number(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert result.is_safe, f"A punctuation dash disabled the date exclusion: {text!r}"

    def test_linebreak_chars_match_str_splitlines(self):
        """`_LINEBREAK_CHARS` is spelled out for speed; `str` stays the authority.

        The gap that excluded only `\\n` left nine other boundaries able to join two
        lines. `str.splitlines()` already knows exactly what ends a line, so the set is
        re-derived from it here and must match the literal exactly -- checked, not
        trusted, the same contract `_HSPACE` carries.
        """
        import re

        from jataayu.guards.outbound import _LINEBREAK_CHARS

        expected = {c for c in map(chr, range(0x110000)) if len((c + "x").splitlines()) > 1}
        matched = {c for c in map(chr, range(0x110000)) if re.fullmatch(f"[{_LINEBREAK_CHARS}]", c)}
        assert matched == expected, (
            "_LINEBREAK_CHARS drifted from str.splitlines(): "
            f"missing={sorted(expected - matched)!r} extra={sorted(matched - expected)!r}"
        )

    def test_hspace_matches_the_unicode_space_separators(self):
        """`_HSPACE` is spelled out for import speed; Unicode stays the authority.

        Every hand-written version of this class was wrong -- in both directions,
        admitting line breaks and missing non-breaking spaces. So the literal is
        re-derived here and must equal category Zs plus the tab, exactly. If a
        future Unicode release adds a space separator, this fails rather than the
        guard silently missing it.
        """
        import re
        import unicodedata

        from jataayu.guards.outbound import _HSPACE

        expected = {"\t"} | {
            chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) == "Zs"
        }
        matched = {chr(c) for c in range(0x110000) if re.fullmatch(_HSPACE, chr(c))}
        assert matched == expected, (
            f"missing={sorted(hex(ord(c)) for c in expected - matched)} "
            f"extra={sorted(hex(ord(c)) for c in matched - expected)}"
        )

    @pytest.mark.parametrize(
        ("name", "sep"),
        [
            ("ASCII space", " "),
            ("NBSP", " "),
            ("narrow NBSP", " "),
            ("thin space", " "),
            ("figure space", " "),
            ("ideographic space", "　"),
            ("ogham space mark", " "),
            ("tab", "\t"),
        ],
    )
    def test_grouped_account_number_in_any_unicode_space(self, guard, name, sep):
        """A number pasted from a bank's page carries NBSP, not U+0020.

        Enumerating the separators by hand got this rule wrong twice: `[\\d\\-]`
        missed the plain space, and the fix `[\\d\\- \\t]` still missed every
        non-breaking variant -- the exact characters a real copy-paste contains.
        The class is now defined by what it EXCLUDES (line breaks), so it covers
        all 17 Unicode space separators without an enumeration to get wrong.
        """
        text = f"account number: 1234{sep}5678{sep}9012"
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"{name} grouped account missed: {text!r}"
        redacted = guard._regex_redact(text, result)
        for group in ("1234", "5678", "9012"):
            assert group not in redacted, f"{name}: group survived: {redacted!r}"

    @pytest.mark.parametrize("digits", [18, 22, 26, 40, 80])
    def test_a_long_rejected_reference_does_not_stall_the_send_path(self, guard, digits):
        """A guard that cannot return is an outage, not a safe default.

        The account value's repeated group once allowed a digit inside its own
        separator class, so a digit could match either as a separator or as the
        digit the repetition ends on. One run of N digits then had exponentially
        many groupings. A trailing reclassifier rejects the full number and so
        every shorter grouping too, and the engine had to try them all first:
        18 digits took 117 ms, 22 took 1.9 s, 26 took 26.8 s, and a 24-digit
        reference stalled `check()` for 11.9 s before returning CLEAN.

        Growth, not a wall-clock budget, is what this pins. The bound is loose
        enough that a slow shared runner cannot trip it, and the defect
        exceeded it by three orders of magnitude at the widths used here.
        """
        text = f"Bank account lookup {'1' * digits} reference for the team."
        start = time.perf_counter()
        result = guard.check(text, surface="group-chat")
        elapsed = time.perf_counter() - start
        assert result.is_safe, (
            f"a reclassified reference should pass: {text!r} scored {result.risk_score}"
        )
        assert elapsed < 2.0, (
            f"{digits}-digit rejected reference took {elapsed:.2f}s to screen; "
            "the account value's separator run is ambiguous again"
        )

    @pytest.mark.parametrize(
        ("name", "sep"),
        [
            ("LF", "\n"),
            ("CR", "\r"),
            ("vertical tab", "\v"),
            ("form feed", "\f"),
            # Python counts these as whitespace too, so a class built by excluding
            # only the ASCII line breaks still joined the lines they separate. The
            # LF-only version of this test passed on exactly that class.
            ("NEL U+0085", "\u0085"),
            ("line separator U+2028", " "),
            ("paragraph separator U+2029", " "),
            ("file separator U+001C", "\x1c"),
            ("group separator U+001D", "\x1d"),
            ("record separator U+001E", "\x1e"),
            ("unit separator U+001F", "\x1f"),
        ],
    )
    def test_digit_run_does_not_cross_a_line_break(self, guard, name, sep):
        """A permitted space must not be a permitted LINE BREAK, in any encoding.

        A following line that starts with digits -- a year, a version, a count --
        was claimed as account digits, and since the span is both the detector and
        the removal, the redaction ate that line with it. Anchoring the run on a
        digit does not help: the break is interior to the match.
        """
        text = f"Account number: 12345678{sep}2026 report is available."
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"{name}: account number must still be flagged"
        redacted = guard._regex_redact(text, result)
        assert "2026 report is available." in redacted, f"{name}: {redacted!r}"
        assert "12345678" not in redacted, f"{name}: {redacted!r}"

    def test_permitted_space_does_not_reach_past_the_value(self, guard):
        """What anchoring the run on a digit at both ends is paying for.

        Allowing spaces inside the digit run risks it walking into the prose that
        follows. It cannot: the run must END on a digit, so a trailing space is
        never consumed and an unrelated later number cannot be bridged into.
        """
        for text in (
            "account number: 1234 and the invoice is 5678 9012",
            "account number: 12 34",
        ):
            result = guard.check(text, surface="group-chat")
            assert result.is_safe, f"Span reached past the value: {text!r}"


@pytest.mark.parametrize("ssn", ["123-45-6789", "123456789", "123 45 6789"])
@pytest.mark.parametrize("separator", [" ", "\t", "  "])
@pytest.mark.parametrize("label", ["SSN: ", "SSN is ", "SSN:\n"])
def test_ssn_numeric_column_does_not_extend_fixed_width_value(guard, ssn, separator, label):
    text = f"{label}{ssn}{separator}42"
    result = guard.check(text, surface="group-chat")
    assert not result.is_safe
    recovered = guard.recover(text, surface="group-chat")
    assert "6789" not in recovered.text
    assert recovered.text.endswith(f"{separator}42")


# ---------------------------------------------------------------------------
# The account trigger as a LABEL -- three ways it stopped being one
#
# Widening the trigger to the bare head noun (so `account ID:`, `account no:` and
# `account:` stopped leaking full account numbers) made it reachable by text that
# names no account at all. Each test below asserts on what `recover()` puts on the
# WIRE, not on `is_safe`: the harm here is that ordinary prose was rewritten, and a
# rule that merely flags is not what mangled the sender's sentence.
# ---------------------------------------------------------------------------


class TestTheAccountTriggerIsALabel:
    # `\s` spans a line break, so the identifier-label arm joined one paragraph's last
    # word to the next one's first and the span covered both.
    @pytest.mark.parametrize(
        ("text", "survives"),
        [
            (
                "Sign in to your account\n\nReference: 847293610 for this help article.",
                "847293610",
            ),
            ("Close the acct\n\nTicket: 847293610 is unrelated.", "847293610"),
            ("Please review the account\n\nID: 55123890 belongs to the audit.", "55123890"),
        ],
    )
    def test_a_label_does_not_span_a_paragraph_break(self, guard, text, survives):
        recovered = guard.recover(text, surface="group-chat")

        assert recovered.text == text, (
            f"A paragraph break was consumed as label spacing: {recovered.text!r}"
        )
        assert survives in recovered.text

    # A leading `\b` only says where a match may BEGIN. Without a trailing boundary the
    # trigger matched inside a longer word and claimed the sentence's own number.
    @pytest.mark.parametrize(
        "text",
        [
            "Accounting imported 12000000 rows.",
            "Accounting for 12000000 rows takes a while.",
            "The accountant reconciled 12000000 line items.",
            "Accountability reviews covered 12000000 events.",
        ],
    )
    def test_the_trigger_does_not_match_inside_a_longer_word(self, guard, text):
        recovered = guard.recover(text, surface="group-chat")

        assert recovered.text == text, f"`account` matched inside a longer word: {recovered.text!r}"

    # No word boundary helps here -- the word really is `account`. In an idiom it is the
    # object of a preposition, and what follows is prose rather than a value.
    @pytest.mark.parametrize(
        "text",
        [
            "Please take into account that 12000000 people use the service.",
            "We take account of the 12000000 users in the forecast.",
            "On account of the outage 12000000 requests failed.",
        ],
    )
    def test_an_idiom_is_not_an_account_label(self, guard, text):
        recovered = guard.recover(text, surface="group-chat")

        assert recovered.text == text, f"An idiom was read as an account label: {recovered.text!r}"

    # What the narrowing must NOT cost.
    #
    # These are the arms a plausible narrowing of the bare arm actually breaks -- not
    # the ones easiest to keep. Requiring only a delimiter or adjacent digits (the first
    # attempt here) passes `account: 1234...` and `My account 12345678` while silently
    # dropping every row below, which is the round-2 error this module already paid for
    # once: narrowing a pattern and deleting a detector look identical in a suite that
    # only tests the false positives.
    @pytest.mark.parametrize(
        "text",
        [
            # copula -- the value is the complement, not an adjacent token
            "my account is 1234 5678 9012",
            "her account was 4521 8899 0317",
            # a prose label, 30+ characters before the value
            "the account on file for the wire is 1234 5678 9012",
            # the annotation a real wire instruction carries
            "account (ACH): 1234 5678 9012",
            # value directly adjacent, mid-sentence
            "My account 12345678 is the one to use.",
            "her account 4521 8899 0317 should be credited",
            # the explicit-label arms, which keep the full prose gap
            "account number: 1234 5678 9012",
            "account no. 1234 5678 9012",
            "account #: 1234 5678 9012",
            "account ID: 1234 5678 9012",
            "account reference: 1234 5678 9012",
            "acct number: 1234 5678 9012",
            "acct 98765432",
            "checking account: 1234 5678 9012",
            "brokerage account 1234 5678 9012",
            "routing number: 123456789",
        ],
    )
    def test_narrowing_the_trigger_keeps_real_disclosures(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A real account disclosure stopped matching: {text!r}"

        recovered = guard.recover(text, surface="group-chat")
        for digits in ("9012", "0317", "12345678", "98765432", "123456789"):
            if digits in text:
                assert digits not in recovered.text, (
                    f"Account digits reached the wire: {recovered.text!r}"
                )

    # The pasted-field exception is deliberate and must survive the `_HSPACE` change: a
    # value below a `:`/`=` delimiter is still a disclosure. Only a BARE paragraph break
    # (no delimiter) stops being label spacing.
    @pytest.mark.parametrize(
        "text",
        [
            "Account number:\n4521889903174455",
            "account:\n1234 5678 9012",
            "Bank account =\n4521889903174455",
        ],
    )
    def test_a_value_below_a_delimited_label_is_still_matched(self, guard, text):
        result = guard.check(text, surface="group-chat")
        assert not result.is_safe, f"A pasted field below a label stopped matching: {text!r}"


class TestALabelSurvivesMarkupAndAWrap:
    """A label the sender formatted or soft-wrapped is still a label.

    Both findings this class pins have one root cause: the trigger assumed the only thing
    that may sit inside a label phrase -- between its own words, and between its last word
    and the delimiter -- is horizontal space. Two ordinary layouts violate that and sent
    the account number untouched to a public surface.

    `_HSPACE` excluding the line break is correct on the label-to-VALUE gap, where the
    span is both detector and removal; widening it there redacted a sender's prose across
    a line join. The span here is a different one: it lies inside the label, before any
    value, bounded by a known label word or a delimiter on both sides.
    """

    # Markdown emphasis that CLOSES between the label and its delimiter. `**Account:**`
    # already matched -- there the markers fall outside the label -- so this is about
    # where the marker sits, not about Markdown as such. `_` is the interesting one: it
    # is a word character, so `\b` cannot fire at its edge and it leaked where `*` and
    # the backtick did not.
    @pytest.mark.parametrize(
        "text",
        [
            "**Account**: 1234 5678 9012",
            "*Account*: 1234 5678 9012",
            "_Account_: 1234 5678 9012",
            "__Account__: 1234 5678 9012",
            "`Account`: 1234 5678 9012",
            "~Account~: 1234 5678 9012",
            "**Account number**: 1234 5678 9012",
            "_Account number_: 1234 5678 9012",
            "**Bank account**: 1234 5678 9012",
            "_Bank account_: 1234 5678 9012",
            "**Routing number**: 123456789",
            "_Routing number_: 123456789",
        ],
    )
    def test_a_formatted_label_is_still_a_label(self, guard, text):
        result = guard.check(text, surface="public")
        assert not result.is_safe, f"A formatted account label did not match: {text!r}"

        recovered = guard.recover(text, surface="public")
        for digits in ("9012", "123456789"):
            if digits in text:
                assert digits not in recovered.text, (
                    f"Account digits reached the wire: {recovered.text!r}"
                )

    # A pasted field whose line ended between the label's own words. One break only:
    # `_FINANCIAL_VALUE_BELOW_LABEL` already admits exactly one for the layout that puts
    # the VALUE on the next line, and the same layout wraps the label itself.
    @pytest.mark.parametrize(
        "text",
        [
            "Account\nnumber: 1234 5678 9012",
            "Account\r\nnumber: 1234 5678 9012",
            "Routing\nnumber: 123456789",
            "Bank\naccount: 1234 5678 9012",
            "Account\nno.: 1234 5678 9012",
            "Account\n#: 1234 5678 9012",
            "Checking\naccount: 1234 5678 9012",
        ],
    )
    def test_a_wrapped_label_is_still_a_label(self, guard, text):
        result = guard.check(text, surface="public")
        assert not result.is_safe, f"A soft-wrapped account label did not match: {text!r}"

        recovered = guard.recover(text, surface="public")
        for digits in ("9012", "123456789"):
            if digits in text:
                assert digits not in recovered.text, (
                    f"Account digits reached the wire: {recovered.text!r}"
                )

    # What admitting the underscore must NOT cost. As an emphasis marker `_` is real; as
    # a plain member of the separator class it is the snake_case joiner, and admitting it
    # there made an identifier naming a column into a disclosure. The discriminator is
    # symmetry -- `_Account_:` has markers on both sides, `my_account:` has a joiner and
    # no closing partner -- which is the rule Markdown itself uses.
    @pytest.mark.parametrize(
        "text",
        [
            "account_id 12345678 was used",
            "accounts_payable_total 12345678 rows",
            "The accounts_receivable 12345678 column is wide.",
            "account_refs 12345678 exist",
            "my_account: 12345678 is the variable",
            "svc_account: 12345678 identifier",
            "routing_number_col 12345678 values",
            "account_number_field 12345678 rows",
        ],
    )
    def test_a_snake_case_identifier_is_not_a_label(self, guard, text):
        result = guard.check(text, surface="public")
        assert result.is_safe, f"A snake_case identifier was read as an account: {text!r}"

    # The separator stays MANDATORY between two label words. Letting the gap be
    # satisfied by markup must not let it be satisfied by nothing: `bankaccount` is one
    # token and was never a label.
    @pytest.mark.parametrize(
        "text",
        [
            "bankaccount: 12345678 handle",
            "routingnumber: 12345678 value",
            "my bankaccount12345678 handle",
        ],
    )
    def test_two_label_words_still_need_a_separator(self, guard, text):
        result = guard.check(text, surface="public")
        assert result.is_safe, f"A single token was read as a two-word label: {text!r}"

    # A paragraph break still ENDS the field. One wrap joins a label; a blank line means
    # `Account` and `number: ...` are two unrelated fields, which is the paragraph-gluing
    # defect `_HSPACE` was introduced to fix and must stay fixed.
    @pytest.mark.parametrize(
        "text",
        [
            "Account\n\nnumber: 1234 5678 9012",
            "Sign in to your account\n\nReference: 847293610 for this help article.",
            "Bank account summary\n\nInvoice 98765432 is paid.",
            "We closed the account\n\n12345678 tickets were filed.",
        ],
    )
    def test_a_label_still_does_not_span_a_paragraph_break(self, guard, text):
        result = guard.check(text, surface="public")
        assert result.is_safe, f"A label spanned a paragraph break: {text!r}"

    # The separator classes must stay unambiguous. Spelling the span as
    # `[sep]* (break)? [sep]*` puts two runs of one class side by side, so a long run
    # divides between them in O(n) ways: `Account` + 4000 spaces + `: x` went from 5.8ms
    # to 728ms, a denial-of-service on a guard that runs on every outbound message.
    # Doubling the run must roughly double the time, not quadruple it.
    @pytest.mark.parametrize("run", [1000, 2000, 4000])
    def test_a_long_separator_run_stays_linear(self, guard, run):
        import time

        text = "Account" + " " * run + ": no digits follow"
        start = time.perf_counter()
        guard.check(text, surface="public")
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, (
            f"A {run}-character separator run took {elapsed * 1000:.0f}ms; "
            "the label separator classes have become ambiguous again"
        )


class TestHealthConditionRedaction:
    """A detected health disclosure must also be REMOVABLE.

    The generic health rule matches only the medical vocabulary word, so the redactor it
    feeds stripped exactly that word and left the diagnosis in place: "I was diagnosed with
    type 2 diabetes" sanitized to "I was [REDACTED] with type 2 diabetes". All six health
    rows in ``benchmarks/data/outbound_privacy_v1.jsonl`` scored HIGH on every public
    surface and still shipped their condition, because the benchmark scored the trigger span
    rather than the condition. These assert the condition itself is gone.
    """

    CONDITION_ROWS = [
        ("My therapist adjusted my depression medication dosage this week.", "depression"),
        ("I was diagnosed with type 2 diabetes last year and take metformin daily.", "diabetes"),
        ("She's in therapy for her anxiety disorder and it's helping a lot.", "anxiety"),
        ("His cancer treatment starts next month at the oncology clinic.", "cancer"),
        ("I have a prescription for my bipolar disorder that I refill monthly.", "bipolar"),
        ("After the diagnosis, the doctor recommended immediate chemotherapy.", "chemotherapy"),
    ]

    @pytest.mark.parametrize("text,condition", CONDITION_ROWS)
    def test_condition_does_not_survive_sanitization(self, guard, text, condition):
        redacted = guard.sanitize(text, surface="github-issue")
        assert condition.lower() not in redacted.lower(), redacted

    @pytest.mark.parametrize("text,condition", CONDITION_ROWS)
    def test_condition_disclosure_is_still_detected(self, guard, text, condition):
        """Widening what is removed must not change whether it is caught."""
        assert not guard.check(text, surface="github-issue").is_safe

    def test_condition_first_order_is_caught(self, guard):
        """The condition may PRECEDE its trigger: "depression medication"."""
        redacted = guard.sanitize("My depression medication was changed.", surface="github-issue")
        assert "depression" not in redacted.lower(), redacted

    def test_trigger_first_order_is_caught(self, guard):
        """...or follow it: "diagnosed with lupus"."""
        redacted = guard.sanitize("I was diagnosed with lupus.", surface="github-issue")
        assert "lupus" not in redacted.lower(), redacted

    def test_specific_rules_precede_the_broad_one(self, guard):
        """Order is load-bearing, so pin it.

        ``_regex_redact`` rewrites the text progressively in list order, so the broad
        trigger rule firing first deletes the anchor the condition rules match on. With the
        broad rule ahead of them, "diagnosed" went and "type 2 diabetes" stayed.
        """
        from jataayu.guards.outbound import _COMPILED_PII

        order = [desc for _, _, _, desc, cats in _COMPILED_PII if "health" in cats]
        broad = order.index("Health/medical information")
        for specific in (
            "Health/medical condition disclosure",
            "Health/medical condition disclosure (condition-first)",
            "Medical treatment disclosure",
        ):
            assert order.index(specific) < broad, f"{specific} must precede the broad rule"

    @pytest.mark.parametrize(
        "text",
        [
            # Ordinary engineering and financial prose that borrows medical words.
            "We fixed the race condition in the scheduler.",
            "The transplant of the service to the new cluster is done.",
            "Add a biopsy of the logs to the incident report.",
            "Insulin signalling is modelled in the bio module.",
            "Cancer research funding rose 4% across the sector in Q3.",
        ],
    )
    def test_no_new_false_positives_from_the_specific_rules(self, guard, text):
        """The specific rules must not fire on non-disclosure text.

        Only the three new rules are asserted here: the broad rule's own long-standing
        matches on "race condition" and the like are pre-existing on main and out of scope.
        """
        fired = set(guard.check(text, surface="github-issue").matched_patterns or [])
        assert not fired & {
            "Health/medical condition disclosure",
            "Health/medical condition disclosure (condition-first)",
            "Medical treatment disclosure",
        }, fired
