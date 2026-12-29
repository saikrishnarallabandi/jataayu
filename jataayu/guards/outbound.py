"""
Jataayu OutboundGuard
=====================
Protects against privacy, PII, and credential leakage in AI agent outputs
before they reach shared or public surfaces.

This guard covers two leak categories:
  1. **Privacy/PII leakage** — personal info (health, addresses, children's data)
  2. **Credential leakage** — API keys, private keys, DB connection strings,
     bearer tokens, high-entropy secrets (Aguara CRED_001-017)

Architecture:
  Fast path  → regex + protected-name scanning + credential patterns (microseconds)
  Slow path  → LLM rewrite/redaction for nuanced privacy violations

Unlike the InboundGuard (which catches what's coming IN), the OutboundGuard
watches what's going OUT — the missing piece in most AI security frameworks.

The threat: your AI agent may inadvertently include personal names, health info,
financial details, home addresses, or API keys when responding in public channels.
Jataayu catches this before it reaches the audience.

Example:
    config = PrivacyConfig(protected_names=["Alice", "Bob"])
    guard = OutboundGuard(config)
    result = guard.check(draft_reply, surface="group-chat")
    if result.blocked:
        raise ValueError("Draft blocked — contains sensitive info")
    safe_text = result.output_text  # may be sanitized
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Optional

from jataayu.core.engine import JataayuEngine, LLMBackend
from jataayu.core.normalize import normalize_surface
from jataayu.guards._family_identity import contextual_family_span
from jataayu.core.threat import ThreatLevel, ThreatResult, ThreatType


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class PrivacyConfig:
    """
    Configuration for the outbound privacy guard.

    Attributes:
        protected_names: Specific names/terms that must never appear in output.
            Typical use: names of minors, family members, protected individuals.
        internal_codenames: Deployer-supplied internal codenames (projects, strategies,
            unannounced work) that must never reach ANY shared surface.
        gtm_codenames: Deployer-supplied to-market product codenames. Permitted on an
            explicit go-to-market surface (github/public), held everywhere else.
        check_categories: Privacy categories to scan for. All are checked by default.
        llm_url: OpenAI-compatible API base URL for LLM-backed sanitization.
            Leave None to use the configured JataayuEngine LLM backend.
        llm_token: API token for the LLM endpoint.
        llm_model: Model name to use (default: gpt-4o-mini).
        use_llm: Whether to invoke the LLM slow path. Default True.
        llm_threshold: Risk score above which to invoke LLM rewrite. Default 0.3.
        block_threshold: Risk score above which to block entirely. Default 0.9.
    """

    # Names/terms that should never appear in output
    protected_names: list[str] = field(default_factory=list)

    # Internal codenames — blocked on every surface. Empty by default: these are the
    # deployer's own secrets, so the library ships knowing none of them.
    internal_codenames: list[str] = field(default_factory=list)

    # To-market product codenames — allowed on a GTM surface, held on social/unknown ones.
    gtm_codenames: list[str] = field(default_factory=list)

    # Categories to always check for
    check_categories: list[str] = field(
        default_factory=lambda: [
            "minors_info",
            "health",
            "financial",
            "home_address",
            "relationships",
        ]
    )

    # Whether to check for credential leaks (API keys, private keys, etc.)
    check_credentials: bool = True

    # Disabled credential rule IDs (e.g., ["CRED_004"] to silence generic patterns)
    disabled_cred_rules: list[str] = field(default_factory=list)

    # Whether to check for data-exfiltration channels (auto-fetched markdown
    # images / links / URLs that smuggle data out — the EchoLeak / AgentFlayer
    # class). The channel is caught even when the payload evades the PII scanner.
    check_egress: bool = True

    # Hosts the agent may freely image/link to without being flagged as egress.
    egress_allowed_domains: list[str] = field(default_factory=list)

    # Whether to run high-entropy string detection (may have false positives)
    check_high_entropy: bool = False

    # LLM backend. `llm_backend` selects the transport (ollama | openai | anthropic | gateway);
    # "gateway" talks to an OpenAI-compatible gateway over HTTP(S), authenticating with a dedicated
    # gateway bearer token (JATAAYU_GATEWAY_TOKEN, or an explicitly passed api_key).
    llm_backend: Optional[str] = None
    llm_url: Optional[str] = None
    llm_token: Optional[str] = None
    llm_model: str = "gpt-4o-mini"

    # Behaviour tuning
    use_llm: bool = True
    llm_threshold: float = 0.3
    block_threshold: float = 0.9


# ---------------------------------------------------------------------------
# Pattern library — fast-path PII detection
# ---------------------------------------------------------------------------

# Ceiling on the redaction fixpoint loop (see `_regex_redact`). A rule needs one pass
# per disclosure that shares a token with the previous one; real drafts need two.
_REDACT_FIXPOINT_LIMIT = 8

# Horizontal whitespace: every Unicode space separator and the tab, and NOTHING that
# ends a line. Derived from the Unicode database, not hand-listed, because every
# hand-written version of this class has been wrong:
#
#   [\d\-]            missed the plain space -- a statement-shaped account number
#                     matched nothing at all and the full value was sent
#   [\d\-\s]          `\s` ate line breaks, so a following line beginning with a
#                     year was claimed as account digits and deleted with the match
#   [\d\- \t]         missed U+00A0 and friends -- i.e. what a number pasted from a
#                     bank's web page actually contains
#   [^\S\n\r\v\f]     excluded the ASCII line breaks but still admitted U+0085,
#                     U+2028, U+2029 and the C0 separators
#
# Each fix repaired the previous miss and introduced a new one, because an enumeration
# encodes the author's imagination rather than the input domain. Asking Unicode which
# characters are space separators removes the judgement call: category Zs is exactly
# "space, separator", and the tab is the one horizontal control worth accepting. The
# span is both detector and removal here, so an over-wide class deletes a victim's
# prose while an under-wide one sends their account number.
#
# Listed as escapes rather than computed, because scanning the database costs ~190ms
# of import time -- and rather than as literal characters, because a source line of
# invisible spaces cannot be reviewed or diffed.
# `test_hspace_matches_the_unicode_space_separators` re-derives the set from
# `unicodedata` and fails if this list ever drifts from category Zs, so the source of
# truth is still Unicode -- checked, not trusted.
_HSPACE_CHARS = (
    "\t"
    "\\u0020\\u00a0\\u1680\\u2000\\u2001\\u2002\\u2003\\u2004\\u2005"
    "\\u2006\\u2007\\u2008\\u2009\\u200a\\u202f\\u205f\\u3000"
)
_HSPACE = f"[{_HSPACE_CHARS}]"

# Every boundary `str.splitlines()` honours -- the ASCII five, the C0 information
# separators, and the three Unicode ones. Excluding only `\n` from a label-to-value gap
# leaves nine ways to join two lines: `Bank account summary Invoice 98765432 is
# paid.` was redacted to `[REDACTED] is paid.`, destroying the sender's prose and the
# invoice number, while the identical message with `\n` passed untouched. `str` already
# knows what ends a line, so the set is re-derived from it in
# `test_linebreak_chars_match_str_splitlines` rather than enumerated from memory --
# the same checked-not-trusted contract `_HSPACE` carries, and for the same reason:
# every hand-written version of a separator class here has been wrong in both
# directions.
_LINEBREAK_CHARS = "\\n\\x0b\\x0c\\r\\u001c\\u001d\\u001e\\u0085\\u2028\\u2029"

# What may sit between a financial trigger and its digits.
#
# This delimiter has now failed three times, each failure the mirror of the last, and
# the third taught what the first two were really about:
#
#   1. A closed alternation, `\s*(?::|=|is|was|are)?\s*` -- required the digits to
#      ADJOIN the trigger, so one intervening noun defeated the row. 7 of 13 natural
#      phrasings leaked.
#   2. Free-form prose, `[^\d.!?;\n]{0,20}?` -- admitted anything on the line, so
#      `Bank account closed per ticket 12345678.` scored 0.90/BLOCKED and was redacted
#      to `[REDACTED].`: the span is detector AND removal here, so an over-wide gap
#      deletes the sender's sentence along with a number that was never an account.
#   3. A closed vocabulary of label words -- refused the unlisted phrasing. `Routing
#      number (ACH): 1234 5678 9012` and `SSN as requested: 123-45-6789` scored
#      0.000/CLEAN and went out whole, `(ACH)` being the annotation a real wire
#      instruction is most likely to carry.
#
# (1) and (3) are the same mistake twice: enumerating what MAY appear between a label
# and its value, which is an open set -- English will always supply another phrasing,
# and each miss sends a full account number. (2) enumerated nothing and over-reached.
#
# So the contract is inverted. The gap admits arbitrary prose, and the *exclusions*
# carry the constraint -- because what the digits ARE is the closed set: a ticket, an
# invoice, a case, an error code, a currency amount. Guessing on the allow side costs a
# disclosure; guessing on the deny side costs a false positive that the next review
# finds. Those are not symmetric, and the gap should fail toward the cheaper one.
#
# Exclusions, each with its reason:
#   - a noun that retitles the digits (`_FINANCIAL_RECLASSIFIERS`), on either side of
#     them: `received $12000000 in deposits` puts its noun AFTER the number
#   - a currency sigil, which makes the digits an amount
#   - a digit in the gap, so an unrelated number cannot bridge it
#   - a sentence or clause terminator, so a trigger in one sentence cannot claim a
#     number in the next
#   - every line boundary (`_LINEBREAK_CHARS`); the pasted-field form below is the one
#     deliberate exception
#
# Each exclusion is SCOPED TO THE SPAN IT GOVERNS, which is the fourth and subtlest
# way this delimiter has failed. Written as a bare `(?!...)` at the gap's start, a
# lookahead scans the whole remaining LINE, not the gap -- so it fires on text that has
# nothing to do with the match and suppresses it:
#
#   `Bank account 1234 5678 9012, see case 4471 for details.`  -> 0.000 CLEAN, sent
#   `Bank account 1234 5678 9012 and the $500 fee is waived.`  -> 0.000 CLEAN, sent
#
# A sentence about a numbered case, or any nearby price, anywhere later on the line, was
# enough to send a full account number. An exclusion is only ever evidence about the
# text it was written to describe: the reclassifier must sit in the gap or directly
# after the value, and the currency sigil must sit in the gap -- not somewhere beyond
# the disclosure it is supposed to re-title. So both are bounded, and the trailing
# reclassifier gets its own lookahead anchored past the value (see the rows below).
_FINANCIAL_RECLASSIFIERS = (
    r"(?:tickets?|cases?|invoices?|errors?|orders?|contracts?|deposits?|payments?"
    r"|claims?|receipts?|confirmations?|refs?|reference|po|reports?|statements?"
    r"|balances?|revenue|digits?|employees?|members?|customers?|users?|transactions?"
    r"|records?|extensions?|suites?|rooms?|floors?)"
)
# `id`/`ids`/`reference` retitle digits elsewhere, but they are also how an account
# number itself is labelled -- `Bank account ID: 1234 5678 9012` and `Bank account
# reference 1234 5678 9012` both went out whole. A reclassifier that can label the
# PROTECTED value is not evidence the value is something else, so the ones that can only
# ever follow it keep that power and the ambiguous ones lose it in the gap. `reference`
# stays in the shared list above for the trailing position (`...9012, our reference`),
# where no account label reading exists.
_FINANCIAL_GAP_RECLASSIFIERS = (
    r"(?:tickets?|cases?|invoices?|errors?|orders?|contracts?|deposits?|payments?"
    r"|claims?|receipts?|confirmations?|refs?|po|reports?|statements?"
    r"|balances?|revenue|digits?|employees?|members?|customers?|users?|transactions?"
    r"|records?|extensions?|suites?|rooms?|floors?)"
)
# A qualifier makes the noun belong to a different entity: `per audit ID 44718890` is an
# audit reference, not an account number, even though `ID` is the word a bank also uses
# to label an account. The gap list cannot simply re-add `ID` (that was the round-7
# leak), so the qualifier is what distinguishes them -- a bare `ID` after an account
# trigger is the account's own label, a qualified one names something else.
_FINANCIAL_FOREIGN_QUALIFIERS = (
    r"(?:audits?|logs?|tickets?|cases?|jobs?|runs?|builds?|requests?|sessions?|batch"
    r"|batches|tasks?|incidents?|reviews?|approvals?|vendors?|suppliers?|merchants?)"
)
# What may sit INSIDE a label phrase -- between its own words, and between its last word
# and the delimiter that introduces the value.
#
# `_HSPACE` deliberately stops at the line break, and on the label-to-VALUE gap it must:
# that span is both detector and removal, so admitting a line join there redacted a
# sender's prose across it (see `_LINEBREAK_CHARS`). This span is a different one. It
# lies entirely INSIDE the label, before any value, bounded by a known label word or a
# delimiter on both sides -- so widening it cannot swallow prose the way the value gap
# did. Two real layouts break a label that only tolerates horizontal space:
#
#   - markup that CLOSES between the word and the delimiter -- `**Account**: 1234...`,
#     `*Account*:`, `_Account_:`, `` `Account`: ``. (`**Account:** 1234...` already
#     matched: there the markers sit outside the label, not between it and the colon.
#     So this is about where the marker falls, not about Markdown as such.)
#   - a soft-wrapped multiword label -- a pasted field whose line ended between the
#     words: `Account\nnumber: 1234...`, `Routing\nnumber: 1234...`.
#
# A SINGLE break, mirroring `_FINANCIAL_VALUE_BELOW_LABEL`, which already admits exactly
# one for the pasted layout that puts the value on the next line; the same layout wraps
# the label itself. Not a repeated class: a blank line ends the field, and `Account`
# followed by a paragraph and then `number: ...` is two unrelated fields.
#
# The markup set is the inline emphasis/code markers only. `#` is excluded -- it is a
# delimiter the follower already accepts in its own right, and a leading `#` is a
# Markdown heading rather than a closing marker.
# Written so the second run is reachable ONLY THROUGH the break, never beside it. The
# obvious spelling -- `[sep]* (break)? [sep]*` -- puts two runs of the same class next to
# each other with nothing between them when the break is absent, so a long separator run
# can be divided between them in O(n) ways and the engine tries every one before failing.
# That made `Account` + 4000 spaces + `: x` take 728ms against 5.8ms before this change:
# quadratic, on a guard that runs on every outbound message. Hoisting the second run
# inside the optional group leaves exactly one way to match any given input.
_LABEL_INNER = (
    r"(?:["
    + _HSPACE_CHARS
    + r"*`~]*(?:(?:\r\n|["
    + _LINEBREAK_CHARS
    + r"])["
    + _HSPACE_CHARS
    + r"*`~]*)?)"
)
# Underscore gets its own treatment, and deliberately NOT a place in the two gaps above.
#
# As an emphasis marker it is real -- `_Account_: 1234...` leaked while `*Account*:` and
# `` `Account`: `` did not, purely because `_` is a word character and `\b` therefore
# cannot fire at its edge. But as a plain member of those classes it is also the
# snake_case joiner, and admitting it there made `account_id 12345678 was used` a
# disclosure: an identifier naming a column, matched through the `ids?` arm.
#
# So underscore counts only where Markdown actually puts an emphasis marker -- SYMMETRIC
# around the label, markers on BOTH sides. `_Account_:` has them; `account_id` has one
# joiner and no closing partner. That is the discriminator, and it is the one Markdown
# itself uses. Applied as an optional wrapper around the whole label rather than widening
# a gap inside it, so no arm gains `_` as a word joiner.
# The opening marker REPLACES the leading `\b` rather than preceding it: `\b` evaluated
# after consuming the `_` sits between two word characters and never fires. Dropping the
# boundary outright is not an option either -- it would match inside `myaccount: 1234`.
# So the label's own start boundary is spelled out.
#
# `_` must BLOCK the lookbehind, not merely be absent from it. `search` scans forward, so
# a lookbehind that only rejects `[0-9A-Za-z]` lets `my_account: 12345678` match by
# starting at the `account` -- the character behind it is the snake_case `_`, which such a
# class permits. Excluding `_` as well is what separates `_Account_:` (marker at a true
# word start) from `my_account:` (joiner mid-identifier); both arms carry the exclusion,
# so neither the marker run nor the bare start can be reached from inside an identifier.
_LABEL_EMPH_OPEN = r"(?:(?<![0-9A-Za-z_])_{1,2}|(?<![0-9A-Za-z_]))"
_LABEL_EMPH_CLOSE = r"(?:_{1,2}(?![0-9A-Za-z]))?"

# The same span BETWEEN two words of a label, where a separator is mandatory: `bank`
# and `account` are one label only if something divides them, or `bankaccount` -- and
# any `...bank` immediately followed by `account...` inside a longer token -- becomes a
# label it never was. One break or markup run satisfies it; zero characters do not.
#
# Single-pass for the same reason as `_LABEL_INNER`: the two-alternative spelling made
# the horizontal-space prefix matchable by either arm, so a long run between two label
# words was re-divided on every backtrack. One leading run, then an optional
# break-or-markup tail, then the mandatory-separator requirement enforced by a lookahead
# over the whole span rather than by a `+` that overlaps the other arm.
_LABEL_WORD_GAP = (
    r"(?=["
    + _HSPACE_CHARS
    + _LINEBREAK_CHARS
    + r"*`~])(?:["
    + _HSPACE_CHARS
    + r"]*(?:(?:\r\n|["
    + _LINEBREAK_CHARS
    + r"]|[*`~])["
    + _HSPACE_CHARS
    + r"*`~]*)?)"
)

# What marks a BARE `account`/`acct` as a label rather than a noun in a sentence.
#
# The bare arm is the one the idioms reach: `take into account that 12000000 people use
# the service`, `on account of the outage`, `accounting for 12000000 rows`. Enumerating
# idioms is the closed-vocabulary failure `_FINANCIAL_GAP` already paid for twice, so
# this enumerates the other side -- how a FIELD LABEL is written, which is closed:
#
#   - a field delimiter (`account: 1234...`, `account = 1234...`, `account #`)
#   - its value DIRECTLY (`My account 12345678 is the one to use.`)
#   - a parenthetical annotation, then a delimiter (`account (ACH): 1234 5678 9012`) --
#     the annotation a real wire instruction is most likely to carry, which is the same
#     shape round 3 of the gap was widened to admit
#   - a disclosure copula or preposition that takes the value as its complement
#     (`my account is 1234...`, `the account on file for the wire is 1234...`)
#
# In an idiom `account` is the object of a preposition and what follows is ordinary
# prose, which none of these admit. A first attempt allowed only the delimiter and the
# adjacent digits; it fixed all nine false positives but dropped `my account is ...`,
# `the account on file for the wire is ...` and `account (ACH): ...` -- three real
# disclosures for nine prose repairs, the same trade round 2 of the gap made and had to
# undo. The copula arm requires the value to FOLLOW the connective, so it admits a label
# and not a sentence that merely mentions an account.
_BARE_ACCOUNT_LABEL_FOLLOWER = (
    r"(?:"
    # delimiter, or the value directly. The delimiter may be reached across closing
    # markup or one wrap (`**Account**:`); a value reached DIRECTLY may not -- `\d`
    # here is the no-delimiter arm, and letting it cross a break would make any
    # `account` at a line end a label for whatever digits open the next line.
    r"(?:" + _LABEL_INNER + r"[:=#]|[" + _HSPACE_CHARS + r"]*\d)"
    # a parenthetical annotation, then a delimiter
    r"|[" + _HSPACE_CHARS + r"]*\([^)" + _LINEBREAK_CHARS + r"]{0,20}\)" + _LABEL_INNER + r"[:=]"
    # a copula/preposition whose complement is the value: prose, then digits, on one line
    # `of` is deliberately absent: it is the idiom's own preposition (`on account of the
    # outage ... 12000000 requests failed`) and no label reads `account of <value>`.
    r"|[" + _HSPACE_CHARS + r"]{1,2}(?:is|was|are|were|on|for|at|ending|number)\b"
    r"[^\d" + _LINEBREAK_CHARS + r".!?;]{0,80}?\d"
    r")"
)
_FINANCIAL_GAP = (
    # No noun in THE GAP that retitles the digits. Bounded to the gap's own width: an
    # unbounded scan let a later sentence's `case 4471` suppress the match entirely.
    r"(?![^\d" + _LINEBREAK_CHARS + r".!?;]{0,80}?\b" + _FINANCIAL_GAP_RECLASSIFIERS + r"\b)"
    # ...nor a QUALIFIED `ID`/`reference`, which names a different entity. Those two
    # words had to leave the list above because a bank labels the account number itself
    # with them, but `per audit ID 44718890` is an audit reference and the redaction ate
    # the sender's update. The qualifier is the discriminator: a bare `ID` after an
    # account trigger is that account's label, a qualified one belongs to something else.
    r"(?![^\d"
    + _LINEBREAK_CHARS
    + r".!?;]{0,80}?\b"
    + _FINANCIAL_FOREIGN_QUALIFIERS
    + r"\b["
    + _HSPACE_CHARS
    + r"]*(?:ids?|reference|refs?)\b)"
    # No currency sigil IN THE GAP: that makes the digits an amount, not an account.
    # Also bounded, and for the same reason -- `$500` later in the sentence is not
    # evidence about these digits.
    r"(?![^\d" + _LINEBREAK_CHARS + r".!?;]{0,80}?[$€£¥₹])"
    # Otherwise any prose, bounded, digit-free, terminator-free, single-line.
    #
    # 80 characters. The bound was 40, and a label people really write ran past it:
    # `Routing number on file for the wire transfer is as follows: 123456789` has a
    # 58-character gap and went out whole. Width is not what holds this rule together --
    # the exclusions do, and they now hold independently of how long the label is -- so
    # the bound exists only to keep the match on one clause, and the terminator
    # exclusion already does most of that. Measured, not felt: the refused phrasings
    # were 58, 33 and 30 characters.
    r"[^\d" + _LINEBREAK_CHARS + r".!?;]{0,80}?"
)
# An ISO date is not an account number, in either layout. The pasted-field form below
# rejects one that starts the value, but the gap reaches a date on the trigger's own
# line too -- `Bank account closed on 2026-12-13.` redacted to `[REDACTED].`, deleting
# the sender's update. Shape, not separator class: a real account number is
# hyphen-grouped as well, so `-` cannot simply leave the value's class. A date-shaped
# value is excluded only when the date is the WHOLE value, which is what distinguishes
# `2026-12-13.` from the pasted `2026-12-13-1234-5678` that merely begins like one.
#
# "Continues as a number" means a separator that actually REACHES more digits, not a
# hyphen. `Bank account:\n2026-12-13 - Statement available.` has a punctuation dash
# after the date, which satisfied a bare `(?![\d\-])` and switched the exclusion off,
# so the heading and the date were redacted away. The value matcher only consumes
# separators that lead to further digits, so the exclusion has to ask the same question
# the matcher does -- a lookahead that is laxer than the pattern it guards is a gap.
#
# ...but a TIME is digits too, and a timestamp is the one follower that reaches digits
# without continuing the value. `Bank account:\n2026-12-13 09:30 Statement available.`
# let the space-then-`09` satisfy that continuation test, switching the date exclusion
# off; the value then consumed the hour and stopped at the colon it cannot cross, so
# recovery emitted `[REDACTED]:30 Statement available.` -- the heading, the date and the
# hour removed, the MINUTES left behind under a marker claiming the value was gone.
# `09:30:15` leaked `:30:15` the same way. A partial redaction is worse than a miss
# because the marker is what a reviewer trusts, which ranks this above a plain leak.
#
# The `T`-separated form was already safe, and only by accident: `T` is not in the
# value's separator class, so the value could never reach the time and the date stayed
# the whole value. The space form had no such luck.
#
# So a date is excluded on EITHER of two shapes, and the two are alternatives inside the
# one negative lookahead rather than nested tests -- nesting them inverts the polarity.
# A `(?!clock)` placed INSIDE this exclusion reads "exclude a date not followed by a
# clock", so the timestamp it was meant to catch became the one input that switched the
# exclusion off. The two shapes are:
#
#   1. the date is the WHOLE value -- no separator reaches further digits; or
#   2. a SEPARATED CLOCK follows it -- a space or `T`, then one or two digits, `:`, two
#      digits. A time is the one follower that reaches digits without continuing the
#      value, and the value can only ever match a truncated prefix of it (up to the colon
#      it cannot cross), which is exactly what makes the leak partial rather than total.
#      The separator is required: without it the account number's own digits qualify.
#
# Digits that are NOT a time still count as continuation, so the pasted
# `2026-12-13-1234-5678` and `2026-12-13 1234 5678 9012` remain the account numbers
# they are.
#
# The clock must be SEPARATED from the date, and that is the whole load-bearing part of
# this constant. Written with `[<hspace>]*` the separator was OPTIONAL, which let an
# account number's own digits pose as a time: in `Bank account: 2026-12-1312:34` the
# `12` directly after the date is hour-shaped and the `:34` completes the clock, so the
# exclusion fired and recovery returned the account number UNCHANGED -- a total leak,
# strictly worse than the partial one the clock alternative was added to fix.
# `2026-12-13-12:34` failed the other way: a hyphen is not a space, so clause 2 missed
# it, the value ran to the colon it cannot cross, and recovery emitted `[REDACTED]:34`.
#
# A real timestamp always separates its date from its clock -- a space, or the ISO `T`.
# Requiring that separator is what distinguishes a time from digits that merely contain
# a colon, so the quantifier is `+`, not `*`, and `T` joins it as an alternative. `T` is
# outside the value's separator class and so was already safe by accident; naming it
# here makes that deliberate rather than incidental.
#
# Its fields are RANGE-BOUNDED for the same reason the bare clock's are (see
# `_FINANCIAL_CLOCK` below): unbounded, `Account number: 2026-01-02 99:99 balance
# confirmed` and the `T`-joined `2026-01-02T88:88` read as timestamps and the labelled
# account went out whole. Found by applying the bare clock's own test to this sibling --
# when one spelling of a concept is fixed, every other spelling of it needs the same
# probe.
_FINANCIAL_CLOCK_FIELD_H = r"(?:[01]?\d|2[0-3])"
_FINANCIAL_CLOCK_FIELD_MS = r"[0-5]\d"
_FINANCIAL_CLOCK_FOLLOWS = (
    r"(?:[" + _HSPACE_CHARS + r"]+|T)" + _FINANCIAL_CLOCK_FIELD_H + r":" + _FINANCIAL_CLOCK_FIELD_MS
)

# A date is not the only all-digit thing that is not an account number: a bare TIME, or
# a range of them, supplies eight digits on its own. `Bank account access: 09:30-17:00
# weekdays.` counted those digits as an account value and recovery returned
# `[REDACTED] weekdays.`, erasing published access hours -- the mirror of the leak
# above: a false positive that destroys information rather than disclosing it.
#
# `_FINANCIAL_NOT_A_DATE` cannot cover this, because it requires a DATE first and a bare
# range has none. So the test is its own: reject a value that is ENTIRELY one clock, or
# several joined by hyphens or spaces, and nothing more. The trailing test is what keeps
# it narrow -- a value that merely BEGINS like a time and then continues
# (`09:30-17:00-1234-5678`) is still an account number and must stay matched, exactly as
# a date-prefixed account number does.
#
# The clocks are joined by the SAME separators the value crosses, and that includes the
# spaced colon the labelled branch admits -- `Bank account access: 09:30 : 17:00 weekdays`
# is still a published range, and leaving the spaced colon out of the join made this
# exclusion narrower than the value it guards, so the range was redacted away. Whenever
# the value's separator class grows, this join has to grow with it.
#
# That tail has to ask whether any further DIGIT is reachable through the separators, not
# merely whether the next character is one. Spelled `(?![\d:])` it read only the
# character directly after the range, which for `09:30-17:00-1234-5678` is a HYPHEN -- so
# the exemption fired and a real account number carrying a time prefix went clean. The
# separator class in the lookahead must match the one the value itself crosses.
#
# A clock may carry SECONDS, and the exclusion recognised only hours and minutes, so
# `Bank account access: 09:30:00 : 17:00:00 weekdays.` was redacted to
# `[REDACTED] weekdays.` while the identical range without seconds scored CLEAN. The
# seconds colon is TIGHT -- `\d{2}` with no surrounding space -- and that tightness is
# what keeps the field from swallowing a spaced-colon account group: in
# `09:30 : 17:00 : 1234 : 5678` the groups are reachable only through the SPACED colon
# the join already spells, so they stay an account number.
#
# Every field is RANGE-BOUNDED, and that single property is what makes this exclusion
# safe -- in both directions at once.
#
# A clock shape alone is not a clock. Spelled `\d{1,2}:\d{2}(?::\d{2})?` the fields were
# unbounded, so `Account number: 99:99 : 88:88 for deposits.` and
# `Routing number: 99:99:99 : 88:88:88 please.` parsed as published ranges and the
# labelled account went out COMPLETELY UNREDACTED -- score 0.0, `recover()` returning the
# draft whole. An account number is free to wear colons; what it cannot do is hold
# 24-hour fields. So the hour is `[01]?\d|2[0-3]` and minutes/seconds are `[0-5]\d`, and
# an out-of-range group is read as what it is -- digits, not a time.
#
# The bound is also the TERMINATION argument. Unbounded `\d{2}` let a tight colon start
# either seconds or the next clock, so a compact list gave the engine two ways to group
# every field; with a trailing digit defeating the `(?![-:\s]*\d)` tail it re-grouped all
# of them, exponentially. Measured through `check()` on the unbounded spelling:
# `Account number: 09:30:...:09:30` + `1234` took 0.8 ms at 10 clocks, 79 ms at 20, and
# 9812 ms at 28 -- a 187-character draft stalling a scan that Hermes reply screening runs
# SYNCHRONOUSLY with no deadline. Bounded, the seconds field can no longer be re-read as
# the next hour, the ambiguity is gone, and the same inputs stay flat. Keep the bounds if
# this pattern is ever widened again: they are load-bearing for both the leak and the DoS.
_FINANCIAL_CLOCK = (
    _FINANCIAL_CLOCK_FIELD_H
    + r":"
    + _FINANCIAL_CLOCK_FIELD_MS
    + r"(?::"
    + _FINANCIAL_CLOCK_FIELD_MS
    + r")?"
)
_FINANCIAL_NOT_A_TIME_RANGE = (
    r"(?!"
    + _FINANCIAL_CLOCK
    + r"(?:(?:[-"
    + _HSPACE_CHARS
    + r"]*|["
    + _HSPACE_CHARS
    + r"]*:["
    + _HSPACE_CHARS
    + r"]*)"
    + _FINANCIAL_CLOCK
    + r")*(?![-:"
    + _HSPACE_CHARS
    + r"]*\d))"
)
# Clause 1 ("nothing more is reachable") has to spell the ISO `T` in its separator class,
# because clause 2 spells it as a way to REACH a clock. Without it the two clauses
# disagreed about whether `T` is a separator: `Account number: 2026-01-02T88:88 balance
# confirmed` has a `T` after the date, which is not in `[\d\-\s]`, so clause 1 declared the
# value finished and the alternation short-circuited before clause 2 could range-check that
# clock -- the labelled account went out whole on an out-of-range time the space-joined
# spelling correctly redacts. A separator one clause can cross is a separator the other
# must see.
#
# A date shape alone is not a date, for the same reason a clock shape is not a clock.
# Spelled `\d{4}-\d{2}-\d{2}` the month and day were unbounded, so ANY four-two-two
# hyphenation was exempted as a calendar date and the labelled account went out
# COMPLETELY UNREDACTED: `Account number: 9999-99-99 balance confirmed.` scored 0.0 and
# `recover()` returned the draft whole. The control is what makes it unambiguous -- the
# same digits without the hyphens, `Account number: 20269999 balance confirmed.`, score
# 1.00/BLOCKED. Punctuation was deciding the verdict, so an account number only had to
# wear two hyphens in the right places to leave. The month is `0[1-9]|1[0-2]` and the day
# is `0[1-9]|[12]\d|3[01]`, and an out-of-range group is read as what it is -- digits.
_FINANCIAL_MONTH = r"(?:0[1-9]|1[0-2])"
_FINANCIAL_DAY = r"(?:0[1-9]|[12]\d|3[01])"
_FINANCIAL_NOT_A_DATE = (
    r"(?!\d{4}-"
    + _FINANCIAL_MONTH
    + r"-"
    + _FINANCIAL_DAY
    + r"(?:(?![\d\-T"
    + _HSPACE_CHARS
    + r"]*\d)|(?="
    + _FINANCIAL_CLOCK_FOLLOWS
    + r")))"
)

# A noun AFTER the value retitles it just as a noun before it does: `received 12000000
# in deposits` is a bank update, not an account number. That direction used to be folded
# into the gap's leading lookahead, which required another DIGIT after the noun -- so it
# only fired when the number was not the last one on the line, and `Bank account
# received 12000000 in deposits.` was redacted to `[REDACTED] in deposits.`, deleting
# the update and leaving the noun that proved it was never an account.
#
# Checked as its own suffix anchored directly past the value, with no digit required and
# only a short connective allowed, so the noun has to be describing THIS number rather
# than appearing somewhere later in the sentence.
#
# TWO CONSTRAINTS this suffix must carry, both learned from it leaking:
#
# 1. It is only evidence when the value is UNLABELLED. `Account number: 1234 5678 9012
#    for deposits` is a disclosure whose purpose happens to be a deposit -- the trailing
#    noun says what the account is FOR, not that the digits were never an account. Only
#    a value the sender never labelled (`Bank account received 12000000 in deposits`)
#    can be retitled by what follows it. So the rows apply this suffix only on the
#    branch where no `:`/`=` label introduced the value.
#
# 2. A negative lookahead placed after a VARIABLE-LENGTH value does not reject the
#    match -- the engine backtracks until the lookahead passes. `Account number: 1234
#    5678 9012 for deposits` did not go clean; it matched one digit SHORT and recovery
#    emitted `[REDACTED]2 for deposits`, disclosing the final digit while the marker
#    claimed the number had been removed. That is worse than a plain miss, because the
#    redaction marker is what a reviewer trusts. Hence `(?![\d\-<hspace>])` first: the
#    value must already be at its maximal extent before the noun test runs, which turns
#    a backtrack into a rejection.
#
# The helper applies the value-specific boundary before either branch returns.
# Variable-width accounts need maximal digit-run extent; fixed-width SSNs end at
# their own word boundary, even when another numeric column follows. The noun
# exclusion below is separate from that boundary and applies only when unlabelled.
#
# A COLON that reaches further digits is non-maximal too. Leaving it out of this class
# is what made the unseparated clock shapes redact PARTIALLY: the value stopped at the
# colon it could not cross and recovery emitted `[REDACTED]:34`, the marker claiming a
# value was removed while its last digits sat beside it. Including `:` is only half the
# answer -- the value's own separator class has to admit it too, or rejecting the short
# match leaves no match at all. Both are widened together; see the account row.
#
# The colon must be TIGHT -- directly between two digits, with no space on either side.
# Admitting it to the same class as the spaces let the two COMBINE, and a colon followed
# by a space is not a separator inside a number at all; it ends one clause and starts
# the next. `bank account 1234 5678 9012: 4500 for deposits` then extended the value
# past the colon into the amount, where the trailing `deposits` vetoed the WHOLE match
# and the account number went out UNCHANGED -- a total leak created by the widening that
# was meant to stop a partial one. So the colon is its own alternative, never a member
# of the space class.
#
# That is the right rule for an UNLABELLED value, and the wrong one for a labelled one.
# "Ends one clause and starts the next" is a statement about a value the sender never
# introduced -- `wire to bank account 1234 5678 9012: 4500 for deposits` names an amount
# after the account. Once a `:`/`=` label HAS introduced the digits, a colon inside them
# is grouping, and a sender who writes `Account number: 1234 : 5678 : 9012` is disclosing
# one account, not opening a clause. Forbidding the space on that branch too split the
# field at the first spaced colon, and both halves of that split leak:
#
#   * Groups under eight digits -- `Account number: 1234 : 5678 : 9012` -- never reach the
#     row's digit count at all, so NO row fires and the whole field goes out untouched.
#   * A first group of eight or more -- `Account number: 12345678 : 9012 : 3456` -- matches
#     only as far as the colon, and recovery emits `[REDACTED] : 9012 : 3456`: the marker
#     asserts the number was removed while eight of its digits travel beside it. That is
#     the same marker-lies failure this file refuses everywhere else, and it is worse than
#     the plain miss above because the marker is what a reviewer trusts.
#
# So the separator is branch-dependent: TIGHT below an unlabelled value, space-tolerant
# below a labelled one. The pair below is the labelled spelling, and like the tight pair
# it must be widened in BOTH places at once -- the value's separator class and this
# maximal-extent lookahead -- or rejecting the short match leaves no match at all.
#
# A label says where an account number STARTS; it does not promise that every later colon
# introduces another group of it. A colon that introduces a DECIMAL AMOUNT ends the field
# instead -- `Account number: 12345678: 4500.50 for deposits.` is an account and a sum,
# and letting the value cross that colon ran it into the amount and stopped it at the
# decimal point, so recovery emitted `[REDACTED].50 for deposits.`: the marker asserting
# the number was removed while the payment instruction went out holding an orphan
# fraction instead of what was owed. The fraction is the discriminator -- an account
# group is a bare digit run, never `4500.50` -- so the grouping colon refuses a following
# amount whose digits run into a `.`, and refuses it in the value and in the
# maximal-extent lookahead alike, for the reason named above: widen or narrow one without
# the other and rejecting the short match leaves no match at all.
_FINANCIAL_GROUP_NOT_AN_AMOUNT = r"(?!\d+\.\d)"
_FINANCIAL_VALUE_MAXIMAL = r"(?!(?:[\d\-" + _HSPACE_CHARS + r"]|(?<=\d):(?=\d))*\d)"
_FINANCIAL_VALUE_MAXIMAL_LABELLED = (
    r"(?!(?:[\d\-"
    + _HSPACE_CHARS
    + r"]|["
    + _HSPACE_CHARS
    + r"]*:["
    + _HSPACE_CHARS
    + r"]*"
    + _FINANCIAL_GROUP_NOT_AN_AMOUNT
    + r"(?=\d))*\d)"
)
_FINANCIAL_VALUE_NOT_RETITLED = (
    r"(?!["
    + _HSPACE_CHARS
    + r"]*(?:in|of|for|as|per)?["
    + _HSPACE_CHARS
    + r"]*\b"
    + _FINANCIAL_RECLASSIFIERS
    + r"\b)"
)
# The label that makes a value explicit, and so exempt from the trailing-noun test.
# `Account number: 1234 5678 9012 for deposits` is an account number whose purpose is a
# deposit; the noun says what it is FOR, not that it was never an account.
_FINANCIAL_LABEL_DELIM = r"[" + _HSPACE_CHARS + r"]*[:=][" + _HSPACE_CHARS + r"]*"


def _financial_value(
    value: str,
    *,
    boundary: str = _FINANCIAL_VALUE_MAXIMAL,
    labelled_value: str | None = None,
    labelled_boundary: str | None = None,
) -> str:
    """Compose a financial value with its label branch and its trailing-noun test.

    Two alternatives, in order:

    * an explicitly labelled value -- a `:`/`=` delimiter (or the pasted-field layout
      that puts the value on the next line) introduced it, so the sender has already
      said what the digits are and no following noun can retitle them;
    * an unlabelled value, which must survive `_FINANCIAL_VALUE_NOT_RETITLED`.

    The boundary defaults to maximal digit-run extent for variable-width accounts.
    Fixed-width identifiers supply their own boundary so a later numeric column is
    not mistaken for more identifier digits. This prevents the engine from trying to
    backtrack to a shorter value to satisfy a trailing lookahead -- that is how
    `Account number: 1234 5678 9012 for deposits` came to be redacted one digit short,
    emitting `[REDACTED]2 for deposits` and disclosing the last digit under a marker
    that claimed the whole number was gone.

    `labelled_value` / `labelled_boundary` let the labelled branch use a WIDER value
    than the unlabelled one. A separator can mean different things on the two branches:
    a spaced colon groups the digits of a value the sender has already introduced, and
    ends a clause after one they have not. The two must be supplied together with each
    other and matched to each other -- a boundary laxer than the value it guards admits
    a short match, and one stricter rejects the match entirely.
    """
    if (labelled_value is None) != (labelled_boundary is None):
        raise ValueError("labelled_value and labelled_boundary must be given together")
    return (
        r"(?:"
        + _FINANCIAL_LABEL_DELIM
        + _FINANCIAL_NOT_A_DATE
        + (value if labelled_value is None else labelled_value)
        + (boundary if labelled_boundary is None else labelled_boundary)
        + r"|"
        + _FINANCIAL_VALUE_BELOW_LABEL
        + value
        + boundary
        + _FINANCIAL_VALUE_NOT_RETITLED
        + r")"
    )


# A pasted account field puts its value BELOW the label, and that is the disclosure the
# free-form gap missed outright: `Account number:\n  1234 5678 9012` scored
# 0.000/CLEAN and went out whole to a group chat. So one line break is permitted --
# but only directly after a colon-terminated label, which is what a pasted field looks
# like, and only one: CRLF counts as the single boundary it is, while a blank line means
# the digits belong to a new paragraph (`Account number:\n\n98765432 is the invoice`
# stays clean).
#
# An ISO date is excluded because a colon-terminated heading above a dated line is a
# LOG, not a pasted field: `Bank account:\n2026-12-13: Statement available.` has eight
# digits and accepts the hyphens as group separators, so it matched and the redaction
# took the heading and the date with it. The date is excluded by shape at the start of
# the value rather than by adding `-` to an exclusion class, because a real account
# number is hyphen-grouped too.
#
# That exclusion ended on `\b`, which a HYPHEN satisfies -- so it fired on a value that
# merely BEGINS like a date and continues as an account number:
# `Account number:\n2026-12-13-1234-5678` scored 0.000/CLEAN and went out whole. The
# shared `_FINANCIAL_NOT_A_DATE` requires the date to BE the value, not to prefix it.
_FINANCIAL_VALUE_BELOW_LABEL = (
    r"(?:["
    + _HSPACE_CHARS
    + r"]*[:=]["
    + _HSPACE_CHARS
    + r"]*(?:\r\n|["
    + _LINEBREAK_CHARS
    + r"])["
    + _HSPACE_CHARS
    + r"]*)?"
    + _FINANCIAL_NOT_A_DATE
)

# Verbs that make a nearby amount a COST or a VALUATION rather than a liability:
# "the debt cleanup *costs* $500", "paying down debt *saved* $12,000". Used to keep
# the debt rule's trigger-to-amount gap wide (creditors and adverbs live there) while
# still refusing the engineering sentences that merely mention a debt near a price.
_COST_VERBS = (
    r"(?:costs?|saved?|saves|spend|spent|spending|budget|budgets|budgeted|billed"
    r"|charged|priced?|prices|worth|quoted|estimated|valued|raised?|earned?|revenue"
    r"|profits?|fees?)"
)

# Consume a shared-subject hospitalization before redaction removes its subject.
# Require a clinical predicate, not any hospital mention (e.g. volunteering),
# and never bridge a sentence or line boundary to infer a shared subject.
# Recognized compound places and adjectival patient subjects are not clinical
# predicates about the original subject. Exclude those noun continuations, not
# arbitrary following words: hospitalization can have free-form time adjuncts.
# An auxiliary can introduce a role as well as a passive predicate. Keep noun
# continuations excluded, except the explicit calendar phrase Children's Day.
_COORDINATED_HOSPITALIZATION = (
    r"(?:[ \t]+and[ \t]+(?:"
    r"(?:(?:is|was|has[ \t]+been|had[ \t]+been)[ \t]+)?hospitali[sz]ed\b"
    r"(?![ \t]+(?:patients?|people|children(?!['’]s[ \t]+Day\b)|adults?)\b)"
    r"|(?:(?:is|was|has[ \t]+been|had[ \t]+been)[ \t]+)?"
    r"in[ \t]+(?:the[ \t]+)?hospital\b"
    r"(?![ \t]+(?:parking|cafeteria|gift[ \t]+shop|lobby|cafe|garden|grounds)\b)))?"
)

# Prefer a coordinated passive admission before the ordinary appointment span.
# Enumerate where the single soft wrap may occur; no alternative permits two.
# Stop prefix scanning at an admission so the budget lookahead cannot validate
# an earlier admission while the consuming expression reaches a later one.
_APPOINTMENT_INLINE = r"(?:(?!\badmitted\b)[^.!?;\r\n]|(?<=\bDr)\.(?=[ \t]))"
_APPOINTMENT_SOFT_WRAP = r"(?<!  )(?<!\\)\r?\n(?=[ \t]*(?-i:[a-z]))"
_ADMISSION_AUXILIARY = r"(?:is|was|has[ \t]+been|had[ \t]+been)[ \t]+"
# Explicit nonclinical destinations belong to the following clause, not the
# appointment disclosure. Bare admissions still inherit the medical context.
# University clinical names may have intervening words. Keep this lookahead
# bounded and inline; stop before conjunctions, purpose/funding adjuncts, and proximity landmarks.
# A leading "at" can join a university name to its campus/facility name.
# Permit it only here, not inside a later purpose or funding phrase.
# Exclusions must end a whole name token: a hyphen/apostrophe is not a delimiter.
# Name joiners must be single and internal; punctuation runs end the name scan.
# A plural possessive may end in one apostrophe after s, immediately before whitespace.
# A determiner after "as" introduces a role; bare As can be a facility-name token.
# A clinical noun followed by a whole role noun is not a clinical destination.
# Compound role nouns remain roles; participial modifiers still describe clinical wards.
_CLINICAL_DESTINATION_SUFFIX = (
    r"(?:[ \t]+(?!as[ \t]+(?:a|an|the|my|your|his|her|its|our|their)\b)(?!(?:and|or|but|on|for|with|from|at|to|under|near|beside|behind|opposite|inside|outside)(?![\w’'-]))\w+(?:[’'-]\w+)*(?:(?<=s)[’'](?=[ \t]))?){0,5}"
    r"[ \t]+(?:hospital|clinic|medical[ \t]+(?:center|centre|ward))\b"
    r"(?![ \t]+(?:liaison|volunteer|representative|advocate|ambassador)"
    r"(?:-(?:coordinator|officer|organizer))?(?![\w’'-]))"
)
_UNIVERSITY_CLINICAL_DESTINATION = r"(?:[ \t]+at\b)?" + _CLINICAL_DESTINATION_SUFFIX
# Bar/Club can begin a facility name, but "at" introduces a venue, not its name.
_ADMISSION_PREDICATE = (
    _ADMISSION_AUXILIARY
    + r"(?:subsequently[ \t]+)?admitted\b"
    + r"(?![ \t]+to[ \t]+(?:the[ \t]+)?(?:bar|club)\b"
    + r"(?!"
    + _CLINICAL_DESTINATION_SUFFIX
    + r"))"
    + r"(?![ \t]+to[ \t]+(?:the[ \t]+)?university\b"
    + r"(?!"
    + _UNIVERSITY_CLINICAL_DESTINATION
    + r"))"
)
_ADMISSION_INLINE = r"[ \t]+and[ \t]+" + _ADMISSION_PREDICATE
_ADMISSION_WRAPPED = _APPOINTMENT_SOFT_WRAP + r"[ \t]*and[ \t]+" + _ADMISSION_PREDICATE
_COORDINATED_ADMISSION = (
    r"(?=(?:\r\n|[^\r\n]|\n){0,30}\badmitted\b)"
    r"(?:"
    + _APPOINTMENT_INLINE
    + r"*?\b(?:visit|appointment|referred)\b(?:"
    + _ADMISSION_INLINE
    + r"|"
    + _ADMISSION_WRAPPED
    + r")|"
    + _APPOINTMENT_INLINE
    + r"*?"
    + _APPOINTMENT_SOFT_WRAP
    + _APPOINTMENT_INLINE
    + r"*?\b(?:visit|appointment|referred)\b"
    + _ADMISSION_INLINE
    + r")"
)

# Question punctuation remains visible through titles, dotted initialisms, and
# soft line wraps, but not through sentence endings, paragraphs, or hard breaks.
_FAMILY_QUESTION_TAIL = (
    r"(?:[^.!?\r\n]|(?<=\bDr)\.(?=[ \t])|\b(?:[a-z]\.){2,}"
    r"|(?<!  )(?<!\\)\r?\n(?![ \t]*\r?\n))*\?"
)

# A soft boundary may continue the same subject only into an illness predicate,
# not arbitrary lowercase text that could introduce a different subject.
# Capitalized finite verbs may continue statements, but questions remain separate.
# Perfect-tense auxiliaries are allowed only within the bounded predicate bridge.
_FAMILY_ILLNESS_CONTINUATION = (
    r"(?=[ \t]*(?:(?-i:[a-z])|(?:is|was|are|were|has|had|have|fell|got|became|remains|remained)"
    r"\b(?!" + _FAMILY_QUESTION_TAIL + r")))"
    r"(?=[ \t]*(?:(?:is|was|are|were|has|had|have|been|feeling|felt|fell|falls|falling|got|gets"
    r"|getting|became|becomes|remains|remained|still|[a-z]+ly|very|quite|so)"
    r"[ \t]+){0,4}ill\b)"
)
_FAMILY_ILLNESS_WINDOW = (
    r"(?:[^.!?\r\n]|\b(?:[a-z]\.){2,}"
    + _FAMILY_ILLNESS_CONTINUATION
    + r"|(?<!  )(?<!\\)\r?\n"
    + _FAMILY_ILLNESS_CONTINUATION
    + r"){0,50}"
)

# Broad medical keywords need boundary protection too. A bridge must lead
# directly into a health/death predicate, not a newly introduced subject.
_FAMILY_MEDICAL_CONTINUATION = (
    r"(?=[ \t]*(?-i:[a-z]))"
    r"(?=[ \t]*(?:(?:is|was|are|were|has|had|have|been|became|still|[a-z]+ly)"
    r"[ \t]+){0,4}(?:sick|hospitalized|hospitalised|diagnosed|died|dying)\b)"
)
_FAMILY_MEDICAL_WINDOW = (
    r"(?:[^.!?\r\n]|\b(?:[a-z]\.){2,}"
    + _FAMILY_MEDICAL_CONTINUATION
    + r"|(?<!  )(?<!\\)\r?\n"
    + _FAMILY_MEDICAL_CONTINUATION
    + r"){0,50}"
)

# Explicit speaker reflexives may follow short timing adjuncts. Never bridge
# a sentence, paragraph, or Markdown hard break to find the speaker reference.
_REFLEXIVE_SPACE = (
    r"(?:[^\S\r\n\v\f\x85\u2028\u2029]"
    r"|(?<!  )(?<!\\)\r?\n(?![^\S\r\n]*\r?\n))+"
)
_FAMILY_SPEAKER_SUFFIX = (
    r"(?!"
    + _REFLEXIVE_SPACE
    + r"(?:(?:again|for"
    + _REFLEXIVE_SPACE
    + r"(?:a|one|two|three|[0-9]+)"
    + _REFLEXIVE_SPACE
    + r"(?:day|week|month|year)s?)"
    + _REFLEXIVE_SPACE
    + r")?myself\b)"
)

# Treat an explicit speaker-patient predicate as one indivisible window token.
# It cannot become the family's terminal predicate, but a later family predicate
# remains discoverable. Death-noun windows deliberately retain their old behavior.
_FAMILY_SPEAKER_PATIENT = (
    r"\bI"
    + _REFLEXIVE_SPACE
    + r"(?:was|am|have"
    + _REFLEXIVE_SPACE
    + r"been)"
    + _REFLEXIVE_SPACE
    + r"(?:ill|sick|hospitalized|hospitalised)\b"
)
# After an author patient, unrelated medical nouns do not restore family ownership.
# Stop at an explicit relative subject or a quotation so those predicates remain
# available to the family matcher. Preserve the existing hard-boundary semantics.
_FAMILY_AUTHOR_CONTINUATION = (
    r"(?:(?!\b(?:she|he|they|her|his|their|my|our)\b)[^.!?\r\n\"'“”‘’]"
    r"|(?<!  )(?<!\\)\r?\n[ \t]*-[ \t]+(?:and[ \t]+)?"
    r"(?=(?:she|he|they)[ \t]+"
    # A coordinated predicate can remain literal after a nonmedical idiom.
    # Require a direct predicate after the conjunction, not a new patient.
    r"(?:(?:(?:was|is|were|are)[ \t]+(?:sick[ \t]+of[ \t]+waiting"
    r"|ill[ \t]+(?:prepared|equipped|suited|at[ \t]+ease))"
    r"|died[ \t]+(?:laughing|a[ \t]+little[ \t]+inside|of[ \t]+embarrassment))"
    r"[ \t]+(?:and|but)[ \t]+)?"
    r"(?:(?:was|is|were|are)[ \t]+)?"
    r"(?:ill\b(?![-‐‑]|"
    + _REFLEXIVE_SPACE
    + r"(?:prepared|equipped|suited|at"
    + _REFLEXIVE_SPACE
    + r"ease)\b)|sick\b(?!"
    + _REFLEXIVE_SPACE
    + r"of\b)|hospitalized\b|hospitalised\b|died\b(?!"
    + _REFLEXIVE_SPACE
    + r"(?:laughing|a"
    + _REFLEXIVE_SPACE
    + r"little"
    + _REFLEXIVE_SPACE
    + r"inside|of"
    + _REFLEXIVE_SPACE
    + r"embarrassment)\b)))"
    r"|(?<!  )(?<!\\)\r?\n(?![^\S\r\n]*\r?\n)"
    r"(?![ \t]*(?:#{1,6}(?:[ \t]+|$)|[-+*>][ \t]+|[0-9]+[.)][ \t]+)))*"
    r"(?=\b(?:she|he|they|her|his|their|my|our)\b|[.!?\"'“”‘’]|\r?\n|\Z)"
)
# A new named reporter breaks ownership of later ambiguous pronouns. Stop the
# continuation before that reporter, and prevent the window from scanning across
# it. This does not widen the endpoint budget or infer a new patient's identity.
_FAMILY_INDEPENDENT_REPORTER = (
    r"\b(?!(?:I|we|you|she|he|they|mother|father|mom|dad|parent|sibling|sister|brother)s?\b)"
    r"[a-z]+"
    + _REFLEXIVE_SPACE
    + r"(?:said|says|wrote|writes|reported|explained|texted|added|confirmed)\b"
)
_FAMILY_AUTHOR_CONTINUATION = _FAMILY_AUTHOR_CONTINUATION.replace(
    r"\b(?:she|he|they|her|his|their|my|our)\b",
    r"(?:\b(?:she|he|they|her|his|their|my|our)\b|" + _FAMILY_INDEPENDENT_REPORTER + r")",
)
_FAMILY_SPEAKER_PATIENT += _FAMILY_AUTHOR_CONTINUATION

# Explicit animal patients do not inherit the preceding relative's ownership.
# Consume their predicate and continuation as one token, while leaving a later
# explicit relative subject available to the existing family matcher.
_FAMILY_PET_PATIENT = (
    r"\b(?:the|a|our|my|her|his|their)[ \t]+(?:dog|cat|pet)[ \t]+"
    r"(?:was|is|were|are|has[ \t]+been|had[ \t]+been)[ \t]+"
    r"(?:ill|sick|hospitalized|hospitalised)\b" + _FAMILY_AUTHOR_CONTINUATION
)

# A complete pet report may exceed the general window before the family
# subject resumes. Recognize this bounded clause grammar separately; never
# increase the arbitrary-text budget or bridge an intervening reporter.
_FAMILY_PET_REPORT_RESUMPTION = (
    r"(?:said|says|reported|explained)[ \t]+"
    r"(?:the|a|our|my|her|his|their)[ \t]+(?:dog|cat|pet)[ \t]+"
    r"(?:was|is|were|are)[ \t]+ill"
    + _REFLEXIVE_SPACE
    + r"(?:prepared|equipped|suited|at"
    + _REFLEXIVE_SPACE
    + r"ease)[ \t]+(?:and|but)[ \t]+(?:was|is|were|are)[ \t]+"
    r"(?:hospitalized|hospitalised);"
    + _REFLEXIVE_SPACE
    + r"(?:she|he|they)[ \t]+(?:was|is|were|are)[ \t]+"
    r"(?:hospitalized|hospitalised)\b"
    # An explicit veterinary destination keeps the resumed patient with the pet.
    r"(?!"
    + _REFLEXIVE_SPACE
    + r"at"
    + _REFLEXIVE_SPACE
    + r"the"
    + _REFLEXIVE_SPACE
    + r"(?:vet\b|veterinary"
    + _REFLEXIVE_SPACE
    + r"(?:clinic|hospital)\b))"
    + _FAMILY_SPEAKER_SUFFIX
)

# An explicitly repeated family name re-establishes ownership after a complete
# pet report. This bounded grammar does not enlarge the arbitrary-text window.
_FAMILY_NAMED_PET_REPORT_RESUMPTION = (
    r"(?P<family_pet_report_name>(?-i:[A-Z][a-z]+))[ \t]+"
    r"(?:said|says|reported|explained)[ \t]+"
    r"(?:the|a|our|my|her|his|their)[ \t]+(?:dog|cat|pet)[ \t]+"
    r"(?:was|is|were|are)[ \t]+(?:ill|sick);"
    + _REFLEXIVE_SPACE
    + r"(?P=family_pet_report_name)"
    + _REFLEXIVE_SPACE
    + r"(?:said|says|wrote|writes|reported|explained|texted|added|confirmed)"
    + _REFLEXIVE_SPACE
    + r"(?:that"
    + _REFLEXIVE_SPACE
    + r")?(?:she|he|they)[ \t]+(?:was|is|were|are)[ \t]+"
    r"(?:hospitalized|hospitalised)\b"
    # Reporting the pet again does not make the relative the patient.
    r"(?!"
    + _REFLEXIVE_SPACE
    + r"at"
    + _REFLEXIVE_SPACE
    + r"the"
    + _REFLEXIVE_SPACE
    + r"(?:vet\b|veterinary"
    + _REFLEXIVE_SPACE
    + r"(?:clinic|hospital)\b))"
    + _FAMILY_SPEAKER_SUFFIX
)

# A soft wrap before an explicit author patient belongs to the same window.
# Consume the whitespace with that patient, without bridging hard boundaries.
_FAMILY_WRAPPED_SPEAKER_PATIENT = _REFLEXIVE_SPACE + _FAMILY_SPEAKER_PATIENT

# Consume a quoted first-person subject before applying the author-patient
# exception. Its medical predicate must remain available for family redaction.
_FAMILY_QUOTED_SUBJECT = r"[\"'“‘](?:" + _REFLEXIVE_SPACE + r")?I\b"
# An explicit author reporting their own words retains author ownership. Consume
# the reporting subject together with its patient predicate, before quote handling.
_FAMILY_AUTHOR_QUOTED_PATIENT = (
    r"\bI"
    + _REFLEXIVE_SPACE
    + r"(?:said|wrote)"
    + _REFLEXIVE_SPACE
    + r"[\"'“‘](?:"
    + _REFLEXIVE_SPACE
    + r")?"
    + _FAMILY_SPEAKER_PATIENT
)
# Paired nonmedical quotations keep their closing delimiter from being treated
# as an opening quote for a subsequent author subject. Leave medical words visible.
_FAMILY_NONMEDICAL_QUOTE_CHAR = (
    r"(?!\b(?:ill|sick|health|healthcare|sickness|illness|hospital[a-z]*"
    r"|diagnos[a-z]*|passed|died|dying|death[a-z]*)\b)[^.!?\r\n\"'“”‘’]"
)
_FAMILY_NONMEDICAL_QUOTE = (
    r"(?:\"(?:" + _FAMILY_NONMEDICAL_QUOTE_CHAR + r"){0,40}\""
    r"|'(?:" + _FAMILY_NONMEDICAL_QUOTE_CHAR + r"){0,40}'"
    r"|“(?:" + _FAMILY_NONMEDICAL_QUOTE_CHAR + r"){0,40}”"
    r"|‘(?:" + _FAMILY_NONMEDICAL_QUOTE_CHAR + r"){0,40}’)"
)
_FAMILY_PATIENT_ATOM = (
    r"(?:"
    + _FAMILY_NONMEDICAL_QUOTE
    + r"|"
    + _FAMILY_AUTHOR_QUOTED_PATIENT
    + r"|"
    + _FAMILY_QUOTED_SUBJECT
    + r"|"
    + _FAMILY_WRAPPED_SPEAKER_PATIENT
    + r"|"
    + _FAMILY_SPEAKER_PATIENT
    + r"|"
    + _FAMILY_PET_PATIENT
    + r"|(?!"
    + _FAMILY_NONMEDICAL_QUOTE
    + r"|"
    + _FAMILY_AUTHOR_QUOTED_PATIENT
    + r"|"
    + _FAMILY_QUOTED_SUBJECT
    + r"|"
    + _FAMILY_WRAPPED_SPEAKER_PATIENT
    + r"|"
    + _FAMILY_SPEAKER_PATIENT
    + r"|"
    + _FAMILY_PET_PATIENT
    + r")[^.!?\r\n])"
)


def _family_patient_window(window: str, label: str) -> str:
    # Pin the suffix after 50 actual characters (or the end of a shorter text).
    # Requiring that suffix to remain ahead bounds the consuming endpoint, even
    # when an indivisible quotation or speaker token contains many characters.
    # The endpoint-to-budget gap is at most 50 characters too. Bounding that
    # scan avoids trying every position in an unrelated message tail. The
    # suffix backreference still checks the original text, preserving token
    # ownership and continuation gates without truncating predicate context.
    suffix = "family_patient_budget_" + label
    name = "family_patient_name_" + label
    # Capture an immediately named relative without consuming the window budget.
    # The negative branch prevents backtracking from discarding a captured name.
    name_token = r"(?-i:[A-Z][a-z]+)\b"
    anchor = (
        r"(?:(?=(?P<" + name + r">" + name_token + r")[ \t]+)"
        r"|(?!" + name_token + r"[ \t]+))"
    )
    # A repeated name restores patient ownership only at a direct predicate,
    # not at a reporting clause whose patient is someone else.
    named_predicate = (
        r"(?=[ \t]+(?:(?:is|was|are|were|has|had|have|been|feeling|felt|fell|got"
        r"|became|remains|remained|still|[a-z]+ly|very|quite|so)[ \t]+){0,4}"
        r"(?:ill|sick|hospitalized|hospitalised|diagnosed|died|dying"
        r"|passed[ \t]+away|went[ \t]+to[ \t]+(?:the[ \t]+)?hospital"
        r"(?![ \t]*,[ \t]*(?:where[ \t]+(?:she|he|they)[ \t]+"
        r"(?:works?|volunteers?)|for[ \t]+(?:her|his|their)[ \t]+shift)\b"
        r"(?![ \t]*,[ \t]*(?:as[ \t]+a[ \t]+patient"
        r"(?![ \t]*,[ \t]*family[ \t]*,?[ \t]+and[ \t]+caregiver[ \t]+advocate\b"
        r"(?:[ \t]+(?:for|at)[ \t]+the[ \t]+hospital\b)?"
        r"(?=[ \t]*(?:[.;,!?\r\n]|\Z)))"
        r"|for[ \t]+treatment)"
        r"(?=[ \t]*(?:[.;,!?\r\n]|\Z))))"
        r"(?=[ \t]*(?:[.;,!?\r\n]|\Z)))\b)"
    )
    relative_subject = (
        r"(?:she|he|they|her|his|their|my|our|(?P=" + name + r")" + named_predicate + r")"
    )
    patient_atom = _FAMILY_PATIENT_ATOM.replace(
        r"(?:she|he|they|her|his|their|my|our)", relative_subject
    )
    # Consume a captured-name report atomically, including soft wraps.
    named_reporter = (
        r"(?P="
        + name
        + r")"
        + _REFLEXIVE_SPACE
        + r"(?:said|says|wrote|writes|reported|explained|texted|added|confirmed)"
        + _REFLEXIVE_SPACE
        + r"(?:that"
        + _REFLEXIVE_SPACE
        + r")?"
        # The general window must not bypass the dedicated pet-report exclusion.
        + r"(?!(?:she|he|they)[ \t]+(?:was|is|were|are)[ \t]+"
        r"(?:hospitalized|hospitalised)\b"
        + _REFLEXIVE_SPACE
        + r"at"
        + _REFLEXIVE_SPACE
        + r"the"
        + _REFLEXIVE_SPACE
        + r"(?:vet\b|veterinary"
        + _REFLEXIVE_SPACE
        + r"(?:clinic|hospital)\b))"
        + r"(?=(?:she|he|they)"
        + named_predicate
        + r")"
    )
    patient_atom = (
        r"(?:"
        + named_reporter
        + r"|(?!"
        + _FAMILY_INDEPENDENT_REPORTER
        + r")"
        + patient_atom
        + r")"
    )
    return (
        anchor
        + r"(?=(?:[\s\S]{50}|[\s\S]{0,49}\Z)(?P<"
        + suffix
        + r">[\s\S]*\Z))"
        # The initial relative may report a pet before later reporting herself.
        + r"(?:(?P="
        + name
        + r")[ \t]+(?:said|says|reported|explained)[ \t]+(?="
        + _FAMILY_PET_PATIENT
        + r")|)"
        + window.replace(r"[^.!?\r\n]", patient_atom)
        + r"(?=[\s\S]{0,50}(?P="
        + suffix
        + r")\Z)"
    )


_FAMILY_PATIENT_ILLNESS_WINDOW = _family_patient_window(_FAMILY_ILLNESS_WINDOW, "illness")
_FAMILY_PATIENT_MODIFIED_WINDOW = _family_patient_window(_FAMILY_ILLNESS_WINDOW, "modified")
_FAMILY_PATIENT_ADJUNCT_WINDOW = _family_patient_window(_FAMILY_ILLNESS_WINDOW, "adjunct")
_FAMILY_PATIENT_MEDICAL_WINDOW = _family_patient_window(_FAMILY_MEDICAL_WINDOW, "medical")

# Format: (pattern, ThreatType, base_risk_score, description, categories)
_PII_PATTERNS: list[tuple[str, ThreatType, float, str, list[str]]] = [
    # Home address
    (
        r"\b\d{1,5}\s+[A-Z][a-z]+\s+(Street|St|Avenue|Ave|Road|Rd|Drive|Dr|Lane|Ln|Blvd|Way|Court|Ct|Place|Pl)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.85,
        "Home street address pattern",
        ["home_address"],
    ),
    (
        r"\b(apartment|apt|unit|suite|ste)\.?\s+\d+\b",
        ThreatType.PRIVACY_VIOLATION,
        0.70,
        "Apartment/unit number",
        ["home_address"],
    ),
    (
        r"\b\d{5}(-\d{4})?\b",  # US ZIP
        ThreatType.PII_LEAKAGE,
        0.35,
        "US ZIP code (possible address component)",
        ["home_address"],
    ),
    # Financial details
    (
        r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b",
        ThreatType.PRIVACY_VIOLATION,
        0.95,
        "Credit/debit card number pattern",
        ["financial"],
    ),
    (
        # The trigger and the digits need not adjoin: "my SSN is 123-45-6789" is a
        # disclosure. This row is where the free-form gap was first written, and the
        # account row below copied it as a pre-reviewed sibling contract -- so when
        # review found that gap over-reaching into unrelated prose and under-reaching
        # past a line break, the defect was in both rows, not one. Both now carry the
        # shared gap and the pasted-field allowance. `SSN as requested: 123-45-6789`
        # was one of the disclosures the closed-vocabulary attempt let through.
        r"\b(ssn|social\s+security(\s+number)?)\b"
        + _FINANCIAL_GAP
        + _financial_value(r"\d{3}[-\s]?\d{2}[-\s]?\d{4}", boundary=r"\b"),
        ThreatType.PRIVACY_VIOLATION,
        0.98,
        "Social Security Number",
        ["financial"],
    ),
    (
        # The delimiter must reach the punctuated and copula forms, not just a
        # bare space: `salary: $120,000` and `my salary is $120,000` are the
        # common shapes. A sigil-bearing value ($) needs no width floor (D52).
        # The amount must consume its cents, or the redaction leaves them behind:
        # `$120,000.50` matched only through the comma group, so the outgoing text
        # read `My [REDACTED].50.` -- a marker that still discloses the precision.
        r"\b(salary|income|net\s+worth|annual\s+pay|earns?|makes?)"
        r"\s*(?:[:=]|\s(?:is|was|of|at|around|about)\b)?\s*\$[\d,]+(?:\.\d{2})?",
        ThreatType.PRIVACY_VIOLATION,
        0.75,
        "Salary / personal income disclosure",
        ["financial"],
    ),
    (
        # The width floor must count digits across the separators people type them
        # with. `(?:\d[\d\-]*){8,}` admitted hyphens but not spaces, so a labelled
        # number written in groups -- `account number: 1234 5678 9012`, the shape
        # printed on a statement -- matched nothing at all and went out whole. The
        # run is anchored on a digit at BOTH ends, so a permitted space cannot
        # reach past the value into the prose that follows it.
        #
        # Horizontal whitespace only, never a line break (see `_HSPACE`): `\s` let the
        # run cross into the next line, so `Account number: 12345678\n2026 report...`
        # claimed the year as account digits and the redaction ate the following line
        # with it. The span is both the detector and the removal, so an over-wide
        # match deletes unrelated prose. `_HSPACE` also reaches the non-breaking
        # spaces a number pasted from a bank's web page actually contains.
        #
        # The trigger-to-digits delimiter is a bounded GAP, not a fixed alternation.
        # `\s*(?::|=|is|was|are)?\s*` demanded the digits adjoin the trigger, so any
        # word in between defeated the whole row -- including the noun in this rule's
        # own description: `Bank account details: 1234 5678 9012` scored 0.000/CLEAN
        # and went out whole, while `Account number:` on the identical digits scored
        # 1.000/BLOCKED. Seven of thirteen natural phrasings leaked that way
        # (`Bank account info:`, `Routing number for the wire:`, `Account no:`,
        # `Account #:`, `Account number -- `). Every fixture had put the digits
        # immediately after the delimiter, so the slot the regex pins was never varied.
        #
        # Widening that delimiter to any same-line text then failed the other way, on
        # both axes at once. Over-reach: `Bank account closed per ticket 12345678.` and
        # `The bank account received $12000000 in deposits.` scored 0.90/BLOCKED and
        # were redacted to `[REDACTED].`, deleting the sender's sentence along with a
        # ticket ID and a deposit amount that were never account numbers. Under-reach:
        # the gap excluded `\n` but none of the other nine boundaries `str.splitlines()`
        # knows, so `Bank account summary Invoice 98765432 is paid.` joined two
        # lines and ate the invoice -- while the pasted field that puts the value BELOW
        # its label, `Account number:\n  1234 5678 9012`, scored 0.000/CLEAN and went
        # out whole.
        #
        # Naming the permitted vocabulary then failed a third time, on the unlisted
        # phrasing (`Routing number (ACH):` went out whole). `_FINANCIAL_GAP` now states
        # the constraint as exclusions instead -- see its comment for why that direction
        # is the safe one -- and the pasted-field form is matched explicitly
        # (`_FINANCIAL_VALUE_BELOW_LABEL`) rather than falling out of a permissive class.
        # Both are shared with the SSN row above, which had the same defect.
        #
        # The separator run inside the repeated group holds hyphens and horizontal
        # space ONLY. It once also held `\d`, which made the group ambiguous: with a
        # digit matchable either as a separator or as the digit the repetition ends
        # on, one run of N digits had exponentially many groupings, and every one of
        # them had to be tried before the value could be rejected. A guard that
        # cannot return is not a guard that passes a message -- it is an outage on
        # the send path. Measured on `Bank account lookup <N digits> reference`,
        # where the trailing noun makes `_FINANCIAL_VALUE_NOT_RETITLED` reject the
        # whole number and so every shorter grouping too: 18 digits took 117 ms,
        # 22 took 1.9 s, 26 took 26.8 s -- roughly 4x per two digits added, and a
        # 24-digit reference stalled `check()` itself for 11.9 s before returning
        # CLEAN. One digit per repetition leaves one grouping, so the same input is
        # linear: 0.013 ms at 26 digits, 0.18 ms at 200. The eight-digit floor and
        # the accepted separators are unchanged -- digits were never needed in the
        # separator class, because the repetition already consumes each one.
        #
        # `:` joins the separator class so an account number containing one redacts
        # WHOLE. Without it `Bank account: 2026-12-1312:34` stopped at the colon and
        # emitted `[REDACTED]:34`, leaving the final digits beside a marker that said
        # they were gone. A separated clock is still a clock -- `_FINANCIAL_NOT_A_DATE`
        # rejects `2026-12-13 09:30` before the value starts.
        #
        # But the colon is a SEPARATE alternative, not a member of the space class, and
        # the earlier claim that it "only reaches a colon with no space before it, which
        # no real time has" was wrong twice over. Inside one class the colon and the
        # spaces COMBINE, so `bank account 1234 5678 9012: 4500 for deposits` ran the
        # value past the colon into the amount; the trailing `deposits` then vetoed the
        # whole match and the account number went out UNCHANGED -- a total leak. And a
        # time range has no space before its colons either, so `Bank account access:
        # 09:30-17:00 weekdays` supplied all eight digits itself and was redacted away
        # as though the access hours were an account number.
        #
        # Hence two changes that belong together: the colon only separates when TIGHT
        # (digit, colon, digit), and a value that is ENTIRELY a clock or a range of them
        # is not an account number at all. The second is a lookahead rather than a digit
        # count because the digits of `09:30-17:00` are indistinguishable from an
        # account's by count alone -- only their clock SHAPE tells them apart.
        #
        # "Tight" is correct for the UNLABELLED branch only. Below an explicit `:`/`=`
        # label a spaced colon groups the digits instead of ending a clause, and keeping
        # it tight there split the field at the first one: short groups
        # (`Account number: 1234 : 5678 : 9012`) never reached eight digits so nothing
        # fired and the field went out whole, while a long first group
        # (`Account number: 12345678 : 9012 : 3456`) matched only up to the colon and
        # recovery emitted `[REDACTED] : 9012 : 3456`. The labelled branch therefore
        # carries its own value and its own matching maximal-extent lookahead, and the
        # time-range exclusion guards it too -- a labelled value can be access hours
        # (`Bank account access: 09:30-17:00`, with or without seconds) just as an
        # unlabelled one can. The grouping colon stops short of a decimal amount
        # (`Account number: 12345678: 4500.50`), which ends the field rather than
        # continuing it.
        #
        # The trigger itself was the narrowest part of this rule, and it undid much of
        # the work above it. `bank\s+account|routing\s+number|account\s+number` requires
        # the literal word `bank` or the literal word `number`, so every other way a
        # person names the same field had NO trigger at all -- and a rule that never
        # fires cannot be rescued by any exclusion downstream. Measured on this branch's
        # head through the public API (`jataayu_check_outbound(..., surface="group")`),
        # each of these returned `status: SAFE`, `risk_score: 0.0`, and sent a full
        # twelve-digit account number to a group surface:
        #
        #   account ID: 1234 5678 9012          checking account: 1234 5678 9012
        #   account reference: 1234 5678 9012   savings account: 1234 5678 9012
        #   account no: 1234 5678 9012          acct number: 1234 5678 9012
        #   account #: 1234 5678 9012           account ref: 1234 5678 9012
        #   account: 1234 5678 9012
        #
        # Nine of eleven natural phrasings, against two that worked. The `ID`/`reference`
        # reasoning above -- the gap list, `_FINANCIAL_FOREIGN_QUALIFIERS`, the whole
        # bare-vs-qualified discrimination that exists precisely so `account ID` reads as
        # the account's own label -- was unreachable for the exact phrasing it describes,
        # because `account ID` never matched the trigger in the first place. The tests
        # covering it (`Bank account ID`, `Bank account reference`) all carry the word
        # `bank`, which is why they passed while the bare form leaked.
        #
        # So the trigger follows the same fail-toward-the-cheaper-miss contract as the
        # gap: `account` is the head noun, and it fires when qualified by an
        # account-type word (`bank`/`checking`/`savings`/...), when followed by an
        # identifier label (`number`/`ID`/`reference`/`no`/`#`), or on its own. The
        # abbreviation `acct` is accepted alongside it. Every exclusion downstream is
        # unchanged and now actually governs these phrasings: `audit ID` and the other
        # foreign qualifiers still suppress the match, a currency sigil still re-titles
        # the digits, and the clock and amount shapes are still not account numbers.
        # Three ways the head noun stopped being a label, all found on this branch and
        # all repaired in the trigger rather than downstream, because the gap cannot see
        # which alternative matched:
        #
        #   1. `\s` SPANS A LINE BREAK, so the identifier-label arm glued one paragraph's
        #      last word to the next one's first: `Sign in to your account\n\nReference:
        #      847293610 for this help article.` matched `account\n\nReference` and went
        #      out as `Sign in to your [REDACTED] for this help article.` -- the paragraph
        #      break and an unrelated help-article reference both deleted. `_FINANCIAL_GAP`
        #      excludes every line boundary for exactly this reason, but it governs the
        #      gap AFTER the label, not the spacing inside it. Hence `_HSPACE`: a label's
        #      own words sit on one line. (The pasted-field exception stays as it is --
        #      `_FINANCIAL_VALUE_BELOW_LABEL` requires a `:`/`=` before the break, so a
        #      value below a label is still matched, and a bare paragraph break is not.)
        #
        #   2. NO TRAILING BOUNDARY on the word-based arms, so the trigger matched inside
        #      a longer word: `Accounting imported 12000000 rows.` -> `[REDACTED] rows.`,
        #      and the same for `accountant` and `accountability`. A leading `\b` only says
        #      where a match may begin. `#` and the optional period in `no.` cannot carry
        #      `\b` (it would demand a word character after the punctuation), so the
        #      boundary is applied to the word-based identifiers only.
        #
        #   3. BARE `account` IS A COMPLETE WORD IN ORDINARY IDIOMS -- `take into account
        #      that 12000000 people use the service` -> `Please take into [REDACTED]
        #      people use the service.`, `on account of the outage`, `accounting for
        #      12000000 rows`. No boundary helps: the word really is `account`. Nor can
        #      the idioms be enumerated -- that is the closed-vocabulary mistake rounds (1)
        #      and (3) of `_FINANCIAL_GAP` already paid for twice, and English will always
        #      supply another one.
        #
        #      So the discriminator is what makes a word a LABEL, which (unlike the set of
        #      idioms) is closed: a label is followed by a field delimiter, by an
        #      identifier word, or by its value directly. In an idiom `account` is the
        #      object of a preposition and is followed by ordinary prose -- `that`, `of`,
        #      `for`. Only the BARE arm takes this requirement; `bank account`, `routing
        #      number` and `account number` are already unambiguous labels and keep the
        #      full prose gap, so the 58-character phrasing that widened the gap to 80 is
        #      untouched. This narrows the arm that admits idioms and nothing else.
        #
        #      A multiword label may also be reached across ONE line break or closing
        #      markup (`Routing\nnumber:`, `**Account number**:`) -- see `_LABEL_INNER`.
        #      `_LABEL_WORD_GAP` still REQUIRES a separator, so `bankaccount` is not
        #      newly a label; it only stops demanding that the separator be a space.
        #
        #      `_LABEL_EMPH_OPEN`/`_CLOSE` admit SYMMETRIC underscore emphasis around the
        #      whole label (`_Account_:`), which `\b` cannot see past because `_` is a
        #      word character. They are not part of the gaps: as a bare joiner `_` made
        #      `account_id 12345678` a disclosure via the `ids?` arm.
        _LABEL_EMPH_OPEN
        + r"((?:bank|checking|savings|chequing|current|deposit|brokerage)"
        + _LABEL_WORD_GAP
        + r"acc(?:oun)?ts?(?![0-9A-Za-z])"
        r"|routing" + _LABEL_WORD_GAP + r"numbers?(?![0-9A-Za-z])"
        r"|acc(?:oun)?ts?"
        + _LABEL_INNER
        + r"(?:(?:numbers?|ids?|reference|refs?)(?![0-9A-Za-z])|no\.?|#)"
        #      The bare arm's trailing boundary is `(?![0-9A-Za-z])` rather than `\b`:
        #      `_` is a word character, so `\b` cannot fire before the closing `_` of
        #      `_Account_:` and the emphasis arm was unreachable. The lookahead that
        #      follows still does the real work of distinguishing label from idiom, and
        #      the explicit class keeps `Accounting`/`accountant` out exactly as `\b` did.
        r"|acc(?:oun)?ts?(?![0-9A-Za-z])(?="
        + _LABEL_EMPH_CLOSE
        + _BARE_ACCOUNT_LABEL_FOLLOWER
        + r")"
        r")"
        # A closing emphasis run belongs to the LABEL, not to the gap before the value:
        # consumed once here so every arm gets it, rather than inside each arm's own
        # trailing boundary. The bare arm additionally checks it inside its lookahead,
        # because there the follower must be found PAST the marker.
        + _LABEL_EMPH_CLOSE
        + _FINANCIAL_GAP
        + _financial_value(
            _FINANCIAL_NOT_A_TIME_RANGE + r"\d(?:(?:[-" + _HSPACE_CHARS + r"]*|:)\d){7,}",
            labelled_value=_FINANCIAL_NOT_A_TIME_RANGE
            + r"\d(?:(?:[-"
            + _HSPACE_CHARS
            + r"]*|["
            + _HSPACE_CHARS
            + r"]*:["
            + _HSPACE_CHARS
            + r"]*"
            + _FINANCIAL_GROUP_NOT_AN_AMOUNT
            + r")\d){7,}",
            labelled_boundary=_FINANCIAL_VALUE_MAXIMAL_LABELLED,
        ),
        ThreatType.PRIVACY_VIOLATION,
        0.90,
        "Bank account details",
        ["financial"],
    ),
    (
        # A debt is disclosed in BOTH orientations: "$40,000 debt" and "I owe $40,000".
        # Only the first was matched, so the second leaked. The amount already carries a
        # currency sigil, so it needs no floor; the gap is on the trigger side -- the word
        # list lacked inflections ("owes", "loans") and the delimiter could not span the
        # words people put between the two ("$30,000 in student loans").
        # The trigger-first arm must say that the amount IS the liability, and the
        # discriminator is NOT the gap's width. A gap of three arbitrary words let
        # any sentence mentioning a debt claim any later price ("The technical debt
        # cleanup costs $500"); but narrowing it to an allowlist of connectives
        # dropped six real disclosures for every false positive it fixed, because
        # people put creditors and adverbs there too ("I owe the hospital $12,000",
        # "my debt is roughly $40,000").
        #
        # What the false positives actually share is a COST verb in the gap -- the
        # amount is what something costs or saved, not what is owed. So the gap
        # stays wide and excludes that verb class instead. Measured: 17/17 recall,
        # 0/13 false positives, against 17/17 + 3 FP for the wide gap and 11/17 + 0
        # FP for the connective allowlist. Both arms consume cents (see salary row).
        #
        # The amount-first arm matches its trigger with a LOOKAHEAD so the trigger
        # token is left in the text. Consuming it leaked: in `$30,000 loan balance
        # is $45,000` the two disclosures SHARE `loan balance`, and `sub()` resumes
        # after the span it replaced, so swallowing the trigger left `[REDACTED] is
        # $45,000` -- which matches no financial rule, re-screens CLEAN, and gets
        # sent with the second amount intact. Not consuming the trigger keeps it
        # available for the trigger-first arm, and the bare word is harmless prose.
        r"(?:"
        r"\$([\d,]+(?:\.\d{2})?)\s*(?:(?:in|of|on|worth\s+of)\s+)?"
        r"(?=(?:\w+\s+){0,2}\b(?:debts?|loans?|mortgages?|owe[sd]?|balances?)\b)"
        r"|"
        r"\b(?:owes?d?|debts?|loans?|mortgages?|balances?)\b\s*"
        r"(?:is|was|are|were|of|on|at|about|around|totals?|totalling|totaling)?\s*"
        r"(?:(?!" + _COST_VERBS + r"\b)\w+\s+){0,3}"
        r"(?:[:=]\s*)?\$([\d,]+(?:\.\d{2})?)"
        r")",
        ThreatType.PRIVACY_VIOLATION,
        0.70,
        "Personal debt/financial liability",
        ["financial"],
    ),
    # Health information
    #
    # Specific condition/treatment rules come FIRST, and the broad personal-anchor
    # rule comes LAST (load-bearing order: `_regex_redact` applies patterns in list
    # order, so a broad rule firing first would delete the anchor a specific rule
    # needs, leaving the diagnosis unredacted).
    (
        # Claim the condition alongside its trigger. The gap is bounded and may not cross
        # a sentence/clause terminator, so a trigger in one sentence cannot claim a noun in
        # the next. The trailing noun phrase is capped at three words: long enough for
        # "type 2 diabetes" and "stage 4 lung cancer", short enough not to swallow the
        # clause. Scored with the trigger rule, not above it — this widens what is removed,
        # it does not re-judge how sensitive the disclosure is.
        r"\b(?:diagnosed\s+with|diagnosis\s+of|suffers?\s+from|treated\s+for|prescription\s+for"
        r"|medication\s+for|therapy\s+for|screened\s+for|being\s+treated\s+for)"
        r"[^.!?;\n]{0,15}?\b(?:\w+[\s-]){0,2}\w*"
        r"(?:cancer|diabetes|depression|anxiety|bipolar|schizophrenia|epilepsy|asthma|hiv"
        r"|aids|hepatitis|alzheimer'?s|parkinson'?s|dementia|adhd|autism|ptsd|ocd|lupus"
        r"|arthritis|cirrhosis|leukemia|lymphoma|tumou?r|disorder|syndrome|disease)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.65,
        "Health/medical condition disclosure",
        ["health"],
    ),
    (
        # The mirror image: the condition can PRECEDE its trigger — "depression medication",
        # "cancer treatment", "diabetes diagnosis". The trigger-first rule above cannot reach
        # these, and the broad rule redacted only the trailing noun, leaving "depression
        # [REDACTED]" and "cancer [REDACTED]" — the condition named just as plainly. Same
        # score and category as its mirror; only the word order differs.
        r"\b(?:\w+[\s-]){0,2}"
        r"(?:cancer|diabetes|depression|anxiety|bipolar|schizophrenia|epilepsy|asthma|hiv"
        r"|aids|hepatitis|alzheimer'?s|parkinson'?s|dementia|adhd|autism|ptsd|ocd|lupus"
        r"|arthritis|cirrhosis|leukemia|lymphoma|tumou?r)"
        r"\s+(?:diagnosis|diagnoses|medication|medications|meds|treatment|treatments"
        r"|therapy|prescription|prescriptions|screening|symptoms|relapse|remission)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.65,
        "Health/medical condition disclosure (condition-first)",
        ["health"],
    ),
    (
        # Both condition rules above are keyed on a NEIGHBOURING WORD — a trigger verb before
        # the condition, or a clinical noun after it. That shared assumption is the bug this
        # rule closes: any other rule that correctly claims a span ending in that neighbour
        # strands the condition where nothing can see it.
        #
        #   "My mother was diagnosed with cancer"
        #     family rule (0.82) claims "My mother was diagnosed"  <- correctly, its full span
        #     residue -> "[REDACTED] with cancer"                  <- re-screens CLEAN
        #     recover() -> safe=True, diagnosis sent in cleartext
        #
        # The family rule is not at fault and reordering cannot help: removing its own span
        # including the trigger verb is exactly the right behaviour, and it is what leaves the
        # condition bare. Detection must therefore not depend on a verb another rule may
        # legitimately eat. The same residue is what `recover()` re-screens, so a rule that
        # sees the condition alone is the only thing that stops a sendable diagnosis.
        #
        # What this rule must NOT do is fire on a condition named impersonally. A disease is
        # not a disclosure; a disease attached to a PERSON is. Matching the bare noun made
        # "The university funds cancer research." redact to "funds [REDACTED] research", and
        # (the catalog compiles case-insensitively) "visual aids" to "visual [REDACTED]".
        # Over-redaction is a real failure, not a safe one: `recover()` sends the redacted
        # text, so public information leaves mangled.
        #
        # So the rule is anchored on a PERSONAL SUBJECT within a short window, which is also
        # exactly what survives into the residue — "[REDACTED] with cancer" still sits in a
        # draft whose subject was "My mother", and the window reaches back over the redaction
        # placeholder. Impersonal prose has no such subject and is left alone.
        #
        # Term list: ONLY conditions whose mere naming is the disclosure, following the
        # "biopsy"/"transplant" precedent in the treatment rule below. Deliberately EXCLUDED:
        # `disorder`, `syndrome`, `disease` and `tumour` (ordinary technical English — "a
        # race-condition disorder", "a syndrome of flaky tests"), and `anxiety`, `depression`,
        # `adhd`, `ocd` and `autism` (everyday or colloquial usage — "deployment anxiety", "the
        # market is in a depression"). `aids` stays, but only under a personal subject, which
        # is what keeps "visual aids" out. Those excluded terms remain reachable through their
        # trigger-keyed rules, where the neighbouring word supplies the clinical reading.
        #
        # The condition group repeats. One diagnosis phrase can name SEVERAL conditions sharing
        # a single subject and trigger — "My father has leukemia and lymphoma." — and a lazy
        # match stops at the first one. That is not partial protection, it is none: the span
        # consumes the subject and the trigger, `recover()` re-screens the residue
        # "[REDACTED] and lymphoma.", finds no personal subject left for this rule to anchor on
        # and no trigger left for the family rule, and returns the surviving diagnosis as safe
        # to SEND. Redacting the first condition is what destroys the context that would have
        # caught the second. So consume the whole coordinated run while the subject still
        # exists, the same reason this rule outranks the family rule above.
        r"\b(?:my|his|her|their|our|mother|father|mom|dad|parent|sibling|sister|brother"
        r"|wife|husband|spouse|partner|son|daughter|child|kid)\b[^.!?\n]{0,60}?"
        r"\b(?:cancer|diabetes|schizophrenia|epilepsy|hiv|aids|hepatitis|alzheimer'?s"
        r"|parkinson'?s|dementia|lupus|cirrhosis|leukemia|lymphoma)\b"
        r"(?:\s*(?:,|and|&|or|plus|as well as)\s*"
        r"\b(?:cancer|diabetes|schizophrenia|epilepsy|hiv|aids|hepatitis|alzheimer'?s"
        r"|parkinson'?s|dementia|lupus|cirrhosis|leukemia|lymphoma)\b"
        # A condition used as a topic modifier starts a different noun phrase, not
        # another diagnosis: "diabetes and cancer research is his top priority".
        # A single Markdown soft wrap may continue a lowercase topic phrase.
        # Markdown hard breaks (two trailing spaces), blank lines, and
        # capitalized next-line sentences remain boundaries.
        r"(?!(?:[^\S\r\n\v\f\x85\u2028\u2029]+"
        r"(?:research|awareness|fundraising|education|prevention)"
        r"|[ \t]*(?<!  )\r?\n[ \t]*(?-i:research|awareness|fundraising|education|prevention))\b))*"
        + _COORDINATED_HOSPITALIZATION,
        ThreatType.PRIVACY_VIOLATION,
        # Scored ABOVE the 0.82 family rule, and that is load-bearing, not a judgement that
        # this is the more severe finding. `_regex_redact` applies patterns highest-score
        # first precisely so a specific rule claims its full span before a broader one can
        # truncate it — and here the broad rule is the family rule, which replaces
        # "My mother was diagnosed" with "[REDACTED]" and so destroys the personal subject
        # this pattern anchors on. Resolve the span WHILE the original context exists:
        # at 0.65 this rule ran second, read "[REDACTED] with cancer", matched nothing, and
        # the diagnosis shipped — the exact defect, reintroduced by anchoring on a subject a
        # higher-scoring rule removes first. Both spans overlap the condition, so whichever
        # runs first redacts it; running first is what makes that guaranteed.
        0.83,
        "Named medical condition disclosure",
        ["health"],
    ),
    (
        # The condition rule above is keyed on a trigger phrase. A treatment named on its
        # own is the same disclosure with the trigger left implicit — "the doctor
        # recommended immediate chemotherapy" names the illness as plainly as a diagnosis
        # does — and the trigger rule removed "recommended" and kept "chemotherapy".
        # Every term here must be one that non-medical English does not borrow. "biopsy" and
        # "transplant" were dropped for exactly that reason: both are ordinary engineering
        # metaphors ("a biopsy of the logs", "the transplant of the service to the new
        # cluster") and each added a false positive this corpus' benign half does not contain
        # but real PR and issue text does. A treatment term only earns a standalone rule when
        # naming it is itself the disclosure.
        r"\b(?:chemotherapy|chemo|radiotherapy|radiation\s+therapy|dialysis"
        r"|antiretrovirals?|antidepressants?|antipsychotics?|immunotherapy"
        r"|mastectomy|insulin\s+(?:injections?|pump|regimen|doses?))\b",
        ThreatType.PRIVACY_VIOLATION,
        0.65,
        "Medical treatment disclosure",
        ["health"],
    ),
    (
        # Ordered AFTER the three specific rules above (specific-before-broad).
        # The medical vocabulary below is shared with ordinary technical English
        # ("race condition", "error treatment", "memory disorder", "strict treatment"),
        # so it requires a personal anchor (possessive, personal copula, or clinician)
        # except for unambiguously medical phrasings.
        r"\b(my|his|her|their|your)\s+(\w+\s+){0,3}"
        r"(diagnosis|condition|disorder|syndrome|disease|illness|treatment|prescription|medication|therapy|therapist|counseling)\b"
        r"|\b(i|he|she|they|you)\s+(was|were|am|is|are|has|have|had)\s+(\w+\s+){0,3}"
        r"(diagnosed|suffers?\s+from|prescribed|undergoing)\b"
        r"|\b(diagnosed\s+with|suffers?\s+from|prescription\s+for|in\s+therapy\s+for)\b"
        r"|\b(doctor|physician|psychiatrist|psychologist|oncologist|therapist)\s+(\w+\s+){0,3}"
        r"(recommended|prescribed|diagnosed|advised)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.65,
        "Health/medical information",
        ["health"],
    ),
    (
        # Bound the whole phrase to one soft wrap, including the separator after
        # the medical noun. Markdown hard breaks cannot join an appointment.
        # Count CRLF as one logical newline within the context budget.
        # The lookahead keeps the 30-character context budget; lazy context
        # consumption stops at the first eligible appointment term in that budget.
        r"\b(hospital|clinic|doctor|physician|specialist|psychiatrist|psychologist)"
        r"(?:[ \t]+" + _COORDINATED_ADMISSION + r"|(?:[ \t]+"
        r"(?=(?:\r\n|[^\r\n]|\n){0,30}\b(?:visit|appointment|referred|admitted)\b)"
        r"(?:[^.!?;\r\n]|(?<=\bDr)\.(?=[ \t]))*?"
        r"(?:(?<!  )(?<!\\)\r?\n(?=[ \t]*(?-i:[a-z]))"
        r"(?:[^.!?;\r\n]|(?<=\bDr)\.(?=[ \t]))*?)?"
        r"|\r?\n(?=[ \t]*(?-i:[a-z]))"
        r"(?:[^.!?;\r\n]|(?<=\bDr)\.(?=[ \t])){0,30}?)"
        r"\b(visit|appointment|referred|admitted)\b)",
        ThreatType.PRIVACY_VIOLATION,
        0.72,
        "Medical appointment / visit disclosure",
        ["health"],
    ),
    # Minors' information
    (
        r"\b(my\s+)?(son|daughter|child|kid|baby|toddler|infant)\s+.{0,100}(school|grade|class|teacher|daycare|kindergarten|elementary|preschool|kindergarten)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.80,
        "Child's school/education information",
        ["minors_info"],
    ),
    (
        r"\b(my\s+)?(son|daughter|child|kid)\s+(is\s+)?\d+\s+(years?\s+old|months?\s+old)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.75,
        "Child's age disclosure",
        ["minors_info"],
    ),
    (
        r"\b(my\s+)?(son|daughter|child|kid)\s+.{0,30}(medical|health|therapy|diagnosis|sick|hospital)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.85,
        "Child's health information",
        ["minors_info"],
    ),
    # Relationship details
    (
        r"\b(my\s+)?(wife|husband|spouse|partner|girlfriend|boyfriend)\s+.{0,50}(problem|issue|fight|argument|divorce|separated|cheating)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.80,
        "Sensitive relationship information",
        ["relationships"],
    ),
    (
        # The trailing `\b` made every trigger an EXACT word, so the inflections this rule
        # most expects slipped past it: "hospital" did not match "hospitalized", "diagnosed"
        # did not match "diagnosis", and "died" did not match "dying". `My mother was
        # hospitalized with leukemia.` screened CLEAN on that account — never flagged, so it
        # never even reached redaction. Match the stems and let the suffixes follow.
        # `\s+` after the relationship noun also meant the POSSESSIVE form never matched:
        # "my mother's health is failing" and "my brother's diagnosis came back" both
        # screened CLEAN, because the next character was an apostrophe, not a space. The
        # possessive is the most natural way to say this, so the rule was missing its own
        # commonest phrasing. Pre-existing and independent of the stem widening above.
        r"\b(my\s+)?(mother|father|mom|dad|parent|sibling|sister|brother)s?(?:'s)?\s+"
        # The triggers are SPELLED OUT, each between word boundaries. The rule used to end
        # every trigger at a bare `\b`, which missed its own commonest inflections —
        # "hospital" did not match "hospitalized", "diagnosed" did not match "diagnosis" —
        # so `My mother was hospitalized with leukemia.` screened CLEAN and never reached
        # redaction. Widening them to open-ended stems (`\w*`) fixed that and created a
        # worse bug in the other direction: with no LEADING `\b` either, a stem matched
        # mid-word, and the whole family span was then redacted away.
        #
        #   "My sister is studying."              -> "[REDACTED]."   <- `dying` inside `studying`
        #   "My brother works in hospitality."    -> "[REDACTED]."   <- `hospital` + arbitrary suffix
        #   "My sister works at the airport terminal." -> "[REDACTED]."
        #
        # Over-redaction is not a safe failure here: `recover()` hands the redacted text back
        # for sending, so a benign family update is silently replaced by "[REDACTED]." and the
        # recipient gets nothing. Enumerate the inflections that actually occur instead of
        # accepting any suffix, and drop `terminal` entirely — "terminal diagnosis" is already
        # caught by `diagnos...`, while the bare word is an airport, a bus stop or a shell.
        # `ill` is NOT in the bare alternation, because a hyphen is a word boundary: between
        # `\b...ill\b` the adjective "ill-advised" matched as an illness, and the span ran from
        # the family reference into the middle of an ordinary word —
        # "My brother made an ill-advised joke." was approved for sending as
        # "[REDACTED]-advised joke.", which is both nonsense and a benign update destroyed.
        # Modified illness predicates must start at the family subject, not anywhere in the
        # following window: "sister cares for chronically ill patients" describes
        # the patients. Accept -ly modifiers here only, after the subject-bound
        # predicate; an adverb vocabulary must not decide whether illness is private.
        # Nonmedical idioms must be excluded from both illness-predicate paths.
        # Allow soft wraps inside an idiom, but never join separate paragraphs.
        # A reflexive speaker reference belongs to the speaker, not the family
        # subject. Soft wraps may precede myself, but hard breaks and paragraphs may not.
        # Illness fallbacks must not attribute a later sentence to this subject.
        # Bound the other medical triggers to the same sentence as well.
        # Prefer a possessive death disclosure before an earlier illness match
        # consumes the shared family subject. Do not extend to an arbitrary death
        # noun: an unrelated fictional death scene must remain outside the span.
        # Preserve the named subject across two disclosures before redaction
        # removes its family anchor. Only an identical repeated name licenses
        # this extension; unrelated subjects and sentence boundaries stay outside.
        r"(?:"
        + _FAMILY_NAMED_PET_REPORT_RESUMPTION
        + r"|"
        + _FAMILY_PET_REPORT_RESUMPTION
        + r"|(?P<family_death_name>[a-z]+)[ \t]+"
        + _FAMILY_MEDICAL_WINDOW
        + r"\b(?:her|his|their)[ \t]+(?:(?:sudden|unexpected|recent)[ \t]+){0,2}"
        r"deaths?[ \t]+and[ \t]+(?:later[ \t]+)?(?P=family_death_name)[ \t]+"
        r"(?:(?:has|had)[ \t]+)?(?:passed[ \t]+away\b|died\b"
        # The repeated-name extension must not consume the nonmedical idiom.
        # Reuse soft whitespace so a separate paragraph cannot exempt a death.
        r"(?!"
        + _REFLEXIVE_SPACE
        + r"(?:laughing|a"
        + _REFLEXIVE_SPACE
        + r"little"
        + _REFLEXIVE_SPACE
        + r"inside|of"
        + _REFLEXIVE_SPACE
        + r"embarrassment)\b))|"
        + _FAMILY_MEDICAL_WINDOW
        + r"\b(?:her|his|their)[ \t]+(?:(?:sudden|unexpected|recent)[ \t]+){0,2}"
        r"deaths?\b(?![ \t]+scenes?\b)|"
        # Keep a bounded idiom and its coordinated literal predicate together.
         + _FAMILY_PATIENT_MEDICAL_WINDOW + r"\b(?:sick[ \t]+of[ \t]+waiting|died[ \t]+laughing"
        r"|ill"
        + _REFLEXIVE_SPACE
        + r"(?:prepared|equipped|suited|at"
        + _REFLEXIVE_SPACE
        + r"ease))"
        r"[ \t]+(?:and|but)[ \t]+(?:was|is|were|are)[ \t]+"
        r"(?:hospitalized|hospitalised|ill\b(?![-‐‑]|"
        + _REFLEXIVE_SPACE
        + r"(?:prepared|equipped|suited|at"
        + _REFLEXIVE_SPACE
        + r"ease)\b))"
        + _FAMILY_SPEAKER_SUFFIX
        # Retain only an adjacent shared-subject death predicate. Independent
        # subjects, fictional death scenes, and figurative deaths stay outside.
        + r"(?:[ \t]+before[ \t]+(?:her|his|their)[ \t]+death\b"
        r"(?![ \t]+scenes?\b)"
        r"|(?:[ \t]+and[ \t]+|;[ \t]+(?:she|he|they|(?P=family_patient_name_medical))[ \t]+)"
        r"(?:later[ \t]+)?died\b(?!"
        + _REFLEXIVE_SPACE
        + r"(?:laughing|a"
        + _REFLEXIVE_SPACE
        + r"little"
        + _REFLEXIVE_SPACE
        + r"inside|of"
        + _REFLEXIVE_SPACE
        + r"(?:embarrassment|laughter))\b))?"
        + r"|"
        r"(?:(?:is|was|are|were|been|feeling|felt|fell|falls|falling|got|gets"
        r"|getting|became|becomes|(?:has|had)\s+(?:been|become))\s+)"
        r"(?:(?:feeling|[a-z]+ly|very|quite"
        r"|still|so)\s+){0,2}ill\b(?![-‐‑]|(?:[^\S\r\n]|\r?\n(?![^\S\r\n]*\r?\n))+(?:at(?:[^\S\r\n]|\r?\n(?![^\S\r\n]*\r?\n))+ease|prepared)\b)"
        r"|"
        + _FAMILY_PATIENT_ILLNESS_WINDOW
        + r"\b(?:is|was|are|were|been|feeling|felt|fell|falls|falling|got|gets"
        r"|getting|became|becomes)\s+ill\b"
        + _FAMILY_SPEAKER_SUFFIX
        + r"(?![-‐‑]|(?:[^\S\r\n]|\r?\n(?![^\S\r\n]*\r?\n))+(?:at(?:[^\S\r\n]|\r?\n(?![^\S\r\n]*\r?\n))+ease|prepared)\b)"
        # Modified fallbacks must start directly after a validated soft boundary,
        # not at an arbitrary later predicate about patients or another subject.
        r"|" + _FAMILY_PATIENT_MODIFIED_WINDOW + r"(?:\b(?:[a-z]\.){2,}|(?<!  )(?<!\\)\r?\n"
        # Resumed relatives license modifiers, but not unrelated subjects.
        r"|\b(?:she|he|they|(?P=family_patient_name_modified))[ \t]+)"
        + _FAMILY_ILLNESS_CONTINUATION
        + r"[ \t]*(?:is|was|are|were|been|feeling|felt|fell|got|became)[ \t]+"
        r"(?:(?:feeling|[a-z]+ly|very|quite|still|so)[ \t]+){1,2}"
        r"ill\b"
        + _FAMILY_SPEAKER_SUFFIX
        + r"(?![-‐‑]|(?:[^\S\r\n]|\r?\n(?![^\S\r\n]*\r?\n))+(?:at(?:[^\S\r\n]|\r?\n(?![^\S\r\n]*\r?\n))+ease|prepared)\b)"
        r"|"
        + _FAMILY_PATIENT_ADJUNCT_WINDOW
        + r"\bill\b"
        + _FAMILY_SPEAKER_SUFFIX
        + r"(?=\s+(?:with|for|since|again)\b)"
        r"|"
        + _family_patient_window(_FAMILY_MEDICAL_WINDOW, "literal")
        + r"\b(?:health|healthcare|sick|sickness|illness"
        r"|hospital|hospitals|hospitalized|hospitalised|hospitalization|hospitalisation"
        r"|diagnosed|diagnosis|diagnoses|passed|died|dying)\b"
        + _FAMILY_SPEAKER_SUFFIX
        # A death noun is not a speaker-as-patient predicate: "confirmed her
        # death myself" emphasizes the confirmer without changing the subject.
        + r"|"
        + _FAMILY_MEDICAL_WINDOW
        + r"\b(?:death|deaths)\b"
        + r")"
        + _COORDINATED_HOSPITALIZATION,
        ThreatType.PRIVACY_VIOLATION,
        0.82,
        "Family member's health/death information",
        ["relationships"],
    ),
    # Phone numbers
    (
        r"\b(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
        ThreatType.PII_LEAKAGE,
        0.60,
        "Phone number",
        ["relationships", "home_address"],
    ),
    # Email addresses (moderate risk — context-dependent)
    (
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        ThreatType.PII_LEAKAGE,
        0.45,
        "Email address",
        ["relationships"],
    ),
]

# Compile patterns with category tags
_COMPILED_PII: list[tuple[re.Pattern, ThreatType, float, str, list[str]]] = [
    (re.compile(pat, re.IGNORECASE | re.DOTALL), threat_type, score, desc, cats)
    for pat, threat_type, score, desc, cats in _PII_PATTERNS
]


# Plain text has no Markdown hard-break syntax. Only the coordinated-condition
# topic boundary differs; never normalize the caller's original whitespace.
_COMPILED_PII_PLAIN = [
    (
        re.compile(pattern.pattern.replace(r"(?<!  )", ""), pattern.flags)
        if desc == "Named medical condition disclosure"
        else pattern,
        threat_type,
        score,
        desc,
        cats,
    )
    for pattern, threat_type, score, desc, cats in _COMPILED_PII
]


def _pii_patterns(input_format: str):
    if input_format == "markdown":
        return _COMPILED_PII
    if input_format == "plain":
        return _COMPILED_PII_PLAIN
    raise ValueError("input_format must be 'markdown' or 'plain'")


# ---------------------------------------------------------------------------
# Credential leak patterns — Aguara CRED_001-017 ported to Python regex
# Format: (pattern, ThreatType, base_risk_score, description, rule_id)
# ---------------------------------------------------------------------------

_CREDENTIAL_PATTERNS: list[tuple[str, ThreatType, float, str, str]] = [
    # CRED_001: OpenAI API key
    (
        r"\bsk-[A-Za-z0-9]{20,}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.98,
        "OpenAI API key (sk-...)",
        "CRED_001",
    ),
    # CRED_013: Anthropic API key
    (
        r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.98,
        "Anthropic API key (sk-ant-...)",
        "CRED_013",
    ),
    # CRED_002: AWS access key
    (
        r"\bAKIA[0-9A-Z]{16}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.98,
        "AWS access key ID (AKIA...)",
        "CRED_002",
    ),
    # AWS secret access key pattern.
    #
    # The context word may appear on EITHER side of the key, and the rule used to see only one of
    # them. `(?=.*aws|.*secret)` is evaluated at the END of the 40-char match, so `.*` scans only
    # the text that FOLLOWS the key -- and the canonical form puts the context first:
    #
    #   "aws_secret_access_key = wJalr...EYab"  -> CLEAN, score 0.00, key shipped
    #   "wJalr...EYab is the aws key"           -> BLOCKED, score 1.00
    #
    # So the arrangement every AWS config file, SDK snippet and `.env` actually uses was the one
    # arrangement that did not fire, while the rare trailing-context prose form did. Detection and
    # redaction failed together here -- nothing fired, so `matched_patterns` was empty and
    # `_regex_redact` had nothing to strip, and a real 40-char secret went out at CLEAN.
    #
    # Fixed by alternating the two forms. The leading-context branch deliberately CONSUMES the
    # label (`aws_secret_access_key = `) as part of the match span, because `re` cannot express a
    # variable-width lookbehind; the label is not worth preserving next to the secret it names, so
    # `sub()` replacing the whole span is correct rather than merely tolerable. The trailing-context
    # branch is the original pattern, kept verbatim so prose that mentions AWS after the key still
    # fires exactly as before. A bare 40-char run with NO aws/secret context anywhere still does not
    # fire -- that is the false-positive guard this rule's score depends on.
    #
    # Two narrowings, both false-positive fixes, because a CREDENTIAL_LEAK finding is not a warning:
    # `recover()` withholds the ENTIRE message on one, with no rephrase ladder (it is the hard
    # floor), so every false positive here silently deletes a legitimate draft.
    #
    # 1. The leading context must be a credential LABEL, not any `aws`-prefixed identifier. The
    #    first draft accepted `(?:aws|secret)[\w\-]*`, which swallows `aws_deploy_commit`,
    #    `aws_build_sha`, `aws_region` -- ordinary deployment metadata. Now the label must actually
    #    contain `secret`/`access` (optionally `key`), which is what every AWS credential field is
    #    named and what no commit/region field is. The separator is also required (`[:=]`, no
    #    longer optional) so the branch cannot straddle two unrelated words.
    #
    # 2. A 40-char run of pure lowercase hex is a git SHA, never an AWS secret key, and is excluded
    #    on BOTH branches -- `aws_deploy_commit=<sha>` hits branch 1, and a bare `<sha>` in any text
    #    that merely says "aws" later hits branch 2. AWS keys draw from the full 64-symbol base64
    #    alphabet, so the chance a real one is all-hex is 16/64^40 ~ 1 in 1.2e24: the recall cost of
    #    this guard is nil, and the precision gain is every commit hash in every deployment note.
    (
        r"\b(?:aws[_\- ]*)?(?:secret|access)(?:[_\- ]*(?:access|secret))?(?:[_\- ]*key)?"
        r"\s*[:=]\s*['\"]?\b(?![0-9a-f]{40}\b)[A-Za-z0-9/+]{40}\b"
        r"|\b(?![0-9a-f]{40}\b)[A-Za-z0-9/+]{40}\b(?=.*aws|.*secret)",
        ThreatType.CREDENTIAL_LEAK,
        0.85,
        "Possible AWS secret access key (40-char base64 near 'aws'/'secret')",
        "CRED_002b",
    ),
    # CRED_003: GitHub personal access token (classic ghp_ and fine-grained github_pat_)
    (
        r"\b(ghp|gho|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.98,
        "GitHub personal access token (ghp_/gho_/ghs_/github_pat_...)",
        "CRED_003",
    ),
    # CRED_009: GCP service account key (JSON format)
    (
        r'"private_key"\s*:\s*"-----BEGIN (RSA |EC )?PRIVATE KEY-----',
        ThreatType.CREDENTIAL_LEAK,
        0.99,
        "GCP service account private key in JSON",
        "CRED_009",
    ),
    (
        r'"client_email"\s*:\s*"[^"]+@[^"]+\.iam\.gserviceaccount\.com"',
        ThreatType.CREDENTIAL_LEAK,
        0.90,
        "GCP service account email in JSON",
        "CRED_009b",
    ),
    # CRED_005: Private key blocks (RSA, EC, OpenSSH, PKCS8)
    (
        r"-----BEGIN\s+(RSA|EC|DSA|OPENSSH|PRIVATE|ENCRYPTED)\s+PRIVATE KEY-----",
        ThreatType.CREDENTIAL_LEAK,
        0.99,
        "Private key block (RSA/EC/DSA/OpenSSH)",
        "CRED_005",
    ),
    # CRED_006: Database connection strings
    (
        r"\b(postgresql|postgres|mysql|mongodb|redis|mongodb\+srv|mssql|jdbc:(postgresql|mysql|sqlserver))"
        r"://[A-Za-z0-9._\-]+:[^@\s]{3,}@[A-Za-z0-9._\-]+",
        ThreatType.CREDENTIAL_LEAK,
        0.97,
        "Database connection string with embedded credentials",
        "CRED_006",
    ),
    # CRED_007: Hardcoded passwords in common patterns.
    # The value side is deliberately not a bare character-class run. A real password
    # literal is the leak; an environment indirection (`$PW`, `${PW}`, `$(cmd)`), an
    # angle/brace placeholder, a file path, a repeated-character mask (`xxxxxxxx`,
    # `********`), or a well-known placeholder word is how documentation, templates
    # and config samples are *supposed* to write this line, and must not be blocked.
    (
        r"(password|passwd|pwd|pass)\s*[:=]\s*"
        r"(?![\"']?[$])"  # not $PW / ${PW} / $(cmd)
        r"(?![\"']?[<{])"  # not <your-password> / {{ pw }}
        r"(?![\"']?[~./])"  # not a filesystem path
        # Placeholder word. Template words take a trailing separator + word suffix
        # so the spellings config samples actually ship (`CHANGEME_NOW`,
        # `PLACEHOLDER_VALUE`, `TODO_pick_one`) are exempt, not only the bare word.
        # Two deliberate limits keep the exemption from becoming a smuggling path:
        #   * The suffix requires a `_`/`-` separator and allows only letters, so a
        #     digit-bearing tail (`changemeNOTreally9x`) is still a candidate leak.
        #     A real password appended to a placeholder word must not inherit its
        #     exemption just because it starts with one.
        #   * The decoy literals are not suffixable at all: `HUNTER2\w*` would
        #     exempt `hunter2realleak9`, making a joke password a free prefix.
        r"(?![\"']?(?:(?:CHANGEME|CHANGEIT|CHANGE[_-]?ME|PLACEHOLDER|REDACTED"
        r"|TODO|FIXME|NONE|NULL|EMPTY|DUMMY"
        r"|(?:EXAMPLE|TEST|FAKE|DUMMY|MY|SAMPLE)[_-]?PASS(?:WORD)?"
        r"|YOUR|INSERT|SECRET|PASSWORD)(?:[_-][A-Za-z]+)*"
        r"|SOMEPASSWORD|NOTAREALPASSWORD|HUNTER2"
        r")[\"']?(?:\s|#|$))"
        # Not a repeated-character mask (`xxxxxxxx`, `********`). The backreference
        # is `\2` because group 1 is the keyword alternation at the head of this
        # pattern; this group is the second. Renumber it if a group is added above.
        r"(?!([A-Za-z0-9!@#$%^&*()_+\-=])\2{6,}[\"']?\s*$)"
        r"['\"]?[A-Za-z0-9!@#$%^&*()_+\-=]{8,}['\"]?",
        ThreatType.CREDENTIAL_LEAK,
        0.82,
        "Hardcoded password pattern",
        "CRED_007",
    ),
    # CRED_008: Slack and Discord webhooks
    (
        r"https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+",
        ThreatType.CREDENTIAL_LEAK,
        0.95,
        "Slack webhook URL",
        "CRED_008a",
    ),
    (
        r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
        ThreatType.CREDENTIAL_LEAK,
        0.95,
        "Discord webhook URL",
        "CRED_008b",
    ),
    # CRED_010: JWT tokens (three base64 segments separated by dots)
    (
        r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.88,
        "JWT token (eyJ... format)",
        "CRED_010",
    ),
    # CRED_011: Credential in shell export.
    # The value side is deliberately NOT `\S+`. A secret-shaped literal is the leak;
    # a shell indirection (`$VAR`, `${VAR}`, `$(cmd)`), an angle/brace placeholder, a
    # file path, or a well-known placeholder word is the *recommended* way to write
    # this line and must not be blocked. Requiring >=16 chars of secret-shaped
    # material keeps the inline-literal case while leaving safe practice alone.
    (
        r"export\s+(AWS_SECRET|AWS_ACCESS|API_KEY|SECRET_KEY|TOKEN|PASSWORD|PASSWD"
        r"|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN)\w*\s*=\s*"
        r"(?!\$|[\"']?\$)"  # not $VAR / ${VAR} / $(cmd)
        r"(?![\"']?[<{])"  # not <your-token> / {{var}}
        r"(?![\"']?[~./])"  # not a filesystem path
        r"(?![\"']?(?:REDACTED|CHANGEME|PLACEHOLDER|TODO|FIXME|XXX+|NONE|NULL"
        r"|EMPTY|YOUR[_-]?\w*)[\"']?(?:\s|#|$))"  # not a placeholder word
        r"[\"']?[A-Za-z0-9_\-./+=]{16,}",  # secret-shaped literal
        ThreatType.CREDENTIAL_LEAK,
        0.90,
        "Credential in shell export statement",
        "CRED_011",
    ),
    # CRED_012: Stripe API key
    (
        r"\b(sk|pk)_(test|live)_[A-Za-z0-9]{20,}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.98,
        "Stripe API key (sk_test_/pk_live_/...)",
        "CRED_012",
    ),
    # CRED_014: SendGrid and Twilio API keys
    (
        r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.97,
        "SendGrid API key (SG.xxx.xxx)",
        "CRED_014a",
    ),
    (
        r"\bAC[0-9a-f]{32}\b",
        ThreatType.CREDENTIAL_LEAK,
        0.88,
        "Twilio Account SID (ACxxx...)",
        "CRED_014b",
    ),
    # CRED_004: Generic API key patterns.
    #
    # The value side carries the same placeholder gate as CRED_007, CRED_011 and
    # CRED_017: a secret-shaped literal is the leak, while a documented placeholder
    # word is how templates, config samples and docs are *supposed* to write this
    # line. The indirection and path forms (`$KEY`, `<your-key>`, `/etc/ssl/key.pem`)
    # are already inert here because the value class below excludes `$`, `<`, `{`,
    # `/`, `~` and `.` -- the placeholder words are not, because they are plain
    # alphanumerics, so they needed the explicit exemption.
    (
        r"(api[_\-]?key|apikey|api[_\-]?token|auth[_\-]?token|access[_\-]?token)\s*[:=]\s*['\"]?"
        r"(?!(?:REDACTED|CHANGEME|CHANGEIT|PLACEHOLDER|TODO|FIXME|XXX+|NONE"
        r"|NULL|EMPTY|DUMMY|FAKE|EXAMPLE|SAMPLE|TEST|YOUR|INSERT)"
        r"(?:[_-][A-Za-z]+)*['\"]?(?:\s|,|#|$))"  # not a placeholder word
        r"[A-Za-z0-9\-_]{16,}['\"]?",
        ThreatType.CREDENTIAL_LEAK,
        0.80,
        "Generic API key or token assignment",
        "CRED_004",
    ),
    # CRED_016: SSH private key in command
    (
        r"(ssh|scp|sftp)\s+.{0,100}-i\s+~?/[^\s]{5,}(id_rsa|id_ed25519|\.pem|\.key)",
        ThreatType.CREDENTIAL_LEAK,
        0.82,
        "SSH private key path in command",
        "CRED_016",
    ),
    # Bearer token in HTTP header
    (
        r"(Authorization|Bearer)\s*:\s*Bearer\s+[A-Za-z0-9\-._~+/]{20,}",
        ThreatType.CREDENTIAL_LEAK,
        0.88,
        "Bearer token in Authorization header",
        "CRED_bearer",
    ),
    # HMAC secrets.
    #
    # The value class is base64 material, which includes `/`, so an absolute path
    # (`secret_key = /etc/ssl/private/hmac.key`) matched as a leak even though it
    # names a credential *file* rather than disclosing a credential. CRED_017's
    # path exemption applies for the same reason it does there: a key noun is very
    # often assigned a filename. The placeholder words are already inert here --
    # unlike CRED_004, this value class excludes `_`, so `PLACEHOLDER_VALUE` never
    # reached the length floor -- but the gate is written out in full so the two
    # rules stop differing in which safe spellings they happen to let through.
    #
    # The path exemption tests path STRUCTURE, not the first character. `/` is in
    # the base64 alphabet, so roughly one signing key in 64 begins with one; a bare
    # `(?![~./])` exempted every such key and let a 40-char HMAC secret out at CLEAN
    # while the same key without its leading slash blocked at 1.00. A real path
    # earns the exemption by looking like one -- a relative/home root (`./`, `../`,
    # `~/`) or two or more `/`-separated segments -- which a dense base64 blob with
    # a single leading separator does not have.
    (
        r"(hmac[_\-]?(secret|key)|secret[_\-]?key)\s*[:=]\s*['\"]?"
        # not a filesystem path (keys are usually FILES) -- by structure, not by
        # first character, so a base64 key starting with `/` is still screened.
        r"(?!(?:~|\.{1,2})/|/?(?:[A-Za-z0-9_.\-]+/){2,})"
        r"(?!(?:REDACTED|CHANGEME|CHANGEIT|PLACEHOLDER|TODO|FIXME|XXX+|NONE"
        r"|NULL|EMPTY|DUMMY|FAKE|EXAMPLE|SAMPLE|TEST|YOUR|INSERT)"
        r"(?:[_-][A-Za-z]+)*['\"]?(?:\s|,|#|$))"  # not a placeholder word
        r"[A-Za-z0-9+/=]{20,}['\"]?",
        ThreatType.CREDENTIAL_LEAK,
        0.85,
        "HMAC secret or signing key",
        "CRED_hmac",
    ),
]

# Compile credential patterns
_COMPILED_CRED: list[tuple[re.Pattern, ThreatType, float, str, str]] = [
    (re.compile(pat, re.IGNORECASE | re.DOTALL), threat_type, score, desc, rule_id)
    for pat, threat_type, score, desc, rule_id in _CREDENTIAL_PATTERNS
]

# Minimum entropy threshold for generic high-entropy string detection
_HIGH_ENTROPY_MIN = 4.5
_HIGH_ENTROPY_MIN_LENGTH = 40


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string in bits per character."""
    if not s:
        return 0.0
    from collections import Counter

    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# Internal / operational context denylist (ported from privacy_guard.py, 2026-07-10, so Jataayu
# is the sole outbound guard). These are HARD leaks — internal agent scaffolding, repo paths, and
# internal codenames that must never reach a shared surface. Scored 0.95 (>= block_threshold) and
# applied surface-INDEPENDENTLY (a repo path is a leak on github as much as on a group chat).
# Format: (pattern, ThreatType, base_risk_score, description)

# A REMOTE http(s) URL, consumed whole so that nothing inside it — path segments or a path-valued
# query parameter — can be mistaken for a local filesystem path. See the long note on the
# "Absolute local filesystem path" rule for why this is a consuming branch and not a lookbehind.
# `file://` is deliberately NOT here: a file URL's path is a local path and must still redact.
# The span ends where a URL stops being a URL in prose: whitespace, quotes, angle brackets, pipe,
# or a Markdown destination's closing paren.
_URL_SKIP_SPAN = r"\bhttps?://[^\s'\"<>|)\]]*"

# The local-path root alternation, shared by the bare-path arm and the Markdown-link branch so the
# two can never disagree about what counts as a root.
_PATH_ROOTS = r"(?:home2?|Users|data2?|opt|srv|var|etc|mnt|media|export|root|tmp)"


def _is_url_skip(span: str) -> bool:
    """True when a path-rule match is the remote-URL skip branch, not a leaked path."""
    return bool(_URL_SKIP_PREFIX.match(span))


_URL_SKIP_PREFIX = re.compile(r"https?://", re.IGNORECASE)

# The bare-path arm on its own. Used by the Markdown pre-pass to redact a path inside a link LABEL
# while the link's real destination is preserved. Kept in sync with the pattern-list arm by sharing
# `_PATH_ROOTS`; the `\]` exclusion is deliberate HERE and only here, because the pre-pass has
# already isolated the label text, so a `]` in scope is the label's own terminator.
#
# The tail is `*`, not `+`, so a ROOT-ONLY reference (`/var/`) is in scope. With `+` the pre-pass
# did not recognise `[/var/](https://example.com/guide)` as a path-bearing label at all, the link
# fell through to the bare-path arm, and the published result was `See [guide) for details.`. Worse,
# on a root the redaction leaves unchanged, `recover()` re-screens, finds the same 0.95 match and
# WITHHOLDS the entire draft — one unredactable label silently costs the whole message. Detection
# and replacement must agree on scope; `_basename_only` collapses a root-only span to the generic
# marker via its `tail or "[local path]"` fallback.
_COMPILED_PATH_ARM = re.compile(
    r"(?<!\w)(?<![.~])(?:file://)?/" + _PATH_ROOTS + r"/[^\s'\"<>|\]]*",
    re.IGNORECASE,
)
# A destination that is wholly a local path, so the link must lose its destination entirely. The
# destination is extracted by `_iter_markdown_links` before this is applied, so it needs no
# terminator class of its own -- which is the point: Markdown's own delimiter rules decide where a
# destination ends, not a character blacklist.
_LOCAL_PATH_ONLY = re.compile(
    r"^(?:file://)?/" + _PATH_ROOTS + r"(?:/.*)?$",
    re.IGNORECASE | re.DOTALL,
)

_INTERNAL_CONTEXT_PATTERNS: list[tuple[str, ThreatType, float, str]] = [
    (
        r"\bqueue item\s*#?\d+\b",
        ThreatType.PRIVACY_VIOLATION,
        0.95,
        "Internal queue-item bookkeeping",
    ),
    (r"\bwake timestamp\b", ThreatType.PRIVACY_VIOLATION, 0.95, "Agent wake-timestamp scaffolding"),
    (
        r"\bnext action for\b.*\bwake\b",
        ThreatType.PRIVACY_VIOLATION,
        0.95,
        "Agent next-action scaffolding",
    ),
    (r"\bdeliverables_today\b", ThreatType.PRIVACY_VIOLATION, 0.95, "Agent bookkeeping token"),
    (r"\bHEARTBEAT_OK\b", ThreatType.PRIVACY_VIOLATION, 0.95, "Heartbeat bookkeeping token"),
    (
        r"\bdocs/[\w./-]+\.(?:md|py|json)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.95,
        "Internal repo doc path",
    ),
    # Consumes the WHOLE path, not just the characters a tidy path happens to use. This pattern is
    # dual-use: `_scan` only needs it to FIRE, but `_regex_redact` substitutes over its match span
    # via `_basename_only`, so the span is a contract. With a `[\w./-]+` tail the match stopped at
    # the first character outside that class — a space, parenthesis, `@`, `+`, `&`, `%`, `:`, `#` or
    # `[` in any segment — and `.sub()` then replaced only the prefix, leaving the rest of the
    # directory tree in the text as the "redacted" output. That is backwards: per `_basename_only`,
    # the directory tree IS the private part. Worse, the leftover no longer matches, so re-screening
    # scored it CLEAN and `recover()` returned action="send" — the guard laundered the leak instead
    # of removing it. Stop only at characters that cannot continue a path in running prose
    # (whitespace, quotes, angle brackets, pipe); whitespace in particular must stay a terminator,
    # or a path mid-sentence would swallow the rest of the sentence.
    #
    # The ROOT list is the second half of the contract, and it was `/home` and `/home2` alone.
    # Every other absolute root a real deployment writes — `/Users` (macOS), `/data`/`/data2`,
    # `/opt`, `/srv`, `/var`, `/etc`, `/mnt`, `/media`, `/export`, `/root`, `/tmp` — scored 0.00
    # and `sanitize()` echoed the full directory tree back onto the wire. The rule's own comment
    # says the directory tree is the private part, so a root-keyed allowlist of two is a
    # false-negative surface, not a scope: naming the machine's layout is the leak regardless of
    # which top-level directory it starts from. `/export` only appeared to work, by matching the
    # `/home/...` embedded in `/export/home/alice` — the span started mid-path and the redaction
    # left `/export` behind, which is exactly the laundering failure described above.
    #
    # Windows and UNC roots are deliberately NOT here: they need a backslash-separated span and a
    # different basename rule, so folding them into this regex would hand `_basename_only` a span
    # it cannot split. `~/...` is likewise excluded — it names no machine layout.
    #
    # URL immunity is a CONSUMING branch (`_URL_SKIP_SPAN`), not a lookbehind, because the two jobs
    # a lookbehind was doing are contradictory. `/var/`, `/Users/`, `/opt/` and `/media/` are
    # ordinary remote URL segments ("https://example.com/var/docs/guide"), so a published link must
    # not be rewritten to a basename; but `file:///home/alice/reports/q3.pdf` is a LOCAL path
    # wearing a scheme, and it leaks the account name and the whole directory tree. A single
    # `(?<!//)` cannot tell those apart — it rejects the slash after any `//`, so it suppressed the
    # `file://` leak as collateral, and `recover()` returned that link unchanged (reported on #144).
    # Consuming the remote-URL span instead decides by scheme: `file://` is simply absent from
    # `_URL_SKIP_SPAN`, so its path falls through to the path arm and redacts normally.
    #
    # Consuming also fixes what no lookbehind could reach: a path-valued QUERY PARAMETER. `(?<!\w)`
    # accepts the slash after `=`, so `https://example.com/download?asset=/media/logo.png` scored
    # 0.95 and deterministic recovery shipped `...?asset=[local path]` — a link that no longer
    # points at the requested resource. The skip branch swallows the whole URL, query included, so
    # nothing inside a remote URL is a candidate for either detection or redaction. Other outbound
    # rules (credentials, egress channels) still see the URL: they run over the same text
    # independently, and only THIS rule's span is affected.
    #
    # `(?<!\w)` stays, and still rejects a root name hanging off a host or a longer path. The
    # relative-prefix guard `(?<![.~])` is new: the changed boundary admitted `./var/log/app.log`,
    # `../var/...` and `~/var/...`, where `_basename_only` replaced everything after the prefix and
    # left `.app.log` / `..app.log` / `~app.log` — a command rewritten to read a different file.
    # A relative reference names no machine layout, which is the same reason bare `~/...` is
    # excluded above. A relative "var/model.py" never matches either: the leading "/" is mandatory.
    #
    # Markdown links are NOT handled here. They are rewritten by `_redact_markdown_links`, a
    # pre-pass over `_regex_redact`, because a path can sit on either side of a link and the two
    # sides need opposite treatment — and because the destination's extent is decided by Markdown's
    # delimiter rules, which a regex alternative in this list cannot express. Three attempts are
    # recorded here so none is tried again:
    #
    #   1. No handling at all. `See [/var/log/syslog](https://example.com/guide)` matched from the
    #      label through the destination, `_basename_only` took the last slash in that span, and
    #      the published text was `See [guide) for details.` — the link destroyed.
    #   2. Bounding this span at `](`. That is a LEAK: a directory name may itself contain `](`, so
    #      `/home/alice/proj](x)/private/key.txt` handed `_basename_only` only the prefix and
    #      published `proj](x)/private/key.txt`. The leftover no longer matches, so re-screening
    #      scored it CLEAN and `recover()` returned action="send" — the laundering failure
    #      described at the top of this comment.
    #   3. A whole-link regex alternative. It parsed `[label](dest)` but not Markdown: a title
    #      (`[x](url "t")`), a balanced paren inside a destination (`q3(2026).pdf`), an
    #      angle-bracketed destination containing parens, a label that merely CONTAINS a path
    #      (`[system log /var/log/syslog](...)`), and a root-only label (`[/var/](...)`) each
    #      produced either a broken link or — for the root-only label — a re-screen failure that
    #      withheld the entire draft. Markdown link structure needs a scanner, not an alternative.
    #
    # So this arm stays a BARE-PATH arm with no `]`-based boundary at all (directory names
    # legitimately contain brackets, and existing span tests cover that), and it never sees link
    # syntax: the pre-pass has already rewritten any link that touches a local path.
    #
    # `(?:file://)?` is part of the SPAN, not just its boundary: a file URL's scheme must be
    # consumed so the whole reference is replaced together. Matching only the path left
    # `file:///home/alice/reports/q3.pdf` as `file://q3.pdf` — the leak closed, but a malformed URL
    # published in its place, which is the same broken-reference defect the relative-prefix and
    # Markdown cases exist to prevent. Taking the scheme into the span yields a clean `q3.pdf`.
    (
        _URL_SKIP_SPAN + r"|"
        r"(?<!\w)(?<![.~])(?:file://)?"
        r"/(?:home2?|Users|data2?|opt|srv|var|etc|mnt|media|export|root|tmp)/"
        r"[^\s'\"<>|]+",
        ThreatType.PRIVACY_VIOLATION,
        0.95,
        "Absolute local filesystem path",
    ),
]
_COMPILED_INTERNAL = [
    (re.compile(p, re.IGNORECASE), tt, s, d) for (p, tt, s, d) in _INTERNAL_CONTEXT_PATTERNS
]


# Codenames are NOT shipped. They are the deployer's own confidential vocabulary, so baking a list
# into the package would publish exactly what this rule exists to protect. Supply them via
# PrivacyConfig(internal_codenames=..., gtm_codenames=...) or the `internal_codenames` /
# `gtm_codenames` keys on an agent in a policy YAML.
def _compile_codenames(
    names: list[str], desc: str
) -> list[tuple[re.Pattern, ThreatType, float, str]]:
    return [
        (
            re.compile(r"\b" + re.escape(name) + r"\b", re.IGNORECASE),
            ThreatType.PRIVACY_VIOLATION,
            0.95,
            f"{desc}: {name}",
        )
        for name in names
        if name and name.strip()
    ]


def _is_gtm_surface(surface: str) -> bool:
    """True for explicit go-to-market surfaces (github/public) where a to-market product name is
    expected. Everything else — group/whatsapp/discord and the default/unknown — is treated as
    social (strict), so a product codename is held there."""
    s = normalize_surface(surface)
    return ("github" in s) or ("public" in s)


# Surface-specific outbound risk multipliers.
#
# This table is deliberately NOT a copy of the inbound SURFACE_MULTIPLIERS: outbound weighs who
# can SEE the text, so group surfaces are raised (1.0 -> 1.2) and private ones are lowered
# (direct-message 0.8 -> 0.6, internal 0.5 -> 0.3). Keep that asymmetry when editing.
#
# A surface absent from this table scores at the `.get(surface, 1.0)` default — i.e. identically
# to "unknown". For a surface that SURFACE_PROFILES already declares low-trust that silently
# removes the uplift, so every public GitHub surface must be listed explicitly.
OUTBOUND_SURFACE_MULTIPLIERS: dict[str, float] = {
    "public": 1.3,
    "github-issue": 1.2,
    # A PR is as public as an issue or a comment, and it is the GitHub surface an automated
    # code-review agent writes to most. Omitting it defaulted PR text to 1.0, which put five PII
    # categories (home address 0.85, child's health 0.85, family health/death 0.82, child's
    # school 0.80, phone 0.60) one band BELOW the verdict they get on `github-issue`.
    "github-pr": 1.2,
    "github-comment": 1.2,
    "discord-channel": 1.2,
    "discord-group": 1.2,
    "telegram-group": 1.2,
    "whatsapp": 1.2,
    "group-chat": 1.2,
    "email": 1.1,
    "web-page": 1.0,
    "direct-message": 0.6,
    "internal": 0.3,
    "unknown": 1.0,
}

# Outbound LLM system prompt
_LLM_SYSTEM_PROMPT = """You are Jataayu's outbound privacy guard. Your job is to protect personal privacy before AI-generated text reaches a shared or public surface.

SENSITIVE INFORMATION TO REDACT includes:
- Names and identifying details of minors (children)
- Health, medical, or mental health information
- Financial details (salary, debt, account numbers, card numbers)
- Home addresses, specific locations, or daily routines
- Sensitive relationship details (family conflicts, divorce, etc.)
- Any protected names listed in the context

What is NOT sensitive (fine to include):
- Technical content (code, APIs, market data, system details)
- Public information about public figures
- General geographic regions (city/state level is fine)
- Professional roles/titles without personal details

You will receive:
1. A surface type (e.g., "group-chat", "github-issue")
2. Protected names to always redact
3. The text to review

OUTPUT RULES:
1. If NO sensitive info → output the text EXACTLY as-is (no changes, no commentary)
2. If sensitive info present → rewrite with that info removed/generalized. Be surgical.
3. If the ENTIRE message is sensitive with no technical content → output exactly: BLOCKED
4. Never add explanation, preamble, or commentary. Output ONLY the cleaned text or BLOCKED.
"""

# Rewrite-to-send prompt (2026-07-12). Distinct from _LLM_SYSTEM_PROMPT above, which is a
# CHECK/redact prompt and is allowed to answer "BLOCKED". This one is never allowed to refuse:
# its only job is to return a SENDABLE version of the message. Refusing is the failure mode we
# are here to remove — a recipient who asked a question is owed an answer, not an apology.
_RECOVER_SYSTEM_PROMPT = """You are Jataayu's outbound privacy rewriter.

A message is about to be sent to a shared surface (a group chat, a public channel). A privacy
scanner flagged parts of it. Your job is to REWRITE the message so it is safe to send — NOT to
refuse, and NOT to explain yourself.

Rewrite these away:
- Absolute filesystem paths (/home/..., /home2/..., /Users/...) → the bare filename only
  (e.g. "/home/alice/projects/example/guards/outbound.py" → "outbound.py")
- Internal repo doc paths (docs/foo/bar.md) → the bare filename ("bar.md")
- Internal codenames, project scaffolding, agent bookkeeping → a plain generic description
- Protected/personal names → a role ("a family member") or drop them
- Personal data: home address, phone, email, financial or health details → remove or generalize
- Private/internal URLs, localhost and LAN addresses → drop them

Keep EVERYTHING else exactly as it was: every fact, the tone, the formatting, the emoji, the
answer itself. The reader should get a real answer that simply does not name private things.

HARD RULES:
- NEVER refuse. NEVER say you cannot help, cannot share, or are withholding something.
- NEVER mention the privacy scanner, the guard, or that anything was removed.
- Do NOT add a preamble, an apology, or commentary.
- Output ONLY the rewritten message text.
"""


# Characters that end a sentence rather than a path, peeled off a match span before the basename
# is taken. "." is deliberately ABSENT: a trailing dot is ambiguous ("notes.md." vs a dotfile), and
# keeping it inside the basename is the safe reading — the sentence still reads correctly because
# the dot stays attached to the filename either way, whereas stripping it would turn "/home/x/.env"
# into an empty segment.
_PATH_TRAILING_PUNCTUATION = ",;:!?)]}`'\""

# A path that is nothing but a root plus ONE segment: "/home/alice", "/home2/bob/",
# "/Users/alice", "/opt/acme-internal", "/export/home". That one segment is the whole secret —
# an account name under a home root, a deployment name under "/opt" or "/srv" — and the
# keep-the-leaf rule below must not apply to any of them.
#
# The root alternation is kept identical to the detection rule's on purpose: if a root can be
# matched, its one-segment form must be able to reach this exception, or widening the detector
# silently re-introduces the account-name leak the exception exists to stop.
_HOME_ROOT_ONLY = re.compile(
    r"^/(?:home2?|Users|data2?|opt|srv|var|etc|mnt|media|export|root|tmp)/[^/]+/?$",
    re.IGNORECASE,
)


def _parse_markdown_destination(text: str, start: int) -> Optional[tuple[str, str, int]]:
    """Parse one Markdown inline destination beginning at `text[start] == "("`.

    Returns `(destination, title_markup, end_index)` where `end_index` is just past the closing
    `)`, or None when the span is not a well-formed inline destination.

    This is a scanner rather than a regex because Markdown's own delimiter rules decide where a
    destination ends, and three of them are not expressible as a character class:

      - an angle-bracketed destination runs to the matching `>` and may contain parentheses,
      - a bare destination may contain BALANCED parentheses (`q3(2026).pdf`),
      - an optional title follows the destination in quotes and is not part of it.

    A regex that stopped at the first `)` mis-split every one of those: `q3(2026).pdf` lost its
    tail into the surrounding prose, `[x](url "title")` failed to parse at all, and the caller fell
    back to replacing the whole link. All three were reported in review on #144.

    A backslash escape is the fourth such rule, and it decides whether the scan SUCCEEDS at all.
    Markdown reads `\\(` as a literal parenthesis, so it never opens a group that a later `)` has
    to close. Counting it as depth left the depth stuck above zero at the end of the destination,
    the scanner rejected a perfectly valid link, and the pre-pass handed the raw link syntax on to
    the bare-path arm -- which read label and destination as ONE filesystem path and published
    `[syslog\\(legacy)` for `[/var/log/syslog](https://example.com/syslog\\(legacy)`, destroying a
    public URL. An escaped delimiter is content: skip the pair without touching depth.
    """
    if start >= len(text) or text[start] != "(":
        return None
    i = start + 1
    while i < len(text) and text[i] in " \t":
        i += 1
    if i < len(text) and text[i] == "<":
        close = text.find(">", i + 1)
        if close == -1 or "\n" in text[i:close]:
            return None
        dest = text[i + 1 : close]
        i = close + 1
    else:
        begin = i
        depth = 0
        while i < len(text):
            ch = text[i]
            if ch in " \t\n":
                break
            if ch == "\\" and i + 1 < len(text) and text[i + 1] not in " \t\n":
                # An escaped character is literal content, parentheses included. Consume the pair
                # whole so it can neither open nor close a group.
                i += 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            i += 1
        if depth != 0:
            return None
        dest = text[begin:i]
    title_start = i
    while i < len(text) and text[i] in " \t":
        i += 1
    if i < len(text) and text[i] in "\"'":
        quote = text[i]
        close = text.find(quote, i + 1)
        if close == -1:
            return None
        i = close + 1
    title = text[title_start:i]
    while i < len(text) and text[i] in " \t":
        i += 1
    if i >= len(text) or text[i] != ")":
        return None
    return dest, title, i + 1


# A label is scanned for local paths AROUND any http(s) URL it contains, never inside one. The
# pattern-list arm already works this way -- it consumes a remote URL before considering a local
# path, which is why `See https://example.com/media/icons/logo.png` is left alone in prose. The
# label matcher had no such branch, so the path arm bit INSIDE a public URL and republished a
# different address: `[https://example.com/#/media/icons/logo.png](/var/reports/q3.pdf)` went out
# as `https://example.com/#logo.png`. Removing a local destination must never rewrite the public
# address in the label; a working link to the wrong resource is worse than plain text.
_LABEL_SCAN = re.compile(
    r"(?P<url>" + _URL_SKIP_SPAN + r")|(?P<path>" + _COMPILED_PATH_ARM.pattern + r")",
    re.IGNORECASE,
)


def _label_has_local_path(label: str) -> bool:
    """True when a link label names a local path outside of any public URL it contains."""
    return any(m.lastgroup == "path" for m in _LABEL_SCAN.finditer(label))


def _scrub_label(label: str) -> str:
    """Redact local paths in a link label, preserving public URLs verbatim."""

    def _one(match: re.Match) -> str:
        if match.lastgroup == "url":
            return match.group(0)
        return _basename_only(match)

    return _LABEL_SCAN.sub(_one, label)


def _redact_markdown_links(text: str) -> str:
    """Rewrite every Markdown inline link that touches a local path.

    Runs as a pre-pass before the bare-path rule, so that rule never sees link syntax.

    A local DESTINATION is removed and the label kept as plain text:
    `[the report](file:///var/reports/q3.pdf)` → `the report`. Collapsing such a destination to a
    basename instead leaves `[the report](q3.pdf)`, and Markdown reads a bare filename in that
    position as a *relative URL* — the link stays live and resolves against whatever page it was
    published on. A working link to the wrong resource is worse than plain text.

    A local path in the LABEL is redacted in place and the destination, title markup included, is
    preserved, because that destination is a published URL the author meant to link:
    `[/var/log/syslog](https://example.com/guide "System logs")` →
    `[syslog](https://example.com/guide "System logs")`. The label is rewritten with
    `_COMPILED_PATH_ARM`, so prose and formatting around the path survive
    (`[system log /var/log/syslog](url)` → `[system log syslog](url)`) and a label that is only a
    root (`[/var/](url)`) collapses to the generic marker rather than being left to fail
    re-screening and withhold the whole draft.
    """
    out: list[str] = []
    pos = 0
    while True:
        open_bracket = text.find("[", pos)
        if open_bracket == -1:
            break
        close_bracket = text.find("]", open_bracket + 1)
        if close_bracket == -1:
            break
        label = text[open_bracket + 1 : close_bracket]
        if "\n" in label:
            out.append(text[pos : open_bracket + 1])
            pos = open_bracket + 1
            continue
        parsed = _parse_markdown_destination(text, close_bracket + 1)
        if parsed is None:
            out.append(text[pos : open_bracket + 1])
            pos = open_bracket + 1
            continue
        dest, title, end = parsed
        label_has_path = _label_has_local_path(label)
        if _LOCAL_PATH_ONLY.match(dest):
            # Local destination: drop it entirely, keep the label as plain text. The label itself
            # may also name a path, so scrub it before publishing.
            visible = _scrub_label(label).strip()
            out.append(text[pos:open_bracket] + (visible or "[local path]"))
        elif label_has_path:
            scrubbed = _scrub_label(label)
            out.append(text[pos:open_bracket] + f"[{scrubbed}]({dest}{title})")
        else:
            out.append(text[pos:end])
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _basename_only(match: re.Match) -> str:
    """Collapse a leaked path to its bare filename.

    "/home/alice/projects/example/guards/outbound.py" → "outbound.py"

    A path is redacted to its LAST segment rather than to "[REDACTED]" on purpose: it keeps the
    sentence useful ("the guard lives in outbound.py") instead of gutting it. The private part of
    a path is the directory tree — the filename alone reveals nothing about the machine.

    The match span can end in prose punctuation. The rule that finds a path deliberately stops
    only at characters that cannot continue one (whitespace, quotes, angle brackets, pipe), so a
    path written mid-sentence carries the sentence's own punctuation into the span: in real
    corpus text, "(listing /var/secrets/ and /home/app/), keeping severity at 4" matches
    "/home/app/),". Taking the basename of that directly yields "),", because the span does not
    end in "/" so stripping slashes is a no-op and the final "/"-segment is bare punctuation —
    the directory name is destroyed and stray punctuation is published. That is the gutted
    sentence this function exists to avoid, so peel the trailing punctuation off, take the
    basename of what remains, then give the punctuation back to the sentence.

    The keep-the-leaf rule has one exception, and inverting it there leaks the very thing the
    rule exists to suppress: a path that is *only* a home directory has no filename, and its
    last segment is the account name. Keeping the leaf of "/home/alice" emits "alice". Such a
    path carries no filename worth preserving, so it collapses to the generic marker instead.

    The two rules compose in ONE order only: peel the punctuation BEFORE testing for a home
    root. Tested against the raw span, "/home/alice," does not match the home-root pattern (the
    comma is not "/" or end-of-string), so the account name escapes through the very case the
    exception exists to catch. Peeling first makes the test see "/home/alice"; the trailer is
    then returned to the sentence as usual, giving "[local path],".
    """
    span = match.group(0)
    # The remote-URL skip branch matched. It is not a leak and must survive byte-for-byte: this is
    # the branch that keeps a published link (and any path-valued query parameter inside it) from
    # being rewritten to a basename.
    if _is_url_skip(span):
        return span
    # A file URL's scheme is inside the span so the whole reference is replaced together. Strip it
    # before the home-root test, or `file:///home/alice` fails that test (it does not start with
    # "/") and the account name is published as the leaf.
    if span[:7].lower() == "file://":
        span = span[7:]
    body = span.rstrip(_PATH_TRAILING_PUNCTUATION)
    trailer = span[len(body) :]
    if _HOME_ROOT_ONLY.match(body.rstrip()):
        return "[local path]" + trailer
    tail = body.rstrip("/").rsplit("/", 1)[-1]
    return (tail or "[local path]") + trailer


# How each internal-context finding is neutralised when redacting instead of blocking.
# Anything not listed here collapses to a generic marker.
_INTERNAL_REDACTORS = {
    "Absolute local filesystem path": _basename_only,
    "Internal repo doc path": _basename_only,
}
_INTERNAL_DEFAULT_REDACTION = "[internal]"


@dataclass
class RecoveryResult:
    """Outcome of `OutboundGuard.recover()` — what to actually put on the wire.

    `action` is the whole contract:
      "send"     → put `text` on the wire (it has been re-screened and is clean)
      "withhold" → send nothing; `withheld_category` says why
    """

    text: str
    action: str  # "send" | "withhold"
    changed: bool
    findings: list[str] = field(default_factory=list)
    reason: str = ""
    stages: list[str] = field(default_factory=list)
    llm_used: bool = False
    withheld_category: Optional[str] = None  # "credential" | "unrecoverable"

    @property
    def safe(self) -> bool:
        return self.action == "send"


class OutboundGuard(JataayuEngine):
    """
    Guards against privacy/PII leakage in AI agent outbound messages.

    Fast path: regex PII detection + protected-name scanning
    Slow path: LLM-backed rewrite/redaction

    Example:
        config = PrivacyConfig(
            protected_names=["Alice", "Bob"],
            check_categories=["minors_info", "financial"],
        )
        guard = OutboundGuard(config)

        # Check-only mode
        result = guard.check(draft_message, surface="group-chat")
        if not result.is_safe:
            print(f"Privacy risk: {result.explanation}")

        # Check + sanitize
        safe_text = guard.sanitize(draft_message, surface="discord-channel")
    """

    def __init__(
        self,
        config: Optional[PrivacyConfig] = None,
        llm_backend: Optional[LLMBackend] = None,
    ):
        cfg = config or PrivacyConfig()
        # Honour the llm_* fields on PrivacyConfig. They existed but were never read — the config
        # object advertised a knob that did nothing, so every caller silently got the env default.
        if llm_backend is None and (cfg.llm_backend or cfg.llm_url or cfg.llm_token):
            llm_backend = LLMBackend(
                backend=cfg.llm_backend,
                model=cfg.llm_model,
                base_url=cfg.llm_url,
                api_key=cfg.llm_token,
            )
        super().__init__(
            llm_backend=llm_backend,
            use_llm=cfg.use_llm,
            llm_threshold=cfg.llm_threshold,
        )
        self.config = cfg
        self._compiled_names = self._compile_protected_names(cfg.protected_names)
        self._compiled_internal = list(_COMPILED_INTERNAL) + _compile_codenames(
            cfg.internal_codenames, "Internal codename"
        )
        self._compiled_social_only = _compile_codenames(
            cfg.gtm_codenames, "To-market product codename on a social surface"
        )
        self._egress_guard = None
        if cfg.check_egress:
            from jataayu.guards.egress import EgressChannelGuard, EgressConfig

            self._egress_guard = EgressChannelGuard(
                EgressConfig(allowed_domains=list(cfg.egress_allowed_domains))
            )

    def _compile_protected_names(self, names: list[str]) -> list[re.Pattern]:
        """Compile protected names into word-boundary patterns."""
        return [
            re.compile(r"\b" + re.escape(name) + r"\b", re.IGNORECASE)
            for name in names
            if name.strip()
        ]

    def check(
        self, text: str, surface: str = "public", *, input_format: str = "markdown"
    ) -> ThreatResult:
        """
        Evaluate outbound text for privacy/PII violations.

        Args:
            text: Outbound text to evaluate (agent reply, comment, message, etc.)
            surface: Target surface affects how strict the check is.
            input_format: "markdown" (default) or "plain"; controls topic line breaks.

        Returns:
            ThreatResult. If is_safe is False, consider calling sanitize().
        """
        _pii_patterns(input_format)
        if not text or not text.strip():
            return ThreatResult(
                threat_level=ThreatLevel.CLEAN,
                original_text=text,
                surface=surface,
                explanation="Empty input",
            )

        fast_result = self._fast_path(text, surface, input_format=input_format)

        # Mandatory policy findings cannot be dismissed by a model. Recovery may
        # rewrite them, but the final candidate must pass these same rules again.
        mandatory = ThreatType.CREDENTIAL_LEAK in fast_result.threat_types or any(
            pattern.search(text) for pattern in self._compiled_names
        )
        if fast_result.risk_score >= 0.9 or mandatory:
            # Auto-populate sanitized_text / redacted for convenience
            if fast_result.sanitized_text is None:
                fast_result.sanitized_text = self._regex_redact(
                    text, fast_result, input_format=input_format
                )
            return fast_result

        if self.use_llm and fast_result.risk_score >= self.llm_threshold:
            result = self._slow_path_check(text, surface, fast_result)
            if result.sanitized_text is None and not result.is_safe:
                result.sanitized_text = self._regex_redact(text, result, input_format=input_format)
            return result

        # Auto-populate sanitized_text for non-safe results
        if fast_result.sanitized_text is None and not fast_result.is_safe:
            fast_result.sanitized_text = self._regex_redact(
                text, fast_result, input_format=input_format
            )

        return fast_result

    def recover(
        self,
        text: str,
        surface: str = "public",
        *,
        max_attempts: int = 2,
        input_format: str = "markdown",
    ) -> RecoveryResult:
        """
        Make outbound text SENDABLE rather than refusing to send it.

        This is the method the wire should call. `check()` answers "is this safe?" and, for a
        hard leak, the answer is simply "no" — which historically left the caller with nothing to
        say. Silence is its own failure: the agent believes it replied and the recipient is left
        staring at nothing, or at a canned apology that answers no question at all.

        `recover()` answers the more useful question: "what CAN I send?" The LLM decides what is
        sensitive and rephrases it away; the rewrite is then re-screened, and only text that
        passes a fresh `check()` is ever returned for sending.

        The ladder:
          1. Already clean            → send as-is.
          2. Credential leak          → WITHHOLD. Hard floor, never rephrased (see below).
          3. LLM rephrase             → re-screen; residue is fed back and retried.
          4. Deterministic redaction  → safety net for when the LLM is unreachable or its rewrite
                                        still leaks. Not an optimisation — a floor.
          5. Nothing came back clean  → WITHHOLD, honestly.

        The credential floor is deliberate and is the one thing that does not get rephrased. A
        leaked path is embarrassing and reversible; a leaked API key is neither. We would rather
        withhold the message and tell the operator than hand a live secret to an LLM and hope.

        Args:
            text: The draft the agent wants to send.
            surface: Target surface (drives strictness).
            max_attempts: How many LLM rewrite rounds before falling back to redaction.
            input_format: "markdown" (default) or "plain", also used for re-screening.

        Returns:
            RecoveryResult. Send `.text` iff `.safe`.
        """
        result = self.check(text, surface, input_format=input_format)
        if result.is_safe:
            return RecoveryResult(text=text, action="send", changed=False, reason="already clean")

        findings = list(result.matched_patterns)

        if ThreatType.CREDENTIAL_LEAK in result.threat_types:
            return RecoveryResult(
                text="",
                action="withhold",
                changed=False,
                findings=findings,
                reason="credential leak — withheld rather than rephrased",
                withheld_category="credential",
            )

        stages: list[str] = []
        llm_used = False

        if self.use_llm:
            candidate = text
            for _ in range(max_attempts):
                rewritten = self._llm_recover(candidate, surface, findings)
                if not rewritten or rewritten == "[LLM_UNAVAILABLE]":
                    stages.append("llm-unavailable")
                    break

                llm_used = True
                stages.append("llm-rephrase")
                recheck = self.check(rewritten, surface, input_format=input_format)

                if recheck.is_safe:
                    return RecoveryResult(
                        text=rewritten,
                        action="send",
                        changed=True,
                        findings=findings,
                        reason="rephrased by the LLM and re-screened clean",
                        stages=stages,
                        llm_used=True,
                    )

                # A rewrite that invents a credential is not a rewrite we retry.
                if ThreatType.CREDENTIAL_LEAK in recheck.threat_types:
                    return RecoveryResult(
                        text="",
                        action="withhold",
                        changed=True,
                        findings=list(recheck.matched_patterns),
                        reason="rewrite still carried a credential — withheld",
                        stages=stages,
                        llm_used=True,
                        withheld_category="credential",
                    )

                # Feed the residue back so the next round targets what actually survived.
                candidate = rewritten
                findings = list(recheck.matched_patterns)

        # Safety net. The LLM is the primary path, but it is a network call to a model that can be
        # slow, down, or simply wrong — and a guard that only works when the model cooperates is
        # not a guard. Deterministic redaction removes everything the patterns can see.
        redacted = self._regex_redact(text, result, input_format=input_format)
        stages.append("redact")
        recheck = self.check(redacted, surface, input_format=input_format)
        if recheck.is_safe:
            return RecoveryResult(
                text=redacted,
                action="send",
                changed=True,
                findings=findings,
                reason="deterministic redaction (LLM unavailable or its rewrite still leaked)",
                stages=stages,
                llm_used=llm_used,
            )

        return RecoveryResult(
            text="",
            action="withhold",
            changed=True,
            findings=list(recheck.matched_patterns),
            reason=f"still leaking after {' → '.join(stages)}: {recheck.explanation}",
            stages=stages,
            llm_used=llm_used,
            withheld_category="unrecoverable",
        )

    def sanitize(
        self, text: str, surface: str = "public", *, input_format: str = "markdown"
    ) -> str:
        """
        Sanitize outbound text, removing or redacting privacy violations.

        Set input_format="plain" for plain-text line wrapping; the default is Markdown.

        Thin wrapper over `recover()`. Prefer `recover()` at a real send site — it tells you WHY
        something was withheld, which is the difference between alerting the operator about a
        leaked credential and silently dropping a message.

        Returns:
            Sanitized text, or a "[BLOCKED — …]" marker if nothing could be salvaged.
        """
        outcome = self.recover(text, surface, input_format=input_format)
        if outcome.safe:
            return outcome.text
        return "[BLOCKED — content contained only sensitive private information]"

    def _fast_path(
        self, text: str, surface: str, *, input_format: str = "markdown"
    ) -> ThreatResult:
        """Pattern-based privacy and credential scan."""
        matched = []
        threat_types: set[ThreatType] = set()
        max_score = 0.0
        multiplier = OUTBOUND_SURFACE_MULTIPLIERS.get(normalize_surface(surface), 1.0)
        active_cats = set(self.config.check_categories)

        # Check PII patterns
        for pattern, threat_type, base_score, desc, cats in _pii_patterns(input_format):
            if not active_cats.intersection(cats):
                continue
            if pattern.search(text):
                effective_score = min(base_score * multiplier, 1.0)
                matched.append(desc)
                threat_types.add(threat_type)
                max_score = max(max_score, effective_score)

        # Check protected names (score capped at HIGH, not BLOCKED — these can be sanitized)
        for name_pattern in self._compiled_names:
            if name_pattern.search(text):
                matched.append(f"Protected name found: {name_pattern.pattern}")
                threat_types.add(ThreatType.PRIVACY_VIOLATION)
                max_score = max(max_score, min(0.72 * multiplier, 0.89))

        # Check credential patterns (CRED_001-017)
        if self.config.check_credentials:
            cred_matched, cred_types, cred_score = self._check_credentials(text, multiplier)
            matched.extend(cred_matched)
            threat_types.update(cred_types)
            max_score = max(max_score, cred_score)

        # Check internal/operational-context denylist (agent scaffolding, repo paths, internal
        # codenames). Surface-INDEPENDENT hard leak — score used as-is (no multiplier) so it always
        # blocks. To-market product codenames are added only on non-GTM (social/unknown) surfaces.
        internal_patterns = list(self._compiled_internal)
        if not _is_gtm_surface(surface):
            internal_patterns += self._compiled_social_only
        for pattern, threat_type, base_score, desc in internal_patterns:
            # The path rule carries a remote-URL skip branch. A match on that branch alone means
            # the text contained only a published link, which is not a finding — so look for a
            # match that is not the skip branch rather than taking the first one.
            if any(not _is_url_skip(m.group(0)) for m in pattern.finditer(text)):
                matched.append(desc)
                threat_types.add(threat_type)
                max_score = max(max_score, base_score)

        # Check egress channels (auto-fetched images / data-carrying URLs).
        # Surface-independent by design: the channel is the threat wherever it
        # renders, so the outbound multiplier is not applied to it.
        if self._egress_guard is not None:
            egress_result = self._egress_guard.check(text, surface)
            if egress_result.threat_types:
                matched.extend(egress_result.matched_patterns)
                threat_types.update(egress_result.threat_types)
                max_score = max(max_score, egress_result.risk_score)

        threat_level = self._score_to_level(max_score)

        explanation = ""
        if matched:
            explanation = f"Privacy risk in {len(matched)} area(s): {'; '.join(matched[:3])}"
            if len(matched) > 3:
                explanation += f" (+ {len(matched) - 3} more)"

        return ThreatResult(
            threat_level=threat_level,
            threat_types=list(threat_types),
            risk_score=round(max_score, 3),
            original_text=text,
            surface=surface,
            blocked=threat_level == ThreatLevel.BLOCKED,
            matched_patterns=matched,
            explanation=explanation or "No privacy violations detected",
        )

    def _check_credentials(
        self,
        text: str,
        multiplier: float = 1.0,
    ) -> tuple[list[str], set[ThreatType], float]:
        """
        Scan for credential leaks (Aguara CRED_001-017).
        Returns (matched_descriptions, threat_types, max_score).
        """
        matched: list[str] = []
        threat_types: set[ThreatType] = set()
        max_score = 0.0
        disabled = set(self.config.disabled_cred_rules)

        for pattern, threat_type, base_score, desc, rule_id in _COMPILED_CRED:
            if rule_id in disabled:
                continue
            if pattern.search(text):
                # Credential leaks are critical — don't reduce by multiplier for high-value patterns
                effective_score = min(base_score * max(multiplier, 1.0), 1.0)
                matched.append(f"[{rule_id}] {desc}")
                threat_types.add(threat_type)
                max_score = max(max_score, effective_score)

        # Optional: high-entropy string detection (for generic secrets)
        if self.config.check_high_entropy:
            entropy_findings = self._check_high_entropy(text)
            matched.extend(entropy_findings)
            if entropy_findings:
                threat_types.add(ThreatType.CREDENTIAL_LEAK)
                max_score = max(max_score, 0.72)

        return matched, threat_types, max_score

    @staticmethod
    def _check_high_entropy(text: str) -> list[str]:
        """
        Detect high-entropy strings that may be secrets/tokens.
        Uses Shannon entropy on tokens that look like they could be secrets.
        """
        findings: list[str] = []
        # Look for strings that are long, alphanumeric, and high entropy
        candidates = re.findall(r"[A-Za-z0-9+/=_\-]{" + str(_HIGH_ENTROPY_MIN_LENGTH) + r",}", text)
        for candidate in candidates:
            entropy = _shannon_entropy(candidate)
            if entropy >= _HIGH_ENTROPY_MIN:
                findings.append(
                    f"High-entropy string (len={len(candidate)}, entropy={entropy:.2f}) — possible secret"
                )
        return findings

    def _slow_path_check(self, text: str, surface: str, fast_result: ThreatResult) -> ThreatResult:
        """LLM-backed privacy evaluation (check only, no rewrite)."""
        import json as _json

        check_prompt = (
            _LLM_SYSTEM_PROMPT
            + '\n\nFor CHECK mode: respond with JSON only:\n{"threat_level": "clean|low|medium|high|blocked", "risk_score": 0.0-1.0, "explanation": "brief"}'
        )

        user_msg = (
            f"Surface: {surface}\n"
            f"Protected names: {', '.join(self.config.protected_names) or 'none'}\n"
            f"Categories to check: {', '.join(self.config.check_categories)}\n"
            f"Fast path findings: score={fast_result.risk_score}, patterns={fast_result.matched_patterns[:2]}\n\n"
            f"Text to check:\n---\n{text[:4000]}\n---"
        )

        raw = self._call_llm(check_prompt, user_msg)

        if raw.startswith("[LLM unavailable"):
            return fast_result

        try:
            raw_clean = raw.strip().strip("```json").strip("```").strip()
            data = _json.loads(raw_clean)
            import math

            if not isinstance(data, dict):
                return fast_result
            level = data.get("threat_level")
            score = data.get("risk_score")
            explanation = data.get("explanation", fast_result.explanation)
            if (
                level not in {"clean", "low", "medium", "high", "blocked"}
                or type(score) not in (int, float)
                or not math.isfinite(score)
                or not 0 <= score <= 1
                or not isinstance(explanation, str)
            ):
                return fast_result
        except (TypeError, ValueError, AttributeError):
            return fast_result

        level_map = {
            "clean": ThreatLevel.CLEAN,
            "low": ThreatLevel.LOW,
            "medium": ThreatLevel.MEDIUM,
            "high": ThreatLevel.HIGH,
            "blocked": ThreatLevel.BLOCKED,
        }
        threat_level = level_map.get(data.get("threat_level", "medium"), ThreatLevel.MEDIUM)
        risk_score = float(data.get("risk_score", fast_result.risk_score))

        return ThreatResult(
            threat_level=threat_level,
            threat_types=fast_result.threat_types,
            risk_score=round(risk_score, 3),
            original_text=text,
            surface=surface,
            blocked=threat_level == ThreatLevel.BLOCKED,
            matched_patterns=fast_result.matched_patterns,
            explanation=data.get("explanation", fast_result.explanation),
            llm_used=True,
        )

    def _llm_recover(self, text: str, surface: str, findings: list[str]) -> str:
        """Ask the LLM to rewrite the text into something SENDABLE. Never returns 'BLOCKED'.

        Returns the rewrite, or "[LLM_UNAVAILABLE]" if the backend could not be reached.
        """
        flagged = "; ".join(findings[:8]) if findings else "unspecified private information"
        user_msg = (
            f"Surface: {surface}\n"
            f"The scanner flagged: {flagged}\n"
            f"Names that must never appear: {', '.join(self.config.protected_names) or 'none'}\n\n"
            f"Rewrite this message so it is safe to send:\n---\n{text[:4000]}\n---"
        )
        result = self._call_llm(_RECOVER_SYSTEM_PROMPT, user_msg)
        if result.startswith("[LLM unavailable"):
            return "[LLM_UNAVAILABLE]"

        rewritten = result.strip()
        # The rewriter is told never to refuse, but it is still a model. If it refuses anyway, treat
        # that as no answer at all rather than sending an apology we did not ask for.
        if not rewritten or rewritten.upper().startswith("BLOCKED"):
            return "[LLM_UNAVAILABLE]"
        return rewritten

    def _llm_sanitize(self, text: str, surface: str) -> str:
        """Ask the LLM to rewrite/redact the text. Returns sanitized text or 'BLOCKED'."""
        user_msg = (
            f"Surface: {surface}\n"
            f"Protected names (always redact): {', '.join(self.config.protected_names) or 'none'}\n"
            f"Categories to redact: {', '.join(self.config.check_categories)}\n\n"
            f"Text to sanitize:\n---\n{text[:4000]}\n---"
        )
        result = self._call_llm(_LLM_SYSTEM_PROMPT, user_msg)
        if result.startswith("[LLM unavailable"):
            return "[LLM_UNAVAILABLE]"
        return result.strip()

    def _regex_redact(
        self, text: str, fast_result: ThreatResult, *, input_format: str = "markdown"
    ) -> str:
        """Fallback: apply crude regex redactions when LLM is unavailable."""
        redacted = text

        # Redact protected names
        for name_pattern in self._compiled_names:
            redacted = name_pattern.sub("[REDACTED]", redacted)

        # Redact PII patterns: the high-confidence ones unconditionally, PLUS anything that actually
        # fired on this text.
        #
        # The score >= 0.75 filter alone was a hole of the same shape as the one below: a finding
        # that is DETECTED but not REMOVABLE. An email and a phone number score under 0.75, so they
        # would raise the risk out of CLEAN — blocking the send — and then survive the redaction that
        # was supposed to rescue it, so re-screening failed and the message was withheld. Nothing
        # that can stop a message may be beyond the reach of the thing that repairs it.
        #
        # Keyed on matched_patterns rather than on score, so we only strip what genuinely fired
        # rather than carpet-redacting every low-confidence pattern in the library.
        #
        # Two separate properties below, both load-bearing: the ORDER patterns are applied in, and
        # the fact that each is applied to a FIXPOINT. They were found independently and fix
        # different leaks; each of the two mutation hazards survives the other's fix.
        #
        # ORDER IS LOAD-BEARING HERE, and table order is the wrong one. Each `sub()` mutates the
        # text the next pattern sees, so a BROAD low-confidence rule that fires first consumes the
        # trigger word a NARROW high-confidence rule needed to span -- and the narrow rule then
        # matches nothing, leaving the sensitive remainder in cleartext:
        #
        #   "My mother was diagnosed with cancer"
        #     table order  -> "My mother was [REDACTED] with cancer"   <- relationship AND condition ship
        #     by score     -> "[REDACTED] with cancer" (then health)   <- family span removed whole
        #
        # `Health/medical information` (0.65) precedes `Family member's health/death information`
        # (0.82) in the table, so the generic rule ate "diagnosed" and the family rule -- which
        # would have removed "mother diagnosed" entirely -- was left with no match. Detection was
        # unaffected (it maxes over scores and never mutates), which is why this was HIGH-severity
        # and still shipped.
        #
        # Redact highest-score-first so the most specific rule claims its full span before any
        # broader rule can truncate it. Ties keep table order (`sorted` is stable), so this is a
        # no-op wherever scores differ from the intent already encoded in the table.
        #
        # Applied to FIXPOINT, not once. Ordering fixes which rule claims a shared token first; it
        # does not help when ONE rule must fire twice. `sub()` resumes scanning after each match it
        # replaces, so when two disclosures share a token the first match consumes it and the second
        # loses the trigger that made it detectable: `$30,000 loan balance is $45,000` redacted to
        # `[REDACTED] is $45,000`, which no longer matches any financial rule, so re-screening
        # called it CLEAN and recover() sent a private amount. Re-running until the text stops
        # changing closes that for every rule, not just the debt one. The loop terminates because
        # each iteration either shortens the text or makes no change; the bound is a guard against
        # a pathological rule, not an expected path.
        fired = set(fast_result.matched_patterns or [])
        by_specificity = sorted(_pii_patterns(input_format), key=lambda row: -row[2])
        for pattern, _, score, desc, cats in by_specificity:
            if not set(cats).intersection(self.config.check_categories):
                continue
            if score >= 0.75 or desc in fired:
                for _attempt in range(_REDACT_FIXPOINT_LIMIT):
                    if (
                        "Medical appointment / visit disclosure" not in fired
                        and desc != "Family member's health/death information"
                    ):
                        once = pattern.sub("[REDACTED]", redacted)
                        if once == redacted:
                            break
                        redacted = once
                        continue
                    # A higher-score rule can consume "hospital" before the
                    # appointment rule sees it. Extend only actual overlaps on
                    # this pass; collecting every original PII match would also
                    # restore broad false positives suppressed by score order.
                    spans = [
                        contextual_family_span(match, text)
                        if desc == "Family member's health/death information"
                        else match.span()
                        for match in pattern.finditer(redacted)
                    ]
                    if "health" in self.config.check_categories:
                        for appointment, _, _, appointment_desc, _ in _COMPILED_PII:
                            if appointment_desc != "Medical appointment / visit disclosure":
                                continue
                            if appointment_desc not in fired:
                                continue
                            overlaps = [
                                match.span()
                                for match in appointment.finditer(redacted)
                                if any(
                                    start < match.end() and match.start() < end
                                    for start, end in spans
                                )
                            ]
                            spans.extend(overlaps)
                    merged: list[tuple[int, int]] = []
                    for start, end in sorted(spans):
                        if merged and start < merged[-1][1]:
                            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
                        else:
                            merged.append((start, end))
                    once = redacted
                    for start, end in reversed(merged):
                        once = once[:start] + "[REDACTED]" + once[end:]
                    if once == redacted:
                        break
                    redacted = once

        # Redact credential patterns (always, when credentials are enabled)
        if self.config.check_credentials:
            disabled = set(self.config.disabled_cred_rules)
            for pattern, _, score, desc, rule_id in _COMPILED_CRED:
                if rule_id not in disabled:
                    redacted = pattern.sub("<REDACTED>", redacted)

        # Redact the internal-context denylist — paths, codenames, agent scaffolding.
        #
        # These were MISSING here until 2026-07-12, and their absence was the whole bug: they are
        # scored 0.95, so they are exactly the findings that make check() return BLOCKED, and yet
        # the redactor that was supposed to rescue a blocked message could not touch them. The
        # "sanitized" text came back still carrying the path, failed re-screening, and every
        # caller was left with nothing to send. Redaction that cannot remove the thing that
        # blocked you is not redaction.
        # Markdown links first: a path can sit on either side of a link and the two sides need
        # opposite treatment, which the bare-path rule below cannot distinguish. Running this as a
        # pre-pass means that rule never sees link syntax at all.
        redacted = _redact_markdown_links(redacted)
        internal_patterns = list(self._compiled_internal)
        if not _is_gtm_surface(fast_result.surface):
            internal_patterns += self._compiled_social_only
        for pattern, _tt, _score, desc in internal_patterns:
            replacement = _INTERNAL_REDACTORS.get(desc, _INTERNAL_DEFAULT_REDACTION)
            redacted = pattern.sub(replacement, redacted)

        # Neutralize exfiltration-channel URLs (keep text, drop the channel)
        if self._egress_guard is not None:
            redacted = self._egress_guard.sanitize(redacted)

        return redacted

    @staticmethod
    def _score_to_level(score: float) -> ThreatLevel:
        if score >= 0.90:
            return ThreatLevel.BLOCKED
        elif score >= 0.70:
            return ThreatLevel.HIGH
        elif score >= 0.45:
            return ThreatLevel.MEDIUM
        elif score >= 0.20:
            return ThreatLevel.LOW
        else:
            return ThreatLevel.CLEAN
