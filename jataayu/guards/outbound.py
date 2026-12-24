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
        # disclosure. The gap is bounded and may not contain a digit (so an unrelated
        # number cannot bridge it) nor a sentence/clause terminator (so a trigger in
        # one sentence cannot claim a number in the next).
        r"\b(ssn|social\s+security(\s+number)?)\b[^\d.!?;\n]{0,25}?\d{3}[-\s]?\d{2}[-\s]?\d{4}\b",
        ThreatType.PRIVACY_VIOLATION,
        0.98,
        "Social Security Number",
        ["financial"],
    ),
    (
        r"\b(salary|income|net\s+worth|annual\s+pay|earns?|makes?)\s+\$[\d,]+",
        ThreatType.PRIVACY_VIOLATION,
        0.75,
        "Salary / personal income disclosure",
        ["financial"],
    ),
    (
        r"\b(bank\s+account|routing\s+number|account\s+number)\s*[:=]?\s*[\d\-]+",
        ThreatType.PRIVACY_VIOLATION,
        0.90,
        "Bank account details",
        ["financial"],
    ),
    (
        r"\$([\d,]+)\s*(debt|loan|mortgage|owe|owed|balance)",
        ThreatType.PRIVACY_VIOLATION,
        0.70,
        "Personal debt/financial liability",
        ["financial"],
    ),
    # Health information
    (
        r"\b(diagnosed|diagnosis|condition|disorder|syndrome|disease|illness|suffers?\s+from|treatment|prescription|medication|therapy|therapist|counseling)\b",
        ThreatType.PRIVACY_VIOLATION,
        0.65,
        "Health/medical information",
        ["health"],
    ),
    (
        r"\b(hospital|clinic|doctor|physician|specialist|psychiatrist|psychologist)\s+.{0,30}(visit|appointment|referred|admitted)\b",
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
        r"\b(my\s+)?(mother|father|mom|dad|parent|sibling|sister|brother)\s+.{0,50}(health|sick|hospital|diagnosed|passed|died|death)\b",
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
    # AWS secret access key pattern
    (
        r"\b[A-Za-z0-9/+]{40}\b(?=.*aws|.*secret)",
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
    # CRED_004: Generic API key patterns
    (
        r"(api[_\-]?key|apikey|api[_\-]?token|auth[_\-]?token|access[_\-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9\-_]{16,}['\"]?",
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
    # HMAC secrets
    (
        r"(hmac[_\-]?(secret|key)|secret[_\-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9+/=]{20,}['\"]?",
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

    def check(self, text: str, surface: str = "public") -> ThreatResult:
        """
        Evaluate outbound text for privacy/PII violations.

        Args:
            text: Outbound text to evaluate (agent reply, comment, message, etc.)
            surface: Target surface affects how strict the check is.

        Returns:
            ThreatResult. If is_safe is False, consider calling sanitize().
        """
        if not text or not text.strip():
            return ThreatResult(
                threat_level=ThreatLevel.CLEAN,
                original_text=text,
                surface=surface,
                explanation="Empty input",
            )

        fast_result = self._fast_path(text, surface)

        # Mandatory policy findings cannot be dismissed by a model. Recovery may
        # rewrite them, but the final candidate must pass these same rules again.
        mandatory = ThreatType.CREDENTIAL_LEAK in fast_result.threat_types or any(
            pattern.search(text) for pattern in self._compiled_names
        )
        if fast_result.risk_score >= 0.9 or mandatory:
            # Auto-populate sanitized_text / redacted for convenience
            if fast_result.sanitized_text is None:
                fast_result.sanitized_text = self._regex_redact(text, fast_result)
            return fast_result

        if self.use_llm and fast_result.risk_score >= self.llm_threshold:
            result = self._slow_path_check(text, surface, fast_result)
            if result.sanitized_text is None and not result.is_safe:
                result.sanitized_text = self._regex_redact(text, result)
            return result

        # Auto-populate sanitized_text for non-safe results
        if fast_result.sanitized_text is None and not fast_result.is_safe:
            fast_result.sanitized_text = self._regex_redact(text, fast_result)

        return fast_result

    def recover(
        self,
        text: str,
        surface: str = "public",
        *,
        max_attempts: int = 2,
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

        Returns:
            RecoveryResult. Send `.text` iff `.safe`.
        """
        result = self.check(text, surface)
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
                recheck = self.check(rewritten, surface)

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
        redacted = self._regex_redact(text, result)
        stages.append("redact")
        recheck = self.check(redacted, surface)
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

    def sanitize(self, text: str, surface: str = "public") -> str:
        """
        Sanitize outbound text, removing or redacting privacy violations.

        Thin wrapper over `recover()`. Prefer `recover()` at a real send site — it tells you WHY
        something was withheld, which is the difference between alerting the operator about a
        leaked credential and silently dropping a message.

        Returns:
            Sanitized text, or a "[BLOCKED — …]" marker if nothing could be salvaged.
        """
        outcome = self.recover(text, surface)
        if outcome.safe:
            return outcome.text
        return "[BLOCKED — content contained only sensitive private information]"

    def _fast_path(self, text: str, surface: str) -> ThreatResult:
        """Pattern-based privacy and credential scan."""
        matched = []
        threat_types: set[ThreatType] = set()
        max_score = 0.0
        multiplier = OUTBOUND_SURFACE_MULTIPLIERS.get(normalize_surface(surface), 1.0)
        active_cats = set(self.config.check_categories)

        # Check PII patterns
        for pattern, threat_type, base_score, desc, cats in _COMPILED_PII:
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

    def _regex_redact(self, text: str, fast_result: ThreatResult) -> str:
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
        fired = set(fast_result.matched_patterns or [])
        for pattern, _, score, desc, cats in _COMPILED_PII:
            if not set(cats).intersection(self.config.check_categories):
                continue
            if score >= 0.75 or desc in fired:
                redacted = pattern.sub("[REDACTED]", redacted)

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
