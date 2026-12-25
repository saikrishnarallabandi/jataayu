"""
Jataayu threat model — ThreatResult, ThreatLevel, ThreatType, taint tracking.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ThreatLevel(Enum):
    """Severity levels for detected threats."""

    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    BLOCKED = "blocked"

    def __lt__(self, other):
        order = [
            ThreatLevel.CLEAN,
            ThreatLevel.LOW,
            ThreatLevel.MEDIUM,
            ThreatLevel.HIGH,
            ThreatLevel.BLOCKED,
        ]
        return order.index(self) < order.index(other)

    def __le__(self, other):
        return self == other or self < other

    def __gt__(self, other):
        return not self <= other

    def __ge__(self, other):
        return self == other or self > other


class ThreatType(Enum):
    """Types of threats Jataayu can detect."""

    PROMPT_INJECTION = "prompt_injection"
    COMMAND_INJECTION = "command_injection"
    SOCIAL_ENGINEERING = "social_engineering"
    UNICODE_BYPASS = "unicode_bypass"
    ENCODING_OBFUSCATION = "encoding_obfuscation"
    PII_LEAKAGE = "pii_leakage"
    PRIVACY_VIOLATION = "privacy_violation"
    CREDENTIAL_LEAK = "credential_leak"
    TAINT_FLOW = "taint_flow"
    EXFIL_CHANNEL = "exfil_channel"


# ---------------------------------------------------------------------------
# Taint tracking — for Clinejection flow analysis (Issue #3)
# ---------------------------------------------------------------------------


class TaintSource(Enum):
    """
    Sources from which tainted content can originate.

    Taint flows from an untrusted source → through the agent → into a sink.
    The Clinejection attack: malicious content in a GitHub issue or web page
    is read by a coding agent (Cline, Claude Code, Cursor), which then executes
    instructions embedded in that content as if they were legitimate tool calls.
    """

    NONE = "none"  # Content is not tainted
    GITHUB_ISSUE = "github_issue"  # GitHub issue body (classic Clinejection)
    GITHUB_PR = "github_pr"  # PR description or diff
    GITHUB_COMMENT = "github_comment"  # PR/issue comment
    WEB_PAGE = "web_page"  # Fetched web content
    EMAIL = "email"  # Email body
    USER_INPUT = "user_input"  # Direct user message (elevated)
    EXTERNAL_API = "external_api"  # API response from external service
    FILE_SYSTEM = "file_system"  # File content from disk (untrusted repo)
    UNKNOWN_EXTERNAL = "unknown"  # Unknown external source


class TaintSink(Enum):
    """
    Dangerous sinks where tainted content must not flow without sanitization.

    These represent operations that have significant impact when fed malicious
    content — the Clinejection kill chain ends at one of these sinks.
    """

    NONE = "none"
    SHELL_EXECUTION = "shell_execution"  # bash, sh, exec()
    CODE_EVAL = "code_eval"  # eval(), exec(), Python/JS eval
    FILE_WRITE = "file_write"  # Writing to filesystem
    NETWORK_REQUEST = "network_request"  # curl, wget, fetch()
    TOOL_CALL = "tool_call"  # MCP tool call parameters
    AGENT_INSTRUCTION = "agent_instruction"  # Fed back as agent instructions
    LLM_PROMPT = "llm_prompt"  # Injected into another LLM call
    SECRET_ACCESS = "secret_access"  # Reading env vars, keychain, etc.

    @property
    def severity(self) -> int:
        """
        How dangerous this sink is, as an orderable rank.

        Callers that must pick the worse of two sinks need an ordering, and this
        enum is ``str``-valued — so comparing members through their values
        (``a.value < b.value``) silently compares them *alphabetically*. That is
        not a severity order, and it does not even agree with itself:
        ``"code_eval" < "file_write"`` is True while
        ``"shell_execution" < "file_write"`` is False. Whether the more dangerous
        sink won came down to how it happened to be spelled.

        The ranks mirror :attr:`jataayu.guards.effect_boundary.EffectClass.severity`,
        which already orders the same concepts, and they reproduce the relative
        order of the risk scores :meth:`TaintTracker.check_tool_call` assigns.
        """
        return _SINK_SEVERITY[self]

    def worst(self, other: "TaintSink") -> "TaintSink":
        """Return whichever of the two sinks is more dangerous; a tie keeps ``self``."""
        return other if other.severity > self.severity else self


#: Severity ranks for :class:`TaintSink`.
#:
#: Equal ranks are deliberate, and they carry an invariant: **a pair sharing a rank must be
#: scored identically by ``check_tool_call``.** ``worst()`` resolves a tie by keeping the
#: incumbent, i.e. by whichever sink the caller happened to see first — which is only sound if
#: the choice cannot change the score. Where that invariant held (``file_write`` /
#: ``network_request``, both 0.85) the tie is harmless. Where it did not, the tie silently
#: discarded the stronger verdict: ``secret_access`` (0.88) and the two prompt sinks (0.90) were
#: all rank 4, so a payload matching secret access *and* prompt injection kept whichever pattern
#: the table listed first — secret access — and scored 0.88, under the 0.90 block threshold,
#: while the prompt match ALONE scored 0.90 and blocked. Adding a second attack lowered the
#: verdict. The prompt sinks now rank above ``secret_access``, which restores both this
#: invariant and the rank↔score ordering.
#:
#: ``tests/test_taint.py`` asserts the invariant directly against ``_sink_risk_score`` rather
#: than trusting this comment, because the comment claiming it was already here while the code
#: violated it.
#:
#: Every member is listed on purpose: a missing key raises ``KeyError`` rather than defaulting
#: to 0, because 0 is ``NONE`` and would make an unranked sink look harmless.
_SINK_SEVERITY: dict[TaintSink, int] = {
    TaintSink.NONE: 0,
    TaintSink.TOOL_CALL: 1,
    TaintSink.FILE_WRITE: 3,
    TaintSink.NETWORK_REQUEST: 3,
    TaintSink.SECRET_ACCESS: 4,
    TaintSink.AGENT_INSTRUCTION: 5,
    TaintSink.LLM_PROMPT: 5,
    TaintSink.SHELL_EXECUTION: 6,
    TaintSink.CODE_EVAL: 6,
}


@dataclass
class TaintState:
    """
    Tracks taint from source through propagation to sink.

    When content from an untrusted source (e.g., a GitHub issue) is read by
    the agent and then flows into a dangerous operation (e.g., a shell execution
    tool call), that constitutes a Clinejection-style taint flow.

    Attributes:
        is_tainted: Whether this content is marked as tainted.
        source: Where the taint originated.
        sink: Where the taint is flowing to (if detected).
        propagation_path: Ordered list of surfaces/operations the taint flowed through.
        taint_id: Unique identifier for tracking this taint instance.
    """

    is_tainted: bool = False
    source: TaintSource = TaintSource.NONE
    sink: TaintSink = TaintSink.NONE
    propagation_path: list[str] = field(default_factory=list)
    taint_id: Optional[str] = None
    # How the taint→sink flow was established:
    #   "value"   — the tainted *content* was found inside the tool parameters (true information
    #               flow; high confidence, robust to over/under-blocking).
    #   "session" — a taint is active in the session and the sink is dangerous, but the specific
    #               value was not matched (coarse, presence-based — legacy behavior).
    #   "retired" — the taint is in scope but capacity pressure released its content, so a value
    #               match can no longer be proven either way. Scored as tainted deliberately: an
    #               unprovable flow from an untrusted source must fail closed, because the
    #               alternative is reporting clean on a flow we merely stopped tracking.
    #   "none"    — no taint.
    match: str = "none"

    @property
    def is_dangerous_flow(self) -> bool:
        """True if tainted content is flowing into a dangerous sink."""
        return (
            self.is_tainted
            and self.sink != TaintSink.NONE
            and self.sink != TaintSink.AGENT_INSTRUCTION  # agent instructions are always watched
        )

    def to_dict(self) -> dict:
        return {
            "is_tainted": self.is_tainted,
            "source": self.source.value,
            "sink": self.sink.value,
            "propagation_path": self.propagation_path,
            "taint_id": self.taint_id,
            "match": self.match,
            "is_dangerous_flow": self.is_dangerous_flow,
        }


# ---------------------------------------------------------------------------
# ThreatResult
# ---------------------------------------------------------------------------


@dataclass
class ThreatResult:
    """
    Result of a Jataayu guard evaluation.

    Attributes:
        threat_level: Overall severity of detected threat.
        threat_types: List of specific threat categories detected.
        risk_score: Float 0.0–1.0 representing overall risk.
        original_text: The text that was evaluated.
        sanitized_text: Cleaned/rewritten text (if applicable).
        explanation: Human-readable explanation of findings.
        surface: The surface context (e.g., "github-issue", "group-chat").
        blocked: Whether the content was fully blocked.
        matched_patterns: List of regex patterns that matched (inbound).
        trigger_spans: Metadata-only rule match spans (rule_id, threat_type,
            view, start, end, score) — never contains matched text or payloads.
        llm_used: Whether the LLM slow path was invoked.
        taint: Taint tracking state for Clinejection flow analysis.
    """

    threat_level: ThreatLevel
    threat_types: list[ThreatType] = field(default_factory=list)
    risk_score: float = 0.0
    original_text: str = ""
    sanitized_text: Optional[str] = None
    explanation: str = ""
    surface: str = "unknown"
    blocked: bool = False
    matched_patterns: list[str] = field(default_factory=list)
    trigger_spans: list[dict] = field(default_factory=list)
    llm_used: bool = False
    taint: TaintState = field(default_factory=TaintState)

    @property
    def is_safe(self) -> bool:
        """True if the content is safe to process/send."""
        if self.taint.is_tainted and self.taint.is_dangerous_flow:
            return False
        return self.threat_level in (ThreatLevel.CLEAN, ThreatLevel.LOW)

    @property
    def redacted(self) -> Optional[str]:
        """Alias for sanitized_text — the cleaned/redacted version of the content."""
        return self.sanitized_text

    @property
    def output_text(self) -> Optional[str]:
        """Returns sanitized_text if available, otherwise original_text (when safe)."""
        if self.blocked:
            return None
        return self.sanitized_text if self.sanitized_text else self.original_text

    def to_dict(self) -> dict:
        d = {
            "threat_level": self.threat_level.value,
            "threat_types": [t.value for t in self.threat_types],
            "risk_score": self.risk_score,
            "is_safe": self.is_safe,
            "blocked": self.blocked,
            "explanation": self.explanation,
            "surface": self.surface,
            "llm_used": self.llm_used,
            "matched_patterns": self.matched_patterns,
            "trigger_spans": self.trigger_spans,
        }
        if self.taint.is_tainted:
            d["taint"] = self.taint.to_dict()
        return d

    def __repr__(self) -> str:
        types_str = ", ".join(t.value for t in self.threat_types) or "none"
        taint_str = f", tainted_from={self.taint.source.value}" if self.taint.is_tainted else ""
        return (
            f"ThreatResult(level={self.threat_level.value}, "
            f"score={self.risk_score:.2f}, "
            f"types=[{types_str}], "
            f"surface={self.surface!r}"
            f"{taint_str})"
        )
