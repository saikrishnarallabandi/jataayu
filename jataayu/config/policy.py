"""
Jataayu YAML Policy Configuration
===================================
Loads per-agent policy from YAML: outbound privacy rosters, capability
isolation, and effect-boundary settings. Surface profiles are NOT loaded from
here — they are a fixed table in jataayu/surfaces/profiles.py (SURFACE_PROFILES).

This file documents EVERY key the format accepts, and the format accepts nothing else
that a guard does not read. The accepted set is _RECOGNIZED_AGENT_KEYS and anything
outside it is rejected at load: a key with a known replacement gets a message naming the
real source of truth (_DEAD_KEYS), and any other unknown key — a typo, typically — is
refused with the nearest accepted key named. The failure mode being designed out:
writing `block_threshold: 0.3` or `forbidden_capabilties: [shell]`, loading clean, and
changing nothing.

Policy File Format (jataayu-policy.yml):
-----------------------------------------
version: 1                       # must be 1; see SUPPORTED_POLICY_VERSIONS

# Global defaults. Every key an agent block accepts may be written here, and an agent
# that omits the key inherits this value — as does a call naming no agent (agent=None).
# Naming an agent this file does not define raises UnknownAgentError; it does not
# quietly fall back here, because a typo would then shed every restriction.
defaults:
  check_credentials: true
  check_high_entropy: false
  protected_names: []
  internal_codenames: []

# Per-agent policies (identified by agent name/ID)
agents:
  coding-agent:
    # Protected names for outbound guard
    protected_names: []
    # Credential checking
    check_credentials: true
    disabled_cred_rules: []
    # Capability isolation — what this agent's installed skills may collectively do.
    # allowed_capabilities (allowlist; empty = all allowed) and forbidden_capabilities
    # are enforced by jataayu_check_skillset() at install time. Capability tags:
    # exec, fs_read, fs_write, network_read, network_write, reads_secrets,
    # memory_read, memory_write.
    allowed_capabilities: [fs_read, network_read]
    forbidden_capabilities: [exec]

  prod-agent:
    # Effect-boundary behaviour (see jataayu.guards.effect_boundary).
    mode: observe                  # "enforce" (block) | "observe" (measure, don't block)
    strict_unknown_tools: false    # require approval for untrusted calls to unknown names
    tool_effects:                  # your own tool inventory — overrides the classifier
      jira.create_issue: network
      internal.run_playbook: shell
      db.query: read

  github-bot:
    protected_names: ["Alice Smith", "Bob Jones"]
    # Internal codenames — blocked on every surface. Ships empty; these are yours to supply.
    internal_codenames: ["Bluebird", "Redwood"]
    # To-market product codenames — allowed on github/public, held on social surfaces.
    gtm_codenames: ["Skylark"]
    check_credentials: true

  whatsapp-assistant:
    protected_names: ["Alice", "Bob", "Carol"]
    check_credentials: false

There is deliberately no top-level `surfaces:` block, no per-agent `surface_overrides:`
and no `allowed_surfaces:`. Surface behaviour is a fixed table in
jataayu/surfaces/profiles.py (SURFACE_PROFILES) — the guards read it directly and read
nothing here. Writing any of the three raises at load rather than being ignored.

Guard thresholds (use_llm, llm_threshold, block_threshold) are likewise not
policy-settable: they are constructor/keyword arguments on the guard, and this loader
rejects them rather than parsing values no guard would consult. Both groups may become
policy-settable later; until then the loader says so instead of pretending.

Usage:
    policy = load_policy("jataayu-policy.yml")
    agent_policy = policy.get_agent_policy("github-bot")

    # Capability isolation
    agent_policy.capability_violations(["exec", "fs_read"])

    # Outbound guard config
    privacy_cfg = agent_policy.to_privacy_config()

The outbound privacy keys (protected_names, internal_codenames, gtm_codenames,
check_credentials, disabled_cred_rules, check_high_entropy) are reached from the public
API without loading anything yourself:

    from jataayu import jataayu_check_outbound
    jataayu_check_outbound(draft, surface="discord-channel",
                           policy_file="jataayu-policy.yml", agent="github-bot")
"""

from __future__ import annotations

import copy
import difflib
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from jataayu.core.errors import UnknownAgentError

_logger = logging.getLogger("jataayu")

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class AgentPolicy:
    """
    Policy for a specific agent instance.

    Attributes:
        name: Agent identifier.
        protected_names: Names that OutboundGuard must never emit.
        internal_codenames: Internal codenames OutboundGuard must never emit on any surface.
        gtm_codenames: To-market product codenames — allowed on github/public surfaces only.
        check_credentials: Whether OutboundGuard should scan for credentials.
        disabled_cred_rules: Credential rule IDs to disable (e.g. CRED_004).
        check_high_entropy: Enable high-entropy string detection.
        mode: "enforce" (block) or "observe" (measure only — decisions are reported
            but not enforced). Default "enforce".
        tool_effects: Tool name → EffectClass value ("read", "shell", ...). Your own
            tool inventory; overrides the built-in name classifier.
        strict_unknown_tools: Require approval for untrusted calls to tool names the
            classifier does not recognize. Default False.

    There is deliberately no `extra` bag. It was a producer with no consumer — written
    at parse time, read by no guard and no test — and its only effect was to make an
    unrecognized key look handled. The loader now refuses such a key; see
    _RECOGNIZED_AGENT_KEYS.
    """

    name: str
    protected_names: list[str] = field(default_factory=list)
    internal_codenames: list[str] = field(default_factory=list)
    gtm_codenames: list[str] = field(default_factory=list)
    check_credentials: bool = True
    disabled_cred_rules: list[str] = field(default_factory=list)
    check_high_entropy: bool = False
    allowed_capabilities: list[str] = field(default_factory=list)
    forbidden_capabilities: list[str] = field(default_factory=list)
    mode: str = "enforce"
    tool_effects: dict[str, str] = field(default_factory=dict)
    strict_unknown_tools: bool = False

    def is_capability_allowed(self, capability: str) -> bool:
        """
        Check if a capability is permitted for this agent (capability isolation).

        A capability is forbidden if it appears in `forbidden_capabilities`, or if
        `allowed_capabilities` is non-empty and does not contain it (allowlist mode).
        """
        if capability in self.forbidden_capabilities:
            return False
        if self.allowed_capabilities:
            return capability in self.allowed_capabilities
        return True

    def capability_violations(self, capabilities) -> list[str]:
        """Return the subset of `capabilities` this agent's policy forbids."""
        return sorted(c for c in set(capabilities) if not self.is_capability_allowed(c))

    def to_privacy_config(self):
        """
        Convert this agent policy to an OutboundGuard PrivacyConfig.

        use_llm / llm_threshold / block_threshold are left at PrivacyConfig's own
        defaults: they are not policy-settable (see _DEAD_KEYS), so there is nothing
        here to carry.

        The lists are copied on the way out. `_string_list` copies at *parse*, which
        stops two agents from sharing one `defaults:` list, but this method is one of
        the two boundaries that docstring names: a PrivacyConfig handed to an
        OutboundGuard that mutated `protected_names` would edit the live policy, and a
        name dropped from that list stops being redacted for every later call.

        Returns:
            PrivacyConfig instance configured from this policy.
        """
        from jataayu.guards.outbound import PrivacyConfig

        return PrivacyConfig(
            protected_names=list(self.protected_names),
            internal_codenames=list(self.internal_codenames),
            gtm_codenames=list(self.gtm_codenames),
            check_credentials=self.check_credentials,
            disabled_cred_rules=list(self.disabled_cred_rules),
            check_high_entropy=self.check_high_entropy,
        )

    def to_dict(self) -> dict:
        """Export this agent policy as a plain dict of *copies*.

        Every mutable value is copied for the reason `_string_list` gives: this is the
        other boundary it names. Returning the live lists let a caller that serialises,
        diffs or edits the export silently rewrite enforcement —
        `to_dict()["forbidden_capabilities"].clear()` un-forbids every capability, and
        `to_dict()["protected_names"].remove(name)` un-redacts a person.
        """
        return {
            "name": self.name,
            "protected_names": list(self.protected_names),
            "internal_codenames": list(self.internal_codenames),
            "gtm_codenames": list(self.gtm_codenames),
            "check_credentials": self.check_credentials,
            "disabled_cred_rules": list(self.disabled_cred_rules),
            # Emitted because omitting it fails OPEN. Every other security field is
            # exported, so an export/reload reads as lossless; this one silently fell
            # back to its False default, turning high-entropy scanning off on a policy
            # that had switched it on — no error, no warning, and nothing in
            # policy_fingerprint, which is built from parsed fields.
            "check_high_entropy": self.check_high_entropy,
            "allowed_capabilities": list(self.allowed_capabilities),
            "forbidden_capabilities": list(self.forbidden_capabilities),
            "mode": self.mode,
            "tool_effects": dict(self.tool_effects),
            "strict_unknown_tools": self.strict_unknown_tools,
        }


VALID_MODES = ("enforce", "observe")


_SECTION_NOUNS = {
    "agents": "agent names",
    "defaults": "settings",
}


def _reject_surfaces_block(raw: dict, where: str = "") -> None:
    """Reject a `surfaces:` block rather than parsing one nothing reads.

    The block was documented and parsed into Policy.global_surface_overrides, but no
    guard ever consulted it: InboundGuard resolves a surface through
    JataayuEngine.get_surface_profile(), which reads the fixed SURFACE_PROFILES table
    directly. A user could set risk_multiplier: 0.001 on github-issue, load clean, and
    change nothing. Failing at load is the same posture the rest of this loader takes.
    """
    if "surfaces" in raw:
        prefix = f"{where}: " if where else ""
        raise ValueError(
            f"{prefix}surfaces: surface profiles are not policy-tunable. They are a "
            f"fixed table in jataayu/surfaces/profiles.py (SURFACE_PROFILES), which is "
            f"the only thing the guards read — a `surfaces:` block here would be "
            f"silently ignored. Remove it. Per-surface tuning may become "
            f"policy-configurable later."
        )


# Keys this format used to accept, parse into AgentPolicy, and hand to no guard.
#
# Each was documented in the example file and reachable on the dataclass, so a user who
# wrote `block_threshold: 0.3` believed they had tightened a security threshold. Nothing
# read it: the outbound path pins its thresholds in jataayu/api.py::_outbound_config, the
# inbound path resolves a surface through the fixed SURFACE_PROFILES table, and no guard
# ever consulted allowed_surfaces or surface_overrides at all. Accepting a key silently is
# strictly worse than refusing it — the refusal is at least visible. Values are the
# actionable half of the message; _DEAD_KEY_SUFFIX carries the rest.
_DEAD_KEYS = {
    "block_threshold": (
        "the block threshold is a constructor argument on the guard, not policy: "
        "OutboundGuard(PrivacyConfig(block_threshold=...)), "
        "SkillVetGuard(block_threshold=...), MCPGateway(block_threshold=...). "
        "jataayu_check_outbound() pins its own and would ignore this value"
    ),
    "llm_threshold": (
        "the LLM escalation threshold is a constructor argument on the guard, not "
        "policy: InboundGuard(llm_threshold=...), "
        "OutboundGuard(PrivacyConfig(llm_threshold=...)), MCPGateway(llm_threshold=...)"
    ),
    "use_llm": (
        "the LLM slow path is a keyword argument at the call site, not policy: "
        "jataayu_check_inbound(..., use_llm=True), jataayu_check_outbound(..., "
        "use_llm=True), or InboundGuard(use_llm=...). A policy file must not be able to "
        "switch on a network call"
    ),
    "allowed_surfaces": (
        "no guard reads a per-agent surface allowlist. Surface behaviour comes from the "
        "fixed table in jataayu/surfaces/profiles.py (SURFACE_PROFILES). Gate on the "
        "surface at your own call site, or use allowed_capabilities / "
        "forbidden_capabilities, which jataayu_check_skillset() and "
        "jataayu_authorize_action() do enforce"
    ),
    "surface_overrides": (
        "per-surface tuning is not policy-settable. Its threshold keys "
        "(block_threshold, llm_threshold, use_llm) are constructor arguments on the "
        "guard, and its profile keys (trust_level, inbound_strict, outbound_strict, "
        "risk_multiplier) are the fixed table in jataayu/surfaces/profiles.py"
    ),
}

_DEAD_KEY_SUFFIX = (
    "Remove the key. It may become policy-settable later; until then the loader raises "
    "rather than accept a value no guard reads."
)


# Every key an agent block (and, by inheritance, a `defaults:` block) accepts. This is
# the complement of _DEAD_KEYS and the thing that makes the module docstring's "the
# format accepts nothing else that a guard does not read" true for ALL keys rather than
# for the five hand-listed ones.
#
# _DEAD_KEYS covers keys that USED to parse and are now refused with a specific pointer
# at their real source of truth. It cannot cover a key nobody thought of — a typo. A
# near-miss of a security key is the dangerous case: `forbidden_capabilties: [shell]`,
# one dropped `i`, used to load clean and leave forbidden_capabilities == [], so an
# operator who had written a shell prohibition got no prohibition, no exception, no
# warning and no audit trace (policy_fingerprint is built from parsed fields, so a key
# that never parsed cannot appear in it). Three of the four measured typos failed OPEN.
#
# Kept as a module constant rather than inlined at the parse site so the completeness
# test can pin it against the dataclass: a field added to AgentPolicy without a row here
# would be rejected as unknown, which is the opposite failure and just as silent.
_RECOGNIZED_AGENT_KEYS = frozenset(
    {
        "protected_names",
        "internal_codenames",
        "gtm_codenames",
        "check_credentials",
        "disabled_cred_rules",
        "check_high_entropy",
        "allowed_capabilities",
        "forbidden_capabilities",
        "mode",
        "tool_effects",
        "strict_unknown_tools",
    }
)


def _reject_dead_keys(cfg: dict, where: str, *, agent_name: str | None = None) -> None:
    """Reject any key no guard reads: the five with a known replacement, and the rest.

    Two classes, one posture. A key in _DEAD_KEYS gets its specific message naming the
    constructor argument or table that replaced it. Any other unrecognized key is a typo
    or an invention, and is refused with the nearest recognized key named — the loader
    already holds the recognized set, so it can say `forbidden_capabilties` →
    `forbidden_capabilities` rather than only that something is wrong.

    Accepting an unknown key silently is strictly worse than refusing it: the refusal is
    at least visible, and the operator who typo'd a denylist key believes a prohibition
    is in force that was never parsed.

    `name` is the one key that is neither: it is not a setting a guard reads, but it IS
    what AgentPolicy.to_dict() emits to identify the agent, so refusing it outright makes
    this library's own export unloadable — Policy.to_dict() -> YAML -> load_policy() is a
    documented boundary, and get_agent_policy() runs a dict back through _parse_agent().
    A round trip must survive. It is accepted ONLY in an agent block, and only where it
    repeats that block's own key: a value CONTRADICTING the key is refused, because
    silently preferring one of two disagreeing names would attach a policy to an agent the
    file does not name — the same enforcement-you-did-not-write failure the rest of this
    function exists to prevent.

    `agent_name` is keyword-only and has no usable default on purpose. The `defaults:`
    block calls this with none, and a `name:` there names nobody — defaults apply to every
    agent — so it must keep being refused as unrecognized. Inferring "agent block" from
    the absence of a name would make that hole reopen silently, which is how the key got
    missed in the first place.
    """
    for key in cfg:
        if key in _DEAD_KEYS:
            raise ValueError(f"{where}: {key}: {_DEAD_KEYS[key]}. {_DEAD_KEY_SUFFIX}")
        if key == "name" and agent_name is not None:
            declared = cfg["name"]
            if declared != agent_name:
                raise ValueError(
                    f"{where}: name: {declared!r} contradicts the agent block's own key "
                    f"{agent_name!r}. The block key is the agent's identity; a `name:` "
                    f"inside it is accepted only when it repeats that key, because "
                    f"preferring either one would bind this policy to an agent the file "
                    f"does not name."
                )
            continue
        if key not in _RECOGNIZED_AGENT_KEYS:
            near = difflib.get_close_matches(str(key), sorted(_RECOGNIZED_AGENT_KEYS), n=1)
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"{where}: {key!r}: no guard reads this key, so the loader refuses it "
                f"rather than parse a value nothing would enforce.{hint} "
                f"Accepted keys: {', '.join(sorted(_RECOGNIZED_AGENT_KEYS))}."
            )


# The only `version:` this loader understands. An unknown version means the file was
# written against a format this build does not implement, and every key in it is a guess
# — which is the same silent-no-op failure _DEAD_KEYS exists to prevent, one level up.
SUPPORTED_POLICY_VERSIONS = (1,)


def _parse_version(raw: dict, where: str = "") -> int:
    """Validate `version:`, which used to be stored and never compared to anything."""
    version = raw.get("version", 1)
    # bool is an int subclass and 1.0 == 1, so neither `version: true` nor `version: 1.0`
    # may pass on equality alone.
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version not in SUPPORTED_POLICY_VERSIONS
    ):
        prefix = f"{where}: " if where else ""
        raise ValueError(
            f"{prefix}version: unsupported policy version {version!r} — this build understands "
            f"{list(SUPPORTED_POLICY_VERSIONS)}. Upgrade Jataayu, or write "
            f"`version: {SUPPORTED_POLICY_VERSIONS[-1]}`."
        )
    return version


def _mapping_section(raw: dict, key: str, where: str = "") -> dict:
    """The body of a top-level policy section, checked to be a mapping.

    An empty body (`agents:` with nothing under it) parses as None, not {}.

    from_dir() merges `agents:`/`surfaces:` out of every file BEFORE from_dict() ever
    sees them, so a check that lives only in from_dict() cannot cover the from_dir path.
    Both entry points route through here for exactly that reason: this is the third
    review round to find these two loaders diverging on the same section keys.
    """
    value = raw.get(key) or {}
    if not isinstance(value, dict):
        prefix = f"{where}: " if where else ""
        raise ValueError(
            f"{prefix}{key}: expected a mapping of {_SECTION_NOUNS[key]}, got "
            f"{type(value).__name__}"
        )
    return value


def require_bool(value: Any, where: str, key: str) -> bool:
    """Reject a non-bool where a bool is required, rather than coercing it.

    bool("false") is True, so a quoted YAML scalar turns the switch ON. For
    strict_unknown_tools that fails CLOSED (more approval gating than was asked for —
    surprising, not dangerous); for capture_content it fails OPEN, recording tool
    params the operator asked it not to keep. Either way the config silently means
    something other than what was written, which is what this loader exists to prevent.

    int is rejected too: `strict_unknown_tools: 1` is not a bool, and accepting it
    reopens the same guess-what-they-meant hole one type over.
    """
    if not isinstance(value, bool):
        raise ValueError(
            f"{where}: {key} must be true or false, got {type(value).__name__} {value!r}"
        )
    return value


def _string_list(value: Any, where: str, key: str) -> list[str]:
    """Coerce a policy list field to a fresh list of str, rejecting a bare scalar.

    `forbidden_capabilities: exec` is a YAML scalar, and list("exec") is
    ['e','x','e','c'] — which forbids nothing and fails OPEN. Rejecting at parse
    is the only place that catches it; by the time it reaches
    is_capability_allowed() it is indistinguishable from an empty policy.

    Elements are checked for the same reason one level down: `[1, 2]` clears the
    container check, but every consumer compares against a str, so it matches nothing.
    Note YAML 1.1 folds `[on, off]` to booleans, which is exactly this case.

    The returned list is always a copy, so an aliased `defaults:` list cannot let one
    agent's mutation poison every agent sharing it.

    That copy is *parse-time only* and does not by itself keep the promise at the
    module boundary: to_dict() and to_privacy_config() hand these lists onward, and
    until they copied too, a caller mutating the export rewrote the live policy. Each
    of those methods now copies on the way out — see their docstrings. Keep both: this
    one isolates agents from each other, theirs isolate callers from the policy.
    """
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(
            f"{where}: {key} must be a list, got {type(value).__name__} {value!r} — "
            f"write it as a YAML sequence (e.g. {key}: [{value!r}])"
        )
    items = list(value)
    for item in items:
        if not isinstance(item, str):
            raise ValueError(
                f"{where}: {key} entries must be strings, got "
                f'{type(item).__name__} {item!r} — quote it (e.g. {key}: ["{item}"])'
            )
    return items


# Every list field an agent block inherits from `defaults:`. get_agent_policy()'s
# unknown-agent fallback and _parse_agent() both resolve these, so the defaults block
# is a config path in its own right and is validated at parse time.
#
# EVERY list field in _parse_agent is on this tuple, and every bool field is on the one
# below. That is the rule, not a coincidence: `protected_names` and `disabled_cred_rules`
# were resolved off the agent block alone while the docs, the example file and the sibling
# keys in the same `defaults:` block all said otherwise, so a roster written in `defaults:`
# reached the wire unredacted. Adding a field here is part of adding it to _parse_agent.
_INHERITED_LIST_KEYS = (
    "allowed_capabilities",
    "forbidden_capabilities",
    "internal_codenames",
    "gtm_codenames",
    "protected_names",
    "disabled_cred_rules",
)

# Every bool field an agent block inherits from `defaults:`. All of them go through
# require_bool on both paths — `check_credentials: 0` silently switching off the whole
# credential scan is the exact coercion this loader exists to reject.
_INHERITED_BOOL_KEYS = (
    "strict_unknown_tools",
    "check_credentials",
    "check_high_entropy",
)


def _validate_effect_fields(
    mode: Any, tool_effects: Any, where: str, mode_where: Optional[str] = None
) -> None:
    """Reject an unparseable mode / tool_effects block, naming the offending key.

    This is a trust boundary: `mode: obseve` silently enforcing, or
    `tool_effects: {x: shel}` silently ignored, is how a security config fails open.

    `where` names the block `tool_effects` came from. `mode_where` names the block that
    supplied `mode`, which since tool_effects began inheriting per key is not always the
    same one: a single call can be checking `defaults:`' inventory against an agent's
    own `mode`. It defaults to `where` so existing single-block callers are unchanged.
    """
    from jataayu.guards.effect_boundary import EffectClass

    if mode not in VALID_MODES:
        raise ValueError(
            f"{mode_where or where}: invalid mode {mode!r} — expected one of {list(VALID_MODES)}"
        )
    if not isinstance(tool_effects, dict):
        raise ValueError(
            f"{where}: tool_effects must be a mapping, got {type(tool_effects).__name__}"
        )
    # 'none' is excluded: mapping a tool to EffectClass.NONE bypasses all provenance-based
    # denials and forbidden_capabilities checks (no capability tag, not in any effect set).
    valid = {e.value for e in EffectClass if e is not EffectClass.NONE}
    for tool, effect in tool_effects.items():
        if effect not in valid:
            raise ValueError(
                f"{where}: tool_effects[{tool!r}] has invalid effect {effect!r} — "
                f"expected one of {sorted(valid)}"
            )


def _validate_defaults(defaults: dict, where: str) -> None:
    """Validate a `defaults:` block.

    The defaults block feeds get_agent_policy()'s fallback for unknown agents, so it is
    a config path in its own right and gets the same validation as an agent block —
    unconditionally, not only when some agent block happens to omit the key. Otherwise
    a defaults-only policy parses clean and raises from get_agent_policy() on every
    authorization request instead.

    from_dir() keeps only the FIRST file's defaults, so a check that lives only in
    from_dict() never sees a later file's block: a dead key there was dropped before
    validation and the operator got silence. Both entry points call this for that
    reason — the same divergence _mapping_section() exists to prevent for
    `agents:`/`surfaces:`, one section over.
    """
    _reject_dead_keys(defaults, where)
    _validate_effect_fields(
        defaults.get("mode", "enforce"),
        defaults.get("tool_effects", {}) or {},
        where,
    )
    for key in _INHERITED_LIST_KEYS:
        _string_list(defaults.get(key), where, key)
    for key in _INHERITED_BOOL_KEYS:
        if key in defaults:
            require_bool(defaults[key], where, key)


@dataclass
class Policy:
    """
    Root policy object — contains all agent and surface policies.

    Attributes:
        version: Policy format version — validated against SUPPORTED_POLICY_VERSIONS
            at load, so an unknown one raises rather than being stored and ignored.
        agents: Dict of agent_name → AgentPolicy.
        global_surface_overrides: Always empty — the loader rejects a `surfaces:` block.
            Kept so get_surface_profile()/to_dict() keep their shape; see
            _reject_surfaces_block.
        defaults: Global defaults applied to all agents.
        source_path: Path to the YAML file this was loaded from (if any).
    """

    version: int = 1
    agents: dict[str, AgentPolicy] = field(default_factory=dict)
    global_surface_overrides: dict[str, dict] = field(default_factory=dict)
    defaults: dict[str, Any] = field(default_factory=dict)
    source_path: Optional[str] = None

    def get_agent_policy(self, agent_name: str) -> AgentPolicy:
        """
        Get the policy for the named agent, or the `defaults:`-only policy for "".

        Args:
            agent_name: Agent identifier (as defined in policy YAML), or "" to ask
                        for the `defaults:` block explicitly.

        Returns:
            AgentPolicy.

        Raises:
            UnknownAgentError: `agent_name` is non-empty and the file does not define
                it. Naming an agent asserts it exists; a name that does not resolve
                means the restrictions the caller believes are in force are not.
        """
        if agent_name in self.agents:
            return self.agents[agent_name]

        # A named-but-undefined agent is a caller error, and the unsafe direction is the
        # default: `defaults:` is a floor, so the typo sheds every restriction the named
        # agent carried and (with no `defaults:` block at all) every restriction period.
        # Same posture as _DEAD_KEYS and SUPPORTED_POLICY_VERSIONS above — this loader
        # raises rather than serve a policy that looks valid and constrains nothing.
        if agent_name:
            known = ", ".join(sorted(self.agents)) or "(none)"
            raise UnknownAgentError(
                f"agent {agent_name!r} is not defined in "
                f"{self.source_path or 'the policy'}. Defined agents: {known}. "
                f"Pass agent=None to run on the `defaults:` block deliberately."
            )

        # agent="" / None — the documented "run on defaults" request. An agent with an
        # empty config block IS a defaults-only agent, so parse one rather than
        # re-deriving the inheritance here. Hand-listing the inherited fields twice has
        # now diverged twice (capability lists, then the codename lists), and each
        # divergence meant the defaults path silently switched off the half of the
        # `defaults:` block that denies.
        return PolicyLoader._parse_agent(agent_name, {}, self.defaults)

    def get_surface_profile(self, surface: str) -> dict:
        """
        Get the effective surface profile, merging global overrides with built-in profiles.

        Args:
            surface: Surface name (e.g. "github-issue").

        Returns:
            Profile dict — starts from built-in SURFACE_PROFILES, then applies overrides.
        """
        from jataayu.core.normalize import normalize_surface
        from jataayu.surfaces.profiles import SURFACE_PROFILES

        # Start with built-in profile
        profile = dict(
            SURFACE_PROFILES.get(
                normalize_surface(surface),
                {
                    "trust_level": "medium",
                    "inbound_strict": True,
                    "outbound_strict": False,
                    "risk_multiplier": 1.0,
                },
            )
        )

        # Apply global surface overrides from policy
        if surface in self.global_surface_overrides:
            profile.update(self.global_surface_overrides[surface])

        return profile

    def list_agents(self) -> list[str]:
        """Return list of agent names defined in this policy."""
        return list(self.agents.keys())

    def to_dict(self) -> dict:
        """Export the whole policy as a plain dict of copies.

        `defaults` and `global_surface_overrides` are deep-copied, not `dict()`-copied:
        their *values* are the lists `_string_list` guards, so a shallow copy still
        hands out the live `defaults["protected_names"]`. AgentPolicy.to_dict() already
        copies each agent's own fields.
        """
        return {
            "version": self.version,
            "defaults": copy.deepcopy(self.defaults),
            "agents": {k: v.to_dict() for k, v in self.agents.items()},
            "global_surface_overrides": copy.deepcopy(self.global_surface_overrides),
        }


# ---------------------------------------------------------------------------
# Policy loader
# ---------------------------------------------------------------------------


class PolicyLoader:
    """
    Loads Jataayu policy from YAML files.

    Supports:
    - Single YAML file: PolicyLoader.from_file("jataayu-policy.yml")
    - Directory of YAML files: PolicyLoader.from_dir("policy/")
    - Dict (e.g., from tests): PolicyLoader.from_dict({"version": 1, ...})
    - Environment variable: JATAAYU_POLICY_FILE

    Graceful degradation: if PyYAML is not installed, loads from a simple
    built-in default policy instead of raising.
    """

    @staticmethod
    def from_file(path: str | Path) -> Policy:
        """Load policy from a YAML file."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        raw = PolicyLoader._load_yaml(str(path))
        return PolicyLoader.from_dict(raw, source_path=str(path))

    @staticmethod
    def from_dir(directory: str | Path) -> Policy:
        """Load and merge all *.yml / *.yaml policy files from a directory.

        **Merge semantics** (important for security overlays):

        - **Agents** — last file wins, per agent, as a *complete replacement*.
          A second file that defines ``prod-agent:`` with only ``mode: observe``
          discards every setting from the first file (``tool_effects``,
          ``forbidden_capabilities``, etc.) and replaces the whole entry.
          The intended pattern is one authoritative file per agent; use separate
          agent names if you need compositional overrides, or a single file.
          A ``WARNING`` is logged when an agent key is defined in more than one
          file so the replacement is never silent.
        - **Surfaces** — same last-file-wins, full replacement per surface key.
        - **Defaults** — first file wins; subsequent ``defaults:`` blocks are
          ignored.  Prefix the defaults file ``00-defaults.yml`` to make this
          predictable.  An ignored block is still **validated** (so a dead or
          malformed key in it raises, naming the file, rather than being dropped
          unread) and logs a ``WARNING`` saying it had no effect.
        """
        directory = Path(directory)
        if not directory.is_dir():
            raise NotADirectoryError(f"Not a directory: {directory}")

        merged: dict[str, Any] = {"version": 1, "agents": {}}
        defaults_source = ""
        for yaml_file in sorted(directory.glob("*.y*ml")):
            raw = PolicyLoader._load_yaml(str(yaml_file))
            if not isinstance(raw, dict):
                raise ValueError(
                    f"{yaml_file}: policy must be a mapping at the top level, got "
                    f"{type(raw).__name__}"
                )
            _reject_surfaces_block(raw, str(yaml_file))
            # Per file: the merged dict below carries a synthesized version, so a bad
            # one in an individual file would never reach from_dict()'s check.
            _parse_version(raw, str(yaml_file))
            for agent, cfg in _mapping_section(raw, "agents", str(yaml_file)).items():
                if agent in merged["agents"]:
                    _logger.warning(
                        "Policy directory %s: agent %r is defined in multiple files — "
                        "%s replaces the earlier definition completely. "
                        "Security settings from the earlier file (tool_effects, "
                        "forbidden_capabilities, etc.) are discarded.",
                        directory,
                        agent,
                        yaml_file.name,
                    )
                merged["agents"][agent] = cfg
            # First file's defaults win, but every block is validated where it was
            # written: from_dict() only ever sees the winner, so a dead or malformed
            # key in a later block would be dropped before any check ran.
            if "defaults" in raw:
                block = _mapping_section(raw, "defaults", str(yaml_file))
                _validate_defaults(block, f"{yaml_file}: defaults")
                if "defaults" in merged:
                    _logger.warning(
                        "Policy directory %s: %s defines defaults: that are IGNORED — "
                        "%s was loaded first and its defaults win. Merge them into that "
                        "file, or rename so the authoritative defaults sort first "
                        "(e.g. 00-defaults.yml).",
                        directory,
                        yaml_file.name,
                        defaults_source,
                    )
                else:
                    merged["defaults"] = block
                    defaults_source = yaml_file.name

        return PolicyLoader.from_dict(merged, source_path=str(directory))

    @staticmethod
    def from_env() -> Optional[Policy]:
        """Load from JATAAYU_POLICY_FILE env var if set."""
        path = os.environ.get("JATAAYU_POLICY_FILE")
        if not path:
            return None
        return PolicyLoader.from_file(path)

    @staticmethod
    def from_dict(raw: dict, source_path: Optional[str] = None) -> Policy:
        """Parse a policy dict (already loaded from YAML) into a Policy object."""
        if not isinstance(raw, dict):
            raise ValueError(f"policy must be a mapping at the top level, got {type(raw).__name__}")
        _reject_surfaces_block(raw)
        version = _parse_version(raw)
        defaults = _mapping_section(raw, "defaults")
        _validate_defaults(defaults, "defaults")

        agents: dict[str, AgentPolicy] = {}
        for agent_name, agent_cfg in _mapping_section(raw, "agents").items():
            if not isinstance(agent_cfg, dict):
                raise ValueError(
                    f"agents.{agent_name}: expected a mapping of settings, got "
                    f"{type(agent_cfg).__name__} — an agent key with an empty body "
                    f"configures nothing"
                )
            agents[agent_name] = PolicyLoader._parse_agent(agent_name, agent_cfg, defaults)

        return Policy(
            version=version,
            agents=agents,
            defaults=defaults,
            source_path=source_path,
        )

    @staticmethod
    def _parse_agent(name: str, cfg: dict, defaults: dict) -> AgentPolicy:
        """Parse an agent config dict into an AgentPolicy.

        Every field inherits from `defaults:` when the agent block omits it.
        """
        _reject_dead_keys(cfg, f"agents.{name}", agent_name=name)

        def inherited_list(key: str) -> list[str]:
            """Resolve a list field from the agent block, else `defaults:`, naming whichever
            one is malformed. Both paths go through the same coercion so they cannot diverge."""
            if key in cfg:
                return _string_list(cfg[key], f"agents.{name}", key)
            return _string_list(defaults.get(key), "defaults", key)

        def inherited_bool(key: str, default: bool) -> bool:
            """inherited_list() for a bool field, naming whichever block is malformed."""
            if key in cfg:
                return require_bool(cfg[key], f"agents.{name}", key)
            if key in defaults:
                return require_bool(defaults[key], "defaults", key)
            return default

        mode = cfg.get("mode", defaults.get("mode", "enforce"))
        # tool_effects INHERITS PER KEY, like every other field on this dataclass — it
        # does not replace. `defaults:` is the org's tool inventory and an agent block
        # names its own local tools; a whole-value override meant that adding one local
        # tool silently dropped every classification the org had declared, downgrading a
        # tool declared `shell` in `defaults:` to the name classifier's guess (READ,
        # recognized=False) for that agent alone. That is the same failure mode the
        # _INHERITED_LIST_KEYS comment above describes, in the one field excluded from
        # the completeness test that enforces it, because it is a dict rather than a list.
        #
        # Validate BEFORE merging, each block naming itself: dict() on a list raises its
        # own opaque ValueError, and a bad value in `defaults:` must not be blamed on the
        # agent that merely inherited it.
        # `mode` is a single scalar, so it belongs to whichever block actually supplied
        # it — an empty cfg is the defaults-only fallback from get_agent_policy().
        mode_where = f"agents.{name}" if "mode" in cfg else "defaults"
        default_effects = defaults.get("tool_effects") or {}
        _validate_effect_fields(mode, default_effects, "defaults", mode_where=mode_where)
        tool_effects = dict(default_effects)
        if "tool_effects" in cfg:
            agent_effects = cfg.get("tool_effects") or {}
            _validate_effect_fields(
                mode, agent_effects, f"agents.{name}" if cfg else "defaults", mode_where=mode_where
            )
            # Agent wins per key: a local re-classification of an inventory tool is a
            # deliberate narrowing, and EffectBoundary's kwarg merge has the same posture.
            tool_effects.update(agent_effects)

        return AgentPolicy(
            name=name,
            protected_names=inherited_list("protected_names"),
            internal_codenames=inherited_list("internal_codenames"),
            gtm_codenames=inherited_list("gtm_codenames"),
            check_credentials=inherited_bool("check_credentials", True),
            disabled_cred_rules=inherited_list("disabled_cred_rules"),
            check_high_entropy=inherited_bool("check_high_entropy", False),
            allowed_capabilities=inherited_list("allowed_capabilities"),
            forbidden_capabilities=inherited_list("forbidden_capabilities"),
            mode=mode,
            tool_effects=tool_effects,
            strict_unknown_tools=inherited_bool("strict_unknown_tools", False),
        )

    @staticmethod
    def _load_yaml(path: str) -> dict:
        """Load a YAML file, falling back to JSON if PyYAML is not available."""
        try:
            import yaml  # type: ignore[import]

            with open(path, "r") as f:
                return yaml.safe_load(f) or {}
        except ImportError:
            # Graceful degradation — try JSON
            import json

            try:
                with open(path, "r") as f:
                    return json.load(f)
            except Exception:
                raise ImportError(
                    "PyYAML is required to load .yml policy files. Install with: pip install pyyaml"
                )
        except Exception as e:
            raise ValueError(f"Failed to parse policy file {path!r}: {e}") from e


def load_policy(path: Optional[str | Path] = None) -> Policy:
    """
    Convenience function — load policy from file, directory, or env var.

    Priority:
    1. Explicit path argument (if provided)
    2. JATAAYU_POLICY_FILE environment variable
    3. Default built-in policy (safe defaults)

    Args:
        path: Path to a YAML policy file or directory.

    Returns:
        Policy object ready to use.
    """
    if path is not None:
        p = Path(path)
        if p.is_dir():
            return PolicyLoader.from_dir(p)
        return PolicyLoader.from_file(p)

    env_policy = PolicyLoader.from_env()
    if env_policy is not None:
        return env_policy

    # Return empty policy with safe defaults. Only policy-settable keys belong here:
    # get_agent_policy() runs this dict back through _parse_agent(), which rejects the
    # rest — a built-in default naming one would make load_policy() raise on itself.
    return Policy(
        version=1,
        defaults={
            "check_credentials": True,
            "check_high_entropy": False,
        },
    )
