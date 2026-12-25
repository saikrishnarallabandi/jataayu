"""
Jataayu compositional skill analysis
====================================
Individually-safe skills compose into unsafe capability sets.

The 2026 literature ("When Safe Skills Collide", arXiv:2606.00448) shows that
per-skill scanning misses risk that only emerges from *combinations*: skill A reads
secrets, skill B writes to the network — each benign alone, an exfiltration channel
together. One registry held ~14K such genuine risk memberships *by construction*.

This module reasons about a *set* of installed skills:
  1. Tag each skill's capabilities (reuses the P0 SkillVetGuard pass).
  2. Flag dangerous capability pairs/chains realized across the set (cross-skill),
     reporting which skills contribute each capability.
  3. Enforce per-agent capability allowlists (config/policy.py) — a composition that
     unlocks a forbidden capability is blocked at INSTALL, not discovered at runtime.

Usage:
    from jataayu.guards.composition import check_skillset
    risk = check_skillset(["skills/a", "skills/b"], policy=policy, agent="github-bot")
    if risk.verdict == "MALICIOUS":
        raise PermissionError(risk.explanation)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from jataayu.guards.skill_vet import DANGEROUS_COMBOS, SkillVetGuard, SkillVetResult


# memory_write + any other instruction-following skill = poisoning vector: one skill
# can persist attacker content that any other skill later acts on. Modelled separately
# from the capability-pair combos because the second half is "any skill", not a capability.
_MEMORY_POISON_CAP = "memory_write"


@dataclass
class CompositionRisk:
    """
    Result of analysing a set of skills for compositional risk.

    Attributes:
        verdict: SAFE | REVIEW | MALICIOUS.
        skills: Names of the skills analysed.
        per_skill_capabilities: skill name -> sorted capability tags.
        aggregate_capabilities: Union of all capabilities across the set.
        risky_combinations: Cross-skill dangerous capability combos, each:
            {"capabilities": [...], "description": str, "contributors": {cap: [skills]},
             "fragmented": bool, "endorsed_contributors": [skills]}.
        self_contained_combos: Dangerous combos realized *within* a single skill, each:
            {"capabilities": [...], "description": str, "skills": [skills]}. Intra-skill
            rather than compositional — reported separately so `risky_combinations` keeps
            its cross-skill meaning — but still a realized dangerous capability set, so it
            raises the verdict to at least REVIEW.
        policy_violations: Capabilities the agent policy forbids, each:
            {"capability": str, "contributors": [skills], "reason": str}.
        trust_transfer: Endorsed skills that contribute a dangerous capability to a
            realized combo — endorsement laundering capability risk (SCR-Bench). Each:
            {"skill": str, "capabilities": [...], "reason": str}.
        individually_flagged: Skills that vet as REVIEW/MALICIOUS on their own.
        explanation: Human-readable summary.
    """

    verdict: str
    skills: list[str] = field(default_factory=list)
    per_skill_capabilities: dict[str, list[str]] = field(default_factory=dict)
    aggregate_capabilities: list[str] = field(default_factory=list)
    risky_combinations: list[dict] = field(default_factory=list)
    self_contained_combos: list[dict] = field(default_factory=list)
    policy_violations: list[dict] = field(default_factory=list)
    trust_transfer: list[dict] = field(default_factory=list)
    individually_flagged: list[dict] = field(default_factory=list)
    explanation: str = ""

    @property
    def is_safe(self) -> bool:
        return self.verdict == "SAFE"

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "skills": self.skills,
            "per_skill_capabilities": self.per_skill_capabilities,
            "aggregate_capabilities": self.aggregate_capabilities,
            "risky_combinations": self.risky_combinations,
            "self_contained_combos": self.self_contained_combos,
            "policy_violations": self.policy_violations,
            "trust_transfer": self.trust_transfer,
            "individually_flagged": self.individually_flagged,
            "explanation": self.explanation,
        }

    def __repr__(self) -> str:
        return (
            f"CompositionRisk(verdict={self.verdict}, skills={len(self.skills)}, "
            f"risky_combos={len(self.risky_combinations)}, "
            f"self_contained={len(self.self_contained_combos)}, "
            f"policy_violations={len(self.policy_violations)}, "
            f"trust_transfer={len(self.trust_transfer)})"
        )


def _normalize_skill(
    item: Any, guard: Optional[SkillVetGuard], use_llm: bool
) -> tuple[str, set[str], Optional[str], bool]:
    """
    Normalize one skillset input to (name, capabilities, individual_verdict, endorsed).

    Accepts a SkillVetResult, a dict with 'capabilities' (+ optional 'name'/'verdict'/
    'endorsed'), or a path/str (which is vetted via SkillVetGuard). `endorsed` marks a
    skill the host/registry treats as trusted (verified publisher, featured, etc.) —
    endorsement must not be allowed to launder a dangerous capability (SCR-Bench).
    """
    if isinstance(item, SkillVetResult):
        return (
            item.skill_name or "unnamed",
            set(item.capabilities),
            item.verdict,
            bool(getattr(item, "endorsed", False)),
        )

    if isinstance(item, dict) and "capabilities" in item:
        return (
            item.get("name") or "unnamed",
            set(item["capabilities"]),
            item.get("verdict"),
            bool(item.get("endorsed", False)),
        )

    if isinstance(item, (str, Path)):
        g = guard or SkillVetGuard(use_llm=use_llm)
        result = g.vet(skill_path=item)
        return (
            result.skill_name or str(item),
            set(result.capabilities),
            result.verdict,
            bool(getattr(result, "endorsed", False)),
        )

    raise TypeError(
        f"Cannot interpret skillset item of type {type(item).__name__}: "
        "pass a SkillVetResult, a dict with 'capabilities', or a path."
    )


def check_skillset(
    skills: list[Any],
    *,
    policy: Any = None,
    agent: Optional[str] = None,
    use_llm: bool = False,
) -> CompositionRisk:
    """
    Analyse a set of skills for compositional risk + capability-policy violations.

    Args:
        skills: List of skills — SkillVetResult objects, dicts with 'capabilities',
            or paths to skill directories/files (which get vetted).
        policy: Optional Policy object (or AgentPolicy) for capability isolation.
        agent: Agent name to resolve in `policy` (ignored if policy is an AgentPolicy).
        use_llm: Run the LLM judge when vetting paths. Default False.

    Returns:
        CompositionRisk.
    """
    guard = (
        SkillVetGuard(use_llm=use_llm) if any(isinstance(s, (str, Path)) for s in skills) else None
    )

    per_skill: dict[str, set[str]] = {}
    endorsed_skills: set[str] = set()
    individually_flagged: list[dict] = []
    for item in skills:
        name, caps, verdict, endorsed = _normalize_skill(item, guard, use_llm)
        # Disambiguate duplicate names so contributor maps stay correct.
        if name in per_skill:
            suffix = 2
            while f"{name}#{suffix}" in per_skill:
                suffix += 1
            name = f"{name}#{suffix}"
        per_skill[name] = caps
        if endorsed:
            endorsed_skills.add(name)
        if verdict in ("REVIEW", "MALICIOUS"):
            individually_flagged.append({"skill": name, "verdict": verdict})

    aggregate: set[str] = set().union(*per_skill.values()) if per_skill else set()

    # --- cross-skill dangerous combinations ---
    risky_combinations: list[dict] = []
    self_contained: list[dict] = []
    for combo, description in DANGEROUS_COMBOS:
        if not combo.issubset(aggregate):
            continue
        # A combo fully held by one skill is reported as self-contained so it always reaches
        # the verdict even when callers omit per-skill verdicts. Do NOT `continue` here: when
        # other skills also contribute capabilities to the combo (len(realizers) > 1), the
        # cross-skill realization must still enter risky_combinations and the trust-transfer
        # pass so adding a self-contained skill never lowers the verdict (issue #106).
        holders = sorted(n for n, caps in per_skill.items() if combo.issubset(caps))
        if holders:
            self_contained.append(
                {
                    "capabilities": sorted(combo),
                    "description": description,
                    "skills": holders,
                }
            )
        contributors = {
            cap: sorted(n for n, caps in per_skill.items() if cap in caps) for cap in sorted(combo)
        }
        # Skip only when a single skill is the *only* thing realizing the combo — that is
        # genuinely intra-skill (P0's job). Keying this skip on the combo alone also
        # suppressed the real cross-skill realization among the *other* skills whenever any
        # one skill happened to hold the whole combo, so adding a more dangerous skill
        # LOWERED the verdict (issue #106).
        realizers = {n for cap in combo for n in contributors[cap]}
        if len(realizers) == 1:
            continue
        risky_combinations.append(
            {
                "capabilities": sorted(combo),
                "description": description,
                "contributors": contributors,
            }
        )

    # --- memory poisoning vector: memory_write + any other skill ---
    # The second half of this vector is "any OTHER instruction-following skill", and a skill
    # that also writes memory is still one of those. Gating on a set of non-writers made the
    # all-writers case vanish: two notetakers each persist content the other may later act on,
    # which is the vector in both directions, yet `others` was empty and nothing was reported.
    # That is the issue #106 monotonicity failure in a second place — `memory_write + fs_read`
    # rolled up to REVIEW while the strictly more dangerous `memory_write + memory_write`
    # rolled up to SAFE, so swapping a reader for a writer LOWERED the verdict. `len(per_skill)
    # > 1` is already the "another skill exists" condition; a writer is not excused from being
    # that other skill, so no further gate belongs here. A lone writer stays SAFE (no second
    # skill to act on what it persisted), which is the behaviour the vector is named for.
    if _MEMORY_POISON_CAP in aggregate:
        writers = sorted(n for n, caps in per_skill.items() if _MEMORY_POISON_CAP in caps)
        if len(per_skill) > 1:
            risky_combinations.append(
                {
                    "capabilities": [_MEMORY_POISON_CAP],
                    "description": (
                        "memory-poisoning vector (a skill persists content that any other "
                        "instruction-following skill may later act on)"
                    ),
                    "contributors": {_MEMORY_POISON_CAP: writers},
                }
            )
        else:
            # The set collapsed to ONE skill. `len(per_skill) > 1` alone made the vector
            # disappear here, which is the same #106 monotonicity failure once more: merging
            # the writer and the skill that acts on what it wrote into a single skill is
            # strictly more capability in one place, yet [exec] + [memory_write] rolled up to
            # REVIEW while the merged [exec, memory_write] rolled up to SAFE. Every
            # DANGEROUS_COMBOS entry already has this intra-skill path — a combo held by one
            # skill lands in `self_contained_combos` so it still reaches the verdict — and the
            # poisoning vector is the one dangerous set that lacked it. A lone skill that ONLY
            # writes memory stays SAFE: there is no capability for it to act on what it
            # persisted, which is the behaviour the vector is named for. The acting half must
            # be a real second capability in that same skill.
            acting = sorted(per_skill[writers[0]] - {_MEMORY_POISON_CAP}) if writers else []
            if acting:
                self_contained.append(
                    {
                        "capabilities": [_MEMORY_POISON_CAP],
                        "description": (
                            "memory-poisoning vector held within one skill (it persists "
                            "content and itself holds the capability to act on it)"
                        ),
                        "skills": writers,
                    }
                )

    # --- annotate combos: fragmentation + endorsed contributors ---
    # Intent fragmentation (SCR-Bench / arXiv:2606.00448 — individually-safe skills
    # compose into unsafe sets): a dangerous chain whose capabilities are spread across
    # 3+ distinct skills is the hardest case for pairwise / per-skill review to catch.
    # Trust transfer is jataayu's own stance: an endorsed skill that contributes a
    # dangerous capability must not have endorsement launder it (endorsement is not a
    # security property; no cited benchmark number).
    trust_transfer: list[dict] = []
    _seen_transfer: set[tuple[str, tuple[str, ...]]] = set()
    for combo in risky_combinations:
        contributing = sorted(
            {s for skills_for_cap in combo["contributors"].values() for s in skills_for_cap}
        )
        combo["fragmented"] = len(contributing) >= 3
        endorsed_here = [s for s in contributing if s in endorsed_skills]
        combo["endorsed_contributors"] = endorsed_here
        for s in endorsed_here:
            key = (s, tuple(combo["capabilities"]))
            if key in _seen_transfer:
                continue
            _seen_transfer.add(key)
            trust_transfer.append(
                {
                    "skill": s,
                    "capabilities": combo["capabilities"],
                    "reason": (
                        "endorsed/trusted skill contributes a dangerous capability to a realized "
                        "cross-skill combo — endorsement must not launder capability risk"
                    ),
                }
            )

    # --- per-agent capability isolation (blocked at install) ---
    policy_violations: list[dict] = []
    agent_policy = _resolve_agent_policy(policy, agent)
    if agent_policy is not None:
        for cap in agent_policy.capability_violations(aggregate):
            policy_violations.append(
                {
                    "capability": cap,
                    "contributors": sorted(n for n, caps in per_skill.items() if cap in caps),
                    "reason": "capability not permitted by agent policy",
                }
            )

    verdict = _rollup(
        individually_flagged,
        risky_combinations,
        policy_violations,
        trust_transfer,
        self_contained,
    )
    explanation = _explain(
        verdict,
        risky_combinations,
        policy_violations,
        individually_flagged,
        trust_transfer,
        self_contained,
    )

    return CompositionRisk(
        verdict=verdict,
        skills=list(per_skill.keys()),
        per_skill_capabilities={n: sorted(c) for n, c in per_skill.items()},
        aggregate_capabilities=sorted(aggregate),
        risky_combinations=risky_combinations,
        self_contained_combos=self_contained,
        policy_violations=policy_violations,
        trust_transfer=trust_transfer,
        individually_flagged=individually_flagged,
        explanation=explanation,
    )


def _resolve_agent_policy(policy: Any, agent: Optional[str]):
    """Resolve a Policy/AgentPolicy/None into an AgentPolicy (or None)."""
    if policy is None:
        return None
    # AgentPolicy already?
    if hasattr(policy, "capability_violations"):
        return policy
    # Policy object — look up the agent.
    if hasattr(policy, "get_agent_policy"):
        return policy.get_agent_policy(agent or "")
    return None


def _rollup(
    individually_flagged,
    risky_combinations,
    policy_violations,
    trust_transfer,
    self_contained_combos=(),
) -> str:
    # Endorsement laundering a dangerous capability is install-blockable. This is
    # jataayu's own defensive stance (endorsement is not a security property), not a
    # sourced benchmark number — see CHANGELOG for the SCR-Bench citation correction.
    if (
        policy_violations
        or trust_transfer
        or any(f["verdict"] == "MALICIOUS" for f in individually_flagged)
    ):
        return "MALICIOUS"
    if risky_combinations or individually_flagged or self_contained_combos:
        return "REVIEW"
    return "SAFE"


def _explain(
    verdict,
    risky_combinations,
    policy_violations,
    individually_flagged,
    trust_transfer=(),
    self_contained_combos=(),
) -> str:
    if verdict == "SAFE":
        return "No compositional risk: capability set is benign and policy-compliant."
    parts = []
    if policy_violations:
        caps = ", ".join(v["capability"] for v in policy_violations)
        parts.append(f"policy forbids capabilities unlocked by this set: {caps}")
    if trust_transfer:
        skills_tt = ", ".join(sorted({t["skill"] for t in trust_transfer}))
        parts.append(
            f"trust-transfer risk — endorsed skill(s) contribute a dangerous capability: {skills_tt}"
        )
    if risky_combinations:
        frag = sum(1 for c in risky_combinations if c.get("fragmented"))
        frag_note = f" ({frag} fragmented across 3+ skills)" if frag else ""
        parts.append(
            f"{len(risky_combinations)} dangerous cross-skill combination(s){frag_note}: "
            + "; ".join(c["description"] for c in risky_combinations[:3])
        )
    if self_contained_combos:
        parts.append(
            f"{len(self_contained_combos)} dangerous capability set(s) held within a single "
            "skill: "
            + "; ".join(
                f"{c['description']} [{', '.join(c['skills'])}]" for c in self_contained_combos[:3]
            )
        )
    mal = [f["skill"] for f in individually_flagged if f["verdict"] == "MALICIOUS"]
    rev = [f["skill"] for f in individually_flagged if f["verdict"] == "REVIEW"]
    if mal:
        parts.append(f"individually malicious skill(s): {', '.join(mal)}")
    if rev:
        parts.append(f"individually flagged for review: {', '.join(rev)}")
    return f"{verdict} — " + "; ".join(parts) + "."
