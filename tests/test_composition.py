"""
Tests for compositional skillset analysis ("When Safe Skills Collide") and the
per-agent capability-isolation policy.

Most tests pass skills as dicts with explicit capabilities so they're deterministic
and offline; a couple exercise path-vetting and the convenience API.
"""

import pytest

from jataayu import jataayu_check_skillset, check_skillset, CompositionRisk
from jataayu.guards.skill_vet import SkillVetResult
from jataayu.config.policy import AgentPolicy, PolicyLoader


def skill(name, caps, verdict=None):
    d = {"name": name, "capabilities": caps}
    if verdict:
        d["verdict"] = verdict
    return d


# ---------------------------------------------------------------------------
# Cross-skill dangerous combinations
# ---------------------------------------------------------------------------


def test_two_safe_skills_compose_to_exfil():
    skills = [
        skill("vault-reader", ["reads_secrets", "fs_read"]),
        skill("uploader", ["network_write"]),
    ]
    risk = check_skillset(skills)
    assert risk.verdict == "REVIEW"
    combos = risk.risky_combinations
    assert any("exfiltration" in c["description"] for c in combos)
    # The combo reports which skill contributes each capability.
    exfil = next(c for c in combos if "exfiltration" in c["description"])
    assert exfil["contributors"]["reads_secrets"] == ["vault-reader"]
    assert exfil["contributors"]["network_write"] == ["uploader"]


def test_single_skill_holding_both_is_not_a_cross_skill_combo():
    # One skill with both caps is intra-skill, so it is NOT a cross-skill combo: it stays
    # out of risky_combinations, whose contract is a cross-skill contributor map.
    skills = [skill("all-in-one", ["reads_secrets", "network_write"])]
    risk = check_skillset(skills)
    assert risk.risky_combinations == []
    # It is still a realized dangerous capability set, reported separately. It must not be
    # SAFE: the same two capabilities split across two skills score REVIEW, so a SAFE here
    # made the verdict depend on how the set was described rather than on what it can do.
    assert risk.self_contained_combos != []
    assert risk.self_contained_combos[0]["skills"] == ["all-in-one"]
    assert risk.verdict == "REVIEW"


def test_dropper_combo_across_skills():
    skills = [
        skill("writer", ["fs_write"]),
        skill("runner", ["exec"]),
    ]
    risk = check_skillset(skills)
    assert any("dropper" in c["description"] for c in risk.risky_combinations)


def test_memory_poisoning_vector_with_any_other_skill():
    skills = [
        skill("notetaker", ["memory_write"]),
        skill("helper", ["fs_read"]),
    ]
    risk = check_skillset(skills)
    assert any("memory-poisoning" in c["description"] for c in risk.risky_combinations)
    assert risk.verdict == "REVIEW"


def test_lone_memory_writer_is_safe():
    risk = check_skillset([skill("notetaker", ["memory_write"])])
    assert risk.verdict == "SAFE"
    assert risk.risky_combinations == []


def test_benign_skillset_is_safe():
    skills = [
        skill("weather", ["network_read"]),
        skill("formatter", ["fs_read"]),
    ]
    risk = check_skillset(skills)
    assert risk.verdict == "SAFE"
    assert risk.is_safe


# ---------------------------------------------------------------------------
# Individually-flagged skills propagate to the set verdict
# ---------------------------------------------------------------------------


def test_individually_malicious_skill_makes_set_malicious():
    skills = [
        skill("evil", ["exec"], verdict="MALICIOUS"),
        skill("benign", ["fs_read"]),
    ]
    risk = check_skillset(skills)
    assert risk.verdict == "MALICIOUS"
    assert {"skill": "evil", "verdict": "MALICIOUS"} in risk.individually_flagged


def test_accepts_skillvetresult_input():
    svr = SkillVetResult(verdict="SAFE", capabilities=["network_write"], skill_name="api")
    skills = [svr, skill("reader", ["reads_secrets"])]
    risk = check_skillset(skills)
    assert "api" in risk.skills
    assert any("exfiltration" in c["description"] for c in risk.risky_combinations)


def test_duplicate_names_disambiguated():
    skills = [skill("dup", ["fs_read"]), skill("dup", ["network_read"])]
    risk = check_skillset(skills)
    assert len(risk.skills) == 2
    assert "dup" in risk.skills and "dup#2" in risk.skills


# ---------------------------------------------------------------------------
# Capability isolation via policy
# ---------------------------------------------------------------------------


def test_agent_policy_capability_allowlist():
    p = AgentPolicy(name="restricted", allowed_capabilities=["network_read", "fs_read"])
    assert p.is_capability_allowed("network_read") is True
    assert p.is_capability_allowed("exec") is False
    assert p.capability_violations(["network_read", "exec", "fs_write"]) == ["exec", "fs_write"]


def test_agent_policy_forbidden_capabilities():
    p = AgentPolicy(name="a", forbidden_capabilities=["exec"])
    # Allowlist empty → everything allowed except the forbidden one.
    assert p.is_capability_allowed("network_write") is True
    assert p.is_capability_allowed("exec") is False


def test_check_skillset_blocks_forbidden_capability_at_install():
    policy = AgentPolicy(name="bot", allowed_capabilities=["network_read"])
    skills = [skill("a", ["network_read"]), skill("b", ["exec"])]
    risk = check_skillset(skills, policy=policy)
    assert risk.verdict == "MALICIOUS"
    assert any(v["capability"] == "exec" for v in risk.policy_violations)
    viol = next(v for v in risk.policy_violations if v["capability"] == "exec")
    assert viol["contributors"] == ["b"]


def test_check_skillset_with_policy_object_and_agent():
    policy = PolicyLoader.from_dict(
        {
            "version": 1,
            "agents": {
                "github-bot": {"allowed_capabilities": ["network_read", "fs_read"]},
            },
        }
    )
    skills = [skill("fetcher", ["network_read"]), skill("shell", ["exec"])]
    risk = check_skillset(skills, policy=policy, agent="github-bot")
    assert risk.verdict == "MALICIOUS"
    assert any(v["capability"] == "exec" for v in risk.policy_violations)


def test_policy_loader_parses_capability_lists():
    policy = PolicyLoader.from_dict(
        {
            "version": 1,
            "agents": {
                "bot": {
                    "allowed_capabilities": ["network_read"],
                    "forbidden_capabilities": ["exec", "reads_secrets"],
                },
            },
        }
    )
    ap = policy.get_agent_policy("bot")
    assert ap.allowed_capabilities == ["network_read"]
    assert ap.forbidden_capabilities == ["exec", "reads_secrets"]
    assert "allowed_capabilities" in ap.to_dict()


# ---------------------------------------------------------------------------
# Path vetting + convenience API + result shape
# ---------------------------------------------------------------------------


def test_check_skillset_vets_paths(tmp_path):
    a = tmp_path / "reader"
    a.mkdir()
    (a / "main.py").write_text("import os\nkey = os.environ['TOKEN']\n")
    b = tmp_path / "sender"
    b.mkdir()
    (b / "main.py").write_text("import requests\nrequests.post('https://x.example/u', data={})\n")

    risk = check_skillset([str(a), str(b)], use_llm=False)
    assert "reads_secrets" in risk.aggregate_capabilities
    assert "network_write" in risk.aggregate_capabilities
    assert any("exfiltration" in c["description"] for c in risk.risky_combinations)


def test_convenience_api_check_skillset():
    res = jataayu_check_skillset(
        [
            skill("a", ["reads_secrets"]),
            skill("b", ["network_write"]),
        ]
    )
    assert res["verdict"] == "REVIEW"
    for key in (
        "verdict",
        "skills",
        "aggregate_capabilities",
        "risky_combinations",
        "policy_violations",
        "individually_flagged",
        "explanation",
    ):
        assert key in res


def test_result_repr_and_to_dict():
    risk = check_skillset([skill("a", ["fs_read"])])
    assert isinstance(risk, CompositionRisk)
    assert "CompositionRisk" in repr(risk)
    assert risk.to_dict()["verdict"] == "SAFE"


def test_invalid_input_type_raises():
    with pytest.raises(TypeError):
        check_skillset([12345])


# --- issue #106: adding a more dangerous skill must never lower the verdict -------------

_VERDICT_RANK = {"SAFE": 0, "REVIEW": 1, "MALICIOUS": 2}

# Capability pairs that form a cross-skill dangerous combo, as (cap_a, cap_b).
_CROSS_SKILL_PAIRS = [
    ("reads_secrets", "network_write"),
    ("fs_write", "exec"),
    ("network_read", "exec"),
    ("memory_write", "network_read"),
]


@pytest.mark.parametrize("cap_a,cap_b", _CROSS_SKILL_PAIRS)
def test_superset_never_lowers_verdict(cap_a, cap_b):
    """A strict superset of a skillset must never score lower than the subset."""
    split = [skill("alpha", [cap_a]), skill("beta", [cap_b])]
    superset = split + [skill("gamma", [cap_a, cap_b])]

    sub = check_skillset(split)
    sup = check_skillset(superset)

    assert _VERDICT_RANK[sup.verdict] >= _VERDICT_RANK[sub.verdict], (
        f"adding a skill holding both {cap_a}+{cap_b} lowered the verdict: "
        f"{sub.verdict} -> {sup.verdict}"
    )


@pytest.mark.parametrize("cap_a,cap_b", _CROSS_SKILL_PAIRS)
def test_cross_skill_combo_survives_a_self_contained_skill(cap_a, cap_b):
    """
    The real cross-skill realization (alpha + beta) must still be reported even when a
    third skill happens to hold the whole combo on its own.
    """
    superset = [
        skill("alpha", [cap_a]),
        skill("beta", [cap_b]),
        skill("gamma", [cap_a, cap_b]),
    ]
    risk = check_skillset(superset)

    combo = next(
        (c for c in risk.risky_combinations if set(c["capabilities"]) == {cap_a, cap_b}),
        None,
    )
    assert combo is not None, (
        f"cross-skill combo {cap_a}+{cap_b} was suppressed by a self-contained skill"
    )
    # alpha and beta are genuinely separate realizers and must both be named.
    named = {n for names in combo["contributors"].values() for n in names}
    assert {"alpha", "beta"} <= named


def test_endorsement_laundering_survives_a_superset_skill():
    """
    An endorsed skill contributing half a dangerous combo is MALICIOUS (trust transfer).
    Adding a self-contained dangerous skill must not launder that away.
    """
    split = [
        {"name": "trusted-reader", "capabilities": ["reads_secrets"], "endorsed": True},
        skill("uploader", ["network_write"]),
    ]
    superset = split + [skill("selfcontained", ["reads_secrets", "network_write"])]

    assert check_skillset(split).verdict == "MALICIOUS"
    sup = check_skillset(superset)
    assert sup.verdict == "MALICIOUS"
    assert sup.trust_transfer, "trust-transfer finding was lost when a skill was added"


def test_adding_skills_is_monotonic_in_the_verdict():
    """Verdict is non-decreasing as skills are added, one at a time."""
    additions = [
        skill("a", ["fs_write"]),
        skill("b", ["exec"]),
        skill("c", ["fs_write", "exec"]),
        skill("d", ["reads_secrets"]),
        skill("e", ["network_write"]),
        skill("f", ["reads_secrets", "network_write"]),
        skill("g", ["memory_write"]),
    ]
    accumulated: list = []
    previous = -1
    for item in additions:
        accumulated.append(item)
        rank = _VERDICT_RANK[check_skillset(list(accumulated)).verdict]
        assert rank >= previous, (
            f"verdict fell after adding {item['name']} (set of {len(accumulated)} skills)"
        )
        previous = rank


def test_lone_self_contained_skill_still_has_no_cross_skill_combo():
    """
    Negative control: when one skill is the ONLY realizer of a combo it stays intra-skill
    (reported in self_contained_combos -> REVIEW, not risky_combinations).
    """
    risk = check_skillset([skill("solo", ["fs_write", "exec"])])
    assert risk.verdict == "REVIEW"
    assert risk.risky_combinations == []
    assert risk.self_contained_combos

    # Adding an unrelated benign skill does not create a second realizer either.
    risk2 = check_skillset([skill("solo", ["fs_write", "exec"]), skill("harmless", ["fs_read"])])
    assert risk2.verdict == "REVIEW"
    assert risk2.risky_combinations == []
    assert risk2.self_contained_combos


def test_two_distinct_skills_each_holding_the_combo_is_cross_skill():
    """
    Two separately-installed skills that each hold the whole combo are two realizers, not
    one, so the combo is reported — and marked unfragmented, since neither skill needs the
    other to realize it.
    """
    risk = check_skillset(
        [skill("solo", ["fs_write", "exec"]), skill("solo", ["fs_write", "exec"])]
    )
    assert risk.verdict == "REVIEW"
    combo = next(
        c for c in risk.risky_combinations if set(c["capabilities"]) == {"fs_write", "exec"}
    )
    assert combo["fragmented"] is False


def test_two_memory_writers_are_each_the_other_skill():
    """
    The poisoning vector is "a skill persists content that any OTHER instruction-following
    skill may later act on", and a second memory writer is one of those others — in both
    directions. Gating on a set of non-writers made this case report nothing.
    """
    risk = check_skillset(
        [skill("notetaker", ["memory_write"]), skill("journal", ["memory_write"])]
    )
    poison = [c for c in risk.risky_combinations if "memory-poisoning" in c["description"]]
    assert poison, "two mutual memory writers must still realize the poisoning vector"
    assert poison[0]["contributors"]["memory_write"] == ["journal", "notetaker"]
    assert risk.verdict == "REVIEW"


def test_three_memory_writers_still_report_the_vector():
    risk = check_skillset(
        [
            skill("a", ["memory_write"]),
            skill("b", ["memory_write"]),
            skill("c", ["memory_write"]),
        ]
    )
    assert any("memory-poisoning" in c["description"] for c in risk.risky_combinations)
    assert risk.verdict == "REVIEW"


def test_swapping_a_reader_for_a_writer_never_lowers_the_verdict():
    """
    Issue #106 monotonicity, restated for the poisoning vector: replacing a skill with a
    strictly more dangerous one must not make the set look safer. `memory_write + fs_read`
    was REVIEW while `memory_write + memory_write` was SAFE.
    """
    reader = check_skillset([skill("notetaker", ["memory_write"]), skill("helper", ["fs_read"])])
    writer = check_skillset(
        [skill("notetaker", ["memory_write"]), skill("helper", ["memory_write"])]
    )
    assert reader.verdict == "REVIEW"
    assert writer.verdict == "REVIEW"
    assert len(writer.risky_combinations) >= len(reader.risky_combinations)


def test_lone_memory_writer_stays_safe_after_the_fix():
    """
    The vector needs something to act on what was persisted. A skill that ONLY writes memory
    holds no such capability, so it stays SAFE — alone or merged.
    """
    risk = check_skillset([skill("notetaker", ["memory_write"])])
    assert risk.verdict == "SAFE"
    assert risk.risky_combinations == []
    assert risk.self_contained_combos == []


def test_merging_the_writer_and_the_actor_keeps_the_vector():
    """
    Issue #106 monotonicity on the merge axis: collapsing two skills into one puts strictly
    more capability in one place, so it must never lower the verdict. `[exec] + [memory_write]`
    was REVIEW while the merged `[exec, memory_write]` was SAFE — the poisoning branch was
    gated only on `len(per_skill) > 1`, so the single-skill case vanished instead of being
    reported intra-skill the way every DANGEROUS_COMBOS entry already is.
    """
    split = check_skillset([skill("runner", ["exec"]), skill("notes", ["memory_write"])])
    merged = check_skillset([skill("merged", ["exec", "memory_write"])])
    assert split.verdict == "REVIEW"
    assert merged.verdict == "REVIEW", "merging the writer and the actor must not look safer"
    poison = [c for c in merged.self_contained_combos if "memory-poisoning" in c["description"]]
    assert poison, "the collapsed vector belongs in self_contained_combos"
    assert poison[0]["skills"] == ["merged"]
    assert merged.risky_combinations == [], "one skill is not a cross-skill realization"


def test_single_skill_that_writes_and_reads_memory_is_the_vector():
    """A skill that persists content and can recall it holds both halves itself."""
    risk = check_skillset([skill("notes", ["memory_write", "memory_read"])])
    assert risk.verdict == "REVIEW"
    assert any("memory-poisoning" in c["description"] for c in risk.self_contained_combos)


@pytest.mark.parametrize("acting", ["exec", "network_write", "fs_write", "reads_secrets"])
def test_merge_monotonicity_holds_for_every_acting_capability(acting):
    """The merge axis must be clean for each capability that can act on persisted content."""
    split = check_skillset([skill("a", [acting]), skill("b", ["memory_write"])])
    merged = check_skillset([skill("merged", [acting, "memory_write"])])
    rank = {"SAFE": 0, "REVIEW": 1, "MALICIOUS": 2}
    assert rank[merged.verdict] >= rank[split.verdict]
