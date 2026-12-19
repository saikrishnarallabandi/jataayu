"""`_string_list` promises "the returned list is always a copy" and names the harm:
to_dict() and to_privacy_config() "hand these lists out past the module boundary".

The parse-time copy kept half of that. It stopped two agents sharing one `defaults:`
list, but both *named* exits handed out live references, so a caller that mutated the
export rewrote enforcement in place:

    policy.agents["a"].to_dict()["protected_names"].remove("Alice")   # Alice now leaks
    policy.agents["a"].to_dict()["forbidden_capabilities"].clear()    # exec now allowed

Measured before the fix: all 6 list fields aliased through AgentPolicy.to_dict(), all 4
through to_privacy_config(), and Policy.to_dict() aliased `defaults` outright — a
shallow copy there is not enough, because the lists are its *values*.

These tests assert the behaviour (a mutation of the export does not reach the policy),
not the implementation, so re-aliasing any one field fails by name.
"""

from __future__ import annotations

import pytest

from jataayu.config.policy import PolicyLoader

# Every list-valued field AgentPolicy.to_dict() exports.
LIST_FIELDS = [
    "protected_names",
    "internal_codenames",
    "gtm_codenames",
    "disabled_cred_rules",
    "allowed_capabilities",
    "forbidden_capabilities",
]

# The subset to_privacy_config() carries into the OutboundGuard.
PRIVACY_LIST_FIELDS = [
    "protected_names",
    "internal_codenames",
    "gtm_codenames",
    "disabled_cred_rules",
]


def _raw() -> dict:
    """A policy exercising every list field, with two agents inheriting defaults."""
    return {
        "version": 1,
        "defaults": {
            "protected_names": ["Alice", "Bob"],
            "internal_codenames": ["projectx"],
            "gtm_codenames": ["bluebird"],
            "disabled_cred_rules": ["CRED_004"],
            "allowed_capabilities": ["read"],
            "forbidden_capabilities": ["exec"],
            "tool_effects": {"send_email": "network"},
        },
        "agents": {"a1": {}, "a2": {}},
    }


@pytest.fixture
def policy():
    return PolicyLoader.from_dict(_raw())


# ---------------------------------------------------------------------------
# AgentPolicy.to_dict() — the first exit the docstring names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", LIST_FIELDS)
def test_agent_to_dict_list_is_not_aliased(policy, field):
    agent = policy.agents["a1"]
    exported = agent.to_dict()[field]
    assert exported is not getattr(agent, field), (
        f"to_dict()[{field!r}] is the live policy list; a caller mutating the export "
        f"rewrites enforcement"
    )


@pytest.mark.parametrize("field", LIST_FIELDS)
def test_agent_to_dict_mutation_does_not_reach_policy(policy, field):
    agent = policy.agents["a1"]
    before = list(getattr(agent, field))
    agent.to_dict()[field].append("POISONED")
    assert getattr(agent, field) == before, (
        f"appending to to_dict()[{field!r}] changed the live policy"
    )


def test_agent_to_dict_removal_does_not_unredact_a_name(policy):
    """The concrete harm: dropping a protected name from an export un-redacts it."""
    agent = policy.agents["a1"]
    agent.to_dict()["protected_names"].remove("Alice")
    assert "Alice" in agent.protected_names


def test_agent_to_dict_clear_does_not_unforbid_a_capability(policy):
    """The other direction: clearing the export must not un-forbid `exec`."""
    agent = policy.agents["a1"]
    agent.to_dict()["forbidden_capabilities"].clear()
    assert "exec" in agent.forbidden_capabilities
    assert not agent.is_capability_allowed("exec")


def test_agent_to_dict_tool_effects_mapping_is_copied(policy):
    """tool_effects is a dict on the same exit and aliased for the same reason."""
    agent = policy.agents["a1"]
    exported = agent.to_dict()["tool_effects"]
    assert exported is not agent.tool_effects
    exported["send_email"] = "none"
    assert agent.tool_effects.get("send_email") != "none"


# ---------------------------------------------------------------------------
# to_privacy_config() — the second exit, and the one with outbound consequences
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", PRIVACY_LIST_FIELDS)
def test_privacy_config_list_is_not_aliased(policy, field):
    agent = policy.agents["a1"]
    cfg = agent.to_privacy_config()
    assert getattr(cfg, field) is not getattr(agent, field), (
        f"PrivacyConfig.{field} aliases the policy; an OutboundGuard that mutated it "
        f"would edit policy for every later call"
    )


@pytest.mark.parametrize("field", PRIVACY_LIST_FIELDS)
def test_privacy_config_mutation_does_not_reach_policy(policy, field):
    agent = policy.agents["a1"]
    before = list(getattr(agent, field))
    getattr(agent.to_privacy_config(), field).append("POISONED")
    assert getattr(agent, field) == before


def test_privacy_config_values_still_carry_through(policy):
    """Copying must not drop the contents — the config still configures the guard."""
    cfg = policy.agents["a1"].to_privacy_config()
    assert cfg.protected_names == ["Alice", "Bob"]
    assert cfg.internal_codenames == ["projectx"]
    assert cfg.gtm_codenames == ["bluebird"]
    assert cfg.disabled_cred_rules == ["CRED_004"]
    assert cfg.check_credentials is True


# ---------------------------------------------------------------------------
# Policy.to_dict() — a shallow copy is NOT enough here
# ---------------------------------------------------------------------------


def test_policy_to_dict_defaults_is_not_aliased(policy):
    assert policy.to_dict()["defaults"] is not policy.defaults


def test_policy_to_dict_defaults_is_deep_copied(policy):
    """The lists are the *values* of `defaults`, so dict(self.defaults) still aliases."""
    exported = policy.to_dict()["defaults"]
    exported["protected_names"].append("TOP_POISON")
    assert "TOP_POISON" not in policy.defaults["protected_names"]


def test_policy_to_dict_nested_agent_lists_are_copied(policy):
    exported = policy.to_dict()
    exported["agents"]["a1"]["protected_names"].append("NESTED_POISON")
    assert "NESTED_POISON" not in policy.agents["a1"].protected_names


def test_policy_to_dict_round_trips(policy):
    """A copied export must still reload to an equivalent policy."""
    reloaded = PolicyLoader.from_dict(policy.to_dict())
    assert reloaded.agents["a1"].protected_names == policy.agents["a1"].protected_names
    assert reloaded.agents["a1"].forbidden_capabilities == (
        policy.agents["a1"].forbidden_capabilities
    )


# `check_high_entropy` is the one security field to_dict() left out, and leaving it out
# fails OPEN: the export reloads clean and scanning is off. Every other test here is
# about a mutation of the export reaching the policy; this one is about the export not
# carrying the setting at all — which the round-trip test above cannot see, because it
# compares only the two list fields.
BOOL_SECURITY_FIELDS = [
    ("check_high_entropy", True),
    ("check_credentials", False),
    ("strict_unknown_tools", True),
]


@pytest.mark.parametrize("field,non_default", BOOL_SECURITY_FIELDS)
def test_a_bool_security_field_survives_a_round_trip(field, non_default):
    """A setting flipped off its default must come back set, not silently revert."""
    raw = _raw()
    raw["agents"]["a1"] = {field: non_default}
    policy = PolicyLoader.from_dict(raw)
    assert getattr(policy.agents["a1"], field) == non_default, "fixture did not apply the setting"

    reloaded = PolicyLoader.from_dict(policy.to_dict())
    assert getattr(reloaded.agents["a1"], field) == non_default, (
        f"{field} was set to {non_default!r} but came back "
        f"{getattr(reloaded.agents['a1'], field)!r}: to_dict() does not export it, so an "
        f"export/reload silently reverts it to the default"
    )


# ---------------------------------------------------------------------------
# Negative controls — the parse-time copy this fix must not regress
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", LIST_FIELDS)
def test_two_agents_do_not_share_one_defaults_list(policy, field):
    """`_string_list`'s own guarantee: agents inheriting a default don't alias it."""
    assert getattr(policy.agents["a1"], field) is not getattr(policy.agents["a2"], field)


@pytest.mark.parametrize("field", LIST_FIELDS)
def test_mutating_one_agent_does_not_poison_another(policy, field):
    before = list(getattr(policy.agents["a2"], field))
    getattr(policy.agents["a1"], field).append("CROSS_POISON")
    assert getattr(policy.agents["a2"], field) == before


def test_raw_input_list_is_not_aliased_by_the_loader():
    """Mutating the dict passed to from_dict() must not change the loaded policy."""
    raw = _raw()
    names = raw["defaults"]["protected_names"]
    loaded = PolicyLoader.from_dict(raw)
    names.append("AFTER_LOAD")
    assert "AFTER_LOAD" not in loaded.agents["a1"].protected_names


def test_scalar_fields_are_unaffected(policy):
    """Only mutable containers needed copying; scalars must still export as-is."""
    exported = policy.agents["a1"].to_dict()
    assert exported["name"] == "a1"
    assert exported["check_credentials"] is True
    assert exported["mode"] == policy.agents["a1"].mode
    assert exported["strict_unknown_tools"] == policy.agents["a1"].strict_unknown_tools


def test_export_contents_are_equal_even_though_identity_differs(policy):
    """A copy, not a substitute: equal by value on every list field."""
    agent = policy.agents["a1"]
    exported = agent.to_dict()
    for field in LIST_FIELDS:
        assert exported[field] == getattr(agent, field)
