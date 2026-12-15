"""`tool_effects` inherits from `defaults:` per key, like every other agent field.

Before this, `tool_effects` was the one field in `_parse_agent` resolved by a whole-value
override (`cfg.get(key, defaults.get(key))`) rather than by an `inherited_*` helper. An
agent block that declared a single local tool therefore replaced the entire `defaults:`
inventory, and a tool the org had declared `shell` fell through to the built-in name
classifier for that agent alone — returning READ with ``recognized=False``, which is also
what `strict_unknown_tools` keys off.

That is the exact failure the `_INHERITED_LIST_KEYS` comment in policy.py describes, in
the only field `test_every_list_field_on_agentpolicy_is_covered` skips, because it is a
dict rather than a list or bool.
"""

import pytest

from jataayu.config.policy import PolicyLoader
from jataayu.guards.effect_boundary import EffectBoundary, EffectClass

ORG_INVENTORY = {"internal.run_playbook": "shell", "vault.read": "secret_read"}


def _policy(agent_cfg, defaults=None):
    return PolicyLoader.from_dict(
        {
            "version": 1,
            "defaults": {"tool_effects": dict(ORG_INVENTORY), **(defaults or {})},
            "agents": {"svc": agent_cfg},
        }
    )


class TestToolEffectsInheritsPerKey:
    def test_an_agents_local_tool_does_not_drop_the_defaults_inventory(self):
        agent = _policy({"tool_effects": {"local.widget": "read"}}).get_agent_policy("svc")
        assert agent.tool_effects == {
            "internal.run_playbook": "shell",
            "vault.read": "secret_read",
            "local.widget": "read",
        }

    def test_an_inherited_shell_tool_still_classifies_as_shell(self):
        """The security consequence: the downgrade, not just the missing dict key."""
        agent = _policy({"tool_effects": {"local.widget": "read"}}).get_agent_policy("svc")
        effect, recognized = EffectBoundary(policy=agent)._classify("internal.run_playbook")
        assert effect is EffectClass.SHELL
        assert recognized is True

    def test_the_agent_block_wins_on_a_key_it_redeclares(self):
        agent = _policy({"tool_effects": {"internal.run_playbook": "read"}}).get_agent_policy("svc")
        assert agent.tool_effects["internal.run_playbook"] == "read"
        assert agent.tool_effects["vault.read"] == "secret_read"

    def test_an_agent_omitting_tool_effects_still_inherits_the_whole_inventory(self):
        agent = _policy({}).get_agent_policy("svc")
        assert agent.tool_effects == ORG_INVENTORY

    def test_an_empty_agent_tool_effects_block_inherits_rather_than_clearing(self):
        """`tool_effects: {}` parses as None/{} — it is an omission, not a reset."""
        for empty in ({}, None):
            agent = _policy({"tool_effects": empty}).get_agent_policy("svc")
            assert agent.tool_effects == ORG_INVENTORY

    def test_the_defaults_only_fallback_still_sees_the_inventory(self):
        policy = PolicyLoader.from_dict(
            {"version": 1, "defaults": {"tool_effects": dict(ORG_INVENTORY)}}
        )
        assert policy.get_agent_policy("").tool_effects == ORG_INVENTORY

    def test_no_agent_aliases_the_defaults_dict(self):
        """to_dict() hands these out past the module boundary; one agent's mutation
        must not poison `defaults:` or a sibling agent."""
        policy = PolicyLoader.from_dict(
            {
                "version": 1,
                "defaults": {"tool_effects": dict(ORG_INVENTORY)},
                "agents": {"a": {"tool_effects": {"x": "read"}}, "b": {}},
            }
        )
        policy.get_agent_policy("a").tool_effects["poison"] = "shell"
        assert "poison" not in policy.defaults["tool_effects"]
        assert "poison" not in policy.get_agent_policy("b").tool_effects


class TestBothBlocksAreStillValidated:
    def test_a_bad_effect_in_defaults_names_defaults(self):
        with pytest.raises(ValueError, match=r"defaults: tool_effects\['x'\]"):
            PolicyLoader.from_dict(
                {
                    "version": 1,
                    "defaults": {"tool_effects": {"x": "shel"}},
                    "agents": {"svc": {}},
                }
            )

    def test_a_bad_effect_in_defaults_is_not_blamed_on_an_inheriting_agent(self):
        """The agent merely inherits it; naming `agents.svc` would send the operator
        to a block that does not contain the typo."""
        with pytest.raises(ValueError, match=r"^defaults: tool_effects"):
            PolicyLoader.from_dict(
                {
                    "version": 1,
                    "defaults": {"tool_effects": {"x": "shel"}},
                    "agents": {"svc": {"tool_effects": {"y": "read"}}},
                }
            )

    def test_a_bad_effect_in_the_agent_block_names_that_agent(self):
        with pytest.raises(ValueError, match=r"agents\.svc: tool_effects\['y'\]"):
            _policy({"tool_effects": {"y": "shel"}})

    @pytest.mark.parametrize("bad", ["obseve", "ENFORCE", "", None, 1])
    def test_an_invalid_mode_on_the_agent_block_names_that_agent(self, bad):
        """`mode` is a scalar supplied by one block, so it is blamed on that block even
        though the same call now also checks the inherited `defaults:` inventory."""
        with pytest.raises(ValueError, match=r"agents\.svc: invalid mode"):
            _policy({"mode": bad})

    def test_an_invalid_mode_in_defaults_names_defaults(self):
        with pytest.raises(ValueError, match=r"defaults: invalid mode"):
            _policy({}, defaults={"mode": "obseve"})

    def test_a_non_mapping_tool_effects_is_still_rejected(self):
        with pytest.raises(ValueError, match="tool_effects must be a mapping"):
            _policy({"tool_effects": ["read"]})

    def test_none_is_still_rejected_in_either_block(self):
        with pytest.raises(ValueError, match=r"tool_effects\['bash'\]"):
            _policy({"tool_effects": {"bash": "none"}})
        with pytest.raises(ValueError, match=r"defaults: tool_effects\['bash'\]"):
            PolicyLoader.from_dict({"version": 1, "defaults": {"tool_effects": {"bash": "none"}}})


class TestTheCompletenessTestGapThatAllowedThis:
    def test_every_dict_field_has_its_own_per_key_inheritance_test(self):
        """`test_every_list_field_on_agentpolicy_is_covered` skips dict fields, so each one
        must carry its own per-key inheritance test. `tool_effects` has the suite above;
        `memory_read` (2026-12-15, issue #131) has TestMemoryReadInheritsPerKey below. A third
        dict field added without such a test must fail here.
        """
        import dataclasses

        from jataayu.config.policy import AgentPolicy

        blank = AgentPolicy(name="x")
        dicty = {
            f.name
            for f in dataclasses.fields(AgentPolicy)
            if f.name not in ("name", "extra") and isinstance(getattr(blank, f.name), dict)
        }
        assert dicty == {"tool_effects", "memory_read"}

    def test_every_inherited_field_resolves_from_defaults(self):
        """One assertion over every field, so the next field added to AgentPolicy
        cannot inherit on some paths and override on others without failing here."""
        import dataclasses

        from jataayu.config.policy import AgentPolicy

        blank = AgentPolicy(name="x")
        # Each dict field validates its own value type, so the probe cannot use one literal for
        # all of them: `memory_read` takes bools and rejects an effect-class string by design.
        # Keyed by field name rather than guessed, so a new dict field fails the completeness
        # test above (which names the field) instead of failing opaquely here on validation.
        dict_probe_values = {
            "tool_effects": {"org.tool": "shell"},
            "memory_read": {"org.tool": True},
        }
        defaults, probes = {}, {}
        for f in dataclasses.fields(AgentPolicy):
            if f.name in ("name", "extra", "mode"):
                continue
            value = getattr(blank, f.name)
            if isinstance(value, bool):
                defaults[f.name] = not value
                probes[f.name] = not value
            elif isinstance(value, dict):
                probe = dict_probe_values[f.name]
                defaults[f.name] = dict(probe)
                probes[f.name] = dict(probe)
            elif isinstance(value, list):
                defaults[f.name] = ["sentinel"]
                probes[f.name] = ["sentinel"]

        agent = PolicyLoader.from_dict(
            {"version": 1, "defaults": defaults, "agents": {"svc": {}}}
        ).get_agent_policy("svc")
        for field_name, expected in probes.items():
            got = getattr(agent, field_name)
            assert got == expected, f"{field_name} did not inherit from defaults:"
            if isinstance(expected, (list, dict)):
                assert got is not defaults[field_name], f"{field_name} aliases defaults:"
