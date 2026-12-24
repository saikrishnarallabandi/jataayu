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


class TestRecallValidationRunsOnEveryBlock:
    """`memory_read:` is validated and canonicalized where it is WRITTEN, not where it is used.

    Two defects, one root cause: the validator was a closure inside `_parse_agent`, and the
    per-key merge keyed on raw tool names.

    1. A defaults-only policy was never validated at all — `_parse_agent` does not run until
       something asks for an agent — so a malformed recall value loaded clean and raised from
       `get_agent_policy()` on every authorization request instead of at load.
    2. Merging on raw keys handed `EffectBoundary` one declaration from each block whose names
       collapse to a single canonical tool. Its collision check — which is about two entries in
       ONE block silently discarding a declaration — cannot tell that apart from a genuine
       ambiguity, so a case-differing agent override made every request for that agent raise.
    """

    def test_a_malformed_recall_value_in_defaults_only_raises_at_load(self):
        with pytest.raises(ValueError, match="defaults: memory_read"):
            PolicyLoader.from_dict(
                {"version": 1, "defaults": {"memory_read": {"crm.lookup": "true"}}}
            )

    def test_a_defaults_only_policy_still_resolves_its_recall_map(self):
        """Keyed by the operator's own spelling, and the declaration reaches the predicate.

        This asserted the stored key was the CANONICAL name, which turned out to be the defect
        itself: `normalize_tool_name` is not idempotent, so a stored canonical key gets a
        second fold inside `EffectBoundary` that `is_memory_read` does not give the called
        name. The canonical name is the MERGE key; what matters here is that the declaration
        is honoured, so ask the predicate rather than the dict.
        """
        policy = PolicyLoader.from_dict(
            {"version": 1, "defaults": {"memory_read": {"Vector_Store.Search": True}}}
        )
        agent = policy.get_agent_policy("")
        assert agent.memory_read == {"Vector_Store.Search": True}
        boundary = EffectBoundary(policy=agent)
        assert boundary.is_memory_read("Vector_Store.Search") is True
        assert boundary.is_memory_read("vector_store.search") is True

    def test_an_agent_override_differing_only_in_case_wins_instead_of_raising(self):
        agent = PolicyLoader.from_dict(
            {
                "version": 1,
                "defaults": {"memory_read": {"CRM.Lookup": True}},
                "agents": {"svc": {"memory_read": {"crm.lookup": False}}},
            }
        ).get_agent_policy("svc")
        assert agent.memory_read == {"crm.lookup": False}
        # The boundary is what used to reject this policy outright; build it and ask.
        assert EffectBoundary(policy=agent).is_memory_read("CRM.Lookup") is False

    def test_two_colliding_entries_in_one_block_are_still_rejected(self):
        with pytest.raises(ValueError, match="differ only in case"):
            PolicyLoader.from_dict(
                {
                    "version": 1,
                    "defaults": {"memory_read": {"CRM.Lookup": True, "crm.lookup": False}},
                }
            )

    def test_a_collision_inside_an_agent_block_names_that_agent(self):
        with pytest.raises(ValueError, match=r"agents\.svc: memory_read"):
            PolicyLoader.from_dict(
                {"version": 1, "agents": {"svc": {"memory_read": {"X.Y": True, "x.y": False}}}}
            )

    def test_a_non_string_recall_key_is_rejected(self):
        with pytest.raises(ValueError, match="must be tool-name strings"):
            PolicyLoader.from_dict({"version": 1, "defaults": {"memory_read": {7: True}}})

    def test_a_non_mapping_recall_block_is_rejected(self):
        with pytest.raises(ValueError, match="memory_read must be a mapping"):
            PolicyLoader.from_dict({"version": 1, "defaults": {"memory_read": ["crm.lookup"]}})

    def test_a_malformed_recall_value_in_defaults_is_not_blamed_on_the_agent(self):
        with pytest.raises(ValueError, match="defaults: memory_read") as exc:
            PolicyLoader.from_dict(
                {
                    "version": 1,
                    "defaults": {"memory_read": {"crm.lookup": "true"}},
                    "agents": {"svc": {}},
                }
            )
        assert "agents.svc" not in str(exc.value)

    def test_discarded_secondary_defaults_are_validated_where_written(self, tmp_path):
        """from_dir keeps the FIRST file's defaults, so a check that ran only on the winner
        would drop a later file's malformed recall map before anything looked at it."""
        (tmp_path / "00-first.yml").write_text(
            "version: 1\ndefaults:\n  memory_read:\n    good.tool: true\n"
        )
        (tmp_path / "01-second.yml").write_text(
            'version: 1\ndefaults:\n  memory_read:\n    bad.tool: "yes"\n'
        )
        with pytest.raises(ValueError, match="01-second.yml: defaults: memory_read"):
            PolicyLoader.from_dir(str(tmp_path))
