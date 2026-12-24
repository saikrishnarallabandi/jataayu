"""The loader must refuse EVERY key no guard reads, not only the five it knows by name.

`jataayu/config/policy.py`'s module docstring claims the format "accepts nothing else that
a guard does not read". That held for the five keys hand-listed in `_DEAD_KEYS` and for
nothing else: any other unrecognized agent-block key was swept into `AgentPolicy.extra`, a
field written at parse time and read by no guard and no test. Measured on the pre-fix tree
through the public `load_policy()`:

    [typo strict_unknown_tools  ] CLEAN. extra={'strict_unknown_tool': True}
    [typo forbidden_capabilities] CLEAN. extra={'forbidden_capabilties': ['shell']}
    [typo check_credentials     ] CLEAN. extra={'check_credential': False}
    [plural of mode             ] CLEAN. extra={'modes': 'observe'}
    accepted-without-error: 4/4

Three of the four fail OPEN. The sharp one is `forbidden_capabilties: [shell]` — one
dropped `i` in a capability denylist — which loaded without error and left
`forbidden_capabilities == []`: the operator wrote a shell prohibition and got none, with
no exception, warning, log line or audit event. `policy_fingerprint` is built from parsed
fields, so a key that never parsed cannot appear there either; a file with the typo and a
file without it are byte-identical on every observable.

Why it survived: `_DEAD_KEYS` is itself well tested. The untested thing was the
COMPLEMENT — where a key that is neither recognized nor blocklisted goes. No test asserted
anything about it, and the fix broke no existing test, which is the same gap seen from the
other side.

These tests are the complement's spec. `TestDeadKeysAreRejected` in test_policy.py keeps
the five specific messages; this file pins everything else.
"""

import pytest

from jataayu.config.policy import (
    _DEAD_KEYS,
    _RECOGNIZED_AGENT_KEYS,
    AgentPolicy,
    PolicyLoader,
    load_policy,
)

# One near-miss per real key, as measured in the issue: the key the operator meant, and
# the typo they wrote. Keyed by the REAL key so a field added to AgentPolicy without a
# row here shows up in test_every_recognized_key_has_a_near_miss_case.
NEAR_MISSES = {
    "memory_read": ("memory_raed", "{block_recall_on_taint: true}"),
    "strict_unknown_tools": ("strict_unknown_tool", "true"),
    "forbidden_capabilities": ("forbidden_capabilties", "[shell]"),
    "check_credentials": ("check_credential", "false"),
    "mode": ("modes", "observe"),
    "allowed_capabilities": ("allowed_capabilites", "[net]"),
    "protected_names": ("protected_name", "[alice]"),
    "internal_codenames": ("internal_codename", "[zephyr]"),
    "gtm_codenames": ("gtm_codename", "[atlas]"),
    "disabled_cred_rules": ("disabled_cred_rule", "[CRED_004]"),
    "check_high_entropy": ("check_high_entrophy", "true"),
    "tool_effects": ("tool_effect", "{db.query: read}"),
}


class TestUnknownKeysAreRejected:
    """A key outside `_RECOGNIZED_AGENT_KEYS` must raise, naming the nearest real key."""

    def test_every_recognized_key_has_a_near_miss_case(self):
        """Keeps NEAR_MISSES from falling behind the recognized set — the same posture
        TestDeadKeysAreRejected takes with BODIES, for the same reason."""
        assert set(NEAR_MISSES) == set(_RECOGNIZED_AGENT_KEYS)

    @pytest.mark.parametrize("real", sorted(NEAR_MISSES))
    def test_a_typo_of_a_recognized_key_raises_on_an_agent(self, tmp_path, real):
        typo, body = NEAR_MISSES[real]
        p = tmp_path / "jataayu-policy.yml"
        p.write_text(f"version: 1\nagents:\n  prod:\n    {typo}: {body}\n")
        with pytest.raises(ValueError) as e:
            load_policy(str(p))
        msg = str(e.value)
        assert "agents.prod" in msg
        assert typo in msg

    @pytest.mark.parametrize("real", sorted(NEAR_MISSES))
    def test_the_rejection_names_the_key_the_operator_meant(self, tmp_path, real):
        """The whole value of rejecting here is that the loader already holds the
        recognized set, so it can point at `forbidden_capabilities` rather than only say
        that something is wrong. Without the suggestion the operator rereads the same
        typo looking for it."""
        typo, body = NEAR_MISSES[real]
        p = tmp_path / "jataayu-policy.yml"
        p.write_text(f"version: 1\nagents:\n  prod:\n    {typo}: {body}\n")
        with pytest.raises(ValueError) as e:
            load_policy(str(p))
        assert f"Did you mean {real!r}" in str(e.value)

    @pytest.mark.parametrize("real", sorted(NEAR_MISSES))
    def test_a_typo_in_defaults_raises_at_load(self, tmp_path, real):
        """`defaults:` is a config path in its own right — it feeds get_agent_policy()'s
        fallback — so it gets the same treatment, at load rather than at first use."""
        typo, body = NEAR_MISSES[real]
        p = tmp_path / "jataayu-policy.yml"
        p.write_text(f"version: 1\ndefaults:\n  {typo}: {body}\n")
        with pytest.raises(ValueError) as e:
            load_policy(str(p))
        msg = str(e.value)
        assert "defaults" in msg
        assert typo in msg

    def test_from_dir_does_not_route_around_the_check(self, tmp_path):
        """from_dir merges agent blocks itself, the way it once bypassed the dead-key
        check on a later file's defaults."""
        (tmp_path / "10-agents.yml").write_text(
            "version: 1\nagents:\n  prod:\n    forbidden_capabilties: [shell]\n"
        )
        with pytest.raises(ValueError, match="forbidden_capabilties"):
            load_policy(str(tmp_path))

    def test_from_dict_raises_too(self):
        with pytest.raises(ValueError, match="forbidden_capabilties"):
            PolicyLoader.from_dict(
                {"version": 1, "agents": {"prod": {"forbidden_capabilties": ["shell"]}}}
            )

    def test_an_invented_key_is_refused_without_a_misleading_suggestion(self, tmp_path):
        """A key that resembles nothing must not be told it meant some unrelated key.
        It still gets the accepted set, which is the actionable half."""
        p = tmp_path / "jataayu-policy.yml"
        p.write_text("version: 1\nagents:\n  prod:\n    completely_invented_key: 1\n")
        with pytest.raises(ValueError) as e:
            load_policy(str(p))
        msg = str(e.value)
        assert "Did you mean" not in msg
        assert "Accepted keys:" in msg
        for key in _RECOGNIZED_AGENT_KEYS:
            assert key in msg


class TestTheDenylistTypoIsTheReasonThisExists:
    """One case, spelled out: the measured fail-open that is worse than a bad threshold.

    `forbidden_capabilties: [shell]` denies a capability. The pre-fix loader accepted it
    and enforced nothing, so the gap between what the file says and what the guard does
    was total and silent.
    """

    POLICY = "version: 1\nagents:\n  prod:\n    forbidden_capabilties: [shell]\n"

    def test_it_no_longer_loads_clean(self, tmp_path):
        p = tmp_path / "jataayu-policy.yml"
        p.write_text(self.POLICY)
        with pytest.raises(ValueError):
            load_policy(str(p))

    def test_the_correctly_spelled_key_still_enforces(self, tmp_path):
        """The positive control. Rejecting the typo is worthless if the real key broke."""
        p = tmp_path / "jataayu-policy.yml"
        p.write_text("version: 1\nagents:\n  prod:\n    forbidden_capabilities: [shell]\n")
        agent = load_policy(str(p)).get_agent_policy("prod")
        assert agent.forbidden_capabilities == ["shell"]
        assert agent.is_capability_allowed("shell") is False
        assert agent.capability_violations(["shell", "fs_read"]) == ["shell"]


class TestNoOverRejection:
    """The guard on the fix. Refusing unknown keys is only safe if the recognized set is
    complete: a key the loader reads but forgot to list would now be refused, which is
    the same silent-misconfiguration failure pointing the other way."""

    ALL_KEYS = """version: 1
agents:
  prod:
    protected_names: [alice]
    internal_codenames: [zephyr]
    gtm_codenames: [atlas]
    check_credentials: true
    disabled_cred_rules: [CRED_004]
    check_high_entropy: false
    allowed_capabilities: [net_read]
    forbidden_capabilities: [shell]
    mode: enforce
    tool_effects: {db.query: read}
    strict_unknown_tools: true
"""

    def test_a_file_using_every_documented_key_loads_clean(self, tmp_path):
        p = tmp_path / "jataayu-policy.yml"
        p.write_text(self.ALL_KEYS)
        agent = load_policy(str(p)).get_agent_policy("prod")
        assert agent.forbidden_capabilities == ["shell"]
        assert agent.strict_unknown_tools is True
        assert agent.tool_effects == {"db.query": "read"}

    def test_every_recognized_key_is_actually_read_into_the_dataclass(self):
        """The recognized set is a claim that a guard reads each of these. `tool_effects`
        and the rest must therefore be real fields — a name listed here but absent from
        AgentPolicy would be accepted at load and still enforce nothing, which is the
        original bug wearing the fix's clothes."""
        agent = AgentPolicy(name="x")
        for key in _RECOGNIZED_AGENT_KEYS:
            assert hasattr(agent, key), key

    def test_the_recognized_set_and_the_dead_keys_do_not_overlap(self):
        """A key cannot be both read by a guard and known-dead. If one ever appeared in
        both, _reject_dead_keys' ordering would decide which message wins by accident."""
        assert not (_RECOGNIZED_AGENT_KEYS & _DEAD_KEYS.keys())

    def test_the_shipped_example_policy_still_loads(self):
        """The file operators copy. It exercises defaults:, five agent blocks and
        tool_effects, so it is the broadest over-rejection check available."""
        from pathlib import Path

        example = Path(__file__).resolve().parent.parent / "examples" / "jataayu-policy.example.yml"
        policy = load_policy(str(example))
        assert sorted(policy.agents) == [
            "coding-agent",
            "github-bot",
            "internal-agent",
            "privacy-bot",
            "prod-agent",
        ]


class TestExtraIsGone:
    """`extra` was the mechanism. It was a producer with no consumer — `grep -rn '\\.extra\\b'`
    over `jataayu/` and over `tests/` both returned 0 hits on the pre-fix tree — and its
    only effect was to make an unrecognized key look handled. A bag that absorbs typos
    cannot coexist with a loader that refuses them."""

    def test_agentpolicy_has_no_extra_field(self):
        assert not hasattr(AgentPolicy(name="x"), "extra")

    def test_to_dict_has_no_extra_key(self):
        assert "extra" not in AgentPolicy(name="x").to_dict()


class TestExportSurvivesTheLoader:
    """The library's own export must reload. `to_dict()` emits `name` as the agent's
    identity, and `name` is not a key any guard reads, so a loader that refuses every
    unrecognized key refuses this library's own output — `Policy.to_dict()` -> YAML ->
    `load_policy()` is a documented boundary and `get_agent_policy()` runs a dict back
    through `_parse_agent()`.

    Measured on the unfixed strict loader, through the public API: a policy exported with
    `Policy.to_dict()` and dumped to YAML raised `agents.w: 'name': no guard reads this
    key` on reload, while pristine `main` accepted the same file. The strictness was
    right; its key set was one name short. The two tests the fix had to not break are
    above: `extra` stays gone, and a typo stays refused.
    """

    @staticmethod
    def _exported_yaml(tmp_path, agent="w", **fields):
        """Round-trip an agent policy the documented way: parse, export, dump, reload."""
        import yaml

        from jataayu.config.policy import Policy

        parsed = PolicyLoader._parse_agent(agent, dict(fields), {})
        exported = Policy(version=1, defaults={}, agents={agent: parsed}).to_dict()
        path = tmp_path / "exported.yml"
        path.write_text(yaml.safe_dump(exported))
        return load_policy(str(path))

    def test_exported_policy_reloads(self, tmp_path):
        reloaded = self._exported_yaml(tmp_path, protected_names=["Alice"])
        assert reloaded.get_agent_policy("w").protected_names == ["Alice"]

    def test_round_trip_preserves_enforcement(self, tmp_path):
        """The field that matters is carried, not merely accepted."""
        reloaded = self._exported_yaml(
            tmp_path, forbidden_capabilities=["exec"], check_credentials=True
        )
        agent = reloaded.get_agent_policy("w")
        assert agent.forbidden_capabilities == ["exec"]
        assert agent.check_credentials is True

    def test_parse_agent_accepts_its_own_to_dict(self):
        """`get_agent_policy()` feeds a dict back through `_parse_agent()` in-process."""
        exported = AgentPolicy(name="w", protected_names=["Alice"]).to_dict()
        assert PolicyLoader._parse_agent("w", exported, {}).protected_names == ["Alice"]

    def test_name_agreeing_with_the_block_key_is_accepted(self):
        assert PolicyLoader._parse_agent("w", {"name": "w"}, {}).name == "w"

    def test_name_contradicting_the_block_key_is_refused(self):
        """Preferring either of two disagreeing names binds the policy to an agent the
        file does not name — the same enforcement-you-did-not-write failure as a typo."""
        with pytest.raises(ValueError) as exc:
            PolicyLoader._parse_agent("w", {"name": "other"}, {})
        assert "contradicts" in str(exc.value)
        assert "'other'" in str(exc.value) and "'w'" in str(exc.value)

    def test_name_in_defaults_block_is_still_refused(self, tmp_path):
        """`defaults:` applies to every agent, so a name there names nobody."""
        p = tmp_path / "jataayu-policy.yml"
        p.write_text("version: 1\ndefaults:\n  name: w\nagents:\n  w: {}\n")
        with pytest.raises(ValueError) as exc:
            load_policy(str(p))
        assert "defaults" in str(exc.value)

    def test_a_typo_of_name_is_still_refused(self):
        """Negative control: accepting `name` must not widen to anything near it."""
        with pytest.raises(ValueError) as exc:
            PolicyLoader._parse_agent("w", {"nmae": "w"}, {})
        assert "no guard reads this key" in str(exc.value)

    def test_name_is_not_a_recognized_settable_key(self):
        """It is identity, not a setting; the completeness test over settable keys and
        the `defaults:` rejection above both depend on it staying out of this set."""
        assert "name" not in _RECOGNIZED_AGENT_KEYS
