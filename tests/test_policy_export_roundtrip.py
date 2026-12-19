"""`Policy.to_dict()` is documented as an export, and an export that cannot be re-loaded
is not one. Measured before the fix, `AgentPolicy.to_dict()` disagreed with the loader's
accepted-key table in both directions at once:

    PolicyLoader.from_dict(policy.to_dict())
    ValueError: agents.prod: 'name': no guard reads this key, so the loader refuses it

* It **emitted `name`**, which is not a setting but the key the block is filed under in
  `agents:`. The loader refuses unknown keys by design (that refusal is the whole point
  of the typo'd-key work), so the round-trip raised rather than merely losing a value.
  A policy could be exported but never re-loaded.
* It **omitted `check_high_entropy`**, an accepted setting. Keys absent from a block
  take their default at load, so round-tripping a policy with the check *on* returned
  one with it *off* — a security setting silently dropped by an operation that reads
  like a copy. This one is the more dangerous half: it fails quietly, in the unsafe
  direction, and only for the operator who had turned the check on.

Both halves are one mistake — the export key set drifting from the loader's — so the
guard here is set equality against `_RECOGNIZED_AGENT_KEYS` itself rather than a list
re-typed in the test. A setting added to the dataclass and the loader but forgotten in
`to_dict()` fails `test_export_keys_match_loader_exactly` by name, which is the drift
that produced the `check_high_entropy` hole in the first place.
"""

from __future__ import annotations

import pytest

from jataayu.config.policy import (
    _RECOGNIZED_AGENT_KEYS,
    AgentPolicy,
    Policy,
    PolicyLoader,
)


def _agent(**kw) -> AgentPolicy:
    return AgentPolicy(name="prod", **kw)


def test_export_keys_match_loader_exactly() -> None:
    """The export's keys are exactly the keys the loader accepts — no more, no less."""
    exported = set(_agent().to_dict())

    assert exported == set(_RECOGNIZED_AGENT_KEYS), (
        "AgentPolicy.to_dict() has drifted from the loader's accepted-key table. "
        f"refused at load: {sorted(exported - set(_RECOGNIZED_AGENT_KEYS))}; "
        f"silently defaulted on reload: {sorted(set(_RECOGNIZED_AGENT_KEYS) - exported)}"
    )


def test_export_omits_name_so_the_block_reloads() -> None:
    """`name` is the dict key in `agents:`, not a setting inside the block."""
    assert "name" not in _agent().to_dict()
    assert "name" not in _RECOGNIZED_AGENT_KEYS


def test_export_carries_check_high_entropy() -> None:
    """The setting that was missing: exported, and with the value that was set."""
    assert _agent(check_high_entropy=True).to_dict()["check_high_entropy"] is True
    assert _agent(check_high_entropy=False).to_dict()["check_high_entropy"] is False


@pytest.mark.parametrize("enabled", [True, False])
def test_roundtrip_preserves_check_high_entropy(enabled: bool) -> None:
    """Export then re-load: the check survives in both states.

    Parametrised over both values because exporting the key but hard-coding either one
    would pass a single-value test while still corrupting half of all policies.
    """
    original = _agent(check_high_entropy=enabled, protected_names=["Alice"])
    policy = Policy(version=1, agents={"prod": original})

    reloaded = PolicyLoader.from_dict(policy.to_dict())

    assert reloaded.agents["prod"].check_high_entropy is enabled
    assert reloaded.agents["prod"].protected_names == ["Alice"]


def test_roundtrip_of_a_populated_policy_reloads_and_matches() -> None:
    """The regression proper: to_dict() -> from_dict() -> to_dict() is stable.

    Before the fix this raised ValueError on the `name` key, so no amount of the policy
    surviving mattered.
    """
    original = _agent(
        protected_names=["Alice", "Bob"],
        internal_codenames=["bluebird"],
        gtm_codenames=["thunder"],
        check_credentials=True,
        disabled_cred_rules=["aws-akid"],
        check_high_entropy=True,
        allowed_capabilities=["read"],
        forbidden_capabilities=["shell"],
        mode="observe",
        tool_effects={"bash": "shell"},
        strict_unknown_tools=True,
    )
    exported = Policy(version=1, agents={"prod": original}).to_dict()

    reloaded = PolicyLoader.from_dict(exported)

    assert reloaded.agents["prod"].to_dict() == exported["agents"]["prod"]
    # And the name is recoverable from where it actually lives.
    assert reloaded.agents["prod"].name == "prod"


def test_roundtrip_preserves_every_exported_setting() -> None:
    """No exported setting is lost on reload — the generalisation of the entropy hole."""
    original = _agent(
        protected_names=["Alice"],
        internal_codenames=["bluebird"],
        gtm_codenames=["thunder"],
        disabled_cred_rules=["aws-akid"],
        check_high_entropy=True,
        allowed_capabilities=["read"],
        forbidden_capabilities=["shell"],
        mode="observe",
        tool_effects={"bash": "shell"},
        strict_unknown_tools=True,
    )
    before = original.to_dict()

    after = PolicyLoader.from_dict(Policy(version=1, agents={"prod": original}).to_dict()).agents[
        "prod"
    ]

    for key, value in before.items():
        assert getattr(after, key) == value, f"{key} did not survive the round-trip"
