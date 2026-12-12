"""
Tests for JataayuEngine's unknown-surface fallback profile.

The engine resolves a surface name through ``SURFACE_PROFILES.get(surface, <fallback>)``.
That fallback is what every unrecognized surface lands on, and it is consulted by
``is_strict_inbound()`` / ``is_strict_outbound()`` via ``.get(key, default)``.

The defect these cover: the engine's fallback omitted ``inbound_strict`` entirely while
``is_strict_inbound()`` defaulted the missing key to ``False``. So an unrecognized surface
— the least-trusted input the engine can be handed — resolved to *non-strict*, and did so
in direct contradiction of ``Policy.get_surface_profile()``'s fallback for the same
surface, which declares ``inbound_strict: True``. Two fallbacks for one condition,
disagreeing, with the permissive one on the guard path.

A surface nobody has classified is not evidence that it is safe.
"""

import pytest

from jataayu.config.policy import PolicyLoader
from jataayu.guards.inbound import InboundGuard
from jataayu.surfaces.profiles import SURFACE_PROFILES


# Names that must not be in the table, or these tests stop exercising the fallback.
UNKNOWN_SURFACES = [
    "definitely-not-a-surface",
    "some-vendor-webhook-v3",
    "",
]

# Keys the two fallbacks must agree on, with the value Policy's fallback declares.
# Derived from jataayu/config/policy.py::Policy.get_surface_profile, not chosen here.
STRICTNESS_KEYS = ["inbound_strict", "outbound_strict", "risk_multiplier"]


@pytest.fixture
def guard() -> InboundGuard:
    return InboundGuard(use_llm=False)


@pytest.fixture
def policy():
    return PolicyLoader.from_dict({"version": 1})


@pytest.mark.parametrize("surface", UNKNOWN_SURFACES)
def test_unknown_surface_is_not_in_the_table(surface: str) -> None:
    """Premise check: these names must miss, or every test below passes vacuously."""
    assert surface not in SURFACE_PROFILES


@pytest.mark.parametrize("surface", UNKNOWN_SURFACES)
def test_unknown_surface_is_strict_inbound(guard: InboundGuard, surface: str) -> None:
    """An unclassified surface must get strict inbound treatment, not permissive."""
    assert guard.is_strict_inbound(surface) is True


@pytest.mark.parametrize("surface", UNKNOWN_SURFACES)
def test_unknown_surface_fallback_carries_strictness_keys(
    guard: InboundGuard, surface: str
) -> None:
    """The keys must be present, not merely defaulted by the accessor.

    ``is_strict_inbound`` could be made to answer True by flipping its own ``.get``
    default while the profile stayed silent. That would leave any *other* reader of the
    profile dict — and there is one, ``Policy`` — still seeing a dict with no strictness
    in it. The fallback itself has to carry the keys.
    """
    profile = guard.get_surface_profile(surface)
    for key in STRICTNESS_KEYS:
        assert key in profile, f"{key!r} missing from engine fallback for {surface!r}"


@pytest.mark.parametrize("surface", UNKNOWN_SURFACES)
@pytest.mark.parametrize("key", STRICTNESS_KEYS)
def test_both_fallbacks_agree_for_unknown_surface(
    guard: InboundGuard, policy, surface: str, key: str
) -> None:
    """The engine and Policy must resolve the same unknown surface the same way.

    This is the assertion that actually pins the defect: one codebase had two fallback
    profiles for the identical condition and they disagreed on every strictness key.
    """
    engine_profile = guard.get_surface_profile(surface)
    policy_profile = policy.get_surface_profile(surface)
    assert engine_profile[key] == policy_profile[key], (
        f"engine and Policy disagree on {key!r} for unknown surface {surface!r}: "
        f"engine={engine_profile.get(key)!r} policy={policy_profile.get(key)!r}"
    )


def test_unknown_surface_is_not_strict_outbound(guard: InboundGuard) -> None:
    """Outbound stays non-strict, matching Policy — the fix is not a blanket flip.

    Outbound strictness describes the destination's own posture; the outbound guard
    weights by multiplier, not by this flag. Pinning False here keeps a later "make
    everything strict" edit from silently changing the outbound contract too.
    """
    assert guard.is_strict_outbound("definitely-not-a-surface") is False


# ---------------------------------------------------------------------------
# Controls — these pass on the unfixed tree. They exist so a future edit to the
# fallback cannot quietly rewrite a *known* surface's declared strictness.
# ---------------------------------------------------------------------------


def test_known_surface_strictness_still_comes_from_the_table(
    guard: InboundGuard,
) -> None:
    """A surface in the table reads its own values, never the fallback's."""
    assert guard.is_strict_inbound("github-issue") is True
    assert guard.is_strict_outbound("github-issue") is False
    assert guard.is_strict_outbound("whatsapp") is True
    assert guard.is_strict_inbound("whatsapp") is False


@pytest.mark.parametrize("surface", sorted(SURFACE_PROFILES))
def test_every_declared_profile_round_trips_its_strict_flags(
    guard: InboundGuard, surface: str
) -> None:
    """For every table entry, the accessors report exactly what the profile declares.

    Parametrized over the live table so a newly added surface is covered automatically.
    """
    profile = SURFACE_PROFILES[surface]
    assert guard.is_strict_inbound(surface) is profile["inbound_strict"]
    assert guard.is_strict_outbound(surface) is profile["outbound_strict"]
