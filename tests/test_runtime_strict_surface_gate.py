"""The adapter boundary's strict-name gate must agree with this library's surface table.

`runtime.dispatch` swaps `protectedNames` for `strictProtectedNames` on surfaces where
outbound privacy is critical. That gate was a hand-kept tuple of three literals compared
raw against the host-supplied surface, which disagreed with SURFACE_PROFILES in two ways:

1. Seven surfaces the table itself marks ``outbound_strict`` were absent from the tuple,
   so a group destination the table describes as "Treat like group-chat for outbound
   privacy" received the ordinary, shorter name list.
2. The comparison skipped ``normalize_surface``, which every profile lookup underneath
   applies -- so a casing or whitespace variant resolved to the correct strict profile
   while failing to escalate the name list.

Both are fail-open: the protected name simply is not passed to the guard, so it is never
a candidate for redaction on a surface the library classifies as strict.
"""

import pytest

from jataayu import runtime
from jataayu.core.normalize import normalize_surface
from jataayu.surfaces.profiles import SURFACE_PROFILES

PROTECTED = ["Alice"]
STRICT = ["Alice", "Bob"]

TABLE_STRICT_SURFACES = sorted(
    surface for surface, profile in SURFACE_PROFILES.items() if profile.get("outbound_strict")
)


def _names_passed(monkeypatch, surface, config):
    """Return the protected_names list dispatch() hands the outbound guard."""
    captured = {}
    real = runtime.jataayu_check_outbound

    def spy(content, surf, protected_names=None, **kwargs):
        captured["names"] = list(protected_names or [])
        return real(content, surf, protected_names=protected_names, **kwargs)

    monkeypatch.setattr(runtime, "jataayu_check_outbound", spy)
    runtime.dispatch(
        {
            "schema_version": runtime.SCHEMA_VERSION,
            "operation": "outbound",
            "surface": surface,
            "content": "Bob said the build is green.",
            "config": config,
        }
    )
    return captured["names"]


def test_table_strict_surfaces_are_not_vacuous():
    """Guard the fixture: an empty derivation would make every check below pass."""
    assert len(TABLE_STRICT_SURFACES) >= 5, TABLE_STRICT_SURFACES
    for surface in ("telegram-group", "discord-group", "group-chat"):
        assert surface in TABLE_STRICT_SURFACES


@pytest.mark.parametrize("surface", TABLE_STRICT_SURFACES)
def test_every_outbound_strict_surface_escalates(monkeypatch, surface):
    """A surface the profile table calls outbound_strict gets the strict name list."""
    names = _names_passed(
        monkeypatch,
        surface,
        {"protectedNames": PROTECTED, "strictProtectedNames": STRICT},
    )
    assert names == STRICT, (
        f"{surface!r} is outbound_strict in SURFACE_PROFILES but dispatch() passed "
        f"{names!r} instead of the strict list"
    )


@pytest.mark.parametrize(
    "surface",
    ["Group-Chat", "GROUP-CHAT", " group-chat ", "group chat", "WhatsApp-Group"],
)
def test_surface_variants_escalate_like_their_canonical_form(monkeypatch, surface):
    """The gate normalizes, matching the profile lookups it sits in front of."""
    assert normalize_surface(surface) in runtime.STRICT_NAME_SURFACES
    names = _names_passed(
        monkeypatch,
        surface,
        {"protectedNames": PROTECTED, "strictProtectedNames": STRICT},
    )
    assert names == STRICT, (
        f"{surface!r} normalizes to a strict surface but dispatch() passed {names!r}"
    )


def test_non_strict_surface_keeps_the_ordinary_list(monkeypatch):
    """The control: escalation stays scoped, it did not become unconditional."""
    assert not SURFACE_PROFILES["direct-message"].get("outbound_strict")
    names = _names_passed(
        monkeypatch,
        "direct-message",
        {"protectedNames": PROTECTED, "strictProtectedNames": STRICT},
    )
    assert names == PROTECTED


def test_strict_surface_without_strict_names_falls_back(monkeypatch):
    """Omitting strictProtectedNames still yields protectedNames, not an empty list."""
    names = _names_passed(monkeypatch, "telegram-group", {"protectedNames": PROTECTED})
    assert names == PROTECTED


def test_adapter_only_surface_names_are_documented():
    """Names in the gate with no profile row are declared, not accidental."""
    for surface in runtime.ADAPTER_STRICT_SURFACES:
        assert surface not in SURFACE_PROFILES, (
            f"{surface!r} has a profile row; derive it from the table instead of "
            f"listing it in ADAPTER_STRICT_SURFACES"
        )
