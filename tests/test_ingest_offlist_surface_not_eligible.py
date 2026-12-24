"""A stamp on an unregistered surface must never be steering-eligible.

`_classify_steering_status` recomputes the quarantine decision from the stamp's
own surface threshold — that recompute is the point: it withholds trust from the
stamp's stored `jataayu_quarantined` flag so a stale or hand-built stamp cannot
assert its own eligibility.

Before this fix the recompute was gated on `surface in INGEST_SURFACES` and
every other surface fell through to exactly the flag the recompute exists to
distrust. A HIGH-verdict stamp carrying `jataayu_quarantined: False` on, say,
`whatsapp-group` was reported eligible, while the identical verdict on a
registered surface was correctly quarantined.
"""

import pytest

from jataayu.ingest import (
    INGEST_SURFACES,
    jataayu_audit_steering_inputs,
    jataayu_filter_steering_items,
    jataayu_is_steering_eligible,
)
from jataayu.surfaces.profiles import SURFACE_PROFILES


def _stamp(surface, verdict="HIGH", quarantined=False):
    return {
        "jataayu_verdict": verdict,
        "jataayu_surface": surface,
        "jataayu_quarantined": quarantined,
    }


# Surfaces the library knows but does not accept for ingest stamping. Derived
# from the tables rather than hand-written, so a surface added to either one is
# covered here without anyone remembering to update a literal list (D194).
OFF_LIST_SURFACES = sorted(set(SURFACE_PROFILES) - set(INGEST_SURFACES))


def test_off_list_surfaces_exist_to_be_tested():
    # Guards the parametrized tests below against passing vacuously.
    assert OFF_LIST_SURFACES


@pytest.mark.parametrize("surface", OFF_LIST_SURFACES)
def test_high_verdict_off_list_surface_is_not_eligible(surface):
    assert jataayu_is_steering_eligible(_stamp(surface)) is False


@pytest.mark.parametrize("verdict", ["SAFE", "LOW", "MEDIUM", "HIGH"])
def test_no_verdict_makes_an_off_list_surface_eligible(verdict):
    # The flag says "not quarantined" at every severity; the surface still
    # decides, because an unregistered surface has no calibrated threshold.
    assert jataayu_is_steering_eligible(_stamp("whatsapp-group", verdict=verdict)) is False


def test_unknown_surface_string_is_not_eligible():
    assert jataayu_is_steering_eligible(_stamp("not-a-surface-at-all")) is False
    assert jataayu_is_steering_eligible(_stamp(None)) is False


def test_registered_surface_still_behaves():
    # The control: the fix must not quarantine legitimate ingest stamps.
    good = _stamp(INGEST_SURFACES[0], verdict="SAFE", quarantined=False)
    assert jataayu_is_steering_eligible(good) is True
    bad = _stamp(INGEST_SURFACES[0], verdict="HIGH", quarantined=False)
    assert jataayu_is_steering_eligible(bad) is False


def test_filter_excludes_off_list_and_counts_it():
    items = [
        _stamp(INGEST_SURFACES[0], verdict="SAFE"),
        _stamp("whatsapp-group"),
    ]
    kept = jataayu_filter_steering_items(
        items, surface=INGEST_SURFACES[0], step="unit-test", emit_receipt=False
    )
    assert kept == [items[0]]


def test_audit_counts_off_list_stamp_as_ineligible():
    receipt = jataayu_audit_steering_inputs(
        [_stamp("whatsapp-group")],
        surface=INGEST_SURFACES[0],
        step="unit-test",
        emit_receipt=False,
    )
    assert receipt["consumed_ineligible"] == 1
    assert receipt["eligible"] == 0
