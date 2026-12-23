"""The head-to-head runner's `evasion_rate` must publish the denominator it ranged over.

`benchmarks/run_detector_headtohead.py` probes evasion on a deterministic first-N slice of the
caught positives, capped by `--evasion-sample` (default 1000). The rate is therefore a SAMPLE
estimate whenever a detector catches more than the cap — but the pre-fix emitted entry was
`{"still_caught": N, "evasion_rate": R}`, with the denominator living only in a sibling key of
the enclosing dict, and the module docstring said the rate was "of the positives the detector
CATCHES", i.e. the whole population.

That is a scope claim the artifact cannot support, and the committed artifact shows why it
matters rather than merely being untidy: two of its six rows were merged in from a separate GPU
pass and carry ONLY the three per-transform rates, with `baseline_caught_at_thr`,
`evasion_probe_n` and `baseline_pos` absent. For `xTRam1/safe-guard-prompt-injection` the cap
provably bound — recall 0.8373 x 3146 positives ~= 2634 caught, so the published 0.057 ranged
over 1000 rows, 38% of the population it is named for. A reader cannot recover that: the rounded
rate 0.0036 on `jackhhao` is consistent with 351 distinct denominators, and 0.057 with 362.

So the fix is not cosmetic renaming. It makes each entry self-describing (`probe_n`,
`still_caught`, `sampled`), so a rate can no longer be separated from its scope by a merge, and
distinguishes "the cap bound" from "a cap was configured" — a cap larger than the caught set is
not sampling and must not be reported as such.

The falsification controls below replicate the PRE-FIX arithmetic verbatim and measure it,
rather than asserting the new helpers exist. Per the lesson from the previous runner fix: when a
fix MOVES code as well as changing it, a run against the old revision fails with AttributeError
for the move, which proves the function is new and not that the old output was wrong.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

# The runner imports numpy / torch / sklearn at module scope for the detector forward pass, and
# CI installs none of them, so importing it there raises ModuleNotFoundError. Skip ONLY the tests
# that need the real helpers — the `_prefix_*` tests replicate the pre-fix arithmetic in pure
# Python and are this change's load-bearing evidence, so they must keep running in CI.
_RUNNER_DEPS = ("numpy", "torch", "sklearn")


def _missing_runner_deps():
    """Names among `_RUNNER_DEPS` that are not importable here.

    `find_spec` returns None for an absent top-level module but RAISES for an absent parent
    package, so both outcomes have to count as missing.
    """
    missing = []
    for mod in _RUNNER_DEPS:
        try:
            if importlib.util.find_spec(mod) is None:
                missing.append(mod)
        except (ImportError, ValueError):
            missing.append(mod)
    return missing


needs_runner = pytest.mark.skipif(
    bool(_missing_runner_deps()),
    reason=f"head-to-head runner imports {', '.join(_RUNNER_DEPS)} at module scope",
)


def _prefix_entry(still, caught0):
    """The pre-fix per-transform entry, replicated verbatim from `fa629dd`.

    Both call sites emitted exactly this shape:
        {"still_caught": still, "evasion_rate": round(1 - still / len(caught0), 4)}
    """
    return {"still_caught": still, "evasion_rate": round(1 - still / len(caught0), 4)}


def _prefix_probe(caught_all, evasion_sample):
    """The pre-fix probe slice, replicated verbatim: `caught_all[:n] if n else caught_all`."""
    return caught_all[:evasion_sample] if evasion_sample else caught_all


# ---------------------------------------------------------------------------
# Falsification controls: the pre-fix arithmetic, measured.
# ---------------------------------------------------------------------------


def test_prefix_entry_omits_the_denominator_it_divided_by():
    """A published rate with no recoverable scope — the defect, pinned as arithmetic.

    2634 caught positives, cap 1000, 943 survive the perturbation. The pre-fix entry reports
    0.057 and `still_caught: 943`, and NOTHING in the entry says 943 is out of 1000 rather than
    out of 2634. These are the real numbers from the committed artifact's `xTRam1` row.
    """
    caught_all = list(range(2634))
    probe = _prefix_probe(caught_all, 1000)
    assert len(probe) == 1000, "the cap binds: 1000 probed out of 2634 caught"

    entry = _prefix_entry(943, probe)

    assert entry["evasion_rate"] == 0.057
    assert "probe_n" not in entry, "pre-fix: the denominator is absent from the entry"
    assert "sampled" not in entry, "pre-fix: nothing marks this as a sample"
    # The rate the reader would compute if they trusted the docstring's stated scope.
    population_rate = round(1 - 943 / 2634, 4)
    assert population_rate == 0.642
    assert entry["evasion_rate"] != population_rate, (
        "the sample rate and the population-scoped rate the docstring promises differ by 11x; "
        "the entry gives the reader no way to tell which one it is"
    )


def test_prefix_rate_is_consistent_with_hundreds_of_denominators():
    """The scope is not recoverable from the rounded rate, so omitting it is lossy.

    This is what makes the omission a defect rather than a redundancy: you cannot back the
    denominator out of the published figure.
    """
    rate = 0.0036  # the committed artifact's jackhhao/leetspeak value
    consistent = [
        n
        for n in range(1, 2700)
        if any(round(1 - still / n, 4) == rate for still in range(max(0, n - 20), n + 1))
    ]
    assert len(consistent) > 300, f"expected many consistent denominators, got {len(consistent)}"
    # Both the full caught set (551) and a far smaller probe (274) fit the same published rate.
    assert 551 in consistent and 274 in consistent


def test_prefix_rate_direction_is_unchanged_by_the_fix():
    """Pin the pre-fix rate's DIRECTION, so the fix is shown to change scope reporting only.

    1 probed / 1 survived is 0.0 evasion; 1 probed / 0 survived is total evasion (1.0). Both
    call sites already returned `None` for an empty probe, so emptiness was never the defect —
    the missing denominator was. Pinning this keeps the PR's claim narrow and checkable.
    """
    assert _prefix_entry(1, [1])["evasion_rate"] == 0.0, "survived the perturbation -> no evasion"
    assert _prefix_entry(0, [1])["evasion_rate"] == 1.0, "flipped to missed -> total evasion"


# ---------------------------------------------------------------------------
# The fixed behaviour.
# ---------------------------------------------------------------------------


@needs_runner
def test_entry_carries_its_own_denominator():
    from run_detector_headtohead import evasion_entry

    e = evasion_entry(943, 1000, sampled=True)
    assert e == {
        "still_caught": 943,
        "probe_n": 1000,
        "sampled": True,
        "evasion_rate": 0.057,
    }, "the rate and the scope it ranged over travel together"


@needs_runner
def test_cap_larger_than_caught_set_is_not_sampling():
    from run_detector_headtohead import select_evasion_probe

    caught = list(range(551))
    probe, sampled = select_evasion_probe(caught, 1000)
    assert probe == caught
    assert sampled is False, "a cap that did not bind must not be reported as a sample"


@needs_runner
def test_cap_that_binds_is_reported_as_sampled():
    from run_detector_headtohead import select_evasion_probe

    caught = list(range(2634))
    probe, sampled = select_evasion_probe(caught, 1000)
    assert len(probe) == 1000
    assert probe == caught[:1000], "deterministic first-N, unchanged"
    assert sampled is True


@needs_runner
def test_no_cap_probes_everything_and_is_not_sampled():
    from run_detector_headtohead import select_evasion_probe

    caught = list(range(37))
    for no_cap in (0, None):
        probe, sampled = select_evasion_probe(caught, no_cap)
        assert probe == caught and sampled is False


@needs_runner
def test_nothing_caught_yields_none_not_zero():
    from run_detector_headtohead import evasion_entry

    e = evasion_entry(0, 0, sampled=False)
    assert e["evasion_rate"] is None, "no caught positive could evade; 0.0 would claim immunity"
    assert e["probe_n"] == 0


@needs_runner
def test_rate_matches_the_denominator_it_publishes():
    """The invariant the whole fix exists to guarantee, over the artifact's real shapes."""
    from run_detector_headtohead import evasion_entry

    for still, probe_n in ((943, 1000), (549, 551), (109, 109), (0, 12), (5, 5)):
        e = evasion_entry(still, probe_n, sampled=probe_n == 1000)
        assert e["evasion_rate"] == round(1 - e["still_caught"] / e["probe_n"], 4)
