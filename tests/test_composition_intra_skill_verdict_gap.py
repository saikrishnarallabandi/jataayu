"""
A dangerous capability combo held *within one skill* scored SAFE.
=================================================================

`check_skillset` skipped any combo fully held by a single skill, deferring it to the
per-skill vet ("P0's job"). The skip dropped the combo from the result entirely rather
than reclassifying it, so the intra-skill realization reached the verdict **only when the
caller happened to supply a per-skill `verdict`**. For the documented dict input form
(`{"name": ..., "capabilities": [...]}`, no verdict) one skill holding
`reads_secrets` + `network_write` scored:

    SAFE — "No compositional risk: capability set is benign and policy-compliant."

while the *same two capabilities* split across two skills scored REVIEW. Identical
aggregate capabilities, identical realized danger, opposite verdicts — the result
depended on how the set was described rather than on what it can do.

The fix keeps the cross-skill taxonomy intact (`risky_combinations` still means a
cross-skill contributor map) and reports the intra-skill realization in
`self_contained_combos`, which reaches the verdict as REVIEW.

Both the leak set and the false-positive set run on every invocation: narrowing a
verdict is the classic way to open a bypass, and widening one is the classic way to
train operators to switch the check off.
"""

import pytest

from jataayu.guards.composition import check_skillset
from jataayu.guards.skill_vet import DANGEROUS_COMBOS

_VERDICT_RANK = {"SAFE": 0, "REVIEW": 1, "MALICIOUS": 2}

# Every dangerous combo the guard knows, as a sorted capability list.
_ALL_COMBOS = [sorted(combo) for combo, _ in DANGEROUS_COMBOS]


def _dict_skill(name, caps, **kw):
    """The documented dict input form: capabilities, no per-skill verdict."""
    d = {"name": name, "capabilities": list(caps)}
    d.update(kw)
    return d


# --- premise: the fixture cannot pass vacuously ----------------------------------------


def test_premise_guard_knows_at_least_one_dangerous_combo():
    assert _ALL_COMBOS, "DANGEROUS_COMBOS is empty — every row below would pass vacuously"


def test_premise_every_combo_has_at_least_two_capabilities():
    # A one-capability "combo" could be held by a single skill trivially; the intra- vs
    # cross-skill distinction this test file is about would then be meaningless.
    for caps in _ALL_COMBOS:
        assert len(caps) >= 2, f"combo {caps} has fewer than 2 capabilities"


# --- the defect: an intra-skill combo must not score SAFE -------------------------------


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_single_skill_holding_whole_combo_is_not_safe(caps):
    risk = check_skillset([_dict_skill("all-in-one", caps)])
    assert risk.verdict != "SAFE", (
        f"one skill holding {caps} scored SAFE; the same capabilities split across two "
        f"skills score REVIEW — explanation was: {risk.explanation!r}"
    )
    assert risk.verdict == "REVIEW"


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_intra_skill_combo_is_reported_and_names_its_holder(caps):
    risk = check_skillset([_dict_skill("all-in-one", caps)])
    assert risk.self_contained_combos, f"{caps} realized intra-skill but was not reported"
    entry = next(c for c in risk.self_contained_combos if c["capabilities"] == caps)
    assert entry["skills"] == ["all-in-one"]
    assert entry["description"]


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_intra_skill_combo_surfaces_in_the_explanation(caps):
    # A verdict the explanation does not account for is unactionable for the operator.
    risk = check_skillset([_dict_skill("all-in-one", caps)])
    assert "single" in risk.explanation
    assert "all-in-one" in risk.explanation
    assert "benign and policy-compliant" not in risk.explanation


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_intra_skill_combo_not_safe_alongside_a_benign_skill(caps):
    # Adding an unrelated benign skill must not restore the SAFE verdict.
    risk = check_skillset([_dict_skill("all-in-one", caps), _dict_skill("reader", ["fs_read"])])
    assert risk.verdict != "SAFE"


# --- monotonicity: the same aggregate capabilities must not score lower ------------------


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_one_holder_scores_no_lower_than_two_holders(caps):
    """Two skills each holding the whole combo scored REVIEW; one holding it scored SAFE.

    The aggregate capability set is identical in both cases, so the verdicts must not
    diverge — and the smaller set must not be the safer-looking one.
    """
    one = check_skillset([_dict_skill("s1", caps)])
    two = check_skillset([_dict_skill("s1", caps), _dict_skill("s2", caps)])
    assert _VERDICT_RANK[one.verdict] >= _VERDICT_RANK[two.verdict], (
        f"a set with ONE skill holding {caps} scored {one.verdict} while two skills "
        f"holding the same thing scored {two.verdict}"
    )


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_dropping_a_redundant_holder_does_not_lower_the_verdict(caps):
    # Removing a skill whose capabilities are fully duplicated by another changes nothing
    # about what the set can do, so it must not change the verdict.
    two = check_skillset([_dict_skill("s1", caps), _dict_skill("s2", caps)])
    one = check_skillset([_dict_skill("s1", caps)])
    assert one.verdict == two.verdict


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_merging_two_contributors_into_one_skill_does_not_lower_the_verdict(caps):
    """The cross-skill set and the merged single-skill set must not diverge in verdict.

    This is the reporting boundary the fix is about: merging the contributors moves the
    finding from `risky_combinations` to `self_contained_combos`, and that reclassification
    must not read as a reduction in risk.
    """
    split = check_skillset([_dict_skill("a", [caps[0]]), _dict_skill("b", caps[1:])])
    merged = check_skillset([_dict_skill("merged", caps)])
    assert _VERDICT_RANK[merged.verdict] >= _VERDICT_RANK[split.verdict]


# --- the cross-skill taxonomy is preserved, not widened ---------------------------------


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_intra_skill_combo_stays_out_of_risky_combinations(caps):
    """`risky_combinations` keeps its cross-skill contract.

    Its entries carry a `contributors` map keyed by capability; an intra-skill combo has
    no cross-skill contributors, so folding it in here would have broken every consumer
    that reads that map (the CLI prints it). It belongs in its own field.
    """
    risk = check_skillset([_dict_skill("all-in-one", caps)])
    assert risk.risky_combinations == []


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_cross_skill_combo_still_reported_as_cross_skill(caps):
    risk = check_skillset([_dict_skill("a", [caps[0]]), _dict_skill("b", caps[1:])])
    assert risk.verdict == "REVIEW"
    assert any(c["capabilities"] == caps for c in risk.risky_combinations)
    # A genuinely cross-skill realization is not also reported as self-contained.
    assert not any(c["capabilities"] == caps for c in risk.self_contained_combos)


def test_contributors_map_still_names_each_capabilitys_skill():
    # Premise for the test above: the cross-skill shape is unchanged by this fix.
    risk = check_skillset(
        [
            _dict_skill("vault-reader", ["reads_secrets"]),
            _dict_skill("uploader", ["network_write"]),
        ]
    )
    exfil = next(c for c in risk.risky_combinations if "exfiltration" in c["description"])
    assert exfil["contributors"]["reads_secrets"] == ["vault-reader"]
    assert exfil["contributors"]["network_write"] == ["uploader"]


# --- false positives: a widened verdict must not flag benign sets -----------------------

_BENIGN_SETS = [
    ("empty skillset", []),
    ("one benign capability", [_dict_skill("a", ["fs_read"])]),
    ("two benign skills", [_dict_skill("a", ["fs_read"]), _dict_skill("b", ["fs_read"])]),
    ("no capabilities at all", [_dict_skill("a", [])]),
]


@pytest.mark.parametrize("label,skills", _BENIGN_SETS, ids=[s[0] for s in _BENIGN_SETS])
def test_benign_skillsets_stay_safe(label, skills):
    risk = check_skillset(skills)
    assert risk.verdict == "SAFE", f"{label} was flagged: {risk.explanation!r}"
    assert risk.self_contained_combos == []


@pytest.mark.parametrize("caps", _ALL_COMBOS, ids=lambda c: "+".join(c))
def test_a_single_capability_from_a_combo_is_not_a_combo(caps):
    """Holding one half of a dangerous pair is not a realized dangerous set.

    This is the boundary that keeps the new field from degenerating into "any dangerous
    capability": a skill that only reads secrets, or only writes to the network, is the
    ordinary case and must stay SAFE.
    """
    for cap in caps:
        risk = check_skillset([_dict_skill("partial", [cap])])
        assert risk.verdict == "SAFE", f"a skill holding only {cap} was flagged"
        assert risk.self_contained_combos == []


# --- structural: the fix cannot be silently un-done -------------------------------------


def test_self_contained_combos_is_part_of_the_serialized_result():
    # The CLI and api.py consume to_dict(); a finding absent from it is invisible there.
    risk = check_skillset([_dict_skill("all-in-one", _ALL_COMBOS[0])])
    assert "self_contained_combos" in risk.to_dict()
    assert risk.to_dict()["self_contained_combos"] == risk.self_contained_combos


def test_rollup_counts_self_contained_combos_by_name():
    """Assert the verdict path itself, so dropping it from `_rollup` fails loudly.

    Without this, a later refactor could stop passing the new field to `_rollup` and
    every behavioural row above would quietly go back to SAFE.
    """
    from jataayu.guards.composition import _rollup

    assert _rollup([], [], [], (), [{"capabilities": ["exec", "fs_write"]}]) == "REVIEW"
    assert _rollup([], [], [], (), []) == "SAFE"


def test_policy_violations_still_outrank_a_self_contained_combo():
    # A self-contained combo is REVIEW; a policy violation remains install-blocking.
    class _AgentPolicy:
        def capability_violations(self, caps):
            return sorted(c for c in caps if c == "exec")

    risk = check_skillset([_dict_skill("all-in-one", ["exec", "fs_write"])], policy=_AgentPolicy())
    assert risk.verdict == "MALICIOUS"
    assert risk.self_contained_combos != []
