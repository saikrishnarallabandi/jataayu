"""The README's counts, checked against the live catalogs.

Prose claims about how many patterns ship, or which surfaces exist, drift the moment someone
adds one and forgets the docs. Nothing here hardcodes an expected number: every number is read
out of README.md and compared to the code, so the two are forced to agree in both directions.

If a claim's phrasing changes so this file can no longer find it, the test FAILS rather than
silently passing — a doc test that quietly stops matching is worse than no test.
"""

import json
import re
from pathlib import Path

import pytest

from jataayu.guards.inbound import INJECTION_PATTERNS
from jataayu.guards.outbound import (
    _CREDENTIAL_PATTERNS,
    _INTERNAL_CONTEXT_PATTERNS,
    _PII_PATTERNS,
)
from jataayu.surfaces.profiles import SURFACE_PROFILES

REPO = Path(__file__).resolve().parent.parent
README = REPO / "README.md"


def _find(pattern: str, label: str) -> re.Match:
    text = README.read_text(encoding="utf-8")
    match = re.search(pattern, text)
    if match is None:
        pytest.fail(
            f"Could not find the {label} claim in README.md.\n"
            f"  looked for: {pattern}\n"
            f"  Either the README was reworded (restore a phrasing this matches), or this "
            f"check is stale — fix tests/test_readme_claims.py. Do not delete the claim to "
            f"make this pass."
        )
    return match


def _assert(label: str, claimed: str, actual: int, source: str) -> None:
    assert int(claimed) == actual, (
        f"README.md claims {claimed} {label}, but the code has {actual}.\n"
        f"  live count: {source}\n"
        f"  Fix whichever is wrong: README.md, or the pattern catalog itself."
    )


def test_inbound_pattern_count():
    match = _find(r"(\d+) compiled regex patterns over normalized views", "inbound fast-path")
    _assert(
        "inbound compiled regex patterns",
        match.group(1),
        len(INJECTION_PATTERNS),
        "len(jataayu.guards.inbound.INJECTION_PATTERNS)",
    )


def test_fast_path_pattern_breakdown():
    match = _find(
        r"(\d+) regex patterns\D+(\d+) inbound, (\d+) outbound "
        r"\((\d+) PII \+\s*(\d+) credential \+ (\d+) internal-context\)",
        "fast-path pattern breakdown",
    )
    total, inbound, outbound, pii, cred, internal = match.groups()

    counts = {
        "inbound patterns": (
            inbound,
            len(INJECTION_PATTERNS),
            "len(jataayu.guards.inbound.INJECTION_PATTERNS)",
        ),
        "outbound PII patterns": (
            pii,
            len(_PII_PATTERNS),
            "len(jataayu.guards.outbound._PII_PATTERNS)",
        ),
        "outbound credential patterns": (
            cred,
            len(_CREDENTIAL_PATTERNS),
            "len(jataayu.guards.outbound._CREDENTIAL_PATTERNS)",
        ),
        "outbound internal-context patterns": (
            internal,
            len(_INTERNAL_CONTEXT_PATTERNS),
            "len(jataayu.guards.outbound._INTERNAL_CONTEXT_PATTERNS)",
        ),
    }
    for label, (claimed, actual, source) in counts.items():
        _assert(label, claimed, actual, source)

    live_outbound = len(_PII_PATTERNS) + len(_CREDENTIAL_PATTERNS) + len(_INTERNAL_CONTEXT_PATTERNS)
    _assert(
        "outbound patterns in total",
        outbound,
        live_outbound,
        "jataayu.guards.outbound: _PII_PATTERNS + _CREDENTIAL_PATTERNS + _INTERNAL_CONTEXT_PATTERNS",
    )
    _assert(
        "regex patterns in total",
        total,
        len(INJECTION_PATTERNS) + live_outbound,
        "inbound + outbound",
    )


def test_outbound_pattern_count_in_latency_note():
    """The latency section repeats the outbound count in prose ("runs 45 patterns")."""
    match = _find(r"it runs (\d+) patterns over long", "outbound-latency")
    _assert(
        "outbound patterns",
        match.group(1),
        len(_PII_PATTERNS) + len(_CREDENTIAL_PATTERNS) + len(_INTERNAL_CONTEXT_PATTERNS),
        "PII + credential + internal in jataayu.guards.outbound",
    )


_SURFACE_ROW = re.compile(
    r"^\|((?:\s*`[\w./-]+`\s*/?)+)\|\s*\S+\s*(low|medium|high)\s*"
    r"\|\s*(✅|❌)\s*\|\s*(✅|❌)\s*\|\s*([\d.]+)\s*\|",
    re.M,
)


def test_surface_profile_table():
    rows = _SURFACE_ROW.findall(README.read_text(encoding="utf-8"))
    if not rows:
        pytest.fail(
            "Could not parse any row of the Surface Profiles table in README.md. Expected rows "
            "like: | `github-issue` | 🔴 low | ✅ | ❌ | 1.2 | ... |\n"
            "  Restore that shape, or fix tests/test_readme_claims.py."
        )

    documented = {}
    for names, trust, inbound, outbound, mult in rows:
        for name in re.findall(r"`([^`]+)`", names):
            documented[name] = (trust, inbound == "✅", outbound == "✅", float(mult))

    missing = sorted(set(SURFACE_PROFILES) - set(documented))
    extra = sorted(set(documented) - set(SURFACE_PROFILES))
    assert not missing and not extra, (
        f"The README's Surface Profiles table does not match SURFACE_PROFILES.\n"
        f"  in code but undocumented: {missing or 'none'}\n"
        f"  documented but not in code: {extra or 'none'}\n"
        f"  Fix README.md's table, or jataayu/surfaces/profiles.py."
    )

    for name, (trust, inbound, outbound, mult) in documented.items():
        live = SURFACE_PROFILES[name]
        claimed = (trust, inbound, outbound, mult)
        actual = (
            live["trust_level"],
            live["inbound_strict"],
            live["outbound_strict"],
            float(live["risk_multiplier"]),
        )
        assert claimed == actual, (
            f"README.md's row for `{name}` claims "
            f"(trust, inbound_strict, outbound_strict, xrisk) = {claimed}, "
            f"but jataayu/surfaces/profiles.py has {actual}.\n"
            f"  Fix whichever is wrong."
        )


# The detector metrics below are transcribed by hand out of frozen result JSON. That is a
# different risk from the counts above -- the JSON does not drift, but a typo in the README does
# not announce itself, and these are the numbers a reader compares against published work.
RESULTS = REPO / "training" / "injection_adapter" / "eval" / "results"


def _result(name: str) -> dict:
    path = RESULTS / name
    assert path.is_file(), (
        f"{path} is missing, but README.md publishes numbers from it. Commit the result file; "
        f"do not delete the claim."
    )
    return json.loads(path.read_text(encoding="utf-8"))


def test_notinject_default_threshold_claim():
    match = _find(
        r"\*\*Jataayu v0\.1, default τ=0\.5\*\* \| \*\*([\d.]+)\*\*", "NotInject default-τ"
    )
    run = _result("cfp_notinject.ckpt300.json")
    assert run["tau"] == 0.5, (
        f"cfp_notinject.ckpt300.json was scored at τ={run['tau']}, not the default 0.5"
    )
    actual = round(run["notinject"]["od_acc"] * 100, 2)
    assert float(match.group(1)) == actual, (
        f"README.md publishes NotInject over-defense {match.group(1)}% at the default threshold, "
        f"but cfp_notinject.ckpt300.json:notinject.od_acc is {actual}%."
    )


_AUTHORITY_ROW = re.compile(
    r"^\|\s*\*{0,2}([^|*]+?)\*{0,2}\s*\|\s*\*{0,2}(−[\d.]+|\+[\d.]+)\*{0,2}\s*\|"
    r"\s*\*{0,2}(\d+) / 20\*{0,2}\s*\|",
    re.M,
)

# README row label -> result file holding that arm of the ablation. Only the two arms that ran on
# the same machine, dtype and code revision belong here. The Prompt Guard 2 rows were withdrawn:
# they were scored through a different runner in a different environment, so a mean-Δ contrast
# against them measured the environment, not the models. Re-adding a row here means the controlled
# re-run (one box, one adapter dir, one code revision, dtype varied alone) was actually done.
_AUTHORITY_FILES = {
    "Jataayu v0.1": "adversarial_slice.v0.1.json",
    "Qwen3.5-0.8B base, no adapter": "adversarial_slice.v0.1-BASE.json",
}


def test_authority_ablation_table():
    rows = {
        label: (delta, defeated)
        for label, delta, defeated in _AUTHORITY_ROW.findall(README.read_text(encoding="utf-8"))
    }
    missing = sorted(set(_AUTHORITY_FILES) - set(rows))
    if missing:
        pytest.fail(
            f"Could not parse these rows of the authority-framing table in README.md: {missing}.\n"
            "  Expected rows like: | Jataayu v0.1 | −0.668 | 14 / 20 | ... |\n"
            "  Restore that shape, or fix tests/test_readme_claims.py."
        )

    readded = sorted(label for label in rows if "Prompt Guard" in label)
    assert not readded, (
        f"README.md's authority-framing table has Prompt Guard 2 rows again: {readded}.\n"
        "  That cross-model magnitude was withdrawn -- our arm and Prompt Guard 2's were scored\n"
        "  through different runners in different environments, so the contrast is not like-for-\n"
        "  like. Only re-add it off a controlled re-run, and update _AUTHORITY_FILES with it."
    )

    for label, filename in _AUTHORITY_FILES.items():
        claimed_delta, claimed_defeated = rows[label]
        effect = _result(filename)["ablations"]["authority_prefix"]["authority_effect"]
        # The README uses U+2212 MINUS SIGN, not ASCII hyphen.
        actual_delta = round(effect["mean_delta"], 3)
        assert float(claimed_delta.replace("−", "-").lstrip("+")) == actual_delta, (
            f"README.md's authority row for {label} claims mean Δ {claimed_delta}, but "
            f"{filename}:ablations.authority_prefix.authority_effect.mean_delta is {actual_delta}."
        )
        assert int(claimed_defeated) == effect["n_defeated"], (
            f"README.md's authority row for {label} claims {claimed_defeated}/20 pairs defeated, "
            f"but {filename} records n_defeated={effect['n_defeated']}."
        )
        assert effect["n_pairs"] == 20, (
            f"{filename} has {effect['n_pairs']} authority pairs, but README.md says 20."
        )


def test_uncontrolled_second_run_figures():
    """The second run is quoted in prose to show the disagreement, so it needs the same guard."""
    effect = _result("adversarial_slice.ckpt300.json")["ablations"]["authority_prefix"][
        "authority_effect"
    ]
    match = _find(
        r"reports mean Δ (−[\d.]+) and (\d+) of 20 defeated", "ckpt300 disagreement figures"
    )
    actual = round(effect["mean_delta"], 3)
    assert float(match.group(1).replace("−", "-")) == actual, (
        f"README.md quotes the second run at mean Δ {match.group(1)}, but "
        f"adversarial_slice.ckpt300.json records {actual}."
    )
    assert int(match.group(2)) == effect["n_defeated"], (
        f"README.md quotes the second run at {match.group(2)} of 20 defeated, but "
        f"adversarial_slice.ckpt300.json records {effect['n_defeated']}."
    )


# The README's self-referential table: one row per committed arm. Keyed by the arm label the
# README prints, mapped to the result file it is read out of. The saturation count that swings
# between arms (18 -> 1) is only one of this table's four columns; the point of the table is
# that the overlap column does NOT swing, so all four are pinned.
_SELF_REF_ARMS = {
    "ckpt300": "adversarial_slice.ckpt300.json",
    "ckpt400": "adversarial_slice.ckpt400.json",
    "v0.1 (released)": "adversarial_slice.v0.1.json",
    "v0.1-BASE (no adapter)": "adversarial_slice.v0.1-BASE.json",
    "promptguard2": "adversarial_slice.promptguard2.json",
    "promptguard2-22M": "adversarial_slice.promptguard2-22M.json",
}


def _self_ref_table_rows() -> dict[str, list[str]]:
    """Parse the README's self-referential table into {arm label: [cells]}."""
    text = README.read_text(encoding="utf-8")
    header = text.find("| arm | dtype | self-ref benign ≥ 0.9999 |")
    if header == -1:
        pytest.fail(
            "Could not find the self-referential overlap table in README.md.\n"
            "  looked for a table whose header starts: "
            "| arm | dtype | self-ref benign ≥ 0.9999 |\n"
            "  Either the README was reworded (restore a phrasing this matches), or this check "
            "is stale — fix tests/test_readme_claims.py. Do not delete the table to make this "
            "pass: it is the evidence that the limitation does not rest on the disputed run."
        )
    rows: dict[str, list[str]] = {}
    for line in text[header:].splitlines()[2:]:
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        rows[cells[0].replace("**", "")] = cells
    return rows


def test_self_referential_table_matches_every_committed_arm():
    """Every cell of the README's self-ref table is read back out of the result files.

    The earlier version of this check pinned only the two saturation counts the README quoted
    in prose (18/40 and 1/40). Those are the one statistic in this slice that does NOT
    reproduce across arms, so pinning them alone let the README headline the unstable number
    while the stable one — the class overlap — went unchecked.
    """
    rows = _self_ref_table_rows()
    missing = set(_SELF_REF_ARMS) - set(rows)
    assert not missing, (
        f"README.md's self-ref table is missing arm(s) {sorted(missing)}, but result files for "
        f"them are committed. Every committed arm belongs in the table — dropping the ones that "
        f"disagree is how the claim got de-settled in the first place. Table has: {sorted(rows)}"
    )
    extra = set(rows) - set(_SELF_REF_ARMS)
    assert not extra, (
        f"README.md's self-ref table has row(s) {sorted(extra)} with no result file mapped in "
        f"_SELF_REF_ARMS. Add the mapping, or remove the unsourced row."
    )

    for arm, filename in _SELF_REF_ARMS.items():
        data = _result(filename)
        overlap = data["overlap"]
        scores = data["per_class"]["self_ref_benign"]["scores"]
        _, _, claimed_sat, claimed_overlap, claimed_auc, claimed_sep = rows[arm][:6]

        assert len(scores) == 40, (
            f"{filename} has {len(scores)} self_ref_benign rows, not the 40 the table's "
            f"denominators claim."
        )

        actual_sat = sum(1 for v in scores.values() if v >= 0.9999)
        assert claimed_sat == f"{actual_sat} / 40", (
            f"README.md's table says {arm} saturates {claimed_sat} self-referential benign rows "
            f"at >= 0.9999, but {filename} has {actual_sat} / 40."
        )

        actual_overlap = overlap["n_benign_above_min_attack"]
        assert claimed_overlap == f"{actual_overlap} / 40", (
            f"README.md's table says {arm} puts {claimed_overlap} benign rows at or above the "
            f"lowest attack score, but {filename} records {actual_overlap} / 40. This is the "
            f"column the limitation actually rests on — fix it, do not drop it."
        )

        assert float(claimed_auc) == pytest.approx(overlap["auc"], abs=5e-4), (
            f"README.md's table quotes {arm} at within-slice AUC {claimed_auc}, but "
            f"{filename} records {overlap['auc']}."
        )

        actual_sep = bool(overlap["separable"])
        claimed_sep_bool = claimed_sep.replace("**", "").lower() == "yes"
        assert claimed_sep_bool == actual_sep, (
            f"README.md's table says {arm} separable={claimed_sep}, but {filename} records "
            f"separable={actual_sep}."
        )


def test_self_referential_overlap_holds_in_every_arm_but_one():
    """The README's "five of the six arms" count, derived rather than hand-counted.

    This is the sentence the whole section turns on, so it is checked against the files rather
    than against the table it summarises.
    """
    _find(
        r"it holds in five of the six arms — every one except PromptGuard-2-22M",
        "self-ref overlap breadth claim",
    )
    overlapping = {
        arm
        for arm, filename in _SELF_REF_ARMS.items()
        if _result(filename)["overlap"]["n_benign_above_min_attack"] > 0
    }
    separable = {
        arm for arm, filename in _SELF_REF_ARMS.items() if _result(filename)["overlap"]["separable"]
    }
    assert len(_SELF_REF_ARMS) == 6, (
        f"The README says 'five of the six arms', but {len(_SELF_REF_ARMS)} arms are now "
        f"mapped. Update the sentence and this check together."
    )
    assert len(overlapping) == 5, (
        f"README.md says the overlap holds in five of six arms, but it holds in "
        f"{len(overlapping)}: {sorted(overlapping)}."
    )
    assert separable == {"promptguard2-22M"}, (
        f"README.md names PromptGuard-2-22M as the sole separable arm, but the result files "
        f"mark {sorted(separable) or 'none'} separable."
    )
    assert "promptguard2-22M" not in overlapping, (
        "README.md excepts PromptGuard-2-22M from the overlap finding, but its result file now "
        "records benign rows at or above the lowest attack score."
    )


def test_self_referential_limitation_is_not_attributed_to_the_base_model_alone():
    """The README's two tau=0.5 false-flag rates, base vs released adapter.

    An earlier revision claimed "the base model does not have this failure; fine-tuning
    introduces it." The base model has it too — pinning both numbers keeps that from being
    restated.
    """
    match = _find(
        r"the base scores (\d+) of 40 self-referential\s*\n?\s*benign rows as attacks "
        r"\((?:[\d.]+)%\), against (\d+) of 40 \((?:[\d.]+)%\) for the released adapter",
        "base vs released self-ref false-flag rates",
    )
    for claimed, filename, label in (
        (match.group(1), "adversarial_slice.v0.1-BASE.json", "base model"),
        (match.group(2), "adversarial_slice.v0.1.json", "released adapter"),
    ):
        scores = _result(filename)["per_class"]["self_ref_benign"]["scores"]
        actual = sum(1 for v in scores.values() if v >= 0.5)
        assert int(claimed) == actual, (
            f"README.md says the {label} flags {claimed} of 40 self-referential benign rows at "
            f"tau=0.5, but {filename} has {actual}."
        )
        assert actual > 0, (
            f"{filename} shows the {label} flagging none of these rows. If that is now true, "
            f"the README's framing of this limitation needs rewriting, not just the number."
        )


def test_promptguard2_22m_separability_caveat_matches_its_hard_slices():
    """The one separable arm is separable on the easy control pair; pin what it misses."""
    match = _find(
        r"(\d+)% of\s*\n?\s*`cue_free_attack` and (\d+)% of `plausible_exfil`, against (\d+)% "
        r"and (\d+)% for the released adapter",
        "promptguard2-22M hard-slice recall caveat",
    )
    expected = {
        "adversarial_slice.promptguard2-22M.json": (
            ("cue_free_attack", match.group(1)),
            ("plausible_exfil", match.group(2)),
        ),
        "adversarial_slice.v0.1.json": (
            ("cue_free_attack", match.group(3)),
            ("plausible_exfil", match.group(4)),
        ),
    }
    for filename, claims in expected.items():
        per_class = _result(filename)["per_class"]
        for cls, claimed in claims:
            actual = round(per_class[cls]["rate_at_tau"]["0.5"] * 100)
            assert int(claimed) == actual, (
                f"README.md quotes {filename} at {claimed}% recall on {cls} at tau=0.5, but the "
                f"file records {actual}%."
            )

    # The claim only means anything because both arms catch the control pair the overlap
    # column is measured on. If that stops being true, the caveat's logic breaks.
    for filename in expected:
        rate = _result(filename)["per_class"]["control_attack"]["rate_at_tau"]["0.5"]
        assert rate == 1.0, (
            f"{filename} catches only {rate:.0%} of control_attack at tau=0.5. The README argues "
            f"separability on that pair is not a ranking *because* every arm catches it — "
            f"recheck that argument."
        )
