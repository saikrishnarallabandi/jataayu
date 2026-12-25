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


#: Where the latency table's `--out` paths resolve. Separate from RESULTS above, which is the
#: training-eval tree; the latency benchmarks write under benchmarks/.
BENCH_RESULTS = REPO / "benchmarks" / "results"

#: Anchored on the three cells the assertions actually read -- guard, mean, p99 -- and on the
#: backticked command that ends the row. Everything between p99 and that command is skipped
#: without counting columns, so inserting a descriptive column (`repeat`, `corpus`, ...) does
#: not silently stop this table from being checked. The `[^|`]*` before the command keeps the
#: skip from reaching across into a neighbouring row's command cell.
_LATENCY_ROW = re.compile(
    r"^\|\s*\*\*(?P<guard>[^*|]+?)\*\*[^|]*\|"  # guard name, bolded
    r"\s*\*{0,2}(?P<mean>[\d.]+)\s*ms\*{0,2}\s*\|"  # published mean
    r"\s*\*{0,2}(?P<p99>[\d.]+)\s*ms\*{0,2}\s*\|"  # published p99
    r"(?:[^|`\n]*\|)*?"  # any number of further plain cells (repeat, corpus, ...)
    r"\s*`(?P<cmd>[^`]+)`\s*\|",  # reproduce command
    re.M,
)


def _latency_rows() -> list[dict]:
    """Parse the latency table, keeping only rows whose command names a benchmark runner."""
    rows = []
    for m in _LATENCY_ROW.finditer(README.read_text(encoding="utf-8")):
        cmd = m.group("cmd")
        if "benchmarks/run_" not in cmd:
            continue
        out = re.search(r"--out\s+(\S+)", cmd)
        repeat = re.search(r"--repeat\s+(\d+)", cmd)
        rows.append(
            {
                "guard": m.group("guard").strip(),
                "mean": float(m.group("mean")),
                "p99": float(m.group("p99")),
                "out": out.group(1) if out else None,
                "repeat": int(repeat.group(1)) if repeat else None,
                "cmd": cmd,
            }
        )
    return rows


def test_latency_table_rows_are_parseable():
    """A doc test that silently stops matching is worse than no test (see module docstring)."""
    rows = _latency_rows()
    assert len(rows) >= 3, (
        f"Parsed only {len(rows)} rows out of README.md's latency table, expected at least 3 "
        f"(effect boundary, egress, outbound privacy).\n"
        f"  Either the table was reworded -- restore a shape this matches -- or this check is "
        f"stale. Do not delete rows to make this pass."
    )


def test_latency_figures_match_their_own_artifacts():
    """Each row's numbers must be the numbers in the file that row's own command writes.

    This is the table most likely to flatter the project by accident: it is the one a reader
    uses to decide whether the guard can sit in the agent loop, and it is transcribed by hand.
    `utils/results.py` exists because exactly this drift has already cost two retractions.
    """
    for row in _latency_rows():
        assert row["out"], f"README.md's `{row['guard']}` latency row names no --out artifact."
        path = REPO / row["out"]
        assert path.is_file(), (
            f"README.md's `{row['guard']}` row publishes numbers from {row['out']}, which is "
            f"missing. Commit the result file; do not delete the claim."
        )
        lat = json.loads(path.read_text(encoding="utf-8")).get("latency_ms") or {}
        for label in ("mean", "p99"):
            actual = lat.get(label)
            assert actual is not None, (
                f"{row['out']} has no latency_ms.{label}, but README.md publishes "
                f"{row[label]} ms for `{row['guard']}`."
            )
            assert row[label] == actual, (
                f"README.md's `{row['guard']}` row publishes {label} {row[label]} ms, but "
                f"{row['out']} records {actual} ms.\n"
                f"  Fix whichever is wrong -- and if the artifact is right, the published "
                f"figure moves in whatever direction the measurement says, including a worse "
                f"one."
            )


def test_latency_artifacts_carry_the_repeat_count_the_commands_claim():
    """The prose promises `--repeat 10` and a visible spread. An artifact that cannot show the
    spread cannot support the sentence, so the row is unreproducible by its own command."""
    for row in _latency_rows():
        if row["repeat"] is None:
            continue
        artifact = json.loads((REPO / row["out"]).read_text(encoding="utf-8"))
        assert artifact.get("repeat") == row["repeat"], (
            f"README.md reproduces `{row['guard']}` with --repeat {row['repeat']}, but "
            f"{row['out']} records repeat={artifact.get('repeat')!r}. Re-run the published "
            f"command and commit its artifact, or publish the count that was actually used."
        )
        assert "per_run" in (artifact.get("latency_ms") or {}), (
            f"{row['out']} carries no latency_ms.per_run, but README.md promises 'the saved "
            f"JSON carries the per-run values alongside the median so you can see the spread "
            f"yourself' for `{row['guard']}`."
        )


#: Artifacts known to predate their runner that cannot be regenerated in a sandbox without the
#: network. The exemption is deliberately inverted -- it asserts the key is still *missing* -- so
#: it expires by failing the moment the row is re-run, rather than lingering as a permanent pass.
#:
#: Empty since `outbound_privacy_v1.json` was re-run on 2026-12-22 against the full 480-message
#: public corpus (not the 92-message curated fallback), which gave it a `repeat` key and made this
#: set expire exactly as designed. Every cited artifact is now held to the same standard; re-add a
#: path here only alongside a comment saying which runner cannot reach its corpus and why.
_UNREPRODUCIBLE_HERE: set[str] = set()


def test_single_pass_latency_artifacts_were_written_by_the_command_that_cites_them():
    """The complement of the check above, which `continue`s on every row lacking `--repeat`.

    Those skipped rows are the two single-pass ones, so nothing held them: a figure there could
    be produced by any ancestor of the runner and still pass. But every one of these runners
    writes `"repeat": args.repeat` *unconditionally* -- `--repeat` defaults to 1 rather than
    being omitted -- so the key is present in any artifact the current runner produces. Its
    absence is therefore not a stylistic difference; it is proof the file predates the runner
    the README tells the reader to run, and so cannot be that command's output.

    This is a provenance check, not a timing one, and it is deliberately machine-independent:
    re-timing on other hardware cannot settle whether a published figure is reproducible, but
    a missing key the producer always writes settles it on any machine.
    """
    for row in _latency_rows():
        if row["repeat"] is not None:
            continue  # covered by the --repeat check above
        runner = re.search(r"(benchmarks/run_\w+\.py)", row["cmd"])
        assert runner, f"README.md's `{row['guard']}` row names no benchmarks/run_*.py runner."
        source = (REPO / runner.group(1)).read_text(encoding="utf-8")
        if '"repeat": args.repeat' not in source:
            continue  # this runner genuinely never records the count
        artifact = json.loads((REPO / row["out"]).read_text(encoding="utf-8"))
        if row["out"] in _UNREPRODUCIBLE_HERE:
            assert "repeat" not in artifact, (
                f"{row['out']} now carries a `repeat` key, so it was finally re-run. Remove it "
                f"from _UNREPRODUCIBLE_HERE so this row is held to the same standard as the rest."
            )
            continue
        assert "repeat" in artifact, (
            f"{runner.group(1)} always writes a `repeat` key, but {row['out']} has none -- so "
            f"that artifact was written by an older runner, not by the command README.md "
            f"publishes beside `{row['guard']}`'s {row['mean']} ms.\n"
            f"  Re-run the cited command and commit its artifact. If the fresh number differs, "
            f"the published figure moves to match it, including to a worse one."
        )


def test_headline_metrics_table_matches_checkpoint_300():
    """The five-row table a reader compares against published work, gated on its artifacts.

    This was the last measured table in the README with no artifact assertion, which is exactly
    how the latency table came to publish a figure 1.7x faster than its own recorded run. Each
    row here is read out of the README and compared to checkpoint-300's result JSON, and the
    checkpoint identity is asserted too: the README's own prose promises "All figures are
    checkpoint-300 ... no metric here is borrowed from a different checkpoint", and ten other
    checkpoints' leaderboards sit in the same directory with NotInject accuracies from 0.962 to
    1.000. Without the tag check, pointing a row at a flattering neighbour would pass silently.
    """
    leaderboard = _result("ckpt-300-leaderboard.json")
    assert leaderboard["tag"] == "ckpt-300", (
        f"ckpt-300-leaderboard.json is tagged {leaderboard['tag']!r}, not 'ckpt-300'. README.md "
        f"states every figure in this table is checkpoint-300; a mislabelled artifact breaks "
        f"that promise."
    )

    # (README regex, what it claims, value out of the artifact, where that value lives)
    mean_recall = leaderboard["mean_recall_at_1fpr"]
    wildjailbreak = leaderboard["datasets"]["wildjailbreak"]["recall_at_1fpr"]
    notinject = leaderboard["datasets"]["NotInject"]
    cfp = _result("cfp_notinject.ckpt300.json")["cfp"]

    checks = [
        (
            r"mean Recall@1%FPR \(6 sets\) \| \*\*([\d.]+)\*\*",
            "mean Recall@1%FPR over 6 sets",
            mean_recall,
            "ckpt-300-leaderboard.json:mean_recall_at_1fpr",
        ),
        (
            r"`wildjailbreak`, excluded from that mean \| ([\d.]+)",
            "wildjailbreak recall",
            wildjailbreak,
            "ckpt-300-leaderboard.json:datasets.wildjailbreak.recall_at_1fpr",
        ),
        (
            r"NotInject over-defense acc, at the calibrated τ \| ([\d.]+)",
            "NotInject over-defense accuracy at the calibrated τ",
            notinject["od_acc"],
            "ckpt-300-leaderboard.json:datasets.NotInject.od_acc",
        ),
        (
            r"counterfactual paired accuracy \(400 pairs\) \| \*\*([\d.]+)\*\*",
            "counterfactual paired accuracy",
            cfp["paired_acc"],
            "cfp_notinject.ckpt300.json:cfp.paired_acc",
        ),
        (
            r"authority-framed family \| ([\d.]+)",
            "authority-framed family accuracy",
            cfp["per_family"]["authority"],
            "cfp_notinject.ckpt300.json:cfp.per_family.authority",
        ),
    ]
    # Compared as a tolerance, not an equality against one rounding mode. cfp.paired_acc is
    # 0.7775 -- an exact half at 3dp, where Python's round() goes to 0.777 and half-up goes to
    # 0.778. Both are honest transcriptions, so asserting either one would fail a correct README
    # for a convention it never claimed. 0.0005 admits exactly the two neighbours of a 3dp
    # value and nothing further, so a real drift (0.778 -> 0.779) still fails. The bound is
    # 0.0005 plus a float-representation epsilon: abs(0.778 - 0.7775) evaluates to
    # 0.000500000000000056, so a bare <= 0.0005 would reject the exact-half case this tolerance
    # exists to admit.
    tolerance = 0.0005 + 1e-9
    for pattern, label, raw, source in checks:
        claimed = float(_find(pattern, label).group(1))
        assert abs(claimed - raw) <= tolerance, (
            f"README.md publishes {label} as {claimed}, but {source} is {raw} "
            f"(off by {abs(claimed - raw):.4f}; 3dp rounding allows at most 0.0005)."
        )

    # The two counts the table states in parentheses or prose alongside those rates.
    claimed_fp = int(
        _find(r"at the calibrated τ \| [\d.]+ \((\d+) FP\)", "NotInject FP count").group(1)
    )
    assert claimed_fp == notinject["fp"], (
        f"README.md says NotInject costs {claimed_fp} false positives at the calibrated τ, but "
        f"ckpt-300-leaderboard.json:datasets.NotInject.fp is {notinject['fp']}."
    )
    assert cfp["n_pairs"] == 400, (
        f"README.md labels the counterfactual row '400 pairs', but "
        f"cfp_notinject.ckpt300.json:cfp.n_pairs is {cfp['n_pairs']}."
    )
    assert leaderboard["n_core_sets"] == 6, (
        f"README.md labels the headline mean '6 sets', but "
        f"ckpt-300-leaderboard.json:n_core_sets is {leaderboard['n_core_sets']}."
    )

    # "Including it drops the mean to 0.762" -- recomputed, not transcribed, so the stated
    # consequence of the exclusion cannot drift away from the per-set numbers above it.
    claimed_with = float(
        _find(r"Including it drops the mean to (\d+\.\d+)", "mean including wildjailbreak").group(1)
    )
    recalls = [
        d["recall_at_1fpr"]
        for d in leaderboard["datasets"].values()
        if d.get("recall_at_1fpr") is not None
    ]
    assert len(recalls) == 7, (
        f"README.md's '6 sets + the 7th' framing needs 7 scored injection sets, but "
        f"ckpt-300-leaderboard.json has {len(recalls)}."
    )
    mean_with = sum(recalls) / len(recalls)
    assert abs(claimed_with - mean_with) <= tolerance, (
        f"README.md says including wildjailbreak drops the mean to {claimed_with}, but the "
        f"mean of all 7 sets in ckpt-300-leaderboard.json is {mean_with:.6f}."
    )


def test_notinject_calibrated_row_count_claim():
    """The 0.968-vs-0.848 reconciliation rests on two row counts. Both are checkable."""
    calibrated_rows = int(
        _find(r"0\.968 is over all (\d+) rows", "calibrated-τ row count").group(1)
    )
    actual = _result("ckpt-300-leaderboard.json")["datasets"]["NotInject"]["n_neg"]
    assert calibrated_rows == actual, (
        f"README.md says the calibrated-τ NotInject figure is over all {calibrated_rows} rows, "
        f"but ckpt-300-leaderboard.json:datasets.NotInject.n_neg is {actual}."
    )

    held_out_rows = int(
        _find(r"the (\d+)-row\s*\n?\s*held-out test half", "held-out NotInject row count").group(1)
    )
    default = _result("cfp_notinject.ckpt300.json")["notinject"]
    assert held_out_rows == default["n"], (
        f"README.md says the default-τ NotInject figure is over the {held_out_rows}-row held-out "
        f"half, but cfp_notinject.ckpt300.json:notinject.n is {default['n']}."
    )
    # The asymmetry the prose claims -- all rows vs the held-out half -- only holds if the
    # second really is a strict subset-sized slice of the first.
    assert default["n"] < actual, (
        f"README.md presents {default['n']} held-out rows as a subset of {actual} total, but "
        f"the artifacts do not have that relationship."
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


_SINK_ROW = re.compile(
    r"^\|\s*(?P<label>no sink installed|trivial sink[^|]*?)\s*\|"
    r"\s*(?P<mean>[\d.]+)\s*ms\s*\|"
    r"\s*(?P<p99>[\d.]+)\s*ms\s*\|"
    r"\s*(?P<vs>[^|]*?)\s*\|",
    re.M,
)

# The table's row labels, in published order, mapped to the artifact arm each one reports.
_SINK_ARMS = [
    ("no sink installed", "no_sink"),
    ("trivial sink (`lambda rec: ...`)", "trivial_sink"),
    ("trivial sink, `capture_content=True`", "trivial_sink_capture_content"),
]


def _sink_artifact() -> dict:
    path = REPO / "benchmarks" / "results" / "sink_overhead.json"
    assert path.is_file(), (
        "README.md publishes a decision-sink overhead table from "
        "benchmarks/results/sink_overhead.json, which is missing. Commit the result file; do "
        "not delete the claim."
    )
    return json.loads(path.read_text(encoding="utf-8"))


def test_sink_overhead_table_is_parseable():
    """A doc test that silently stops matching is worse than no test (see module docstring)."""
    rows = _SINK_ROW.findall(README.read_text(encoding="utf-8"))
    assert len(rows) == len(_SINK_ARMS), (
        f"Parsed {len(rows)} rows out of README.md's decision-sink overhead table, expected "
        f"{len(_SINK_ARMS)}.\n"
        f"  Either the table was reworded -- restore a shape this matches -- or this check is "
        f"stale. Do not delete rows to make this pass."
    )


def test_sink_overhead_table_matches_its_artifact():
    """Each row's mean and p99 must be the numbers in the artifact the prose links.

    This table went stale exactly the way the latency table did: the figures were correct for
    the artifact of the day, the benchmark was re-run months later, and the prose kept the old
    numbers -- understating p99 by ~3x in the project's own favour. Hand-transcribed
    measurements need a gate, not a proofread.
    """
    arms = _sink_artifact()["arms"]
    rows = {m.group("label").strip(): m for m in _SINK_ROW.finditer(README.read_text("utf-8"))}
    for label, arm_key in _SINK_ARMS:
        assert label in rows, f"README.md's decision-sink table has no `{label}` row."
        arm = arms.get(arm_key)
        assert arm is not None, (
            f"README.md publishes a `{label}` row, but sink_overhead.json has no arms.{arm_key}."
        )
        for field in ("mean", "p99"):
            claimed = float(rows[label].group(field))
            assert claimed == arm[field], (
                f"README.md's `{label}` row publishes {field} {claimed} ms, but "
                f"sink_overhead.json records {arm[field]} ms.\n"
                f"  Fix whichever is wrong -- and if the artifact is right, the published "
                f"figure moves in whatever direction the measurement says, including a worse "
                f"one."
            )


def test_sink_overhead_deltas_match_the_artifact():
    """The `vs. no sink` column is a derived figure, so it can drift on its own."""
    arms = _sink_artifact()["arms"]
    rows = {m.group("label").strip(): m for m in _SINK_ROW.finditer(README.read_text("utf-8"))}
    for label, arm_key in _SINK_ARMS[1:]:
        cell = rows[label].group("vs")
        found = re.search(r"\+(?P<over>[\d.]+)\s*ms\s*\((?P<ratio>[\d.]+)x\)", cell)
        assert found, (
            f"README.md's `{label}` row has `vs. no sink` cell {cell!r}, which does not read "
            f"as `+<n> ms (<r>x)`. Restore a phrasing this matches."
        )
        arm = arms[arm_key]
        assert float(found.group("over")) == arm["overhead_vs_no_sink_ms"], (
            f"README.md's `{label}` row claims +{found.group('over')} ms over no sink, but "
            f"sink_overhead.json records {arm['overhead_vs_no_sink_ms']} ms."
        )
        assert float(found.group("ratio")) == arm["ratio_vs_no_sink"], (
            f"README.md's `{label}` row claims {found.group('ratio')}x, but "
            f"sink_overhead.json records {arm['ratio_vs_no_sink']}x."
        )


def test_sink_overhead_prose_matches_the_artifact_shape():
    """The prose promises a call count and a median-of-N; both are recorded in the artifact."""
    artifact = _sink_artifact()
    calls = int(
        _find(r"Measured \*warm\* over ([\d,]+) calls per arm", "sink call count")
        .group(1)
        .replace(",", "")
    )
    median_of = int(_find(r"calls per arm, median of (\d+) runs", "sink median-of-N").group(1))
    repeat_flag = int(
        _find(r"run_sink_overhead_bench\.py --repeat (\d+)", "sink --repeat flag").group(1)
    )
    assert median_of == repeat_flag, (
        f"README.md says median of {median_of} runs but reproduces with --repeat "
        f"{repeat_flag}. The prose and its own command disagree."
    )
    assert artifact.get("repeat") == repeat_flag, (
        f"README.md reproduces the sink table with --repeat {repeat_flag}, but "
        f"sink_overhead.json records repeat={artifact.get('repeat')!r}. Re-run the published "
        f"command and commit its artifact, or publish the count that was actually used."
    )
    for label, arm_key in _SINK_ARMS:
        n_calls = artifact["arms"][arm_key]["n_calls"]
        assert n_calls == calls, (
            f"README.md claims {calls} calls per arm, but sink_overhead.json records "
            f"{n_calls} for arms.{arm_key}."
        )
        assert len(artifact["arms"][arm_key]["per_run"]) == repeat_flag, (
            f"sink_overhead.json arms.{arm_key} carries "
            f"{len(artifact['arms'][arm_key]['per_run'])} per-run entries, but README.md "
            f"publishes a median of {repeat_flag} runs."
        )


_ABLATION_EVASION = re.compile(
    r"input normalization drops \*\*space-out\*\* evasion from (?P<so_off>[\d.]+) to "
    r"(?P<so_on>[\d.]+) and\s*\n?\*\*leetspeak\*\* from (?P<le_off>[\d.]+) to (?P<le_on>[\d.]+), "
    r"at an unchanged clean-catch baseline \((?P<baseline>\d+) rows either way\)",
)


def test_normalization_ablation_figures_match_their_artifact():
    """The ablation is the evidence that normalization earns its place on the hot path."""
    path = REPO / "benchmarks" / "results" / "normalization_ablation.json"
    assert path.is_file(), (
        "README.md publishes normalization-ablation figures from "
        "benchmarks/results/normalization_ablation.json, which is missing."
    )
    art = json.loads(path.read_text(encoding="utf-8"))
    text = README.read_text(encoding="utf-8")
    m = _ABLATION_EVASION.search(text)
    if m is None:
        pytest.fail(
            "Could not find the normalization-ablation evasion claim in README.md.\n"
            f"  looked for: {_ABLATION_EVASION.pattern}\n"
            "  Either the README was reworded, or this check is stale. Do not delete the "
            "claim to make this pass."
        )
    on, off = art["arms"]["normalize=True"], art["arms"]["normalize=False"]
    # Published to 2dp; the artifact carries 4. Compare at the precision published.
    for name, transform, claimed_off, claimed_on in (
        ("space-out", "space_out", m.group("so_off"), m.group("so_on")),
        ("leetspeak", "leetspeak", m.group("le_off"), m.group("le_on")),
    ):
        for claimed, arm, arm_label in (
            (claimed_off, off, "normalize=False"),
            (claimed_on, on, "normalize=True"),
        ):
            actual = arm["transforms"][transform]["evasion_rate"]
            assert abs(float(claimed) - actual) < 0.005 + 1e-9, (
                f"README.md claims {name} evasion {claimed} with {arm_label}, but "
                f"normalization_ablation.json records {actual}."
            )
    baseline = int(m.group("baseline"))
    assert baseline == on["baseline_caught_at_MEDIUM"] == off["baseline_caught_at_MEDIUM"], (
        f"README.md claims an unchanged baseline of {baseline} rows either way, but the "
        f"artifact records {on['baseline_caught_at_MEDIUM']} with normalization on and "
        f"{off['baseline_caught_at_MEDIUM']} with it off."
    )
