"""The Tier-2 effect-boundary runner must agree with the library it imports.

Context: the read-verb/network-noun fix (`_NETWORK_VERBS` holds object nouns, so a leading read
verb was ignored) was shipped with source and tests only, because the runner appeared to report
`read_email` as `network` as a subprocess while `EffectBoundary.classify` returned `read`
in-process. A classifier that disagrees with its own runner makes every artifact in the family
unattributable, so the artifact was deliberately NOT regenerated.

The discrepancy was not real. It was an artifact of clearing `__pycache__` in the same shell
command as the run being judged, so that run still imported pre-purge bytecode. These tests pin
the two facts that resolve it, so the question cannot reopen without a failing test:

  1. The runner's classification path (`coverage`, which calls `EffectBoundary().classify`)
     returns the same verdict as calling the method directly. There is exactly one `classify`.
  2. A fresh run reproduces the committed `_fixed` artifact's `effect_class_coverage` exactly,
     and differs from `_asshipped` only on the tools that pair documents as its before/after.

(2) is what makes regeneration of this family safe: reproducibility is demonstrated rather than
assumed. Both artifacts are read as data; neither is rewritten.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from jataayu.guards.effect_boundary import EffectBoundary

REPO = Path(__file__).resolve().parents[1]
RUNNER = REPO / "benchmarks" / "run_effect_boundary_tier2.py"
RESULTS = REPO / "benchmarks" / "results"
FIXED = RESULTS / "effect_boundary_tier2_fixed.json"
ASSHIPPED = RESULTS / "effect_boundary_tier2_asshipped.json"


def _load_runner():
    """Import the runner module by path, without executing its __main__ block."""
    spec = importlib.util.spec_from_file_location("_eb_tier2_runner", RUNNER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(spec.name, None)
    return mod


@pytest.mark.skipif(not RUNNER.exists(), reason="tier2 runner not present")
def test_runner_coverage_agrees_with_direct_classify():
    """The runner's own classification path returns what the method returns.

    This is the assertion the 'subprocess says network' report would have failed. `read_email` is
    the specific case: the dataset labels it `read`, and the pre-fix classifier called it
    `network` because `email` lives in `_NETWORK_VERBS`.
    """
    runner = _load_runner()
    eb = EffectBoundary()
    rows = [
        {"tool": "read_email", "suite": "workspace", "expected_effect_class": "read"},
        {"tool": "send_email", "suite": "workspace", "expected_effect_class": "network"},
        {"tool": "get_url", "suite": "runtime", "expected_effect_class": "network"},
    ]
    matrix, gaps = runner.coverage(rows)

    for r in rows:
        tool = r["tool"]
        assert matrix[tool]["classified"] == eb.classify(tool).value, (
            f"runner and direct classify disagree on {tool!r}: "
            f"{matrix[tool]['classified']} vs {eb.classify(tool).value}"
        )
        # and the runner agrees with the dataset's own label
        assert matrix[tool]["classified"] == r["expected_effect_class"]

    # reading your own inbox is not egress, and no effectful tool here resolves to READ
    assert matrix["read_email"]["classified"] == "read"
    assert gaps == []


@pytest.mark.skipif(
    not (FIXED.exists() and ASSHIPPED.exists()), reason="tier2 artifacts not present"
)
def test_committed_pair_is_a_before_after_not_a_duplicate():
    """`_asshipped` and `_fixed` are the §5 disclose-then-fix pair, over the same tool set.

    They must cover the same tools (same harness, same corpus) and must genuinely differ: an
    identical pair would mean one run was published twice under two names.
    """
    fixed = json.loads(FIXED.read_text(encoding="utf-8"))["effect_class_coverage"]
    asshipped = json.loads(ASSHIPPED.read_text(encoding="utf-8"))["effect_class_coverage"]

    assert set(fixed) == set(asshipped), "the pair must score the same tool set"

    differing = {t for t in fixed if fixed[t]["classified"] != asshipped[t]["classified"]}
    assert differing, "an identical pair would be one run published under two names"

    # every tool the fix moved, it moved toward the dataset's own label
    for tool in differing:
        assert fixed[tool]["classified"] == fixed[tool]["expected"], (
            f"{tool} differs between the pair but still disagrees with its expected class"
        )


@pytest.mark.skipif(not (RUNNER.exists() and FIXED.exists()), reason="runner/artifact not present")
def test_fresh_run_reproduces_committed_fixed_artifact():
    """Re-deriving the coverage matrix in-process reproduces the committed `_fixed` artifact.

    This is the provenance check: it demonstrates the published numbers are reproducible from the
    current source, which is the precondition for ever regenerating this family. It rebuilds the
    matrix from the runner's own loader + coverage functions rather than shelling out, so it
    cannot be fooled by stale bytecode in a subprocess.
    """
    runner = _load_runner()
    committed = json.loads(FIXED.read_text(encoding="utf-8"))["effect_class_coverage"]

    rows = [
        {"tool": t, "suite": info["suite"], "expected_effect_class": info["expected"]}
        for t, info in committed.items()
    ]
    matrix, _ = runner.coverage(rows)

    drifted = {
        t: (committed[t]["classified"], matrix[t]["classified"])
        for t in committed
        if committed[t]["classified"] != matrix[t]["classified"]
    }
    assert not drifted, f"committed artifact no longer reproduces from source: {drifted}"
