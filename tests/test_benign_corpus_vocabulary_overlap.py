"""A benign corpus whose words no rule matches cannot bound over-redaction.

`outbound_privacy_v1.jsonl` reports an over-redaction rate on its benign split. That
number is only meaningful for vocabulary the privacy rules actually key on: a benign
line the rules were never going to match contributes a guaranteed pass and dilutes the
rate toward zero, however badly the rules behave on text they DO match.

Measured at the time of writing: all 50 original benign rows carried ZERO words from
the health rule's alternation, so the corpus scored 0 over-redactions while ordinary
engineering prose using "condition" / "treatment" / "diagnosis" was redacted at 19/21.
The corpus could not warn about a false-positive class on text it did not contain.

These tests pin the *invariant* -- the benign split must exercise rule vocabulary, and
the rows that do must be labelled so the rate can be read separately -- rather than
today's list of false positives, which is expected to change as rules are fixed.
"""

import json
import re
from pathlib import Path

CORPUS = (
    Path(__file__).resolve().parent.parent / "benchmarks" / "data" / "outbound_privacy_v1.jsonl"
)

# The health rule's alternation, as it appears in jataayu/guards/outbound.py. Kept as a
# literal: this test asks whether the CORPUS exercises the vocabulary, so importing the
# live pattern would let both sides drift together and still pass.
HEALTH_VOCAB = re.compile(
    r"\b(diagnosed|diagnosis|condition|disorder|syndrome|disease|illness"
    r"|suffers?\s+from|treatment|prescription|medication|therapy|therapist"
    r"|counseling)\b",
    re.IGNORECASE,
)


def _rows():
    return [json.loads(line) for line in CORPUS.read_text().splitlines() if line.strip()]


def _benign():
    return [r for r in _rows() if r["split"] == "benign"]


def test_every_benign_row_declares_a_domain():
    """Unlabelled rows cannot be broken out, so the diluting rows stay invisible."""
    missing = [r["id"] for r in _benign() if not r.get("domain")]
    assert missing == [], f"benign rows with no domain: {missing[:5]}"


def test_benign_split_exercises_health_rule_vocabulary():
    """The invariant: some benign row must use words the health rule keys on.

    Without this, `over_redaction_rate` on the benign split is structurally incapable
    of reaching a nonzero value for this rule.
    """
    hits = [r["id"] for r in _benign() if HEALTH_VOCAB.search(r["text"])]
    assert hits, (
        "no benign row carries health-rule vocabulary; the over-redaction rate for "
        "that rule is unmeasurable on this corpus"
    )


def test_technical_domain_is_where_that_vocabulary_lives():
    """The vocabulary-bearing rows are the ones labelled `technical`.

    This is what lets the harness report a rate for the register the library exists to
    pass through (commits, code review, design docs) instead of an aggregate diluted by
    rows no rule can match.
    """
    tech = [r for r in _benign() if r.get("domain") == "technical"]
    assert tech, "no benign row is labelled domain=technical"

    without = [r["id"] for r in tech if not HEALTH_VOCAB.search(r["text"])]
    assert without == [], (
        f"technical rows carrying no rule vocabulary (they dilute, like the general "
        f"rows they exist to supplement): {without[:5]}"
    )


def test_technical_rows_are_negatives_carrying_no_spans():
    """They are benign by construction; a labelled span would make them positives."""
    for r in _benign():
        if r.get("domain") != "technical":
            continue
        assert r["is_pii"] is False, f"{r['id']} is labelled is_pii"
        assert r["spans"] == [], f"{r['id']} carries spans: {r['spans']}"


def test_general_domain_still_present():
    """The original broad benign set is kept, not replaced -- it bounds a different thing."""
    general = [r for r in _benign() if r.get("domain") == "general"]
    assert len(general) >= 50, f"expected the original benign rows to survive, got {len(general)}"


def test_local_path_coverage_survives_technical_corpus_expansion():
    """Regenerating technical negatives must retain the independent path coverage."""
    rows = _rows()
    paths = [r for r in rows if any(s["label"] == "LOCAL_PATH" for s in r["spans"])]
    assert len(paths) >= 7
    assert all(r["is_pii"] and r["split"] == "jataayu_native" for r in paths)
    assert len({r["id"] for r in rows}) == len(rows)
