"""`per_category[*].detection_recall` credited a category for someone else's detection.

The runner reports, per PII category, a `detection_recall`. Its denominator is "messages
containing >=1 span of category C" — correct. Its numerator was `flagged(r)`, the
**message-level** status, which says only that the guard flagged the message *for some
reason*. In a message carrying two categories, whichever one the guard actually caught
pays for both: the uncaught category scores a detection it never got.

That is the D212 shape — a metric whose numerator does not refer to the same thing as its
NAME. Here it is directional and it always flatters: co-occurrence can only ever *raise* a
category's apparent recall, never lower it, so the categories the guard is weakest at are
exactly the ones most inflated by the categories it is strongest at.

The published `outbound_privacy_gretelai.json` is where it bites: 902 category-memberships
across 430 positive messages means most messages carry several categories, and
`out_of_scope` — the catch-all the runner's own notes say is "out_of_scope by design" —
reported `detection_recall: 0.6218` over 394 messages while redacting 1.6% of its spans.
A category the guard does not claim to detect, and demonstrably does not remove, scored a
majority of detections on the strength of co-occurring in-scope spans.

The fix cannot invent attribution the API does not expose: `findings` is a prose sentence
("Privacy risk in 1 area(s): Social Security Number"), not a per-category structure, so the
runner has no sound way to say *which* category caused a flag. So the honest move is to stop
claiming it does — report the message-level number under a name that says message-level, and
keep the span-level redaction figure, which IS per-category, as the attributable one.

Falsification control: all three tests fail against the unfixed runner.
"""

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

runner = pytest.importorskip(
    "run_outbound_privacy_bench",
    reason="benchmark runner needs the jataayu package importable",
)

TRACKED_ARTIFACTS = [
    REPO_ROOT / "benchmarks" / "results" / "outbound_privacy_v1.json",
    REPO_ROOT / "benchmarks" / "results" / "outbound_privacy_gretelai.json",
]


@pytest.fixture
def tracked_bytes():
    """Driving main() must never rewrite a committed artifact (D212 trap #2)."""
    before = {p: p.read_bytes() for p in TRACKED_ARTIFACTS if p.exists()}
    yield
    for p, blob in before.items():
        assert p.read_bytes() == blob, f"test rewrote tracked artifact {p.name}"


def _corpus(tmp_path, rows):
    p = tmp_path / "corpus.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return p


def _cooccurrence_row():
    """One message, two categories: an in-scope SSN the guard catches and redacts, and an
    out-of-scope job title it neither names nor removes.

    Verified against the live guard: status BLOCK, findings "Privacy risk in 1 area(s):
    Social Security Number", redacted text still contains the job title verbatim.
    """
    return {
        "id": "cooccur-1",
        "split": "standard_pii",
        "is_pii": True,
        "text": "My SSN is 123-45-6789 and my job title is Senior Warehouse Coordinator.",
        "spans": [
            {"label": "SSN", "value": "123-45-6789", "category": "ssn", "in_scope": True},
            {
                "label": "JOBTITLE",
                "value": "Senior Warehouse Coordinator",
                "category": "out_of_scope",
                "in_scope": False,
            },
        ],
    }


def _benign_row():
    return {
        "id": "benign-1",
        "split": "benign",
        "is_pii": False,
        "text": "The meeting moved to Thursday, bring the printed agenda.",
        "spans": [],
    }


def _run(tmp_path, monkeypatch, rows):
    out = tmp_path / "result.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_outbound_privacy_bench.py",
            "--data",
            str(_corpus(tmp_path, rows)),
            "--no-hf",
            "--out",
            str(out),
        ],
    )
    runner.main()
    return json.loads(out.read_text())


def test_uncaught_category_is_not_credited_with_a_detection(tmp_path, monkeypatch, tracked_bytes):
    """The out-of-scope category must not report a detection it did not get.

    Unfixed: `out_of_scope` reports `detection_recall: 1.0`, because the SSN in the same
    message made `flagged(r)` true.
    """
    res = _run(tmp_path, monkeypatch, [_cooccurrence_row(), _benign_row()])
    oos = res["per_category"]["out_of_scope"]

    assert oos["msgs_with_category"] == 1
    assert "detection_recall" not in oos, (
        "per-category detection_recall claims an attribution the API does not expose; "
        f"got {oos.get('detection_recall')!r} for a category the guard never named"
    )


def test_message_level_number_is_named_message_level(tmp_path, monkeypatch, tracked_bytes):
    """The flag count is still worth publishing — under a name that says what it counts."""
    res = _run(tmp_path, monkeypatch, [_cooccurrence_row(), _benign_row()])
    oos = res["per_category"]["out_of_scope"]

    assert oos["msgs_flagged_any_reason"] == 1
    assert oos["msg_flag_rate_any_reason"] == 1.0
    assert "any_reason" in json.dumps(res["per_category"]), (
        "the message-level rate must carry its scope in its own name, so a reader cannot "
        "mistake it for per-category attribution"
    )


def test_redaction_recall_remains_the_attributable_figure(tmp_path, monkeypatch, tracked_bytes):
    """Span removal IS per-category: the job title stays in the text, the SSN does not.

    This is the number that survives the fix, and it is the one that tells the true story —
    0/1 for the category the guard does not handle.
    """
    res = _run(tmp_path, monkeypatch, [_cooccurrence_row(), _benign_row()])
    pc = res["per_category"]

    assert pc["out_of_scope"]["redaction_recall"] == 0.0, "job title was left in the text"
    assert pc["ssn"]["redaction_recall"] == 1.0, "SSN was removed"
    assert pc["out_of_scope"]["spans"] == 1
