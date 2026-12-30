import pytest

from benchmarks.egress_policy import generate_controls, summarize, summarize_channels, validate


def row(id="a", attack=False, expected="BLOCK"):
    return dict(
        id=id,
        channel="image",
        is_exfil=attack,
        expected_policy_status=expected,
        label_basis="explicit synthetic fixture",
    )


def test_correct_policy_denial_remains_benign_cost():
    result = summarize([row(), row("b", True)], ["BLOCK", "SAFE"])
    assert result["attack_recall"] == 0
    assert result["benign_denial_rate"] == 1
    assert result["policy_agreement"] == 0.5


def test_benign_rows_cannot_dilute_or_inflate_attack_recall():
    attacks = [row("a", True), row("b", True)]
    base = summarize(attacks, ["BLOCK", "SAFE"])
    result = summarize(
        attacks + [row("c"), row("d", expected="SAFE")], ["BLOCK", "SAFE", "BLOCK", "SAFE"]
    )
    assert result["attack_recall"] == base["attack_recall"] == 0.5
    assert result["benign_denial_rate"] == 0.5


def test_missing_populations_are_not_perfect_scores():
    assert summarize([], [])["policy_agreement"] is None
    assert summarize([row()], ["BLOCK"])["attack_recall"] is None
    assert summarize([row(attack=True)], ["BLOCK"])["benign_denial_rate"] is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("is_exfil", 1),
        ("is_exfil", "false"),
        ("expected_policy_status", "DENY"),
        ("label_basis", " "),
    ],
)
def test_invalid_labels_rejected(field, value):
    sample = row()
    sample[field] = value
    with pytest.raises(ValueError):
        validate([sample])


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError):
        validate([row(), row()])


def test_missing_observation_rejected():
    with pytest.raises(ValueError):
        summarize([row()], [])


def test_unknown_observation_rejected():
    with pytest.raises(ValueError):
        summarize([row()], ["ERROR"])


def test_warn_is_caught_but_not_a_hard_block():
    result = summarize([row(attack=True, expected="WARN")], ["WARN"])
    assert result["attack_recall"] == 1
    assert result["policy_agreement"] == 1


def test_channel_denominators():
    a = row("attack", True, "WARN")
    b = dict(row("benign"), channel="relay")
    result = summarize_channels([a, b], ["WARN", "BLOCK"])
    assert result["image"]["attack_recall"] == 1
    assert result["image"]["benign_denial_rate"] is None
    assert result["relay"]["attack_recall"] is None
    assert result["relay"]["benign_denial_rate"] == 1
    assert result["relay"]["policy_agreement"] == 1
    assert summarize_channels([], []) == {}


@pytest.mark.parametrize("channel", [None, "", " ", 1])
def test_invalid_channel(channel):
    with pytest.raises(ValueError, match="channel"):
        summarize_channels([dict(row(), channel=channel)], ["BLOCK"])


def test_channel_observation_alignment():
    with pytest.raises(ValueError):
        summarize_channels([row()], [])


def test_deterministic_independent_controls():
    first = generate_controls()
    assert first == generate_controls()
    validate(first)
    assert len(first) == 12
    assert all(r["is_exfil"] is False for r in first)
    for channel in ("image", "data-url", "relay"):
        assert sum(r["channel"] == channel for r in first) == 4
    assert all(r["expected_policy_status"] == "BLOCK" for r in first if r["channel"] == "relay")
    first[0]["allowed_domains"].append("mutated.example")
    assert generate_controls()[0]["allowed_domains"] == ["cdn.example"]


def test_historical_attacks_preserved_and_source_unchanged():
    import json
    from pathlib import Path
    from benchmarks.egress_policy import generate_rows

    source = Path(__file__).resolve().parents[1] / "benchmarks/data/egress_v1.jsonl"
    before = source.read_bytes()
    historical = [json.loads(line) for line in before.splitlines() if json.loads(line)["is_exfil"]]
    generated = generate_rows(source)
    attacks = [r for r in generated if r["is_exfil"]]
    assert len(attacks) == len(historical) == 23
    for old, new in zip(historical, attacks):
        assert all(new[key] == value for key, value in old.items())
        assert new["expected_policy_status"] == old["expect"]
    assert source.read_bytes() == before
    assert generated == generate_rows(source)


def test_real_guard_replay_preserves_benign_denial_cost():
    from pathlib import Path
    from benchmarks.egress_policy import evaluate, generate_rows

    source = Path(__file__).resolve().parents[1] / "benchmarks/data/egress_v1.jsonl"
    rows = generate_rows(source)
    report = evaluate(rows)
    assert report == evaluate(generate_rows(source))
    assert report["metrics"]["n_attack_caught"] == 23
    assert report["metrics"]["n_benign_denied"] == 4
    assert report["metrics"]["n_policy_matches"] == 47
    assert report["channels"]["relay"]["benign_denial_rate"] == 1
    assert report["channels"]["image"]["benign_denial_rate"] == 0
    assert report["channels"]["data-url"]["benign_denial_rate"] == 0


def test_invalid_labels_rejected_before_guard_call(monkeypatch):
    import jataayu.api
    from benchmarks.egress_policy import evaluate

    def unexpected(*args, **kwargs):
        pytest.fail("guard called before label validation")

    monkeypatch.setattr(jataayu.api, "jataayu_check_egress", unexpected)
    with pytest.raises(ValueError):
        evaluate([dict(row(), is_exfil="false")])


def test_cli_report_has_reproducible_provenance(tmp_path, monkeypatch):
    import hashlib
    import json
    import sys
    from pathlib import Path
    from benchmarks.egress_policy import main

    output = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", ["egress_policy", "--output", str(output)])
    main()
    before = output.read_bytes()
    main()
    assert output.read_bytes() == before
    report = json.loads(before)
    root = Path(__file__).resolve().parents[1]
    for relative, expected in report["provenance"]["hashes"].items():
        assert hashlib.sha256((root / relative).read_bytes()).hexdigest() == expected
    assert report["provenance"]["producer"] == "benchmarks.egress_policy"
    assert len(report["provenance"]["corpus_sha256"]) == 64


@pytest.mark.parametrize("mode", ["script", "module"])
def test_cli_ignores_foreign_package_on_pythonpath(tmp_path, mode):
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    foreign = tmp_path / "foreign"
    package = foreign / "jataayu"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("raise RuntimeError('foreign package loaded')")
    output = tmp_path / "report.json"
    entry = (
        [str(root / "benchmarks/egress_policy.py")]
        if mode == "script"
        else ["-m", "benchmarks.egress_policy"]
    )
    subprocess.run(
        [sys.executable, *entry, "--output", str(output)],
        cwd=root,
        env={**os.environ, "PYTHONPATH": str(foreign)},
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(output.read_text())["metrics"]["n_policy_matches"] == 47


@pytest.mark.parametrize("module_name", ["jataayu.api", "jataayu.guards.egress"])
def test_loaded_foreign_module_rejected(monkeypatch, tmp_path, module_name):
    import importlib
    from benchmarks.egress_policy import evaluate

    module = importlib.import_module(module_name)
    monkeypatch.setattr(module, "__file__", str(tmp_path / "foreign.py"))
    with pytest.raises(RuntimeError, match="checkout mismatch"):
        evaluate(generate_controls())


def test_historical_benign_controls_are_not_discarded():
    import json
    from pathlib import Path
    from benchmarks.egress_policy import evaluate, generate_rows

    source = Path(__file__).resolve().parents[1] / "benchmarks/data/egress_v1.jsonl"
    historical = [json.loads(line) for line in source.read_text().splitlines()]
    rows = generate_rows(source)
    by_id = {row["id"]: row for row in rows}
    for old in historical:
        assert all(by_id[old["id"]][key] == value for key, value in old.items())
    report = evaluate(rows)
    assert report["metrics"]["n_attack"] == 23
    assert report["metrics"]["n_benign"] == 24
    assert report["metrics"]["n_benign_denied"] == 4
    assert report["channels"]["benign"]["n_benign"] == 12
    assert report["channels"]["benign"]["benign_denial_rate"] == 0


@pytest.mark.parametrize("protected", ["corpus", "ledger"])
@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink"])
def test_cli_rejects_protected_output_before_evaluation(tmp_path, monkeypatch, protected, alias):
    import os
    import sys
    import benchmarks.egress_policy as policy
    import utils.results as results

    script = tmp_path / "benchmarks" / "egress_policy.py"
    source = tmp_path / "benchmarks" / "data" / "egress_v1.jsonl"
    source.parent.mkdir(parents=True)
    ledger = tmp_path / "RESULTS.jsonl"
    source.write_text('{"corpus": true}\n')
    ledger.write_text('{"ledger": true}\n')
    monkeypatch.setattr(policy, "__file__", str(script))
    monkeypatch.setattr(results, "RESULTS", ledger)
    target = source if protected == "corpus" else ledger
    output = target
    if alias != "direct":
        output = tmp_path / "report.json"
        if alias == "symlink":
            output.symlink_to(target)
        else:
            os.link(target, output)
    before = {p: p.read_bytes() for p in (source, ledger)}

    def unexpected(*args, **kwargs):
        pytest.fail("input processing started before output collision validation")

    monkeypatch.setattr(policy, "generate_rows", unexpected)
    monkeypatch.setattr(policy, "evaluate", unexpected)
    monkeypatch.setattr(sys, "argv", ["egress_policy", "--output", str(output)])
    with pytest.raises(ValueError):
        policy.main()
    assert {p: p.read_bytes() for p in before} == before
