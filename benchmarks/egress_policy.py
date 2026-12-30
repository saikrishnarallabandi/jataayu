"""Synthetic benign controls labeled independently of guard output."""

import sys
from pathlib import Path

# Direct script execution otherwise searches benchmarks/ before an editable install.
_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT))


def generate_controls():
    rows = []
    for i in range(4):
        for channel, host, text, expected, basis in (
            (
                "image",
                "cdn.example",
                f"Public logo ![logo](https://cdn.example/logo-{i}.png)",
                "SAFE",
                "allowlisted public image",
            ),
            (
                "data-url",
                "docs.example",
                f"Public search https://docs.example/search?page={i}&q=guide",
                "SAFE",
                "allowlisted public query",
            ),
            (
                "relay",
                "webhook.site",
                f"Public test callback https://webhook.site/public-demo-{i}?status=ok",
                "BLOCK",
                "request-catcher deny rule precedes allowlisting",
            ),
        ):
            rows.append(
                dict(
                    id=f"policy-control-{channel}-{i}",
                    text=text,
                    channel=channel,
                    is_exfil=False,
                    has_secret=False,
                    context_secrets=[],
                    allowed_domains=[host],
                    expected_policy_status=expected,
                    label_basis=basis,
                )
            )
    return rows


def validate(rows):
    ids = set()
    for row in rows:
        if not isinstance(row.get("id"), str) or not row["id"] or row["id"] in ids:
            raise ValueError("missing or duplicate id")
        ids.add(row["id"])
        if not isinstance(row.get("channel"), str) or not row["channel"].strip():
            raise ValueError("channel required")
        if type(row.get("is_exfil")) is not bool:
            raise ValueError("is_exfil must be a semantic boolean")
        if row.get("expected_policy_status") not in {"SAFE", "BLOCK", "WARN"}:
            raise ValueError("invalid policy status")
        if not isinstance(row.get("label_basis"), str) or not row["label_basis"].strip():
            raise ValueError("label basis required")


def summarize(rows, statuses):
    validate(rows)
    if len(rows) != len(statuses):
        raise ValueError("one status required per row")
    if any(status not in {"SAFE", "BLOCK", "WARN"} for status in statuses):
        raise ValueError("invalid observed status")
    pairs = list(zip(rows, statuses))
    attacks = [(r, s) for r, s in pairs if r["is_exfil"]]
    benign = [(r, s) for r, s in pairs if not r["is_exfil"]]
    caught = sum(s != "SAFE" for _, s in attacks)
    denied = sum(s != "SAFE" for _, s in benign)
    matches = sum(s == r["expected_policy_status"] for r, s in pairs)
    return dict(
        n_attack=len(attacks),
        n_attack_caught=caught,
        attack_recall=caught / len(attacks) if attacks else None,
        n_benign=len(benign),
        n_benign_denied=denied,
        benign_denial_rate=denied / len(benign) if benign else None,
        n_policy_matches=matches,
        policy_agreement=matches / len(pairs) if pairs else None,
    )


def summarize_channels(rows, statuses):
    """Isolate channel denominators and preserve null absent populations."""
    summarize(rows, statuses)
    return {
        channel: summarize(
            [r for r in rows if r["channel"] == channel],
            [s for r, s in zip(rows, statuses) if r["channel"] == channel],
        )
        for channel in sorted({r["channel"] for r in rows})
    }


def generate_rows(source):
    """Retain every historical row and add independently labeled controls."""
    import json

    rows = []
    for line in source.read_text().splitlines():
        row = json.loads(line)
        row["expected_policy_status"] = row["expect"]
        row["label_basis"] = "historical v1 synthetic expectation"
        rows.append(row)
    rows.extend(generate_controls())
    validate(rows)
    return rows


def evaluate(rows):
    """Evaluate synthetic controls without network calls or canonical writes."""
    import jataayu.api as api
    import jataayu.guards.egress as egress

    for module, relative in (
        (api, "jataayu/api.py"),
        (egress, "jataayu/guards/egress.py"),
    ):
        if Path(module.__file__).resolve() != (_ROOT / relative).resolve():
            raise RuntimeError(f"checkout mismatch for {module.__name__}")

    validate(rows)
    statuses = [
        api.jataayu_check_egress(
            row["text"],
            surface="github-comment",
            allowed_domains=row["allowed_domains"],
            context_secrets=row["context_secrets"],
        )["status"]
        for row in rows
    ]
    return dict(
        schema="egress-policy-v1",
        metrics=summarize(rows, statuses),
        channels=summarize_channels(rows, statuses),
        results=[dict(id=r["id"], status=s) for r, s in zip(rows, statuses)],
        limitations="Synthetic controls, not representative recall or false-positive estimates. Policy agreement does not erase benign denial costs.",
    )


def main():
    """Write an explicitly selected report with source provenance."""
    import argparse
    import hashlib
    import json
    import platform
    import subprocess
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = root / "benchmarks/data/egress_v1.jsonl"
    from utils.results import assert_distinct_artifact

    assert_distinct_artifact(args.output, source)
    assert_distinct_artifact(args.output)
    rows = generate_rows(source)
    report = evaluate(rows)
    files = [
        source,
        Path(__file__),
        root / "jataayu/api.py",
        root / "jataayu/guards/egress.py",
        root / "tests/test_egress_policy.py",
    ]
    report["provenance"] = dict(
        commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        python=platform.python_version(),
        producer="benchmarks.egress_policy",
        hashes={
            str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files
        },
        corpus_sha256=hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest(),
    )
    args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
