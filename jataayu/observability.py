"""Offline aggregates over metadata-only native adapter and ingest receipts.

No payloads, free-text reasons or tokens are included in this report. Legacy
alert-only ledgers are counted separately, never mixed into new denominators.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import re


SAFE_TOKEN = re.compile(r"[a-zA-Z0-9_.:/+-]{1,100}\Z")


def label(value):
    return value if isinstance(value, str) and SAFE_TOKEN.fullmatch(value) else "missing_or_invalid"


def _int_count(value):
    return value if type(value) is int and value >= 0 else 0


def summarize(lines):
    groups = {}
    steering_groups = {}
    excluded = Counter()
    seen = set()
    for line in lines:
        try:
            row = json.loads(line)
        except (ValueError, TypeError):
            excluded["malformed_json"] += 1
            continue
        if not isinstance(row, dict):
            excluded["legacy_or_unrelated"] += 1
            continue
        kind = row.get("kind")
        if kind not in ("decision_receipt", "steering_consumption"):
            excluded["legacy_or_unrelated"] += 1
            continue
        if row.get("schema_version") != 1:
            excluded["unsupported_schema"] += 1
            continue
        decision_id = row.get("decision_id")
        if not isinstance(decision_id, str) or not decision_id:
            excluded["missing_decision_id"] += 1
            continue
        if decision_id in seen:
            excluded["duplicate_receipt_id"] += 1
            continue
        seen.add(decision_id)

        if kind == "steering_consumption":
            s_dims = {
                k: label(row.get(k))
                for k in (
                    "project",
                    "project_version",
                    "surface",
                    "step",
                    "mode",
                    "jataayu_version",
                    "policy_version",
                )
            }
            s_key = tuple(s_dims.values())
            if s_key not in steering_groups:
                steering_groups[s_key] = {
                    "dimensions": s_dims,
                    "runs": 0,
                    "total": 0,
                    "eligible": 0,
                    "excluded_quarantined": 0,
                    "excluded_unstamped": 0,
                    "excluded_error": 0,
                    "excluded_unsanitized": 0,
                    "excluded_unknown_surface": 0,
                    "consumed_quarantined": 0,
                    "consumed_unstamped": 0,
                    "consumed_error": 0,
                    "consumed_unsanitized": 0,
                    "consumed_unknown_surface": 0,
                    "consumed_ineligible": 0,
                    "silent_consumption_defects": 0,
                }
            sg = steering_groups[s_key]
            sg["runs"] += 1
            for field in (
                "total",
                "eligible",
                "excluded_quarantined",
                "excluded_unstamped",
                "excluded_error",
                "excluded_unsanitized",
                "excluded_unknown_surface",
                "consumed_quarantined",
                "consumed_unstamped",
                "consumed_error",
                "consumed_unsanitized",
                "consumed_unknown_surface",
                "consumed_ineligible",
            ):
                sg[field] += _int_count(row.get(field))
            if _int_count(row.get("consumed_ineligible")) > 0:
                sg["silent_consumption_defects"] += 1
            continue

        dimensions = {
            k: label(row.get(k))
            for k in (
                "host",
                "traffic",
                "core_fingerprint",
                "adapter_fingerprint",
                "policy_id",
                "policy_fingerprint",
                "mode",
                # Ingest receipts (v0.5.0 §5.4): project/surface/verdict/item_id.
                "project",
                "project_version",
                "surface",
                "jataayu_version",
                "policy_version",
            )
        }
        key = tuple(dimensions.values())
        if key not in groups:
            groups[key] = {
                "dimensions": dimensions,
                "events": 0,
                "hooks": Counter(),
                "tools": Counter(),
                "verdicts": Counter(),
                "dispositions": Counter(),
                "provenance_reasons": Counter(),
                "screening_states": Counter(),
                "errors": Counter(),
                "unknown_tool_events": 0,
                "incomplete_correlation": 0,
                "would_intervene": 0,
                "completed_after_persist": 0,
                "durations_ms": [],
            }
        g = groups[key]
        g["events"] += 1
        for target, source in (
            ("hooks", "hook"),
            ("tools", "tool"),
            ("verdicts", "verdict"),
            ("dispositions", "adapter_disposition"),
            ("provenance_reasons", "provenance_reason"),
            ("screening_states", "screening_state"),
            ("errors", "error_category"),
        ):
            if row.get(source) is not None:
                g[target][label(row[source])] += 1
        if row.get("project") is not None or row.get("surface") is not None:
            # Ingest receipt fields (§5.4): counts only, item IDs are not echoed.
            g.setdefault("ingest_events", 0)
            g["ingest_events"] += 1
            g.setdefault("quarantined", 0)
            g["quarantined"] += row.get("quarantined") is True
            g.setdefault("screening_errors", 0)
            g["screening_errors"] += row.get("verdict") == "ERROR"
            raw_rule_ids = row.get("rule_ids")
            if not isinstance(raw_rule_ids, list) and isinstance(row.get("triggers"), list):
                raw_rule_ids = [
                    t.get("rule_id")
                    for t in row["triggers"]
                    if isinstance(t, dict) and isinstance(t.get("rule_id"), str)
                ]
            rule_ids = (
                list(dict.fromkeys(label(r) for r in raw_rule_ids if isinstance(r, str)))
                if isinstance(raw_rule_ids, list)
                else []
            )
            if rule_ids:
                rule_hits = g.setdefault("rule_hits", Counter())
                for rid in rule_ids:
                    rule_hits[rid] += 1
            if row.get("source") is not None:
                src_key = label(row["source"])
                by_source = g.setdefault("by_source", {})
                src_bucket = by_source.setdefault(
                    src_key,
                    {
                        "events": 0,
                        "quarantined": 0,
                        "screening_errors": 0,
                        "verdicts": Counter(),
                    },
                )
                src_bucket["events"] += 1
                src_bucket["quarantined"] += row.get("quarantined") is True
                src_bucket["screening_errors"] += row.get("verdict") == "ERROR"
                if row.get("verdict") is not None:
                    src_bucket["verdicts"][label(row["verdict"])] += 1
                if rule_ids:
                    src_rules = src_bucket.setdefault("rule_hits", Counter())
                    for rid in rule_ids:
                        src_rules[rid] += 1
        g["unknown_tool_events"] += row.get("classification_source") == "unknown"
        g["incomplete_correlation"] += row.get("correlation_status") != "available"
        g["would_intervene"] += row.get("would_intervene") is True
        g["completed_after_persist"] += row.get("completed_after_persist") is True
        duration = row.get("duration_ms")
        if type(duration) in (int, float) and 0 <= duration < 86400000:
            g["durations_ms"].append(duration)
    for g in groups.values():
        durations = sorted(g.pop("durations_ms"))
        g["latency_ms"] = {
            "samples": len(durations),
            "p50": durations[(len(durations) - 1) // 2] if durations else None,
            "p95": durations[int((len(durations) - 1) * 0.95)] if durations else None,
        }
    report = {
        "schema_version": 1,
        "groups": list(groups.values()),
        "excluded": dict(excluded),
        "interpretation": "Event counts, not unique actions or ground-truth accuracy. "
        "Adapter dispositions are not host acknowledgements.",
    }
    if steering_groups:
        report["steering_audits"] = list(steering_groups.values())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    with args.log.open() as file:
        print(json.dumps(summarize(file), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
