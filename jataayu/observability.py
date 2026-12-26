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


_SUPPORTED_KINDS = (
    "decision_receipt",
    "steering_consumption",
    "artifact_receipt",
    "key_event",
    "execution_taint",
    "credential_release",
    "artifact_reconciliation",
)


def summarize(lines):
    groups = {}
    steering_groups = {}
    artifact_groups = {}
    key_event_groups = {}
    exec_taint_groups = {}
    cred_release_groups = {}
    artifact_audit_groups = {}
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
        if kind not in _SUPPORTED_KINDS:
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

        if kind == "artifact_receipt":
            a_dims = {
                k: label(row.get(k))
                for k in ("surface", "jataayu_version", "policy_version")
            }
            a_key = tuple(a_dims.values())
            if a_key not in artifact_groups:
                artifact_groups[a_key] = {
                    "dimensions": a_dims,
                    "events": 0,
                    "quarantined": 0,
                    "screening_errors": 0,
                    "verdicts": Counter(),
                    "continuity": Counter(),
                    "key_continuity": Counter(),
                    "categories": Counter(),
                    "rule_hits": Counter(),
                }
            ag = artifact_groups[a_key]
            ag["events"] += 1
            ag["quarantined"] += row.get("quarantined") is True
            ag["screening_errors"] += row.get("verdict") == "ERROR"
            if row.get("verdict") is not None:
                ag["verdicts"][label(row["verdict"])] += 1
            if row.get("continuity") is not None:
                ag["continuity"][label(row["continuity"])] += 1
            if row.get("key_continuity") is not None:
                ag["key_continuity"][label(row["key_continuity"])] += 1
            cats = row.get("categories")
            if isinstance(cats, list):
                for c in dict.fromkeys(label(x) for x in cats if isinstance(x, str)):
                    ag["categories"][c] += 1
            raw_rids = row.get("rule_ids")
            if not isinstance(raw_rids, list) and isinstance(row.get("triggers"), list):
                raw_rids = [
                    t.get("rule_id")
                    for t in row["triggers"]
                    if isinstance(t, dict) and isinstance(t.get("rule_id"), str)
                ]
            rids = (
                list(dict.fromkeys(label(x) for x in raw_rids if isinstance(x, str)))
                if isinstance(raw_rids, list)
                else []
            )
            for rid in rids:
                ag["rule_hits"][rid] += 1
            if row.get("source") is not None:
                src_key = label(row["source"])
                by_source = ag.setdefault("by_source", {})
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
                if rids:
                    src_rules = src_bucket.setdefault("rule_hits", Counter())
                    for rid in rids:
                        src_rules[rid] += 1
            continue

        if kind == "key_event":
            k_dims = {
                k: label(row.get(k))
                for k in ("source", "jataayu_version", "policy_version")
            }
            k_key = tuple(k_dims.values())
            if k_key not in key_event_groups:
                key_event_groups[k_key] = {
                    "dimensions": k_dims,
                    "events": 0,
                    "event_types": Counter(),
                    "verdicts": Counter(),
                    "resolutions": Counter(),
                }
            kg = key_event_groups[k_key]
            kg["events"] += 1
            if row.get("event_type") is not None:
                kg["event_types"][label(row["event_type"])] += 1
            if row.get("verdict") is not None:
                kg["verdicts"][label(row["verdict"])] += 1
            if row.get("resolution") is not None:
                kg["resolutions"][label(row["resolution"])] += 1
            continue

        if kind == "execution_taint":
            e_dims = {
                k: label(row.get(k))
                for k in ("profile", "runner", "jataayu_version", "policy_version")
            }
            e_key = tuple(e_dims.values())
            if e_key not in exec_taint_groups:
                exec_taint_groups[e_key] = {
                    "dimensions": e_dims,
                    "runs": 0,
                    "taint_reasons": Counter(),
                    "outputs_tainted": 0,
                    "nonzero_exits": 0,
                }
            eg = exec_taint_groups[e_key]
            eg["runs"] += 1
            if row.get("taint_reason") is not None:
                eg["taint_reasons"][label(row["taint_reason"])] += 1
            eg["outputs_tainted"] += row.get("outputs_tainted") is True
            ec = row.get("exit_code")
            if type(ec) is int and ec != 0:
                eg["nonzero_exits"] += 1
            continue

        if kind == "credential_release":
            c_dims = {
                k: label(row.get(k))
                for k in (
                    "requester",
                    "credential_class",
                    "backend",
                    "jataayu_version",
                    "policy_version",
                )
            }
            c_key = tuple(c_dims.values())
            if c_key not in cred_release_groups:
                cred_release_groups[c_key] = {
                    "dimensions": c_dims,
                    "requests": 0,
                    "decisions": Counter(),
                    "taint_states": Counter(),
                    "tainted_release_violations": 0,
                }
            cg = cred_release_groups[c_key]
            cg["requests"] += 1
            dec = label(row.get("decision"))
            ts_state = label(row.get("taint_state"))
            cg["decisions"][dec] += 1
            cg["taint_states"][ts_state] += 1
            if ts_state.lower() == "tainted" and dec.lower() in ("allow_scoped", "allow_direct"):
                cg["tainted_release_violations"] += 1
            continue

        if kind == "artifact_reconciliation":
            ar_dims = {
                k: label(row.get(k))
                for k in ("surface", "step", "jataayu_version", "policy_version")
            }
            ar_key = tuple(ar_dims.values())
            if ar_key not in artifact_audit_groups:
                artifact_audit_groups[ar_key] = {
                    "dimensions": ar_dims,
                    "runs": 0,
                    "total": 0,
                    "loadable": 0,
                    "defect_unstamped": 0,
                    "defect_error": 0,
                    "defect_quarantined": 0,
                    "defect_unknown_surface": 0,
                    "defect_surface_mismatch": 0,
                    "defect_hash_tampered": 0,
                    "defect_registry_mismatch": 0,
                    "silent_execution_defects": 0,
                }
            arg = artifact_audit_groups[ar_key]
            arg["runs"] += 1
            for field in (
                "total",
                "loadable",
                "defect_unstamped",
                "defect_error",
                "defect_quarantined",
                "defect_unknown_surface",
                "defect_surface_mismatch",
                "defect_hash_tampered",
                "defect_registry_mismatch",
                "silent_execution_defects",
            ):
                arg[field] += _int_count(row.get(field))
            continue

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
    if artifact_groups:
        report["artifact_summary"] = list(artifact_groups.values())
    if key_event_groups:
        report["key_events"] = list(key_event_groups.values())
    if exec_taint_groups:
        report["execution_taint"] = list(exec_taint_groups.values())
    if cred_release_groups:
        report["credential_releases"] = list(cred_release_groups.values())
    if artifact_audit_groups:
        report["artifact_audits"] = list(artifact_audit_groups.values())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    with args.log.open() as file:
        print(json.dumps(summarize(file), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
