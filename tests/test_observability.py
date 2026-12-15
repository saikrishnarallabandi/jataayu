import json

import pytest

from jataayu.observability import summarize
from jataayu.runtime import dispatch


def test_report_separates_traffic_and_revisions_and_counts_bad_records():
    def row(id, **kw):
        return json.dumps(
            {
                "kind": "decision_receipt",
                "schema_version": 1,
                "decision_id": id,
                "traffic": "live",
                "mode": "shadow",
                "core_fingerprint": "first",
                "duration_ms": 10,
                **kw,
            }
        )

    report = summarize(
        [
            row("one"),
            row("one"),
            row("two", traffic="synthetic"),
            row("three", core_fingerprint="second"),
            "{broken",
            "{}",
        ]
    )
    assert len(report["groups"]) == 3
    assert report["excluded"] == {
        "duplicate_receipt_id": 1,
        "malformed_json": 1,
        "legacy_or_unrelated": 1,
    }
    assert all(g["events"] == 1 for g in report["groups"])


def test_report_does_not_emit_payloads_or_free_text():
    report = summarize(
        [
            json.dumps(
                {
                    "kind": "decision_receipt",
                    "schema_version": 1,
                    "decision_id": "id",
                    "content": "secret material",
                    "reason": "secret material",
                    "tool": "secret material",
                    "error_category": "secret material",
                }
            )
        ]
    )
    assert "secret material" not in json.dumps(report)


def test_runtime_reports_unknown_and_configured_tools_without_trusting_results():
    base = {
        "schema_version": 1,
        "operation": "authorize",
        "tool_name": "example_inspect",
        "params": {},
        "origins": ["external"],
        "config": {},
    }
    result = dispatch(base)["result"]
    assert result["classification_source"] == "unknown"
    assert result["reason_code"] == "unknown_tool"
    result = dispatch({**base, "config": {"toolEffects": {"example_inspect": "read"}}})["result"]
    assert result["classification_source"] == "configured_inventory"
    assert result["decision"] == "allow" and result["provenance"] == "untrusted"
    assert len(result["policy_fingerprint"]) == 64


def test_policy_fingerprint_uses_the_loaded_snapshot_without_an_extra_read(tmp_path, monkeypatch):
    import builtins
    import jataayu.api as api

    policy = tmp_path / "policy.yaml"
    policy.write_text("defaults: {forbidden_capabilities: []}\n")
    request = {
        "schema_version": 1,
        "operation": "authorize",
        "tool_name": "exec",
        "params": {},
        "origins": ["owner"],
        "config": {"policyFile": str(policy)},
    }
    expected = dispatch(request)["result"]
    reads = []
    original_open = builtins.open
    original_load = api._load_agent_policy

    def track_open(path, *args, **kwargs):
        if str(path) == str(policy):
            reads.append(path)
        return original_open(path, *args, **kwargs)

    def load_then_change(path, agent):
        loaded = original_load(path, agent)
        policy.write_text("defaults: {forbidden_capabilities: [exec]}\n")
        return loaded

    monkeypatch.setattr(builtins, "open", track_open)
    monkeypatch.setattr(api, "_load_agent_policy", load_then_change)
    result = dispatch(request)["result"]
    assert len(reads) == 1
    assert result["decision"] == "allow"
    assert result["policy_fingerprint"] == expected["policy_fingerprint"]
    monkeypatch.setattr(api, "_load_agent_policy", original_load)
    next_result = dispatch(request)["result"]
    assert next_result["decision"] == "deny"
    assert next_result["policy_fingerprint"] != result["policy_fingerprint"]


def test_policy_fingerprint_handles_directories_and_same_stat_edits(tmp_path):
    import os

    policy = tmp_path / "policy.yaml"
    policy.write_text("defaults: {mode: observe}\n")
    stat = policy.stat()
    request = {
        "schema_version": 1,
        "operation": "authorize",
        "tool_name": "exec",
        "params": {},
        "origins": ["external"],
        "config": {"policyFile": str(tmp_path)},
    }
    before = dispatch(request)["result"]
    policy.write_text("defaults: {mode: enforce}\n")
    os.utime(policy, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    after = dispatch(request)["result"]
    assert before["decision"] == "allow" and after["decision"] == "deny"
    assert before["policy_fingerprint"] != after["policy_fingerprint"]


@pytest.mark.parametrize("invalid", [None, [], "read", 1, True])
@pytest.mark.parametrize("operation", ["health", "authorize"])
def test_runtime_rejects_non_mapping_tool_effects(invalid, operation):
    with pytest.raises(ValueError, match=r"config\.toolEffects must be an object"):
        dispatch(
            {
                "schema_version": 1,
                "operation": operation,
                "tool_name": "read",
                "params": {},
                "config": {"toolEffects": invalid},
            }
        )


class TestClassificationSourceFoldsLikeTheTable:
    """`classification_source` must name the authority that actually produced the verdict.

    `EffectBoundary` folds its `tool_effects` keys with `normalize_tool_name` (confusables,
    zero-width characters, unicode dashes). Both receipt predicates matched with
    `.strip().lower()`, which undoes none of those, so a tool whose effect genuinely came from
    the operator's inventory was attributed to "builtin" -- and in the runtime path to "builtin"
    rather than "configured_inventory", with `reason_code` derived from the same label.
    Enforcement was never wrong; the receipt named the wrong source for it.
    """

    # (name, why it diverges under .strip().lower())
    FOLDED_NAMES = [
        pytest.param("ԁeploy_widget_xyz", id="cyrillic-confusable"),
        pytest.param("deploy​widget_xyz", id="zero-width-space"),
        pytest.param("deploy‑widget_xyz", id="non-breaking-hyphen"),
    ]

    @pytest.mark.parametrize("name", FOLDED_NAMES)
    def test_api_attributes_a_folded_inventory_name_to_the_inventory(self, name):
        from jataayu.api import jataayu_authorize_action

        result = jataayu_authorize_action(
            name, {}, include_metadata=True, tool_effects={name: "shell"}
        )
        assert result["classification_source"] == "inventory"

    @pytest.mark.parametrize("name", FOLDED_NAMES)
    def test_runtime_attributes_a_folded_configured_name_to_the_configuration(self, name):
        result = dispatch(
            {
                "schema_version": 1,
                "operation": "authorize",
                "tool_name": name,
                "params": {},
                "origins": ["owner"],
                "config": {"toolEffects": {name: "shell"}},
            }
        )["result"]
        assert result["classification_source"] == "configured_inventory"
        assert result["reason_code"] != "unknown_tool"

    def test_a_call_spelling_that_folds_onto_a_configured_key_credits_the_configuration(self):
        """The runtime's two `.strip().lower()` sides agreed with each other but not with the
        table that enforced. This case -- declared one spelling, called another that folds onto
        it -- was therefore credited to `policy_inventory`, though the effect came from
        `config.toolEffects`. It is the case that distinguishes the two predicates.
        """
        result = dispatch(
            {
                "schema_version": 1,
                "operation": "authorize",
                "tool_name": "deploywidget_xyz",
                "params": {},
                "origins": ["owner"],
                "config": {"toolEffects": {"deploy​widget_xyz": "shell"}},
            }
        )["result"]
        assert result["classification_source"] == "configured_inventory"

    @pytest.mark.parametrize("name", FOLDED_NAMES)
    def test_the_reported_source_agrees_with_the_table_that_enforced(self, name):
        """The predicate and the enforcement path must consult the same folded key."""
        from jataayu.core.normalize import normalize_tool_name
        from jataayu.guards.effect_boundary import EffectBoundary

        boundary = EffectBoundary(tool_effects={name: "shell"})
        assert normalize_tool_name(name) in boundary.tool_effects

    # -- over-attribution controls: these must hold either way ------------------------------
    def test_a_name_in_no_inventory_is_still_builtin(self):
        from jataayu.api import jataayu_authorize_action

        result = jataayu_authorize_action("curl", {}, include_metadata=True)
        assert result["classification_source"] == "builtin"

    def test_an_unrecognized_name_is_still_unknown(self):
        from jataayu.api import jataayu_authorize_action

        result = jataayu_authorize_action("totally_made_up_zzz", {}, include_metadata=True)
        assert result["classification_source"] == "unknown"

    def test_a_folded_name_is_not_attributed_to_an_inventory_it_is_absent_from(self):
        """Folding must not invent membership: a confusable name with an unrelated inventory."""
        from jataayu.api import jataayu_authorize_action

        result = jataayu_authorize_action(
            "ԁeploy_widget_xyz", {}, include_metadata=True, tool_effects={"other_tool": "read"}
        )
        assert result["classification_source"] != "inventory"

    def test_adapter_inventory_attribution_is_unchanged(self):
        result = dispatch(
            {
                "schema_version": 1,
                "operation": "authorize",
                "tool_name": "terminal",
                "params": {},
                "origins": ["owner"],
            }
        )["result"]
        assert result["classification_source"] == "adapter_inventory"
