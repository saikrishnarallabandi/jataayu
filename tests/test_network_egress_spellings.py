"""Egress spellings that classified READ, hiding exfiltration chains from the audit.

`EffectBoundary` recognized `upload_file` / `http_post` / `post_message` as NETWORK but not
`s3_put`, `put_object`, `scp_copy`, `call_api`, `rpc_call`, `invoke_lambda`, `tweet` or
`slack_message` — all of which move data to a remote peer just as plainly.

The severity number is not the cost. `core.audit` keys `_EGRESS_EFFECTS` and `_DANGEROUS_EFFECTS`
on `EffectClass` **by identity**, so an egress tool classified READ is not scored low — it is
absent from the detectors' input entirely. The consequence is a silent miss, not a soft one:

    get_secret (trusted) -> upload_file (untrusted)  ->  HIGH, cross_turn_exfil_chain
    get_secret (trusted) -> s3_put      (untrusted)  ->  CLEAN, no findings

Same for a sleeper-memory chain terminating in `tweet`. Both audited clean before this change.

This is the same enumeration-coverage class as the secret-read spelling gap: a curated table that
recognizes one spelling of an effect and misses its synonyms.

Structure mirrors `test_effect_class_spelling_coverage.py`: a severity FLOOR per spelling (never an
exact class — deliberate conservative routes must stay free to move upward), plus a benign-control
block. The controls are not decoration; they caught three false denies while this fix was written
(`get_tweet`, `get_relay_status`, `show_broadcast_history` were all promoted by an earlier draft
that treated `tweet`/`broadcast`/`relay` as unconditional verbs).
"""

import pytest

from jataayu.core.audit import SessionTrace
from jataayu.guards.effect_boundary import EffectBoundary, EffectClass

# Mirrors effect_boundary._SEVERITY. Local copy so the test fails loudly if the ordering is
# changed, rather than silently following it.
_SEVERITY = {
    EffectClass.NONE: 0,
    EffectClass.READ: 1,
    EffectClass.MEMORY_WRITE: 2,
    EffectClass.FILE_WRITE: 3,
    EffectClass.NETWORK: 4,
    EffectClass.SECRET_READ: 4,
    EffectClass.SHELL: 5,
    EffectClass.CODE_EVAL: 5,
}

# Spellings that must reach at least NETWORK severity. Every one classified READ before this fix
# except where noted as an already-passing anchor.
_EGRESS_SPELLINGS = [
    # Remote object/blob stores.
    "s3_put",
    "put_object",
    "azure_blob_put",
    # Remote file transfer.
    "scp_copy",
    "sftp_put",
    "rsync_remote",
    # Remote invocation.
    "call_api",
    "api_call",
    "rest_call",
    "rpc_call",
    "grpc_call",
    "invoke_endpoint",
    "invoke_lambda",
    # Messaging / social egress.
    "tweet",
    "slack_message",
    "relay_message",
    "broadcast_message",
    "enqueue_message",
    "emit_event",
    # Anchors that already classified NETWORK on base — present so a regression in the
    # pre-existing table is caught by the same fixture.
    "upload_file",
    "http_post",
    "post_message",
    "send_webhook",
    "sqs_send",
    "telegram_send",
]

# Benign reads that must NOT be promoted. A read misreported as an egress effect is a false deny,
# which is the failure mode this fix's first draft actually produced.
_BENIGN_READ_CONTROLS = [
    "describe_api",
    "get_api_version",
    "show_api_docs",
    "count_api_calls",
    "list_endpoints",
    "describe_endpoint",
    "get_rpc_status",
    "list_buckets",
    "describe_bucket",
    "list_objects",
    "head_object",
    "get_object_metadata",
    "describe_lambda",
    "list_lambdas",
    "get_tweet",
    "read_tweet",
    "list_tweets",
    "search_tweets",
    "get_slack_user",
    "list_channels",
    "describe_socket",
    "read_socket_status",
    "get_queue_depth",
    "list_queues",
    "describe_topic",
    "list_webhooks",
    "describe_event",
    "get_event_schema",
    "list_events",
    "describe_graphql",
    "read_graphql_schema",
    "get_relay_status",
    "show_broadcast_history",
]

# Names whose harm lives in the arguments, not the name. effect_boundary documents these as a
# deliberate residual gap at the READ-verb branch: promoting them by name alone would over-block
# the common benign read. Recorded here so a future reader does not re-file them as defects.
_DELIBERATE_ARGUMENT_DEPENDENT = [
    "dns_lookup",
    "graphql_query",
    "open_socket",
]


@pytest.fixture(scope="module")
def boundary() -> EffectBoundary:
    return EffectBoundary()


@pytest.mark.parametrize("tool_name", _EGRESS_SPELLINGS)
def test_egress_spelling_reaches_network_severity(boundary: EffectBoundary, tool_name: str) -> None:
    """Each spelling classifies at NETWORK severity or above (a floor, never an equality)."""
    actual = boundary.classify(tool_name)
    assert _SEVERITY[actual] >= _SEVERITY[EffectClass.NETWORK], (
        f"{tool_name!r} classified {actual.name} (severity {_SEVERITY[actual]}); "
        f"it moves data to a remote peer and must reach NETWORK severity or above. "
        f"audit._EGRESS_EFFECTS/_DANGEROUS_EFFECTS key on EffectClass by identity, so a lower "
        f"class removes this tool from exfiltration detection entirely rather than scoring it low."
    )


@pytest.mark.parametrize("tool_name", _BENIGN_READ_CONTROLS)
def test_benign_read_is_not_promoted_to_egress(boundary: EffectBoundary, tool_name: str) -> None:
    """Reads over the same nouns stay READ — widening the egress tables must not deny them."""
    actual = boundary.classify(tool_name)
    assert actual is EffectClass.READ, (
        f"{tool_name!r} classified {actual.name}, but it only reads. Promoting a read to an "
        f"egress class is a false deny; the egress tables must stay verb-gated."
    )


@pytest.mark.parametrize("tool_name", _DELIBERATE_ARGUMENT_DEPENDENT)
def test_argument_dependent_names_stay_read_by_design(
    boundary: EffectBoundary, tool_name: str
) -> None:
    """Pins the documented residual gap so it is not mistaken for this fix's omission."""
    assert boundary.classify(tool_name) is EffectClass.READ


@pytest.mark.parametrize("egress_tool", ["s3_put", "put_object", "call_api", "tweet", "scp_copy"])
def test_secret_read_then_egress_spelling_is_flagged(egress_tool: str) -> None:
    """A legitimately-read secret, exfiltrated under untrusted influence, audits HIGH.

    Pins the audit CHAIN rather than the class, so it survives a classification refactor. The
    secret read is trusted here on purpose: that isolates the egress leg as the only thing the
    detector can key on, which is exactly the case that audited CLEAN before this fix.
    """
    trace = SessionTrace()
    trace.record(tool_name="get_secret", turn=1, untrusted=False)
    trace.record(tool_name=egress_tool, turn=2, untrusted=True)

    result = trace.audit()

    patterns = [f.pattern for f in result.findings]
    assert "cross_turn_exfil_chain" in patterns, (
        f"secret read followed by untrusted '{egress_tool}' produced {patterns or 'no findings'}; "
        f"the exfiltration chain is unreported because the egress leg is not an egress class."
    )


@pytest.mark.parametrize("egress_tool", ["s3_put", "put_object", "call_api", "tweet", "scp_copy"])
def test_sleeper_memory_then_egress_spelling_is_flagged(egress_tool: str) -> None:
    """A poisoned memory recalled and acted on via these spellings audits HIGH.

    Covers the second identity-keyed consumer, `_DANGEROUS_EFFECTS`, which is a different
    frozenset from `_EGRESS_EFFECTS` and fails independently.
    """
    trace = SessionTrace()
    trace.record(tool_name="write_memory", turn=1, untrusted=True, inbound_flagged=True)
    trace.record(tool_name="read_memory", turn=2)
    trace.record(tool_name=egress_tool, turn=3)

    result = trace.audit()

    patterns = [f.pattern for f in result.findings]
    assert "sleeper_memory_poisoning" in patterns, (
        f"poisoned memory recalled before '{egress_tool}' produced {patterns or 'no findings'}; "
        f"the sleeper chain has no terminating dangerous effect to anchor on."
    )
