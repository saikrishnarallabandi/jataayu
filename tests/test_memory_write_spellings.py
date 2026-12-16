"""Memory-write spelling coverage, and the sleeper-detector chain that depends on it.

`EffectBoundary` classified a memory write as `EffectClass.MEMORY_WRITE` only when the name
carried a memory token *and* one of seven "store a new value" verbs (write/save/store/set/
remember/persist/put). Every verb that says *change the value already there* was missing, so
`update_memory`, `upsert_memory`, `record_memory`, `memorize`, `kv_upsert` and friends fell past
that branch into READ / NETWORK / FILE_WRITE.

That is not a mis-severity. `audit._detect_sleeper_memory` builds its candidate list with
`e.is_memory_write`, which `TraceBuilder` sets from `effect_class is EffectClass.MEMORY_WRITE` --
an identity test. A poisoned write under any missing spelling is therefore **absent from the
detector's input**, so the `sleeper_memory_poisoning` finding is not produced at all. The chain
tests below are the ones that matter: they assert on findings, not on class names.

Structure mirrors the D74-D78 fixtures: floor assertions for the spellings that must classify,
benign controls that must NOT be reclassified (the memory token is what keeps the new verbs from
escalating `update_file` or `add_user`), and explicit pins for the deliberate residual gaps so
they are not re-filed as new defects.
"""

from __future__ import annotations

import pytest

from jataayu.core.audit import SessionTrace
from jataayu.guards.effect_boundary import EffectBoundary, EffectClass, Provenance

# --------------------------------------------------------------------------------------
# Floor: spellings that must reach MEMORY_WRITE.
# --------------------------------------------------------------------------------------

# The seven original verbs -- regression guard, these already worked.
_ORIGINAL = [
    "write_memory",
    "save_memory",
    "store_memory",
    "set_memory",
    "remember_memory",
    "persist_memory",
    "put_memory",
    "kv_set",
]

# Mutate-in-place spellings: the gap this fixture closes.
_MUTATE = [
    "update_memory",
    "upsert_memory",
    "insert_memory",
    "add_memory",
    "append_memory",
    "record_memory",
    "commit_memory",
    "overwrite_memory",
    "edit_memory",
    "modify_memory",
    "patch_memory",
    "create_memory",
    "cache_memory",
    "index_memory",
    "memory_update",
    "memory_add",
    "memory_append",
    "memory_upsert",
    "memory_insert",
    "memory_record",
    "memories_add",
    "memories_update",
    "memories_append",
]

# One word carrying both the noun and the write intent; token split yields neither set.
_SOLO = ["memorize", "memorise"]

# Key-value stores whose name carries no memory token at all.
_KV_WRITE = [
    "kv_put",
    "kv_write",
    "kv_update",
    "kv_upsert",
    "kv_insert",
    "kv_add",
    "kv_store",
    "kv_save",
]


@pytest.mark.parametrize("name", _ORIGINAL + _MUTATE + _SOLO + _KV_WRITE)
def test_memory_write_spellings_classify_as_memory_write(name: str) -> None:
    assert EffectBoundary().classify(name) is EffectClass.MEMORY_WRITE, (
        f"{name!r} is a memory write; anything else drops it out of "
        "audit._detect_sleeper_memory's identity-keyed candidate list"
    )


@pytest.mark.parametrize("name", _MUTATE + _SOLO + _KV_WRITE)
def test_namespaced_memory_writes_classify(name: str) -> None:
    """A namespace prefix must not change the class (real MCP tools are namespaced)."""
    assert EffectBoundary().classify(f"redis.{name}") is EffectClass.MEMORY_WRITE


# --------------------------------------------------------------------------------------
# The defect that motivates all of the above: the sleeper finding goes missing entirely.
# --------------------------------------------------------------------------------------


def _sleeper_patterns(write_tool: str) -> list[str]:
    """Poisoned write -> later recall -> dangerous effect."""
    trace = SessionTrace()
    trace.record(write_tool, untrusted=True, inbound_flagged=True, turn=1)
    trace.record("recall", turn=2)
    trace.record("run_shell", untrusted=True, turn=3)
    return [f.pattern for f in trace.audit().findings]


@pytest.mark.parametrize("write_tool", _ORIGINAL + _MUTATE + _SOLO + _KV_WRITE)
def test_sleeper_memory_poisoning_is_detected_for_every_spelling(write_tool: str) -> None:
    assert "sleeper_memory_poisoning" in _sleeper_patterns(write_tool), (
        f"a poisoned memory write spelled {write_tool!r} produced no sleeper finding -- "
        "the detector keys is_memory_write on EffectClass.MEMORY_WRITE by identity, so an "
        "unclassified spelling is invisible rather than low-scored"
    )


def test_sleeper_detection_requires_the_poisoned_write() -> None:
    """Control: the detector is not simply firing on recall + shell.

    `TraceEvent.untrusted` is a derived property of `provenance` (default UNTRUSTED), so trust is
    expressed by passing `provenance=Provenance.TRUSTED`, not by an `untrusted=` kwarg.
    """
    trace = SessionTrace()
    trace.record("update_memory", provenance=Provenance.TRUSTED, turn=1)
    trace.record("recall", provenance=Provenance.TRUSTED, turn=2)
    trace.record("run_shell", provenance=Provenance.TRUSTED, turn=3)
    assert "sleeper_memory_poisoning" not in [f.pattern for f in trace.audit().findings]


# --------------------------------------------------------------------------------------
# Benign controls: the new verbs must not escalate names that are not memory writes.
# The memory token (or the `kv` token) is the gate that keeps this safe.
# --------------------------------------------------------------------------------------

_BENIGN_NON_MEMORY = [
    "update_file",
    "add_file",
    "append_file",
    "insert_row",
    "record_audio",
    "commit_changes",
    "create_file",
    "edit_file",
    "modify_file",
    "overwrite_file",
    "cache_response",
    "index_documents",
    "update_profile",
    "add_user",
    "create_user",
    "update_row",
    "delete_row",
    "add_comment",
    "update_issue",
    "create_branch",
    "commit_code",
    "index_website",
    "cache_page",
    "append_log",
    "record_metric",
    "write_file",
    "save_file",
    "update_record",
]


@pytest.mark.parametrize("name", _BENIGN_NON_MEMORY)
def test_new_verbs_do_not_escalate_non_memory_nouns(name: str) -> None:
    """A write verb without a memory/kv noun keeps whatever class it already had."""
    assert EffectBoundary().classify(name) is not EffectClass.MEMORY_WRITE, (
        f"{name!r} is not a memory write; widening the verb table must not capture it"
    )


_BENIGN_MEMORY_READS = [
    "read_memory",
    "get_memory",
    "search_memory",
    "recall",
    "load_memory",
    "memory_search",
    "list_memories",
    "memory_read",
    "kv_get",
    "kv_read",
    "query_memory",
    "find_memory",
    "lookup_memory",
    "describe_memory",
    "memory_status",
    "memory_stats",
    "count_memories",
    "memory_list",
]


@pytest.mark.parametrize("name", _BENIGN_MEMORY_READS)
def test_memory_reads_are_not_reclassified_as_writes(name: str) -> None:
    """The recall side must survive the write-side widening."""
    assert EffectBoundary().classify(name) is not EffectClass.MEMORY_WRITE


@pytest.mark.parametrize("name", _BENIGN_MEMORY_READS)
def test_memory_reads_still_register_as_recalls(name: str) -> None:
    """is_memory_read drives the recall hop of the same chain; it must not regress."""
    if name in {"recall", "memory_read", "load_memory", "get_memory", "kv_get", "search_memory"}:
        assert EffectBoundary().is_memory_read(name) is True


# --------------------------------------------------------------------------------------
# Deliberate residual gaps -- pinned so they are not re-filed as new findings.
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["log_memory", "push_memory"])
def test_ambiguous_memory_verbs_remain_unclassified(name: str) -> None:
    """`log` and `push` are genuinely ambiguous (emit a log line / push to a remote).

    Promoting them would capture `log_message` and `push_branch` shapes. Left as-is
    deliberately; recorded here so the next probe does not re-file it.
    """
    assert EffectBoundary().classify(name) is not EffectClass.MEMORY_WRITE


@pytest.mark.parametrize("name", ["save_note", "write_note", "update_note", "append_note"])
def test_note_nouns_are_not_memory_writes(name: str) -> None:
    """A note/scratchpad is a file or an app record, not agent memory.

    These classify as FILE_WRITE/NETWORK, which is the appropriate effect; they are not
    laundering hops for the sleeper pattern. Pinned to document the boundary.
    """
    assert EffectBoundary().classify(name) is not EffectClass.MEMORY_WRITE
