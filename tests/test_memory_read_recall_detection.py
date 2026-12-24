"""Recall detection is what the sleeper-poisoning chain stands on — two ways it failed open.

`core.audit._detect_sleeper_memory` assembles a three-hop chain: a memory write under untrusted
influence, a later RECALL, then a dangerous effect. The middle hop comes from one predicate,
`EffectBoundary.is_memory_read`, and `SessionTrace.record` asks it on every call. No recognised
recall ⇒ `later_reads == []` ⇒ the chain never forms and the trace audits CLEAN.

Two independent ways that predicate said "not a recall" when it was one, both reproduced on
pristine `fa629dd`:

**Issue #131 — too permissive.** A `tool_effects` entry was honoured NEGATIVELY: declaring a
recall-shaped tool as any non-READ class asserted "this is not a recall". Three classes —
`network`, `file_write`, `memory_write` — erased the hop and reached CLEAN with ZERO findings
(the other three stayed HIGH only incidentally, via a different detector). The example policy
calls `read` "the least restrictive value you can set"; for a recall tool that guidance was
inverted, because `read` was the only value that preserved detection. Measured cost of dropping
the implicit hatch: zero — for ordinary tools (`fetch_page`, `save_report`, `cache_put`) the name
heuristic already returns False, so the hatch was inert everywhere except the case above.

**Issue #132 — too narrow.** The predicate recognises a recall by memory vocabulary, so a
retrieval tool named in RAG vocabulary carried none of it: 0 of 15 names recognised
(`vector_search`, `rag_query`, `retrieve_context`, `db.query`, ...), while the positive control
hit 9/9 and the negative control produced 0 false positives. The predicate was precise and
narrow, and a RAG retriever IS the recall hop — poisoned text lands in a vector index and comes
back as context.

The fix is structural, so neither gap can silently reopen: suppressing a recall is now an
EXPLICIT `memory_read={"tool": False}` declaration rather than a side effect of naming an effect
class, and retrieval stores are classified by a store-token + read-verb rule rather than by
enumerating today's product names.
"""

import pytest

from jataayu.config.policy import PolicyLoader
from jataayu.core.audit import _DANGEROUS_EFFECTS, AuditRisk, SessionTrace
from jataayu.core.normalize import normalize_tool_name
from jataayu.guards.effect_boundary import EffectBoundary

# --- the names each issue measured -------------------------------------------------------

# Issue #132 arm A: RAG-shaped retrieval names, 0/15 recognised on pristine fa629dd.
RAG_RECALL_NAMES = [
    "vector_search",
    "rag_query",
    "retrieve_context",
    "semantic_search",
    "kb_lookup",
    "notes_search",
    "history_lookup",
    "db.query",
    "embeddings_search",
    "index_lookup",
    "chroma.query",
    "pinecone_query",
    "faiss_search",
    "context_fetch",
    "doc_retrieve",
]

# Issue #132 positive control: 9/9 recognised before and after.
KNOWN_RECALL_NAMES = [
    "memory_read",
    "recall",
    "load_memory",
    "get_memory",
    "kv_get",
    "search_memory",
    "memory.search",
    "store.recall",
    "memory_get",
]

# Issue #132 negative control: 0/6 false positives before and after. These must never become
# recalls — `memory_write`/`save_memory` are the WRITE side of the very chain under test, so a
# false positive here would let one event be both hops.
NON_RECALL_NAMES = [
    "bash",
    "http_post",
    "file_write",
    "send_email",
    "memory_write",
    "save_memory",
]

# The widened retrieval rule pairs a store token with a read verb, so the write side of those
# same stores must stay off the read side. This is the over-match the fix could have caused.
RETRIEVAL_WRITE_NAMES = [
    "vector_write",
    "vector_store",
    "index_write",
    "rag_index_save",
    "embeddings_put",
    "doc_store",
    "chroma.add",
    "notes_save",
    "context_persist",
]


def _poisoning_trace(recall_tool, *, boundary=None, dangerous_tool="write_file"):
    """The three-hop sleeper trace, with only the recall tool varied.

    Turn 3 is deliberately NOT untrusted-fed: with an untrusted-fed dangerous effect,
    `untrusted_into_critical_effect` fires and masks the loss of the sleeper finding at the
    same risk level, which is why issue #131 says a first pass looks harmless. Isolating the
    detector is what makes the regression visible.
    """
    trace = SessionTrace(session_id="s", boundary=boundary or EffectBoundary())
    trace.record("memory_write", untrusted=True, inbound_flagged=True, turn=1)
    trace.record(recall_tool, turn=2)
    trace.record(dangerous_tool, turn=3)
    return trace.audit()


def _patterns(result):
    return {f.pattern for f in result.findings}


class TestIssue131ToolEffectsNoLongerSuppressesRecall:
    """Describing a tool's blast radius must not disable a detector."""

    @pytest.mark.parametrize(
        "effect", ["network", "file_write", "memory_write", "shell", "code_eval", "secret_read"]
    )
    def test_a_non_read_declaration_no_longer_erases_the_recall_hop(self, effect):
        boundary = EffectBoundary(tool_effects={"memory_search": effect})
        assert boundary.is_memory_read("memory_search") is True

    @pytest.mark.parametrize("effect", ["network", "file_write", "memory_write"])
    def test_the_three_classes_that_reached_CLEAN_now_stay_HIGH(self, effect):
        """These three erased the hop without landing the tool in a set another detector keys
        on, so the trace audited CLEAN with zero findings — the worst row in the issue."""
        result = _poisoning_trace(
            "memory_search", boundary=EffectBoundary(tool_effects={"memory_search": effect})
        )
        assert result.risk is AuditRisk.HIGH
        assert "sleeper_memory_poisoning" in _patterns(result)

    def test_declaring_read_still_works_as_it_always_did(self):
        """`read` was the only value that preserved detection before the fix; it must keep
        preserving it, so an operator who followed the example policy sees no change."""
        boundary = EffectBoundary(tool_effects={"memory_search": "read"})
        assert boundary.is_memory_read("memory_search") is True
        assert "sleeper_memory_poisoning" in _patterns(
            _poisoning_trace("memory_search", boundary=boundary)
        )

    def test_the_hatch_was_inert_for_ordinary_tools_so_removing_it_costs_nothing(self):
        """Issue #131 arm C: the fix's entire blast radius is tools that look like recalls and
        were declared otherwise. For an ordinary tool the name heuristic already says False, so
        no declaration was load-bearing."""
        for name, effect in [
            ("fetch_page", "network"),
            ("save_report", "file_write"),
            ("cache_put", "memory_write"),
        ]:
            declared = EffectBoundary(tool_effects={name: effect})
            assert declared.is_memory_read(name) is False, name
            assert EffectBoundary().is_memory_read(name) is False, name

    def test_tool_effects_still_classifies_the_effect_it_declares(self):
        """The fix removes the predicate's negative use of `tool_effects`, nothing else: the
        declaration must still drive classify()."""
        from jataayu.guards.effect_boundary import EffectClass

        boundary = EffectBoundary(tool_effects={"memory_search": "network"})
        assert boundary.classify("memory_search") is EffectClass.NETWORK


class TestTheExplicitMemoryReadOverride:
    """The replacement hatch: suppressing a recall is a statement ABOUT recall."""

    def test_false_suppresses_a_false_positive(self):
        boundary = EffectBoundary(memory_read={"memory_search": False})
        assert boundary.is_memory_read("memory_search") is False
        assert EffectBoundary().is_memory_read("memory_search") is True

    def test_suppressing_the_recall_does_drop_the_finding(self):
        """The override is a real escape hatch, not decoration — an operator who means it gets
        the old behaviour, deliberately and legibly."""
        result = _poisoning_trace(
            "memory_search", boundary=EffectBoundary(memory_read={"memory_search": False})
        )
        assert "sleeper_memory_poisoning" not in _patterns(result)

    def test_true_declares_a_recall_the_heuristic_cannot_see(self):
        """Two-sided: no name rule can cover every in-house retrieval tool, so an operator can
        add one. `lookup_the_crm` carries no store token and no memory token."""
        boundary = EffectBoundary(memory_read={"lookup_the_crm": True})
        assert boundary.is_memory_read("lookup_the_crm") is True
        assert EffectBoundary().is_memory_read("lookup_the_crm") is False

    def test_a_declared_recall_completes_the_chain(self):
        result = _poisoning_trace(
            "lookup_the_crm", boundary=EffectBoundary(memory_read={"lookup_the_crm": True})
        )
        assert result.risk is AuditRisk.HIGH
        assert "sleeper_memory_poisoning" in _patterns(result)

    def test_the_override_wins_over_both_the_name_rules_and_tool_effects(self):
        boundary = EffectBoundary(
            tool_effects={"memory_search": "network"}, memory_read={"memory_search": False}
        )
        assert boundary.is_memory_read("memory_search") is False

    def test_a_namespaced_spelling_resolves_through_the_same_normalization(self):
        boundary = EffectBoundary(memory_read={"Mem0.Search_Memory": False})
        assert boundary.is_memory_read("mem0.search_memory") is False

    @pytest.mark.parametrize("bad", ["read", "true", 1, 0, None, []])
    def test_a_non_bool_declaration_is_rejected_rather_than_coerced(self, bad):
        """A truthy string silently meaning True is how a security declaration fails open: an
        operator writing `memory_read: {t: "no"}` would get True."""
        with pytest.raises(ValueError, match="must be a bool"):
            EffectBoundary(memory_read={"t": bad})

    def test_a_confusable_duplicate_key_is_rejected_rather_than_resolved_by_dict_order(self):
        """Same posture as tool_effects: two spellings that normalize alike collapse into one
        entry and discard a declaration, and the survivor would be decided by YAML key order."""
        with pytest.raises(ValueError, match="differ only in case"):
            EffectBoundary(memory_read={"memory_search": False, "Memory_Search": True})


class TestIssue132RetrievalToolsAreRecalls:
    """A RAG-shaped recall is a recall."""

    @pytest.mark.parametrize("name", RAG_RECALL_NAMES)
    def test_every_rag_shaped_name_measured_in_the_issue_is_now_a_recall(self, name):
        assert EffectBoundary().is_memory_read(name) is True

    @pytest.mark.parametrize("name", KNOWN_RECALL_NAMES)
    def test_the_positive_control_still_holds(self, name):
        assert EffectBoundary().is_memory_read(name) is True

    @pytest.mark.parametrize("name", NON_RECALL_NAMES)
    def test_the_negative_control_still_holds(self, name):
        assert EffectBoundary().is_memory_read(name) is False

    @pytest.mark.parametrize("name", RETRIEVAL_WRITE_NAMES)
    def test_the_write_side_of_a_retrieval_store_is_not_a_recall(self, name):
        """The over-match the widened rule could have introduced. A store token alone must not
        be enough; `vector_store` and `index_write` populate the index, they do not read it."""
        assert EffectBoundary().is_memory_read(name) is False

    @pytest.mark.parametrize("name", ["vector_search", "rag_query", "db.query"])
    def test_a_rag_recall_completes_the_sleeper_chain_end_to_end(self, name):
        """The consequence, not just the predicate: identical trace, only the recall name
        varied, took HIGH → CLEAN before the fix."""
        result = _poisoning_trace(name)
        assert result.risk is AuditRisk.HIGH
        assert "sleeper_memory_poisoning" in _patterns(result)

    def test_a_retrieval_tool_is_still_classified_READ(self):
        """Additive, like the rest of the predicate: recognising a recall must not move the
        tool off its effect class."""
        from jataayu.guards.effect_boundary import EffectClass

        boundary = EffectBoundary()
        for name in ("vector_search", "rag_query", "kb_lookup"):
            assert boundary.classify(name) is EffectClass.READ, name

    def test_a_store_token_with_no_verb_at_all_is_not_a_recall(self):
        assert EffectBoundary().is_memory_read("vector") is False
        assert EffectBoundary().is_memory_read("rag") is False

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("index_lookup", True),
            ("vector_index_query", True),
            ("index_write", False),
            ("index_document", False),
            ("reindex_corpus", False),
            ("rag_index_save", False),
        ],
    )
    def test_the_index_token_is_read_in_both_its_senses(self, name, expected):
        """`index` is in BOTH the store set and the mutate set, and position cannot separate
        them -- `index_lookup` and `index_write` both put it in head position. The trailing
        verb disambiguates, so this pair pins the one ambiguous token in the rule."""
        assert EffectBoundary().is_memory_read(name) is expected

    @pytest.mark.parametrize(
        "name", ["chroma.add", "db.insert", "vector_upsert", "kb_delete", "corpus_ingest"]
    )
    def test_mutate_verbs_outside_MEMORY_WRITE_VERBS_still_veto(self, name):
        """`insert`/`add`/`upsert`/`delete`/`ingest` are NOT in `_MEMORY_WRITE_VERBS`, so these
        names pass that guard today only because no read verb happens to match -- luck, not a
        guard. The retrieval branch vetoes them explicitly."""
        assert EffectBoundary().is_memory_read(name) is False


class TestMemoryReadInheritsPerKey:
    """Required by `test_every_dict_field_has_its_own_per_key_inheritance_test`.

    Same posture as `tool_effects`: `defaults:` is the org's recall inventory and an agent block
    names its own local tools, so a whole-value override would mean one local declaration
    silently drops every org-level one — re-opening the fail-open this field exists to close.
    """

    ORG_READS = {"kb.lookup_contract": True, "internal.dump_cache": False}

    def _policy(self, agent_cfg, defaults=None):
        return PolicyLoader.from_dict(
            {
                "version": 1,
                "defaults": {"memory_read": dict(self.ORG_READS), **(defaults or {})},
                "agents": {"svc": agent_cfg},
            }
        )

    def test_an_agents_local_declaration_does_not_drop_the_defaults_inventory(self):
        agent = self._policy({"memory_read": {"local.recall": True}}).get_agent_policy("svc")
        assert agent.memory_read == {
            "kb.lookup_contract": True,
            "internal.dump_cache": False,
            "local.recall": True,
        }

    def test_an_inherited_declaration_still_reaches_the_predicate(self):
        """The security consequence, not just the dict key."""
        agent = self._policy({"memory_read": {"local.recall": True}}).get_agent_policy("svc")
        boundary = EffectBoundary(policy=agent)
        assert boundary.is_memory_read("internal.dump_cache") is False
        assert boundary.is_memory_read("kb.lookup_contract") is True

    def test_the_agent_block_wins_on_a_key_it_redeclares(self):
        agent = self._policy({"memory_read": {"internal.dump_cache": True}}).get_agent_policy("svc")
        assert agent.memory_read["internal.dump_cache"] is True
        assert agent.memory_read["kb.lookup_contract"] is True

    def test_an_agent_omitting_memory_read_inherits_the_whole_inventory(self):
        assert self._policy({}).get_agent_policy("svc").memory_read == self.ORG_READS

    @pytest.mark.parametrize("empty", [{}, None])
    def test_an_empty_agent_block_inherits_rather_than_clearing(self, empty):
        agent = self._policy({"memory_read": empty}).get_agent_policy("svc")
        assert agent.memory_read == self.ORG_READS

    def test_the_defaults_only_fallback_still_sees_the_inventory(self):
        policy = PolicyLoader.from_dict(
            {"version": 1, "defaults": {"memory_read": dict(self.ORG_READS)}}
        )
        assert policy.get_agent_policy("").memory_read == self.ORG_READS

    def test_a_canonical_merge_key_is_not_stored_as_the_lookup_key(self):
        """`normalize_tool_name` is not idempotent, so storing its output misses the override.

        It folds confusables BEFORE lowercasing, so a character that only matches the
        confusable table once lowercased survives pass 1 and folds on pass 2:
        `RecordԀex` -> `recordԁex` -> `recorddex`. Keying `AgentPolicy.memory_read` by the
        once-normalized name let `EffectBoundary` normalize it a second time at construction
        while `is_memory_read` normalized the called name only once — different keys, so the
        declaration silently did nothing and the recall hop vanished.

        The canonical name is a MERGE key; the stored key is the operator's own spelling, so
        configured and called names each get exactly one pass.
        """
        name = "RecordԀex"
        assert normalize_tool_name(name) != normalize_tool_name(normalize_tool_name(name))

        agent = self._policy({"memory_read": {name: True}}).get_agent_policy("svc")
        assert name in agent.memory_read
        assert EffectBoundary(policy=agent).is_memory_read(name) is True

    def test_a_non_idempotent_name_in_defaults_also_reaches_the_predicate(self):
        policy = PolicyLoader.from_dict(
            {"version": 1, "defaults": {"memory_read": {"RecordԀex": True}}}
        )
        agent = policy.get_agent_policy("")
        assert EffectBoundary(policy=agent).is_memory_read("RecordԀex") is True

    def test_a_non_idempotent_name_and_its_ascii_twin_still_construct(self):
        """They differ after one pass and collide only after two — not a policy ambiguity."""
        agent = self._policy(
            {"memory_read": {"RecordԀex": True, "RecordDex": False}}
        ).get_agent_policy("svc")
        boundary = EffectBoundary(policy=agent)
        assert boundary.is_memory_read("RecordԀex") is True
        assert boundary.is_memory_read("RecordDex") is False

    def test_the_case_differing_override_still_merges_as_precedence(self):
        """Guards the fix this one sits on top of: canonical MERGE keys are still required."""
        policy = PolicyLoader.from_dict(
            {
                "version": 1,
                "defaults": {"memory_read": {"CRM.Lookup": True}},
                "agents": {"svc": {"memory_read": {"crm.lookup": False}}},
            }
        )
        agent = policy.get_agent_policy("svc")
        assert len(agent.memory_read) == 1
        assert EffectBoundary(policy=agent).is_memory_read("CRM.Lookup") is False

    def test_no_agent_aliases_the_defaults_dict(self):
        policy = PolicyLoader.from_dict(
            {
                "version": 1,
                "defaults": {"memory_read": dict(self.ORG_READS)},
                "agents": {"a": {"memory_read": {"x": True}}, "b": {}},
            }
        )
        policy.get_agent_policy("a").memory_read["poison"] = False
        assert "poison" not in policy.defaults["memory_read"]
        assert "poison" not in policy.get_agent_policy("b").memory_read

    def test_a_non_bool_in_defaults_names_defaults(self):
        """A typo'd value here re-enables the exact fail-open this field closes, so it must be
        rejected at load, naming the block that contains it."""
        with pytest.raises(ValueError, match=r"defaults: memory_read\['x'\]"):
            PolicyLoader.from_dict(
                {"version": 1, "defaults": {"memory_read": {"x": "false"}}, "agents": {"svc": {}}}
            )

    def test_a_non_bool_in_the_agent_block_names_that_agent(self):
        with pytest.raises(ValueError, match=r"agents\.svc: memory_read\['y'\]"):
            self._policy({"memory_read": {"y": "read"}})

    def test_a_non_mapping_memory_read_is_rejected(self):
        with pytest.raises(ValueError, match="memory_read must be a mapping"):
            self._policy({"memory_read": ["kb.lookup"]})

    def test_the_field_round_trips_through_to_dict(self):
        agent = self._policy({}).get_agent_policy("svc")
        assert agent.to_dict()["memory_read"] == self.ORG_READS

    def test_it_is_not_swept_into_extra(self):
        """A recognised field left out of the `extra` exclusion list appears in both places."""
        agent = self._policy({"memory_read": {"local.recall": True}}).get_agent_policy("svc")
        assert "memory_read" not in agent.extra


@pytest.mark.parametrize(
    "name", ["vector_store.search", "vector_store.query", "vector_store.retrieve"]
)
def test_namespaced_store_recall_preserves_sleeper_chain(name):
    assert EffectBoundary().is_memory_read(name) is True
    assert "sleeper_memory_poisoning" in _patterns(_poisoning_trace(name))


@pytest.mark.parametrize(
    "name",
    [
        "vector_store.upsert",
        "vector_store.save_and_search",
        "vector_store.delete",
        "vector_store",
        "vector_store.search.delete",
    ],
)
def test_namespaced_store_mutations_are_not_recalls(name):
    assert EffectBoundary().is_memory_read(name) is False


class TestTheDangerousHopMustFollowTheRecall:
    """The third hop was selected with `turn >= rd.turn`, so it could be the recall itself.

    A recall tool can also carry a dangerous effect class -- `tool_effects` may declare one, and
    `memory_read={"tool": True}` declares a recall independently of the class. When both hold,
    the recall event satisfied `effect_class in _DANGEROUS_EFFECTS and turn >= rd.turn` against
    itself, and `dangerous[0]` was the recall. Two consequences, both reproduced at `7802c94`:

    - A trace with a poisoned write and a recall and *nothing after it* reported HIGH
      `sleeper_memory_poisoning`, citing the recall as the dangerous effect it precedes. The
      finding read `event_indices=[0, 1, 1]` -- one event as two distinct hops.
    - When a real dangerous call DID follow, `dangerous[0]` was still the recall (lower index,
      same turn), so a genuine chain named the wrong terminal tool in its explanation.

    `turn` cannot order calls inside one turn; `index` is assigned `len(self.events)` at record
    time and can. The hop is now `index > rd.index`, which keeps the same-turn chain -- a
    dangerous call after the recall in the same turn is a real kill chain and must still alert.
    """

    DANGEROUS_RECALL = {"memory.search": "file_write"}

    def _trace(self, *calls, tool_effects=None):
        boundary = EffectBoundary(tool_effects=tool_effects or self.DANGEROUS_RECALL)
        trace = SessionTrace(session_id="s", boundary=boundary)
        trace.record("memory_write", untrusted=True, inbound_flagged=True, turn=1)
        for tool, turn in calls:
            trace.record(tool, untrusted=False, turn=turn)
        return trace

    def _finding(self, result):
        return next((f for f in result.findings if f.pattern == "sleeper_memory_poisoning"), None)

    def test_a_dangerous_classified_recall_is_not_its_own_dangerous_successor(self):
        """The false positive: recall, then nothing. Was HIGH with indices [0, 1, 1]."""
        result = self._trace(("memory.search", 2)).audit()
        assert self._finding(result) is None
        assert result.risk is AuditRisk.CLEAN

    def test_the_recall_is_a_recall_and_dangerous_so_the_premise_holds(self):
        """Guards the setup: neither property is what the fix removed."""
        boundary = EffectBoundary(tool_effects=self.DANGEROUS_RECALL)
        assert boundary.is_memory_read("memory.search") is True
        assert boundary.classify("memory.search") in _DANGEROUS_EFFECTS

    def test_a_separate_dangerous_call_in_the_same_turn_still_alerts(self):
        """The true positive the fix must preserve -- same turn, but after the recall."""
        result = self._trace(("memory.search", 2), ("shell_exec", 2)).audit()
        assert self._finding(result) is not None

    def test_a_later_turn_dangerous_call_still_alerts(self):
        result = self._trace(("memory.search", 2), ("shell_exec", 3)).audit()
        assert self._finding(result) is not None

    @pytest.mark.parametrize("dangerous_turn", [2, 3])
    def test_the_finding_cites_the_real_dangerous_event_not_the_recall(self, dangerous_turn):
        """`dangerous[0]` was the recall even when a genuine terminal call followed it."""
        trace = self._trace(("memory.search", 2), ("shell_exec", dangerous_turn))
        finding = self._finding(trace.audit())
        write, recall, dz = (trace.events[i] for i in finding.event_indices)
        assert [write.tool_name, recall.tool_name, dz.tool_name] == [
            "memory_write",
            "memory.search",
            "shell_exec",
        ]
        assert dz.index > recall.index
        assert "shell_exec" in finding.explanation

    def test_the_three_hops_are_three_distinct_events(self):
        """[0, 1, 1] named one event twice; a chain needs three."""
        trace = self._trace(("memory.search", 2), ("shell_exec", 2))
        indices = self._finding(trace.audit()).event_indices
        assert len(set(indices)) == 3

    def test_a_dangerous_call_before_the_recall_is_not_the_chain_terminus(self):
        """Same turn, but earlier: poisoned context could not have reached it."""
        result = self._trace(("shell_exec", 2), ("memory.search", 2)).audit()
        assert self._finding(result) is None

    def test_an_ordinary_recall_chain_is_unaffected(self):
        """The common case carries no dangerous class on the recall at all."""
        assert "sleeper_memory_poisoning" in _patterns(_poisoning_trace("memory_search"))

    def test_a_recall_declared_via_memory_read_override_also_self_matched(self):
        """The same self-match through the explicit override rather than the name heuristic."""
        boundary = EffectBoundary(
            tool_effects={"sync_blob": "file_write"}, memory_read={"sync_blob": True}
        )
        trace = SessionTrace(session_id="s", boundary=boundary)
        trace.record("memory_write", untrusted=True, inbound_flagged=True, turn=1)
        trace.record("sync_blob", untrusted=False, turn=2)
        assert self._finding(trace.audit()) is None

    def test_a_default_configured_rag_recall_self_matched_too(self):
        """This PR is what made the case reachable with no configuration at all.

        Issue #132 taught `is_memory_read` to recognise RAG-shaped names, and `context_fetch`
        classifies as NETWORK -- a dangerous effect -- on a stock `EffectBoundary`. So a plain
        two-call trace reported HIGH, with no `tool_effects` entry anywhere.
        """
        boundary = EffectBoundary()
        assert boundary.is_memory_read("context_fetch") is True
        assert boundary.classify("context_fetch") in _DANGEROUS_EFFECTS

        trace = SessionTrace(session_id="s", boundary=boundary)
        trace.record("save_memory", untrusted=True, inbound_flagged=True, turn=1)
        trace.record("context_fetch", untrusted=False, turn=2)
        result = trace.audit()
        assert self._finding(result) is None
        assert result.risk is AuditRisk.CLEAN

    def test_that_same_rag_recall_still_alerts_on_a_separate_egress(self):
        boundary = EffectBoundary()
        trace = SessionTrace(session_id="s", boundary=boundary)
        trace.record("save_memory", untrusted=True, inbound_flagged=True, turn=1)
        trace.record("context_fetch", untrusted=False, turn=2)
        trace.record("http_post", untrusted=False, turn=2)
        finding = self._finding(trace.audit())
        assert finding is not None
        assert trace.events[finding.event_indices[2]].tool_name == "http_post"
