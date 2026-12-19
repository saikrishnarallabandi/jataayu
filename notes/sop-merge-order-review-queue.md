# Merging the open review queue

As of 2026-12-18 this repository has 17 open pull requests that were each branched
independently from `main`. GitHub reports every one of them as `MERGEABLE`, and that label is
accurate but narrow: it means *this branch merges into `main` as it stands today*. It says
nothing about whether the branch still merges once a sibling has landed, and nothing at all
about whether the merged result is correct.

Seven files are touched by more than one open PR:

| File | Open PRs touching it |
|---|---|
| `jataayu/config/policy.py` | #134, #135, #143, #146 |
| `jataayu/guards/outbound.py` | #109, #144, #147 |
| `jataayu/core/taint.py` | #111, #138, #141 |
| `jataayu/guards/composition.py` | #110, #137 |
| `jataayu/core/normalize.py` | #139, #145 |
| `jataayu/guards/inbound.py` | #136, #140 |
| `jataayu/api.py` | #137, #142 |

This document records what was measured when those merges were simulated, and the one case
where the obvious resolution produces a silently wrong result.

## What was measured

All 17 branches were merged in ascending PR-number order into a scratch worktree at
`origin/main`. **All 17 do merge.** Three raise a textual conflict, one hunk each:

| PR | File | Conflict | Resolution |
|---|---|---|---|
| #135 | `jataayu/config/policy.py` | key list replaced vs. key list extended | **semantic — see below** |
| #137 | `jataayu/guards/composition.py` | added block vs. nothing | take the incoming block |
| #143 | `jataayu/config/policy.py` | `import difflib` vs. `import copy` | keep both imports |

The other 14 merge with no conflict. #137 and #143 are mechanical: one is a pure addition, the
other is two import lines that both belong. Neither changes behaviour once resolved the obvious
way.

#135 is not mechanical, and the obvious resolutions are both wrong.

## The #135 / #134 interaction

These two PRs change the same five lines of `policy.py` for unrelated reasons.

**#134** adds a `memory_read` setting. In `policy.py` that is 38 added lines across four places:
a dataclass field, an entry in `to_dict`, a `_validate_memory_read` validator, and per-key
inheritance logic. It also adds `"memory_read"` to the hardcoded tuple of keys that are *not*
swept into `extra`. And it ships a `memory_read:` block in
`examples/jataayu-policy.example.yml`.

**#135** deletes that hardcoded tuple entirely, replacing it with a module-level
`_RECOGNIZED_AGENT_KEYS` frozenset, so the loader can reject typo'd keys instead of silently
ignoring them.

Git sees one overlapping hunk — the tuple — and reports a conflict there. That hunk is 1 of the
4 places #134 touched. The other 3 merge cleanly and invisibly.

### Why both one-line resolutions are wrong

`_RECOGNIZED_AGENT_KEYS` on #135's branch lists `strict_unknown_tools` but **not**
`memory_read`, because `memory_read` did not exist when that branch was cut.

- **Resolve with `--theirs` (take #135's file):** `policy.py` becomes #135's version wholesale,
  which was branched from `main`. All 38 of #134's lines are reverted. The recall-detection fix
  is gone, and `tests/test_policy_unknown_keys.py` then fails to import
  `_RECOGNIZED_AGENT_KEYS`-adjacent state in the merged tree — the first symptom you see is a
  collection error, not a security regression.
- **Resolve with `--ours` (keep the tuple):** #135's unknown-key rejection never takes effect,
  which is the fail-open bug #135 exists to close.
- **Resolve by taking #135's file and adding `"memory_read"` to the frozenset:** closer, but
  still broken. Verified against both PRs' suites: **15 tests fail**, all in
  `tests/test_memory_read_recall_detection.py` and
  `tests/test_policy_tool_effects_inheritance.py`, because the dataclass field, the validator
  and the inheritance logic are still missing.

### The failure this produces in shipped config

If #134 lands and then #135 lands with the frozenset untouched, the loader rejects
`memory_read` as an unrecognized key:

```
ValueError: agent: 'memory_read': no guard reads this key, so the loader refuses it
rather than parse a value nothing would enforce.
```

`examples/jataayu-policy.example.yml` contains a `memory_read:` block after #134. So the
shipped example policy fails to load. This is a hard `ValueError` at load time, not a
degradation.

Merging in the reverse order (#135 then #134) conflicts as well, on the same file. Order does
not avoid it.

### The correct resolution

Take #135's structure — the `_RECOGNIZED_AGENT_KEYS` frozenset and `_reject_dead_keys` — and
re-apply all four of #134's touch points on top of it:

1. the `memory_read: dict[str, bool]` dataclass field,
2. its `to_dict` entry,
3. `_validate_memory_read` and the per-key inheritance that merges `defaults:` into the agent
   block,
4. `"memory_read"` added to `_RECOGNIZED_AGENT_KEYS`.

Then run both suites together and require them green:

```
pytest tests/test_policy.py tests/test_policy_unknown_keys.py \
       tests/test_effect_boundary.py tests/test_memory_read_recall_detection.py \
       tests/test_policy_tool_effects_inheritance.py
```

Step 4 alone is the trap: it makes the import error and the `ValueError` both disappear while
leaving the setting non-functional. The 15 failing tests are what distinguishes a real
resolution from a silenced one.

## Suggested order

Land the non-colliding work first so the queue shrinks without any resolution decisions, and
keep the `policy.py` cluster last, when it can be given attention:

1. **No conflicts, no shared files** — #109, #111, #136, #138, #139, #140, #141, #142, #144,
   #145, #147 in any order. (Files are shared within this group — `outbound.py`, `taint.py`,
   `normalize.py`, `inbound.py` — but the simulated cascade produced no conflict among them.)
2. **#110, then #137** — take the incoming block at the `composition.py` conflict.
3. **The `policy.py` cluster last: #146, #143, then #134 + #135 together.** #146 merges clean
   against #135. #143 needs both import lines. #134 and #135 need the semantic merge above, and
   are best resolved as one reviewed change rather than two sequential merges.

## Re-running this

The simulation is read-only — a detached worktree, no pushes:

```
git worktree add --detach /tmp/jataayu-mergecheck origin/main
cd /tmp/jataayu-mergecheck
for n in <pr numbers>; do
  br=$(gh pr view $n --json headRefName -q .headRefName)
  git fetch origin "$br" --quiet
  git merge --no-edit FETCH_HEAD || { git diff --name-only --diff-filter=U; git merge --abort; }
done
```

Two notes from running it:

- Aborting on each conflict tests every branch against `main` plus the *clean* predecessors
  only. To learn whether a later PR conflicts with an *earlier conflicted* one, the conflict has
  to be resolved and committed before continuing. Verify each resolution landed
  (`git diff --diff-filter=U` empty) before the next iteration; a `commit` that silently fails
  leaves the index conflicted and every later merge then re-reports the same stuck file.
- `gh pr view --json mergeable` answers a different question than this simulation. A queue of
  all-`MERGEABLE` PRs can still contain a pair that cannot both land without a hand merge.

---

## Re-measured 2026-12-19 — the queue was landed in full, and a green queue is not a green tree

The section above stops at "every conflict resolves". That is where the original simulation ended,
and it is one step short of the question a merge actually asks. This pass resolved all three
conflicts, **committed each resolution, landed all 18 open PRs onto `origin/main` (`fa629dd`), and
then ran the suite.**

```
18/18 branches land.  ruff check + ruff format --check: clean.
pytest tests/ -q  ->  28 failed, 4909 passed, 1 skipped, 3 xfailed
```

**Every one of those 18 PRs is individually green and reports `MERGEABLE`. The merged tree is
not.** Git's conflict detector sees text; none of the 28 failures involve a textual conflict. They
are semantic interactions between PRs that never touch the same line, and in two of the three
clusters a PR's *own* tests are what fail.

### Cluster 1 — #147 × #144, 20 failures (`test_outbound_placeholder_gate.py`)

Both edit `jataayu/guards/outbound.py` without colliding. #147 establishes that a *documented
placeholder* path is inert and must score `0.0`. #144 widens internal-path detection beyond
`/home`, so `/etc/secrets/service-account-key.json` and `/etc/ssl/private/server.key` are now
recognised paths and score `0.95`.

```
_score('api_key = /etc/secrets/service-account-key.json')  expected 0.0, got 0.95
```

Both behaviours are correct in isolation and they contradict each other on the same input. This is
the whole class the `MERGEABLE` label cannot see: **two guards widening in the same direction, each
right, together wrong.** Needs a decision, not a resolution — does a documented placeholder outrank
path detection, or does a secrets path outrank the placeholder allowance? *(Suggest: placeholder
wins only when the path is in the documented-placeholder set; `/etc/secrets/**` should not be.)*

### Cluster 2 — #137 × #110, 7 failures (`test_composition.py`) — a security regression

**This is the one to look at first, and the suggested order above gets it wrong.** #137 adds an
intra-skill `continue` in `check_skillset`: when one skill holds a whole dangerous combo, report it
as self-contained and skip the cross-skill path. #110 ships the monotonicity guarantee — adding a
more dangerous skill must never score the set *safer*.

Landed together, #137's `continue` fires whenever **any** single skill holds the combo, so a
self-contained skill **suppresses the cross-skill combo entirely**. #110's own tests say so:

```
test_cross_skill_combo_survives_a_self_contained_skill[reads_secrets-network_write]  FAILED
test_endorsement_laundering_survives_a_superset_skill                                FAILED
test_two_distinct_skills_each_holding_the_combo_is_cross_skill                       FAILED
```

"Endorsement laundering survives a superset skill" failing means the exact laundering path #110
closes is reopened by #137. **Neither one-line resolution is right:** keeping HEAD's block
suppresses the cross-skill combo; taking the incoming block (what the order above prescribes)
drops #137's intra-skill reporting. The combo must be reported as self-contained **and** still
evaluated for cross-skill contributors — report, do not `continue`.

### Cluster 3 — #143 × #134/#135, 1 failure — `to_dict()` output no longer loads

#143 makes `to_dict()` export copies, including `"name"`. #135 refuses any key outside
`_RECOGNIZED_AGENT_KEYS`, which has no `name`. So a policy exported by `to_dict()` **cannot be
re-loaded**:

```
ValueError: agents.a1: 'name': no guard reads this key, so the loader refuses it
```

Round-trip is broken by the pair. Either `to_dict()` omits `name` (it is the dict's key upstream),
or the loader accepts-and-ignores it. Cheap fix, but it is a real API break and invisible to both
PRs alone.

### Corrections to the sections above

Measured against today's heads, three claims no longer hold:

| SOP says | Measured 2026-12-19 |
|---|---|
| naive #134/#135 resolution → **15 tests fail** | **2 fail** — git lands #134's other 3 touch points cleanly, so the field, validator and inheritance are all present |
| the shipped example config **fails to load** (`ValueError`) | **it loads fine** |
| **#110, then #137** — take the incoming block | the conflict is **order-dependent and lands on whichever is second**; with #134/#135 first, #137 merges clean and **#110** conflicts. Either way the one-line resolution is wrong (cluster 2) |

The #134/#135 pair is much cheaper than the SOP implies — **four edits**, verified green:

1. add `"memory_read"` to `_RECOGNIZED_AGENT_KEYS`
2. add a `NEAR_MISSES` entry for it (the parity test correctly demands one)
3. retarget `test_it_is_not_swept_into_extra` — it asserts on the `extra` bag #135 deliberately
   deletes, so its premise is gone; the invariant is now structural
4. at #143's `to_dict`, export `memory_read` as `dict(self.memory_read)` — see the correction
   below

With those: **3337 passed, 0 failed**, ruff clean.

### Correction — step 4 is `dict()`, not `copy.deepcopy` (measured 2026-12-19)

An earlier revision of step 4 said `memory_read` "needs `copy.deepcopy`, not `dict()` — it is a
nested mapping, and a shallow copy still aliases the inner values." **The premise is false and the
instruction is wrong.** `memory_read` is declared `dict[str, bool]` (`policy.py:152`), and
`_validate_memory_read` *enforces* that every value is a `bool`, returning `dict(raw)`. A nested
value is not merely unusual — it is rejected at load:

```
ValueError: agents.a: memory_read['tool_x'] must be true or false
(true = this tool recalls stored memory), got {'nested': True}
```

So there is no inner container to alias. Measured on the resolved tree: after
`dict(self.memory_read)`, `to_dict()["memory_read"] is policy.memory_read` is `False`, and
mutating the exported mapping leaves the live policy unchanged. `copy.deepcopy(...)` and
`dict(...)` produce equal results; deepcopy only costs more. **Use `dict(self.memory_read)`,
matching the `dict(self.tool_effects)` immediately above it.**

The count was also wrong — the list says "3 lines" and enumerates four edits. It is four.

### The collision step 4 resolves is a *fourth* conflict, and the SOP's own order reaches it

The conflict table lists three conflicts (#135, #137, #143) and the ascending cascade reproduces
exactly that — but **the cascade never reaches this one**, because resolving #135 with `--theirs`
reverts all of #134 (the trap this SOP already documents), leaving no `memory_read` key to collide.
Following the SOP's **own** suggested order instead — #146 → #143 → #134 — surfaces it on the
fourth merge:

```
CONFLICT (content): Merge conflict in jataayu/config/policy.py
<<<<<<< HEAD
            "tool_effects": dict(self.tool_effects),
=======
            "tool_effects": self.tool_effects,
            "memory_read": self.memory_read,
>>>>>>> origin/judith/memory-read-recall-detection-2026-12-15
```

**Taking both sides verbatim is silent.** It yields `"tool_effects": dict(...)` plus
`"memory_read": self.memory_read` — #143's copy guarantee holds for the old key and is absent for
the new one, which is precisely the aliasing bug #143 exists to close, reintroduced for
`memory_read` only. On that resolution the policy suites give **384 passed, 0 failed**: no test
covers the new key's copy semantics, so nothing catches it. With `dict(self.memory_read)`:
**3375 passed, 1 skipped, 3 xfailed**, ruff 0.16.10 `check` and `format --check` clean over CI's
directory list.

**Generalisation for the queue:** a pair whose conflict is *masked* by an earlier resolution is
invisible to a single cascade. Pairwise sequential merges in both orders found #134 × #143 (both
orders) and #134 × #135, #135 × #143, #110 × #137; the three `outbound.py` PRs (#109, #144, #147),
the three `taint.py` PRs (#111, #138, #141) and #139 × #145 are genuinely clean in both orders.

### Revised landing order

1. **Land the 10 non-interacting PRs first** — #109, #111, #136, #138, #139, #140, #141, #142,
   #145, #146 land clean and interact with nothing measured here. (The text said "15" while
   listing 10; the list is the measured set. #144 and #147 also merge clean against these in both
   orders, but are held at step 4 for a product decision, not for a conflict.)
2. **#134 + #135 + #143 as one reviewed change** (the 4 steps above), then fix cluster 3's
   `name` round-trip in the same change.
3. **#137 + #110 together, with a real fix, not a conflict resolution** — report the
   self-contained combo *and* fall through to cross-skill evaluation. Gate on #110's full suite.
4. **#144 + #147 last — needs a product decision** on placeholder-vs-path precedence.

**The reusable rule: resolve every conflict, land the whole queue, then run the suite.** A queue
where every PR is green and `MERGEABLE` told us nothing about a security regression in
`check_skillset` or a broken `to_dict()` round-trip. `MERGEABLE` is a statement about text. The
suite on the landed tree is the only statement about behaviour.

### Provenance

Detached worktree off `origin/main` (`fa629dd`), `jataayu.__file__` asserted to resolve inside it
before any number above was trusted. Heads as of 2026-12-19 00:30 UTC (#109 at `cae5fec`).
`pytest tests/ -q`; ruff 0.16.10 on CI's argv minus `utils`, which does not exist in the tree.
Read-only: no pushes to any PR branch, nothing merged.
