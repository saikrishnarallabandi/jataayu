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
