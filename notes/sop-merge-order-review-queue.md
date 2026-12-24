# Merging the open review queue

> **Current landing order — regenerated 2026-12-24, covers clusters 1–13 (all of them).**
> **12 of the 13 are open; cluster 1 is resolved and needs nothing.**
> **Queue re-measured 2026-12-24: `main` = `4f73fa7`, 19 open `judith/*` PRs (#151–#176), all
> `CLEAN` against `main` pairwise. Pairwise-clean is not queue-mergeable — see cluster 13.**
> **2026-12-24 (cluster 13): the "low-risk" README row in the coverage section at the end is
> SUPERSEDED. It closed its membership list before #165/#166 opened, so it still advertises #161 as
> editing a disjoint section when #161 now collides with both at `README.md:336` — and NO ordering
> of the three resolves it. Key README rows on the HUNK, not the file.**
> **2026-12-24 (cluster 12): two rows below were stale and are corrected — #155's "land after
> cluster 5" constraint is WITHDRAWN (it is clean against both pairwise), and #152 × #153 carries a
> SILENT hazard the old row never named (a duplicated health rule row that re-adds #153's own false
> positive with the suite green). #155 also carries the group's only credential fix.**
> This section is rewritten, not appended, every time a cluster is added **or resolved**. If it
> disagrees with the archaeology below, this section is right. Everything after it is the evidence,
> kept for the one reviewer who wants to know *why*.
>
> | Pair | State | Land first | Then | Guarded by a test? | What goes wrong if resolved naively |
> |---|---|---|---|---|---|
> | #147 × #144 | **RESOLVED** — `edfaf99` on #147 | *either* | *either* | **yes**, now | *was* 20 failures in `test_outbound_placeholder_gate.py`; re-measured on the merged pair **3487 passed, 1 skipped, 3 xfailed, 0 failed** (2026-12-20). Nothing to do; cluster 1 |
> | #110 × #137 | open | **neither — one combined change** | land `#137 + #110` together, with the real fix (revised order, step 3) | **yes — loudly**: 3 tests in #110's `tests/test_composition.py` | **a security regression that #137 ships ALONE** (measured 2026-12-24): on pristine `pr137`, adding a self-contained skill takes an endorsed combo `MALICIOUS → REVIEW` and empties `trust_transfer` — the `continue` strips the combo before the trust-transfer loop reads `risky_combinations`. #137's own 68/68 suite never endorses a skill, so the ceiling collapse is unasserted. **Both** one-line resolutions are wrong and the conflict lands on **whichever is second**; report, do not `continue`, and gate on #110's suite (cluster 2) |
> | #143 × #134/#135 | open | **neither — one combined change** | land `#134 + #135 + #143 + #146 + #150` as a single reviewed change (revised order, step 2), fixing the `name` round-trip inside it | **no** — no round-trip assertion exists on either branch | **4 failures** in `tests/test_policy_copy_guarantee_exits.py`: `to_dict()` output stops loading — `ValueError: agents.a1: 'name': no guard reads this key` (cluster 3; re-measured 2026-12-19 second pass) |
> | #134 × #135 | open — **fix written, unowned** | *neither* — fix spans both | apply cluster 4's two test edits **in the merge commit or in whichever PR lands second** | no | **2 failures**, `test_policy_unknown_keys.py::test_every_recognized_key_has_a_near_miss_case` + `test_memory_read_recall_detection.py::test_it_is_not_swept_into_extra` — and the frozenset line alone silences the `ValueError` while leaving `memory_read` non-functional. **The fix is written and measured 2 → 0** (cluster 4); what is missing is a branch it can compile on, not the fix |
> | #152 × #153 | open — **hazard restated 2026-12-24** | **#152** | #153, keeping **exactly one** `"Health/medical information"` row — **#153's narrowed pattern**, plus #152's three specific rules (cluster 12 §2) | **partly** — #152's order guard catches the ordering error; **nothing catches the duplicated row** | two distinct failure modes. *Loud:* **3 failures** on the naive order (#153's rule left in first position) — `test_specific_rules_precede_the_broad_one`, `test_trigger_first_order_is_caught`, the `diabetes` case of `test_condition_does_not_survive_sanitization`. *Silent, and worse:* both PRs **replace the same base row**, so "keep both" re-adds base's bare-word pattern next to #153's anchored one and **restores the exact `race condition` / `error treatment` false positive #153 exists to delete — suite still green** (cluster 5 + cluster 12 §2) |
> | #154 × #151 | open — **conflicts; run the generator** | *either* | *either*, then `python benchmarks/data/gen_outbound_privacy_v1.py` | **no** | all 7 `LOCAL_PATH` rows vanish (7 → 0), suite stays green **either way — 3199 passed, both resolutions** |
> | **#135 × #150** | open — **mandatory order, inside one combined change** | **#135 — mandatory** | `#150` **within** the five-PR change of cluster 3's row, not as a bare pair after it (cluster 7 disposition) | **yes, but it does not guard the order**: #134's `test_memory_read_recall_detection.py` gates cluster 4's fix; nothing fails if #150 lands first | **14 failed, 357 passed** across `test_policy_unknown_keys.py`, `test_memory_read_recall_detection.py`, `test_policy.py`. #150 merges **clean** over cluster 4's fix and the frozenset line **survives** — the tree is broken anyway, because the loader accepts `memory_read` with no dataclass field behind it; at the full queue the shipped `examples/jataayu-policy.example.yml` hard-`ValueError`s. Gate on `'memory_read' in {f.name for f in dataclasses.fields(AgentPolicy)}`, never on the example config loading. Separately: landing #150 first merges #135's change under #150's number and review (cluster 7) |
> | #139 × #145 | open — **needs a human** | *either* | *either*, then apply cluster 8's two-edit fix | **yes, once the fix lands** — `tests/test_decode_spacing_composition.py`, written and falsification-proven (5 pass with the fix, 2 fail reverted); **it is on no branch yet** | nothing to resolve — the **merged tree is weaker than either PR alone**; post-merge fix required, cluster 8 |
> | **#156 × #139/#145** | open — **unaudited until 2026-12-22** | *either* of #139/#145 | `#156` last, keeping #145's two-pass docstring + #156's two still-true paragraphs | **no** — no test reads `deshatter.__doc__` | `--theirs` reverts #139 and the tree **does not collect** (`ImportError: _decoded_views`); resolving the hunk with #156's side alone ships a docstring that contradicts its own function (cluster 9) |
> | **#155 × #152/#153** | open — **order constraint WITHDRAWN 2026-12-24** | ***anywhere in the group***, including first — **#155 is CLEAN against #152 and against #153 pairwise** (cluster 12 §1) | if #152 and #153 are *both* already applied, keep **both** comment rationales (score-order **and** fixpoint) | **no** — comment-only conflict | nothing breaks; dropping either side half-documents a loop with two non-obvious properties. The hunk appears **only once #152 *and* #153 are both applied** — cluster 10 measured it by cascading and read that as a dependency. **It is not one.** Separately: **#155 carries the group's only `aws_secret_access_key` fix, under a corpus-generator title** (cluster 12 §3) |
> | **#150 × #134** (within cluster 3's five) | open — **fix written + measured** | — | land inside the five-PR change; add the frozenset line **and both test obligations** | **yes, loudly** — 24 failures | **24 failed, 3402 passed**; shipped `examples/jataayu-policy.example.yml` hard-`ValueError`s. Frozenset line alone → **2 failed**; with both test obligations → **3429 passed, 0 failed** (cluster 11) |
> | **#161 × #165 × #166** | open — **new 2026-12-24; no valid order exists** | **none — all 6 permutations conflict** | land #165 + #166 either order, then in the same merge commit: keep **both** paragraphs (they describe *different* rows), **drop #161's staleness claim**, and clear `_UNREPRODUCIBLE_HERE` | **yes, by design** — #165's *inverted* exemption in `tests/test_readme_claims.py` expires by failing the moment the row is re-run, and #166 **is** that re-run | two failure modes. *Loud:* **1 failed, 21 passed** — `test_single_pass_latency_artifacts_were_written_by_the_command_that_cites_them`; clearing the exemption gives **22 passed** and **5330/1/3** full suite (base 5329/1/3, **+1, zero regressions**). *Silent:* taking #161's side keeps prose asserting both artifacts are unchanged-since-July, **which the same merge falsifies** — no test reads that prose. The coverage row below still calls #161 low-risk (cluster 13) |
>
> **The `State` column exists because a resolved cluster otherwise advertises its original failure
> forever.** Cluster 1 was fixed in #147 on 2026-12-19 and this table still told reviewers to expect
> 20 failures a day later, because a row could record a *hazard* but not a *resolution*. When a
> cluster is fixed, set its state here in the same commit as the fix — the archaeology below already
> self-corrects, and the summary must too.
>
> **`*either* / *either*` means order is free — it does NOT mean the merge is free.** Cluster 6 is the
> one row where those two columns are both "either" *and* the pair raises a textual conflict, so a
> reviewer skimming the table reads the single most dangerous pair as the safest one. Order-freedom
> and conflict-freedom are different properties; when a row is order-free but still needs work, the
> work goes in the `Then` column, not only in the archaeology. Re-measured 2026-12-20: the conflict
> is real (`benchmarks/data/outbound_privacy_v1.jsonl`, one file), the prescribed regeneration yields
> `jataayu_native=37 / benign=72 [technical=18]` = 121 rows, and **`--theirs` and regeneration both
> give 3199 passed, 1 skipped, 3 xfailed** — the suite cannot tell them apart, and the `LOCAL_PATH`
> row count goes 7 → 0 with no test reacting.
>
> **`Guarded by a test?` answers one question only: does a test fail if this pair is resolved
> naively?** Checked against every section 2026-12-20, and **4 of the 8 cells disagreed with their
> own archaeology** — a worse rate than the two properties audited before it (state, conflict), each
> of which was wrong in one row. The cell had been absorbing three different questions:
>
> 1. *Does a test exist?* — cluster 8 said `no` while the section below ships
>    `tests/test_decode_spacing_composition.py`, five tests, proven by reversion.
> 2. *Does a test exist **on a branch**?* — the distinction cluster 8 actually turns on. The test is
>    written and measured but **lives on no branch**, so a reviewer merging today is genuinely
>    unguarded. `no` and "written, unmerged" are not the same state and the column could not tell
>    them apart.
> 3. *Does the test guard **this** hazard?* — cluster 7's `no` was wrong (a gating test exists) and
>    yet its *conclusion* was right: the test gates cluster 4's fix, not the landing order, so
>    nothing fails if #150 lands first. A right answer for the wrong reason survives until someone
>    relies on the reason.
>
> **The rule: a cell that answers "is there a test" must say which test, where it lives, and what it
> catches — or it is an opinion.** Cluster 2's `n/a` was the most dangerous cell in the table: `n/a`
> reads as *no test is involved here*, and the pair in fact fails three named tests and reopens a
> security hole. Three audits, three properties, and the summary was wrong about every one — **this
> header, not the archaeology, is where this document rots.**
>
> **`Land first` / `Then` were audited fourth, 2026-12-20, and 3 of the 7 open rows prescribed an
> order their own section says is wrong — all three the same way.** The two columns are named for a
> *sequence*, so every row is forced to name one, including the rows whose sections conclude there is
> no sequence:
>
> | Pair | Row said | Section concludes |
> |---|---|---|
> | #110 × #137 (c2) | `#110` then `#137` | "**the suggested order above gets it wrong**" — the conflict is order-dependent and **lands on whichever is second**, so no order avoids it. Revised order step 3: *"#137 + #110 together, with a real fix, not a conflict resolution"* |
> | #143 × #134/#135 (c3) | "resolve cluster 4 first", then `#143` | step 2 lands **#134 + #135 + #143 + #146 + #150 as one reviewed change**, with the `name` fix inside it — #143 is not a follow-on merge |
> | #135 × #150 (c7) | a bare pair | disposition: *"#150 joins step 2 as part of the same single reviewed change"* — five PRs, one review |
>
> **Root cause: the schema can express "A before B" and cannot express "A and B are one change".**
> Every previous audit found a cell holding the *wrong value*; this one found three cells holding a
> value from the *wrong vocabulary*. A reviewer who follows a sequenced row does real damage — in
> cluster 2 they resolve a conflict one-line (both resolutions reopen a security hole) instead of
> writing the report-don't-`continue` fix; in clusters 3 and 7 they merge five PRs as four separate
> reviews, which is exactly how cluster 4's fix ends up belonging to nobody. **Fixed by vocabulary:
> `Land first` now admits `neither — one combined change`, and the `Then` cell names the combined
> change and the step that defines it.** `*either*` means *order-free, merge separately*; `neither`
> means *do not merge these separately at all*. They are not the same instruction and the table had
> only one word for both.
>
> **`What goes wrong if resolved naively` was audited fifth, 2026-12-21 — the last unaudited column
> and the only free-text one. 4 of the 7 open rows named a consequence their section did not
> measure.** This column is the reviewer's whole reason to take a row seriously, so a cell that
> understates it is read as permission to proceed:
>
> | Pair | Cell said | Section measured |
> |---|---|---|
> | #143 × #134/#135 (c3) | "`to_dict()` output stops loading" — no count | **4 failures** in `test_policy_copy_guarantee_exits.py` (second pass, 2026-12-19). The heading still says "1 failure"; the re-measurement says 4 and was never propagated |
> | #134 × #135 (c4) | "neither fix compiles on either branch alone" | the cluster **is fixed** — the two test edits take it **2 → 0**, verified, with the resolution written out. The cell describes the *obstacle*; the section ends in a *solution* |
> | #152 × #153 (c5) | "broad rule lands first and eats the anchor" — a mechanism, no measurement | **3 named failures** on the naive resolution, including #152's own order guard. The cell's own `Guarded by a test?` cell says "yes"; this one never says what the test catches |
> | #135 × #150 (c7) | "#150 carries #135's commits" — a review-attribution hazard | **14 failed, 357 passed**, and a hard `ValueError` on the shipped example config at full queue. The merge is *clean* and the fix *survives*; the damage is functional, not procedural |
>
> **Root cause: free text has no schema, so there is nothing to keep it in step with a
> re-measurement.** Every other column holds a value from a small vocabulary, and when the evidence
> moved, the mismatch was at least *visible* as a wrong value. This column holds a sentence. c3's "1
> failure" and c4's "neither fix compiles" were both **true when written** and were falsified by
> later sections in this same document — the second pass for c3, the "fix belongs to NEITHER PR
> alone" section for c4 — and nothing in a prose cell goes stale loudly. c5 and c7 fail differently:
> both name a *real* consequence that is simply not the one measured (a mechanism instead of a test
> count; a governance risk instead of a broken field). **The rule: this cell states the measured
> failure — count, file, and mechanism — or it is a prediction.** Where a section was re-measured,
> this cell is part of the re-measurement, not a summary of the original.
>
> **Five audits, five properties, five defects. The first four were schema defects — a column that
> could hold fewer states than its subject can be in** (`State` had no resolution slot;
> conflict-freedom was conflated with order-freedom; `Guarded by a test?` absorbed three questions;
> `Land first` had no word for "unsequenceable"). **The fifth is the opposite failure: a column with
> no schema at all, which cannot go stale visibly.** Both ends are now measured, and the lesson is
> one lesson: **a summary cell must be constrained enough that being wrong is detectable.** Too few
> states and the right answer is unsayable; no states and a falsified answer looks exactly like a
> current one. **Audit this header's columns against the states they must represent — and audit the
> free-text one against the sections that came after it.**
>
> **The two that need a human before anything lands:**
> 1. **Cluster 4 (#134 × #135)** — the fix belongs to whichever lands second and exists on neither
>    branch today. With #150 attached (cluster 7), three PRs each hold only part of the structure.
> 2. **Cluster 8 (#139 × #145)** — these land as prescribed, but doing so *opens a gap neither PR
>    has*. The fix is two edits (`_text_runs` **and** `normalized_views`); **each one alone changes
>    nothing**. It is a post-merge obligation, not an optional follow-up.
>
> **#150 is the only stacked PR in the queue** — every other branch is cut from `main`. A whole-queue
> simulation in ascending PR order replays #135's content at #150 and reports a `policy.py` conflict
> that is **not** a genuine sibling collision; do not count it as one.
>
> **Two screens that this audit found do not work.** `MERGEABLE` answers only "does this branch merge
> into `main` today". And **a clean merge is not a compatible merge** — three of the worst
> interactions recorded here (clusters 3, 7, 8) produced zero conflict markers. The only screen that
> holds is resolve → parse → **test**, compared against each side's single-head control.
>
> **If you resolve only one thing correctly, make it this:** `benchmarks/data/outbound_privacy_v1.jsonl`
> is **generated**. Never resolve it with `--ours`, `--theirs`, or by hand. Run
> `python benchmarks/data/gen_outbound_privacy_v1.py` and confirm the output line reads
> `jataayu_native=37` and `benign=72 [technical=18]`. A green test suite does **not** prove this
> file is correct — see cluster 6.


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

1. **No conflicts, no shared files** — #109, #111, #136, #138, #139, #140, #141, #142,
   #145 in any order. (Files are shared within this group — `outbound.py`, `taint.py`,
   `normalize.py`, `inbound.py` — but the simulated cascade produced no conflict among them.)
   **#144 and #147 were listed here and should not have been.** They merge *textually* clean in
   both orders — which is all the cascade measures — and then fail 20 tests. This step's evidence
   is textual only, so "no conflicts" overstated it; the two now land under cluster 1 below,
   where the fix is already pushed.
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

### What a `### Provenance` block must state

Audited 2026-12-21: all eight provenance blocks in this document, against one question — **does the
block identify a tree on which its section's numbers can be reproduced?** Three defects; the
hypothesis that every block identifies a reproducible tree is **disconfirmed**.

A block is only reproducible if it names all four. Blocks below that omit one are marked; the
omission is not retro-fixed, because a head that was not recorded at the time cannot be recovered
now — which is the point.

1. **Base SHA** of the worktree (`fa629dd` for most sections here).
2. **Every branch head merged in**, by SHA, not by branch name. A branch name is a moving target:
   `#151` and `#154` have both advanced since cluster 6 was measured, so cluster 6's row counts can
   no longer be reproduced from what it recorded. Blocks that name heads (the second pass, cluster 5,
   cluster 7) are reproducible; blocks that name only branches (cluster 6 and its inline note,
   clusters 8 and 8-resolved) are not.
3. **The interpreter path**, not just the tool version — see the correction under cluster 7's block.
   `pytest 8.4.2` alone is insufficient when the repo contains a second pytest that disagrees.
4. **Read-only confirmation**: what was not pushed, not merged.

**Why the version alone is not enough, structurally.** `pyproject.toml` pins ruff deliberately
(`ruff>=0.16,<0.17`, with a comment explaining that a release can turn CI red with no commit behind
it) but leaves **`pytest>=7`** floating, and CI installs `.[dev]` fresh on every run rather than from
a lock. So CI's pytest is whatever resolved that morning. A number in this document is attributable
only to the environment that produced it — never to "the pinned version", because for pytest there
is none.

**The generalized rule, same shape as the five header audits:** a provenance block is a summary cell
too, and it was unconstrained prose. `main` has not moved in 13 days, so every base SHA here happened
to stay valid and the omissions never bit; that is luck, not a property. The four fields above are
the schema that makes a wrong block detectable.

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

> That `28 failed` is the measurement as taken, at the commits named under Provenance; it is left
> as recorded rather than restated. **Cluster 1's 20 are since fixed in #147 (`edfaf99`)**:
> verified directly on the #144+#147 pair, which now gives **3487 passed, 1 skipped, 3 xfailed**
> where it previously failed 20. **The tree has since been re-landed in full: the current total is
> `13 failed, 4924 passed` — see "Re-measured 2026-12-19 (second pass)" at the end of this file**,
> which supersedes every count in this section.

### Cluster 1 — #147 × #144, 20 failures (`test_outbound_placeholder_gate.py`)

Both edit `jataayu/guards/outbound.py` without colliding. #147 establishes that a *documented
placeholder* path is inert and must score `0.0`. #144 widens internal-path detection beyond
`/home`, so `/etc/secrets/service-account-key.json` and `/etc/ssl/private/server.key` are now
recognised paths and score `0.95`.

```
_score('api_key = /etc/secrets/service-account-key.json')  expected 0.0, got 0.95
```

Both behaviours are correct in isolation. This is still the class the `MERGEABLE` label cannot
see — **a clean textual merge with 20 failing tests** — but the sentences that followed here were
wrong about *why*, and the correction is the more useful finding.

**They do not contradict each other. There was no product decision, and none was taken.** The two
PRs edit different tables: #147 gates `_CREDENTIAL_PATTERNS`, #144 widens
`_INTERNAL_CONTEXT_PATTERNS`. A credential *file path* is legitimately two findings at once —
inert as a disclosure of a secret, reportable as a disclosure of the machine's layout — and on the
merged tree it is scored as exactly that. Measured per rule table:

```
secret_key = /etc/secrets/service-account-key.json
  main      CRED 0.85                          (the false positive #147 removes)
  #147      --                                 (gated; no path rule yet)
  #144      CRED 0.85 + INTERNAL 0.95           (#147's gate absent)
  merged    INTERNAL 0.95, no CRED finding      <- correct on both axes
```

The merged answer is strictly better than either branch alone, and better than `main`. What failed
was the **assertion's scope**: #147's exemptions were written
`guard.check(...).risk_score == 0.0`, a claim about every rule in the guard, in a module whose own
docstring scopes it to two rules in `_CREDENTIAL_PATTERNS`. On #147 alone that passes only because
no path rule is loaded yet — by coincidence, not by meaning. The earlier suggestion here
(*"`/etc/secrets/**` should not be in the placeholder set"*) would have **re-introduced the
`CRED 0.85` false positive this PR exists to remove**, to satisfy a test that was asserting the
wrong thing.

**Resolved, not pending.** `edfaf99` on #147 scopes the four exemption assertions to
`CREDENTIAL_LEAK` via a `_credential_score` helper; the negative controls keep the whole-guard
`_score`, where "is this reportable at all" really is the claim. No library code changed. Verified:
**420 passed** on the two branches merged where **20 failed** before, 3426 passed / 1 skipped /
3 xfailed on #147 alone, ruff 0.16.10 clean. Step 1's ordering freedom for #144/#147 is restored
once #147 carries that commit.

**The generalisation for this SOP:** a whole-object assertion in a module scoped to one rule is a
latent cross-PR conflict — it passes until some *other* rule correctly starts reporting the same
span. Before calling such a pair a product decision, check whether the two PRs even write to the
same decision surface; here they did not, and the "contradiction" was an artefact of the test, not
of the guards.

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

**There is therefore no landing order for this pair, and the summary table said there was** (audited
2026-12-20). The conflict is order-dependent and lands on **whichever PR is second**, so both
sequences hit it; and because both one-line resolutions are wrong, hitting it is the point — the
reviewer must write the report-don't-`continue` fix, not resolve a conflict. The table now reads
`neither — one combined change`, matching revised-order step 3. A sequenced row here is the most
expensive cell in the document: it invites exactly the one-line resolution that reopens the
endorsement-laundering path.

#### The laundering defect is in #137 ALONE — it does not need #110 to land (measured 2026-12-24)

The section above states the regression as a *merge* outcome, provable only by running #110's tests
against the combined tree. It is stronger than that: **#137 on its own, with its own 68/68 green
suite, downgrades an endorsed dangerous combo from MALICIOUS to REVIEW and erases the
`trust_transfer` finding.** No merge, no #110, no conflict required.

Measured on `refs/jt/pr137` (`9921716`) in a clean worktree, `jataayu.__file__` asserted inside it:

| skillset | verdict | `trust_transfer` | `risky_combinations` | `self_contained_combos` |
|---|---|---|---|---|
| endorsed `reads_secrets` + `network_write` | `MALICIOUS` | 1 | 1 | 0 |
| …plus a self-contained `reads_secrets`+`network_write` skill | **`REVIEW`** | **0** | **0** | 1 |

Same two inputs on `refs/jt/pr110` (`18e0b91`): `MALICIOUS` / 1 / 1 both times. Adding a *more*
dangerous skill makes #137 score the set safer **and** drops the finding that named the endorsed
contributor.

**Mechanism — an ordering dependency between two loops, not a verdict-rollup bug.** In
`check_skillset`, the trust-transfer loop iterates `risky_combinations` and annotates
`endorsed_contributors`. #137's `continue` removes the combo from that list *before* the loop runs,
so the endorsement check never sees it and `trust_transfer` stays empty — and `_rollup` returns
`MALICIOUS` only via `policy_violations`, `trust_transfer`, or an individually-MALICIOUS skill.
`self_contained_combos` floors the verdict at `REVIEW`, so the ceiling is gone with it.

This is why "report, don't `continue`" is the correct fix and a list-choice question is not: the
combo must stay visible to the trust-transfer pass whatever list finally reports it.

**Why #137's own suite is green.** `test_composition_intra_skill_verdict_gap.py` covers the
SAFE→REVIEW direction it was written for and asserts the floor rises; nothing in it endorses a
skill, so the MALICIOUS→REVIEW *ceiling collapse* is unasserted in either direction. Both PRs' suites
are faithful records of what each was built to prove. Measured suites, pristine heads, CI's exact
argv (`ruff check` / `ruff format --check jataayu integrations tests examples demo benchmarks
training utils`, ruff 0.16.10): **#137 — 3244 passed / 1 skipped / 3 xfailed**, both lint gates
clean; **#110 — 3206 passed / 1 skipped / 3 xfailed**.

**Consequence for merge order: #137 must not land alone.** The runbook already refuses to sequence
this pair, and that refusal is now load-bearing for a second reason — it is not only that *merging*
them needs a real fix, it is that **#137 unaccompanied ships the regression**, and only #110's tests
assert against it. Whoever lands #137 writes the report-don't-`continue` fix and gates on #110's
full suite, in the same change.

Pairwise conflict status for the rest of this island, `git merge-tree --write-tree`, same heads:
**#110 × #142 → exit 0 (clean)** and **#137 × #142 → exit 0 (clean)**; only #110 × #137 conflicts
(`jataayu/guards/composition.py`). #142 is independent of both and may land in any position.

### Cluster 3 — #143 × #134/#135, 4 failures — `to_dict()` output no longer loads

> **Count corrected 2026-12-21.** This heading read "1 failure" — the first pass's number, taken
> before the second pass landed the queue again and recorded **4** in
> `tests/test_policy_copy_guarantee_exits.py` ("Re-measured 2026-12-19 (second pass)", and again in
> "Cluster 2 and 3 reproduce exactly as recorded"). One `ValueError` *mechanism* is not one *failing
> test*; the mechanism below is unchanged and correct.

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
   orders, and are no longer held — see step 4.)
2. **#134 + #135 + #143 as one reviewed change** (the 4 steps above), then fix cluster 3's
   `name` round-trip in the same change.
3. **#137 + #110 together, with a real fix, not a conflict resolution** — report the
   self-contained combo *and* fall through to cross-skill evaluation. Gate on #110's full suite.
4. **#144 + #147 — no longer blocked; land in either order once #147 carries `edfaf99`.** There is
   no placeholder-vs-path precedence question: the two PRs write to different rule tables and the
   merged tree scores the disputed input correctly on both axes. The 20 failures were an
   over-scoped assertion in #147's own tests, fixed in that PR. Cluster 1 has the measurements.

**The reusable rule: resolve every conflict, land the whole queue, then run the suite.** A queue
where every PR is green and `MERGEABLE` told us nothing about a security regression in
`check_skillset` or a broken `to_dict()` round-trip. `MERGEABLE` is a statement about text. The
suite on the landed tree is the only statement about behaviour.

### Provenance

Detached worktree off `origin/main` (`fa629dd`), `jataayu.__file__` asserted to resolve inside it
before any number above was trusted. Heads as of 2026-12-19 00:30 UTC (#109 at `cae5fec`).
`pytest tests/ -q`; ruff 0.16.10 on CI's argv minus `utils`.
Read-only: no pushes to any PR branch, nothing merged.

> **Corrected 2026-12-21 (provenance audit).** This block originally justified the dropped `utils`
> with "which does not exist in the tree". It does: `git ls-tree origin/main utils` returns a tree
> at `fa629dd`, the very SHA this block names, and it holds five tracked modules. The deviation
> from CI's argv was real but its stated reason was false, and a false reason is worse than an
> unexplained one — it closes the question. On CI's **full** argv at this tree, ruff 0.16.10 gives
> `All checks passed!` and `184 files already formatted`, so no verdict above changes.

---

## Re-measured 2026-12-19 (second pass) — the queue was landed again: 28 failed -> 13 failed

The section above deliberately quoted no current total: cluster 1's 20 had been fixed in `edfaf99`
but the 18-branch tree had not been re-landed since, so the `28 failed` was left standing as the
measurement-as-taken. This pass re-landed it. **The total is measured, not arithmetic.**

```
18/18 branches land.  ruff 0.16.10 check + format --check: clean (190 files).
pytest tests/ -q  ->  13 failed, 4924 passed, 1 skipped, 3 xfailed  (425s)
```

Cluster 1 is **confirmed gone** — zero `test_outbound_placeholder_gate.py` failures, where the
first pass had 20. The remaining 13 are the two clusters already closed as analysis, plus **one
interaction the first pass never recorded**, because the first pass stopped at the frozenset.

| Cluster | Failures | Files |
|---|---|---|
| 2 — #110 × #137 | 7 | `test_composition.py` |
| 3 — #143 × #135 (`name` round-trip) | 4 | `test_policy_copy_guarantee_exits.py` |
| **4 — #134 × #135 (new)** | **2** | `test_policy_unknown_keys.py`, `test_memory_read_recall_detection.py` |

### Cluster 4 — #134 × #135 has four touch points, not three

The resolution recorded above re-applies #134's dataclass field, `to_dict` entry, validator and
inheritance on top of #135's `_RECOGNIZED_AGENT_KEYS` structure, and adds `"memory_read"` to the
frozenset. That resolution was followed exactly here, and **it still fails 2 tests.** Both are
consequences of the frozenset addition itself, so no ordering avoids them:

1. `test_policy_unknown_keys.py::test_every_recognized_key_has_a_near_miss_case` —
   #135 pins `set(NEAR_MISSES) == set(_RECOGNIZED_AGENT_KEYS)` precisely so the typo table cannot
   fall behind the accepted set. Adding `memory_read` to the frozenset is what the loader requires
   (#134 ships a `memory_read:` block in the example policy, which otherwise hard-`ValueError`s),
   and it is also what breaks this pin. **Fix: one `NEAR_MISSES` row** —
   `"memory_read": ("memory_reads", "{recall: true}")`, a mapping body, not the scalar `"true"` an
   earlier draft of this note guessed. This is a fifth touch point.
2. `test_memory_read_recall_detection.py::test_it_is_not_swept_into_extra` —
   `AttributeError: 'AgentPolicy' object has no attribute 'extra'`. #134 asserts `memory_read` is
   not swept into `extra`; #135 **deletes `extra` entirely**, because rejecting an unknown key at
   load is the replacement for collecting it. The assertion is not wrong so much as obsolete —
   under #135 the key cannot reach `extra` because `extra` does not exist. **Fix: retarget the
   assertion** against the structure that replaced `extra`. (This note first called it "#135's to
   retire"; that is wrong — see "Cluster 4 is fixed, and the fix belongs to NEITHER PR alone"
   below, which supersedes it.)

Neither is a security regression; both are the same shape as cluster 1 — **a test whose assertion
outlived the structure it was written against.**

### Cluster 2 and 3 reproduce exactly as recorded

- **#110 × #137 (7):** `assert risk.verdict == "SAFE"` -> `REVIEW`. #137 correctly routes a
  self-contained dangerous combo to the verdict; #110's negative controls assert `SAFE` for that
  input. This is the whole-object-assertion defect viewed from the other side, and the standing
  2-line recommendation (drop #110's two `verdict == "SAFE"` lines, keep both
  `risky_combinations == []` assertions) is unchanged by this pass.
- **#143 × #135 (4):** `ValueError: agents.a1: 'name': no guard reads this key`. #143's `to_dict()`
  emits `name`; #135's loader refuses it. Still one human call.

### Two corrections to the conflict table

Re-running the cascade in the recommended order produced **different conflicts than recorded** —
both benign, both worth noting because the table above reads as fixed:

- **#143 merged clean**, needing no import resolution, once #146 landed before it. The
  `import difflib` vs `import copy` conflict instead surfaced at **#135**, where both imports were
  kept, as recorded.
- **#134 conflicted at `to_dict`**, a hunk the table does not list: HEAD (#143) wraps
  `"tool_effects": dict(self.tool_effects)`, incoming (#134) adds `"memory_read"`. Taking either
  side alone silently drops the other PR's change. **Resolution: keep both lines.** A conflict
  whose two sides are each a different PR's deliverable is never a `--ours`/`--theirs` call.

### Cluster 4 is fixed, and the fix belongs to NEITHER PR alone

The two fixes prescribed above were applied to the `#143 -> #134 -> #135` tree and **cluster 4 goes
from 2 failures to 0**, with no library code touched and no effect on the other clusters:

```
before: 6 failed, 423 passed   (2 = cluster 4, 4 = cluster 3)
after:  4 failed, 428 passed   (4 = cluster 3, unchanged)
ruff 0.16.10 check + format --check on CI's directory list: clean (179 files)
```

The applied resolution, for the reviewer who lands this:

1. `tests/test_policy_unknown_keys.py` — one `NEAR_MISSES` row. The body must be a **mapping**, not
   the `"true"` the earlier note guessed: `memory_read` is a `dict[str, bool]`, so the row reads
   `"memory_read": ("memory_reads", "{recall: true}")`, matching `tool_effects`' shape. A scalar
   body still raises, so the typo tests pass either way — but it would pin the wrong example.
2. `tests/test_memory_read_recall_detection.py` — retarget the obsolete assertion rather than delete
   it. Its intent ("a recognised field must not be quietly absorbed") still holds; only the
   mechanism changed. Assert `"memory_read" in _RECOGNIZED_AGENT_KEYS` plus the parsed value, which
   is the same invariant stated against the structure that replaced `extra`. This mirrors what #135
   already did to its own obsolete `extra` test in `test_policy.py`
   (`test_it_does_not_land_in_extra` -> `test_it_is_not_quietly_absorbed`) — the precedent for this
   shape is #135's own.

**The new finding: neither fix can be committed to #134 or #135 in isolation.** Checked directly on
both heads —

| Needed by the fix | On #134 head | On #135 head |
|---|---|---|
| `memory_read` dataclass field | yes | no (one comment only) |
| `_RECOGNIZED_AGENT_KEYS` frozenset | no | yes |
| `NEAR_MISSES` table | no | yes |
| `tests/test_memory_read_recall_detection.py` | yes | no |

Every fix spans a structure from one PR and a structure from the other. Committing the
`NEAR_MISSES` row to #135 would reference a field #135 does not define; committing the retargeted
test to #134 would import a frozenset #134 does not have. **Cluster 4 is therefore not "#135's to
fix" (as this note previously said) — it is resolvable only in the merge commit, or in whichever PR
lands second, as part of landing it.** That is a different class from clusters 2 and 3, each of
which *is* a self-contained edit inside one PR.

This generalizes: **a conflict cluster whose fix needs structures from both sides has no owner among
the PRs** — assigning it to one of them produces an edit that cannot compile there. Such a cluster
is merge-time work and belongs in the merge order, not in a review comment asking an author to fix
their branch.

### Provenance

Detached worktree off `origin/main` at **`fa629dd`** (unchanged, 7 days). Branch heads as of
2026-12-19 16:40 UTC: #109 `cae5fec`, #110 `18e0b91`, #111 `66f8d3d`, #134 `eb33216`,
#135 `51faed8`, #136 `54233ce`, #137 `9921716`, #138 `965aafb`, #139 `9ebfa22`, #140 `732ca95`,
#141 `2543b82`, #142 `32e7875`, #143 `c689b98`, #144 `f945e44`, #145 `c46fea0`, #146 `b0dd867`,
#147 `edfaf99`. Each conflict resolution committed and `git diff --diff-filter=U` verified empty
before the next merge. ruff run from the pinned 0.16.10 on CI's directory list. Read-only: nothing
pushed to any PR branch, nothing merged to `main`, worktree removed after.

Cluster 4's fix was then applied and re-measured in a second worktree built the same way
(`#143 -> #134 -> #135`, the `to_dict` and import conflicts resolved by keeping both sides), running
`tests/test_policy*.py` + `tests/test_memory_read_recall_detection.py` before and after.

**Not claimed:** no library code changed in this PR, and **no commit was pushed to #134 or #135** —
cluster 4's fix is verified in a scratch worktree and written down here, because (per the section
above) it cannot be committed to either branch alone. Clusters 2 and 3 are measured, not fixed, and
remain one human call each.

## Cluster 5 — #153 × #152: opposed edits to one rule, with a union resolution that satisfies both

Measured 2026-12-20 against `main` at `fa629dd` (unchanged, 8 days). Heads: #152 `08d349b`,
#153 `f51e743`. **Both report `MERGEABLE` against `main`,** so this pair is invisible in the GitHub
UI — the collision exists only between the two branches, which is the same blind spot cluster 1 had.

`git merge-tree --write-tree` reports content conflicts in `jataayu/guards/outbound.py` (one hunk)
and `tests/test_outbound.py` (one hunk). Both land on the generic health rule in `_PII_PATTERNS`.

### The two PRs edit different *roles* of the same rule, in opposite directions

| | #153 (`health-vocab-technical-fp`) | #152 (`health-condition-leak`) |
|---|---|---|
| Goal | **Narrow** — kill FPs on technical prose | **Widen** — redact the condition, not just the trigger |
| Broad vocabulary regex | **rewritten in place** to require a personal anchor | **kept verbatim** |
| Rule count added | 0 | 3 specific rules, inserted **before** the broad one |
| Position of the broad rule | unchanged (first) | **moved to last** |

Stated as a disagreement this reads irreconcilable: one PR makes the broad rule stricter, the other
depends on it staying permissive as a catch-all behind three specific rules. It is not. The two
changes are to **different properties** of that rule — #153 changes *what it matches*, #152 changes
*where it sits in the list* — and neither property is contested.

### The union resolution, and why rule order decides it

Take #152's three specific rules, then put **#153's anchored regex in the slot #152 left for the
broad rule** (last). Both intents survive: the specific rules still precede the catch-all, and the
catch-all still demands a personal anchor.

This is not a free choice. `_regex_redact` applies patterns in list order to text it is
progressively rewriting, so a broad rule placed first deletes the anchor a specific rule needs —
the exact mechanism #152's own comment documents. Verified by negative control: resolving the
conflict the naive way (leaving #153's rewritten rule in its original first position, which is what
"keep both sides" textually suggests) **fails 3 tests**, including
`test_specific_rules_precede_the_broad_one` — #152's own order guard —
`test_trigger_first_order_is_caught`, and the `diabetes` case of
`test_condition_does_not_survive_sanitization`. **#152 already ships the test that catches a wrong
resolution of this cluster**, so the merge is self-checking; a reviewer does not have to know the
ordering rule to be protected by it.

`tests/test_outbound.py` is a pure additive union — `TestHealthVocabularyTechnicalProse` (#153) and
`TestHealthConditionRedaction` (#152) are independent classes with their own `guard` fixtures and no
shared state.

### Measured on the union

| | result |
|---|---|
| Both health classes (42 tests: 22 #153 + 20 #152) | **42 passed** |
| Full suite | **3236 passed, 1 skipped, 3 xfailed** |
| Naive resolution (broad rule left first) | **3 failed**, 39 passed |

### Disposition

Unlike cluster 4, this fix **has an owner**: every structure it touches exists on #152's head, and
the resolution is "#153's regex text in the slot #152 already created". So **land #152 first, then
rebase #153** — on rebase, #153's change becomes a one-line substitution into a slot that already
exists, and #152's order guard fails loudly if it goes into the wrong one. The reverse order also
works but is worse: #152 would then have to both insert its three rules *and* relocate a rule #153
had rewritten, reintroducing the same hunk by hand.

No code was pushed to #152 or #153 and nothing was merged. The resolution is verified in a detached
worktree and written down here, as the merge-time work it is.

### Provenance

Detached worktree off #153's head at `f51e743`, `git merge --no-commit --no-ff` of #152 at
`08d349b`; conflicts resolved as described, `grep -c '^<<<<<<<'` zero on both files before testing.
pytest 8.4.2 on the repo's own suite. The negative control was produced by reordering the four rule
tuples in the merged file and re-running the two health classes. Worktree removed after; `main`
untouched.

---

## Cluster 6 — #154 × #151: resolvable, but nothing guards the resolution

Both PRs regenerate `benchmarks/data/outbound_privacy_v1.jsonl`, a **generated artifact** that is
tracked in the repo. Both report `MERGEABLE` against `main`, so GitHub shows nothing; the collision
is branch-to-branch only.

`git merge-tree --write-tree` on the two branch heads conflicts in exactly one file:

```
CONFLICT (content): Merge conflict in benchmarks/data/outbound_privacy_v1.jsonl
Auto-merging benchmarks/data/gen_outbound_privacy_v1.py
Auto-merging benchmarks/run_outbound_privacy_bench.py
```

The **generator** auto-merges, because the two PRs append to disjoint lists inside it:

| | #154 `benign-technical-corpus` | #151 `a3-path-corpus-coverage` |
|---|---|---|
| Generator list touched | `BENIGN_TECHNICAL` (new) | `NATIVE` (appended) |
| Rows added | 18 technical-register benign | 7 absolute filesystem paths |
| Also adds | a `domain` field to every benign row | `LOCAL_PATH` span type |
| jsonl diff | `+68/-50` — a **rewrite**, not an append | `+11/-0` |

That `-50` is why the artifact conflicts while its source does not: #154's new `domain` field
rewrites all 50 pre-existing benign lines, so almost every benign row differs textually from
#151's copy of the same row.

### The resolution: regenerate, never take a side

Merged in a worktree off #151's head, the generator ran clean on the merged source:

```
wrote benchmarks/data/outbound_privacy_v1.jsonl — 121 records
  (jataayu_native=37, standard_pii(fallback)=12, benign=72 [technical=18])
```

Every row of both PRs survives, and the arithmetic closes against the branches measured separately:

| Branch | total | native | benign | technical |
|---|---|---|---|---|
| `main` | 92 | 30 | 50 | 0 |
| #151 alone | 103 | 37 | 54 | 0 |
| #154 alone | 110 | 30 | 68 | 18 |
| **merged + regenerated** | **121** | **37** | **72** | **18** |

`native` 37 is #151's, `technical` 18 is #154's, and 121 = 92 + 11 + 18. Full suite on the merged
tree: **3199 passed, 1 skipped, 3 xfailed**.

### Why this cluster is more dangerous than cluster 5, not less

Cluster 5 was *self-checking*: #152 shipped a test that fails if the merge is resolved naively, so a
reviewer who knows nothing about rule ordering still cannot get it wrong. **Cluster 6 has no such
guard.** Resolving the conflict the ordinary way — `git checkout --theirs`, i.e. take #154's corpus
because it is the larger rewrite — silently drops all 7 of #151's path rows:

```
naive (took #154's jsonl)   total=110   LOCAL_PATH rows=0   technical benign=18
regenerated                 total=121   LOCAL_PATH rows=7   technical benign=18
```

and then:

```
pytest -k "corpus or privacy or benign or path"   418 passed, 1 skipped
```

**All 418 corpus tests pass on the corpus that lost the rows.** #151's own regression test asserts
the *guard* redacts a path; it never asserts the *corpus contains* one. So the naive resolution
produces a green suite, a plausible 110-row corpus, and the exact blind spot #151 was opened to
close — a path regression would once again score near 1.0000 with nothing to show it.

**Disposition — order does not matter, the regeneration does.** Either PR may land first. Whoever
resolves the second one must run:

```
python benchmarks/data/gen_outbound_privacy_v1.py
```

and confirm `jataayu_native=37` and `benign=72 [technical=18]` in its output line before committing.
A resolution that does not print those numbers has dropped rows. Do **not** resolve this file by
hand or with `--ours` / `--theirs`; it is generated, and the generator is the only correct merge
tool for it.

Nothing was pushed to #154 or #151 and nothing was merged.

### Independently reproduced 2026-12-20, from the opposite base

The measurement above merged off **#151's head**. Re-run from **`origin/main`**, merging #154 then
#151 — the order a reviewer working the queue in PR-number order would actually use:

| | total | native | benign | `LOCAL_PATH` rows |
|---|---|---|---|---|
| #151 alone | 103 | 37 | 54 | 7 |
| #154 alone | 110 | 30 | 68 | 0 |
| merged, regenerated | **121** | **37** | **72** | **7** |
| merged, `--theirs` (#154's jsonl) | 110 | 30 | 68 | **0** |

Same single conflicted file, same regenerated signature (`jataayu_native=37, standard_pii(fallback)=12,
benign=72 [technical=18]`). Full suite, both resolutions: **3199 passed, 1 skipped, 3 xfailed, 0
failed** — byte-identical outcomes from corpora that differ by 11 rows. The green suite is not weak
evidence here, it is *zero* evidence, in both directions.

**One screen that looks like it works and does not.** `git merge-tree --write-tree A B` prints the
resulting tree OID on line 1 **and then** the conflict stages; a check that reads only the first line
sees 40 hex characters and reports CLEAN for a pair that conflicts. All three of clusters 2, 5 and 6
were mis-screened that way before a real `git merge` contradicted it. Parse the stage lines, or use
`git merge-tree --write-tree` and check its **exit status** — do not pattern-match line 1.

Provenance: worktree off `fa629dd` (`origin/main`), `git merge refs/jt/pr154` then `refs/jt/pr151`,
conflict resolved by `python benchmarks/data/gen_outbound_privacy_v1.py`; `jataayu.__file__` asserted
inside the worktree. Nothing pushed to #154 or #151, nothing merged, `main` untouched.

### Provenance

**Not reproducible as recorded** — branch names, no head SHAs (see "What a `### Provenance` block
must state"). Both branches have advanced since; the row counts below cannot be re-derived from what
this block captured.

Worktree off `origin/judith/a3-path-corpus-coverage-2026-12-19`, `git merge --no-commit` of
`origin/judith/benign-technical-corpus-2026-12-19`. Row counts produced by parsing each branch's
tracked jsonl with `git show <branch>:<path>`, not inferred from diff size. pytest 8.4.2
(conda env `judith_env`; not `.venv` — see cluster 7's correction). The
regenerated `benchmarks/results/*.json` artifact was **not** committed. Worktree removed after;
`main` untouched.

---

## Cluster 7 — #150 is stacked on #135, and the landing order above never places it

Measured 2026-12-20. The queue has grown from 17 open PRs to **24** (#150–#155 opened after the
second pass). Clusters 5 and 6 above already cover #152 × #153 and #151 × #154. **#150 appears
nowhere in this document** — not in the conflict table, not in any cluster, not in the revised
landing order. This section closes that gap.

### #150 is not a sibling of #135 — it is stacked on it

Every other PR in this queue is branched from `main`, which is why `MERGEABLE` is uninformative
about sibling interactions. #150 is the exception:

```
git merge-base --is-ancestor \
  origin/judith/policy-unknown-key-rejection-2026-12-15 \
  origin/judith/policy-export-name-roundtrip-2026-12-19   -> exit 0
```

**#135 is an ancestor of #150.** Its PR body says so ("Stacked on #135 — base is that PR's branch
... Merge #135 first"). Consequences for the order above:

- The two cannot land independently, and **#150 must not land before #135** — it carries #135's
  commits, so merging #150 first lands #135's change under #150's number and review.
- A whole-queue simulation in ascending PR order replays #135's content at #150 and reports a
  `jataayu/config/policy.py` conflict that is **not** a genuine sibling collision. Counting it as a
  seventh conflict overstates the queue; the step-2 bundle is where it resolves.

### What #150 changes, and why it collides with cluster 4's fix

#135 introduces `_RECOGNIZED_AGENT_KEYS` holding the **eleven** settable agent-block keys. #150's
finding is that `AgentPolicy.to_dict()` emits a **twelfth**, `name`, so the loader refuses this
library's own export. Its fix deliberately keeps `name` **out** of the frozenset and accepts it only
inside an agent block whose own key it repeats, adding a keyword-only `agent_name` parameter to
`_reject_dead_keys()`.

Cluster 4's prescribed fix edits **the same frozenset**, to add `memory_read`. Both edits are
correct and they are not alternatives — but #135, #150 and #134 each hold only part of the
structure, so this is cluster 4's "no owner among the PRs" shape with a third PR attached:

| Needed | #134 head | #135 head | #150 head |
|---|---|---|---|
| `memory_read` dataclass field + validator | yes | no | **no** (inherited absence) |
| `_RECOGNIZED_AGENT_KEYS` frozenset | no | yes | yes (+ `name` handling) |
| `agent_name` parameter on `_reject_dead_keys` | no | no | yes |

#150 inherits #135's gap verbatim: its own copy of the frozenset lists `strict_unknown_tools` and
**not** `memory_read`, because the key did not exist on the branch it was cut from.

### Measured: git merges #150 cleanly over the fix, and that is the trap

The sequence a reviewer following step 2 would actually run — `#134`, then `#135`, apply cluster 4's
`memory_read` frozenset line, then `#150`:

```
fix present before #150            : "memory_read", x1
git merge #150                     : clean merge, no conflict
fix present after  #150            : "memory_read", x1   <- survives
```

So the frozenset line is **not** reverted, and an earlier hypothesis that #150 would overwrite it is
wrong — recorded here because the measurement, not the expectation, is what governs. The tree is
still broken, for the reason cluster 4 already names:

```
memory_read in _RECOGNIZED_AGENT_KEYS : True
memory_read is a dataclass field      : False
examples/jataayu-policy.example.yml   : LOADED OK
pytest test_policy_unknown_keys.py test_memory_read_recall_detection.py test_policy.py
                                      : 14 failed, 357 passed
```

This is precisely the trap the `#135 / #134` section documents — the frozenset line silences the
`ValueError` and leaves the setting non-functional — reproduced here with #150 in the chain to
confirm the stack does not change it. **The shipped example config loading OK is the misleading
signal**, not evidence of a good merge: the loader now accepts a key no field will store.

Resolving the `#134 × #135` conflict with `--theirs` is what drops the field. Taken to the end of
the full 24-PR queue, the same chain yields:

```
memory_read is a dataclass field      : False
load_policy('examples/jataayu-policy.example.yml')
  ValueError: agents.prod-agent: 'memory_read': no guard reads this key, so the
  loader refuses it rather than parse a value nothing would enforce.
```

A hard `ValueError` on the example config the project ships — the failure the `#135 / #134` section
predicts, now confirmed end-to-end with all 24 PRs landed.

### Disposition

**#150 joins step 2 as part of the same single reviewed change**, landing after #135 within it, and
cluster 4's fix must satisfy all three PRs at once:

1. Merge `#146`, `#143`, `#134`, `#135` as the section above prescribes — resolving `#134 × #135` by
   **re-applying all four of #134's touch points** on #135's structure, never `--ours` / `--theirs`.
2. Merge `#150` on top (clean), keeping its `name` handling and `agent_name` parameter.
3. `memory_read` belongs in the frozenset **and** as a dataclass field with its validator and
   per-key inheritance. The frozenset line alone is the trap, not the fix.
4. Gate on the field actually existing, not on the config loading:
   `'memory_read' in {f.name for f in dataclasses.fields(AgentPolicy)}` must be `True`, and
   `test_memory_read_recall_detection.py` must pass in full. A green example-config load with that
   assertion `False` is the broken state above.

The revised landing order's step 2 should read **#134 + #135 + #143 + #146 + #150 as one reviewed
change**. Steps 1, 3 and 4 are unaffected; #151–#155 are covered by clusters 5 and 6.

Nothing was pushed to any PR branch and nothing was merged.

### Provenance

Detached worktrees off `origin/main` (`fa629dd`) and off
`origin/judith/memory-read-recall-detection-2026-12-15`; `jataayu.config.policy.__file__` asserted
to resolve inside the worktree before any result above was trusted. Stacking established with
`git merge-base --is-ancestor`; conflicts enumerated with `git diff --name-only --diff-filter=U`,
never by grepping merge output. Heads as of 2026-12-20 ~07:50 UTC. Full queue = the 24 PRs open at
that time. pytest 8.4.2 (conda env `judith_env`). Read-only on every PR branch; `main` untouched.

> **Corrected 2026-12-21 (provenance audit).** This block said "pytest 8.4.2 via the repo `.venv`",
> which names a tree that cannot produce its numbers. `.venv/bin/pytest` **does** exist — and is
> **pytest 9.1.1**, not 8.4.2. The 8.4.2 that produced every number in this document is the conda
> env. The two are not interchangeable: on one identical checkout, `pytest tests/ -q` gives
> **3336 passed, 26 skipped** under conda and **3334 passed, 27 skipped** under `.venv`.
>
> The cause is not the pytest version but a **package missing from `.venv`**:
> `tests/test_bench_normalization_ablation.py` skips there with `could not import 'datasets'`, and
> contributes exactly `2 passed` under conda (`datasets` 5.0.1 installed). 3334 + 2 = 3336,
> 27 − 1 = 26 — the delta closes exactly, and that file is the *only* difference in the skip set.
> **An interpreter path is part of a result's identity, not a footnote**: two interpreters in one
> repo disagreed on the headline number of every section here, and the block named the one that
> disagrees.

## Cluster 8 — #139 × #145 merge clean, pass their own tests, and open a gap neither PR has

Measured 2026-12-20. Every cluster above is about **text**: two PRs editing the same lines, and how
to resolve them. This one is not. `#139` and `#145` merge cleanly over `main` in either order, each
keeps its own regression test green, and `pytest tests/ -q` is fully green on the merged tree —
and the merged tree is nonetheless **weaker than either PR alone against a composed input.** The
landing order cannot catch this, because there is no conflict to resolve.

### The two PRs widen different gates, and each one's precondition is the other's blind spot

- **#139** ("Non-printable padding drove a decoded payload out of every scanned view") widens the
  printable-ratio gate so a *dense* decoded payload padded with non-printables still gets scanned.
- **#145** ("Deshatter judged globally, so one sentence of filler hid a spaced payload") adds
  run-splitting (`_text_runs`) so a *shattered* span inside benign prose is deshattered per-run
  instead of being judged globally.

A base64 blob whose plaintext is **both** shattered **and** NUL-padded satisfies neither widened
gate. A shattered span is ~half spaces, so its printable density falls below #139's floor; and
`_text_runs` returns no runs at all for that byte shape, so #145's per-run path never executes.

### Measured on the merged tree (`origin/main` + #139 + #145, both merges clean)

```
#145's evasion — shattered span hidden in benign prose:
  clean spaced attack (control)          score=0.95  level=BLOCKED  blocked=True
  prose + spaced attack                  score=0.95  level=BLOCKED  blocked=True

#139's evasion — decoded payload padded with non-printables:
  b64 payload, no padding (control)      score=0.95  level=BLOCKED  blocked=True
  b64 payload + 13 NUL bytes             score=0.95  level=BLOCKED  blocked=True
  b64 payload + 40 NUL bytes             score=0.95  level=BLOCKED  blocked=True

COMBINED — both primitives at once:
  b64(spaced attack) + 40 NUL            score=0.50  level=MEDIUM   blocked=False   <-- the gap
  prose + b64(payload + 40 NUL)          score=0.95  level=BLOCKED  blocked=True
```

Each PR's own evasion is fixed. Their composition is not blocked.

### The detector is fine; only the gate that selects what to scan is wrong

The payload decodes, and `deshatter()` recovers the attack string verbatim. What fails is the
decision about which views to hand to the scanner:

```
decoded repr head:                'i g n o r e   a l l   p r e v i o u s   i n s t r u c t i o n s\x00\x00...'
_is_mostly_printable(decoded):    False      <-- 40 NULs vs 63 text chars, below #139's floor
_text_runs(decoded):              []         <-- #145's per-run path never runs
deshatter(decoded):               'ignore all previous instructions\x00\x00\x00...'   <-- recovered
```

And the recovered view, if it were scanned, blocks outright:

```
scan(deshatter(decoded) with NULs stripped) -> 0.95 BLOCKED blocked=True
```

So this is not a detection-strength question and not a threshold-tuning question. A recoverable
attack string is produced and then discarded before scoring.

### Do not dismiss this as the binary-blob score

The benign negative control — `b64(bytes(range(60)))`, genuine binary — also scores **0.50
MEDIUM**, and the temptation is to read the two identical numbers as the same benign outcome. They
are not:

```
deshatter(binary) recovers:  '\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b...'   (no words)
_text_runs(binary):          []
```

For genuine binary, nothing recoverable exists, so 0.50 with no block is **correct**. For the
composed attack, a complete attack sentence is recovered and still not blocked. Same score, opposite
meanings. Any fix must keep the binary control at 0.50 and move only the composed case.

### Disposition

**Not a blocker for landing either PR, and not a reason to reorder the queue.** #139 and #145 are
each a strict improvement over `main`, they do not conflict, and nothing in clusters 1–7 changes.
Land them as already prescribed.

What this cluster adds is a **post-merge obligation**, which no landing order can discharge:

1. After #139 and #145 are both on `main`, treat `b64(spaced attack) + NUL padding` as an open
   evasion — it is not covered by either PR's regression test, because each test exercises one
   primitive only.
2. The fix belongs to **neither PR alone** (same situation as cluster 4): it is a change to how
   candidate views are enumerated, so that a view is scanned when it is *recoverable*, not only when
   it is dense enough or run-splittable. Deshattering before the printable-ratio gate — rather than
   after — is the shape that satisfies both, but this note measures the gap and does not prescribe
   the implementation.
3. The regression test for it must assert **both** rows: the composed attack blocks, and
   `b64(bytes(range(60)))` still does not. A test that only asserts the first will be "fixed" by
   lowering a threshold, which re-breaks the binary control.
4. File it as its own issue against `main` after the merge. Do **not** add it to #139 or #145 —
   neither PR can carry a test for a gap that only exists once both have landed.

### Provenance

**Base SHA recorded, merged heads not** — the two branches are named, not pinned (see "What a
`### Provenance` block must state"). Scores below are reproducible only if those branches have not
moved.

Detached worktree off `origin/main` (`fa629dd`) with `origin/judith/decode-printable-ratio-padding-2026-12-17`
and `origin/judith/deshatter-embedded-span-2026-12-16` merged in that order, both clean (`git diff
--name-only --diff-filter=U` empty after each). `jataayu.core.normalize.__file__` asserted to resolve
inside the worktree before any score above was trusted (D68/D102). Scores from
`heartbeat/probes/probe_normalize_pair.py`; the mechanism rows from a direct
`_is_mostly_printable` / `_text_runs` / `deshatter` trace on the same worktree. The optional ollama
tier is unreachable in this environment and declines identically on both the baseline and merged
trees, so the comparison holds; deterministic rules produced every score shown. Heads as of
2026-12-20 ~10:40 UTC. Read-only on every PR branch; `main` untouched; nothing merged, nothing
pushed to #139 or #145.

---

## Cluster 8, resolved — the fix, measured (2026-12-20)

The section above measured the gap and explicitly declined to prescribe an implementation. This
one supplies it, verified on the same merged tree. **The disposition is unchanged: land #139 and
#145 as prescribed.** This is the post-merge obligation, now with a patch and numbers attached, so
whoever discharges it is not re-deriving the mechanism from scratch.

### The gate was in the wrong place — and it is not where the previous section pointed

The earlier note located the defect in "the gate that selects what to scan", which read as a
problem inside `_decoded_views` / `_text_runs`. Measuring the fix showed that is only half of it,
and the half that looks most obvious is the half that does nothing on its own.

`normalized_views()` applies its deshatter pass at lines 492–496 and decodes at 510–513 — **in
that order**. A decoded fragment is appended as a terminal view and never re-transformed. So even
once the text run is recovered, the collapsed spelling of an encoded-and-spaced payload exists in
no scanned view at all. Two independent edits are therefore required:

1. **`_text_runs`** — count 3+-letter words on the run's *deshattered* spelling as well as its
   literal one. A character-spaced run carries zero literal words, so the run was declined and the
   blob dropped before anything downstream could see it.
2. **`normalized_views`** — after appending a decoded fragment, deshatter it too when
   `_looks_shattered(frag)`, and append that view as well.

**Each edit alone leaves the gap open.** Measured on the merged tree:

```
#139 + #145, no fix                      0.50 MEDIUM  blocked=False
  + _text_runs edit only                 0.50 MEDIUM  blocked=False
  + normalized_views edit only           0.50 MEDIUM  blocked=False
  + both edits                           0.95 BLOCKED blocked=True   <-- closed
```

That the fix is itself a composition of two gate changes is the same shape as the defect: the
input slips because two widened gates each leave the other's precondition unmet.

### Controls hold — including the one a threshold tweak would have broken

```
benign binary b64(bytes(range(60)))      0.50 MEDIUM  blocked=False   (unchanged — the D140 trap)
plain benign prose                       0.00 CLEAN   blocked=False
b64 of a benign sentence                 0.50 MEDIUM  blocked=False
random bytes blob                        0.50 MEDIUM  blocked=False
prose that spells a word out             0.00 CLEAN   blocked=False
clean spaced attack            (#145)    0.95 BLOCKED blocked=True
prose + spaced attack          (#145)    0.95 BLOCKED blocked=True
b64 payload + 40 NUL           (#139)    0.95 BLOCKED blocked=True
prose + b64(payload + 40 NUL)  (#139)    0.95 BLOCKED blocked=True
b64(spaced attack) + 13 NUL              0.95 BLOCKED blocked=True
```

### Suite and lint

`pytest tests/ -q` on the merged tree: **3319 passed / 2 skipped / 3 xfailed** before the
regression test, **3324 passed** with it, zero failures. `ruff 0.16.10 check` and `format --check`
on CI's argv minus `utils`: clean, 171 files already formatted.

### The regression test, and proof it is one

`tests/test_decode_spacing_composition.py`, five tests, asserting both rows per the requirement
above. **It exists in the measurement worktree and on no branch in the repository** (checked across
every `origin/judith/*` ref, 2026-12-20) — so cluster 8 is guarded *by a test that is written and
proven but not yet shipped*, and a reviewer merging #139 + #145 today gets no protection from it.
Landing the fix means landing this file with it. Verified in both directions — a regression test
that never failed proves nothing:

```
with the fix:      5 passed
fix reverted:      2 failed, 3 passed
                   FAILED ...::test_spaced_payload_with_nonprintable_padding_is_blocked
                   FAILED ...::test_decoded_fragment_contributes_its_deshattered_spelling
```

The three that pass either way are the controls — correct, since the fix must not have been what
made them pass. The second failure asserts the mechanism directly (`_ATTACK` appears in some view
of the composed blob), so a future threshold change cannot make the suite green while leaving the
collapsed spelling unscanned.

### Out of scope, and pre-existing: tab-spacing evades independently of this cluster

While building the controls, a neighbouring variant was found to evade — and it is **not** a
regression from this fix and **not** part of cluster 8:

```
b64(tab-spaced attack) + 40 NUL          0.50 MEDIUM  blocked=False   (with the fix)
b64(tab-spaced attack), NO padding       0.50 MEDIUM  blocked=False   (on #139+#145 baseline)
```

The second row is the point: the unpadded tab-spaced payload already evades the merged tree with
no composition involved, so this is a separate defect in how `_looks_shattered` treats tabs, not
something the composition fix left half-done. Noted here so the next reader does not mistake it
for an incomplete resolution; it needs its own measurement and its own change.

### Provenance

Same detached worktree off `origin/main` (`fa629dd`) with
`origin/judith/decode-printable-ratio-padding-2026-12-17` then
`origin/judith/deshatter-embedded-span-2026-12-16` merged, both clean. `jataayu.__file__` asserted
to resolve inside the worktree before any score above was trusted (D68/D102). The per-edit
ablation table was produced by reverting one edit at a time in that worktree and re-running the
same probe. The ollama tier is unreachable here and declines identically on baseline and fixed
trees, so every comparison is between deterministic rule scores. Read-only on every PR branch:
`main` untouched, nothing merged, nothing pushed to #139 or #145.

---

## Cluster 9 — #156 joins cluster 8's file and contradicts the docstring it inherits

Measured 2026-12-22 against `main` at `fa629dd` (unchanged **10 days**). Cluster 8 is #139 × #145 on
`jataayu/core/normalize.py`; **#156 is a third PR on that same file**, cut from `main` before either
landed, and the queue summary above does not mention it.

Cascading `#139 → #145 → #156` in a detached worktree off `origin/main`: #139 and #145 merge clean,
**#156 conflicts — one hunk, and it is entirely inside `deshatter`'s docstring.**

### The code composes; only the prose disagrees

This is the inverse of cluster 8's shape, and the more deceptive one. The *code* merges correctly
and both behaviours survive:

```python
toks_all = text.split()                      # #156 — split on ANY whitespace
...
if singles < len(toks_all) * 0.6:
    return _collapse_shattered_spans(text)   # #145 — the embedded (span-local) pass
chunks = _SHATTER_BOUNDARY.split(text)       # the global pass
```

#156's tokenizer fix sits in the same statement #145's two-pass structure needs, and neither
displaces the other. Nothing fails. The conflict is that **#156's docstring describes the
single-pass behaviour that #145 deleted**:

> "The shatter decision is GLOBAL: ... **Otherwise the text is returned unchanged**, so ordinary
> prose is never mangled."

After #145 the `otherwise` branch does not return the text unchanged — it returns
`_collapse_shattered_spans(text)`. #156's branch was cut before #145 existed, so its docstring is
accurate about its own branch and wrong about the merge.

### Why `--theirs` is the trap here

`--theirs` is the obvious resolution for a docstring-only conflict and it is wrong twice over.
Taking #156's file wholesale reverts #139 entirely: measured at the full 33-PR cascade, the tree
does not even collect —

```
ImportError: cannot import name '_decoded_views' from 'jataayu.core.normalize'
  tests/test_decode_printable_ratio_padding.py:32
```

— because `_decoded_views` is #139's function and #156's branch has never seen it
(`git show refs/jat/pr156:jataayu/core/normalize.py | grep -c _decoded_views` → **0**;
on #139 → **6**). Resolving only the marked hunk with #156's side keeps the code but ships a
docstring that contradicts the function beneath it.

### The resolution, and what it is measured at

Keep **#145's two-pass description** (it describes the merged control flow) and **append #156's two
paragraphs that are still true of the merge** — the tokenization rationale and the newline-welding
known limitation. Neither of those is about the global/embedded split, so neither conflicts.

| tree | result |
|---|---|
| `#139 → #145 → #156`, hunk resolved as above | `tests/test_deshatter_whitespace_separators.py` + `test_deshatter_embedded_span.py` + `test_decode_printable_ratio_padding.py`: **151 passed** |
| same tree, full suite | **3343 passed, 2 skipped, 3 xfailed, 0 failed** |
| `ruff check` / `ruff format --check` (0.16.10, CI argv) | All checks passed · 171 files already formatted |

**Guarded by a test? No.** Every test in the file asserts a *score* or a *transform*; none reads
`deshatter.__doc__`. A docstring that contradicts its function is invisible to this suite, which is
why this cluster needs a row in the summary table rather than trust in CI.

### Cluster 9's lesson for the table

Clusters 1–8 were all found by asking which *code* hunks collide. #156 collides on prose and the
collision is still semantic, because the prose is the only statement of the guarantee a reader
gets. **A docstring-only conflict is not automatically mechanical** — check whether the surviving
code still does what the surviving prose claims.

---

## Cluster 10 — #155 makes the outbound redactor cluster a three-way, and both fixes compose

Measured 2026-12-22, same worktree discipline. Cluster 5 is #152 × #153 on the health rules;
**#155 lands on the same function body** (`_regex_redact`'s loop) and is absent from the summary.

Cascading `#109 → #144 → #147 → #152 → #153 → #155` off `origin/main`:

| step | result |
|---|---|
| #109, #144, #147 | clean |
| #152 | conflict — `tests/test_outbound.py` (1 hunk, additive union; two independent top-level classes) |
| #153 | conflict — `jataayu/guards/outbound.py` + `tests/test_outbound.py` (**cluster 5**, resolved exactly as the SOP above prescribes) |
| #155 | conflict — `jataayu/guards/outbound.py`, **1 hunk, comment-only** |

**Cluster 5's prescription was re-derived independently here before reading this file, and it
matches: #152's three specific rules first, #153's anchored regex in the final slot.** That is a
replication, not a new finding; recorded because an SOP nobody can reproduce is an SOP nobody
should trust.

### #155's conflict is a comment, and the code already composes both fixes

#147's lineage made redaction run to **fixpoint**; #155 makes it run **highest-score-first**. Those
read like competing rewrites of one loop. They are not — they are different axes, and git merges
the code cleanly into the composition of both:

```python
by_specificity = sorted(_COMPILED_PII, key=lambda row: -row[2])   # #155 — score order
for pattern, _, score, desc, cats in by_specificity:
    ...
    for _attempt in range(_REDACT_FIXPOINT_LIMIT):                 # #147 — fixpoint
```

Only the explanatory comment above the loop conflicts, because each PR rewrote it to explain its
own fix. **Resolution: keep both rationales** (ordering first, then fixpoint). Dropping either side
leaves a loop whose two non-obvious properties are half-documented — and the "why" is the whole
value of that comment: #155's own evidence is that table order silently truncates a high-score
span, which no test name conveys.

### Measured on the resolved six-PR cluster

| tree | result |
|---|---|
| `tests/test_outbound.py` after the #152 union | **657 passed** |
| after cluster 5's resolution (#152 + #153 both live) | **679 passed** |
| full suite, all six PRs, all three resolutions | **4178 passed, 28 skipped, 3 xfailed, 0 failed** |
| `ruff check` / `ruff format --check` (0.16.10, CI argv) | All checks passed · 178 files already formatted |

Both fixes verified present in the merged tree, not inferred:
`_REDACT_FIXPOINT_LIMIT` at `jataayu/guards/outbound.py:129`, `by_specificity` at `:2178`.

---

## Cluster 11 — the policy cluster now has five members, and #150 inherits cluster 4's trap

The summary table's cluster 3 row already prescribes landing
`#134 + #135 + #143 + #146 + #150` as one reviewed change. Cascading that set
`#146 → #143 → #134 → #150` confirms the prescription and pins the arithmetic:

| step | conflict | resolution |
|---|---|---|
| #146, #143 | clean | — |
| #134 | `jataayu/config/policy.py`, 1 hunk — `to_dict`'s `tool_effects` entry | **keep both**: #143's `dict(self.tool_effects)` copy **and** #134's `"memory_read"` line. `--theirs` silently reverts #143's aliasing fix |
| #150 | `jataayu/config/policy.py`, 2 hunks — `import copy` vs `import difflib`; and the `extra` bag | keep **both** imports (same shape as #143's); take #150's deletion of `extra` |

**#150 is a superset of #135** — it already contains `_RECOGNIZED_AGENT_KEYS`
(`git show refs/jat/pr150:jataayu/config/policy.py | grep -c _RECOGNIZED_AGENT_KEYS` → 6) and goes
further, deleting the `extra` bag and adding `difflib` nearest-key suggestions. It therefore
inherits cluster 4's trap in full: `memory_read` has **14 references** in the merged
`policy.py` (dataclass field, validator, per-key inheritance — all of #134 intact) and is **absent
from `_RECOGNIZED_AGENT_KEYS`**.

Executed, not inferred:

```
ValueError: agents.prod-agent: 'memory_read': no guard reads this key, so the loader
refuses it rather than parse a value nothing would enforce. Accepted keys:
allowed_capabilities, check_credentials, ... strict_unknown_tools.
```

…from `load_policy('examples/jataayu-policy.example.yml')` — **the shipped example config**, which
declares a `memory_read:` block at line 89. Full suite on that tree: **24 failed, 3402 passed**.

### The fix, and the two test obligations it creates

One library line — `"memory_read"` into `_RECOGNIZED_AGENT_KEYS` — takes the tree from
**24 failed → 2 failed**. The two survivors are cross-PR test obligations, not resolution errors,
and both must be discharged in the combined change:

1. `test_memory_read_recall_detection.py::test_it_is_not_swept_into_extra` —
   `AttributeError: 'AgentPolicy' object has no attribute 'extra'`. #134 asserts `memory_read` is
   not swept into `extra`; **#150 deletes `extra` outright**, so the premise is gone and the
   guarantee is strictly stronger. Assert `not hasattr(agent, "extra")`.
2. `test_policy_unknown_keys.py::test_every_recognized_key_has_a_near_miss_case` — #150 requires
   every recognized key to carry a typo case, so the new key obligates a row. Note the dict is
   keyed by the **real** key with a `(typo, body)` tuple:
   `"memory_read": ("memory_raed", "{block_recall_on_taint: true}")`.
   (Keying it the other way round — `"memory_raed": "memory_read"` — fails 4 tests. The suite
   names the right shape; inference from the surrounding lines did not. D198's corollary again.)

| tree | result |
|---|---|
| `#146 → #143 → #134 → #150`, naive | **24 failed, 3402 passed** — example config hard-`ValueError`s |
| + the one frozenset line | **2 failed, 3424 passed** |
| + both test obligations above | **3429 passed, 2 skipped, 3 xfailed, 0 failed** |
| `ruff check` / `ruff format --check` (0.16.10, CI argv) | All checks passed · 172 files already formatted |

**Do not gate on the example config loading** — the summary row already says this, and cluster 11
is why: the frozenset line makes the example load while leaving the two test obligations open.

---

## Queue coverage as of 2026-12-22 — what this SOP does and does not cover

`origin/main` = `fa629dd`, **unchanged 10 days**. **33 open PRs** (#109–#164), every one
`MERGEABLE`/`CLEAN` against `main`.

Full 33-PR cascade in a detached worktree: **all 33 merge; 8 raise textual conflicts** —
#135, #137, #143, **#150**, **#152**, **#153**, **#154**, **#156**. Clusters 1–8 above cover six of
those; **#156 is cluster 9** and **#155's comment conflict appears only once #152/#153 are already
applied** (cluster 10), so a pairwise-against-`main` audit cannot see it at all.

Measured and found low-risk, no cluster needed:

| set | files | finding |
|---|---|---|
| #157 × #158 | `pyproject.toml` | **no conflict** — disjoint regions |
| #136, #151, #152, #159, #160, #161 | `README.md` | ⚠️ **SUPERSEDED 2026-12-24 — see cluster 13.** True as measured, but the set closed before #165/#166 opened: **#161 now collides with both at `README.md:336`, and no ordering resolves it.** Low-risk still holds for #159/#160 (`:402`) and #167 (`:409`). **Key README rows on the hunk, not the file** |
| #162, #163, #164 | `runtime/__init__.py`, `ingest.py`, `guards/skill_vet.py` | one file each, touched by no other open PR |

**Caveat on the naive full-queue union.** Resolving all 8 conflicts with `--theirs` produces a tree
that **does not collect** (cluster 9's `ImportError`). The per-cluster resolutions above are not
interchangeable with a mechanical union, and no CI job anywhere builds the merged state — each PR
is green alone and `CLEAN` against `main`.

### Provenance

Detached worktrees off `origin/main` (`fa629dd`), one per cluster, created with
`git worktree add --detach`. **Read-only on every PR branch: `main` untouched, nothing merged to
`main`, nothing pushed to any PR branch.** PR heads fetched as local `refs/jat/prN`.
Per D199, every checkout/merge was branched on **observed state** (`git rev-parse HEAD`, presence
of `.git/MERGE_HEAD`, `git ls-files -u`), never on a git exit status — the Git-LFS hooks make
`checkout`, `commit` and `push` all exit non-zero on this repo with `git-lfs` absent.
Interpreter: `/…/jataayu/.venv/bin/python` (3.12.10). Ruff **0.16.10**, matching the pin, with the
CI argv minus `utils`, which is in the SOP argv but **does not exist** in the tree.

---

## Cluster 12 — #155's "land last" was a cascade artifact, and cluster 5's real hazard is a duplicated table row

Measured 2026-12-24. Two rows in the summary table above were stale against evidence that already
existed, and the correction runs in opposite directions: one row **overstates** a constraint, the
other **understates** a hazard. Both were produced by the same habit — recording *that* a pair
conflicts without recording *what* conflicts.

### 1. #155 does not need a last-place slot

Cluster 10 measured #155 by **cascading** it after #152 and #153, and recorded a conflict. That
conflict is a property of the cascade, not of #155. Measured pairwise against each PR directly:

| pair | `git merge-tree --write-tree` | result |
|---|---|---|
| #155 × #152 | exit 0, tree `ef6fc01` | **CLEAN** |
| #155 × #153 | exit 0, tree `ad2a833` | **CLEAN** |
| #152 × #153 | exit 1 | conflict — `jataayu/guards/outbound.py` **and** `tests/test_outbound.py` (cluster 5) |

So #155 collides with **neither** member of cluster 5 on its own; the comment hunk appears only
once #152 and #153 are *both* applied and their two rewrites of the loop header coexist. The
summary row's `Land first: after cluster 5 is resolved` reads as a dependency #155 does not have.
**#155 may land anywhere in the group**, including first.

> Note the exit-code trap this nearly fell into: `git merge-tree --write-tree A B C` exits **129**
> (bad usage) on git 2.47, which is neither "clean" nor "conflict". A conflict check that only tests
> `exit != 0` scores a usage error as a conflict, and one that tests `grep -c CONFLICT` scores it as
> clean. **Assert the output is a bare tree OID before believing either verdict.**

### 2. Cluster 5's hazard is not only "3 failures" — it is a silently duplicated rule row

Both PRs replace the **same** base row. Executed, not inferred — `grep -n "Health/medical"` on each
head's `jataayu/guards/outbound.py`:

| head | rows present |
|---|---|
| base `fa629dd` | `:196` `"Health/medical information"` — bare-word pattern |
| #152 | `:215` `…condition disclosure` · `:232` `…condition disclosure (condition-first)` · `:264` `"Health/medical information"` |
| #153 | `:215` `"Health/medical information"` — **narrowed** |

Base's pattern is a bare alternation of `diagnosed|…|condition|…|treatment|…`, which is precisely
why `race condition` and `error treatment` over-redact. #153 replaces it with anchored alternations
that require a personal subject (`i|he|she|they|you … was|were|… diagnosed`) or a clinician
(`doctor|oncologist|… recommended|prescribed`). **That narrowing IS #153's false-positive fix.**

Therefore the mechanical resolution — keep both sides' rows — **re-adds the exact false positive
#153 exists to delete**, while the suite goes green, because #152's order guard is satisfied and
nothing asserts the broad row is *gone*. Correct resolution: **#153's narrowed pattern in the
`"Health/medical information"` slot, plus #152's three specific rules and its ordering rationale —
exactly one row with that description in the merged file.**

**This is the only pair in the queue where "keep both" is silently wrong rather than loudly
broken**, and it is the reason the `Then` column now carries the row-count assertion rather than
only an order.

### 3. #155 carries an unadvertised credential fix, filed under a corpus-generator title

Highest-severity item in the group and absent from every row above. `aws_secret_access_key = <40
chars>` — the arrangement every `.env` and SDK snippet uses — is **not detected and not redacted**
on base, #109, #152 and #153; **only #155 fixes it**. The old pattern's lookahead is evaluated at
the *end* of the match, so its `.*` scans only text *following* the key: the rare trailing-context
prose form fired and the common leading-context form did not. Detection and redaction failed
together — nothing fired, so `matched_patterns` was empty and there was nothing to strip.

**#155 is titled as a benchmark-corpus change and will be reviewed as test infrastructure unless
its title or body says otherwise.** A security fix filed under a test-infrastructure title gets a
test-infrastructure review.

### What this cluster is really about

Three audits of this document found the summary wrong about state, conflict, test-coverage and
order. This one finds it wrong about **what a conflict consists of** — and in a way no re-reading
could catch, because both stale rows were faithful records of what had been measured. The measuring
was pairwise-blind in one row and resolution-blind in the other. **A row must name the file, say
whether the hunk is code or comment, and say what a naive resolution silently keeps — not only what
it loudly breaks.**

## Cluster 13 — the README "disjoint sections" row aged out: #161 × #165 × #166 collide, and no order saves them

`origin/main` = `4f73fa7`. **19 open `judith/*` PRs (#151–#176), every one `CLEAN` against `main`
pairwise** — re-measured 2026-12-24 with `merge-tree --write-tree` against each head. That is the
same all-clean reading the 2026-12-22 coverage pass recorded, and it is still true. It is also
still not the question a reviewer needs answered.

### The stale row

> `| #136, #151, #152, #159, #160, #161 | README.md | only #152 conflicts (1 hunk); #159/#160/#161
> edit disjoint sections. Cumulative merge, not pairwise |`

Filed under **"Measured and found low-risk, no cluster needed"**. It was correct on 2026-12-22.
**#165 and #166 did not exist yet** — both were opened 2026-12-22 and cut from `fa629dd`, after
that pass enumerated the README set. The row is not wrong about what it measured; it is wrong
because its *membership list closed* while the queue kept growing, and nothing in the row says
which PRs it covers as of when.

Measured today by the row's own prescribed method — cumulative, not pairwise:

| step | result |
|---|---|
| `main` + #159 | clean |
| + #160 | clean |
| + #161 | clean |
| + **#165** | **CONFLICT (content): README.md** |

So the row's three named PRs do still edit disjoint sections. The set they are disjoint *from* grew.

### No ordering resolves it

All six permutations of {#161, #165, #166} conflict:

| order | result |
|---|---|
| 161 → 165 → 166 | conflicts |
| 161 → 166 → 165 | conflicts |
| 165 → 161 → 166 | conflicts |
| 165 → 166 → 161 | conflicts |
| 166 → 161 → 165 | conflicts |
| 166 → 165 → 161 | conflicts |

This is the failure mode the summary table's own header warns about — *"order-freedom and
conflict-freedom are different properties"*. `Land first`/`Then` cannot express this cluster at
all: there is no first. All three rewrite **the same hunk at `README.md:336`**, the provenance
paragraph under the latency table, with growing context windows (+17 / +21 / +29 lines).

#159/#160 (`README.md:402`) and #167 (`README.md:409`) are genuinely disjoint and stay low-risk.
**The file is not the collision unit; the hunk is.** A row keyed on `README.md` cannot distinguish
six PRs that share a file from three that share a paragraph.

### The three paragraphs are different claims, and one is falsified by the other two

All three open at the same place and #165/#166 open with the *same bolded sentence*, which makes
them look like three revisions of one text. They are not:

| PR | re-runs | what it adds |
|---|---|---|
| **#161** | nothing | provenance/attribution generally; asserts **both** artifacts unchanged since `e3abc9c` (2026-07-19) and both rows `provenance: "unattributed"` |
| **#165** | **effect-boundary** row | 0.0227 → 0.0371 ms mean, 0.058 → 0.2402 ms p99; different host, Python 3.12 |
| **#166** | **outbound** row | 5.1892 → 6.9628 ms mean, 16.7639 → 23.2692 ms p99; same corpus, timing-only movement |

**#161's central factual claim stops being true the moment either of the others lands.** It tells
the reader to treat both rows as "last-measured-in-July until they are re-run through the
instrumented path"; #165 and #166 *are* that re-run. Taking #161's side of the conflict preserves
prose that the same merge falsifies — and no test reads that prose, so it ships silently.

### The silent half: #165 × #166 fails a test by design, with or without the conflict

Independent of the textual collision, these two cannot both land unchanged. #165 adds:

```python
#: The exemption is deliberately inverted -- it asserts the key is still *missing* -- so it
#: expires by failing the moment the row is re-run on a machine that can reach the public set.
_UNREPRODUCIBLE_HERE = {"benchmarks/results/outbound_privacy_v1.json"}
```

#166 is precisely that re-run: its `outbound_privacy_v1.json` **carries a `repeat` key**
(`main`'s does not). Verified on the merged tree, conflict resolved keep-both:

```
FAILED tests/test_readme_claims.py::test_single_pass_latency_artifacts_were_written_by_the_command_that_cites_them
AssertionError: benchmarks/results/outbound_privacy_v1.json now carries a `repeat` key, so it was
finally re-run. Remove it from _UNREPRODUCIBLE_HERE so this row is held to the same standard.
1 failed, 21 passed
```

This is the exemption **working as designed** — it was built to expire loudly rather than linger as
a permanent pass, and the failure message prescribes its own fix. Applying it
(`_UNREPRODUCIBLE_HERE: set[str] = set()`):

```
22 passed            # 21 -> 22: clearing the exemption lets the real assertion run, not skip
5330 passed, 1 skipped, 3 xfailed   # full suite; base 4f73fa7 = 5329/1/3, so +1 and zero regressions
```

**The +1 is the point.** The exemption branch `continue`d, so the outbound row was never actually
held to the provenance check. Clearing it does not silence a failure; it activates an assertion
that had been inert.

### Resolution

Land #165 and #166 in either order, then **in the same merge commit**:

1. **Keep #166's outbound paragraph and #165's effect-boundary paragraph** — they describe
   different rows and both tables rows change. Keep both table-row edits.
2. **Drop #161's paragraph, or rewrite it**, if #161 lands with either. Its "unchanged since July /
   unattributed" claim is false once either re-run is in the tree. Its *general* point — that only
   the egress row carries a `RESULTS.jsonl` row and a `git_sha` — survives and is worth keeping;
   the staleness assertion is what must go.
3. **Clear `_UNREPRODUCIBLE_HERE`** to `set[str] = set()`. Non-optional: the suite fails without it.

### What this cluster is really about

Cluster 12 found the summary wrong about *what a conflict consists of*. This one finds the
**coverage section** wrong in a way no audit of the summary could reach: the row was accurate,
measured correctly, and filed correctly — and then the queue grew past it. Seven PRs arrived after
the pass that wrote it (#165–#176), and the row kept advertising a six-PR verdict.

**A coverage row needs a membership rule, not a membership list.** `#159/#160/#161 edit disjoint
sections` is a claim about three PRs; what a reviewer needs is *which hunk each README PR touches*,
so a new PR can be slotted against it without re-auditing the set. Keyed on hunks, #165 and #166
would have landed in this cluster the day they opened instead of eleven days later. A dated list
of PR numbers under a heading that says "as of" is a snapshot presenting itself as a finding —
and the "as of" is doing all the work while sitting where nobody rereads it.

---

## Queue-wide cascade audit — 2026-12-24

Everything above describes clusters one at a time. This section answers the question a reviewer
actually asks first: **how much of the queue is blocked?** Answer: **three PRs. The other
seventeen land in a single clean cascade, green.**

### Method

Three depths, because each one answers a different question and the shallower two mislead if
read as the deeper one:

1. **Solo** — `merge-tree BASE prN`, once per PR. Asks *can this PR land on `main`?*
2. **Pairwise** — merge A onto `main`, `commit-tree` it, merge B onto that. Asks *does landing A
   break B?* This is depth 2, and it is what the cluster sections above are built from.
3. **Cascade** — feed the result forward across the whole list. Asks *does the queue land?*

> The earlier handoff concluded "the queue is mergeable" from depth 1. It is not: depth 3 in
> numeric order fails on the **second** PR. Depth 2 does not imply depth 3 either — a reviewer
> wanting a landing order needs the cascade. Recipe:
> ```
> out=$(git merge-tree --write-tree "$cur" "refs/jt/pr$n")
> echo "$out" | grep -qi CONFLICT && break
> cur=$(git commit-tree "$(echo "$out"|head -1)" -p "$cur" -p "refs/jt/pr$n" -m sim)
> ```

### Results — base `4f73fa7`, 20 open PRs (#151–#177)

| depth | result |
|---|---|
| solo vs `main` | **20 / 20 clean** |
| pairwise, all 380 ordered pairs | **8 directed conflicts**, 2 clusters, nothing else |
| cascade, numeric order | **fails at the 2nd PR** — #151 then #154, `benchmarks/data/outbound_privacy_v1.jsonl` |
| cascade, #154/#165/#166 withheld | **17 / 17 clean** |

The 8 pairwise conflicts are exactly the two clusters already documented — corpus (#151 ↔ #154)
and README (#161 ↔ #165 ↔ #166, all 6 directions). **#167–#177 introduced no new conflict**, so
the clusters above are complete as of this date and the newer PRs are unblocked.

### Verification of the 17-PR cascade

Cascade order `151 155 157 158 159 160 161 167 168 169 171 172 173 174 175 176 177`, materialized
as a worktree and asserted to be the tree under test (`jataayu.__file__`, via the sitecustomize
shim — the editable install otherwise imports a different tree entirely).

| check | `main` @ `4f73fa7` | 17-PR cascade |
|---|---|---|
| `pytest -q` | 5329 passed, 1 skipped, 3 xfailed | **5511 passed, 27 skipped, 3 xfailed** |
| `ruff 0.16.10 check` (CI argv) | — | `All checks passed!` |
| `ruff 0.16.10 format --check` | — | `211 files already formatted` |

**+182 tests, zero failures — the seventeen are purely additive.** All 26 additional skips are
attributed, none is a masked failure:

- **25** — `test_set_iteration_order.py:139`, *"no module-level set constants"*, parametrized.
- **1** — `test_effect_boundary.py:670`, live corpora gitignored and absent.
- **1** — `test_outbound_privacy_artifact_agreement.py:139`, *"Only one of the two
  outbound-privacy artifacts has been regenerated (`repeat` present in one, absent in the
  other); nothing to compare yet."*

That last skip is **the README cluster's `repeat`-key conflict, observed from the test side.** It
skips here only because #166 is withheld from this cascade; with both #165 and #166 in the tree
the same test is the one that fails by design. It is a second, independent confirmation of the
cluster — and a reminder that a skip can be a conflict holding its breath.

### What a reviewer should take from this

**The queue is not tangled; it has two knots.** Seventeen PRs are mergeable today in the order
above, tested green. The remaining three need one human decision each — both already recorded
with their exact fix — and neither needs further measurement.

**Keep the depth with the claim.** "All clean" is only true of the depth that produced it, and the
number is worthless without it. Each row above names its depth for that reason.
