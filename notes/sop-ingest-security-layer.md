# SOP — Ingest Security Layer (Jataayu v0.5.0)

- **Applies to:** Sangraha, Project Arbitrage, Prahaar ingest streams
- **Implements:** [prd-v0.5.0-ingest-security-layer.md](/home2/srallaba/projects/jataayu/notes/prd-v0.5.0-ingest-security-layer.md)
- **Core code:** [ingest.py](/home2/srallaba/projects/jataayu/jataayu/ingest.py), profiles in [profiles.py](/home2/srallaba/projects/jataayu/jataayu/surfaces/profiles.py)
- **Rule zero:** Nothing is deleted, ever, under any verdict. Quarantine excludes an item from decision-steering steps only; the item stays stored and re-screenable.

---

## 1. Surfaces and policy defaults

| Surface | Project | ×risk | Quarantine at | MEDIUM behaviour | Screening failure |
|---|---|---|---|---|---|
| `sangraha-item` | Sangraha | 1.0 | HIGH | sanitize-and-pass | classification may proceed unstamped; steering excludes |
| `arbitrage-feed` | Project Arbitrage | 1.2 | MEDIUM | quarantined | fail-closed: no unscreened item reaches decisions |
| `prahaar-news` | Prahaar | 1.1 | HIGH | pass, stamp carried into tick context | fail-closed: no unscreened item reaches SCOUT/decision |

Verdicts are `SAFE / LOW / MEDIUM / HIGH`. `ingest_policy_version()` fingerprints the pattern catalog + profiles + multipliers; every stamp carries it.

## 2. Wiring a project (once)

1. Install/upgrade Jataayu to v0.5.0 in the project's environment.
2. Add the six stamp fields to the item store — additive columns/fields only, no item rewrites: `jataayu_verdict`, `jataayu_categories`, `jataayu_policy_version`, `jataayu_surface`, `jataayu_screened_at`, `jataayu_quarantined` (plus `jataayu_risk_score`, `jataayu_sanitized`, `jataayu_screening_error`, `jataayu_source`).
3. Pick the integration form:
   - **Library (preferred, synchronous ingest):**
     ```python
     from jataayu import (
         jataayu_screen_ingest,
         make_fleet_ledger_sink,
         set_decision_sink,
     )

     set_decision_sink(make_fleet_ledger_sink())  # once at startup; uses JATAAYU_LEDGER_PATH or ~/.jataayu/fleet-receipts.jsonl
     stamp = jataayu_screen_ingest(item_text, surface="sangraha-item", item_id=item.id, source=item.source)
     item.update(stamp)              # persist stamp with the item, before any consumer reads it
     ```
   - **CLI batch (cron/republication pipelines):**
     ```bash
     jataayu ingest --surface arbitrage-feed --input items.jsonl --fleet-ledger
     # input:  {"id": "...", "content": "...", "source": "..."} per line
     # output: {"item_id": ..., <stamp fields>} per line; exit 2 if any item quarantined
     ```
4. Sangraha sanitize-and-pass path: use `jataayu_sanitize_ingest(text, surface="sangraha-item")`; it returns `(stamp, safe_text)` with `safe_text=None` for quarantined items.

## 3. Consumer rules (every steering step, no exceptions)

- Filter candidates through the stamp before prose/trade/judgment (preferred: emits a `steering_consumption` audit receipt):
  ```python
  from jataayu import jataayu_filter_steering_items

  candidates = jataayu_filter_steering_items(
      items, surface="arbitrage-feed", step="grokbot_decision"
  )
  ```
  (Or `jataayu_is_steering_eligible(item)` directly; use `jataayu_audit_steering_inputs(...)` in shadow/post-hoc audits to flag silent consumption.) This excludes unstamped, screening-error, and quarantined items, and (Sangraha) unsanitized MEDIUM items.
- Non-steering consumers (classification, storage, dedup) may process all items, including quarantined ones.
- Prahaar MEDIUM-and-above items that reach SCOUT/decision: copy the stamp into the tick's context record for later attribution.
- A steering step that does not check the stamp voids the taint for its path — treat a new steering consumer as a security change requiring review.

## 4. Failure behaviour

- Screening exception → stamp with `jataayu_verdict=None`, `jataayu_screening_error=<exception class>`, `jataayu_quarantined=True`, plus an `ERROR` receipt. Never exception messages in stamps/receipts (they may embed content).
- Arbitrage/Prahaar: an error-stamped or unstamped item does not reach the decision step; a screening outage pauses feed-driven decisions, not the screen.
- Sangraha classification: items may be classified unstamped/error-stamped; they remain steering-ineligible until successfully screened.

## 5. Receipts and audit

- Every screening emits one metadata-only `decision_receipt`: `project`, `surface`, hashed-or-safe `source`, `verdict`, hashed-or-safe `item_id`, `categories`, `quarantined`, `sanitized`, `policy_version`, `risk_score`, timestamp. No payloads, no excerpts.
- Library path: install `set_decision_sink(make_fleet_ledger_sink())` (locked with `fcntl.flock`, defaults to `JATAAYU_LEDGER_PATH` or `~/.jataayu/fleet-receipts.jsonl`), or call `append_ingest_receipt(path, stamp, item_id=..., source=...)`. CLI path: pass `--fleet-ledger` or `--ledger PATH`.
- Weekly audit: `python -m jataayu.observability ~/.jataayu/fleet-receipts.jsonl` — check coverage (stamped ÷ ingested, target 100%), verdict rates per surface and `by_source`, quarantined count, screening-error count, and `steering_audits[*].silent_consumption_defects` (target 0). A source whose HIGH rate moves sharply is investigated as a source problem.

## 6. Rollout procedure (per PRD §6)

1. **Phase 0 — shadow (7 days, all surfaces):** stamps written, receipts logged, no consumer behaviour change. Measure verdict distribution per surface/source, added latency at Sangraha ingest, and hand-sample HIGH/MEDIUM items for false positives. Gate: FP rate low enough that quarantine would not visibly damage Arbitrage candidate flow; latency in budget; receipt completeness 100%.
2. **Phase 1 — Arbitrage enforcement:** decision step filters with `jataayu_is_steering_eligible`; fail-closed. Gate: ≥1 week, zero consumer breakage, no unexplained input-volume drop.
3. **Phase 2 — Sangraha narrative enforcement:** narrative selection excludes HIGH/unstamped; retire or fold in the home-grown `hard_block` (do not leave both running). Gate: sampled narrative volume/quality unchanged; no steering consumer reading unstamped items.
4. **Phase 3 — Prahaar enforcement:** SCOUT/decision inputs screened, HIGH excluded, stamps in tick context, fail-closed.

## 7. Quarantine review and re-screening

- Quarantined items persist. Weekly: report counts by surface/category from the ledger (owner decision §9.2 sets the standing review ritual).
- After a policy change (new `ingest_policy_version()`), re-screen quarantined items in scope: re-run §2 screening, overwrite stamps, and let eligibility re-derive. Keep the old receipt; the new stamp's policy version is the audit trail.
- No per-source allowlists in v0.5.0 (§9.4 default). A noisy trusted source is a policy/profile change request to the Jataayu repo, not a local exception.

## 8. Changing the policy

- Patterns and profile thresholds change only in the Jataayu repo (one policy, §5.5); projects never fork regexes locally.
- Any pattern/profile/multiplier change changes `ingest_policy_version()` automatically. Note the change in `CHANGELOG.md`, bump the version, and follow §7 re-screening where verdicts could move.
- ML/LLM slow path remains non-gating in v0.5.x (§4): screen with `use_llm=False` at ingest.

## 9. Troubleshooting

| Symptom | Check |
|---|---|
| Everything quarantined after deploy | Surface typo (raises, not silent — check logs), or a pattern regression: compare `jataayu_policy_version` and sample HIGH items |
| Steering step sees no candidates | Items unstamped (ingest wiring skipped), error stamps (screening outage — check `screening_error` receipts), or unsanitized MEDIUM on `sangraha-item` |
| Receipts missing for library calls | No sink installed and no `--ledger`/ledger append at that call site |
| Benign market chatter flagged on `sangraha-item` | Record item ID + categories from the stamp; file as a false positive against the Jataayu repo with surface and expected verdict |
