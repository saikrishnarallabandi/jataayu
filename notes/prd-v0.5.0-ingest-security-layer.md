# Jataayu v0.5.0 — Ingest Security Layer

- **Version:** v0.5.0 (next clean sub-version after v0.4.4; a `b`-level change under the fleet versioning rule: new capability, no breaking change to existing surfaces)
- **Status:** Approved (Sai, 2026-12-02)
- **Date:** 2026-12-02
- **Scope owner:** Jataayu core (host-neutral Python library). This PRD does not change the OpenClaw adapter's modes or any project code by itself; it specifies what v0.5.0 builds and what each consuming project must wire.

---

## 1. Problem & principle

Jataayu is currently deployed as an OpenClaw agent plugin. That is the wrong center of gravity. The fleet's real exposure is not only what agents do — it is what the fleet *reads*. Sangraha, Project Arbitrage, and Prahaar all ingest large volumes of untrusted web content, and in each case that content reaches a step where it can steer a decision: a narrative, a trade, a judgment on a real-money book.

**Principle: Jataayu is the fleet's security layer, not an agent plugin.** Every untrusted content stream that feeds a decision gets screened at the point of ingest by one maintained policy, carries its verdict with it, and is excluded from decision-steering steps when the verdict says so. One core, one policy, one receipt ledger — per-project integrations, not per-project regexes.

Established facts this PRD builds on (verified 2026-12-02 against the live deployment):

- The Jataayu core is a host-neutral Python library: `jataayu_check_inbound(content, surface=...)`, `jataayu_sanitize_inbound`, `jataayu_check_tool_return`, memory read/write checks, and a CLI (`jataayu check --surface web-content`, reads stdin). Surface profiles already exist (web-content, email, group-chat, github-issue, …).
- Inbound screening is a deterministic pattern gate producing SAFE / LOW / MEDIUM / HIGH verdicts (command injection, encoding obfuscation, delimiter injection, unicode bypass, social-engineering patterns). An ML injection classifier exists only as a shadow sidecar — consulted, logged, never gating, by design. It is currently not answering on its port.
- The OpenClaw adapter runs all-shadow (effect boundary, tool-return, skill-vet). In the Nov 25 – Dec 2 window, all 7,831 attributed decisions carried provenance "untrusted" and 5,716 of 5,722 denies were the fleet's own `exec` calls. The tool-call effect boundary is therefore **not** ready to enforce — and is out of scope here.
- Enforcement economics differ by layer. At the tool boundary, a false positive blocks an operator action. At ingest, a false positive costs one quarantined item out of thousands: cheap, reviewable, recoverable. That asymmetry is why enforcement starts at ingest.

## 2. Definitions

- **Screening** — running `jataayu_check_inbound` on a content item at ingest, under the surface profile for its project.
- **Verdict stamp** — the screening result persisted on the item itself (schema in §5.3). The stamp travels with the item through every downstream step.
- **Quarantine-from-reasoning** — the enforcement action at ingest. A quarantined item is *stored* (and may be classified), but is excluded from every step where content can steer a decision. Nothing is deleted. Quarantine is reversible by re-screening under a newer policy.
- **Decision-steering step** — any consumer that turns content into prose, a trade, or a judgment (named per project in §3). Non-steering consumers (label classification, storage, dedup) may process quarantined items.

## 3. Scope — the three ingest surfaces

### 3.1 Sangraha (`/home2/srallaba/projects/sangraha`) — surface `sangraha-item`

- ~1.98M items of raw web/tweet content already ingested (Twitter/IFTTT webhooks, RSS, web); screening applies to the incremental ingest stream (backfill of the existing corpus is not in scope).
- Consumers: the classification engine (assigns labels — **non-steering**, may process all items), the narrative-writing step (produces prose — **steering**), and downstream readers of stories (steering if agentic).
- Rule: HIGH items are excluded from narrative selection and from any agentic story-reading step. Classification is unaffected.
- The repo's existing home-grown `hard_block` regex guard is superseded by this policy; its patterns are folded into the Jataayu policy or explicitly retired during Phase 2, not left running in parallel.

### 3.2 Project Arbitrage (feeds republishing into `project_arbitrage/feeds/`) — surface `arbitrage-feed`

- Republished web/feed content is read by the grokbot agent to make trade decisions. A planted instruction in a feed item has a direct line to an order.
- Screening sits at feed republication: every item entering `project_arbitrage/feeds/` is stamped before any agent read.
- Rule: HIGH items never reach the decision step. The decision step must treat all feed content as data regardless of stamp; the stamp is a second, independent barrier.
- Currently paper-only (20 filled buys/month cap) — this is the safe first enforcement site, and the rehearsal for any future live trading.

### 3.3 Prahaar (`/data2/srallaba/projects/project_prahaar`) — surface `prahaar-news`

- In scope: news/web content consumed by the SCOUT and decision steps, whose judgment feeds a real-money book.
- Out of scope: structured Kite market data (low injection risk, high volume, schema-bound).
- Rule: HIGH items are excluded from SCOUT/decision inputs; MEDIUM-and-above items that do reach those steps carry their stamp into the step's context record, so a later audit can attribute a judgment to tainted input.

## 4. Non-goals

- No change to tool-boundary enforcement: the OpenClaw adapter's effect/tool-return/skill-vet modes stay in shadow.
- No content deletion, anywhere, under any verdict.
- No ML-classifier gating. The sidecar remains shadow-only; this PRD neither revives nor depends on it.
- No Prahaar execution-safety work (protection wedges, exit windows, verification paging) — a separate layer with its own fixes.
- No screening of structured market data.
- No backfill screening of Sangraha's existing ~1.98M-item corpus.

## 5. Design

### 5.1 Call sites

| Project | Call site | Mechanism | When |
|---|---|---|---|
| Sangraha | Ingest writer, before item persistence | Library call in the ingest process | Every new item |
| Arbitrage | Feed republication step, before write to `project_arbitrage/feeds/` | Library call (feeds pipeline) or CLI batch pass | Every republished item |
| Prahaar | SCOUT/decision input assembly | Library call in the tick's input step | Every news/web item entering a tick |

All three run on the same bridge host; no network hop is required. Screening is synchronous at these points — ingest paths are batch/cron-driven, not latency-critical user traffic.

### 5.2 Surface profiles

Three new profiles, owned by the Jataayu repo, tuned per content type:

- `sangraha-item` — short-form social/web text; expect high base rates of URLs, cashtags, and quoted text (patterns must not fire on ordinary market chatter).
- `arbitrage-feed` — republished articles/posts; the strictest profile, because its consumer acts.
- `prahaar-news` — news articles and web pages feeding judgment; strictness between the two.

Profiles set pattern thresholds per verdict band. The pattern set itself is shared — one policy, per-surface calibration.

### 5.3 Verdict stamp schema

Each project persists these fields on the item (column/field names may follow local convention; semantics may not):

| Field | Meaning |
|---|---|
| `jataayu_verdict` | SAFE / LOW / MEDIUM / HIGH |
| `jataayu_categories` | Matched threat categories (e.g. `command_injection`, `delimiter_injection`) |
| `jataayu_policy_version` | Policy fingerprint/version that produced the verdict |
| `jataayu_surface` | Surface profile used |
| `jataayu_screened_at` | Timestamp |
| `jataayu_quarantined` | Derived: true iff verdict is at/above the surface's quarantine threshold |

Every decision-steering consumer's exclusion query must filter on the stamp. A consumer that does not check the stamp voids the taint for its step — each consumer's check is a named deliverable in its phase (§6), not an assumption.

### 5.4 Receipt ledger

All screening decisions append to the existing metadata-only decision-receipt stream (same schema discipline: no payloads, no excerpts), extended with `project`, `surface`, and `verdict` fields, plus the item's stable ID per project. One ledger across the fleet is the audit trail: any narrative, trade decision, or Prahaar judgment must be traceable to the stamps of its inputs.

### 5.5 Policy ownership

- One policy, owned by the Jataayu repo. Projects do not fork patterns locally; per-project needs are expressed as surface-profile thresholds or as an open decision (§9).
- Policy changes are versioned; the stamp records which policy version judged each item, so verdicts are reproducible and re-screening under a new policy is auditable.

### 5.6 Failure behavior

Screening will fail sometimes (exception, timeout, policy load error). Behavior on failure is per consumer, by blast radius:

- **Arbitrage decision inputs — fail-closed.** An unscreened item does not reach the decision step. A screening outage pauses feed-driven decisions, not the screen. Rationale: the consumer acts on content; paper mode makes the pause cheap, and the habit must be correct before live money.
- **Prahaar SCOUT/decision inputs — fail-closed.** Same reasoning, stronger: real-money book.
- **Sangraha classification — fail-open with receipt.** Items may be classified unstamped, with a `screening_error` receipt; they are treated as quarantined for steering purposes until screened. Rationale: classification is non-steering and volume is high; blocking the pipeline for a labeling step buys no safety.
- **Sangraha narrative selection — fail-closed.** Unstamped or error-stamped items are excluded from narrative selection, exactly as HIGH items are.

## 6. Rollout

### Phase 0 — Shadow week (all three surfaces)

Screen in shadow for 7 days: stamps written, receipts logged, **no consumer changes behavior**. Measure:

- Verdict distribution per surface and per source (a chronically noisy source is itself a finding).
- Added latency at Sangraha's incremental ingest volume.
- Hand-sampled false-positive review: a human reads a sample of HIGH/MEDIUM items per surface and judges whether the verdict was right (sample size and reviewer: open decision §9.5).

**Gate to Phase 1:** FP rate on sampled HIGH items low enough that quarantine would not visibly damage Arbitrage's candidate flow; latency within ingest budget; receipt completeness 100%.

### Phase 1 — Enforce on Arbitrage feeds

Decision step excludes quarantined items; fail-closed on screening errors. Paper trading continues unchanged otherwise.

**Gate to Phase 2:** ≥1 week live with zero consumer breakage and no unexplained drop in decision-step input volume.

### Phase 2 — Enforce on Sangraha narrative selection

Narrative selection excludes HIGH (and unstamped) items; `hard_block` retired or folded in. Classification untouched.

**Gate to Phase 3:** narrative output volume and quality visibly unchanged on a sampled comparison; no steering consumer found reading unstamped items.

### Phase 3 — Prahaar decision-input taint

SCOUT/decision inputs screened, HIGH excluded, stamps recorded in tick context. Fail-closed.

## 7. Metrics

- **Coverage:** % of ingested items per project carrying a valid stamp (target 100%; unstamped = defect, reported).
- **Verdict rates:** HIGH/MEDIUM rate per surface and per source, tracked weekly; a source's rate moving sharply is a signal about the source.
- **False-positive rate:** from the Phase 0 hand sample, then from a standing small weekly sample per enforced surface.
- **Consumer breakage:** count of decision-steering steps that errored or silently consumed unstamped/quarantined items (target 0; silent consumption is the worst failure mode and is specifically audited via receipts).
- **Receipt completeness:** % of screening decisions present in the ledger (target 100%).

## 8. Risks & limits

- **Pattern-class detection only.** The gate catches known injection shapes, command payloads, and encoding tricks. Novel semantic manipulation — content that is merely persuasive, with no attack signature — is out of reach until/unless the ML sidecar matures (open decision §9.3). v0.5.0 is patterns + taint discipline, not a semantic guarantee, and no document or claim should describe it as more.
- **Taint is only as strong as the weakest consumer.** One steering step that skips the stamp check silently voids the layer for that path. Mitigation: consumer checks are named phase deliverables, and receipt-based audits (§7) look for consumption of quarantined items.
- **Throughput.** Sangraha's incremental volume must be measured in Phase 0; if the synchronous library call cannot keep up, the fallback is a batched CLI pass at ingest — not skipping screening.
- **Per-project migrations.** Each project needs a stamp migration on its item store (Sangraha's is the largest). Migrations are additive columns/fields only; no item rewrites.
- **Quarantine accumulation.** Quarantined items persist by design. Without a review/retention decision (§9.2) the quarantine set grows unread; that is acceptable for v0.5.0 but must not become invisible.

## 9. Open decisions for Sai

1. **MEDIUM handling.** Quarantine MEDIUM alongside HIGH, or sanitize-and-pass (`jataayu_sanitize_inbound`) with the stamp recording the sanitization? Recommendation: quarantine for `arbitrage-feed`; sanitize-and-pass for `sangraha-item` narrative eligibility; decide `prahaar-news` after Phase 0 rates.
2. **Quarantine retention & review cadence.** Keep quarantined items indefinitely with a weekly digest count, or a standing review ritual? Who looks, and how often?
3. **ML sidecar.** Is reviving the injection-classifier sidecar (currently not answering) a v0.5.x follow-on, or does the pattern gate + taint stand alone for this line? (It would remain shadow-only either way in v0.5.x.)
4. **Per-source allowlists.** May a chronically noisy but trusted source get a surface-level threshold adjustment, and who approves one? Default: no allowlists in v0.5.0.
5. **Shadow-week FP sample.** Sample size per surface and reviewer (Sai personally, or Veronica with Sai spot-checking) for the Phase 0 gate.
6. **Versioning of record.** This PRD takes v0.5.0 for the Jataayu core. Confirm the adapter and any per-project integration work ride the same version label, or carry their own.

---

*End of PRD. Frozen on approval; changes after approval land as a new dated revision, not edits to this text.*

---

## Revision 1 — Implementation record (2026-12-02)

The Jataayu **core** deliverables of this PRD are implemented in this repo at v0.5.0. Operating procedure: [sop-ingest-security-layer.md](/home2/srallaba/projects/jataayu/notes/sop-ingest-security-layer.md). Per-project wiring (§3, §6 phases) remains outstanding in each consuming project and is tracked there, not here.

### What shipped in the core

| PRD section | Implementation |
|---|---|
| §5.2 surface profiles | `sangraha-item` (×1.0), `arbitrage-feed` (×1.2), `prahaar-news` (×1.1) in [profiles.py](/home2/srallaba/projects/jataayu/jataayu/surfaces/profiles.py), mirrored in `SURFACE_MULTIPLIERS` in [inbound.py](/home2/srallaba/projects/jataayu/jataayu/guards/inbound.py); each profile carries `quarantine_threshold`, `medium_action`, and `project` |
| §5.3 verdict stamp | `jataayu_screen_ingest()` / `jataayu_make_verdict_stamp()` in [ingest.py](/home2/srallaba/projects/jataayu/jataayu/ingest.py) return the six spec fields plus `jataayu_risk_score`, `jataayu_sanitized`, `jataayu_screening_error` |
| §2 quarantine-from-reasoning | `jataayu_is_steering_eligible(stamp)` — false for unstamped, malformed, screening-error, and quarantined stamps; quarantine is recomputed from the stamp's surface threshold so old stamps are judged by current thresholds |
| §5.4 receipt ledger | One metadata-only `decision_receipt` per screening (`project`, `surface`, `verdict`, stable item ID — hashed when not token-safe, `categories`, `quarantined`, `policy_version`) via the decision sink, or `append_ingest_receipt()` / CLI `--ledger` for sink-less call sites; [observability.py](/home2/srallaba/projects/jataayu/jataayu/observability.py) aggregates ingest receipts by project/surface/policy version |
| §5.5 policy ownership | `ingest_policy_version()` — SHA-256 fingerprint (`ingest-v1-<16 hex>`) over the pattern catalog, ingest profiles, and multipliers; recorded on every stamp |
| §5.6 failure behaviour | Screening errors produce an error stamp (`jataayu_verdict=None`, `jataayu_screening_error=<exception class name only>`, `jataayu_quarantined=True`) and an `ERROR` receipt; steering excludes them (fail-closed), non-steering consumers may still process them. `on_error="raise"` is available. No content is ever deleted |
| §5.1 CLI call site | `jataayu ingest --surface <surface>` — single item via argument/stdin, or `--input items.jsonl` batch (`{"id","content"}` per line) with `--ledger`; exit 2 if any item is not steering-eligible |

### Decisions taken where §9 left defaults

- **§9.1 MEDIUM handling — implemented per the PRD recommendation:** `arbitrage-feed` quarantines MEDIUM; `sangraha-item` is sanitize-and-pass (`jataayu_sanitize_ingest()` returns `(stamp, text)`, `text=None` when quarantined or uncleanable, and steering eligibility requires the sanitize pass); `prahaar-news` passes MEDIUM with stamp (its HIGH-only threshold stands until Phase 0 rates say otherwise).
- **§9.6 versioning — adapters ride the core label:** core, OpenClaw adapter (`openclaw.plugin.json`, `package.json`), and Hermes adapter (`plugin.yaml`, `ADAPTER_VERSION`) are all `0.5.0`; the adapters hard-check `core_version`, so this is enforced by tests.
- **Still open (unchanged):** §9.2 quarantine retention/review ritual, §9.3 ML sidecar revival, §9.4 per-source allowlists (default remains none), §9.5 Phase 0 FP sample size and reviewer. These gate rollout phases, not the core.

### Findings recorded during implementation

- Stamp categories (§5.3) needed one derivation beyond `ThreatType`: `delimiter_injection` is not a `ThreatType` value — it is pattern PI-006 under `prompt_injection` — so the stamp derives it from matched pattern IDs. Threat types otherwise map directly.
- Before this change, an unregistered surface name screened silently under the default profile (multiplier 1.0). The ingest entry points now raise `ValueError` on unknown ingest surfaces; generic `jataayu_check_inbound` behaviour is unchanged (no breaking change).
- The "existing" receipt stream (§5.4) previously only received OpenClaw-adapter decisions; plain library call sites emitted nothing. Ingest screenings now emit through the core decision sink, so the fleet ledger covers library ingest paths.

### Verification

- `tests/test_ingest.py` (22 tests): profiles/multiplier agreement, stamp schema, per-surface MEDIUM/HIGH thresholds, delimiter category, steering eligibility (unstamped/error/quarantined/unsanitized-MEDIUM), failure stamps without exception-message leakage, fingerprint determinism, metadata-only receipts, observability aggregation, CLI batch.
- Full suite: 1161 passed, 1 skipped. `ruff check` and `ruff format --check` clean on changed files.

---

## Revision 2 — Core hardening & pre-Phase-0 calibration (2026-12-02)

### Core additions

- **Per-source attribution (§6–§7):** Added optional token-safe `source` (hashed if not token-safe) to stamps (`jataayu_source`), `jataayu_screen_ingest`, `jataayu_sanitize_ingest`, receipts (`source`), CLI (`--source` and batch JSONL `"source"`), and `observability.py` (`by_source` verdict/quarantine breakdown).
- **Concurrency-safe fleet ledger (§5.4):** Added `default_fleet_ledger_path()` (`JATAAYU_LEDGER_PATH`, default `~/.jataayu/fleet-receipts.jsonl`), `fcntl.flock` exclusive locking in `append_ingest_receipt()`, `make_fleet_ledger_sink()`, and CLI `--fleet-ledger`.
- **`jataayu_sanitize_ingest` contract fix:** Now emits exactly one final receipt matching the returned stamp (including when sanitization empties text or re-screening quarantines) and enforces `on_error="quarantine"|"raise"` if `sanitize()` raises.
- **Silent-consumption audit (§7):** Added `jataayu_filter_steering_items()` and `jataayu_audit_steering_inputs()`, emitting metadata-only `steering_consumption` receipts aggregated by `observability.py` under `steering_audits` with `silent_consumption_defects`.

### Pre-Phase-0 calibration dry run (live data on `judith-bridge`, read-only)

Ran the v0.5.0 ingest gate over recent real items from all three projects before Phase 0:

1. **Two pattern bugs caught and fixed in `jataayu/guards/inbound.py`:**
   - `ENC-003` (long base64-like string) matched X/Twitter status URLs (`com/financialjuice/status/...`) because `.` was not excluded from the negative lookbehind — causing **52.49% (274/522)** of Arbitrage's 24h feed to quarantine. Adding `.` to the lookbehind cut Arbitrage quarantine to **0.57% (3/522)**.
   - `CI-001` (shell command injection) lacked a trailing word boundary `\b`, firing at HIGH (0.95) on English prose like `"; executive commentary"`. Adding `\b` eliminated the false positive.

2. **Post-fix baseline numbers:**
   | Surface | Sample | SAFE / LOW / MEDIUM / HIGH | Quarantined | Mean latency |
   |---|---|---|---|---|
   | `arbitrage-feed` | 522 (24h `ifttt-items-24h.json`) | 502 / 17 / 3 / 0 | 3 (0.57%) | 4.58 ms |
   | `prahaar-news` | 2,000 (`news_cache.json`, unescaped) | 2,000 / 0 / 0 / 0 | 0 (0.00%) | 0.34 ms |
   | `sangraha-item` | 2,000 (latest `memories` rows) | 1,865 / 17 / 59 / 59 | 59 (2.95%) | 17.23 ms |

3. **Watch items for Phase 0 shadow week:**
   - On `sangraha-item`, remaining HIGH/MEDIUM hits cluster on `Dev.to` / `arXiv` technical posts (`CI-002` backticks/shell syntax) and non-Latin GDELT news (`UNI-003` Hindi/Marathi/Malayalam). Track via `by_source` during Phase 0 before deciding whether to calibrate those rules.

### Verification

- `tests/test_ingest.py` (28 tests) + full suite: **1,167 passed, 1 skipped**; `ruff check` and `ruff format --check` clean.
