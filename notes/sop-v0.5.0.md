# SOP — Jataayu v0.5.0 Operations & Deployment

- **Version:** `v0.5.0` (`pyproject.toml` / `jataayu.__version__`)
- **Ingest policy fingerprint:** `ingest-v1-dd4232c770f5fb28`
- **Repository:** `saikrishnarallabandi/jataayu`
- **Live deployment worktree (`judith-bridge`):** `$JATAAYU_LIVE` — a detached `jataayu-live` worktree beside the clone; the checked-out commit is the live build
- **Path conventions used below:** `$JATAAYU_REPO` = the clone, `$JATAAYU_LIVE` = the live worktree, `$JATAAYU_STATE` = the ledger directory (`~/.jataayu`, which may symlink to a larger volume). Set these per host; this SOP names no absolute path.
- **Related docs:** `notes/prd-v0.5.0-ingest-security-layer.md`, `notes/sop-ingest-security-layer.md`, `notes/sop-merge-order-review-queue.md`
- **Rule zero:** Nothing is deleted under any verdict. Quarantine excludes items from decision-steering steps only; stored items remain auditable and re-screenable.

---

## 1. Scope of v0.5.0

Jataayu v0.5.0 is the host-neutral Python security library for the fleet, covering:

1. **Ingest Security Layer (`jataayu/ingest.py`, `jataayu/surfaces/profiles.py`):**
   - Deterministic inbound screening (`use_llm=False`) across `sangraha-item`, `arbitrage-feed`, and `prahaar-news`.
   - Fail-closed steering eligibility (`jataayu_is_steering_eligible`, `jataayu_filter_steering_items`, `jataayu_audit_steering_inputs`) — off-list surfaces are classified `unknown_surface` and never eligible.
   - Concurrency-safe metadata-only receipt ledger (`make_fleet_ledger_sink`, `append_ingest_receipt`, `jataayu.observability`).
2. **Inbound & Normalization Guards (`jataayu/guards/inbound.py`, `jataayu/core/normalize.py`):**
   - Multi-pass deshattering (whole-input + embedded spans + all whitespace separators `\t`, `\n`, `\v`, `\f`, `\r`).
   - Decode-and-rescan with printable-ratio padding resistance and wrapped base64 handling.
   - Homoglyph dilution resistance and beacon-host detection.
3. **Outbound Privacy & Redaction (`jataayu/guards/outbound.py`, `jataayu/runtime/__init__.py`):**
   - Specific-before-broad health condition/treatment redaction with personal-anchor disambiguation (no false redaction on technical terms like `race condition` or `error treatment`).
   - Bank account / routing number, financial liability, credential placeholder gate, and home-root internal path redaction.
   - Strict surface escalation derived from `SURFACE_PROFILES` + `normalize_surface()` across all 9 `outbound_strict` surfaces.
4. **Agent Boundary, Taint, Policy & Skill Vetting:**
   - `jataayu/guards/effect_boundary.py`: read-verb + network-noun classification (`read_email` → `read`, preserving egress on `get_url`/`get_download`/`get_send_email`).
   - `jataayu/guards/composition.py`: self-contained dangerous capability combos report `REVIEW` without suppressing cross-skill trust-transfer checks.
   - `jataayu/guards/skill_vet.py`: files truncated past the 200KB read cap cannot score `SAFE` (floor `REVIEW` with `PARTIAL READ` notice).
   - `jataayu/core/taint.py`: truncation-safe taint tracking and tombstone pruning safeguards.
   - `jataayu/config/policy.py`: unknown-key and duplicate-key rejection, `memory_read` policy support, and `to_dict()` round-trip safety.

---

## 2. Ingest Surfaces & Current Mode (Phase 0 Shadow)

| Surface | Project | ×risk | Quarantine threshold | Live integration | Current mode |
|---|---|---|---|---|---|
| `sangraha-item` | `sangraha` | 1.0 | `HIGH` | `src/sangraha/memory/store.py` (on insert, deduped via `UNIQUE(namespace, hash)`) | Phase 0 shadow |
| `arbitrage-feed` | `project_arbitrage` | 1.2 | `MEDIUM` | `scripts/screen_feeds_shadow.py` (15m cron, sidecar `ifttt-items-24h.stamped.json`, cached in `.jataayu_shadow_state.json`) | Phase 0 shadow |
| `prahaar-news` | `project_prahaar` | 1.1 | `HIGH` | `scripts/news_pull.py` (per pull, cached in `ledger/.jataayu_shadow_state.json`) | Phase 0 shadow |

- **Sanketa:** not wired in v0.5.0.
- **ML sidecar (`injectiond.service`) & alert watcher (`jataayu-alert-watcher.service`):** inactive/non-gating by design in v0.5.0.
- **Enforcement gate:** do **not** flip any surface from Phase 0 shadow to Phase 1 enforcement until the known ingest FP drivers (`ENC-003` on `+`-encoded IFTTT headlines, `CI-003` on English prose `shutdown`/`reboot`, `UNI-004` on Substack/news formatting characters, and `Dev.to` code-block rules) are calibrated and verified on shadow data.

---

## 3. Fleet Ledger Storage & Rotation (`judith-bridge`)

- **Path:** `$JATAAYU_STATE` (`~/.jataayu`). On a host with a small root filesystem, symlink it to a larger volume rather than growing the ledger on root.
- **Active ledger:** `$JATAAYU_STATE/fleet-receipts.jsonl` (metadata-only; no payloads or excerpts).
- **Weekly rotation:** `$JATAAYU_STATE/rotate_receipts.sh` runs via user cron (`0 3 * * 0`).
  - Rotates `fleet-receipts.jsonl` into `$JATAAYU_STATE/archive/fleet-receipts-<UTC>.jsonl.gz` when size ≥ 50 MB.
  - Prunes gzip archives older than 90 days.
- **Audit command:**
  ```bash
  python -m jataayu.observability ~/.jataayu/fleet-receipts.jsonl
  ```

---

## 4. Deployment & Rollback (`judith-bridge`)

Deploy a tagged release to the live worktree:

```bash
git -C "$JATAAYU_REPO" fetch origin --tags
git -C "$JATAAYU_LIVE" checkout --detach v0.5.0
```

Verify the deployed version and policy fingerprint:

```bash
PYTHONPATH="$JATAAYU_LIVE" python3 -c \
  "import jataayu; print(jataayu.__version__, jataayu.ingest_policy_version())"
```

Rollback to the previous commit (`fa629dd` or prior tag):

```bash
git -C "$JATAAYU_LIVE" checkout --detach <prev-tag-or-sha>
```

Because every stamp records `jataayu_policy_version`, deploying a new policy automatically triggers fresh screening on cached shadow state (`project_arbitrage` and `project_prahaar`) without manual cache clearing.

---

## 5. Verification Gate (Before Any Tag / Deploy)

Run from the repository root:

```bash
pytest tests/ -q
ruff check jataayu integrations tests examples demo benchmarks training utils
ruff format --check jataayu integrations tests examples demo benchmarks training utils
python3 -c "from jataayu.config.policy import load_policy; p = load_policy('examples/jataayu-policy.example.yml'); print(list(p.agents.keys()))"
```

Baseline for `v0.5.0`: **5,327 passed, 0 failed**, `ruff check` and `ruff format --check` clean, example policy loads cleanly.
