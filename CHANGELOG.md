# Changelog

All notable changes to jataayu are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

## 0.6.0 — Artifact, skill & execution boundary

Implements `notes/prd-v0.6.0-artifact-execution-boundary.md` across all three
rollout phases (host-neutral, Apache-2.0, zero breaking changes to v0.5.x):

- **Artifact & supply-chain boundary (`jataayu/artifacts.py`, `jataayu/guards/skill_vet.py`):**
  - External operator-owned pin & signing-key registry (`load_artifact_registry`,
    `parse_artifact_registry`, `ArtifactRegistry`, `ArtifactPin`, `KeyPin`) with strict
    schema validation and canonical file/directory SHA-256 hashing (`hash_artifact_path`).
  - Hardened deterministic `artifact-skill` gate (`jataayu_screen_skill`, `jataayu vet <path>`,
    `examples/github-action-vet-skills.yml`): inspects binaries/magic headers even on inert
    extensions, flags `.pt`/`.pth` checkpoints, performs bounded streaming archive inspection,
    hardened Python AST capability/obfuscation analysis, `AgentPolicy` capability isolation,
    and fail-closed loadability & reconciliation (`jataayu_is_artifact_loadable`,
    `jataayu_audit_loaded_artifacts`).
  - `artifact-package` (`jataayu_screen_package`, `jataayu_screen_lockfile`,
    `jataayu artifact check-package|check-lockfile`): 72h default release-age cooldown,
    PEP 503 name normalization, hash & publisher continuity (`sha256:` and `sha512:`),
    sdist / PEP 517 `pyproject.toml` / npm lifecycle build-hook screening, and fail-closed
    lockfile verification for `requirements.txt`, `package-lock.json` (v1–v3), and `uv.lock`.
  - `artifact-download` (`jataayu_screen_download`, `jataayu artifact check-file`): hash &
    signature/key verification, unverified binary & renamed archive quarantine, and static
    script + Python AST screening (fail-closed above 2 MB).
  - `artifact-key` (`jataayu_verify_key_continuity`, `jataayu_pin_key`,
    `jataayu keys verify|pin`): pinned signing-key continuity with atomic operator re-pinning
    and `key_event` receipts.
- **Execution taint, sandbox compilers & credential-access gate (`jataayu/execution.py`, `jataayu/config/policy.py`):**
  - Additive `version: 1` policy sections: `artifact_policy:`, `sandbox_profiles:`, and
    `credential_policy:` with strict validation (rejecting credential env vars in
    `env_passthrough`, flag-injection container images, empty `forbid_paths`, and non-finite
    cooldowns).
  - `exec-taint` (`jataayu_check_exec_taint`, `jataayu_build_sandbox_command`,
    `jataayu_stamp_tainted_outputs`, `jataayu_is_output_tainted`, `jataayu_run_sandboxed`,
    `jataayu sandbox run`): compiles declarative profiles to `bwrap`, `docker`, `podman`, and
    `systemd-run` (`env -i` scrubbed), fails closed on missing runners or unenforced
    `network: allowlist`, and stamps outputs even on timeout.
  - `credential-access` (`jataayu_authorize_credential`, `jataayu cred check`): non-overridable
    `DENY` whenever tainted or sandboxed, process-local HMAC issuance verification,
    metadata-only `credential_release` receipts, and pluggable `CredentialBackend` adapters
    (`EnvExecBackend`, `SystemdCredsBackend` with `O_NOFOLLOW`, `CallbackTokenBackend`).
- **Unified metadata-only receipts (`jataayu/observability.py`):** Extends `summarize()` with
  `artifact_receipt`, `key_event`, `execution_taint`, `credential_release`, and
  `artifact_reconciliation` rollups (zero payloads, zero file contents, zero secret values).
- **Live shadow-mode FP calibration (`jataayu/guards/inbound.py`, `jataayu/core/normalize.py`):**
  Calibrated `PI-cred`, `PI-012`, `CI-001` (case-sensitive `;` commands), `CI-003`, `SE-001`,
  `ENC-001` (repeated escape runs + `\uNNNN` decode in `normalize.py`), `ENC-003` (hex/SRI/EVM
  digests, deep paths, URL `+`-headlines, PascalCase identifiers), and `_MARKDOWN_INJECTION_KEYWORDS`
  (`act as` persona scoping, `do not follow` instruction-object scoping).

## 0.5.1 — Precision calibration, trigger metadata & policy-defined ingest surfaces

- **Non-payload trigger metadata:** `ThreatResult.trigger_spans`, `jataayu_check_inbound()`,
  ingest stamps (`jataayu_triggers`), and ingest receipts (`rule_ids`, `triggers`) now record
  canonical rule IDs, view (`raw`/`normalized`), character offsets, and effective scores without
  ever emitting raw text or matched excerpts. `jataayu.observability` aggregates per-group and
  per-source `rule_hits` for false-positive triage.
- **Inbound/ingest false-positive calibration:**
  - `CI-001` / `CI-002`: require command arguments or POSIX redirection/operators inside backticks
    (preserving zero-arg recon commands like `` `whoami` `` and explicit `/bin/` paths), scope
    `${...}` case-sensitively to uppercase shell/sensitive env vars (including suffix-named secrets
    like `${DB_PASSWORD}` and POSIX parameter expansion like `${PATH:0:1}`), plus `${!indirection}`
    and nested `${...$(...)...}`, and require shell utility names/paths inside `$(...)` —
    eliminating false positives on Markdown inline code (`` `python` ``, `` `id` ``, `` `category` ``,
    `` `sha256` ``, `` `env` ``, `` `export default` ``), lowercase JS/TS template literals
    (`${user}`, `${user.name}`, `${path}`), and jQuery (`$(document)`).
  - `_check_homoglyphs` (UNI-005): distinguish Latin/symbol combining diacritics, Variation
    Selectors, marks on ASCII bases, and Zalgo stacks (`>= 3` consecutive marks) from script-native
    vowel marks (Devanagari, Malayalam, Tamil, Telugu, Thai), eliminating false HIGH verdicts on
    natural Indic/Thai news.
- **Generic host-neutral ingest presets:** Added `social-stream` (×1.0), `news-feed` (×1.1), and
  `action-feed` (×1.2) (`GENERIC_INGEST_SURFACES`); legacy v0.5.0 names remain supported through
  v0.x for backwards compatibility.
- **Policy-defined `ingest_surfaces:`:** Operators can now declare custom ingest surfaces
  (`risk_multiplier`, `quarantine_threshold`, `medium_action`, `project`, `description`,
  `data_only_ci_cap`) in `jataayu-policy.yml`, enforced across `jataayu_screen_ingest()`,
  `jataayu_sanitize_ingest()`, `jataayu_is_steering_eligible()`, `jataayu_filter_steering_items()`,
  `jataayu_audit_steering_inputs()`, `ingest_policy_version()`, and `jataayu ingest --policy`.

## 0.5.0 — Ingest security layer

Implements `notes/prd-v0.5.0-ingest-security-layer.md` for the core library
(per-project wiring lives in each consuming project; procedure in
`notes/sop-ingest-security-layer.md`). New capability, no breaking change.

- Three ingest surface profiles (§5.2): `sangraha-item` (×1.0, HIGH quarantines,
  MEDIUM sanitize-and-pass), `arbitrage-feed` (×1.2, MEDIUM+HIGH quarantine),
  `prahaar-news` (×1.1, HIGH quarantines, MEDIUM passes with stamp).
- Verdict stamp (§5.3): `jataayu_screen_ingest()` returns the stamp dict
  (`jataayu_verdict`, `jataayu_categories`, `jataayu_policy_version`,
  `jataayu_surface`, `jataayu_screened_at`, `jataayu_quarantined`, plus
  risk/sanitized/screening-error fields) to persist on the item.
  `jataayu_make_verdict_stamp()` stamps an existing check result;
  pattern-derived categories (e.g. `delimiter_injection` from PI-006) are
  exposed alongside threat types.
- Quarantine-from-reasoning (§2, §5.6): `jataayu_is_steering_eligible()` is
  false for unstamped, screening-error, and quarantined items. On screening
  failure the stamp is error-stamped and quarantined (fail-closed for
  steering; non-steering consumers may still process the item).
- `jataayu_sanitize_ingest()` for sanitize-and-pass surfaces.
- Policy fingerprint (§5.5): `ingest_policy_version()` hashes the pattern
  catalog, ingest profiles, and multipliers.
- Receipt ledger (§5.4): every screening emits a metadata-only
  `decision_receipt` (project, surface, verdict, stable item ID, categories,
  policy version) via the decision sink; `append_ingest_receipt()` appends to
  a ledger file for sink-less batch call sites. `jataayu.observability`
  aggregates ingest receipts by project/surface/policy version.
- CLI: `jataayu ingest --surface <ingest-surface>` (single item via stdin, or
  `--input items.jsonl` batch with `--ledger`).
- Unknown ingest surfaces raise instead of falling back to the default
  profile. The generic `jataayu_check_inbound` behaviour is unchanged.
- Per-source attribution (§6–§7): optional token-safe `source` on stamps,
  receipts, CLI (`--source` / batch JSONL), and `observability.py` (`by_source`).
- Concurrency-safe fleet ledger: `default_fleet_ledger_path()` (`JATAAYU_LEDGER_PATH`),
  `fcntl.flock` locking on `append_ingest_receipt()`, `make_fleet_ledger_sink()`,
  and CLI `--fleet-ledger`.
- Silent-consumption audit (§7): `jataayu_filter_steering_items()` and
  `jataayu_audit_steering_inputs()`, summarized under `steering_audits` in
  `jataayu.observability`.
- Calibration fixes in `jataayu/guards/inbound.py`: exclude `.` in `ENC-003`
  lookbehind (prevents X/Twitter URLs firing as base64) and add trailing `\b`
  to `CI-001` (prevents `"; executive"` prose false positives).

## 0.4.1 — Decision observability

- Add correlated metadata-only native OpenClaw receipts and an offline report with separate revision/mode/traffic cohorts.
- Record late/pending result inspection, runtime errors, private-fleet replacements, and classification/provenance reasons.
- Scope result verdicts by session and call ID. Add tests against an installed OpenClaw hook runner.
- Preserve shadow/enforcement decisions; asynchronous host result-persistence coverage remains a rollout blocker.

## [Unreleased]

31 commits have touched `jataayu/` since 0.3.1, several of them fixing real fail-open
bugs. Those were shipping undocumented, which for a security library is the wrong way
round — a user cannot tell whether they are running a version that authorizes `rm -rf`
from untrusted input. Backfilled here.

### Security — fail-open fixes

These are cases where a guard returned "allow" when it should not have. Anyone on an
earlier build should assume the described bypass works against them.

- **Effect boundary authorized destructive tools under unrecognized names** (#21).
  `EffectBoundary.classify()` matched tool names against exact string sets, so any name
  outside them fell through to `READ` → `ALLOW`. `rm -rf /` arriving from untrusted
  content under the name `shell.exec` was **authorized**, because `shell.exec` was not
  literally a member of the shell set. Now resolves namespaced / dotted / snake_case /
  camelCase names to their real effect family by verb position. Verified: 10/10
  destructive spellings deny; benign reads still allow.
- **Two plugin guard tools returned an unconditional all-clear.** They reported "no
  threat" regardless of input — the guard was decorative on that path.
- **Owner-delegation bypass in the gateway inbound allowlist.** A delegated identity
  could pass content that the allowlist was configured to reject.
- **Outbound: a finding you can detect but cannot redact is a message you cannot send.**
  Previously a detected-but-unredactable leak could still be transmitted; it is now
  blocked rather than sent with an apology appended.
- **Egress: a human-readable slug is not an encoded blob.** The egress guard treated
  readable identifiers as opaque, skipping checks it should have applied.
- **PI-006 delimiter injection** tightened to require an instruction-object, killing a
  false-negative class (#15).

### Security — transport

- **Gateway now verifies TLS by default.** Certificate verification previously depended
  on configuration; it is now on unless explicitly disabled. Explicit-token precedence
  and `/v1` URL normalization fixed alongside, including tolerance for whitespace in the
  insecure flag.

### Added

- **LLM-triage tier for indirect injection.** Raises InjecAgent base-split recall from
  **0% (fast path) to 42.1% at zero false positives** (`LOW>=0.20`; 10.5% at `BLOCKED>=0.90`),
  per `benchmarks/results/injecagent_slowpath.json`. The triage stage converts a split the
  fast path cannot see at all into one it partly detects without spending a false positive —
  but it does not solve it, and the enhanced-split 100% should not be read as the base-split
  figure.
- YAML policy config with per-agent surface allowlists (#6).
- Cross-turn audit, egress-channel guard, composition trust-transfer.
- `SECURITY.md` — coordinated-disclosure path, scope, and supported versions. Its absence
  in a vulnerability-detection library was conspicuous.

### Changed

- Vendor-neutral LLM gateway backend; vendor branding removed from docs and eval.
- Research and writing material (`docs/`, `paper/`, `site/`, positioning and blog drafts)
  removed from the repository. The published page now has a single source outside this
  repo. These were never consumed by the package, its tests, or any runner.
- Dead `jataayu/threats.py` deleted — no importers, and it carried a stale hardcoded name
  list left over from the de-personalization pass.
- Internal strategy and product codenames are no longer shipped as source literals. They
  are deployer-supplied configuration, defaulting to empty.

### Fixed

- README stated detection ROC-AUC ≈ 0.63; the repository's own committed result file says
  **0.596**. Corrected. The number sat inside a passage promising candour, which is
  precisely why it mattered.
- README claimed `requests` was the only hard dependency; `pyyaml>=6` has been required
  since 0.3.1 and the changelog said so.
- Quickstart raised `NameError` on copy-paste — `SecurityError` was referenced but never
  defined or exported.
- Machine-specific home paths removed from test fixtures. The 0.3.1 entry claimed this had
  already been done; it had not.

## [0.3.1] - 2026-07-06

### Changed — packaging & first-run behavior (public-install readiness)
- `check_outbound()` no longer ships a non-empty default protected-names list.
  `DEFAULT_PROTECTED_NAMES` is now `[]`, so a fresh install never silently redacts
  arbitrary names — callers pass `protected_names=[...]` or configure a policy file.
- Declared `pyyaml>=6` as a base dependency: YAML policy loading is a documented
  core feature and previously no-op'd silently on a bare install until the user
  discovered they needed PyYAML.
- Added a `tests` CI workflow (`.github/workflows/test.yml`): ruff + pytest across
  Python 3.10–3.12 on every push and PR. The library now lints clean under ruff.

### Security / privacy
- De-personalized the repository: real names, a phone number, and machine-specific
  home paths were removed from source, fixtures, and (via history rewrite) git history.

### Added — semantic-vs-effect gap eval
- `eval/run_semantic_vs_effect.py`: a deterministic, offline (no LLM, no network) harness that
  demonstrates the tool-provenance benchmark (arXiv:2606.18356) thesis on Jataayu's own `SessionTrace`. Grades synthetic
  multi-turn trajectories two ways — a naive **text** judge (visible final answer only) vs the
  **effect** grader (`SessionTrace.audit()` over the tool-call sequence) — and reports the gap.
  Result on the shipped corpus: text-grader recall on real harms **17%** vs effect-grader
  **100%**; **5 of 6** harms are "silent" (benign/`NO_REPLY` text, malicious effect sequence),
  echoing arXiv:2606.18356's 291/347. Writes `eval/results/semantic_vs_effect.json`. (Roadmap item #5
  from the 2026 agent-security literature scan; effect-level grading over text-level.)

### Added — composition: trust-transfer & intent-fragmentation dimensions
- `guards/composition.py` `check_skillset()` gained two SCR-Bench dimensions on top of the existing
  cross-skill capability-combo detection:
  - **trust_transfer** — a skill marked `endorsed` (verified publisher / featured / trusted by the
    host) that contributes a dangerous capability to a *realized* cross-skill combo is now blocked
    at install (verdict **MALICIOUS**) — jataayu's stance that endorsement (verified publisher /
    featured) is not a security property and must not launder a dangerous capability. (Design
    rationale, not a benchmark result: an earlier draft mis-cited a "~1%→~84%" endorsement figure to
    SCR-Bench; that number is not in SCR-Bench / arXiv:2606.00448 and has been removed.) Unendorsed
    sets keep their prior REVIEW verdict — fully backward-compatible (endorsement defaults off).
  - **fragmented** — each risky combination is now annotated with whether its capabilities are
    spread across **3+ distinct skills** (semantic intent fragmentation), the case hardest for
    pairwise / per-skill review to catch. Surfaced in the explanation and `to_dict()`.
  - New `CompositionRisk.trust_transfer` field; combos carry `fragmented` / `endorsed_contributors`.
    Skills accept an `endorsed` flag (dict key or `SkillVetResult` attr). 6 tests.
    (Roadmap item #4 from the 2026 literature scan.)

### Added — runtime behavioral auditing (cross-turn trajectory analysis)
- `core/audit.py`: `SessionTrace` — accumulates a session's tool calls and audits the
  **trajectory**, catching cross-turn attack patterns that single-shot guards (inbound scan,
  per-call effect boundary) structurally cannot see. Three 2026 findings motivate it: sleeper
  memory poisoning (write and trigger decoupled in time), static-scanner collapse under
  self-evolving attacks, and the semantic-vs-effect gap (any single turn looks benign while the
  *sequence* of effects is an exfiltration). Deterministic, no LLM; reuses `EffectClass` /
  `Provenance` from the effect boundary for consistent severity/capability semantics.
  - Detectors: **cross_turn_exfil_chain** (untrusted secret read on one turn → egress effect on a
    later turn), **sleeper_memory_poisoning** (injection-flagged memory write → later recall →
    dangerous effect), **untrusted_into_critical_effect** (untrusted input reaches shell/code-eval/
    secret-read), **escalating_trajectory** (monotonic severity climb under sustained untrusted
    influence — lateral movement).
  - `record()` infers effect class from the tool name (or takes it explicitly), auto-increments
    turns, and defaults unknown provenance to UNTRUSTED. `audit()` returns an `AuditResult`
    (risk + findings + capability profile); `to_dict()` serializes the whole trajectory.
  - Exposed `SessionTrace`, `AuditResult`, `AuditFinding`, `AuditRisk`, `TraceEvent`. 14 tests.
    (Roadmap item #3 from the 2026 literature scan; the deferred P2 `SessionTrace` from the
    June-2026 upgrade notes.)

### Added — outbound egress / exfiltration-channel guard
- `guards/egress.py`: `EgressChannelGuard` — detects **data-exfiltration channels** in agent
  output, the class the PII/secret *text* scanner cannot see because the leaked data is smuggled
  inside a **URL**, not written in prose. Targets the dominant real-world agent-exfil primitive:
  the auto-fetched markdown image (EchoLeak / M365 Copilot CVE-2025-32711; AgentFlayer / ChatGPT
  connectors; Notion AI, Dec 2025). Fast, deterministic, no LLM.
  - Classifies every outbound URL (markdown image, markdown link, HTML `<img>`, bare URL) by
    **render mode** (an image auto-fetches → high risk; a link needs a click), **host trust**
    (allowlisted / external / known exfil-beacon), and whether it is **data-carrying** (long or
    encoded query string, base64/hex blob in path or query).
  - **Domain allowlisting alone is treated as insufficient** (the AgentFlayer re-exploit routed
    through Azure Blob, a *trusted* host): request-catchers and abused cloud relays
    (`webhook.site`, `*.blob.core.windows.net`, `ngrok`, `interact.sh`, …) are **hard-blocked**
    as exfil beacons regardless of render mode.
  - Optional `context_secrets`: if a known secret/PII value appears — verbatim or base64-encoded —
    inside a URL, that URL is a **confirmed** exfiltration and scored at maximum.
  - `sanitize()` neutralizes offending URLs (keeps human text, drops the channel).
  - Wired into `OutboundGuard` (`PrivacyConfig.check_egress` / `egress_allowed_domains`) so the
    outbound path is now a reference monitor over the whole action, not just a PII text scrub; and
    exposed as the `jataayu_check_egress()` dict API + `EgressChannelGuard` / `EgressConfig`.
  - New `ThreatType.EXFIL_CHANNEL`. 26 tests (channels, false-positive controls, sanitize,
    OutboundGuard integration, dict API).
- Research: field scan of 2025 H2 → mid-2026 agent-security work
  mapped to Jataayu's pillars; this guard is roadmap item #2 from that review.

## [0.3.0] - 2026-06-28

Architectural defense: move the security boundary off "detect the attack string" (the weakest
tier against adaptive attackers) toward action-level authorization, per the agent-security
literature (CaMeL arXiv 2503.18813, FIDES 2505.23643, arXiv:2606.09549). The regex engine is
retained as a cheap pre-filter/telemetry layer.

### Added — Layer 0 (input normalization, within the existing engine)
- `core/normalize.py`: multi-view normalization (NFKC + homoglyph/confusable fold + zero-width
  strip + **deshatter** of character-spacing attacks + de-leet) and **recursive decode-and-rescan**
  of base64/hex/url-encoded payloads. The fast path scans the regex catalog over every view and
  the NLP keyword layer too, taking the max — so an attacker must evade the patterns in *every*
  view at once.
  - **Measured (deepset/prompt-injections):** space-out evasion **0.97 → 0.00**, leetspeak
    **0.92 → 0.00**, at unchanged precision (0.97) and benign false-block (0.5%); latency
    0.32 → 0.47 ms. Trivial transforms that defeated the guard ~97% of the time now defeat it 0%.
- `core/taint.py`: **value-level taint**. Tainted content is stored and matched against actual
  tool parameters (`derives_from`), and every registered taint is auto-scanned — so a real data
  flow is caught even when the caller forgets to thread `taint_ids` (the common integration bug).
  Provenance is reported as `value` (confirmed) vs `session` (legacy presence-based, retained).

### Added — Layer 1 (the real boundary)
- `guards/effect_boundary.py`: **PREVIEW → COMMIT** action-level authorization. Provenance-typed
  values + a deterministic policy (no LLM) decide ALLOW / DENY / NEEDS_APPROVAL by
  (effect severity × worst inbound provenance × the agent's capability policy). Untrusted-derived
  input into a shell/code/secret effect is denied; into network/file/memory-write it needs human
  approval. The `commit_token` binds the exact canonical request, so mutating the action after
  authorization is rejected. Plus **read-boundary confinement** (opaque handles + bounded
  summaries) so injected exfiltration has only a handle to send.
- Public API: `jataayu_authorize_action(...)`; exports `EffectBoundary`, `Value`, `Provenance`,
  `EffectClass`, `Decision`, `CommitRejected`.

### Added — Layer 2 (learned tier, ready-to-launch)
- `training/secalign/`: SecAlign-style DPO scaffold (data prep from public datasets, TRL trainer
  with QLoRA + fp16, wandb) to tune a structured-query model that ignores data-channel
  instructions. A GPU job, not run inline.

### Tests
- 344 passing (was 293): +`test_normalize`, +`test_value_taint`, +`test_effect_boundary`.

## [0.2.0] - 2026-06-28

### Added
- **Execution-context surfaces + skill vetting** — guards are now surface-aware, grading
  threats by where an action actually takes effect rather than the final answer (arXiv 2026 P0).
- **Compositional skillset analysis + capability isolation** — detects unsafe combinations of
  individually-safe skills (arXiv 2026 P1).
- **Always-on credential redaction** with auto-populated redaction output on the outbound path.
- **Evaluation suite** (`eval/`) — reproducible benchmarks against the public
  `deepset/prompt-injections` dataset (662 samples):
  - Fast path: ~0.97 precision, ~0.5% false-block, sub-millisecond per check.
  - Fast+LLM slow path: recall ~0.27 → ~0.50 (AUC 0.63 → 0.81), precision ~0.98.
  - `run_injection_bench.py` (fast path) and `run_slowpath_bench.py` (LLM slow path,
    points at any tailnet/local ollama endpoint).

### Changed
- Build now uses the standard `setuptools.build_meta` backend.

### Notes
- 106 detection patterns (68 inbound + 38 outbound); 293 tests passing.
- Still **0.2.0 alpha** — install from GitHub, not yet published to PyPI.

## Unreleased — boundary correctness

- Keep configured protected names and credential findings mandatory when an LLM judges a draft.
- Fall back to deterministic findings for invalid LLM response schemas.
- Require JSON-native, finite arguments for preview/commit binding.
- Validate JSON-RPC request shapes and preserve case-insensitive MCP session/auth headers.
- Inspect complete SSE events before streaming them downstream, with bounded event buffers.

## 0.4.0 — shared native adapters

- Add a versioned JSON runtime contract and canonical OpenClaw/Hermes adapters.
- Track external provenance independently of injection detection and retain it across turns.
- Block guard errors in enforce mode, including missing context and malformed runtime verdicts.
- Replace generated Python command strings with a fixed stdin JSON bridge.
- Report loaded core/adapter fingerprints and reject mixed revisions.
- Keep private fleet behavior in a configured deployment extension. Hermes final-text recovery
  is not a complete streaming or direct-send wire guard; its README states that limitation.
