# Jataayu v0.6.0 — Artifact, Skill & Execution Boundary

- **Version:** v0.6.0 (minor release: new deterministic boundary capabilities, no breaking changes to v0.5.x surfaces)
- **Status:** Draft for maintainer approval (2026-12-25). Implementation is **not** authorized by this draft.
- **Date:** 2026-12-25
- **Scope owner:** Jataayu core (host-neutral, Apache-2.0 Python library + CLI). This PRD defines generic, operator-configured security primitives and contracts; host-specific deployments, private pin registries, and OS infrastructure stay outside this repository.
- **Relationship to prior layers:** Extends Jataayu's deterministic trust-boundary architecture into the **supply-chain and execution boundary**. Together with v0.4.x (action authorization / `EffectBoundary` + outbound/egress guards) and v0.5.x (ingest screening + verdict stamps), Jataayu governs four trust boundaries under one policy model and one metadata-only receipt ledger:
  1. **Ingest** — untrusted data entering agent context (v0.5.x)
  2. **Supply chain / artifacts** — code, skills, MCP servers, packages, and downloads loaded or installed (this PRD)
  3. **Execution** — actions, tainted code execution, and credential access (`EffectBoundary` + this PRD)
  4. **Egress** — private data and exfiltration channels leaving the agent (v0.3–v0.4)

---

## 1. Problem & principle

Content screening and prompt-injection defense address what an agent *reads*. Real-world agent and developer compromises increasingly bypass content screening entirely by attacking what the host *loads, installs, verifies, and executes* — and targeting the credentials sitting ambiently in the environment while that happens:

1. **Compromised package releases** — legitimate Python/npm release pipelines abused to ship credential stealers in a newly published version (e.g., PyMilvus-style supply-chain attacks).
2. **Malicious skills, MCP servers, and repositories** — agent skills, plugins, or GitHub releases engineered to harvest tokens, SSH keys, or cloud credentials on load or install.
3. **Unreviewed code execution by coding agents** — agent tooling executing malicious code or hooks introduced through unmerged pull requests or untrusted branches while running with the developer's ambient credentials.
4. **Compromised signing / publishing keys** — stolen signing keys used to alter trusted listings or artifacts, defeating naive signature checks that do not enforce key continuity.
5. **Signed upstream backdoors** — malicious code shipped inside a legitimately signed, continuity-clean upstream package (e.g., OS/system package backdoors).

In every case the target is the same: **credentials and authority**. Content screening does not touch these vectors: an ingest guard might catch a poisoned article *about* a compromised package, never the compromised package itself.

**Principle: Jataayu is a deterministic trust-boundary control plane across every boundary an AI agent crosses — data, artifacts, execution, and egress.** Every untrusted artifact entering an agent environment is screened and stamped at entry under one operator-owned policy; unreviewed code executes only inside a credential-free sandbox profile; credential releases are authorized against requester identity and taint state; and every decision emits a metadata-only receipt to one shared ledger. Enforcement remains **taint + quarantine + denial**, never silent deletion.

**Core vs. infrastructure boundary (non-negotiable for an open-source framework):**
- **Jataayu owns the deterministic decision, verification, policy, stamp, and receipt layer** — pure Python, minimal dependencies, host-neutral.
- **Jataayu integrates with — rather than reimplements — OS and security infrastructure.** It compiles taint/egress policies into standard sandbox runners (`bubblewrap`, `systemd-run`, Docker/Podman) and plugs into real secret backends (short-lived OIDC / GitHub App tokens, `systemd-creds`, HashiCorp Vault, OS keyrings) instead of shipping a bespoke Linux container runtime or a bespoke Python secrets daemon.

---

## 2. Definitions

- **Artifact** — anything loaded or executed as code in an agent or developer environment: a skill or MCP server, a dependency package + version, a downloaded binary/tarball, or an install script. Data an agent merely reads remains governed by v0.5.x ingest surfaces.
- **Artifact screening** — running the deterministic artifact gate (§5.1) over an artifact at entry: identity, SHA-256 hash, release-age / provenance / key-continuity checks (§3), and static/AST code analysis where applicable.
- **Provenance record** — persisted metadata about an artifact's origin in an operator-owned external registry: source (index / repo / URL), publisher or attestation identity (e.g., PEP 740 / Sigstore identity where offered), release timestamp, first-seen timestamp, version, SHA-256 hash, signer key ID, and prior version's hash/key ID.
- **Key continuity** — whether the signing/publishing key for this artifact matches the key pinned in the operator's key registry for that source. Any key change, addition, or unknown signer is an explicit `HIGH` security event independent of other checks.
- **Artifact stamp** — the screening verdict persisted alongside the artifact or its registry entry (schema §5.2). An artifact without a valid stamp is treated as quarantined for execution/loading.
- **Tainted execution** — executing code whose provenance is unreviewed: unmerged/unreviewed PRs or branches, fetched install scripts, packages inside their release-age cooldown window, or any unstamped/quarantined artifact. Tainted execution is permitted only inside a credential-free sandbox profile (§5.4).
- **Sandbox profile** — a declarative isolation specification (no credential mounts, scrubbed environment, allowlisted network egress, disposable filesystem except a named tainted output directory) that Jataayu compiles into host-native launcher arguments (`bwrap`, `systemd-run`, Docker/Podman).
- **Credential-release policy** — deterministic authorization determining whether a requesting process/task may receive a named credential class given its identity, policy scope, and taint state, paired with a metadata-only `credential_release` receipt (never logging secret values).

---

## 3. Scope — the six v0.6.0 surfaces

### 3.1 Skills & MCP servers — surface `artifact-skill`

- **Applies to:** Agent skills, plugins, and local MCP servers loaded by any agent runtime (OpenClaw, Hermes, MCP clients, Claude Code / Codex hooks, custom runtimes).
- **Reconciling with `SkillVetGuard`:** Today `jataayu/guards/skill_vet.py` pairs an LLM-as-Judge (for natural-language instruction threats) with a minimal 8-regex capability tagger, and `_SKIP_EXTENSIONS` skips binaries and archives (`.so`, `.dll`, `.exe`, `.bin`, `.zip`, `.tar`, `.gz`). For deterministic artifact gating (zero LLM required), v0.6.0 upgrades the static tier to:
  1. **Explicit binary & archive handling:** Compiled binaries, shared libraries, and opaque archives inside a skill directory are **never silently skipped** — they produce an explicit `unexpected_binary` / `uninspected_archive` finding (configurable to `HIGH`/quarantine by default).
  2. **AST + import + manifest analysis** (Python `ast` + structured JS/TS/JSON/shell inspection): extracts actual capability usage (`exec`, `fs_read`, `fs_write`, `network_read`, `network_write`, `reads_secrets`, `memory_read`, `memory_write`), detects credential-file path access, env harvesting, obfuscated/encoded loaders, and remote-fetch-and-exec patterns with far lower false-positive rates than raw regexes.
  3. **Policy & compositional enforcement:** Checks extracted capabilities against `AgentPolicy.allowed_capabilities` / `forbidden_capabilities` (`jataayu/config/policy.py`) and runs cross-skill compositional analysis (`jataayu/guards/composition.py`) across the installed skillset.
  4. **CLI & CI entry point:** `jataayu vet <path>` (with `--policy`, `--registry`, `--ledger`, `--json`, deterministic exit codes) usable locally and in CI / GitHub Actions.
- **Loader contract:** A skill's stamp is stored on its registry entry; agent runtime loaders must verify the stamp before loading. Skipping the loader check voids the boundary for that runtime and is flagged by the reconciliation audit (§5.3).

### 3.2 Package dependencies & installs — surface `artifact-package`

- **Applies to:** Python (`pip` / `uv` / `conda`) and JS (`npm` / `pnpm`) dependency installs in guarded environments.
- **Core verification rules (addressing how package ecosystems actually fail):**
  1. **Lockfile & hash verification:** Verifies exact resolved package names, versions, and SHA-256 digests against the operator's pin/lock registry (`pinned-match` passes). Covers **transitive dependencies**, not only top-level requested packages.
  2. **Release-age cooldown (new-version defense):** A newly published version of a known or new package whose index upload timestamp is younger than the policy cooldown (default: **72 hours**) is stamped `new_release_cooldown` and quarantined from credential-bearing execution. This directly targets fresh release-pipeline compromises (PyMilvus shape), which are typically discovered and yanked within hours.
  3. **Build-hook / sdist quarantine:** Source distributions carrying `setup.py` / PEP 517 build hooks execute arbitrary code *during resolution/install*. Under strict policy, only pre-built wheels matching pinned hashes install directly (`--only-binary :all:`); sdists and install scripts (`postinstall` in npm) are screened statically and restricted to sandboxed build/review.
  4. **Continuity & attestation checks:** Same-version hash mismatch → `HIGH` (quarantined, alert). Publisher/attestation change (where PEP 740 Trusted Publisher or npm provenance attestations exist) → `HIGH` (quarantined, alert). Never-before-seen package → stamped `new`, quarantined from credential-bearing execution until approved or reviewed.
- **Composition over reinvention:** Jataayu provides the deterministic verifier (`jataayu artifact check-package`), lockfile/metadata parsers, and thin wrapper shims that compose with `uv` (`--exclude-newer`, lockfiles) and `pip --require-hashes` rather than reimplementing dependency resolution.

### 3.3 Downloads & executable releases — surface `artifact-download`

- **Applies to:** Binaries, tarballs, release assets, and install scripts fetched for execution (GitHub releases, vendor binaries, installer scripts).
- **Rules:**
  - Compute and pin SHA-256 at fetch time; compare against operator pin registry if previously seen.
  - Verify cryptographic signature where offered (pluggable verifiers for Sigstore/`cosign`, GPG, minisign, SHA256SUMS + signature) against the pinned key registry (§3.4).
  - **No unstamped `curl | sh`:** Fetched scripts must be written to a staging path, screened statically (using `InboundGuard` + script/code patterns), stamped, and only then authorized for execution (or run in the sandbox profile).
  - Downloads intended strictly as *data to be read* remain under v0.5.x ingest surfaces, not `artifact-download`.

### 3.4 Signing-key continuity — surface `artifact-key`

- **Applies to:** Any artifact source verified cryptographically under §3.2–§3.3 (and any external key-event watcher an operator wires into the receipt ledger).
- **Operator-owned pinned key registry:** External versioned YAML/JSON mapping `source → pinned_keys[] → pinned_at → pinned_by → verifier_type`. Verification trusts **only** the registry — never a key bundled with the untrusted artifact or newly fetched over the network without approval.
- **Continuity rule:** Any key change, unexpected key addition, revoked key, or signature by an unknown key produces a `HIGH` verdict (`key_changed` / `key_unknown`) and blocks artifacts from that source until an authorized human explicitly re-pins the registry.
- **Boundary:** Jataayu *verifies, stamps, and receipts*. Key generation, custody, HSM/KMS management, and OS trust-store internals (secure boot, OS package-manager internals) are out of scope (§4).

### 3.5 Execution taint & sandbox profiles — surface `exec-taint`

- **Single narrow, enforceable rule** (keeping general noisy tool-call boundaries configurable per `AgentPolicy.mode`):
  - Execution is **tainted** whenever target code comes from an unmerged/unreviewed PR or branch, a fetched script, a package in cooldown, or any unstamped/quarantined artifact.
  - Tainted code may execute **only** inside a configured **sandbox profile** (§5.4) — never in a process holding credentials or able to read credential files.
- **Taint propagation:** Any file written to the sandbox's designated output directory is stamped `tainted` on exit. Promoting a tainted output into an installed package, loaded skill, or decision input requires re-entering through §3.1–§3.3 (or v0.5.x ingest screening for content).
- **Integration with `EffectBoundary`:** Extends `Provenance` / `TaintTracker` (`jataayu/guards/effect_boundary.py`, `jataayu/core/taint.py`) so code provenance and execution taint flow through the same authorization and audit primitives as data provenance.

### 3.6 Credential-access policy & receipts — surface `credential-access`

- **Applies to:** Any credentialed agent task or runtime requesting access to repository tokens, API keys, cloud credentials, or signing keys.
- **What Jataayu owns (policy + contract + adapters, NOT a custom vault daemon):**
  1. **Deterministic authorization API (`jataayu_authorize_credential`):** Evaluates `(requester_id, agent_policy, credential_class, task_id, taint_state, sandbox_active)` → `ALLOW_SCOPED | ALLOW_DIRECT | DENY`.
  2. **Non-overridable taint rule:** If `taint_state == tainted` or `sandbox_active == True`, the decision is unconditionally `DENY`.
  3. **Topology-enforced isolation requirement:** Documentation and adapters treat taint enforcement as **OS-enforced** (sandboxed processes run under a distinct UID/namespace without access to the secret backend or socket), not as a self-reported flag that malicious code could unset.
  4. **Preference for short-lived scoped tokens:** Policy supports marking credential classes as `scoped_only` (requiring short-lived tokens such as OIDC / GitHub App installation tokens) vs. `direct_allowed`.
  5. **Pluggable backend protocol + metadata-only receipts:** Defines a small Python `CredentialBackend` protocol (with reference adapters for `systemd-creds`, env-scoped subprocess execution, and external Vault/OIDC providers) where every release/denial emits a `credential_release` receipt (requester, credential class, task ID, taint state, decision, timestamp — **never** the secret value).

---

## 4. Non-goals

- **No custom secrets storage daemon or key custody.** Jataayu evaluates policy and writes receipts; real secret storage, rotation, and key custody belong to dedicated secret managers or OS facilities.
- **No custom Linux container/namespace runtime.** Jataayu defines portable sandbox profiles and compiles them to `bubblewrap`, `systemd-run`, or Docker/Podman; it does not call `clone(2)` or manage kernel namespaces directly.
- **No OS-level package-manager or host administration internals.** Watching host `apt`/`rpm` keyrings or managing secure boot is host operations; operators may emit `key_event` receipts into Jataayu's ledger from external watchers, but core stays host-neutral.
- **No private fleet state in the Jataayu repository.** Pin registries, key registries, and egress allowlists are operator data loaded by path, never committed to the `jataayu` package.
- **No ML-gated blocking.** Deterministic verification, AST/static rules, provenance, and policy carry the guarantee. Optional LLM/SLM judges (e.g., `SkillVetGuard` slow path) remain opt-in advisory / review aids unless an operator explicitly opts in.
- **No silent deletion.** Quarantined artifacts are preserved with their stamps for inspection and re-screening.

---

## 5. Design

### 5.1 Gate points & CLI / library surfaces

Synchronous by design: artifact loads, installs, and downloads are low-frequency and operator/job-initiated.

| Surface | Library API | CLI entry point | Composition target |
|---|---|---|---|
| `artifact-skill` | `jataayu_vet_skill(...)`, `jataayu_screen_artifact(..., surface="artifact-skill")` | `jataayu vet <path>` | Agent skill/MCP loaders, CI / GitHub Actions |
| `artifact-package` | `jataayu_screen_package(...)` | `jataayu artifact check-package` | `uv` / `pip` / `npm` wrappers & lockfile checks |
| `artifact-download` | `jataayu_screen_download(...)` | `jataayu artifact fetch` / `check-file` | Release downloaders, install scripts |
| `artifact-key` | `jataayu_verify_key_continuity(...)` | `jataayu keys verify` / `pin` | Signature verifiers (`cosign`, `gpg`), external watchers |
| `exec-taint` | `jataayu_build_sandbox_command(...)`, `jataayu_check_exec_taint(...)` | `jataayu sandbox run --profile ...` | `bubblewrap`, `systemd-run`, Docker/Podman |
| `credential-access` | `jataayu_authorize_credential(...)` | `jataayu cred check` / adapter shim | `systemd-creds`, GitHub App / OIDC, Vault |

### 5.2 Artifact stamp schema

Extends the v0.5.0 verdict stamp (`jataayu/ingest.py`) with shared verdict names and semantics so one observability layer covers all boundaries:

| Field | Type / Values | Meaning |
|---|---|---|
| `jataayu_verdict` | `SAFE` / `LOW` / `MEDIUM` / `HIGH` / `None` (on error) | Shared severity scale with v0.5.x |
| `jataayu_categories` | `list[str]` | Standardized findings (e.g., `hash_mismatch`, `key_changed`, `new_release_cooldown`, `unexpected_binary`, `sdist_build_hook`, `capability_violation`, `remote_code_execution`) |
| `jataayu_policy_version` | `str` | Deterministic SHA-256 fingerprint of active rules + external registry snapshot |
| `jataayu_surface` | `str` | One of the §3 surfaces |
| `jataayu_screened_at` | ISO-8601 UTC `str` | Timestamp |
| `jataayu_quarantined` | `bool` | Derived: `True` if verdict ≥ surface threshold, or stamp missing/errored |
| `jataayu_screening_error` | `Optional[str]` | Exception class name only (never message) on gate failure |
| `artifact_id` | `str` | Canonical `ecosystem:name@version` or `source:id` |
| `artifact_hash` | `str` | `sha256:<hex>` of the artifact or canonical directory tree |
| `artifact_provenance` | `dict` | `{source, publisher, published_at, first_seen_at, attestation_type}` |
| `artifact_continuity` | `str` | `pinned-match` / `new` / `version-bumped` / `hash-changed` / `publisher-changed` |
| `artifact_key_id` | `Optional[str]` | Signing key fingerprint or OIDC signer identity, if signed |
| `artifact_key_continuity` | `str` | `pinned` / `new` / `changed` / `unknown` / `unsigned` |

### 5.3 Unified receipt ledger & reconciliation audit

Extends the metadata-only JSONL ledger (`schema_version: 1`, `jataayu/observability.py`) with four new receipt kinds — **zero payloads, zero file contents, zero secret values**:
- `artifact_receipt` — records every `artifact-skill`, `artifact-package`, and `artifact-download` decision (artifact ID, hash prefix, continuity, verdict, categories, policy fingerprint).
- `key_event` — records every `changed`, `unknown`, `new`, or `repinned` key event.
- `execution_taint` — records tainted sandbox launches, runner backend, profile name, egress policy fingerprint, and exit status.
- `credential_release` — records requester identity, credential class, task ID, taint state, decision (`allow_scoped` / `allow_direct` / `deny`), and backend name.

**Reconciliation audit (`jataayu audit-artifacts`):** Compares currently installed skills/packages or running executions against valid stamps in the registry/ledger, reporting unstamped items as `silent_execution_defects` (the execution analogue of v0.5.0's `silent_consumption_defects`).

### 5.4 Sandbox profile schema & compiler

Defined declaratively in `jataayu-policy.yml`:

```yaml
sandbox_profiles:
  untrusted-code:
    runner: bwrap                 # bwrap | systemd-run | docker | podman
    network: allowlist            # none | allowlist
    egress_allowlist:
      - pypi.org
      - files.pythonhosted.org
    env_passthrough: [PATH, LANG, LC_ALL]
    writable_output_dir: /tmp/jataayu-out
    stamp_outputs_tainted: true
    readonly_binds: [/usr, /lib, /lib64, /bin]
    forbid_paths: ["~/.ssh", "~/.aws", "~/.gnupg", "~/.config/gh"]
```

Jataayu validates the profile (rejecting unknown keys per `policy.py`'s strict-load discipline), compiles it into exact argv for the selected runner, rejects execution if the runner is unavailable (fail-closed), and writes a taint manifest for files emitted in `writable_output_dir`.

### 5.5 Failure behavior

- **Artifacts (`artifact-skill`, `artifact-package`, `artifact-download`) — fail-closed.** Screening errors, missing hashes, unreachable signature/index metadata, or missing stamps produce `jataayu_quarantined=True` and block installation/loading into credentialed environments.
- **Signing-key events (`artifact-key`) — fail-closed.** `changed` or `unknown` keys block artifacts from that source until explicitly re-pinned.
- **Tainted execution (`exec-taint`) — fail-closed.** If a tainted run cannot launch inside the requested sandbox profile (e.g., `bwrap` missing or misconfigured), execution aborts rather than falling back to the host environment.
- **Credential policy (`credential-access`) — fail-closed.** Policy load errors, unknown requesters, or backend unavailability deny credential release; adapters must never silently fall back to reading ambient secret files.

### 5.6 Policy & registry ownership

- **Code vs. data separation:** The Jataayu repository owns schemas, verifiers, built-in rule catalogs, and profile compilers. Each operator owns their `jataayu-policy.yml`, `pins.lock.yml`, and `keys.lock.yml` in their own repository or config store, passed via explicit path or `JATAAYU_POLICY_FILE` / `JATAAYU_REGISTRY_PATH`.
- **Policy fingerprinting:** `artifact_policy_version()` hashes the active rule catalog + loaded policy + key/pin registry digest so every stamp and receipt is reproducible.
- **Dogfood rule:** Jataayu's own releases (PyPI wheels, GitHub releases, CI artifacts) publish SHA-256 digests and Sigstore attestations so Jataayu updates themselves pass through `artifact-package` and `artifact-key` with no exemption.

---

## 6. Rollout & adoption phases

### Phase 0 — Prerequisite (v0.5.1 baseline)
v0.5.x ingest precision calibration complete, non-payload trigger metadata (pattern IDs + offsets) added to receipts without breaking metadata-only invariants, and custom policy-defined surfaces supported in `jataayu-policy.yml`.

**Gate:** v0.5.1 green in CI; at least one real deployment running v0.5.x ingest enforcement cleanly.

### Phase 1 — Core schemas, registries & hardened `artifact-skill`
Ship stamp schema, external registry loader, `observability.py` receipt extensions, and hardened deterministic `SkillVetGuard` (binary/archive handling, AST capability extraction, `AgentPolicy` + compositional checks, `jataayu vet` CLI + GitHub Action example).

**Gate:** Full unit + adversarial fixture test suite green (including binary-in-skill, obfuscated loader, and compositional exfil fixtures); zero false-positives across Jataayu's own reference skills and clean OSS MCP server fixtures.

### Phase 2 — `artifact-package`, `artifact-download` & `artifact-key`
Ship package cooldown/hash/sdist/attestation verifier, download fetcher/verifier, and pinned key registry with CLI commands (`jataayu artifact ...`, `jataayu keys ...`) and thin `uv`/`pip` integration wrappers. Shadow-mode rollout on reference deployments for ≥2 weeks before enforcing.

**Gate:** 100% coverage of observed installs/downloads in reference deployment; every `HIGH` reviewed; reconciliation audit finds zero silent bypasses.

### Phase 3 — `exec-taint` sandbox compilers & `credential-access` policy contract
Ship declarative `sandbox_profiles`, compilers for `bwrap` / `systemd-run` / Docker, output taint stamping, `jataayu_authorize_credential`, and reference `CredentialBackend` adapters (`systemd-creds`, GitHub App / OIDC token helper, subprocess env-scoping).

**Gate:** Integration tests confirm sandboxed processes cannot read host credential paths or obtain brokered credentials; reconciliation audit shows 0 tainted executions outside sandbox and 0 credential releases to tainted processes over ≥2 weeks on reference deployment.

---

## 7. Metrics

All metrics reported with denominators and time windows via `python -m jataayu.observability`:

- **Stamp coverage:** stamped artifacts ÷ total loaded/installed artifacts per surface (target: 100%).
- **Quarantine rate:** quarantined ÷ total screened, broken down by surface, source, and category (`new_release_cooldown`, `hash_mismatch`, `unexpected_binary`, etc.).
- **False-positive rate:** hand-reviewed fraction of `HIGH`/quarantined verdicts (at artifact volume, review 100% of `HIGH`s).
- **Key continuity events:** count of `changed` / `unknown` key events and their resolutions (re-pinned vs. rejected). Expected baseline: ~0.
- **Credential-policy denials & taint violations:** releases per credential class per requester; releases to tainted processes (target: **0**, any non-zero count is a P0 defect).
- **Silent-execution defects:** unstamped artifacts or unreviewed executions detected by reconciliation audit (target: **0**).
- **Receipt completeness:** receipted decisions ÷ total gate invocations (target: 100%).

---

## 8. Risks & limits

- **Signed upstream backdoors defeat verification.** A backdoor inside a legitimately signed, cooldown-aged, continuity-clean upstream package passes §3.1–§3.4. The honest defense is **blast-radius containment** (§3.5 sandbox + §3.6 scoped, non-ambient credentials). No Jataayu documentation may claim verification prevents this class.
- **Host-level sandbox limits.** `bwrap` and `systemd-run` provide strong namespace/UID isolation on a shared kernel, not VM/hardware isolation; kernel escapes are out of scope unless the operator selects a VM-backed runner (e.g., Kata/Firecracker via container runtime).
- **Wrapper bypass.** Calling raw `pip` or `curl | sh` directly bypasses wrapper-based gates. Mitigated by continuous reconciliation audits (`jataayu audit-artifacts`), CI enforcement, and OS-level credential isolation so even a bypassed install runs without ambient secrets.
- **Quarantine fatigue.** Excessive prompts turn reviews into rubber stamps. Mitigated by `pinned-match` auto-pass, 72h release-age cooldown filtering, and weekly digest review for `new` items (reserving immediate alerts for `hash_mismatch` and `key_changed`).
- **Fail-closed operational availability.** Fail-closed artifact and credential checks pause automation when an index or secret backend is unavailable. Operators must treat secret-backend availability as a first-class operational requirement and never wire silent file fallbacks.

---

## 9. Open decisions for maintainers

1. **Default release-age cooldown (§3.2):** Recommendation: **72 hours** for `artifact-package` under default policy, configurable per policy file (with explicit `--allow-fresh` requiring a receipted operator reason). Confirm default window.
2. **Binary/archive default verdict in `artifact-skill` (§3.1):** Recommendation: compiled executables/shared libraries (`.so`, `.dll`, `.exe`, `.dylib`, `.bin`) → `HIGH` (quarantine); archives (`.zip`, `.tar.gz`) → inspect contents up to depth/size cap or `HIGH` if encrypted/oversized. Confirm.
3. **First-class sandbox runners in v0.6.0 (§5.4):** Recommendation: ship `bwrap` and `docker` compilers in v0.6.0 (covers Linux workstations/servers + macOS/Linux dev boxes), adding `systemd-run` and `podman` in v0.6.1. Confirm runner priority.
4. **Reference credential backend adapters (§3.6):** Recommendation: ship `EnvExecBackend` (scoped child-process injection), `SystemdCredsBackend`, and `GitHubAppTokenBackend` (short-lived installation token minting) as optional extras in v0.6.0; leave HashiCorp Vault to a community/v0.7 adapter. Confirm.
5. **Policy schema versioning:** Adding `sandbox_profiles`, `artifact_policy`, and `credential_policy` to `jataayu-policy.yml` — keep under `version: 1` (additive optional sections, backwards-compatible) or introduce `version: 2`? Recommendation: additive under `version: 1` until `v1.0.0`.
6. **Adapter version coupling:** Core and agent adapters (`openclaw`, `hermes`, `mcp_gateway`) continue to lockstep on `0.6.0`; external host wrappers and OS launchers couple only to receipt `schema_version`, not Jataayu's package minor version. Confirm.

---

*End of PRD. Draft — frozen on maintainer approval; changes after approval land as a new dated revision.*
