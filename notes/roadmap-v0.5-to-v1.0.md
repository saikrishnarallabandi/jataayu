# Jataayu Roadmap — v0.5.x to v1.0.0

**North star:** Make Jataayu a flagship open-source cybersecurity framework for the age of AI — a deterministic, zero-LLM-required trust-boundary and audit framework spanning **Ingest**, **Supply Chain**, **Execution**, and **Egress**, built around one policy model and one metadata-only receipt ledger.

Grounded in the current repo state (`v0.5.1`, Apache-2.0, ~5,380+ tests, deterministic `EffectBoundary` + `TaintTracker` + `InboundGuard` + `OutboundGuard` + `EgressChannelGuard` + `SkillVetGuard` + `ingest` + `MCPGateway`, not yet on PyPI).

---

## Strategic principles

1. **Deterministic core first; models stay optional.** The security guarantee is provenance × effect × capability × cryptographic/static verification — never a flaky classifier alone.
2. **Strict core vs. deployment separation.** The public `jataayu` repository is 100% host-neutral. Private host inventories, org-specific surface names, pin registries, and OS credential stores live in each adopter's own config repo and load by path.
3. **Own the AI-native control plane; compose OS primitives.** Jataayu owns policy, provenance/taint, verification, stamps, and audit receipts. It compiles to `bubblewrap`/`systemd-run`/Docker and plugs into OIDC/Vault/`systemd-creds` rather than reimplementing container runtimes or secret vaults.
4. **Precision and enforcement proof beat surface count.** Every boundary must be calibrated, benchmarked, and proven enforceable — not left permanently in shadow.

---

## Milestones

### v0.5.1 — Precision, Trigger Metadata & Policy-Driven Surfaces
*Close the v0.5.0 debt and finish separating the public library from private deployment names.*

- **Calibrate inbound/ingest precision:** Resolve high-FP pattern clusters observed in real-world traffic (e.g., code/backtick syntax in technical posts triggering shell-injection rules; non-Latin scripts triggering Unicode-bypass rules) with regression tests and before/after FP tables.
- **Non-payload trigger metadata on receipts:** Record matched pattern IDs and character-offset spans (never raw content excerpts) on stamps/receipts so operators can triage false positives without breaking the metadata-only ledger invariant.
- **Policy-defined ingest surfaces in `jataayu-policy.yml`:** Allow users to define custom `ingest_surfaces:` (`risk_multiplier`, `quarantine_threshold`, `medium_action`, `data_only_ci_cap`) in YAML without redefining immutable built-in surfaces in `jataayu/surfaces/profiles.py`.
- **Generic built-in ingest presets:** Ship host-neutral presets (`social-stream`, `news-feed`, `action-feed`), retaining legacy v0.5.0 surface aliases for backwards compatibility through v0.x.

**Exit gate:** Calibration regressions verified by automated tests; trigger metadata verified by receipt-privacy tests; custom YAML `ingest_surfaces:` load cleanly with strict unknown-key and built-in-shadowing rejection.

---

### v0.5.2 — PyPI Launch, Reproducible Benchmark & Adoption Basics
*Remove every barrier preventing an external engineer from installing, testing, and citing Jataayu.*

- **Publish to PyPI (`pip install jataayu`):** Automated GitHub Actions release workflow with wheel/sdist build, SHA-256 digests, and Sigstore/PEP 740 Trusted Publisher attestations (dogfooding v0.6.0's own supply-chain standard).
- **Headline effect-boundary benchmark:** Reproducible runner and published report isolating deterministic action authorization (attack-success rate vs. task utility retained vs. approval rate) on AgentDojo / InjecAgent — the citeable flagship artifact for *"Gate the action, not the string."*
- **Runnable end-to-end examples:** Add 3 zero-API-key examples in `examples/` (agent under indirect prompt injection defended by `EffectBoundary`, MCP gateway blocking exfil, ingest quarantine-from-reasoning pipeline), all exercised in CI.
- **API & architecture documentation site:** Generate real reference docs from docstrings + clear 4-boundary architecture overview (replacing landing-page-only docs).

**Exit gate:** `pip install jataayu` succeeds cleanly in a fresh venv; CI runs tests, lint, quickstarts, and benchmark smoke tests on every PR; citation/claim hygiene verified.

---

### v0.6.0 — AI Supply-Chain & Execution Boundary
*Implements [prd-v0.6.0-artifact-execution-boundary.md](prd-v0.6.0-artifact-execution-boundary.md).*

- **Hardened deterministic `artifact-skill` + `jataayu vet` CLI & GitHub Action:** Close binary/archive skip gaps in `skill_vet.py`, add AST + import + manifest capability extraction tied to `AgentPolicy` and `composition.py`, ship a drop-in GitHub Action to vet skills and MCP servers in PRs.
- **Artifact & key-continuity verifier (`artifact-package`, `artifact-download`, `artifact-key`):** Lockfile/hash verification, 72-hour release-age cooldown, sdist build-hook quarantine, PEP 740 / Sigstore / GPG verification against an operator-owned external pin & key registry, and thin `uv`/`pip` wrappers.
- **Tainted execution & sandbox profile compilers (`exec-taint`):** Declarative `sandbox_profiles` in `jataayu-policy.yml` compiled to `bwrap` and `docker` (with `systemd-run`/`podman` in v0.6.1), enforcing credential-free execution of unreviewed PRs/scripts/artifacts with tainted output stamping.
- **Credential-access policy & receipt contract (`credential-access`):** `jataayu_authorize_credential` (unconditional `DENY` on tainted/sandboxed execution), `CredentialBackend` protocol, and reference adapters (`EnvExecBackend`, `SystemdCredsBackend`, `GitHubAppTokenBackend`).
- **Unified observability & reconciliation audit:** Extend `jataayu/observability.py` with `artifact_receipt`, `key_event`, `execution_taint`, and `credential_release` receipts plus `jataayu audit-artifacts` to catch unstamped executions/loads.

**Exit gate:** Full adversarial test suite (malicious skill w/ binary, fresh-release cooldown, key rotation rejection, sandbox credential-isolation verification); ≥2 weeks clean reference enforcement with 0 silent-execution defects.

---

### v0.7.0 — Mainstream Runtime Adapters & MCP Gateway Hardening
*Meet AI engineers where they actually build and run agents.*

- **Production-ready MCP Gateway (`jataayu mcp-proxy`):** Turn `jataayu/integrations/mcp_gateway.py` into a polished, zero-config CLI proxy combining tool-return tainting, `EffectBoundary` authorization, `SkillVetGuard` tool-manifest vetting, and `EgressChannelGuard` — with one-line config recipes for Claude Desktop, Cursor, Claude Code, and Codex.
- **Two mainstream agent framework adapters:** Ship maintained, tested middleware/decorators for the highest-adoption Python agent stacks (pick 2 at release time from Anthropic Agent SDK / OpenAI Agents SDK / LangGraph / PydanticAI), sharing the exact same `jataayu-policy.yml` and receipt ledger.
- **Coding-agent hook adapter:** First-class hook package for coding agents (pre-tool-use + untrusted-PR sandbox routing + post-tool-use taint tracking) generalizing the battle-tested OpenClaw/Hermes adapter contract.
- **False-DENY reduction pass:** Quantify and drive down legitimate-task friction in `EffectBoundary` (better read-only vs. mutating classification, scoped approval caching, clearer `NEEDS_APPROVAL` UX) with published before/after numbers.

**Exit gate:** External developer can wrap an MCP server or mainstream agent in <15 lines of code or config; adapter contract tests run in CI.

---

### v0.8.0 — Cross-Boundary Correlation, Tamper-Evident Audit & Replay
*Unify all four boundaries into one verifiable security narrative for incident response and enterprise compliance.*

- **End-to-end provenance graph:** Link ingest stamps → artifact stamps → `EffectBoundary` preview/commit tokens → sandbox launches → credential releases → egress checks via correlation IDs in `SessionTrace`.
- **Tamper-evident receipt ledger:** Optional hash-chained (`prev_hash` / Ed25519-signed) JSONL receipts with `jataayu audit verify <ledger>` so logs cannot be silently edited or truncated by a compromised process.
- **Deterministic policy replay (`jataayu replay`):** Re-evaluate historical receipt/trace corpora against a candidate policy revision to preview exact FP/FN deltas *before* rolling out a policy change.
- **Compliance & standards mapping:** Map receipts and policy controls cleanly to OWASP Top 10 for Agentic Applications and NIST AI RMF profiles so security teams can export audit bundles directly.

**Exit gate:** Tamper-detection tests catch insertion/deletion/modification of any ledger line; `jataayu replay` produces deterministic diff reports on real shadow ledgers.

---

### v1.0.0 — Stable Open-Source Security Framework
*Production contract freeze.*

- **Frozen public Python API** (`__all__` audited, deprecated shims removed, strict semantic versioning commitment).
- **Frozen schemas:** `jataayu-policy.yml` v1/v2 spec and decision-receipt JSON Schema published and versioned.
- **Formal threat model & security audit:** Published `THREAT_MODEL.md` documenting exact guarantees, explicit non-goals, and known bypass surfaces; third-party or structured adversarial red-team review with findings published in `SECURITY.md`.
- **Published multi-boundary benchmark suite:** Reproducible results across action authorization, egress exfiltration, skill supply-chain vetting, and ingest calibration — with honest denominators and zero unverified claims.

---

## Success metrics

| Track | Measure | Target by v1.0 |
|---|---|---|
| **Technical rigor** | Reproducible deterministic attack prevention on AgentDojo / InjecAgent | 0% attack success on gated critical sinks with documented, minimized utility hit |
| **Operational precision** | Hand-reviewed FP rate on enforced surfaces | Documented per surface, calibrated via `replay` before policy bumps |
| **Integrity** | Silent-consumption & silent-execution defects in reference deployments | 0 |
| **Adoption** | PyPI downloads, GitHub dependents, external contributors, benchmark citations | Active external adoption across ≥2 mainstream agent runtimes + MCP |
| **Hygiene** | Public-repo host neutrality | Zero private deployment names, keys, or host inventories in `jataayu` |

---

## Architectural guardrails (what never enters Jataayu core)

- No mandatory cloud SaaS dependency or telemetry phone-home.
- No mandatory LLM dependency for core authorization or artifact verification.
- No custom secrets storage daemon or kernel/namespace runtime reimplementation.
- No private fleet identifiers, host pin lists, or unverified marketing numbers in the repository.
