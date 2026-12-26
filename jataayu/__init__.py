"""
Jataayu — deterministic action authorization for AI agents.

Inbound injection detection + outbound privacy protection.

Quick start::

    from jataayu import jataayu_check_inbound, jataayu_check_outbound

    # Check external content for injection attacks
    result = jataayu_check_inbound(content, surface="github-issue")

    # Check outbound content for privacy leaks
    result = jataayu_check_outbound(draft, surface="discord-channel")

Every guard has ONE entry point, the `jataayu_*` functions below, all returning a
dict. The older tuple-returning `check_inbound` / `check_outbound` aliases in
`jataayu.convenience` are deprecated wrappers over these; they still import and work
but warn.
"""

__version__ = "0.5.1"

from jataayu.core.errors import SecurityError, UnknownAgentError
from jataayu.core.threat import ThreatResult, ThreatLevel, ThreatType
from jataayu.guards.inbound import InboundGuard
from jataayu.guards.outbound import OutboundGuard, PrivacyConfig, RecoveryResult
from jataayu.api import (
    jataayu_check_inbound,
    jataayu_sanitize_inbound,
    jataayu_check_outbound,
    jataayu_recover_outbound,
    jataayu_check_tool_return,
    jataayu_check_memory_write,
    jataayu_check_memory_read,
    jataayu_vet_skill,
    jataayu_check_skillset,
    jataayu_check_egress,
)
from jataayu.guards.egress import EgressChannelGuard, EgressConfig
from jataayu.guards.skill_vet import SkillVetGuard, SkillVetResult
from jataayu.guards.composition import check_skillset, CompositionRisk
from jataayu.guards.effect_boundary import (
    EffectBoundary,
    Value,
    Provenance,
    EffectClass,
    Decision,
    CommitRejected,
)
from jataayu.core.audit import (
    SessionTrace,
    AuditResult,
    AuditFinding,
    AuditRisk,
    TraceEvent,
    set_decision_sink,
)
from jataayu.api import jataayu_authorize_action
from jataayu.ingest import (
    DEFAULT_FLEET_LEDGER_ENV,
    GENERIC_INGEST_SURFACES,
    INGEST_SURFACES,
    append_ingest_receipt,
    default_fleet_ledger_path,
    ingest_policy_version,
    jataayu_audit_steering_inputs,
    jataayu_filter_steering_items,
    jataayu_is_steering_eligible,
    jataayu_make_verdict_stamp,
    jataayu_sanitize_ingest,
    jataayu_screen_ingest,
    make_fleet_ledger_sink,
    make_ingest_receipt,
)
from jataayu.artifacts import (
    ARTIFACT_SURFACES,
    DEFAULT_REGISTRY_ENV,
    ArtifactPin,
    ArtifactRegistry,
    KeyPin,
    append_artifact_receipt,
    artifact_policy_version,
    hash_artifact_path,
    jataayu_audit_loaded_artifacts,
    jataayu_is_artifact_loadable,
    jataayu_make_artifact_stamp,
    jataayu_pin_key,
    jataayu_screen_download,
    jataayu_screen_lockfile,
    jataayu_screen_package,
    jataayu_screen_skill,
    jataayu_verify_key_continuity,
    load_artifact_registry,
    make_artifact_receipt,
    make_credential_release_receipt,
    make_execution_taint_receipt,
    make_key_event_receipt,
    parse_artifact_registry,
)
from jataayu.execution import (
    TAINT_MANIFEST_FILENAME,
    CallbackTokenBackend,
    CredentialBackend,
    CredentialDecision,
    CredentialDeniedError,
    CredentialUnavailableError,
    EnvExecBackend,
    ExecTaintDecision,
    SandboxUnavailableError,
    SystemdCredsBackend,
    jataayu_authorize_credential,
    jataayu_build_sandbox_command,
    jataayu_check_exec_taint,
    jataayu_is_output_tainted,
    jataayu_run_sandboxed,
    jataayu_stamp_tainted_outputs,
)

# Deprecated tuple-returning shims. Importable from the package root because that is
# where they have always been importable from, and removing them would turn a warning
# into an ImportError for the exact callers the shims exist to protect. Deliberately
# absent from __all__: `__all__` documents the canonical surface, and these are not it.
from jataayu.convenience import check_inbound, check_outbound, sanitize_inbound  # noqa: F401

__all__ = [
    # Canonical guard entry points (dict return format)
    "jataayu_check_inbound",
    "jataayu_sanitize_inbound",
    "jataayu_check_outbound",
    # Send-site recovery: rewrite-to-send instead of refuse-to-send
    "jataayu_recover_outbound",
    "RecoveryResult",
    # Execution-context surfaces (tool returns + persistent memory)
    "jataayu_check_tool_return",
    "jataayu_check_memory_write",
    "jataayu_check_memory_read",
    # Outbound egress / exfiltration-channel guard (EchoLeak / AgentFlayer class)
    "jataayu_check_egress",
    "EgressChannelGuard",
    "EgressConfig",
    # Skill vetting (install-time, LLM-judge)
    "jataayu_vet_skill",
    "SkillVetGuard",
    "SkillVetResult",
    # Compositional skillset analysis
    "jataayu_check_skillset",
    "check_skillset",
    "CompositionRisk",
    # Effect boundary — action-level authorization (PREVIEW -> COMMIT)
    "jataayu_authorize_action",
    "EffectBoundary",
    "Value",
    "Provenance",
    "EffectClass",
    "Decision",
    "CommitRejected",
    # Runtime behavioral auditing — cross-turn trajectory analysis
    "SessionTrace",
    "AuditResult",
    "AuditFinding",
    "AuditRisk",
    "TraceEvent",
    # Ingest security layer (v0.5.0) — screen at ingest, stamp, quarantine-from-reasoning
    "jataayu_screen_ingest",
    "jataayu_sanitize_ingest",
    "jataayu_make_verdict_stamp",
    "jataayu_is_steering_eligible",
    "jataayu_filter_steering_items",
    "jataayu_audit_steering_inputs",
    "ingest_policy_version",
    "make_ingest_receipt",
    "append_ingest_receipt",
    "make_fleet_ledger_sink",
    "default_fleet_ledger_path",
    "DEFAULT_FLEET_LEDGER_ENV",
    "GENERIC_INGEST_SURFACES",
    "INGEST_SURFACES",
    # Artifact & supply-chain boundary (v0.6.0 Phases 1-2)
    "ARTIFACT_SURFACES",
    "DEFAULT_REGISTRY_ENV",
    "ArtifactPin",
    "KeyPin",
    "ArtifactRegistry",
    "load_artifact_registry",
    "parse_artifact_registry",
    "hash_artifact_path",
    "artifact_policy_version",
    "jataayu_make_artifact_stamp",
    "jataayu_screen_skill",
    "jataayu_screen_package",
    "jataayu_screen_lockfile",
    "jataayu_screen_download",
    "jataayu_verify_key_continuity",
    "jataayu_pin_key",
    "jataayu_is_artifact_loadable",
    "jataayu_audit_loaded_artifacts",
    "make_artifact_receipt",
    "make_key_event_receipt",
    "make_execution_taint_receipt",
    "make_credential_release_receipt",
    "append_artifact_receipt",
    # Execution taint, sandbox compilers & credential-access gate (v0.6.0 Phase 3)
    "TAINT_MANIFEST_FILENAME",
    "ExecTaintDecision",
    "SandboxUnavailableError",
    "CredentialDecision",
    "CredentialBackend",
    "CredentialDeniedError",
    "CredentialUnavailableError",
    "EnvExecBackend",
    "SystemdCredsBackend",
    "CallbackTokenBackend",
    "jataayu_check_exec_taint",
    "jataayu_build_sandbox_command",
    "jataayu_stamp_tainted_outputs",
    "jataayu_is_output_tainted",
    "jataayu_run_sandboxed",
    "jataayu_authorize_credential",
    # Decision telemetry — one record per decision, to your callback
    "set_decision_sink",
    # Raised by callers when a Jataayu verdict is enforced
    "SecurityError",
    # Raised by the policy loader when an `agent=` name is not defined
    "UnknownAgentError",
    # Core classes (for advanced usage)
    "ThreatResult",
    "ThreatLevel",
    "ThreatType",
    "InboundGuard",
    "OutboundGuard",
    "PrivacyConfig",
]
