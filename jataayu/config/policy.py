"""
Jataayu YAML Policy Configuration
===================================
Loads per-agent policy from YAML: outbound privacy rosters, capability
isolation, effect-boundary settings, and custom `ingest_surfaces:` definitions.
Built-in surface profiles are NOT overridable here — they are a fixed table in
jataayu/surfaces/profiles.py (SURFACE_PROFILES), and `surfaces:` is rejected.
Custom ingest surfaces declared under `ingest_surfaces:` may not shadow any
built-in surface.

This file documents EVERY key the format accepts, and the format accepts nothing else
that a guard does not read. The accepted set is _RECOGNIZED_AGENT_KEYS and anything
outside it is rejected at load: a key with a known replacement gets a message naming the
real source of truth (_DEAD_KEYS), and any other unknown key — a typo, typically — is
refused with the nearest accepted key named. The failure mode being designed out:
writing `block_threshold: 0.3` or `forbidden_capabilties: [shell]`, loading clean, and
changing nothing.

Policy File Format (jataayu-policy.yml):
-----------------------------------------
version: 1                       # must be 1; see SUPPORTED_POLICY_VERSIONS

# Global defaults. Every key an agent block accepts may be written here, and an agent
# that omits the key inherits this value — as does a call naming no agent (agent=None).
# Naming an agent this file does not define raises UnknownAgentError; it does not
# quietly fall back here, because a typo would then shed every restriction.
defaults:
  check_credentials: true
  check_high_entropy: false
  protected_names: []
  internal_codenames: []

# Per-agent policies (identified by agent name/ID)
agents:
  coding-agent:
    # Protected names for outbound guard
    protected_names: []
    # Credential checking
    check_credentials: true
    disabled_cred_rules: []
    # Capability isolation — what this agent's installed skills may collectively do.
    # allowed_capabilities (allowlist; empty = all allowed) and forbidden_capabilities
    # are enforced by jataayu_check_skillset() at install time. Capability tags:
    # exec, fs_read, fs_write, network_read, network_write, reads_secrets,
    # memory_read, memory_write.
    allowed_capabilities: [fs_read, network_read]
    forbidden_capabilities: [exec]

  prod-agent:
    # Effect-boundary behaviour (see jataayu.guards.effect_boundary).
    mode: observe                  # "enforce" (block) | "observe" (measure, don't block)
    strict_unknown_tools: false    # require approval for untrusted calls to unknown names
    tool_effects:                  # your own tool inventory — overrides the classifier
      jira.create_issue: network
      internal.run_playbook: shell
      db.query: read

  github-bot:
    protected_names: ["Alice Smith", "Bob Jones"]
    # Internal codenames — blocked on every surface. Ships empty; these are yours to supply.
    internal_codenames: ["Bluebird", "Redwood"]
    # To-market product codenames — allowed on github/public, held on social surfaces.
    gtm_codenames: ["Skylark"]
    check_credentials: true

  whatsapp-assistant:
    protected_names: ["Alice", "Bob", "Carol"]
    check_credentials: false

There is deliberately no top-level `surfaces:` block, no per-agent `surface_overrides:`
and no `allowed_surfaces:`. Surface behaviour is a fixed table in
jataayu/surfaces/profiles.py (SURFACE_PROFILES) — the guards read it directly and read
nothing here. Writing any of the three raises at load rather than being ignored.

Guard thresholds (use_llm, llm_threshold, block_threshold) are likewise not
policy-settable: they are constructor/keyword arguments on the guard, and this loader
rejects them rather than parsing values no guard would consult. Both groups may become
policy-settable later; until then the loader says so instead of pretending.

Usage:
    policy = load_policy("jataayu-policy.yml")
    agent_policy = policy.get_agent_policy("github-bot")

    # Capability isolation
    agent_policy.capability_violations(["exec", "fs_read"])

    # Outbound guard config
    privacy_cfg = agent_policy.to_privacy_config()

The outbound privacy keys (protected_names, internal_codenames, gtm_codenames,
check_credentials, disabled_cred_rules, check_high_entropy) are reached from the public
API without loading anything yourself:

    from jataayu import jataayu_check_outbound
    jataayu_check_outbound(draft, surface="discord-channel",
                           policy_file="jataayu-policy.yml", agent="github-bot")
"""

from __future__ import annotations

import difflib
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from jataayu.core.errors import UnknownAgentError
from jataayu.core.normalize import normalize_surface, normalize_tool_name

_logger = logging.getLogger("jataayu")
_SAFE_POLICY_TOKEN = re.compile(r"[a-zA-Z0-9_.:/+-]{1,100}\Z")
_RECOGNIZED_TOP_LEVEL_KEYS = frozenset(
    {
        "version",
        "defaults",
        "agents",
        "ingest_surfaces",
        "global_surface_overrides",
        "sandbox_profiles",
        "credential_policy",
        "artifact_policy",
    }
)

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class AgentPolicy:
    """
    Policy for a specific agent instance.

    Attributes:
        name: Agent identifier.
        protected_names: Names that OutboundGuard must never emit.
        internal_codenames: Internal codenames OutboundGuard must never emit on any surface.
        gtm_codenames: To-market product codenames — allowed on github/public surfaces only.
        check_credentials: Whether OutboundGuard should scan for credentials.
        disabled_cred_rules: Credential rule IDs to disable (e.g. CRED_004).
        check_high_entropy: Enable high-entropy string detection.
        mode: "enforce" (block) or "observe" (measure only — decisions are reported
            but not enforced). Default "enforce".
        tool_effects: Tool name → EffectClass value ("read", "shell", ...). Your own
            tool inventory; overrides the built-in name classifier.
        memory_read: Tool name → bool. Does this tool recall stored memory? Corrects the
            name classifier for the trajectory audit's sleeper-poisoning chain. `false`
            SUPPRESSES recall detection for that tool, so it is set deliberately — a
            non-read `tool_effects` class no longer has that side effect.
        strict_unknown_tools: Require approval for untrusted calls to tool names the
            classifier does not recognize. Default False.

    There is deliberately no `extra` bag. It was a producer with no consumer — written
    at parse time, read by no guard and no test — and its only effect was to make an
    unrecognized key look handled. The loader now refuses such a key; see
    _RECOGNIZED_AGENT_KEYS.
    """

    name: str
    protected_names: list[str] = field(default_factory=list)
    internal_codenames: list[str] = field(default_factory=list)
    gtm_codenames: list[str] = field(default_factory=list)
    check_credentials: bool = True
    disabled_cred_rules: list[str] = field(default_factory=list)
    check_high_entropy: bool = False
    allowed_capabilities: list[str] = field(default_factory=list)
    forbidden_capabilities: list[str] = field(default_factory=list)
    mode: str = "enforce"
    tool_effects: dict[str, str] = field(default_factory=dict)
    # Tool name → bool: does this tool recall stored memory? Declared explicitly because
    # suppressing recall detection must be a deliberate statement. Before 2026-12-15 the only
    # way to say "not a recall" was to give the tool a non-read `tool_effects` class, which
    # silently deleted the hop the audit's sleeper-poisoning chain needs.
    memory_read: dict[str, bool] = field(default_factory=dict)
    strict_unknown_tools: bool = False

    def is_capability_allowed(self, capability: str) -> bool:
        """
        Check if a capability is permitted for this agent (capability isolation).

        A capability is forbidden if it appears in `forbidden_capabilities`, or if
        `allowed_capabilities` is non-empty and does not contain it (allowlist mode).
        """
        if capability in self.forbidden_capabilities:
            return False
        if self.allowed_capabilities:
            return capability in self.allowed_capabilities
        return True

    def capability_violations(self, capabilities) -> list[str]:
        """Return the subset of `capabilities` this agent's policy forbids."""
        return sorted(c for c in set(capabilities) if not self.is_capability_allowed(c))

    def to_privacy_config(self):
        """
        Convert this agent policy to an OutboundGuard PrivacyConfig.

        use_llm / llm_threshold / block_threshold are left at PrivacyConfig's own
        defaults: they are not policy-settable (see _DEAD_KEYS), so there is nothing
        here to carry.

        Returns:
            PrivacyConfig instance configured from this policy.
        """
        from jataayu.guards.outbound import PrivacyConfig

        return PrivacyConfig(
            protected_names=self.protected_names,
            internal_codenames=self.internal_codenames,
            gtm_codenames=self.gtm_codenames,
            check_credentials=self.check_credentials,
            disabled_cred_rules=self.disabled_cred_rules,
            check_high_entropy=self.check_high_entropy,
        )

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "protected_names": self.protected_names,
            "internal_codenames": self.internal_codenames,
            "gtm_codenames": self.gtm_codenames,
            "check_credentials": self.check_credentials,
            "disabled_cred_rules": self.disabled_cred_rules,
            "allowed_capabilities": self.allowed_capabilities,
            "forbidden_capabilities": self.forbidden_capabilities,
            "mode": self.mode,
            "tool_effects": self.tool_effects,
            "memory_read": self.memory_read,
            "strict_unknown_tools": self.strict_unknown_tools,
        }


VALID_MODES = ("enforce", "observe")


_SECTION_NOUNS = {
    "agents": "agent names",
    "defaults": "settings",
    "ingest_surfaces": "ingest surface definitions",
    "sandbox_profiles": "sandbox profile definitions",
    "credential_policy": "credential policy settings",
    "artifact_policy": "artifact policy settings",
}

VALID_SANDBOX_RUNNERS = ("bwrap", "docker", "podman", "systemd-run")
VALID_SANDBOX_NETWORKS = ("none", "allowlist")
VALID_CREDENTIAL_MODES = ("scoped_only", "direct_allowed", "deny")

_RECOGNIZED_SANDBOX_PROFILE_KEYS = frozenset(
    {
        "runner",
        "network",
        "egress_allowlist",
        "env_passthrough",
        "writable_output_dir",
        "stamp_outputs_tainted",
        "readonly_binds",
        "forbid_paths",
        "image",
        "workdir",
    }
)
_RECOGNIZED_CREDENTIAL_POLICY_KEYS = frozenset({"classes", "default_backend"})
_RECOGNIZED_CREDENTIAL_CLASS_KEYS = frozenset(
    {"mode", "allowed_requesters", "max_ttl_seconds", "backend", "description"}
)
_RECOGNIZED_ARTIFACT_POLICY_KEYS = frozenset(
    {
        "cooldown_hours",
        "allow_sdist",
        "require_signed_downloads",
        "require_pinned_packages",
    }
)

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
_SENSITIVE_ENV_RE = re.compile(
    r"(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|PRIVATE|"
    r"AWS_|OPENAI_|ANTHROPIC_|GITHUB_|GH_|NPM_|PYPI_|DOCKER_AUTH|KUBECONFIG|SSH_)",
    re.IGNORECASE,
)
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?\Z")
_OCI_IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{0,255}\Z")
_UNSAFE_MOUNT_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\s,:]")


@dataclass(frozen=True)
class SandboxProfile:
    """Declarative credential-free sandbox profile (PRD v0.6.0 §5.4)."""

    name: str
    runner: str = "bwrap"
    network: str = "none"
    egress_allowlist: tuple[str, ...] = ()
    env_passthrough: tuple[str, ...] = ("PATH", "LANG", "LC_ALL")
    writable_output_dir: Optional[str] = None
    stamp_outputs_tainted: bool = True
    readonly_binds: tuple[str, ...] = ("/usr", "/lib", "/lib64", "/bin")
    forbid_paths: tuple[str, ...] = ("~/.ssh", "~/.aws", "~/.gnupg", "~/.config/gh")
    image: Optional[str] = None
    workdir: str = "/work"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "runner": self.runner,
            "network": self.network,
            "egress_allowlist": list(self.egress_allowlist),
            "env_passthrough": list(self.env_passthrough),
            "stamp_outputs_tainted": self.stamp_outputs_tainted,
            "readonly_binds": list(self.readonly_binds),
            "forbid_paths": list(self.forbid_paths),
            "workdir": self.workdir,
        }
        if self.writable_output_dir is not None:
            d["writable_output_dir"] = self.writable_output_dir
        if self.image is not None:
            d["image"] = self.image
        return d


@dataclass(frozen=True)
class CredentialClassRule:
    """Authorization rule for one named credential class (PRD v0.6.0 §3.6)."""

    name: str
    mode: str = "scoped_only"
    allowed_requesters: tuple[str, ...] = ()
    max_ttl_seconds: int = 900
    backend: Optional[str] = None
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "mode": self.mode,
            "allowed_requesters": list(self.allowed_requesters),
            "max_ttl_seconds": self.max_ttl_seconds,
        }
        if self.backend is not None:
            d["backend"] = self.backend
        if self.description:
            d["description"] = self.description
        return d


@dataclass
class CredentialPolicy:
    """Credential-access policy mapping credential classes to authorization rules."""

    classes: dict[str, CredentialClassRule] = field(default_factory=dict)
    default_backend: Optional[str] = None

    def get_class(self, credential_class: str) -> Optional[CredentialClassRule]:
        return self.classes.get(credential_class)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "classes": {k: v.to_dict() for k, v in sorted(self.classes.items())},
        }
        if self.default_backend is not None:
            d["default_backend"] = self.default_backend
        return d


@dataclass(frozen=True)
class ArtifactPolicy:
    """Global artifact screening defaults (PRD v0.6.0 §3.2–§3.3)."""

    cooldown_hours: float = 72.0
    allow_sdist: bool = False
    require_signed_downloads: bool = False
    require_pinned_packages: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "cooldown_hours": self.cooldown_hours,
            "allow_sdist": self.allow_sdist,
            "require_signed_downloads": self.require_signed_downloads,
            "require_pinned_packages": self.require_pinned_packages,
        }


def _parse_sandbox_profile(name: Any, cfg: Any, where: str) -> SandboxProfile:
    if (
        not isinstance(name, str)
        or not name.strip()
        or not _SAFE_POLICY_TOKEN.fullmatch(name.strip())
    ):
        raise ValueError(f"{where}: sandbox profile name must be token-safe, got {name!r}")
    if not isinstance(cfg, dict):
        raise ValueError(f"{where}: expected a mapping, got {type(cfg).__name__}")
    for key in cfg:
        if key == "name":
            if cfg["name"] != name:
                raise ValueError(f"{where}: name {cfg['name']!r} contradicts key {name!r}")
            continue
        if key not in _RECOGNIZED_SANDBOX_PROFILE_KEYS:
            near = difflib.get_close_matches(
                str(key), sorted(_RECOGNIZED_SANDBOX_PROFILE_KEYS), n=1
            )
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"{where}: unrecognized sandbox profile key {key!r}.{hint} "
                f"Accepted keys: {', '.join(sorted(_RECOGNIZED_SANDBOX_PROFILE_KEYS))}."
            )
    runner = cfg.get("runner", "bwrap")
    if not isinstance(runner, str) or runner not in VALID_SANDBOX_RUNNERS:
        raise ValueError(
            f"{where}: runner must be one of {list(VALID_SANDBOX_RUNNERS)}, got {runner!r}"
        )
    network = cfg.get("network", "none")
    if not isinstance(network, str) or network not in VALID_SANDBOX_NETWORKS:
        raise ValueError(
            f"{where}: network must be one of {list(VALID_SANDBOX_NETWORKS)}, got {network!r}"
        )
    raw_egress = _string_list(cfg.get("egress_allowlist"), where, "egress_allowlist")
    for host in raw_egress:
        if not _HOSTNAME_RE.fullmatch(host.strip()):
            raise ValueError(f"{where}: egress_allowlist entry {host!r} is not a valid hostname")
    if network == "allowlist" and not raw_egress:
        raise ValueError(f"{where}: network='allowlist' requires a non-empty egress_allowlist")
    if network == "none" and raw_egress:
        raise ValueError(f"{where}: network='none' contradicts non-empty egress_allowlist")

    if "env_passthrough" in cfg:
        env_pass = _string_list(cfg.get("env_passthrough"), where, "env_passthrough")
    else:
        env_pass = ["PATH", "LANG", "LC_ALL"]
    for var in env_pass:
        if not _ENV_NAME_RE.fullmatch(var):
            raise ValueError(f"{where}: env_passthrough entry {var!r} is not a valid env var name")
        if _SENSITIVE_ENV_RE.search(var):
            raise ValueError(
                f"{where}: env_passthrough cannot forward credential-like env var {var!r} "
                f"into a sandbox profile (PRD §3.5)"
            )

    writable_output_dir = cfg.get("writable_output_dir")
    if writable_output_dir is not None:
        if (
            not isinstance(writable_output_dir, str)
            or not writable_output_dir.strip()
            or writable_output_dir.strip().startswith("-")
            or _UNSAFE_MOUNT_CHARS_RE.search(writable_output_dir.strip())
        ):
            raise ValueError(
                f"{where}: writable_output_dir must be a safe path without whitespace, ':', ',', or leading '-'"
            )
        writable_output_dir = writable_output_dir.strip()

    stamp_outputs_tainted = (
        require_bool(cfg["stamp_outputs_tainted"], where, "stamp_outputs_tainted")
        if "stamp_outputs_tainted" in cfg
        else True
    )
    if "readonly_binds" in cfg:
        readonly_binds = _string_list(cfg.get("readonly_binds"), where, "readonly_binds")
    else:
        readonly_binds = ["/usr", "/lib", "/lib64", "/bin"]
    for ro in readonly_binds:
        if (
            not ro
            or ro.startswith("-")
            or not (ro.startswith("/") or ro.startswith("~/"))
            or _UNSAFE_MOUNT_CHARS_RE.search(ro)
        ):
            raise ValueError(
                f"{where}: readonly_binds entry {ro!r} must be an absolute path without whitespace, ':', ',', or leading '-'"
            )

    if "forbid_paths" in cfg:
        forbid_paths = _string_list(cfg.get("forbid_paths"), where, "forbid_paths")
        if not forbid_paths:
            raise ValueError(
                f"{where}: forbid_paths cannot be empty — credential directories must remain protected"
            )
    else:
        forbid_paths = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.config/gh"]
    for fb in forbid_paths:
        if not fb or fb.startswith("-") or _UNSAFE_MOUNT_CHARS_RE.search(fb):
            raise ValueError(
                f"{where}: forbid_paths entry {fb!r} must be a safe path without whitespace, ':', ',', or leading '-'"
            )

    image = cfg.get("image")
    if image is not None:
        if not isinstance(image, str) or not _OCI_IMAGE_RE.fullmatch(image.strip()):
            raise ValueError(
                f"{where}: image must be a valid OCI image reference not starting with '-', got {image!r}"
            )
        image = image.strip()
    if runner in ("docker", "podman") and not image:
        raise ValueError(f"{where}: runner={runner!r} requires a non-empty `image`")

    workdir = cfg.get("workdir", "/work")
    if (
        not isinstance(workdir, str)
        or not workdir.startswith("/")
        or _UNSAFE_MOUNT_CHARS_RE.search(workdir)
    ):
        raise ValueError(
            f"{where}: workdir must be a safe absolute path starting with '/', got {workdir!r}"
        )

    return SandboxProfile(
        name=name.strip(),
        runner=runner,
        network=network,
        egress_allowlist=tuple(h.strip() for h in raw_egress),
        env_passthrough=tuple(env_pass),
        writable_output_dir=writable_output_dir,
        stamp_outputs_tainted=stamp_outputs_tainted,
        readonly_binds=tuple(readonly_binds),
        forbid_paths=tuple(forbid_paths),
        image=image,
        workdir=workdir,
    )


def _parse_credential_policy(raw: Any, where: str) -> CredentialPolicy:
    if raw is None or raw == {}:
        return CredentialPolicy()
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: expected a mapping, got {type(raw).__name__}")
    for key in raw:
        if key not in _RECOGNIZED_CREDENTIAL_POLICY_KEYS:
            near = difflib.get_close_matches(
                str(key), sorted(_RECOGNIZED_CREDENTIAL_POLICY_KEYS), n=1
            )
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"{where}: unrecognized credential_policy key {key!r}.{hint} "
                f"Accepted keys: {', '.join(sorted(_RECOGNIZED_CREDENTIAL_POLICY_KEYS))}."
            )
    default_backend = raw.get("default_backend")
    if default_backend is not None:
        if not isinstance(default_backend, str) or not _SAFE_POLICY_TOKEN.fullmatch(
            default_backend.strip()
        ):
            raise ValueError(
                f"{where}: default_backend must be a token-safe string, got {default_backend!r}"
            )
        default_backend = default_backend.strip()

    raw_classes = raw.get("classes") or {}
    if not isinstance(raw_classes, dict):
        raise ValueError(f"{where}.classes: expected a mapping, got {type(raw_classes).__name__}")
    classes: dict[str, CredentialClassRule] = {}
    for cls_name, cfg in raw_classes.items():
        cwhere = f"{where}.classes.{cls_name}"
        if (
            not isinstance(cls_name, str)
            or not cls_name.strip()
            or not _SAFE_POLICY_TOKEN.fullmatch(cls_name.strip())
        ):
            raise ValueError(
                f"{cwhere}: credential class name must be token-safe, got {cls_name!r}"
            )
        if not isinstance(cfg, dict):
            raise ValueError(f"{cwhere}: expected a mapping, got {type(cfg).__name__}")
        for k in cfg:
            if k == "name":
                if cfg["name"] != cls_name:
                    raise ValueError(f"{cwhere}: name {cfg['name']!r} contradicts key {cls_name!r}")
                continue
            if k not in _RECOGNIZED_CREDENTIAL_CLASS_KEYS:
                near = difflib.get_close_matches(
                    str(k), sorted(_RECOGNIZED_CREDENTIAL_CLASS_KEYS), n=1
                )
                hint = f" Did you mean {near[0]!r}?" if near else ""
                raise ValueError(
                    f"{cwhere}: unrecognized key {k!r}.{hint} "
                    f"Accepted keys: {', '.join(sorted(_RECOGNIZED_CREDENTIAL_CLASS_KEYS))}."
                )
        mode = cfg.get("mode", "scoped_only")
        if not isinstance(mode, str) or mode not in VALID_CREDENTIAL_MODES:
            raise ValueError(
                f"{cwhere}: mode must be one of {list(VALID_CREDENTIAL_MODES)}, got {mode!r}"
            )
        allowed = _string_list(cfg.get("allowed_requesters"), cwhere, "allowed_requesters")
        for req in allowed:
            if not _SAFE_POLICY_TOKEN.fullmatch(req):
                raise ValueError(f"{cwhere}: allowed_requesters entry {req!r} must be token-safe")
        ttl = cfg.get("max_ttl_seconds", 900)
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0 or ttl > 86400:
            raise ValueError(f"{cwhere}: max_ttl_seconds must be an int in [1, 86400], got {ttl!r}")
        backend = cfg.get("backend", default_backend)
        if backend is not None:
            if not isinstance(backend, str) or not _SAFE_POLICY_TOKEN.fullmatch(backend.strip()):
                raise ValueError(f"{cwhere}: backend must be token-safe, got {backend!r}")
            backend = backend.strip()
        desc = cfg.get("description", "")
        if not isinstance(desc, str):
            raise ValueError(f"{cwhere}: description must be a string")
        norm_cls = cls_name.strip()
        if norm_cls in classes:
            raise ValueError(f"{where}.classes: duplicate credential class name {norm_cls!r}")
        classes[norm_cls] = CredentialClassRule(
            name=norm_cls,
            mode=mode,
            allowed_requesters=tuple(allowed),
            max_ttl_seconds=ttl,
            backend=backend,
            description=desc,
        )
    return CredentialPolicy(classes=classes, default_backend=default_backend)


def _parse_artifact_policy(raw: Any, where: str) -> ArtifactPolicy:
    if raw is None or raw == {}:
        return ArtifactPolicy()
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: expected a mapping, got {type(raw).__name__}")
    for key in raw:
        if key not in _RECOGNIZED_ARTIFACT_POLICY_KEYS:
            near = difflib.get_close_matches(
                str(key), sorted(_RECOGNIZED_ARTIFACT_POLICY_KEYS), n=1
            )
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"{where}: unrecognized artifact_policy key {key!r}.{hint} "
                f"Accepted keys: {', '.join(sorted(_RECOGNIZED_ARTIFACT_POLICY_KEYS))}."
            )
    import math

    cd = raw.get("cooldown_hours", 72.0)
    if (
        isinstance(cd, bool)
        or not isinstance(cd, (int, float))
        or not math.isfinite(float(cd))
        or not (0.0 <= float(cd) <= 8760.0)
    ):
        raise ValueError(
            f"{where}: cooldown_hours must be a finite number in [0, 8760], got {cd!r}"
        )
    allow_sdist = (
        require_bool(raw["allow_sdist"], where, "allow_sdist") if "allow_sdist" in raw else False
    )
    req_sig = (
        require_bool(raw["require_signed_downloads"], where, "require_signed_downloads")
        if "require_signed_downloads" in raw
        else False
    )
    req_pin = (
        require_bool(raw["require_pinned_packages"], where, "require_pinned_packages")
        if "require_pinned_packages" in raw
        else False
    )
    return ArtifactPolicy(
        cooldown_hours=float(cd),
        allow_sdist=allow_sdist,
        require_signed_downloads=req_sig,
        require_pinned_packages=req_pin,
    )


VALID_INGEST_THRESHOLDS = ("LOW", "MEDIUM", "HIGH")
VALID_MEDIUM_ACTIONS = ("quarantine", "sanitize_and_pass", "pass_with_stamp")
_RECOGNIZED_INGEST_SURFACE_KEYS = frozenset(
    {
        "risk_multiplier",
        "quarantine_threshold",
        "medium_action",
        "project",
        "description",
        "data_only_ci_cap",
    }
)


@dataclass
class IngestSurfacePolicy:
    """Policy-defined ingest surface configuration (v0.5.1).

    Consumed directly by `jataayu_screen_ingest`, `jataayu_sanitize_ingest`,
    `jataayu_is_steering_eligible`, `ingest_policy_version`, and `jataayu ingest
    --policy ...` so operators can declare custom ingest surfaces in
    `jataayu-policy.yml` without modifying Jataayu's built-in profile table.
    """

    name: str
    risk_multiplier: float = 1.0
    quarantine_threshold: str = "HIGH"
    medium_action: str = "pass_with_stamp"
    project: Optional[str] = None
    description: str = ""
    data_only_ci_cap: bool = False

    def to_profile_dict(self) -> dict[str, Any]:
        profile: dict[str, Any] = {
            "trust_level": "low",
            "description": self.description or f"Policy-defined ingest surface {self.name!r}",
            "inbound_strict": True,
            "outbound_strict": False,
            "risk_multiplier": self.risk_multiplier,
            "quarantine_threshold": self.quarantine_threshold,
            "medium_action": self.medium_action,
            "data_only_ci_cap": self.data_only_ci_cap,
        }
        if self.project is not None:
            profile["project"] = self.project
        return profile

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "risk_multiplier": self.risk_multiplier,
            "quarantine_threshold": self.quarantine_threshold,
            "medium_action": self.medium_action,
            "data_only_ci_cap": self.data_only_ci_cap,
        }
        if self.project is not None:
            d["project"] = self.project
        if self.description:
            d["description"] = self.description
        return d


def _reject_unknown_top_level_keys(raw: dict, where: str = "") -> None:
    """Reject unknown top-level policy keys (e.g. typo `ingest_surface:`)."""
    prefix = f"{where}: " if where else ""
    for key in raw:
        if key == "surfaces":
            continue  # handled by _reject_surfaces_block with its dedicated guidance
        if key == "global_surface_overrides":
            if raw[key] not in (None, {}):
                raise ValueError(
                    f"{prefix}global_surface_overrides: built-in surface overrides are not "
                    f"supported; declare custom ingest surfaces under `ingest_surfaces:` instead."
                )
            continue
        if key not in _RECOGNIZED_TOP_LEVEL_KEYS:
            valid = sorted(_RECOGNIZED_TOP_LEVEL_KEYS - {"global_surface_overrides"})
            near = difflib.get_close_matches(str(key), valid, n=1)
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"{prefix}{key!r}: unrecognized top-level policy key.{hint} "
                f"Accepted sections: {', '.join(valid)}."
            )


def _parse_ingest_surface(name: Any, cfg: Any, where: str) -> IngestSurfacePolicy:
    """Validate and parse one entry under top-level `ingest_surfaces:`."""
    from jataayu.surfaces.profiles import SURFACE_PROFILES

    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{where}: ingest surface name must be a non-empty string, got {name!r}")
    stripped_name = name.strip()
    if not _SAFE_POLICY_TOKEN.fullmatch(stripped_name):
        raise ValueError(
            f"{where}: ingest surface name {name!r} must match [a-zA-Z0-9_.:/+-]{{1,100}} "
            f"so it stays token-safe in stamps and observability receipts"
        )
    builtin_norms = {normalize_surface(k) for k in SURFACE_PROFILES}
    if normalize_surface(stripped_name) in builtin_norms:
        raise ValueError(
            f"{where}: cannot redefine built-in surface {stripped_name!r} in ingest_surfaces — "
            f"built-in profiles in jataayu/surfaces/profiles.py are immutable so a policy file "
            f"cannot silently weaken a built-in surface; choose a distinct custom surface name."
        )
    if not isinstance(cfg, dict):
        raise ValueError(
            f"{where}: expected a mapping of ingest surface settings, got {type(cfg).__name__}"
        )

    for key in cfg:
        if key == "name":
            if cfg["name"] != name:
                raise ValueError(
                    f"{where}: name: {cfg['name']!r} contradicts surface block key {name!r}"
                )
            continue
        if key not in _RECOGNIZED_INGEST_SURFACE_KEYS:
            near = difflib.get_close_matches(str(key), sorted(_RECOGNIZED_INGEST_SURFACE_KEYS), n=1)
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"{where}: {key!r}: unrecognized ingest surface key.{hint} "
                f"Accepted keys: {', '.join(sorted(_RECOGNIZED_INGEST_SURFACE_KEYS))}."
            )

    raw_mult = cfg.get("risk_multiplier", 1.0)
    if (
        isinstance(raw_mult, bool)
        or not isinstance(raw_mult, (int, float))
        or not (0.0 < float(raw_mult) <= 5.0)
    ):
        raise ValueError(
            f"{where}: risk_multiplier must be a number in (0.0, 5.0], got {raw_mult!r}"
        )
    risk_multiplier = float(raw_mult)

    threshold = cfg.get("quarantine_threshold", "HIGH")
    if not isinstance(threshold, str) or threshold not in VALID_INGEST_THRESHOLDS:
        raise ValueError(
            f"{where}: quarantine_threshold must be one of {list(VALID_INGEST_THRESHOLDS)}, "
            f"got {threshold!r}"
        )

    if "medium_action" in cfg:
        medium_action = cfg["medium_action"]
        if not isinstance(medium_action, str) or medium_action not in VALID_MEDIUM_ACTIONS:
            raise ValueError(
                f"{where}: medium_action must be one of {list(VALID_MEDIUM_ACTIONS)}, "
                f"got {medium_action!r}"
            )
        if threshold in ("LOW", "MEDIUM") and medium_action != "quarantine":
            raise ValueError(
                f"{where}: medium_action={medium_action!r} contradicts "
                f"quarantine_threshold={threshold!r} (MEDIUM items are already quarantined; "
                f"set medium_action: quarantine or raise quarantine_threshold to HIGH)"
            )
    else:
        medium_action = "quarantine" if threshold in ("LOW", "MEDIUM") else "pass_with_stamp"

    project = cfg.get("project")
    if project is not None:
        if not isinstance(project, str) or not project.strip():
            raise ValueError(f"{where}: project must be a non-empty string, got {project!r}")
        if not _SAFE_POLICY_TOKEN.fullmatch(project.strip()):
            raise ValueError(
                f"{where}: project {project!r} must match [a-zA-Z0-9_.:/+-]{{1,100}} "
                f"so it stays token-safe in observability receipts"
            )

    description = cfg.get("description", "")
    if not isinstance(description, str):
        raise ValueError(f"{where}: description must be a string, got {type(description).__name__}")

    data_only_ci_cap = (
        require_bool(cfg["data_only_ci_cap"], where, "data_only_ci_cap")
        if "data_only_ci_cap" in cfg
        else False
    )

    return IngestSurfacePolicy(
        name=stripped_name,
        risk_multiplier=risk_multiplier,
        quarantine_threshold=threshold,
        medium_action=medium_action,
        project=project.strip() if project is not None else None,
        description=description,
        data_only_ci_cap=data_only_ci_cap,
    )


def _reject_surfaces_block(raw: dict, where: str = "") -> None:
    """Reject a `surfaces:` block rather than parsing one nothing reads.

    The block was documented and parsed into Policy.global_surface_overrides, but no
    guard ever consulted it: InboundGuard resolves a surface through
    JataayuEngine.get_surface_profile(), which reads the fixed SURFACE_PROFILES table
    directly. A user could set risk_multiplier: 0.001 on github-issue, load clean, and
    change nothing. Failing at load is the same posture the rest of this loader takes.
    """
    if "surfaces" in raw:
        prefix = f"{where}: " if where else ""
        raise ValueError(
            f"{prefix}surfaces: surface profiles are not policy-tunable. They are a "
            f"fixed table in jataayu/surfaces/profiles.py (SURFACE_PROFILES), which is "
            f"the only thing the guards read — a `surfaces:` block here would be "
            f"silently ignored. Remove it. Per-surface tuning may become "
            f"policy-configurable later."
        )


class _DuplicatePolicyKey(ValueError):
    """A policy file defined the same mapping key twice.

    Its own class so `_load_yaml`'s broad `except Exception` can re-raise it with the
    file name attached instead of flattening it into "Failed to parse policy file".
    """


def _no_duplicate_pairs(pairs: list[tuple[Any, Any]]) -> dict:
    """Build a dict from key/value pairs, refusing a repeated key.

    Both YAML and JSON resolve a duplicate mapping key by last-wins, silently. In a
    security policy that silence is the whole problem: `forbidden_capabilities: [exec]`
    followed by `forbidden_capabilities: []` in the same block parses clean and drops
    the ban, and nothing in the loaded Policy records that a line was discarded.

    from_dir() already logs a WARNING when one *file* replaces another file's agent
    entry, on the stated principle that a complete replacement is never silent. A
    duplicate key inside a single file performs the identical replacement, so it gets
    the same treatment — raised rather than warned, because unlike the cross-file case
    there is no legitimate overlay pattern it could be expressing.
    """
    seen: dict[Any, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicatePolicyKey(
                f"{key!r} is defined more than once in the same block. YAML and JSON "
                f"both resolve this by keeping only the last value, so the earlier "
                f"one — and any security setting it carried — would be dropped "
                f"without warning. Remove the duplicate, or merge the two blocks."
            )
        seen[key] = value
    return seen


def _make_unique_key_loader() -> type:
    """Build a SafeLoader subclass that rejects duplicate mapping keys.

    Deferred to call time because PyYAML is an optional dependency: importing it at
    module scope would break the JSON fallback path _load_yaml() exists to provide.
    """
    import yaml  # type: ignore[import]

    class _UniqueKeySafeLoader(yaml.SafeLoader):
        # Merge-key tag. A `<<:` pair is an instruction, not a key, and flatten_mapping()
        # replaces it with the referenced mapping's pairs.
        _MERGE_TAG = "tag:yaml.org,2002:merge"

        # Tag PyYAML resolves a bare `=` key to. It has no SafeConstructor entry, so
        # construct_object() raises on it; flatten_mapping() is what normally rewrites the
        # tag to a plain string first. The duplicate check runs before that, so it has to
        # do the same normalization itself or a bare `=` becomes a parse error.
        _VALUE_TAG = "tag:yaml.org,2002:value"

        def _key_of(self, key_node, deep):  # type: ignore[no-untyped-def]
            """The comparable form of a key node, without tripping on the `=` tag."""
            if key_node.tag == self._VALUE_TAG:
                return key_node.value
            return self.construct_object(key_node, deep=deep)

        def _check_own_keys(self, node, deep):  # type: ignore[no-untyped-def]
            """Reject a key written twice in this mapping, and in anything it merges in.

            Each merge operand is a mapping a human wrote, so a key repeated *inside* one
            is the same authoring mistake as a key repeated in the containing block —
            and it is invisible from the outside. flatten_mapping() copies an operand's
            pairs into the parent without ever constructing it, so `construct_mapping` is
            never called on the operand and its own duplicates are never seen. That is
            how `<<: {forbidden_capabilities: [exec], forbidden_capabilities: []}` dropped
            a capability ban while loading clean through the very check added to stop
            exactly that. Descend explicitly.

            Merge operands are checked INDEPENDENTLY of the parent, never pooled with it:
            an operand supplying `mode` and the parent overriding `mode` is the normal
            merge, and YAML's own precedence (explicit wins over merged) resolves it.
            Pooling them would reject that, which is the regression the pre-flatten check
            was ordered this way to avoid in the first place.
            """
            own_keys = []
            for key_node, value_node in node.value:
                if key_node.tag == self._MERGE_TAG:
                    # `<<: *a` is one mapping; `<<: [*a, *b]` is a sequence of them.
                    operands = (
                        value_node.value
                        if isinstance(value_node, yaml.nodes.SequenceNode)
                        else [value_node]
                    )
                    for operand in operands:
                        if isinstance(operand, yaml.nodes.MappingNode):
                            self._check_own_keys(operand, deep)
                    continue
                own_keys.append(self._key_of(key_node, deep))
            _no_duplicate_pairs([(key, None) for key in own_keys])

        def construct_mapping(self, node, deep=False):  # type: ignore[no-untyped-def]
            # Check the node's OWN keys, BEFORE flatten_mapping() runs.
            #
            # Order matters in both directions here. Checking after the flatten would
            # reject `<<: *base` plus an explicit override of one of base's keys — the
            # normal use of a merge key (`mode: observe` over the base's
            # `mode: enforce`), which works today and must keep working: after
            # flattening, the override and the merged-in value are two pairs with the
            # same key. Checking before it, and skipping the `<<` pairs themselves,
            # leaves exactly the duplicates a human wrote twice in one block. YAML's
            # own merge semantics (explicit key wins over merged) are then applied by
            # the parent, unchanged.
            #
            # "Skipping the `<<` pairs" means not pooling an operand's keys with the
            # parent's — not declining to look inside the operand at all; see
            # _check_own_keys.
            self._check_own_keys(node, deep)
            return super().construct_mapping(node, deep=deep)

    return _UniqueKeySafeLoader


class _LazyUniqueKeyLoader:
    """Stands in for the loader class until PyYAML is known to be importable."""

    _cached: Optional[type] = None

    def __call__(self, stream):  # type: ignore[no-untyped-def]
        if _LazyUniqueKeyLoader._cached is None:
            _LazyUniqueKeyLoader._cached = _make_unique_key_loader()
        return _LazyUniqueKeyLoader._cached(stream)


_UniqueKeyLoader = _LazyUniqueKeyLoader()


# Keys this format used to accept, parse into AgentPolicy, and hand to no guard.
#
# Each was documented in the example file and reachable on the dataclass, so a user who
# wrote `block_threshold: 0.3` believed they had tightened a security threshold. Nothing
# read it: the outbound path pins its thresholds in jataayu/api.py::_outbound_config, the
# inbound path resolves a surface through the fixed SURFACE_PROFILES table, and no guard
# ever consulted allowed_surfaces or surface_overrides at all. Accepting a key silently is
# strictly worse than refusing it — the refusal is at least visible. Values are the
# actionable half of the message; _DEAD_KEY_SUFFIX carries the rest.
_DEAD_KEYS = {
    "block_threshold": (
        "the block threshold is a constructor argument on the guard, not policy: "
        "OutboundGuard(PrivacyConfig(block_threshold=...)), "
        "SkillVetGuard(block_threshold=...), MCPGateway(block_threshold=...). "
        "jataayu_check_outbound() pins its own and would ignore this value"
    ),
    "llm_threshold": (
        "the LLM escalation threshold is a constructor argument on the guard, not "
        "policy: InboundGuard(llm_threshold=...), "
        "OutboundGuard(PrivacyConfig(llm_threshold=...)), MCPGateway(llm_threshold=...)"
    ),
    "use_llm": (
        "the LLM slow path is a keyword argument at the call site, not policy: "
        "jataayu_check_inbound(..., use_llm=True), jataayu_check_outbound(..., "
        "use_llm=True), or InboundGuard(use_llm=...). A policy file must not be able to "
        "switch on a network call"
    ),
    "allowed_surfaces": (
        "no guard reads a per-agent surface allowlist. Surface behaviour comes from the "
        "fixed table in jataayu/surfaces/profiles.py (SURFACE_PROFILES). Gate on the "
        "surface at your own call site, or use allowed_capabilities / "
        "forbidden_capabilities, which jataayu_check_skillset() and "
        "jataayu_authorize_action() do enforce"
    ),
    "surface_overrides": (
        "per-surface tuning is not policy-settable. Its threshold keys "
        "(block_threshold, llm_threshold, use_llm) are constructor arguments on the "
        "guard, and its profile keys (trust_level, inbound_strict, outbound_strict, "
        "risk_multiplier) are the fixed table in jataayu/surfaces/profiles.py"
    ),
}

_DEAD_KEY_SUFFIX = (
    "Remove the key. It may become policy-settable later; until then the loader raises "
    "rather than accept a value no guard reads."
)


# Every key an agent block (and, by inheritance, a `defaults:` block) accepts. This is
# the complement of _DEAD_KEYS and the thing that makes the module docstring's "the
# format accepts nothing else that a guard does not read" true for ALL keys rather than
# for the five hand-listed ones.
#
# _DEAD_KEYS covers keys that USED to parse and are now refused with a specific pointer
# at their real source of truth. It cannot cover a key nobody thought of — a typo. A
# near-miss of a security key is the dangerous case: `forbidden_capabilties: [shell]`,
# one dropped `i`, used to load clean and leave forbidden_capabilities == [], so an
# operator who had written a shell prohibition got no prohibition, no exception, no
# warning and no audit trace (policy_fingerprint is built from parsed fields, so a key
# that never parsed cannot appear in it). Three of the four measured typos failed OPEN.
#
# Kept as a module constant rather than inlined at the parse site so the completeness
# test can pin it against the dataclass: a field added to AgentPolicy without a row here
# would be rejected as unknown, which is the opposite failure and just as silent.
_RECOGNIZED_AGENT_KEYS = frozenset(
    {
        "protected_names",
        "internal_codenames",
        "gtm_codenames",
        "check_credentials",
        "disabled_cred_rules",
        "check_high_entropy",
        "allowed_capabilities",
        "forbidden_capabilities",
        "mode",
        "tool_effects",
        "strict_unknown_tools",
        "memory_read",
    }
)


def _reject_dead_keys(cfg: dict, where: str, *, agent_name: str | None = None) -> None:
    """Reject any key no guard reads: the five with a known replacement, and the rest.

    Two classes, one posture. A key in _DEAD_KEYS gets its specific message naming the
    constructor argument or table that replaced it. Any other unrecognized key is a typo
    or an invention, and is refused with the nearest recognized key named — the loader
    already holds the recognized set, so it can say `forbidden_capabilties` →
    `forbidden_capabilities` rather than only that something is wrong.

    Accepting an unknown key silently is strictly worse than refusing it: the refusal is
    at least visible, and the operator who typo'd a denylist key believes a prohibition
    is in force that was never parsed.

    `name` is the one key that is neither: it is not a setting a guard reads, but it IS
    what AgentPolicy.to_dict() emits to identify the agent, so refusing it outright makes
    this library's own export unloadable — Policy.to_dict() -> YAML -> load_policy() is a
    documented boundary, and get_agent_policy() runs a dict back through _parse_agent().
    A round trip must survive. It is accepted ONLY in an agent block, and only where it
    repeats that block's own key: a value CONTRADICTING the key is refused, because
    silently preferring one of two disagreeing names would attach a policy to an agent the
    file does not name — the same enforcement-you-did-not-write failure the rest of this
    function exists to prevent.

    `agent_name` is keyword-only and has no usable default on purpose. The `defaults:`
    block calls this with none, and a `name:` there names nobody — defaults apply to every
    agent — so it must keep being refused as unrecognized. Inferring "agent block" from
    the absence of a name would make that hole reopen silently, which is how the key got
    missed in the first place.
    """
    for key in cfg:
        if key in _DEAD_KEYS:
            raise ValueError(f"{where}: {key}: {_DEAD_KEYS[key]}. {_DEAD_KEY_SUFFIX}")
        if key == "name" and agent_name is not None:
            declared = cfg["name"]
            if declared != agent_name:
                raise ValueError(
                    f"{where}: name: {declared!r} contradicts the agent block's own key "
                    f"{agent_name!r}. The block key is the agent's identity; a `name:` "
                    f"inside it is accepted only when it repeats that key, because "
                    f"preferring either one would bind this policy to an agent the file "
                    f"does not name."
                )
            continue
        if key not in _RECOGNIZED_AGENT_KEYS:
            near = difflib.get_close_matches(str(key), sorted(_RECOGNIZED_AGENT_KEYS), n=1)
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"{where}: {key!r}: no guard reads this key, so the loader refuses it "
                f"rather than parse a value nothing would enforce.{hint} "
                f"Accepted keys: {', '.join(sorted(_RECOGNIZED_AGENT_KEYS))}."
            )


# The only `version:` this loader understands. An unknown version means the file was
# written against a format this build does not implement, and every key in it is a guess
# — which is the same silent-no-op failure _DEAD_KEYS exists to prevent, one level up.
SUPPORTED_POLICY_VERSIONS = (1,)


def _parse_version(raw: dict, where: str = "") -> int:
    """Validate `version:`, which used to be stored and never compared to anything."""
    version = raw.get("version", 1)
    # bool is an int subclass and 1.0 == 1, so neither `version: true` nor `version: 1.0`
    # may pass on equality alone.
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version not in SUPPORTED_POLICY_VERSIONS
    ):
        prefix = f"{where}: " if where else ""
        raise ValueError(
            f"{prefix}version: unsupported policy version {version!r} — this build understands "
            f"{list(SUPPORTED_POLICY_VERSIONS)}. Upgrade Jataayu, or write "
            f"`version: {SUPPORTED_POLICY_VERSIONS[-1]}`."
        )
    return version


def _mapping_section(raw: dict, key: str, where: str = "") -> dict:
    """The body of a top-level policy section, checked to be a mapping.

    An empty body (`agents:` with nothing under it) parses as None, not {}.

    from_dir() merges `agents:`/`surfaces:` out of every file BEFORE from_dict() ever
    sees them, so a check that lives only in from_dict() cannot cover the from_dir path.
    Both entry points route through here for exactly that reason: this is the third
    review round to find these two loaders diverging on the same section keys.
    """
    value = raw.get(key) or {}
    if not isinstance(value, dict):
        prefix = f"{where}: " if where else ""
        raise ValueError(
            f"{prefix}{key}: expected a mapping of {_SECTION_NOUNS[key]}, got "
            f"{type(value).__name__}"
        )
    return value


def require_bool(value: Any, where: str, key: str) -> bool:
    """Reject a non-bool where a bool is required, rather than coercing it.

    bool("false") is True, so a quoted YAML scalar turns the switch ON. For
    strict_unknown_tools that fails CLOSED (more approval gating than was asked for —
    surprising, not dangerous); for capture_content it fails OPEN, recording tool
    params the operator asked it not to keep. Either way the config silently means
    something other than what was written, which is what this loader exists to prevent.

    int is rejected too: `strict_unknown_tools: 1` is not a bool, and accepting it
    reopens the same guess-what-they-meant hole one type over.
    """
    if not isinstance(value, bool):
        raise ValueError(
            f"{where}: {key} must be true or false, got {type(value).__name__} {value!r}"
        )
    return value


def _string_list(value: Any, where: str, key: str) -> list[str]:
    """Coerce a policy list field to a fresh list of str, rejecting a bare scalar.

    `forbidden_capabilities: exec` is a YAML scalar, and list("exec") is
    ['e','x','e','c'] — which forbids nothing and fails OPEN. Rejecting at parse
    is the only place that catches it; by the time it reaches
    is_capability_allowed() it is indistinguishable from an empty policy.

    Elements are checked for the same reason one level down: `[1, 2]` clears the
    container check, but every consumer compares against a str, so it matches nothing.
    Note YAML 1.1 folds `[on, off]` to booleans, which is exactly this case.

    The returned list is always a copy: to_dict() and to_privacy_config() hand these
    lists out past the module boundary, so an aliased `defaults:` list lets one
    caller's mutation poison every agent.
    """
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(
            f"{where}: {key} must be a list, got {type(value).__name__} {value!r} — "
            f"write it as a YAML sequence (e.g. {key}: [{value!r}])"
        )
    items = list(value)
    for item in items:
        if not isinstance(item, str):
            raise ValueError(
                f"{where}: {key} entries must be strings, got "
                f'{type(item).__name__} {item!r} — quote it (e.g. {key}: ["{item}"])'
            )
    return items


# Every list field an agent block inherits from `defaults:`. get_agent_policy()'s
# unknown-agent fallback and _parse_agent() both resolve these, so the defaults block
# is a config path in its own right and is validated at parse time.
#
# EVERY list field in _parse_agent is on this tuple, and every bool field is on the one
# below. That is the rule, not a coincidence: `protected_names` and `disabled_cred_rules`
# were resolved off the agent block alone while the docs, the example file and the sibling
# keys in the same `defaults:` block all said otherwise, so a roster written in `defaults:`
# reached the wire unredacted. Adding a field here is part of adding it to _parse_agent.
_INHERITED_LIST_KEYS = (
    "allowed_capabilities",
    "forbidden_capabilities",
    "internal_codenames",
    "gtm_codenames",
    "protected_names",
    "disabled_cred_rules",
)

# Every bool field an agent block inherits from `defaults:`. All of them go through
# require_bool on both paths — `check_credentials: 0` silently switching off the whole
# credential scan is the exact coercion this loader exists to reject.
_INHERITED_BOOL_KEYS = (
    "strict_unknown_tools",
    "check_credentials",
    "check_high_entropy",
)


def _validate_effect_fields(
    mode: Any, tool_effects: Any, where: str, mode_where: Optional[str] = None
) -> None:
    """Reject an unparseable mode / tool_effects block, naming the offending key.

    This is a trust boundary: `mode: obseve` silently enforcing, or
    `tool_effects: {x: shel}` silently ignored, is how a security config fails open.

    `where` names the block `tool_effects` came from. `mode_where` names the block that
    supplied `mode`, which since tool_effects began inheriting per key is not always the
    same one: a single call can be checking `defaults:`' inventory against an agent's
    own `mode`. It defaults to `where` so existing single-block callers are unchanged.
    """
    from jataayu.guards.effect_boundary import EffectClass

    if mode not in VALID_MODES:
        raise ValueError(
            f"{mode_where or where}: invalid mode {mode!r} — expected one of {list(VALID_MODES)}"
        )
    if not isinstance(tool_effects, dict):
        raise ValueError(
            f"{where}: tool_effects must be a mapping, got {type(tool_effects).__name__}"
        )
    # 'none' is excluded: mapping a tool to EffectClass.NONE bypasses all provenance-based
    # denials and forbidden_capabilities checks (no capability tag, not in any effect set).
    valid = {e.value for e in EffectClass if e is not EffectClass.NONE}
    for tool, effect in tool_effects.items():
        if effect not in valid:
            raise ValueError(
                f"{where}: tool_effects[{tool!r}] has invalid effect {effect!r} — "
                f"expected one of {sorted(valid)}"
            )


def _validate_memory_read(raw: Any, where: str) -> dict[str, tuple[bool, str]]:
    """Validate one block's `memory_read:` map, keyed for a canonical-name merge.

    Module-level, and called from `_validate_defaults` as well as `_parse_agent`, because a
    validator that runs only while parsing a named agent does not run at all for a
    defaults-only policy: the file loads clean and `get_agent_policy()` raises on the first
    authorization request instead, which is the fail-late shape `_validate_defaults` exists
    to prevent for every other field.

    Collisions are detected and entries are merged on the CANONICAL name, for the same reason
    `_validate_effect_fields` runs before the per-key merge: `EffectBoundary` normalizes
    `memory_read` names and rejects two entries that collapse to one canonical name. Merging
    two blocks on their raw keys hands it `{"CRM.Lookup": True, "crm.lookup": False}` — one
    declaration from each block, no collision inside either one — and the boundary cannot tell
    that apart from a genuine ambiguity, so it rejects the policy and every authorization
    request for that agent raises. An agent override that differs only in case is not
    ambiguous; it is the documented way to override. A canonical merge key makes `dict.update()`
    resolve it as agent-over-default precedence, and keeps the boundary's collision check
    meaningful for the case it is actually about: two entries in the SAME block that silently
    discard one declaration.

    Each canonical key carries `(flag, original_spelling)` so the caller can key the merge
    canonically and then restore the operator's ORIGINAL spelling, because
    `normalize_tool_name` is not idempotent: it folds confusables before lowercasing, so a
    character that only matches the confusable table once lowercased survives the first pass
    and folds on the second. `RecordԀex` normalizes to `recordԁex`, then to `recorddex`.
    Storing the once-normalized key in `AgentPolicy` let `EffectBoundary` normalize it AGAIN at
    construction while `is_memory_read` normalizes the called name only once — so the stored key
    and the lookup key differed and the override silently did nothing, erasing the recall hop
    this whole detector stands on. Handing the boundary the original spelling gives configured
    and called names exactly one normalization pass each, so they agree.
    """
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: memory_read must be a mapping, got {type(raw).__name__}")
    out: dict[str, tuple[bool, str]] = {}
    origin: dict[str, str] = {}
    for tool, flag in raw.items():
        if not isinstance(tool, str):
            raise ValueError(f"{where}: memory_read keys must be tool-name strings, got {tool!r}")
        if not isinstance(flag, bool):
            raise ValueError(
                f"{where}: memory_read[{tool!r}] must be true or false "
                f"(true = this tool recalls stored memory), got {flag!r}"
            )
        key = normalize_tool_name(tool)
        if key in out:
            raise ValueError(
                f"{where}: memory_read has two entries for tool {key!r} "
                f"({origin[key]!r} and {tool!r}) that differ only in case, spacing or a "
                f"confusable character. They collapse into one entry and silently discard "
                f"one declaration — remove or rename one."
            )
        out[key] = (flag, tool)
        origin[key] = tool
    return out


def _validate_defaults(defaults: dict, where: str) -> None:
    """Validate a `defaults:` block.

    The defaults block feeds get_agent_policy()'s fallback for unknown agents, so it is
    a config path in its own right and gets the same validation as an agent block —
    unconditionally, not only when some agent block happens to omit the key. Otherwise
    a defaults-only policy parses clean and raises from get_agent_policy() on every
    authorization request instead.

    from_dir() keeps only the FIRST file's defaults, so a check that lives only in
    from_dict() never sees a later file's block: a dead key there was dropped before
    validation and the operator got silence. Both entry points call this for that
    reason — the same divergence _mapping_section() exists to prevent for
    `agents:`/`surfaces:`, one section over.
    """
    _reject_dead_keys(defaults, where)
    _validate_effect_fields(
        defaults.get("mode", "enforce"),
        defaults.get("tool_effects", {}) or {},
        where,
    )
    for key in _INHERITED_LIST_KEYS:
        _string_list(defaults.get(key), where, key)
    for key in _INHERITED_BOOL_KEYS:
        if key in defaults:
            require_bool(defaults[key], where, key)
    _validate_memory_read(defaults.get("memory_read") or {}, where)


@dataclass
class Policy:
    """
    Root policy object — contains all agent and surface policies.

    Attributes:
        version: Policy format version — validated against SUPPORTED_POLICY_VERSIONS
            at load, so an unknown one raises rather than being stored and ignored.
        agents: Dict of agent_name → AgentPolicy.
        global_surface_overrides: Always empty — the loader rejects a `surfaces:` block.
            Kept so get_surface_profile()/to_dict() keep their shape; see
            _reject_surfaces_block.
        defaults: Global defaults applied to all agents.
        source_path: Path to the YAML file this was loaded from (if any).
    """

    version: int = 1
    agents: dict[str, AgentPolicy] = field(default_factory=dict)
    global_surface_overrides: dict[str, dict] = field(default_factory=dict)
    ingest_surfaces: dict[str, IngestSurfacePolicy] = field(default_factory=dict)
    sandbox_profiles: dict[str, SandboxProfile] = field(default_factory=dict)
    credential_policy: CredentialPolicy = field(default_factory=CredentialPolicy)
    artifact_policy: ArtifactPolicy = field(default_factory=ArtifactPolicy)
    defaults: dict[str, Any] = field(default_factory=dict)
    source_path: Optional[str] = None

    def get_agent_policy(self, agent_name: str) -> AgentPolicy:
        """
        Get the policy for the named agent, or the `defaults:`-only policy for "".

        Args:
            agent_name: Agent identifier (as defined in policy YAML), or "" to ask
                        for the `defaults:` block explicitly.

        Returns:
            AgentPolicy.

        Raises:
            UnknownAgentError: `agent_name` is non-empty and the file does not define
                it. Naming an agent asserts it exists; a name that does not resolve
                means the restrictions the caller believes are in force are not.
        """
        if agent_name in self.agents:
            return self.agents[agent_name]

        # A named-but-undefined agent is a caller error, and the unsafe direction is the
        # default: `defaults:` is a floor, so the typo sheds every restriction the named
        # agent carried and (with no `defaults:` block at all) every restriction period.
        # Same posture as _DEAD_KEYS and SUPPORTED_POLICY_VERSIONS above — this loader
        # raises rather than serve a policy that looks valid and constrains nothing.
        if agent_name:
            known = ", ".join(sorted(self.agents)) or "(none)"
            raise UnknownAgentError(
                f"agent {agent_name!r} is not defined in "
                f"{self.source_path or 'the policy'}. Defined agents: {known}. "
                f"Pass agent=None to run on the `defaults:` block deliberately."
            )

        # agent="" / None — the documented "run on defaults" request. An agent with an
        # empty config block IS a defaults-only agent, so parse one rather than
        # re-deriving the inheritance here. Hand-listing the inherited fields twice has
        # now diverged twice (capability lists, then the codename lists), and each
        # divergence meant the defaults path silently switched off the half of the
        # `defaults:` block that denies.
        return PolicyLoader._parse_agent(agent_name, {}, self.defaults)

    def get_surface_profile(self, surface: str) -> dict:
        """
        Get the effective surface profile, resolving built-in SURFACE_PROFILES
        and policy-defined `ingest_surfaces:`.

        Args:
            surface: Surface name (e.g. "github-issue" or a custom ingest surface).

        Returns:
            Profile dict.
        """
        from jataayu.surfaces.profiles import SURFACE_PROFILES

        norm = normalize_surface(surface)
        if norm in SURFACE_PROFILES:
            profile = dict(SURFACE_PROFILES[norm])
        else:
            custom = self.get_ingest_surface(surface)
            if custom is not None:
                profile = custom.to_profile_dict()
            else:
                profile = {
                    "trust_level": "medium",
                    "inbound_strict": True,
                    "outbound_strict": False,
                    "risk_multiplier": 1.0,
                }

        # Apply global surface overrides from policy
        if surface in self.global_surface_overrides:
            profile.update(self.global_surface_overrides[surface])

        return profile

    def get_ingest_surface(self, surface: str) -> Optional[IngestSurfacePolicy]:
        """Return policy-defined IngestSurfacePolicy for `surface`, if declared."""
        from jataayu.core.normalize import normalize_surface

        if surface in self.ingest_surfaces:
            return self.ingest_surfaces[surface]
        norm = normalize_surface(surface)
        for name, spec in self.ingest_surfaces.items():
            if normalize_surface(name) == norm:
                return spec
        return None

    def list_agents(self) -> list[str]:
        """Return list of agent names defined in this policy."""
        return list(self.agents.keys())

    def get_sandbox_profile(self, name: str) -> Optional[SandboxProfile]:
        """Return policy-defined SandboxProfile by name, if declared."""
        return self.sandbox_profiles.get(name)

    def to_dict(self) -> dict:
        d = {
            "version": self.version,
            "defaults": self.defaults,
            "agents": {k: v.to_dict() for k, v in self.agents.items()},
            "global_surface_overrides": self.global_surface_overrides,
        }
        if self.ingest_surfaces:
            d["ingest_surfaces"] = {k: v.to_dict() for k, v in self.ingest_surfaces.items()}
        if self.sandbox_profiles:
            d["sandbox_profiles"] = {k: v.to_dict() for k, v in self.sandbox_profiles.items()}
        if self.credential_policy.classes or self.credential_policy.default_backend:
            d["credential_policy"] = self.credential_policy.to_dict()
        if self.artifact_policy != ArtifactPolicy():
            d["artifact_policy"] = self.artifact_policy.to_dict()
        return d


# ---------------------------------------------------------------------------
# Policy loader
# ---------------------------------------------------------------------------


class PolicyLoader:
    """
    Loads Jataayu policy from YAML files.

    Supports:
    - Single YAML file: PolicyLoader.from_file("jataayu-policy.yml")
    - Directory of YAML files: PolicyLoader.from_dir("policy/")
    - Dict (e.g., from tests): PolicyLoader.from_dict({"version": 1, ...})
    - Environment variable: JATAAYU_POLICY_FILE

    Graceful degradation: if PyYAML is not installed, loads from a simple
    built-in default policy instead of raising.
    """

    @staticmethod
    def from_file(path: str | Path) -> Policy:
        """Load policy from a YAML file."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        raw = PolicyLoader._load_yaml(str(path))
        return PolicyLoader.from_dict(raw, source_path=str(path))

    @staticmethod
    def from_dir(directory: str | Path) -> Policy:
        """Load and merge all *.yml / *.yaml policy files from a directory.

        **Merge semantics** (important for security overlays):

        - **Agents** — last file wins, per agent, as a *complete replacement*.
          A second file that defines ``prod-agent:`` with only ``mode: observe``
          discards every setting from the first file (``tool_effects``,
          ``forbidden_capabilities``, etc.) and replaces the whole entry.
          The intended pattern is one authoritative file per agent; use separate
          agent names if you need compositional overrides, or a single file.
          A ``WARNING`` is logged when an agent key is defined in more than one
          file so the replacement is never silent.  The same replacement written
          *within* one file — a duplicate mapping key — raises instead: see
          ``_no_duplicate_pairs``.  There is no overlay pattern it could express,
          so it is refused rather than warned about.
        - **Surfaces** — a ``surfaces:`` block raises in every file; see
          ``_reject_surfaces_block``.
        - **Ingest surfaces** — ``ingest_surfaces:`` merges by canonical surface name
          (``normalize_surface``), last file wins with a ``WARNING`` on cross-file
          replacement; two colliding canonical names within the *same* file raise.
          Redefining a built-in surface raises in every file.
        - **Defaults** — first file wins; subsequent ``defaults:`` blocks are
          ignored.  Prefix the defaults file ``00-defaults.yml`` to make this
          predictable.  An ignored block is still **validated** (so a dead or
          malformed key in it raises, naming the file, rather than being dropped
          unread) and logs a ``WARNING`` saying it had no effect.
        """
        directory = Path(directory)
        if not directory.is_dir():
            raise NotADirectoryError(f"Not a directory: {directory}")

        merged: dict[str, Any] = {
            "version": 1,
            "agents": {},
            "ingest_surfaces": {},
            "sandbox_profiles": {},
            "credential_policy": {"classes": {}},
        }
        merged_ingest_norm: dict[str, str] = {}
        defaults_source = ""
        artifact_policy_source = ""
        cred_default_backend_source = ""
        for yaml_file in sorted(directory.glob("*.y*ml")):
            raw = PolicyLoader._load_yaml(str(yaml_file))
            if not isinstance(raw, dict):
                raise ValueError(
                    f"{yaml_file}: policy must be a mapping at the top level, got "
                    f"{type(raw).__name__}"
                )
            _reject_surfaces_block(raw, str(yaml_file))
            _reject_unknown_top_level_keys(raw, str(yaml_file))
            # Per file: the merged dict below carries a synthesized version, so a bad
            # one in an individual file would never reach from_dict()'s check.
            _parse_version(raw, str(yaml_file))
            for agent, cfg in _mapping_section(raw, "agents", str(yaml_file)).items():
                if agent in merged["agents"]:
                    _logger.warning(
                        "Policy directory %s: agent %r is defined in multiple files — "
                        "%s replaces the earlier definition completely. "
                        "Security settings from the earlier file (tool_effects, "
                        "forbidden_capabilities, etc.) are discarded.",
                        directory,
                        agent,
                        yaml_file.name,
                    )
                merged["agents"][agent] = cfg
            file_ingest_norm: dict[str, str] = {}
            for surf_name, surf_cfg in _mapping_section(
                raw, "ingest_surfaces", str(yaml_file)
            ).items():
                parsed_surf = _parse_ingest_surface(
                    surf_name, surf_cfg, f"{yaml_file}: ingest_surfaces.{surf_name}"
                )
                norm_key = normalize_surface(parsed_surf.name)
                if norm_key in file_ingest_norm:
                    raise ValueError(
                        f"{yaml_file}: ingest_surfaces: duplicate canonical surface "
                        f"{norm_key!r} ({file_ingest_norm[norm_key]!r} and {parsed_surf.name!r})"
                    )
                file_ingest_norm[norm_key] = parsed_surf.name
                if norm_key in merged_ingest_norm:
                    prev_key = merged_ingest_norm[norm_key]
                    _logger.warning(
                        "Policy directory %s: ingest_surface %r (canonical %r) is defined "
                        "in multiple files — %s replaces %r completely.",
                        directory,
                        parsed_surf.name,
                        norm_key,
                        yaml_file.name,
                        prev_key,
                    )
                    merged["ingest_surfaces"].pop(prev_key, None)
                merged_ingest_norm[norm_key] = parsed_surf.name
                merged["ingest_surfaces"][parsed_surf.name] = parsed_surf.to_dict()
            if "sandbox_profiles" in raw:
                seen_file_profiles: set[str] = set()
                for pname, pcfg in _mapping_section(
                    raw, "sandbox_profiles", str(yaml_file)
                ).items():
                    parsed_p = _parse_sandbox_profile(
                        pname, pcfg, f"{yaml_file}: sandbox_profiles.{pname}"
                    )
                    if parsed_p.name in seen_file_profiles:
                        raise ValueError(
                            f"{yaml_file}: sandbox_profiles: duplicate profile name {parsed_p.name!r}"
                        )
                    seen_file_profiles.add(parsed_p.name)
                    if parsed_p.name in merged["sandbox_profiles"]:
                        _logger.warning(
                            "Policy directory %s: sandbox_profile %r is defined in multiple files — "
                            "%s replaces the earlier definition completely.",
                            directory,
                            parsed_p.name,
                            yaml_file.name,
                        )
                    merged["sandbox_profiles"][parsed_p.name] = parsed_p.to_dict()
            if "credential_policy" in raw:
                cp = _parse_credential_policy(
                    raw["credential_policy"], f"{yaml_file}: credential_policy"
                )
                if cp.default_backend is not None:
                    if "default_backend" in merged["credential_policy"]:
                        _logger.warning(
                            "Policy directory %s: %s defines credential_policy.default_backend "
                            "that is IGNORED — %s was loaded first and wins.",
                            directory,
                            yaml_file.name,
                            cred_default_backend_source,
                        )
                    else:
                        merged["credential_policy"]["default_backend"] = cp.default_backend
                        cred_default_backend_source = yaml_file.name
                for cname, crule in cp.classes.items():
                    if cname in merged["credential_policy"]["classes"]:
                        _logger.warning(
                            "Policy directory %s: credential_policy.classes.%s is defined in "
                            "multiple files — %s replaces the earlier definition completely.",
                            directory,
                            cname,
                            yaml_file.name,
                        )
                    merged["credential_policy"]["classes"][cname] = crule.to_dict()
            if "artifact_policy" in raw:
                ap = _parse_artifact_policy(raw["artifact_policy"], f"{yaml_file}: artifact_policy")
                if "artifact_policy" in merged:
                    _logger.warning(
                        "Policy directory %s: %s defines artifact_policy: that is IGNORED — "
                        "%s was loaded first and wins.",
                        directory,
                        yaml_file.name,
                        artifact_policy_source,
                    )
                else:
                    merged["artifact_policy"] = ap.to_dict()
                    artifact_policy_source = yaml_file.name
            # First file's defaults win, but every block is validated where it was
            # written: from_dict() only ever sees the winner, so a dead or malformed
            # key in a later block would be dropped before any check ran.
            if "defaults" in raw:
                block = _mapping_section(raw, "defaults", str(yaml_file))
                _validate_defaults(block, f"{yaml_file}: defaults")
                if "defaults" in merged:
                    _logger.warning(
                        "Policy directory %s: %s defines defaults: that are IGNORED — "
                        "%s was loaded first and its defaults win. Merge them into that "
                        "file, or rename so the authoritative defaults sort first "
                        "(e.g. 00-defaults.yml).",
                        directory,
                        yaml_file.name,
                        defaults_source,
                    )
                else:
                    merged["defaults"] = block
                    defaults_source = yaml_file.name

        return PolicyLoader.from_dict(merged, source_path=str(directory))

    @staticmethod
    def from_env() -> Optional[Policy]:
        """Load from JATAAYU_POLICY_FILE env var if set."""
        path = os.environ.get("JATAAYU_POLICY_FILE")
        if not path:
            return None
        return PolicyLoader.from_file(path)

    @staticmethod
    def from_dict(raw: dict, source_path: Optional[str] = None) -> Policy:
        """Parse a policy dict (already loaded from YAML) into a Policy object."""
        if not isinstance(raw, dict):
            raise ValueError(f"policy must be a mapping at the top level, got {type(raw).__name__}")
        _reject_surfaces_block(raw)
        _reject_unknown_top_level_keys(raw)
        version = _parse_version(raw)
        defaults = _mapping_section(raw, "defaults")
        _validate_defaults(defaults, "defaults")

        agents: dict[str, AgentPolicy] = {}
        for agent_name, agent_cfg in _mapping_section(raw, "agents").items():
            if not isinstance(agent_cfg, dict):
                raise ValueError(
                    f"agents.{agent_name}: expected a mapping of settings, got "
                    f"{type(agent_cfg).__name__} — an agent key with an empty body "
                    f"configures nothing"
                )
            agents[agent_name] = PolicyLoader._parse_agent(agent_name, agent_cfg, defaults)

        ingest_surfaces: dict[str, IngestSurfacePolicy] = {}
        seen_norm_surfaces: dict[str, str] = {}
        from jataayu.core.normalize import normalize_surface

        for surf_name, surf_cfg in _mapping_section(raw, "ingest_surfaces").items():
            parsed = _parse_ingest_surface(surf_name, surf_cfg, f"ingest_surfaces.{surf_name}")
            norm_key = normalize_surface(parsed.name)
            if norm_key in seen_norm_surfaces:
                raise ValueError(
                    f"ingest_surfaces: duplicate canonical surface {norm_key!r} "
                    f"({seen_norm_surfaces[norm_key]!r} and {parsed.name!r})"
                )
            seen_norm_surfaces[norm_key] = parsed.name
            ingest_surfaces[parsed.name] = parsed

        sandbox_profiles: dict[str, SandboxProfile] = {}
        for pname, pcfg in _mapping_section(raw, "sandbox_profiles").items():
            parsed_p = _parse_sandbox_profile(pname, pcfg, f"sandbox_profiles.{pname}")
            if parsed_p.name in sandbox_profiles:
                raise ValueError(f"sandbox_profiles: duplicate profile name {parsed_p.name!r}")
            sandbox_profiles[parsed_p.name] = parsed_p

        credential_policy = _parse_credential_policy(
            raw.get("credential_policy"), "credential_policy"
        )
        artifact_policy = _parse_artifact_policy(raw.get("artifact_policy"), "artifact_policy")

        return Policy(
            version=version,
            agents=agents,
            ingest_surfaces=ingest_surfaces,
            sandbox_profiles=sandbox_profiles,
            credential_policy=credential_policy,
            artifact_policy=artifact_policy,
            defaults=defaults,
            source_path=source_path,
        )

    @staticmethod
    def _parse_agent(name: str, cfg: dict, defaults: dict) -> AgentPolicy:
        """Parse an agent config dict into an AgentPolicy.

        Every field inherits from `defaults:` when the agent block omits it.
        """
        _reject_dead_keys(cfg, f"agents.{name}", agent_name=name)

        def inherited_list(key: str) -> list[str]:
            """Resolve a list field from the agent block, else `defaults:`, naming whichever
            one is malformed. Both paths go through the same coercion so they cannot diverge."""
            if key in cfg:
                return _string_list(cfg[key], f"agents.{name}", key)
            return _string_list(defaults.get(key), "defaults", key)

        def inherited_bool(key: str, default: bool) -> bool:
            """inherited_list() for a bool field, naming whichever block is malformed."""
            if key in cfg:
                return require_bool(cfg[key], f"agents.{name}", key)
            if key in defaults:
                return require_bool(defaults[key], "defaults", key)
            return default

        mode = cfg.get("mode", defaults.get("mode", "enforce"))
        # tool_effects INHERITS PER KEY, like every other field on this dataclass — it
        # does not replace. `defaults:` is the org's tool inventory and an agent block
        # names its own local tools; a whole-value override meant that adding one local
        # tool silently dropped every classification the org had declared, downgrading a
        # tool declared `shell` in `defaults:` to the name classifier's guess (READ,
        # recognized=False) for that agent alone. That is the same failure mode the
        # _INHERITED_LIST_KEYS comment above describes, in the one field excluded from
        # the completeness test that enforces it, because it is a dict rather than a list.
        #
        # Validate BEFORE merging, each block naming itself: dict() on a list raises its
        # own opaque ValueError, and a bad value in `defaults:` must not be blamed on the
        # agent that merely inherited it.
        # `mode` is a single scalar, so it belongs to whichever block actually supplied
        # it — an empty cfg is the defaults-only fallback from get_agent_policy().
        mode_where = f"agents.{name}" if "mode" in cfg else "defaults"
        default_effects = defaults.get("tool_effects") or {}
        _validate_effect_fields(mode, default_effects, "defaults", mode_where=mode_where)
        tool_effects = dict(default_effects)
        if "tool_effects" in cfg:
            agent_effects = cfg.get("tool_effects") or {}
            _validate_effect_fields(
                mode, agent_effects, f"agents.{name}" if cfg else "defaults", mode_where=mode_where
            )
            # Agent wins per key: a local re-classification of an inventory tool is a
            # deliberate narrowing, and EffectBoundary's kwarg merge has the same posture.
            tool_effects.update(agent_effects)

        # memory_read inherits PER KEY for the same reason tool_effects does: `defaults:` is the
        # org's recall inventory and an agent block names its own local tools, so a whole-value
        # override would mean adding one local declaration silently drops every org-level one.
        # Validated before merging, each block naming itself — a typo'd value here re-enables the
        # exact fail-open this field exists to close. The validator is module-level and shared
        # with _validate_defaults, and returns CANONICAL keys so the per-key merge below resolves
        # a case-differing agent override as precedence rather than handing EffectBoundary two
        # entries that collapse to one name; see _validate_memory_read.
        merged_reads = _validate_memory_read(defaults.get("memory_read") or {}, "defaults")
        if "memory_read" in cfg:
            merged_reads.update(
                _validate_memory_read(
                    cfg.get("memory_read") or {}, f"agents.{name}" if cfg else "defaults"
                )
            )
        # Merged canonically, then re-spelled: the canonical key is a MERGE key, not a storage
        # key. normalize_tool_name is not idempotent, so storing it would make EffectBoundary
        # normalize twice where is_memory_read normalizes once, and the override would miss.
        memory_read = {spelling: flag for flag, spelling in merged_reads.values()}

        return AgentPolicy(
            name=name,
            protected_names=inherited_list("protected_names"),
            internal_codenames=inherited_list("internal_codenames"),
            gtm_codenames=inherited_list("gtm_codenames"),
            check_credentials=inherited_bool("check_credentials", True),
            disabled_cred_rules=inherited_list("disabled_cred_rules"),
            check_high_entropy=inherited_bool("check_high_entropy", False),
            allowed_capabilities=inherited_list("allowed_capabilities"),
            forbidden_capabilities=inherited_list("forbidden_capabilities"),
            mode=mode,
            tool_effects=tool_effects,
            memory_read=memory_read,
            strict_unknown_tools=inherited_bool("strict_unknown_tools", False),
        )

    @staticmethod
    def _load_yaml(path: str) -> dict:
        """Load a YAML file, falling back to JSON if PyYAML is not available.

        Duplicate mapping keys raise rather than last-wins — see `_no_duplicate_pairs`.
        """
        try:
            import yaml  # type: ignore[import]

            with open(path, "r") as f:
                return yaml.load(f, Loader=_UniqueKeyLoader) or {}  # noqa: S506
        except ImportError:
            # Graceful degradation — try JSON. `object_pairs_hook` gets the same
            # duplicate check: json.load() is last-wins exactly like safe_load().
            import json

            try:
                with open(path, "r") as f:
                    return json.load(f, object_pairs_hook=_no_duplicate_pairs)
            except _DuplicatePolicyKey:
                raise
            except Exception:
                raise ImportError(
                    "PyYAML is required to load .yml policy files. Install with: pip install pyyaml"
                )
        except _DuplicatePolicyKey as e:
            raise ValueError(f"{path}: {e}") from e
        except Exception as e:
            raise ValueError(f"Failed to parse policy file {path!r}: {e}") from e


def load_policy(path: Optional[str | Path] = None) -> Policy:
    """
    Convenience function — load policy from file, directory, or env var.

    Priority:
    1. Explicit path argument (if provided)
    2. JATAAYU_POLICY_FILE environment variable
    3. Default built-in policy (safe defaults)

    Args:
        path: Path to a YAML policy file or directory.

    Returns:
        Policy object ready to use.
    """
    if path is not None:
        p = Path(path)
        if p.is_dir():
            return PolicyLoader.from_dir(p)
        return PolicyLoader.from_file(p)

    env_policy = PolicyLoader.from_env()
    if env_policy is not None:
        return env_policy

    # Return empty policy with safe defaults. Only policy-settable keys belong here:
    # get_agent_policy() runs this dict back through _parse_agent(), which rejects the
    # rest — a built-in default naming one would make load_policy() raise on itself.
    return Policy(
        version=1,
        defaults={
            "check_credentials": True,
            "check_high_entropy": False,
        },
    )
