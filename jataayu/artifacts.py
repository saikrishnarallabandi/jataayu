"""
Jataayu artifact, skill & supply-chain security gate (v0.6.0 Phase 1).

Implements PRD notes/prd-v0.6.0-artifact-execution-boundary.md §§3.1, 5.2, 5.3, 5.6:

  - Operator-owned external pin & key registry loader (`load_artifact_registry`),
    strictly validated (no unknown keys, no duplicate YAML keys, no private host
    inventory committed to the Jataayu package).
  - Canonical file & directory tree SHA-256 hashing (`hash_artifact_path`) with
    symlink-escape rejection.
  - Unified artifact stamp schema (`jataayu_make_artifact_stamp`) sharing
    SAFE / LOW / MEDIUM / HIGH semantics with v0.5.x ingest stamps.
  - Hardened deterministic `artifact-skill` gate (`jataayu_screen_skill`) combining
    binary/archive checks, Python AST analysis, `AgentPolicy` capability checks,
    and external registry continuity.
  - Fail-closed loadability predicate (`jataayu_is_artifact_loadable`) and
    reconciliation audit (`jataayu_audit_loaded_artifacts`) catching unstamped or
    tampered loaded artifacts (`silent_execution_defects`).
  - Metadata-only receipt builders (`artifact_receipt`, `key_event`,
    `execution_taint`, `credential_release`) — zero payloads, zero file contents,
    zero secret values.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Union

from jataayu.ingest import (
    VERDICT_ORDER,
    _append_locked_jsonl,
    _emit_record,
    _safe_token,
    _sanitize_triggers,
)

ARTIFACT_SURFACES = (
    "artifact-skill",
    "artifact-package",
    "artifact-download",
    "artifact-key",
)

DEFAULT_REGISTRY_ENV = "JATAAYU_REGISTRY_PATH"

VALID_ARTIFACT_CONTINUITY = (
    "pinned-match",
    "new",
    "version-bumped",
    "hash-changed",
    "publisher-changed",
    "revoked",
)

VALID_KEY_CONTINUITY = ("pinned", "new", "changed", "unknown", "unsigned")

_SHA256_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}\Z")
_SAFE_ARTIFACT_TOKEN = re.compile(r"^[a-zA-Z0-9_.:/@+-]{1,160}\Z")
_REGISTRY_TOP_KEYS = frozenset({"version", "artifacts", "keys"})
_ARTIFACT_PIN_KEYS = frozenset({"sha256", "source", "publisher", "first_seen_at", "key_id", "status"})
_KEY_PIN_KEYS = frozenset({"pinned_keys", "pinned_at", "pinned_by", "verifier_type"})
_VALID_PIN_STATUSES = ("pinned", "quarantined", "revoked")
_VALID_VERIFIER_TYPES = ("sigstore", "cosign", "gpg", "minisign", "pep740", "custom")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _jataayu_version() -> str:
    from jataayu import __version__

    return __version__


def _safe_artifact_id(value: Any) -> str:
    text = str(value or "").strip()
    if text and _SAFE_ARTIFACT_TOKEN.fullmatch(text):
        return text
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:32]}"


def _normalize_sha256(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value.strip()):
        raise ValueError(
            f"{where}: sha256 must match 'sha256:<64 hex chars>', got {value!r}"
        )
    return value.strip().lower()


# ---------------------------------------------------------------------------
# External pin & key registry (§5.6 — operator-owned data, never in core repo)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ArtifactPin:
    """One pinned artifact entry from an operator-owned registry."""

    artifact_id: str
    sha256: str
    source: str = ""
    publisher: Optional[str] = None
    first_seen_at: Optional[str] = None
    key_id: Optional[str] = None
    status: str = "pinned"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "artifact_id": self.artifact_id,
            "sha256": self.sha256,
            "status": self.status,
        }
        if self.source:
            d["source"] = self.source
        if self.publisher is not None:
            d["publisher"] = self.publisher
        if self.first_seen_at is not None:
            d["first_seen_at"] = self.first_seen_at
        if self.key_id is not None:
            d["key_id"] = self.key_id
        return d


@dataclass(frozen=True)
class KeyPin:
    """Pinned signing keys for one artifact source (§3.4)."""

    source: str
    pinned_keys: tuple[str, ...]
    pinned_at: Optional[str] = None
    pinned_by: Optional[str] = None
    verifier_type: str = "sigstore"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "source": self.source,
            "pinned_keys": list(self.pinned_keys),
            "verifier_type": self.verifier_type,
        }
        if self.pinned_at is not None:
            d["pinned_at"] = self.pinned_at
        if self.pinned_by is not None:
            d["pinned_by"] = self.pinned_by
        return d


@dataclass
class ArtifactRegistry:
    """Operator-owned external artifact pin & signing-key registry."""

    version: int = 1
    artifacts: dict[str, ArtifactPin] = field(default_factory=dict)
    keys: dict[str, KeyPin] = field(default_factory=dict)
    source_path: Optional[str] = None

    def get_artifact(self, artifact_id: str) -> Optional[ArtifactPin]:
        return self.artifacts.get(artifact_id)

    def get_key_pin(self, source: str) -> Optional[KeyPin]:
        return self.keys.get(source)

    def fingerprint(self) -> str:
        payload = {
            "registry_schema": self.version,
            "artifacts": {k: v.to_dict() for k, v in sorted(self.artifacts.items())},
            "keys": {k: v.to_dict() for k, v in sorted(self.keys.items())},
        }
        digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return f"reg-v1-{digest[:16]}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "artifacts": {k: v.to_dict() for k, v in self.artifacts.items()},
            "keys": {k: v.to_dict() for k, v in self.keys.items()},
        }


def parse_artifact_registry(
    raw: dict[str, Any], *, source_path: Optional[str] = None
) -> ArtifactRegistry:
    """Strictly validate and parse a registry dict (from YAML/JSON)."""
    if not isinstance(raw, dict):
        raise ValueError(f"artifact registry must be a mapping, got {type(raw).__name__}")
    for key in raw:
        if key not in _REGISTRY_TOP_KEYS:
            near = difflib.get_close_matches(str(key), sorted(_REGISTRY_TOP_KEYS), n=1)
            hint = f" Did you mean {near[0]!r}?" if near else ""
            raise ValueError(
                f"artifact registry: unrecognized top-level key {key!r}.{hint} "
                f"Accepted keys: {', '.join(sorted(_REGISTRY_TOP_KEYS))}."
            )
    version = raw.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise ValueError(f"artifact registry: unsupported version {version!r} (expected 1)")

    raw_artifacts = raw.get("artifacts") or {}
    if not isinstance(raw_artifacts, dict):
        raise ValueError(
            f"artifact registry: artifacts must be a mapping, got {type(raw_artifacts).__name__}"
        )
    artifacts: dict[str, ArtifactPin] = {}
    for art_id, cfg in raw_artifacts.items():
        where = f"artifacts.{art_id}"
        if not isinstance(art_id, str) or not _SAFE_ARTIFACT_TOKEN.fullmatch(art_id.strip()):
            raise ValueError(f"{where}: artifact_id must be a token-safe string, got {art_id!r}")
        if not isinstance(cfg, dict):
            raise ValueError(f"{where}: expected a mapping, got {type(cfg).__name__}")
        for k in cfg:
            if k == "artifact_id":
                if cfg["artifact_id"] != art_id:
                    raise ValueError(
                        f"{where}: artifact_id {cfg['artifact_id']!r} contradicts key {art_id!r}"
                    )
                continue
            if k not in _ARTIFACT_PIN_KEYS:
                near = difflib.get_close_matches(str(k), sorted(_ARTIFACT_PIN_KEYS), n=1)
                hint = f" Did you mean {near[0]!r}?" if near else ""
                raise ValueError(
                    f"{where}: unrecognized key {k!r}.{hint} "
                    f"Accepted keys: {', '.join(sorted(_ARTIFACT_PIN_KEYS))}."
                )
        sha256 = _normalize_sha256(cfg.get("sha256"), where)
        status = cfg.get("status", "pinned")
        if not isinstance(status, str) or status not in _VALID_PIN_STATUSES:
            raise ValueError(
                f"{where}: status must be one of {list(_VALID_PIN_STATUSES)}, got {status!r}"
            )
        source = cfg.get("source", "")
        if not isinstance(source, str):
            raise ValueError(f"{where}: source must be a string, got {type(source).__name__}")
        publisher = cfg.get("publisher")
        if publisher is not None and not isinstance(publisher, str):
            raise ValueError(
                f"{where}: publisher must be a string, got {type(publisher).__name__}"
            )
        first_seen_at = cfg.get("first_seen_at")
        if first_seen_at is not None and not isinstance(first_seen_at, str):
            raise ValueError(
                f"{where}: first_seen_at must be a string, got {type(first_seen_at).__name__}"
            )
        key_id = cfg.get("key_id")
        if key_id is not None and not isinstance(key_id, str):
            raise ValueError(f"{where}: key_id must be a string, got {type(key_id).__name__}")
        aid = art_id.strip()
        artifacts[aid] = ArtifactPin(
            artifact_id=aid,
            sha256=sha256,
            source=source.strip(),
            publisher=publisher.strip() if publisher is not None else None,
            first_seen_at=first_seen_at,
            key_id=key_id.strip() if key_id is not None else None,
            status=status,
        )

    raw_keys = raw.get("keys") or {}
    if not isinstance(raw_keys, dict):
        raise ValueError(
            f"artifact registry: keys must be a mapping, got {type(raw_keys).__name__}"
        )
    keys: dict[str, KeyPin] = {}
    for src, cfg in raw_keys.items():
        where = f"keys.{src}"
        if not isinstance(src, str) or not src.strip():
            raise ValueError(f"{where}: key source must be a non-empty string, got {src!r}")
        if not isinstance(cfg, dict):
            raise ValueError(f"{where}: expected a mapping, got {type(cfg).__name__}")
        for k in cfg:
            if k == "source":
                if cfg["source"] != src:
                    raise ValueError(f"{where}: source {cfg['source']!r} contradicts key {src!r}")
                continue
            if k not in _KEY_PIN_KEYS:
                near = difflib.get_close_matches(str(k), sorted(_KEY_PIN_KEYS), n=1)
                hint = f" Did you mean {near[0]!r}?" if near else ""
                raise ValueError(
                    f"{where}: unrecognized key {k!r}.{hint} "
                    f"Accepted keys: {', '.join(sorted(_KEY_PIN_KEYS))}."
                )
        raw_pks = cfg.get("pinned_keys")
        if not isinstance(raw_pks, list) or not raw_pks or not all(
            isinstance(x, str) and x.strip() for x in raw_pks
        ):
            raise ValueError(f"{where}: pinned_keys must be a non-empty list of strings")
        vtype = cfg.get("verifier_type", "sigstore")
        if not isinstance(vtype, str) or vtype not in _VALID_VERIFIER_TYPES:
            raise ValueError(
                f"{where}: verifier_type must be one of {list(_VALID_VERIFIER_TYPES)}, got {vtype!r}"
            )
        pinned_at = cfg.get("pinned_at")
        if pinned_at is not None and not isinstance(pinned_at, str):
            raise ValueError(f"{where}: pinned_at must be a string")
        pinned_by = cfg.get("pinned_by")
        if pinned_by is not None and not isinstance(pinned_by, str):
            raise ValueError(f"{where}: pinned_by must be a string")
        src_clean = src.strip()
        keys[src_clean] = KeyPin(
            source=src_clean,
            pinned_keys=tuple(x.strip() for x in raw_pks),
            pinned_at=pinned_at,
            pinned_by=pinned_by,
            verifier_type=vtype,
        )

    return ArtifactRegistry(
        version=version,
        artifacts=artifacts,
        keys=keys,
        source_path=source_path,
    )


def load_artifact_registry(path: Optional[Union[str, Path]] = None) -> ArtifactRegistry:
    """Load an operator-owned artifact/key registry YAML or JSON file.

    Uses `PolicyLoader._load_yaml` so duplicate mapping keys raise rather than
    silently resolving last-wins.
    """
    if path is None:
        env_path = os.environ.get(DEFAULT_REGISTRY_ENV, "").strip()
        if not env_path:
            return ArtifactRegistry()
        path = env_path
    resolved = Path(path)
    if not resolved.exists():
        raise FileNotFoundError(f"Artifact registry not found: {resolved}")
    from jataayu.config.policy import PolicyLoader

    raw = PolicyLoader._load_yaml(str(resolved))
    return parse_artifact_registry(raw, source_path=str(resolved))


def _resolve_registry(
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
) -> Optional[ArtifactRegistry]:
    if registry is not None and registry_path is not None:
        raise ValueError("pass either registry or registry_path, not both")
    if registry_path is not None:
        return load_artifact_registry(registry_path)
    if isinstance(registry, (str, Path)):
        return load_artifact_registry(registry)
    if registry is not None and not isinstance(registry, ArtifactRegistry):
        raise TypeError(
            f"registry must be an ArtifactRegistry or path, got {type(registry).__name__}"
        )
    return registry


def _resolve_policy_and_agent(
    policy=None, policy_file=None, agent: Optional[str] = None
):
    if policy is not None and policy_file is not None:
        raise ValueError("pass either policy or policy_file, not both")
    if agent is not None and policy is None and policy_file is None:
        raise ValueError("agent requires policy or policy_file")
    from jataayu.config.policy import AgentPolicy, Policy, load_policy

    if policy_file is not None:
        loaded = load_policy(policy_file)
        return loaded, loaded.get_agent_policy(agent or "")
    if isinstance(policy, (str, Path)):
        loaded = load_policy(policy)
        return loaded, loaded.get_agent_policy(agent or "")
    if isinstance(policy, AgentPolicy):
        return None, policy
    if isinstance(policy, Policy):
        return policy, policy.get_agent_policy(agent or "")
    if policy is not None:
        raise TypeError(
            f"policy must be a Policy, AgentPolicy, or path, got {type(policy).__name__}"
        )
    return None, None


# ---------------------------------------------------------------------------
# Canonical artifact hashing & policy fingerprinting
# ---------------------------------------------------------------------------


def hash_artifact_path(path: Union[str, Path]) -> str:
    """Compute canonical `sha256:<hex>` digest for a file or directory tree.

    Uses NUL-delimited framing so filenames with spaces/newlines cannot collide.
    Internal symlinks are hashed explicitly by their link target; symlinks
    escaping the artifact root or dangling symlinks raise ValueError.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Artifact path not found: {p}")
    if p.is_file():
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return f"sha256:{h.hexdigest()}"
    if p.is_dir():
        root_resolved = p.resolve()
        h = hashlib.sha256()
        h.update(b"jataayu-dir-v2\0")
        for f in sorted(p.rglob("*"), key=lambda item: item.relative_to(p).as_posix()):
            rel = f.relative_to(p).as_posix()
            if f.is_symlink():
                target_resolved = f.resolve(strict=False)
                if not target_resolved.is_relative_to(root_resolved):
                    raise ValueError(f"symlink escapes artifact root: {rel}")
                if not target_resolved.exists():
                    raise ValueError(f"dangling symlink inside artifact: {rel}")
                link_target = os.readlink(f)
                h.update(b"L\0" + rel.encode("utf-8") + b"\0" + link_target.encode("utf-8") + b"\0")
                continue
            if not f.is_file():
                continue
            data = f.read_bytes()
            h.update(
                b"F\0"
                + rel.encode("utf-8")
                + b"\0"
                + str(len(data)).encode("ascii")
                + b"\0"
            )
            h.update(hashlib.sha256(data).digest())
        return f"sha256:{h.hexdigest()}"
    raise ValueError(f"Artifact path is neither a file nor directory: {p}")


def artifact_policy_version(
    *,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    policy=None,
    policy_file=None,
    agent: Optional[str] = None,
    quarantine_review: bool = False,
) -> str:
    """Deterministic fingerprint of active artifact rules, registry, and policy (§5.6)."""
    from jataayu.guards.skill_vet import (
        CAPABILITY_PATTERNS,
        DANGEROUS_COMBOS,
        _ARCHIVE_EXTENSIONS,
        _EXECUTABLE_BINARY_EXTENSIONS,
    )

    resolved_reg = _resolve_registry(registry=registry, registry_path=registry_path)
    loaded_policy, agent_policy = _resolve_policy_and_agent(
        policy=policy, policy_file=policy_file, agent=agent
    )
    payload: dict[str, Any] = {
        "fingerprint_schema": 1,
        "capability_patterns": sorted(CAPABILITY_PATTERNS.items()),
        "dangerous_combos": [[sorted(c), d] for c, d in DANGEROUS_COMBOS],
        "executable_exts": sorted(_EXECUTABLE_BINARY_EXTENSIONS),
        "archive_exts": sorted(_ARCHIVE_EXTENSIONS),
        "quarantine_review": bool(quarantine_review),
    }
    if resolved_reg is not None:
        payload["registry_fingerprint"] = resolved_reg.fingerprint()
    if agent_policy is not None:
        payload["agent"] = agent or ""
        payload["agent_policy"] = agent_policy.to_dict()
    elif loaded_policy is not None:
        payload["policy"] = loaded_policy.to_dict()
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    return f"artifact-v1-{digest[:16]}"


# ---------------------------------------------------------------------------
# Artifact stamp schema (§5.2) & loadability gate
# ---------------------------------------------------------------------------


def jataayu_make_artifact_stamp(
    *,
    surface: str,
    artifact_id: str,
    artifact_hash: Optional[str],
    verdict: Optional[str],
    categories: Iterable[str] = (),
    triggers: Iterable[dict] = (),
    provenance: Optional[dict[str, Any]] = None,
    continuity: str = "new",
    key_id: Optional[str] = None,
    key_continuity: str = "unsigned",
    quarantined: Optional[bool] = None,
    screening_error: Optional[str] = None,
    screened_at: Optional[str] = None,
    policy_version: Optional[str] = None,
) -> dict[str, Any]:
    """Build the canonical §5.2 artifact stamp dict."""
    if surface not in ARTIFACT_SURFACES:
        raise ValueError(
            f"unknown artifact surface {surface!r} — expected one of {list(ARTIFACT_SURFACES)}"
        )
    if continuity not in VALID_ARTIFACT_CONTINUITY:
        raise ValueError(
            f"invalid artifact_continuity {continuity!r} — expected one of "
            f"{list(VALID_ARTIFACT_CONTINUITY)}"
        )
    if key_continuity not in VALID_KEY_CONTINUITY:
        raise ValueError(
            f"invalid artifact_key_continuity {key_continuity!r} — expected one of "
            f"{list(VALID_KEY_CONTINUITY)}"
        )
    if screening_error is not None:
        final_verdict = None
        final_quarantined = True
    else:
        if verdict not in VERDICT_ORDER:
            raise ValueError(f"verdict must be one of {list(VERDICT_ORDER)}, got {verdict!r}")
        final_verdict = verdict
        if quarantined is None:
            final_quarantined = (
                final_verdict == "HIGH"
                or continuity in ("hash-changed", "publisher-changed", "revoked")
                or key_continuity in ("changed", "unknown")
            )
        else:
            final_quarantined = bool(quarantined)

    prov = dict(provenance or {})
    clean_prov = {
        "source": str(prov.get("source") or ""),
        "publisher": prov.get("publisher"),
        "published_at": prov.get("published_at"),
        "first_seen_at": prov.get("first_seen_at"),
        "attestation_type": prov.get("attestation_type"),
    }
    return {
        "jataayu_verdict": final_verdict,
        "jataayu_categories": list(dict.fromkeys(str(c) for c in categories if isinstance(c, str))),
        "jataayu_triggers": _sanitize_triggers(list(triggers)),
        "jataayu_version": _jataayu_version(),
        "jataayu_policy_version": policy_version or artifact_policy_version(),
        "jataayu_surface": surface,
        "jataayu_screened_at": screened_at or _utc_now(),
        "jataayu_quarantined": final_quarantined,
        "jataayu_screening_error": screening_error,
        "artifact_id": _safe_artifact_id(artifact_id),
        "artifact_hash": artifact_hash,
        "artifact_provenance": clean_prov,
        "artifact_continuity": continuity,
        "artifact_key_id": _safe_token(key_id) if key_id is not None else None,
        "artifact_key_continuity": key_continuity,
    }


def _evaluate_continuity(
    artifact_id: str,
    artifact_hash: str,
    publisher: Optional[str],
    registry: Optional[ArtifactRegistry],
) -> tuple[str, list[str], Optional[str], Optional[str]]:
    """Compare `(artifact_id, artifact_hash, publisher)` against an external registry.

    Returns `(continuity, extra_categories, first_seen_at, pinned_key_id)`.
    """
    if registry is None:
        return "new", [], None, None
    pin = registry.get_artifact(artifact_id)
    if pin is None:
        return "new", [], None, None
    if pin.status == "revoked":
        return "revoked", ["artifact_revoked"], pin.first_seen_at, pin.key_id
    if pin.sha256 != artifact_hash:
        return "hash-changed", ["hash_mismatch"], pin.first_seen_at, pin.key_id
    if pin.publisher is not None and publisher is not None and pin.publisher != publisher:
        return "publisher-changed", ["publisher_changed"], pin.first_seen_at, pin.key_id
    if pin.status == "quarantined":
        return "pinned-match", ["registry_quarantined"], pin.first_seen_at, pin.key_id
    return "pinned-match", [], pin.first_seen_at, pin.key_id


def jataayu_screen_skill(
    skill_path: Union[str, Path],
    *,
    artifact_id: Optional[str] = None,
    source: Optional[str] = None,
    publisher: Optional[str] = None,
    policy=None,
    policy_file=None,
    agent: Optional[str] = None,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    use_llm: bool = False,
    quarantine_review: bool = False,
    on_error: str = "quarantine",
    emit_receipt: bool = True,
) -> dict[str, Any]:
    """Screen a skill or local MCP server under surface `artifact-skill` (§3.1).

    Combines canonical SHA-256 hashing, external pin-registry continuity,
    hardened deterministic `SkillVetGuard` (binary detection, safe archive
    inspection, Python AST + regex capabilities), and `AgentPolicy` capability
    isolation. Returns a canonical §5.2 artifact stamp and emits one
    metadata-only `artifact_receipt`.
    """
    if on_error not in ("quarantine", "raise"):
        raise ValueError(f"on_error must be 'quarantine' or 'raise', got {on_error!r}")

    path = Path(skill_path)
    resolved_art_id = _safe_artifact_id(artifact_id or f"skill:{path.name}")
    resolved_reg = _resolve_registry(registry=registry, registry_path=registry_path)
    loaded_policy, agent_policy = _resolve_policy_and_agent(
        policy=policy, policy_file=policy_file, agent=agent
    )
    pol_ver = artifact_policy_version(
        registry=resolved_reg,
        policy=loaded_policy or agent_policy,
        agent=agent if loaded_policy is not None else None,
        quarantine_review=quarantine_review,
    )

    try:
        from jataayu.guards.skill_vet import SkillVetGuard

        artifact_hash = hash_artifact_path(path)
        continuity, cont_cats, first_seen_at, pinned_key_id = _evaluate_continuity(
            resolved_art_id, artifact_hash, publisher, resolved_reg
        )

        guard = SkillVetGuard(use_llm=use_llm)
        vet_res = guard.vet(skill_path=path)

        categories: list[str] = list(vet_res.categories) + list(cont_cats)
        triggers: list[dict[str, Any]] = []
        seen_rids: set[str] = set()

        def _add_trigger(rid: str, score: float) -> None:
            if rid and rid not in seen_rids:
                seen_rids.add(rid)
                triggers.append(
                    {
                        "rule_id": rid,
                        "view": "raw",
                        "start": None,
                        "end": None,
                        "score": round(min(max(score, 0.0), 1.0), 3),
                    }
                )

        for rid in vet_res.trigger_rule_ids:
            _add_trigger(rid, vet_res.overall_score)
        for cat_code, trig_id in (
            ("hash_mismatch", "REGISTRY-HASH-MISMATCH"),
            ("publisher_changed", "REGISTRY-PUBLISHER-CHANGED"),
            ("artifact_revoked", "REGISTRY-REVOKED"),
            ("registry_quarantined", "REGISTRY-QUARANTINED"),
        ):
            if cat_code in cont_cats:
                _add_trigger(trig_id, 0.95)

        policy_violations: list[str] = []
        if agent_policy is not None:
            policy_violations = agent_policy.capability_violations(vet_res.capabilities)
            if policy_violations:
                categories.append("capability_violation")
                for cap in policy_violations:
                    _add_trigger(f"POLICY-CAP-{cap}", 0.95)

        # Map SkillVetResult verdict to unified SAFE / LOW / MEDIUM / HIGH scale
        verdict_map = {"SAFE": "SAFE", "REVIEW": "MEDIUM", "MALICIOUS": "HIGH"}
        verdict = verdict_map.get(vet_res.verdict, "HIGH")

        if (
            continuity in ("hash-changed", "publisher-changed", "revoked")
            or "registry_quarantined" in categories
            or bool(policy_violations)
        ):
            verdict = "HIGH"

        # Opaque/uninspected archives cannot be asserted safe to load by default.
        has_uninspected_archive = "uninspected_archive" in categories
        quarantined = (
            verdict == "HIGH"
            or has_uninspected_archive
            or (quarantine_review and verdict == "MEDIUM")
        )
        stamp = jataayu_make_artifact_stamp(
            surface="artifact-skill",
            artifact_id=resolved_art_id,
            artifact_hash=artifact_hash,
            verdict=verdict,
            categories=categories,
            triggers=triggers,
            provenance={
                "source": source or str(path.name),
                "publisher": publisher,
                "first_seen_at": first_seen_at,
            },
            continuity=continuity,
            key_id=pinned_key_id,
            key_continuity="unsigned",
            quarantined=quarantined,
            policy_version=pol_ver,
        )
    except Exception as exc:
        if on_error == "raise":
            raise
        stamp = jataayu_make_artifact_stamp(
            surface="artifact-skill",
            artifact_id=resolved_art_id,
            artifact_hash=None,
            verdict=None,
            screening_error=type(exc).__name__,
            provenance={"source": source or str(path.name), "publisher": publisher},
            policy_version=pol_ver,
        )

    if emit_receipt:
        _emit_record(make_artifact_receipt(stamp))
    return stamp


def _classify_artifact_status(
    stamp: Any,
    *,
    expected_surface: Optional[str] = None,
    registry: Optional[ArtifactRegistry] = None,
    live_hash: Optional[str] = None,
) -> str:
    """Classify an artifact stamp for loadability & reconciliation audits."""
    if not isinstance(stamp, dict):
        return "unstamped"
    if stamp.get("jataayu_screening_error") is not None:
        return "error"
    verdict = stamp.get("jataayu_verdict")
    if verdict not in VERDICT_ORDER:
        return "unstamped"
    surface = stamp.get("jataayu_surface")
    if surface not in ARTIFACT_SURFACES:
        return "unknown_surface"
    if expected_surface is not None and surface != expected_surface:
        return "surface_mismatch"
    art_id = stamp.get("artifact_id")
    if not isinstance(art_id, str) or not _SAFE_ARTIFACT_TOKEN.fullmatch(art_id.strip()):
        return "unstamped"
    art_hash = stamp.get("artifact_hash")
    if not isinstance(art_hash, str) or not _SHA256_RE.fullmatch(art_hash):
        return "unstamped"
    if live_hash is not None and art_hash.lower() != live_hash.lower():
        return "hash_tampered"
    continuity = stamp.get("artifact_continuity")
    if continuity not in VALID_ARTIFACT_CONTINUITY:
        return "unstamped"
    if continuity in ("hash-changed", "publisher-changed", "revoked"):
        return "quarantined"
    key_cont = stamp.get("artifact_key_continuity")
    if key_cont not in VALID_KEY_CONTINUITY:
        return "unstamped"
    if key_cont in ("changed", "unknown"):
        return "quarantined"
    if verdict == "HIGH" or stamp.get("jataayu_quarantined") is not False:
        return "quarantined"
    if registry is not None:
        pin = registry.get_artifact(art_id.strip())
        if pin is None:
            if continuity == "pinned-match":
                return "registry_mismatch"
        else:
            if pin.status in ("revoked", "quarantined") or pin.sha256 != art_hash.lower():
                return "registry_mismatch"
            if pin.publisher is not None:
                prov = stamp.get("artifact_provenance")
                stamp_pub = prov.get("publisher") if isinstance(prov, dict) else None
                if stamp_pub != pin.publisher:
                    return "registry_mismatch"
    return "loadable"


def jataayu_is_artifact_loadable(
    stamp: Any,
    *,
    surface: Optional[str] = None,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    live_hash: Optional[str] = None,
) -> bool:
    """Fail-closed loadability check for a stamped artifact (§3.1, §5.5)."""
    resolved_reg = _resolve_registry(registry=registry, registry_path=registry_path)
    return (
        _classify_artifact_status(
            stamp,
            expected_surface=surface,
            registry=resolved_reg,
            live_hash=live_hash,
        )
        == "loadable"
    )


# ---------------------------------------------------------------------------
# Metadata-only receipts (§5.3 — zero payloads, zero file contents, zero secrets)
# ---------------------------------------------------------------------------


def make_artifact_receipt(stamp: dict[str, Any]) -> dict[str, Any]:
    """Metadata-only `artifact_receipt` for one artifact screening decision.

    Every token field is sanitized so malformed/handcrafted stamps can never
    smuggle raw payloads, file contents, or exception messages into the ledger.
    """
    triggers = _sanitize_triggers(stamp.get("jataayu_triggers"))
    rule_ids = list(dict.fromkeys(t["rule_id"] for t in triggers))
    art_hash = stamp.get("artifact_hash")
    hash_prefix = (
        art_hash.lower()[:23]
        if isinstance(art_hash, str) and _SHA256_RE.fullmatch(art_hash)
        else None
    )
    prov = stamp.get("artifact_provenance")
    src = prov.get("source") if isinstance(prov, dict) else None
    raw_cats = stamp.get("jataayu_categories")
    safe_cats = (
        list(dict.fromkeys(_safe_token(c) for c in raw_cats if isinstance(c, str)))
        if isinstance(raw_cats, list)
        else []
    )
    raw_surface = stamp.get("jataayu_surface")
    safe_surface = raw_surface if raw_surface in ARTIFACT_SURFACES else _safe_token(raw_surface)
    raw_cont = stamp.get("artifact_continuity")
    safe_cont = raw_cont if raw_cont in VALID_ARTIFACT_CONTINUITY else _safe_token(raw_cont)
    raw_kcont = stamp.get("artifact_key_continuity")
    safe_kcont = raw_kcont if raw_kcont in VALID_KEY_CONTINUITY else _safe_token(raw_kcont)
    raw_verdict = stamp.get("jataayu_verdict")
    safe_verdict = raw_verdict if raw_verdict in VERDICT_ORDER else "ERROR"
    raw_err = stamp.get("jataayu_screening_error")
    safe_err = _safe_token(raw_err) if raw_err is not None else None
    return {
        "schema_version": 1,
        "kind": "artifact_receipt",
        "ts": stamp.get("jataayu_screened_at") or _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "surface": safe_surface,
        "source": _safe_token(src) if src else None,
        "artifact_id": _safe_artifact_id(stamp.get("artifact_id")),
        "artifact_hash_prefix": hash_prefix,
        "continuity": safe_cont,
        "key_continuity": safe_kcont,
        "verdict": safe_verdict,
        "categories": safe_cats,
        "rule_ids": rule_ids,
        "triggers": triggers,
        "quarantined": bool(stamp.get("jataayu_quarantined")),
        "jataayu_version": _safe_token(stamp.get("jataayu_version")) or _jataayu_version(),
        "policy_version": _safe_token(stamp.get("jataayu_policy_version")),
        "screening_error": safe_err,
    }


def make_key_event_receipt(
    *,
    source: str,
    event_type: str,
    key_id: Optional[str] = None,
    verdict: str = "HIGH",
    resolution: Optional[str] = None,
    policy_version: Optional[str] = None,
) -> dict[str, Any]:
    """Metadata-only `key_event` receipt (§3.4, §5.3)."""
    safe_verdict = verdict if verdict in VERDICT_ORDER else _safe_token(verdict)
    return {
        "schema_version": 1,
        "kind": "key_event",
        "ts": _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "surface": "artifact-key",
        "source": _safe_token(source),
        "event_type": _safe_token(event_type),
        "key_id": _safe_token(key_id) if key_id is not None else None,
        "verdict": safe_verdict,
        "resolution": _safe_token(resolution) if resolution is not None else None,
        "jataayu_version": _jataayu_version(),
        "policy_version": _safe_token(policy_version) or artifact_policy_version(),
    }


def make_execution_taint_receipt(
    *,
    profile: str,
    runner: str,
    taint_reason: str,
    exit_code: Optional[int] = None,
    egress_policy_fingerprint: Optional[str] = None,
    outputs_tainted: bool = True,
    policy_version: Optional[str] = None,
) -> dict[str, Any]:
    """Metadata-only `execution_taint` receipt (§3.5, §5.3)."""
    return {
        "schema_version": 1,
        "kind": "execution_taint",
        "ts": _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "surface": "exec-taint",
        "profile": _safe_token(profile),
        "runner": _safe_token(runner),
        "taint_reason": _safe_token(taint_reason),
        "exit_code": exit_code if type(exit_code) is int else None,
        "egress_policy_fingerprint": _safe_token(egress_policy_fingerprint)
        if egress_policy_fingerprint is not None
        else None,
        "outputs_tainted": bool(outputs_tainted),
        "jataayu_version": _jataayu_version(),
        "policy_version": policy_version or artifact_policy_version(),
    }


def make_credential_release_receipt(
    *,
    requester: str,
    credential_class: str,
    task_id: str,
    taint_state: str,
    decision: str,
    backend: Optional[str] = None,
    policy_version: Optional[str] = None,
) -> dict[str, Any]:
    """Metadata-only `credential_release` receipt (§3.6, §5.3 — NEVER contains secret values)."""
    return {
        "schema_version": 1,
        "kind": "credential_release",
        "ts": _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "surface": "credential-access",
        "requester": _safe_token(requester),
        "credential_class": _safe_token(credential_class),
        "task_id": _safe_token(task_id),
        "taint_state": _safe_token(taint_state),
        "decision": _safe_token(decision),
        "backend": _safe_token(backend) if backend is not None else None,
        "jataayu_version": _jataayu_version(),
        "policy_version": policy_version or artifact_policy_version(),
    }


def append_artifact_receipt(
    path: Optional[Union[str, Path]],
    stamp: dict[str, Any],
) -> dict[str, Any]:
    """Append one `artifact_receipt` line to the locked JSONL ledger."""
    record = make_artifact_receipt(stamp)
    return _append_locked_jsonl(path, record)


def jataayu_audit_loaded_artifacts(
    loaded_items: Iterable[Any],
    *,
    surface: str = "artifact-skill",
    step: str = "artifact_loader",
    stamp_getter: Optional[Callable[[Any], Any]] = None,
    path_getter: Optional[Callable[[Any], Optional[Union[str, Path]]]] = None,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> dict[str, Any]:
    """Reconcile loaded/installed artifacts against valid stamps (§5.3, §7).

    Any item missing a valid loadable stamp — or whose live on-disk hash differs
    from its stamp's `artifact_hash` — is counted under `silent_execution_defects`.
    """
    if surface not in ARTIFACT_SURFACES:
        raise ValueError(
            f"unknown artifact surface {surface!r} — expected one of {list(ARTIFACT_SURFACES)}"
        )
    resolved_reg = _resolve_registry(registry=registry, registry_path=registry_path)
    counts = {
        "total": 0,
        "loadable": 0,
        "defect_unstamped": 0,
        "defect_error": 0,
        "defect_quarantined": 0,
        "defect_unknown_surface": 0,
        "defect_surface_mismatch": 0,
        "defect_hash_tampered": 0,
        "defect_registry_mismatch": 0,
        "silent_execution_defects": 0,
    }
    for item in loaded_items:
        counts["total"] += 1
        stamp = stamp_getter(item) if stamp_getter is not None else item
        live_hash: Optional[str] = None
        if path_getter is not None:
            p = path_getter(item)
            if p is None:
                counts["defect_unstamped"] += 1
                counts["silent_execution_defects"] += 1
                continue
            try:
                live_hash = hash_artifact_path(p)
            except Exception:
                counts["defect_hash_tampered"] += 1
                counts["silent_execution_defects"] += 1
                continue
        status = _classify_artifact_status(
            stamp,
            expected_surface=surface,
            registry=resolved_reg,
            live_hash=live_hash,
        )
        if status == "loadable":
            counts["loadable"] += 1
        else:
            counts[f"defect_{status}"] += 1
            counts["silent_execution_defects"] += 1

    receipt = {
        "schema_version": 1,
        "kind": "artifact_reconciliation",
        "ts": _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "surface": surface,
        "step": _safe_token(step) or "artifact_loader",
        "jataayu_version": _jataayu_version(),
        "policy_version": artifact_policy_version(registry=resolved_reg),
        **counts,
    }
    if emit_receipt:
        _emit_record(receipt)
    if ledger_path is not None:
        _append_locked_jsonl(ledger_path, receipt)
    return receipt
