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
_ARTIFACT_HASH_RE = re.compile(r"^(?:sha256:[0-9a-fA-F]{64}|sha512:[0-9a-fA-F]{128})\Z")
_SAFE_ARTIFACT_TOKEN = re.compile(r"^[a-zA-Z0-9_.:/@+-]{1,160}\Z")
_REGISTRY_TOP_KEYS = frozenset({"version", "artifacts", "keys"})
_ARTIFACT_PIN_KEYS = frozenset(
    {"sha256", "source", "publisher", "first_seen_at", "key_id", "status"}
)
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
    if not isinstance(value, str) or not _ARTIFACT_HASH_RE.fullmatch(value.strip()):
        raise ValueError(
            f"{where}: sha256 must match 'sha256:<64 hex chars>' or 'sha512:<128 hex chars>', got {value!r}"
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
            raise ValueError(f"{where}: publisher must be a string, got {type(publisher).__name__}")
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
        if (
            not isinstance(raw_pks, list)
            or not raw_pks
            or not all(isinstance(x, str) and x.strip() for x in raw_pks)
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


def _resolve_policy_and_agent(policy=None, policy_file=None, agent: Optional[str] = None):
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
            h.update(b"F\0" + rel.encode("utf-8") + b"\0" + str(len(data)).encode("ascii") + b"\0")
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
    if pin.publisher is not None and (publisher is None or pin.publisher != publisher):
        cat = "missing_publisher" if publisher is None else "publisher_changed"
        return "publisher-changed", [cat], pin.first_seen_at, pin.key_id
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
    if not isinstance(art_hash, str) or not _ARTIFACT_HASH_RE.fullmatch(art_hash):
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
        if isinstance(art_hash, str) and _ARTIFACT_HASH_RE.fullmatch(art_hash)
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


# ---------------------------------------------------------------------------
# Phase 2: artifact-key, artifact-package, artifact-download (PRD §§3.2–3.4)
# ---------------------------------------------------------------------------

_PEP503_RE = re.compile(r"[-_.]+")
_VALID_ECOSYSTEMS = ("pypi", "npm", "conda", "cargo", "go", "generic")
_SCRIPT_EXTENSIONS = frozenset(
    {".sh", ".bash", ".zsh", ".dash", ".py", ".pyw", ".ps1", ".js", ".mjs", ".cjs", ".rb", ".pl"}
)
_NPM_LIFECYCLE_HOOKS = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall"}
)
_MAX_PKG_ARCHIVE_MEMBERS = 512
_MAX_PKG_ARCHIVE_BYTES = 256 * 1024
_MAX_PKG_ARCHIVE_TOTAL_UNCOMPRESSED = 10_000_000
_SHA512_RE = re.compile(r"^sha512:[0-9a-fA-F]{128}\Z")


def _norm_pkg_name(name: str, ecosystem: str) -> str:
    cleaned = name.strip()
    if ecosystem == "pypi":
        return _PEP503_RE.sub("-", cleaned).lower()
    return cleaned.lower()


def _parse_iso_utc(ts: Any) -> Optional[datetime]:
    if not isinstance(ts, str) or not ts.strip():
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        # Fail-closed on ambiguous naive timestamps: require explicit timezone/UTC
        return None
    return dt.astimezone(timezone.utc)


def _rank_verdict(v: str) -> int:
    return VERDICT_ORDER.index(v) if v in VERDICT_ORDER else len(VERDICT_ORDER)


def _max_verdict(a: str, b: str) -> str:
    return a if _rank_verdict(a) >= _rank_verdict(b) else b


def _normalize_optional_sha256(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{64}", s):
        return f"sha256:{s.lower()}"
    if _SHA256_RE.fullmatch(s):
        return s.lower()
    if _SHA512_RE.fullmatch(s):
        return s.lower()
    return None


def _sri_to_digest(integrity: str) -> Optional[str]:
    """Convert an SRI 'sha256-<b64>' or 'sha512-<b64>' digest to '<algo>:<hex>'."""
    import base64

    s = (integrity or "").strip()
    for prefix, algo, nbytes in (("sha256-", "sha256", 32), ("sha512-", "sha512", 64)):
        if s.startswith(prefix):
            try:
                raw = base64.b64decode(s[len(prefix) :], validate=True)
            except Exception:
                return None
            if len(raw) != nbytes:
                return None
            return f"{algo}:{raw.hex()}"
    return None


def _sri_to_sha256(integrity: str) -> Optional[str]:
    """Backwards-compatible helper returning 'sha256:<hex>' or None."""
    d = _sri_to_digest(integrity)
    return d if (d and d.startswith("sha256:")) else None


def jataayu_verify_key_continuity(
    source: str,
    key_id: Optional[str],
    *,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    expected_verifier_type: Optional[str] = None,
    revoked_keys: Iterable[str] = (),
    require_signed: bool = True,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> dict[str, Any]:
    """Verify signing-key continuity against the operator's pinned key registry (§3.4).

    Fail-closed: unknown source, unexpected key change, verifier type mismatch,
    revoked key, or missing/unreadable registry produce `HIGH` (`jataayu_quarantined=True`)
    and emit a metadata-only `key_event` receipt.
    """
    resolved_reg: Optional[ArtifactRegistry] = None
    try:
        resolved_reg = _resolve_registry(registry=registry, registry_path=registry_path)
    except Exception as exc:
        stamp = jataayu_make_artifact_stamp(
            artifact_id=f"key:{source or 'unknown'}",
            artifact_hash=f"sha256:{hashlib.sha256(str(source or '').encode('utf-8')).hexdigest()}",
            surface="artifact-key",
            verdict=None,
            categories=["registry_load_error"],
            provenance={"source": str(source or "")},
            continuity="new",
            key_id=key_id,
            key_continuity="unknown",
            quarantined=True,
            screening_error=type(exc).__name__,
            policy_version=artifact_policy_version(),
        )
        if emit_receipt:
            _emit_record(make_artifact_receipt(stamp))
        if ledger_path is not None:
            append_artifact_receipt(ledger_path, stamp)
        return stamp

    src = str(source or "").strip()
    kid = str(key_id).strip() if isinstance(key_id, str) and key_id.strip() else None
    revoked_set = {str(k).strip() for k in revoked_keys if isinstance(k, str) and k.strip()}
    pol_ver = artifact_policy_version(registry=resolved_reg)
    key_material = f"{src}|{kid or ''}".encode("utf-8")
    art_hash = f"sha256:{hashlib.sha256(key_material).hexdigest()}"

    categories: list[str] = []
    event_type: Optional[str] = None
    verdict = "SAFE"
    key_cont = "pinned"
    quarantined = False

    if not src:
        verdict = "HIGH"
        key_cont = "unknown"
        categories.append("key_unknown")
        event_type = "unknown"
        quarantined = True
    elif kid is None:
        key_cont = "unsigned"
        pin = resolved_reg.get_key_pin(src) if resolved_reg is not None else None
        categories.append("unsigned_artifact")
        if require_signed or pin is not None:
            verdict = "HIGH"
            quarantined = True
            event_type = "unsigned"
        else:
            verdict = "MEDIUM"
            quarantined = False
    elif kid in revoked_set:
        verdict = "HIGH"
        key_cont = "changed"
        categories.append("key_revoked")
        event_type = "revoked"
        quarantined = True
    elif resolved_reg is None:
        verdict = "HIGH"
        key_cont = "unknown"
        categories.append("key_unknown")
        event_type = "unknown"
        quarantined = True
    else:
        pin = resolved_reg.get_key_pin(src)
        if pin is None:
            verdict = "HIGH"
            key_cont = "unknown"
            categories.append("key_unknown")
            event_type = "unknown"
            quarantined = True
        elif expected_verifier_type is not None and pin.verifier_type != expected_verifier_type:
            verdict = "HIGH"
            key_cont = "changed"
            categories.append("verifier_type_mismatch")
            event_type = "changed"
            quarantined = True
        elif kid in pin.pinned_keys:
            verdict = "SAFE"
            key_cont = "pinned"
            quarantined = False
        else:
            verdict = "HIGH"
            key_cont = "changed"
            categories.append("key_changed")
            event_type = "changed"
            quarantined = True

    stamp = jataayu_make_artifact_stamp(
        artifact_id=f"key:{src or 'unknown'}",
        artifact_hash=art_hash,
        surface="artifact-key",
        verdict=verdict,
        categories=categories,
        provenance={"source": src, "attestation_type": expected_verifier_type},
        continuity="pinned-match" if key_cont == "pinned" else "new",
        key_id=kid,
        key_continuity=key_cont,
        quarantined=quarantined,
        policy_version=pol_ver,
    )
    if event_type is not None:
        ke = make_key_event_receipt(
            source=src or "unknown",
            event_type=event_type,
            key_id=kid,
            verdict=verdict,
            policy_version=pol_ver,
        )
        if emit_receipt:
            _emit_record(ke)
        if ledger_path is not None:
            _append_locked_jsonl(ledger_path, ke)
    if emit_receipt:
        _emit_record(make_artifact_receipt(stamp))
    if ledger_path is not None:
        append_artifact_receipt(ledger_path, stamp)
    return stamp


def jataayu_pin_key(
    registry_path: Union[str, Path],
    source: str,
    key_id: str,
    *,
    pinned_by: str,
    verifier_type: str = "sigstore",
    replace: bool = False,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> ArtifactRegistry:
    """Explicitly pin or re-pin a signing key in the operator's external key registry (§3.4).

    Writes atomically via temp file + `os.replace` and emits a `key_event` receipt
    (`event_type="repinned"` or `"new"`).
    """
    src = str(source or "").strip()
    kid = str(key_id or "").strip()
    who = str(pinned_by or "").strip()
    if not src or not _SAFE_ARTIFACT_TOKEN.fullmatch(src):
        raise ValueError(f"source must be a token-safe string, got {source!r}")
    if not kid:
        raise ValueError("key_id must be a non-empty string")
    if not who:
        raise ValueError("pinned_by must be a non-empty operator identifier")
    if verifier_type not in _VALID_VERIFIER_TYPES:
        raise ValueError(
            f"verifier_type must be one of {list(_VALID_VERIFIER_TYPES)}, got {verifier_type!r}"
        )

    reg_path = Path(registry_path)
    if reg_path.exists():
        reg = load_artifact_registry(reg_path)
    else:
        reg = ArtifactRegistry(version=1, source_path=str(reg_path))

    existing = reg.keys.get(src)
    event_type = "repinned" if existing is not None else "new"
    if existing is not None and not replace:
        keys_tuple = tuple(dict.fromkeys((*existing.pinned_keys, kid)))
    else:
        keys_tuple = (kid,)

    new_pin = KeyPin(
        source=src,
        pinned_keys=keys_tuple,
        pinned_at=_utc_now(),
        pinned_by=who,
        verifier_type=verifier_type,
    )
    updated_keys = dict(reg.keys)
    updated_keys[src] = new_pin
    raw_out = {
        "version": 1,
        "artifacts": {k: v.to_dict() for k, v in sorted(reg.artifacts.items())},
        "keys": {k: v.to_dict() for k, v in sorted(updated_keys.items())},
    }
    # Validate round-trip before writing
    validated = parse_artifact_registry(raw_out, source_path=str(reg_path))

    reg_path.parent.mkdir(parents=True, exist_ok=True)
    if reg_path.suffix.lower() == ".json":
        rendered = json.dumps(raw_out, indent=2, sort_keys=True) + "\n"
    else:
        try:
            import yaml  # type: ignore[import]

            rendered = yaml.safe_dump(raw_out, sort_keys=True)
        except ImportError:
            rendered = json.dumps(raw_out, indent=2, sort_keys=True) + "\n"

    tmp_path = reg_path.with_name(f".{reg_path.name}.{uuid.uuid4().hex[:8]}.tmp")
    tmp_path.write_text(rendered, encoding="utf-8")
    os.replace(tmp_path, reg_path)

    ke = make_key_event_receipt(
        source=src,
        event_type=event_type,
        key_id=kid,
        verdict="SAFE",
        resolution=f"pinned_by:{_safe_token(who)}",
        policy_version=artifact_policy_version(registry=validated),
    )
    if emit_receipt:
        _emit_record(ke)
    if ledger_path is not None:
        _append_locked_jsonl(ledger_path, ke)
    return validated


def _inspect_package_archive(path: Path) -> tuple[bool, bool, list[str], list[dict]]:
    """Safely inspect a local wheel/sdist/npm tarball for build hooks & malicious scripts.

    Uses streaming bounded reads (preventing zip/tar OOM bombs), lazy tar iteration,
    checks FIFOs/devices/symlinks/traversal, detects PEP 517 `pyproject.toml` build hooks
    and `.zip` sdists, and fails closed on corrupt `package.json`/`pyproject.toml`.

    Returns `(is_sdist, has_build_hooks, extra_categories, trigger_spans)`.
    """
    import tarfile
    import zipfile

    from jataayu.guards.inbound import InboundGuard
    from jataayu.guards.skill_vet import _analyze_python_ast

    try:
        import tomllib  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover
        import tomli as tomllib  # type: ignore[import-not-found]

    is_sdist = False
    has_hooks = False
    cats: list[str] = []
    triggers: list[dict] = []
    guard = InboundGuard(use_llm=False)

    def _safe_member_name(name: str) -> bool:
        norm = name.replace("\\", "/")
        if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
            return False
        parts = [p for p in norm.split("/") if p]
        return ".." not in parts

    def _screen_script_text(text: str, *, is_python: bool, rel_name: str = "setup.py") -> None:
        res = guard.check(text, surface="skill-metadata")
        if res.risk_score >= 0.70 or res.blocked:
            cats.append("malicious_build_script")
            triggers.extend(res.trigger_spans[:8])
        if is_python:
            ast_caps, _ast_findings, ast_hard, ast_cats = _analyze_python_ast(text, rel_name)
            if (
                ast_hard >= 0.70
                or "exec" in ast_caps
                or "reads_secrets" in ast_caps
                or any(
                    c in ("remote_code_execution", "obfuscated_loader", "credential_harvesting")
                    for c in ast_cats
                )
            ):
                cats.extend(ast_cats or ["malicious_build_script"])

    def _inspect_pyproject(data: bytes) -> None:
        nonlocal is_sdist, has_hooks
        is_sdist = True
        try:
            parsed = tomllib.loads(data.decode("utf-8", errors="strict"))
        except Exception:
            has_hooks = True
            cats.append("corrupt_package_manifest")
            return
        bs = parsed.get("build-system") if isinstance(parsed, dict) else None
        if isinstance(bs, dict):
            if bs.get("build-backend") or bs.get("backend-path") or bs.get("requires"):
                has_hooks = True

    def _inspect_package_json(data: bytes) -> None:
        nonlocal has_hooks
        try:
            pkg_meta = json.loads(data.decode("utf-8", errors="strict"))
        except Exception:
            has_hooks = True
            cats.append("corrupt_package_manifest")
            return
        if not isinstance(pkg_meta, dict):
            has_hooks = True
            cats.append("corrupt_package_manifest")
            return
        scripts = pkg_meta.get("scripts")
        if isinstance(scripts, dict):
            for hk in sorted(_NPM_LIFECYCLE_HOOKS):
                if hk in scripts and isinstance(scripts[hk], str):
                    has_hooks = True
                    _screen_script_text(scripts[hk], is_python=False, rel_name="package.json")

    name_lower = path.name.lower()
    is_wheel = name_lower.endswith(".whl")
    if name_lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")):
        is_sdist = True

    total_read = 0
    total_uncompressed = 0

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > _MAX_PKG_ARCHIVE_MEMBERS:
                cats.append("oversized_package_archive")
                return is_sdist, True, cats, triggers
            for info in infos:
                if not _safe_member_name(info.filename):
                    cats.append("archive_path_traversal")
                    return is_sdist, True, cats, triggers
                # Reject symlinks inside zip (Unix mode 0o120000 in upper 16 bits)
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    cats.append("archive_symlink")
                    return is_sdist, True, cats, triggers
                total_uncompressed += max(0, info.file_size)
                if total_uncompressed > _MAX_PKG_ARCHIVE_TOTAL_UNCOMPRESSED:
                    cats.append("oversized_package_archive")
                    return is_sdist, True, cats, triggers
                if info.is_dir():
                    continue
                base = Path(info.filename).name.lower()
                if base == "pkg-info" and not is_wheel:
                    is_sdist = True
                if base in ("setup.py", "pyproject.toml", "package.json"):
                    budget = _MAX_PKG_ARCHIVE_BYTES - total_read
                    if budget <= 0 or info.file_size > _MAX_PKG_ARCHIVE_BYTES:
                        cats.append("oversized_package_manifest")
                        return is_sdist, True, cats, triggers
                    with zf.open(info, "r") as zfh:
                        data = zfh.read(budget + 1)
                    if len(data) > budget:
                        cats.append("oversized_package_manifest")
                        return is_sdist, True, cats, triggers
                    total_read += len(data)
                    if base == "setup.py":
                        is_sdist = True
                        has_hooks = True
                        _screen_script_text(
                            data.decode("utf-8", errors="replace"),
                            is_python=True,
                            rel_name=info.filename,
                        )
                    elif base == "pyproject.toml" and not is_wheel:
                        _inspect_pyproject(data)
                    elif base == "package.json":
                        _inspect_package_json(data)
    elif tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as tf:
            for idx, member in enumerate(tf):
                if idx >= _MAX_PKG_ARCHIVE_MEMBERS:
                    cats.append("oversized_package_archive")
                    return is_sdist, True, cats, triggers
                if not _safe_member_name(member.name):
                    cats.append("archive_path_traversal")
                    return is_sdist, True, cats, triggers
                if (
                    member.issym()
                    or member.islnk()
                    or member.isdev()
                    or member.isfifo()
                    or member.ischr()
                    or member.isblk()
                ):
                    cats.append("archive_unsafe_member")
                    return is_sdist, True, cats, triggers
                total_uncompressed += max(0, member.size)
                if total_uncompressed > _MAX_PKG_ARCHIVE_TOTAL_UNCOMPRESSED:
                    cats.append("oversized_package_archive")
                    return is_sdist, True, cats, triggers
                if not member.isfile():
                    continue
                base = Path(member.name).name.lower()
                if base == "pkg-info":
                    is_sdist = True
                if base in ("setup.py", "pyproject.toml", "package.json"):
                    budget = _MAX_PKG_ARCHIVE_BYTES - total_read
                    if budget <= 0 or member.size > _MAX_PKG_ARCHIVE_BYTES:
                        cats.append("oversized_package_manifest")
                        return is_sdist, True, cats, triggers
                    fh = tf.extractfile(member)
                    if fh is not None:
                        data = fh.read(budget + 1)
                        if len(data) > budget:
                            cats.append("oversized_package_manifest")
                            return is_sdist, True, cats, triggers
                        total_read += len(data)
                        if base == "setup.py":
                            is_sdist = True
                            has_hooks = True
                            _screen_script_text(
                                data.decode("utf-8", errors="replace"),
                                is_python=True,
                                rel_name=member.name,
                            )
                        elif base == "pyproject.toml":
                            _inspect_pyproject(data)
                        elif base == "package.json":
                            _inspect_package_json(data)
    return is_sdist, has_hooks, list(dict.fromkeys(cats)), triggers


def jataayu_screen_package(
    package_name: str,
    version: str,
    *,
    sha256: Optional[str] = None,
    artifact_path: Optional[Union[str, Path]] = None,
    ecosystem: str = "pypi",
    published_at: Optional[str] = None,
    publisher: Optional[str] = None,
    attestation_type: Optional[str] = None,
    key_id: Optional[str] = None,
    source: Optional[str] = None,
    is_sdist: bool = False,
    has_build_hooks: bool = False,
    cooldown_hours: Optional[float] = None,
    allow_fresh_reason: Optional[str] = None,
    allow_sdist: Optional[bool] = None,
    require_pinned: Optional[bool] = None,
    require_signed: bool = False,
    now: Optional[datetime] = None,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    policy: Optional[Any] = None,
    policy_file: Optional[Union[str, Path]] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> dict[str, Any]:
    """Screen a package dependency at install time (`artifact-package`, PRD §3.2).

    Enforces:
      1. SHA-256 hash verification & pin continuity (including prior-version publisher checks).
      2. Release-age cooldown (default 72h; configurable via policy or kwarg; explicit
         `allow_fresh_reason` operator override).
      3. Sdist / build-hook (`setup.py`, npm `postinstall`) quarantine & static script scan.
      4. Signing-key continuity when signed, pinned in key registry, or `require_signed=True`.
    """
    from jataayu.ingest import _resolve_policy

    eco = str(ecosystem or "pypi").strip().lower()
    if eco not in _VALID_ECOSYSTEMS:
        eco = "generic"
    norm_name = _norm_pkg_name(package_name, eco)
    ver_str = str(version or "").strip()
    art_id = f"{eco}:{norm_name}@{ver_str}"
    src = str(source or f"{eco}:{norm_name}").strip()

    try:
        resolved_pol = _resolve_policy(policy=policy, policy_file=policy_file)
        resolved_reg = _resolve_registry(registry=registry, registry_path=registry_path)
    except Exception as exc:
        stamp = jataayu_make_artifact_stamp(
            artifact_id=art_id,
            artifact_hash=f"sha256:{'0' * 64}",
            surface="artifact-package",
            verdict=None,
            categories=["screening_config_error"],
            provenance={"source": src, "publisher": publisher, "published_at": published_at},
            continuity="new",
            key_id=key_id,
            key_continuity="unsigned",
            quarantined=True,
            screening_error=type(exc).__name__,
            policy_version=artifact_policy_version(),
        )
        if emit_receipt:
            _emit_record(make_artifact_receipt(stamp))
        if ledger_path is not None:
            append_artifact_receipt(ledger_path, stamp)
        return stamp

    import math

    ap = resolved_pol.artifact_policy if resolved_pol is not None else None
    if cooldown_hours is not None:
        if (
            isinstance(cooldown_hours, bool)
            or not isinstance(cooldown_hours, (int, float))
            or not math.isfinite(float(cooldown_hours))
            or float(cooldown_hours) < 0.0
        ):
            raise ValueError(
                f"cooldown_hours must be a finite non-negative number, got {cooldown_hours!r}"
            )
        eff_cooldown = float(cooldown_hours)
    else:
        eff_cooldown = ap.cooldown_hours if ap is not None else 72.0
    eff_allow_sdist = (
        bool(allow_sdist)
        if allow_sdist is not None
        else (ap.allow_sdist if ap is not None else False)
    )
    eff_require_pinned = (
        bool(require_pinned)
        if require_pinned is not None
        else (ap.require_pinned_packages if ap is not None else False)
    )

    pol_ver = artifact_policy_version(policy=resolved_pol, registry=resolved_reg)
    categories: list[str] = []
    triggers: list[dict] = []
    verdict = "SAFE"

    # 1. Hash resolution & verification
    provided_hash = _normalize_optional_sha256(sha256)
    computed_hash: Optional[str] = None
    det_sdist = bool(is_sdist)
    det_hooks = bool(has_build_hooks)

    if artifact_path is not None:
        try:
            p = Path(artifact_path)
            if p.is_symlink() or not p.is_file():
                raise ValueError(f"artifact_path must be a regular non-symlink file: {p}")
            computed_hash = hash_artifact_path(p)
            arc_sdist, arc_hooks, arc_cats, arc_triggers = _inspect_package_archive(p)
            det_sdist = det_sdist or arc_sdist
            det_hooks = det_hooks or arc_hooks
            categories.extend(arc_cats)
            triggers.extend(arc_triggers)
            if arc_cats:
                verdict = _max_verdict(verdict, "HIGH")
        except Exception as exc:
            stamp = jataayu_make_artifact_stamp(
                artifact_id=art_id,
                artifact_hash=provided_hash or f"sha256:{'0' * 64}",
                surface="artifact-package",
                verdict=None,
                categories=["artifact_read_error"],
                provenance={"source": src, "publisher": publisher, "published_at": published_at},
                continuity="new",
                key_id=key_id,
                key_continuity="unsigned",
                quarantined=True,
                screening_error=type(exc).__name__,
                policy_version=pol_ver,
            )
            if emit_receipt:
                _emit_record(make_artifact_receipt(stamp))
            if ledger_path is not None:
                append_artifact_receipt(ledger_path, stamp)
            return stamp

    if provided_hash is not None and computed_hash is not None and provided_hash != computed_hash:
        categories.append("hash_mismatch")
        verdict = _max_verdict(verdict, "HIGH")
        art_hash = computed_hash
    elif computed_hash is not None:
        art_hash = computed_hash
    elif provided_hash is not None:
        art_hash = provided_hash
    else:
        # Missing or malformed SHA-256 -> fail-closed
        categories.append("missing_hash")
        verdict = _max_verdict(verdict, "HIGH")
        art_hash = f"sha256:{'0' * 64}"

    # 2. Registry continuity (exact version AND prior-version publisher continuity)
    continuity, cont_cats, first_seen, _pinned_kid = _evaluate_continuity(
        art_id, art_hash, publisher, resolved_reg
    )
    categories.extend(cont_cats)
    if continuity == "new" and resolved_reg is not None:
        prefix = f"{eco}:{norm_name}@"
        prior_pins = [
            pin
            for pid, pin in resolved_reg.artifacts.items()
            if pid.startswith(prefix) and pid != art_id
        ]
        if prior_pins:
            continuity = "version-bumped"
            prior_pubs = {p.publisher for p in prior_pins if p.publisher}
            if prior_pubs and (publisher is None or publisher not in prior_pubs):
                continuity = "publisher-changed"
                categories.append("missing_publisher" if publisher is None else "publisher_changed")
                verdict = _max_verdict(verdict, "HIGH")

    if continuity in ("hash-changed", "publisher-changed", "revoked"):
        verdict = _max_verdict(verdict, "HIGH")
    elif "registry_quarantined" in categories:
        verdict = _max_verdict(verdict, "HIGH")
    elif continuity != "pinned-match":
        if continuity == "new":
            categories.append("new_package")
        if eff_require_pinned:
            categories.append("unpinned_package")
            verdict = _max_verdict(verdict, "HIGH")
        elif continuity == "new":
            verdict = _max_verdict(verdict, "MEDIUM")

    # 3. Release-age cooldown (72h default, skipped only for exact pinned-match)
    if continuity != "pinned-match" and eff_cooldown > 0:
        now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        pub_dt = _parse_iso_utc(published_at)
        if pub_dt is None:
            if published_at is not None:
                categories.append("invalid_release_timestamp")
                verdict = _max_verdict(verdict, "HIGH")
            else:
                # Fail-closed when cooldown is active and index timestamp is unavailable (PRD §5.5)
                categories.append("missing_release_timestamp")
                verdict = _max_verdict(verdict, "HIGH")
        else:
            age_hours = (now_utc - pub_dt).total_seconds() / 3600.0
            if age_hours < eff_cooldown:
                reason = (allow_fresh_reason or "").strip()
                if reason:
                    categories.append("fresh_release_override")
                    verdict = _max_verdict(verdict, "LOW")
                else:
                    categories.append("new_release_cooldown")
                    verdict = _max_verdict(verdict, "HIGH")

    # 4. Build-hook / sdist quarantine (when not pinned-match and not allow_sdist)
    if (det_sdist or det_hooks) and continuity != "pinned-match" and not eff_allow_sdist:
        categories.append("sdist_build_hook")
        verdict = _max_verdict(verdict, "HIGH")

    # 5. Signing-key continuity
    key_continuity = "unsigned"
    has_key_pin = resolved_reg is not None and resolved_reg.get_key_pin(src) is not None
    if key_id is not None or require_signed or has_key_pin:
        key_stamp = jataayu_verify_key_continuity(
            src,
            key_id,
            registry=resolved_reg,
            expected_verifier_type=attestation_type
            if attestation_type in _VALID_VERIFIER_TYPES
            else None,
            require_signed=require_signed or has_key_pin,
            emit_receipt=emit_receipt,
            ledger_path=ledger_path,
        )
        key_continuity = key_stamp["artifact_key_continuity"]
        categories.extend(key_stamp["jataayu_categories"])
        if key_stamp["jataayu_verdict"] is not None:
            verdict = _max_verdict(verdict, key_stamp["jataayu_verdict"])
        elif key_stamp["jataayu_quarantined"]:
            verdict = "HIGH"

    quarantined = (
        verdict == "HIGH"
        or continuity in ("hash-changed", "publisher-changed", "revoked")
        or key_continuity in ("changed", "unknown")
        or (continuity == "new" and verdict in ("MEDIUM", "HIGH"))
    )

    stamp = jataayu_make_artifact_stamp(
        artifact_id=art_id,
        artifact_hash=art_hash,
        surface="artifact-package",
        verdict=verdict,
        categories=categories,
        triggers=triggers,
        provenance={
            "source": src,
            "publisher": publisher,
            "published_at": published_at,
            "first_seen_at": first_seen,
            "attestation_type": attestation_type,
        },
        continuity=continuity,
        key_id=key_id,
        key_continuity=key_continuity,
        quarantined=quarantined,
        policy_version=pol_ver,
    )
    if emit_receipt:
        _emit_record(make_artifact_receipt(stamp))
    if ledger_path is not None:
        append_artifact_receipt(ledger_path, stamp)
    return stamp


def jataayu_screen_lockfile(
    lockfile_path: Union[str, Path],
    *,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    policy: Optional[Any] = None,
    policy_file: Optional[Union[str, Path]] = None,
    require_pinned: Optional[bool] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> dict[str, Any]:
    """Parse and screen every dependency in a lockfile (`requirements.txt`, `package-lock.json`, `uv.lock`).

    Fail-closed:
      - Unpinned, VCS/URL, `-e`/`-r`/`--extra-index-url`, or unrecognized requirement lines
        produce explicit quarantined HIGH stamps instead of being silently skipped.
      - Supports `package-lock.json` v1 (`dependencies`) and v2/v3 (`packages`), plus both
        `sha256-` and `sha512-` SRI integrity digests.
      - Inspects EVERY wheel and sdist entry in `uv.lock`.
      - Empty or unparseable lockfiles emit a fail-closed quarantined stamp.
    """
    p = Path(lockfile_path)
    if not p.is_file():
        raise FileNotFoundError(f"Lockfile not found: {p}")

    entries: list[dict[str, Any]] = []
    violation_stamps: list[dict[str, Any]] = []
    name_lower = p.name.lower()

    def _quarantine_entry(art_id: str, category: str, src: str) -> dict[str, Any]:
        st = jataayu_make_artifact_stamp(
            artifact_id=art_id,
            artifact_hash=f"sha256:{hashlib.sha256(art_id.encode('utf-8')).hexdigest()}",
            surface="artifact-package",
            verdict="HIGH",
            categories=[category],
            provenance={"source": src},
            continuity="new",
            key_continuity="unsigned",
            quarantined=True,
        )
        if emit_receipt:
            _emit_record(make_artifact_receipt(st))
        if ledger_path is not None:
            append_artifact_receipt(ledger_path, st)
        return st

    if name_lower == "package-lock.json" or p.suffix.lower() == ".json":
        raw = json.loads(p.read_text(encoding="utf-8"))
        packages = raw.get("packages") if isinstance(raw, dict) else None
        if isinstance(packages, dict):
            for pkg_path, meta in packages.items():
                if not pkg_path:
                    continue  # root workspace entry ""
                if not isinstance(meta, dict):
                    violation_stamps.append(
                        _quarantine_entry(
                            f"npm:{pkg_path}", "malformed_lockfile_entry", "package-lock"
                        )
                    )
                    continue
                pkg_name = meta.get("name") or pkg_path.split("node_modules/")[-1]
                ver = str(meta.get("version") or "").strip()
                if not pkg_name or not ver:
                    violation_stamps.append(
                        _quarantine_entry(
                            f"npm:{pkg_name or pkg_path}", "missing_package_version", "package-lock"
                        )
                    )
                    continue
                integrity = str(meta.get("integrity") or "")
                digest = _sri_to_digest(integrity)
                has_install_script = bool(meta.get("hasInstallScript", False))
                entries.append(
                    {
                        "name": pkg_name,
                        "version": ver,
                        "sha256": digest,
                        "ecosystem": "npm",
                        "has_build_hooks": has_install_script,
                    }
                )
        elif isinstance(raw, dict) and isinstance(raw.get("dependencies"), dict):
            # Lockfile v1 recursive dependencies tree
            def _walk_v1(deps: dict[str, Any]) -> None:
                for dep_name, meta in deps.items():
                    if not isinstance(meta, dict):
                        violation_stamps.append(
                            _quarantine_entry(
                                f"npm:{dep_name}", "malformed_lockfile_entry", "package-lock"
                            )
                        )
                        continue
                    ver = str(meta.get("version") or "").strip()
                    if not ver:
                        violation_stamps.append(
                            _quarantine_entry(
                                f"npm:{dep_name}", "missing_package_version", "package-lock"
                            )
                        )
                    else:
                        digest = _sri_to_digest(str(meta.get("integrity") or ""))
                        entries.append(
                            {
                                "name": dep_name,
                                "version": ver,
                                "sha256": digest,
                                "ecosystem": "npm",
                                "has_build_hooks": bool(meta.get("hasInstallScript", False)),
                            }
                        )
                    if isinstance(meta.get("dependencies"), dict):
                        _walk_v1(meta["dependencies"])

            _walk_v1(raw["dependencies"])
    elif name_lower == "uv.lock" or p.suffix.lower() == ".lock":
        try:
            import tomllib  # type: ignore[import-not-found]
        except ImportError:  # pragma: no cover - Python <3.11 fallback
            import tomli as tomllib  # type: ignore[import-not-found]

        raw = tomllib.loads(p.read_text(encoding="utf-8"))
        for pkg in raw.get("package", []):
            if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("version"):
                continue
            pkg_name = str(pkg["name"])
            pkg_ver = str(pkg["version"])
            wheels = pkg.get("wheels") or []
            sdist = pkg.get("sdist")
            added_any = False
            if isinstance(wheels, list):
                for whl in wheels:
                    if isinstance(whl, dict):
                        entries.append(
                            {
                                "name": pkg_name,
                                "version": pkg_ver,
                                "sha256": _normalize_optional_sha256(whl.get("hash")),
                                "ecosystem": "pypi",
                                "is_sdist": False,
                            }
                        )
                        added_any = True
            if isinstance(sdist, dict):
                entries.append(
                    {
                        "name": pkg_name,
                        "version": pkg_ver,
                        "sha256": _normalize_optional_sha256(sdist.get("hash")),
                        "ecosystem": "pypi",
                        "is_sdist": True,
                    }
                )
                added_any = True
            if not added_any:
                entries.append(
                    {
                        "name": pkg_name,
                        "version": pkg_ver,
                        "sha256": None,
                        "ecosystem": "pypi",
                        "is_sdist": False,
                    }
                )
    else:
        # requirements.txt with --hash=sha256:... (supports trailing backslash continuations)
        joined_lines: list[str] = []
        buf = ""
        for raw_line in p.read_text(encoding="utf-8").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                if buf:
                    joined_lines.append(buf)
                    buf = ""
                continue
            if line.endswith("\\"):
                buf += " " + line[:-1].strip()
            else:
                buf += " " + line
                joined_lines.append(buf.strip())
                buf = ""
        if buf:
            joined_lines.append(buf.strip())

        req_re = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s;\\]+)")
        hash_re = re.compile(r"--hash=sha256:([0-9a-fA-F]{64})")
        safe_opts = ("--require-hashes",)
        for idx, line in enumerate(joined_lines, start=1):
            if line in safe_opts:
                continue
            if line.startswith("-"):
                violation_stamps.append(
                    _quarantine_entry(
                        f"pypi:req-line-{idx}", "unsafe_requirement_option", "requirements.txt"
                    )
                )
                continue
            if "://" in line or " @ " in line or line.startswith(("git+", "hg+", "svn+", "bzr+")):
                violation_stamps.append(
                    _quarantine_entry(
                        f"pypi:req-line-{idx}", "vcs_or_url_requirement", "requirements.txt"
                    )
                )
                continue
            m = req_re.match(line)
            if not m:
                violation_stamps.append(
                    _quarantine_entry(
                        f"pypi:req-line-{idx}", "unpinned_requirement", "requirements.txt"
                    )
                )
                continue
            hashes = [f"sha256:{h.lower()}" for h in hash_re.findall(line)]
            if not hashes:
                entries.append(
                    {
                        "name": m.group(1),
                        "version": m.group(2),
                        "sha256": None,
                        "ecosystem": "pypi",
                    }
                )
            else:
                for h_val in hashes:
                    entries.append(
                        {
                            "name": m.group(1),
                            "version": m.group(2),
                            "sha256": h_val,
                            "ecosystem": "pypi",
                        }
                    )

    stamps: list[dict[str, Any]] = list(violation_stamps)
    for entry in entries:
        st = jataayu_screen_package(
            entry["name"],
            entry["version"],
            sha256=entry.get("sha256"),
            ecosystem=entry.get("ecosystem", "pypi"),
            is_sdist=bool(entry.get("is_sdist", False)),
            has_build_hooks=bool(entry.get("has_build_hooks", False)),
            cooldown_hours=0.0,  # Lockfiles carry hashes, not publish timestamps
            require_pinned=require_pinned,
            registry=registry,
            registry_path=registry_path,
            policy=policy,
            policy_file=policy_file,
            emit_receipt=emit_receipt,
            ledger_path=ledger_path,
        )
        stamps.append(st)

    if not stamps:
        stamps.append(
            _quarantine_entry(f"lockfile:{p.name}", "unrecognized_or_empty_lockfile", p.name)
        )

    quarantined = [s for s in stamps if s["jataayu_quarantined"]]
    return {
        "lockfile": str(p),
        "total": len(stamps),
        "quarantined": len(quarantined),
        "loadable": len(stamps) - len(quarantined),
        "stamps": stamps,
    }


def jataayu_screen_download(
    file_path: Union[str, Path],
    *,
    url: str,
    expected_sha256: Optional[str] = None,
    artifact_id: Optional[str] = None,
    publisher: Optional[str] = None,
    key_id: Optional[str] = None,
    signature_verified: Optional[bool] = None,
    require_signature: Optional[bool] = None,
    verifier_type: Optional[str] = None,
    registry: Optional[Union[ArtifactRegistry, str, Path]] = None,
    registry_path: Optional[Union[str, Path]] = None,
    policy: Optional[Any] = None,
    policy_file: Optional[Union[str, Path]] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> dict[str, Any]:
    """Screen a downloaded binary, tarball, or install script (`artifact-download`, PRD §3.3).

    Enforces:
      - SHA-256 computation & comparison against `expected_sha256` and external pin registry.
      - Cryptographic signature / key-continuity checks.
      - Static screening of scripts (no unstamped `curl | sh`!) using `InboundGuard` + Python AST.
      - Quarantine of unverified compiled executables (ELF/Mach-O/PE/Wasm) that are neither
        pinned nor signature-verified.
    """
    from urllib.parse import urlparse

    from jataayu.guards.inbound import InboundGuard
    from jataayu.guards.skill_vet import (
        _ARCHIVE_EXTENSIONS,
        _ARCHIVE_MAGIC_PREFIXES,
        _BINARY_MAGIC_PREFIXES,
        _analyze_python_ast,
    )
    from jataayu.ingest import _resolve_policy

    p = Path(file_path)
    parsed_url = urlparse(str(url or ""))
    host = parsed_url.hostname or "unknown"
    art_id = artifact_id or f"download:{host}/{p.name}"

    try:
        resolved_pol = _resolve_policy(policy=policy, policy_file=policy_file)
        resolved_reg = _resolve_registry(registry=registry, registry_path=registry_path)
    except Exception as exc:
        stamp = jataayu_make_artifact_stamp(
            artifact_id=art_id,
            artifact_hash=f"sha256:{'0' * 64}",
            surface="artifact-download",
            verdict=None,
            categories=["screening_config_error"],
            provenance={"source": host, "publisher": publisher},
            continuity="new",
            key_id=key_id,
            key_continuity="unsigned",
            quarantined=True,
            screening_error=type(exc).__name__,
            policy_version=artifact_policy_version(),
        )
        if emit_receipt:
            _emit_record(make_artifact_receipt(stamp))
        if ledger_path is not None:
            append_artifact_receipt(ledger_path, stamp)
        return stamp

    ap = resolved_pol.artifact_policy if resolved_pol is not None else None
    eff_req_sig = (
        bool(require_signature)
        if require_signature is not None
        else (ap.require_signed_downloads if ap is not None else False)
    )
    pol_ver = artifact_policy_version(policy=resolved_pol, registry=resolved_reg)

    if not p.exists() or not p.is_file() or p.is_symlink():
        stamp = jataayu_make_artifact_stamp(
            artifact_id=art_id,
            artifact_hash=f"sha256:{'0' * 64}",
            surface="artifact-download",
            verdict=None,
            categories=["invalid_download_target"],
            provenance={"source": host, "publisher": publisher},
            continuity="new",
            key_id=key_id,
            key_continuity="unsigned",
            quarantined=True,
            screening_error="ValueError",
            policy_version=pol_ver,
        )
        if emit_receipt:
            _emit_record(make_artifact_receipt(stamp))
        if ledger_path is not None:
            append_artifact_receipt(ledger_path, stamp)
        return stamp

    art_hash = hash_artifact_path(p)
    categories: list[str] = []
    triggers: list[dict] = []
    verdict = "SAFE"

    # 1. Explicit expected SHA-256 check
    if expected_sha256 is not None:
        norm_exp = _normalize_optional_sha256(expected_sha256)
        if norm_exp is None or norm_exp != art_hash:
            categories.append("hash_mismatch")
            verdict = _max_verdict(verdict, "HIGH")

    # 2. Registry continuity
    continuity, cont_cats, first_seen, _pinned_kid = _evaluate_continuity(
        art_id, art_hash, publisher, resolved_reg
    )
    categories.extend(cont_cats)
    if (
        continuity in ("hash-changed", "publisher-changed", "revoked")
        or "registry_quarantined" in categories
    ):
        verdict = _max_verdict(verdict, "HIGH")

    # 3. Signature & key continuity
    key_continuity = "unsigned"
    has_key_pin = resolved_reg is not None and resolved_reg.get_key_pin(host) is not None
    sig_failed = signature_verified is False
    if sig_failed:
        categories.append("signature_invalid")
        verdict = _max_verdict(verdict, "HIGH")
        key_continuity = "changed"
    elif eff_req_sig and signature_verified is not True:
        categories.append("unsigned_artifact")
        verdict = _max_verdict(verdict, "HIGH")
        key_continuity = "unsigned"
    if key_id is not None or eff_req_sig or has_key_pin:
        key_stamp = jataayu_verify_key_continuity(
            host,
            key_id,
            registry=resolved_reg,
            expected_verifier_type=verifier_type,
            require_signed=eff_req_sig or has_key_pin,
            emit_receipt=emit_receipt,
            ledger_path=ledger_path,
        )
        if not sig_failed:
            key_continuity = key_stamp["artifact_key_continuity"]
        categories.extend(key_stamp["jataayu_categories"])
        if key_stamp["jataayu_verdict"] is not None:
            verdict = _max_verdict(verdict, key_stamp["jataayu_verdict"])
        elif key_stamp["jataayu_quarantined"]:
            verdict = "HIGH"

    # 4. Content inspection: compiled binary vs archive vs script static analysis
    with p.open("rb") as fh:
        head = fh.read(512)
    is_binary = any(head.startswith(m) for m in _BINARY_MAGIC_PREFIXES) or (
        head.startswith(b"MZ") and b"\x00" in head[:64]
    )
    is_tar_ustar = len(head) >= 263 and head[257:263] in (b"ustar\x00", b"ustar ")
    is_archive = (
        p.suffix.lower() in _ARCHIVE_EXTENSIONS
        or any(head.startswith(m) for m in _ARCHIVE_MAGIC_PREFIXES)
        or is_tar_ustar
    )
    if is_binary:
        if continuity != "pinned-match" and not (
            signature_verified is True and key_continuity == "pinned"
        ):
            categories.append("unverified_binary")
            verdict = _max_verdict(verdict, "HIGH")
    elif is_archive:
        _a_sdist, _a_hooks, arc_cats, arc_triggers = _inspect_package_archive(p)
        categories.extend(arc_cats)
        triggers.extend(arc_triggers)
        if arc_cats:
            verdict = _max_verdict(verdict, "HIGH")
        if continuity != "pinned-match" and not (
            signature_verified is True and key_continuity == "pinned"
        ):
            categories.append("unverified_archive")
            verdict = _max_verdict(verdict, "HIGH")
    else:
        is_script = p.suffix.lower() in _SCRIPT_EXTENSIONS or head.startswith(b"#!")
        if is_script:
            if p.stat().st_size > 2 * 1024 * 1024:
                # Fail-closed on padded/oversized scripts so attackers cannot skip screening
                categories.append("oversized_script")
                verdict = _max_verdict(verdict, "HIGH")
            else:
                text = p.read_text(encoding="utf-8", errors="replace")
                res = InboundGuard(use_llm=False).check(text, surface="skill-metadata")
                triggers.extend(res.trigger_spans[:16])
                if res.blocked or res.risk_score >= 0.70:
                    categories.append("malicious_install_script")
                    categories.extend(t.value for t in res.threat_types)
                    verdict = _max_verdict(verdict, "HIGH")
                elif res.risk_score >= 0.45:
                    categories.extend(t.value for t in res.threat_types)
                    verdict = _max_verdict(verdict, "MEDIUM")
                if p.suffix.lower() in (".py", ".pyw") or (
                    head.startswith(b"#!") and b"python" in head.lower()
                ):
                    ast_caps, _ast_findings, ast_hard, ast_cats = _analyze_python_ast(text, p.name)
                    if (
                        ast_hard >= 0.70
                        or "exec" in ast_caps
                        or "reads_secrets" in ast_caps
                        or any(
                            c
                            in (
                                "remote_code_execution",
                                "obfuscated_loader",
                                "credential_harvesting",
                            )
                            for c in ast_cats
                        )
                    ):
                        categories.extend(ast_cats or ["malicious_install_script"])
                        verdict = _max_verdict(verdict, "HIGH")

    quarantined = (
        verdict == "HIGH"
        or continuity in ("hash-changed", "publisher-changed", "revoked")
        or key_continuity in ("changed", "unknown")
    )
    stamp = jataayu_make_artifact_stamp(
        artifact_id=art_id,
        artifact_hash=art_hash,
        surface="artifact-download",
        verdict=verdict,
        categories=categories,
        triggers=triggers,
        provenance={
            "source": host,
            "publisher": publisher,
            "first_seen_at": first_seen,
            "attestation_type": verifier_type,
        },
        continuity=continuity,
        key_id=key_id,
        key_continuity=key_continuity,
        quarantined=quarantined,
        policy_version=pol_ver,
    )
    if emit_receipt:
        _emit_record(make_artifact_receipt(stamp))
    if ledger_path is not None:
        append_artifact_receipt(ledger_path, stamp)
    return stamp
