"""
Jataayu ingest security layer (v0.5.0).

Implements PRD notes/prd-v0.5.0-ingest-security-layer.md §5 for the core library:

  - screening at ingest under one of the ingest surface profiles (§5.2),
  - a verdict stamp that travels with the item (§5.3),
  - a metadata-only receipt per screening decision (§5.4), with optional
    token-safe `source` attribution for per-source weekly audits (§6–§7),
  - a steering-eligibility predicate encoding quarantine-from-reasoning (§2)
    and the per-consumer failure behaviour (§5.6),
  - steering-consumption filtering & auditing helpers (§7) so silent
    consumption of quarantined/unstamped items is detectable via the ledger,
  - concurrency-safe (`fcntl.flock`) fleet ledger appending with
    `JATAAYU_LEDGER_PATH` default resolution.

A stamp is a plain dict so each project can persist it as columns/fields in its
own store. The six `jataayu_*` fields named in §5.3 are always present; extra
fields (`jataayu_risk_score`, `jataayu_sanitized`, `jataayu_screening_error`,
`jataayu_source`) carry the rest of what a consumer needs to apply §5.6 and
per-source telemetry without re-screening.

Failure contract (§5.6): screening never raises for bad *content*. If screening
itself fails, the stamp has `jataayu_verdict=None`,
`jataayu_screening_error=<exception class name>` (never the exception message,
which may embed content), and `jataayu_quarantined=True`. Steering consumers
must exclude such items (fail-closed); non-steering consumers such as
classification may still process them (fail-open with receipt). Pass
`on_error="raise"` only where the caller wants the exception itself.

Unknown ingest surfaces raise ValueError: an unregistered surface would
otherwise be screened under the silent default profile, which looks like the
real thing and is not.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None

from jataayu.core.threat import ThreatLevel, ThreatResult
from jataayu.surfaces.profiles import SURFACE_PROFILES

VERDICT_ORDER = ("SAFE", "LOW", "MEDIUM", "HIGH")

# Generic host-neutral ingest presets (v0.5.1 — preferred for new integrations).
GENERIC_INGEST_SURFACES = ("social-stream", "news-feed", "action-feed")

# All built-in ingest surfaces (generic presets + legacy v0.5.0 deployment aliases).
INGEST_SURFACES = (
    "social-stream",
    "news-feed",
    "action-feed",
    "sangraha-item",
    "arbitrage-feed",
    "prahaar-news",
)

DEFAULT_FLEET_LEDGER_ENV = "JATAAYU_LEDGER_PATH"

# Pattern-ID tag -> stamp category, for categories finer than ThreatType.
# Delimiter injection is pattern PI-006 under ThreatType.PROMPT_INJECTION, but
# §5.3 names it as a category, so the stamp exposes it explicitly.
_DERIVED_CATEGORIES = (("PI-006", "delimiter_injection"),)

_SAFE_TOKEN = re.compile(r"[a-zA-Z0-9_.:/+-]{1,100}\Z")
_MAX_TRIGGER_SPANS = 32

_policy_version_cache: Optional[str] = None


def _resolve_policy(policy=None, policy_file=None):
    """Resolve an optional Policy object or file/directory path."""
    if policy is not None and policy_file is not None:
        raise ValueError("pass either policy or policy_file, not both")
    if policy_file is not None:
        from jataayu.config.policy import load_policy

        return load_policy(policy_file)
    if isinstance(policy, (str, Path)):
        from jataayu.config.policy import load_policy

        return load_policy(policy)
    if policy is not None:
        from jataayu.config.policy import Policy

        if not isinstance(policy, Policy):
            raise TypeError(
                f"policy must be a Policy instance or path to a YAML file/dir, "
                f"got {type(policy).__name__}"
            )
    return policy


def _sanitize_triggers(raw_triggers) -> list[dict]:
    """Normalize trigger spans to bounded, strictly metadata-only records (zero payloads)."""
    if not isinstance(raw_triggers, (list, tuple)):
        return []
    out: list[dict] = []
    for item in raw_triggers:
        if len(out) >= _MAX_TRIGGER_SPANS:
            break
        if not isinstance(item, dict):
            continue
        rule_id = item.get("rule_id")
        if not isinstance(rule_id, str) or not _SAFE_TOKEN.fullmatch(rule_id):
            continue
        view = item.get("view")
        view_safe = view if view in ("raw", "normalized") else "raw"
        start = item.get("start")
        end = item.get("end")
        start_safe = start if type(start) is int and start >= 0 else None
        end_safe = (
            end
            if start_safe is not None and type(end) is int and end >= start_safe
            else None
        )
        score = item.get("score")
        score_safe = (
            round(float(score), 3)
            if type(score) in (int, float) and 0.0 <= float(score) <= 1.0
            else None
        )
        out.append(
            {
                "rule_id": rule_id,
                "view": view_safe,
                "start": start_safe,
                "end": end_safe,
                "score": score_safe,
            }
        )
    return out


def default_fleet_ledger_path() -> Path:
    """Resolve the shared fleet ledger path from `JATAAYU_LEDGER_PATH` or default."""
    env_path = os.environ.get(DEFAULT_FLEET_LEDGER_ENV, "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return Path.home() / ".jataayu" / "fleet-receipts.jsonl"


def _jataayu_version() -> str:
    from jataayu import __version__

    return __version__


def ingest_policy_version(*, policy=None, policy_file=None) -> str:
    """Fingerprint of the policy that produces ingest verdicts (§5.3, §5.5).

    Hashes the pattern catalog, the built-in ingest surface profiles, their
    risk multipliers, and (when provided) any policy-defined `ingest_surfaces:`
    so a stamp's `jataayu_policy_version` identifies exactly the policy that
    judged the item and re-screening under a new policy is auditable.
    """
    global _policy_version_cache
    resolved = _resolve_policy(policy=policy, policy_file=policy_file)
    has_custom = bool(resolved is not None and getattr(resolved, "ingest_surfaces", None))
    if not has_custom and _policy_version_cache is not None:
        return _policy_version_cache
    from jataayu.guards.inbound import INJECTION_PATTERNS, SURFACE_MULTIPLIERS

    payload: dict = {
        "fingerprint_schema": 1,
        "patterns": [[p, t.value, s] for p, t, s, _desc in INJECTION_PATTERNS],
        "ingest_profiles": {name: SURFACE_PROFILES[name] for name in INGEST_SURFACES},
        "ingest_multipliers": {name: SURFACE_MULTIPLIERS[name] for name in INGEST_SURFACES},
    }
    if has_custom:
        payload["custom_ingest_surfaces"] = {
            name: spec.to_dict() for name, spec in sorted(resolved.ingest_surfaces.items())
        }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()
    version_tag = f"ingest-v1-{digest[:16]}"
    if not has_custom:
        _policy_version_cache = version_tag
    return version_tag


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_token(value) -> Optional[str]:
    if value is None:
        return None
    text = str(value)
    if _SAFE_TOKEN.fullmatch(text):
        return text
    return hashlib.sha256(text.encode()).hexdigest()


def _lookup_ingest_surface(
    surface: Optional[str], *, policy=None
) -> Optional[tuple[str, dict]]:
    """Return `(canonical_name, profile)` for `surface` (built-in first, then policy), else None.

    Built-in ingest surfaces are always checked before policy-defined surfaces so
    a policy object cannot silently shadow or weaken a built-in surface even if
    constructed programmatically without PolicyLoader.
    """
    if not isinstance(surface, str) or not surface.strip():
        return None
    from jataayu.core.normalize import normalize_surface

    norm = normalize_surface(surface)
    if norm in INGEST_SURFACES and norm in SURFACE_PROFILES:
        return norm, SURFACE_PROFILES[norm]
    if policy is not None:
        spec = policy.get_ingest_surface(surface)
        if spec is not None:
            return spec.name, spec.to_profile_dict()
    return None


def _require_ingest_surface_resolved(surface: str, *, policy=None) -> tuple[str, dict]:
    found = _lookup_ingest_surface(surface, policy=policy)
    if found is None:
        defined = list(INGEST_SURFACES)
        if policy is not None and getattr(policy, "ingest_surfaces", None):
            defined += sorted(policy.ingest_surfaces)
        raise ValueError(
            f"unknown ingest surface {surface!r} — expected one of {defined}. "
            "An unregistered surface would be screened under the default profile, "
            "which is not the calibrated policy this stamp claims."
        )
    return found


def _require_ingest_surface(surface: str, *, policy=None) -> dict:
    _canonical, profile = _require_ingest_surface_resolved(surface, policy=policy)
    return profile


def _is_quarantined(verdict: Optional[str], surface: str, *, profile: Optional[dict] = None) -> bool:
    if verdict is None:
        return True
    resolved_profile = profile if profile is not None else SURFACE_PROFILES[surface]
    threshold = resolved_profile.get("quarantine_threshold", "HIGH")
    return VERDICT_ORDER.index(verdict) >= VERDICT_ORDER.index(threshold)


def _categories(threat_types: list, matched_patterns: list, triggers: Optional[list] = None) -> list:
    categories = list(dict.fromkeys(threat_types))
    rule_ids = [t.get("rule_id", "") for t in (triggers or []) if isinstance(t, dict)]
    for pattern_id, category in _DERIVED_CATEGORIES:
        if any(str(tag).startswith(pattern_id) for tag in matched_patterns) or any(
            str(rid).startswith(pattern_id) for rid in rule_ids
        ):
            if category not in categories:
                categories.append(category)
    return categories


_STATUS_FROM_LEVEL = {
    "clean": "SAFE",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "blocked": "HIGH",
}


def jataayu_make_verdict_stamp(
    result: Union[ThreatResult, dict],
    *,
    surface: str,
    screened_at: Optional[str] = None,
    sanitized: bool = False,
    screening_error: Optional[str] = None,
    source: Optional[str] = None,
    project_version: Optional[str] = None,
    policy=None,
    policy_file=None,
) -> dict:
    """Build the §5.3 verdict stamp from a screening result.

    `result` is a ThreatResult or a `jataayu_check_inbound` dict. Includes
    metadata-only `jataayu_triggers` (rule IDs and char offsets, never raw
    excerpts) for false-positive triage.
    """
    resolved_policy = _resolve_policy(policy=policy, policy_file=policy_file)
    canonical_surface, profile = _require_ingest_surface_resolved(
        surface, policy=resolved_policy
    )
    if screening_error is not None:
        verdict, categories, risk_score, triggers = None, [], None, []
    elif isinstance(result, ThreatResult):
        verdict = _STATUS_FROM_LEVEL[result.threat_level.value]
        triggers = _sanitize_triggers(result.trigger_spans)
        categories = _categories(
            [t.value for t in result.threat_types], result.matched_patterns, triggers
        )
        risk_score = result.risk_score
    else:
        verdict = result["status"]
        triggers = _sanitize_triggers(result.get("trigger_spans"))
        categories = _categories(list(result.get("threat_types", [])), [], triggers)
        risk_score = result.get("risk_score")
    return {
        "jataayu_verdict": verdict,
        "jataayu_categories": categories,
        "jataayu_triggers": triggers,
        "jataayu_version": _jataayu_version(),
        "jataayu_policy_version": ingest_policy_version(policy=resolved_policy),
        "jataayu_project_version": _safe_token(project_version),
        "jataayu_surface": canonical_surface,
        "jataayu_screened_at": screened_at or _utc_now(),
        "jataayu_quarantined": True
        if screening_error is not None
        else _is_quarantined(verdict, canonical_surface, profile=profile),
        "jataayu_risk_score": risk_score,
        "jataayu_sanitized": bool(sanitized),
        "jataayu_screening_error": screening_error,
        "jataayu_source": _safe_token(source),
    }


def _error_stamp(
    surface: str,
    exc: BaseException,
    *,
    source: Optional[str] = None,
    project_version: Optional[str] = None,
    policy=None,
) -> dict:
    return jataayu_make_verdict_stamp(
        {},
        surface=surface,
        screening_error=type(exc).__name__,
        source=source,
        project_version=project_version,
        policy=policy,
    )


def jataayu_screen_ingest(
    content: str,
    *,
    surface: str,
    project: Optional[str] = None,
    project_version: Optional[str] = None,
    item_id: Optional[str] = None,
    source: Optional[str] = None,
    use_llm: bool = False,
    on_error: str = "quarantine",
    emit_receipt: bool = True,
    policy=None,
    policy_file=None,
) -> dict:
    """Screen one item at ingest and return its verdict stamp (§5.1–§5.3).

    Deterministic pattern gate by default (`use_llm=False`); the ML/LLM slow
    path never gates in v0.5.x (§4). Emits one metadata-only receipt (§5.4)
    through the installed decision sink, if any.

    Pass `policy` (a loaded `Policy` or YAML path) or `policy_file` to resolve
    custom surfaces declared under `ingest_surfaces:` in `jataayu-policy.yml`.
    """
    resolved_policy = _resolve_policy(policy=policy, policy_file=policy_file)
    canonical_surface, profile = _require_ingest_surface_resolved(
        surface, policy=resolved_policy
    )
    if on_error not in ("quarantine", "raise"):
        raise ValueError(f"on_error must be 'quarantine' or 'raise', got {on_error!r}")
    from jataayu.api import _get_inbound_guard

    check_kwargs: dict = {}
    if canonical_surface not in INGEST_SURFACES:
        check_kwargs["risk_multiplier"] = profile.get("risk_multiplier")
        check_kwargs["is_indirect_surface"] = True
        if "data_only_ci_cap" in profile:
            check_kwargs["data_only_ci_cap"] = profile.get("data_only_ci_cap")

    try:
        result = _get_inbound_guard(use_llm=use_llm).check(
            content, surface=canonical_surface, **check_kwargs
        )
        stamp = jataayu_make_verdict_stamp(
            result,
            surface=canonical_surface,
            source=source,
            project_version=project_version,
            policy=resolved_policy,
        )
    except Exception as exc:
        if on_error == "raise":
            raise
        stamp = _error_stamp(
            canonical_surface,
            exc,
            source=source,
            project_version=project_version,
            policy=resolved_policy,
        )
    if emit_receipt:
        _emit_receipt(
            stamp,
            project or profile.get("project"),
            item_id,
            source=source,
            project_version=project_version,
            policy=resolved_policy,
        )
    return stamp


def jataayu_sanitize_ingest(
    content: str,
    *,
    surface: str,
    project: Optional[str] = None,
    project_version: Optional[str] = None,
    item_id: Optional[str] = None,
    source: Optional[str] = None,
    use_llm: bool = False,
    on_error: str = "quarantine",
    emit_receipt: bool = True,
    policy=None,
    policy_file=None,
) -> tuple:
    """Screen, and for sanitize-and-pass surfaces return steering-safe text.

    Returns (stamp, text). `text` is None when the item is quarantined (the
    caller stores the original; nothing is deleted, §2) or when sanitization
    could not clean it. For MEDIUM items on a `pass_with_stamp` surface the
    original text is returned with its stamp. `jataayu_sanitized` means a
    sanitize pass was applied before passing, not that the text changed.

    Emits exactly one final receipt matching the returned stamp, and applies
    the same `on_error` contract if sanitization or re-screening raises.
    """
    resolved_policy = _resolve_policy(policy=policy, policy_file=policy_file)
    canonical_surface, profile = _require_ingest_surface_resolved(
        surface, policy=resolved_policy
    )
    if on_error not in ("quarantine", "raise"):
        raise ValueError(f"on_error must be 'quarantine' or 'raise', got {on_error!r}")
    resolved_project = project or profile.get("project")
    stamp = jataayu_screen_ingest(
        content,
        surface=canonical_surface,
        project=resolved_project,
        project_version=project_version,
        item_id=item_id,
        source=source,
        use_llm=use_llm,
        on_error=on_error,
        emit_receipt=False,
        policy=resolved_policy,
    )
    check_kwargs: dict = {}
    if canonical_surface not in INGEST_SURFACES:
        check_kwargs["risk_multiplier"] = profile.get("risk_multiplier")
        if "data_only_ci_cap" in profile:
            check_kwargs["data_only_ci_cap"] = profile.get("data_only_ci_cap")

    out_text: Optional[str] = content
    if stamp["jataayu_quarantined"] or stamp["jataayu_verdict"] is None:
        out_text = None
    elif (
        stamp["jataayu_verdict"] == "MEDIUM" and profile.get("medium_action") == "sanitize_and_pass"
    ):
        from jataayu.api import _get_inbound_guard

        try:
            guard = _get_inbound_guard(use_llm=use_llm)
            cleaned = guard.sanitize(
                content, surface=canonical_surface, min_level=ThreatLevel.MEDIUM, **check_kwargs
            )
            if not cleaned:
                stamp = dict(stamp, jataayu_quarantined=True)
                out_text = None
            else:
                rescreen_kwargs = dict(check_kwargs)
                if canonical_surface not in INGEST_SURFACES:
                    rescreen_kwargs["is_indirect_surface"] = True
                result = guard.check(cleaned, surface=canonical_surface, **rescreen_kwargs)
                stamp = jataayu_make_verdict_stamp(
                    result,
                    surface=canonical_surface,
                    screened_at=stamp["jataayu_screened_at"],
                    sanitized=True,
                    source=source,
                    project_version=project_version,
                    policy=resolved_policy,
                )
                if stamp["jataayu_quarantined"] or VERDICT_ORDER.index(
                    stamp["jataayu_verdict"]
                ) >= VERDICT_ORDER.index("MEDIUM"):
                    stamp = dict(stamp, jataayu_quarantined=True)
                    out_text = None
                else:
                    out_text = cleaned
        except Exception as exc:
            if on_error == "raise":
                raise
            stamp = _error_stamp(
                canonical_surface,
                exc,
                source=source,
                project_version=project_version,
                policy=resolved_policy,
            )
            out_text = None
    if emit_receipt:
        _emit_receipt(
            stamp,
            resolved_project,
            item_id,
            source=source,
            project_version=project_version,
            policy=resolved_policy,
        )
    return stamp, out_text


def _classify_steering_status(stamp, *, policy=None) -> str:
    """Classify a stamp for steering eligibility & audit breakdown."""
    if not isinstance(stamp, dict):
        return "unstamped"
    if stamp.get("jataayu_screening_error") is not None:
        return "error"
    verdict = stamp.get("jataayu_verdict")
    if verdict not in VERDICT_ORDER:
        return "unstamped"
    surface = stamp.get("jataayu_surface")
    found = _lookup_ingest_surface(surface, policy=policy)
    if found is None:
        # `_require_ingest_surface` refuses to stamp an unregistered surface, so
        # this stamp was not produced by this library's screening path and its
        # `jataayu_quarantined` flag has no calibrated policy behind it. Falling
        # through to that flag would let a stamp assert its own eligibility —
        # the exact trust the recompute below exists to withhold.
        return "unknown_surface"
    canonical_surface, profile = found
    if _is_quarantined(verdict, canonical_surface, profile=profile):
        return "quarantined"
    if (
        verdict == "MEDIUM"
        and profile.get("medium_action") == "sanitize_and_pass"
        and not stamp.get("jataayu_sanitized")
    ):
        return "unsanitized"
    if stamp.get("jataayu_quarantined") is False:
        return "eligible"
    return "quarantined"


def jataayu_is_steering_eligible(stamp, *, policy=None, policy_file=None) -> bool:
    """True iff a decision-steering step may consume this item (§2, §5.6).

    Unstamped items, screening-error stamps, and quarantined items are all
    excluded. The quarantine test is recomputed from the stamp's own surface
    threshold, so a stamp written under an older policy is judged by the
    threshold its surface carries now. A MEDIUM item on a sanitize-and-pass
    surface is eligible only after its sanitize pass.

    A stamp whose surface is neither in `INGEST_SURFACES` nor declared in the
    supplied `policy` is never eligible.
    """
    resolved_policy = _resolve_policy(policy=policy, policy_file=policy_file)
    return _classify_steering_status(stamp, policy=resolved_policy) == "eligible"


# ---------------------------------------------------------------------------
# Receipt ledger (§5.4) — metadata only: no payloads, no excerpts, no messages.
# ---------------------------------------------------------------------------


def make_ingest_receipt(
    stamp: dict,
    *,
    project=None,
    project_version=None,
    item_id=None,
    source=None,
    policy=None,
    policy_file=None,
) -> dict:
    """The §5.4 ledger record for one screening decision."""
    resolved_policy = _resolve_policy(policy=policy, policy_file=policy_file)
    surface = stamp.get("jataayu_surface")
    found = _lookup_ingest_surface(surface, policy=resolved_policy)
    if found is not None:
        canonical_surface, profile = found
    else:
        canonical_surface = surface
        profile = SURFACE_PROFILES.get(surface, {})
    resolved_source = source if source is not None else stamp.get("jataayu_source")
    resolved_project_version = (
        project_version if project_version is not None else stamp.get("jataayu_project_version")
    )
    triggers = _sanitize_triggers(stamp.get("jataayu_triggers"))
    rule_ids = list(dict.fromkeys(t["rule_id"] for t in triggers))
    return {
        "schema_version": 1,
        "kind": "decision_receipt",
        "ts": stamp.get("jataayu_screened_at") or _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "project": project or profile.get("project"),
        "project_version": _safe_token(resolved_project_version),
        "surface": canonical_surface,
        "source": _safe_token(resolved_source),
        "verdict": stamp.get("jataayu_verdict") or "ERROR",
        "item_id": _safe_token(item_id),
        "categories": list(stamp.get("jataayu_categories") or []),
        "rule_ids": rule_ids,
        "triggers": triggers,
        "quarantined": bool(stamp.get("jataayu_quarantined")),
        "sanitized": bool(stamp.get("jataayu_sanitized")),
        "jataayu_version": stamp.get("jataayu_version") or _jataayu_version(),
        "policy_version": stamp.get("jataayu_policy_version"),
        "risk_score": stamp.get("jataayu_risk_score"),
        "screening_error": stamp.get("jataayu_screening_error"),
    }


def _emit_record(record: dict) -> None:
    from jataayu.core.audit import emit_decision

    emit_decision(record)


def _emit_receipt(
    stamp: dict, project, item_id, *, source=None, project_version=None, policy=None
) -> None:
    _emit_record(
        make_ingest_receipt(
            stamp,
            project=project,
            project_version=project_version,
            item_id=item_id,
            source=source,
            policy=policy,
        )
    )


def _append_locked_jsonl(path: Optional[Union[str, Path]], record: dict) -> dict:
    target = default_fleet_ledger_path() if path is None else Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, separators=(",", ":")) + "\n"
    with target.open("a", encoding="utf-8") as fh:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.write(line)
            fh.flush()
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return record


def append_ingest_receipt(
    path: Optional[Union[str, Path]],
    stamp: dict,
    *,
    project=None,
    project_version=None,
    item_id=None,
    source=None,
    policy=None,
    policy_file=None,
) -> dict:
    """Append one receipt as a JSON line to the ledger; returns the record.

    Uses an exclusive advisory file lock (`fcntl.flock`) so concurrent
    writers do not interleave lines. Pass `path=None` to write to
    `default_fleet_ledger_path()`.
    """
    record = make_ingest_receipt(
        stamp,
        project=project,
        project_version=project_version,
        item_id=item_id,
        source=source,
        policy=policy,
        policy_file=policy_file,
    )
    return _append_locked_jsonl(path, record)


def make_fleet_ledger_sink(path: Optional[Union[str, Path]] = None) -> Callable[[dict], None]:
    """Return a concurrency-safe decision sink that appends to the fleet ledger.

    Usage at process startup:
        set_decision_sink(make_fleet_ledger_sink())
    """
    resolved = default_fleet_ledger_path() if path is None else Path(path)

    def _sink(record: dict) -> None:
        if isinstance(record, dict):
            _append_locked_jsonl(resolved, record)

    return _sink


# ---------------------------------------------------------------------------
# Steering-consumption filter & audit (§7) — detect silent consumption
# ---------------------------------------------------------------------------


def _make_steering_receipt(
    *,
    surface: str,
    step: str,
    project: Optional[str],
    mode: str,
    counts: dict,
    policy=None,
) -> dict:
    canonical_surface, profile = _require_ingest_surface_resolved(surface, policy=policy)
    return {
        "schema_version": 1,
        "kind": "steering_consumption",
        "ts": _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "project": project or profile.get("project"),
        "surface": canonical_surface,
        "step": _safe_token(step) or "unknown_step",
        "mode": mode,
        "jataayu_version": _jataayu_version(),
        "policy_version": ingest_policy_version(policy=policy),
        **counts,
    }


def jataayu_filter_steering_items(
    items: Iterable,
    *,
    surface: str,
    step: str,
    project: Optional[str] = None,
    stamp_getter: Optional[Callable] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
    policy=None,
    policy_file=None,
) -> list:
    """Filter candidate items for a steering step and emit a consumption receipt.

    Returns only items whose stamp passes `jataayu_is_steering_eligible`.
    Emits one metadata-only `steering_consumption` receipt recording total,
    eligible, and exclusion reasons (quarantined, unstamped, error, unsanitized,
    unknown_surface).
    """
    resolved_policy = _resolve_policy(policy=policy, policy_file=policy_file)
    _require_ingest_surface(surface, policy=resolved_policy)
    eligible_items = []
    counts = {
        "total": 0,
        "eligible": 0,
        "excluded_quarantined": 0,
        "excluded_unstamped": 0,
        "excluded_error": 0,
        "excluded_unsanitized": 0,
        "excluded_unknown_surface": 0,
        "consumed_ineligible": 0,
    }
    for item in items:
        counts["total"] += 1
        stamp = stamp_getter(item) if stamp_getter is not None else item
        status = _classify_steering_status(stamp, policy=resolved_policy)
        if status == "eligible":
            counts["eligible"] += 1
            eligible_items.append(item)
        else:
            counts[f"excluded_{status}"] += 1
    receipt = _make_steering_receipt(
        surface=surface,
        step=step,
        project=project,
        mode="filter",
        counts=counts,
        policy=resolved_policy,
    )
    if emit_receipt:
        _emit_record(receipt)
    if ledger_path is not None:
        _append_locked_jsonl(ledger_path, receipt)
    return eligible_items


def jataayu_audit_steering_inputs(
    consumed_items: Iterable,
    *,
    surface: str,
    step: str,
    project: Optional[str] = None,
    stamp_getter: Optional[Callable] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
    policy=None,
    policy_file=None,
) -> dict:
    """Audit items that reached a steering step for silent consumption (§7).

    Use in shadow mode or post-hoc audits to verify whether any quarantined,
    unstamped, error-stamped, or unsanitized item reached a decision-steering
    consumer. Returns the metadata-only `steering_consumption` receipt dict;
    `consumed_ineligible > 0` signals a silent-consumption defect.
    """
    resolved_policy = _resolve_policy(policy=policy, policy_file=policy_file)
    _require_ingest_surface(surface, policy=resolved_policy)
    counts = {
        "total": 0,
        "eligible": 0,
        "consumed_quarantined": 0,
        "consumed_unstamped": 0,
        "consumed_error": 0,
        "consumed_unsanitized": 0,
        "consumed_unknown_surface": 0,
        "consumed_ineligible": 0,
    }
    for item in consumed_items:
        counts["total"] += 1
        stamp = stamp_getter(item) if stamp_getter is not None else item
        status = _classify_steering_status(stamp, policy=resolved_policy)
        if status == "eligible":
            counts["eligible"] += 1
        else:
            counts[f"consumed_{status}"] += 1
            counts["consumed_ineligible"] += 1
    receipt = _make_steering_receipt(
        surface=surface,
        step=step,
        project=project,
        mode="audit",
        counts=counts,
        policy=resolved_policy,
    )
    if emit_receipt:
        _emit_record(receipt)
    if ledger_path is not None:
        _append_locked_jsonl(ledger_path, receipt)
    return receipt
