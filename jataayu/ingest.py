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

INGEST_SURFACES = ("sangraha-item", "arbitrage-feed", "prahaar-news")

DEFAULT_FLEET_LEDGER_ENV = "JATAAYU_LEDGER_PATH"

# Pattern-ID tag -> stamp category, for categories finer than ThreatType.
# Delimiter injection is pattern PI-006 under ThreatType.PROMPT_INJECTION, but
# §5.3 names it as a category, so the stamp exposes it explicitly.
_DERIVED_CATEGORIES = (("PI-006", "delimiter_injection"),)

_SAFE_TOKEN = re.compile(r"[a-zA-Z0-9_.:/+-]{1,100}\Z")

_policy_version_cache: Optional[str] = None


def default_fleet_ledger_path() -> Path:
    """Resolve the shared fleet ledger path from `JATAAYU_LEDGER_PATH` or default."""
    env_path = os.environ.get(DEFAULT_FLEET_LEDGER_ENV, "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return Path.home() / ".jataayu" / "fleet-receipts.jsonl"


def _jataayu_version() -> str:
    from jataayu import __version__

    return __version__


def ingest_policy_version() -> str:
    """Fingerprint of the policy that produces ingest verdicts (§5.3, §5.5).

    Hashes the pattern catalog, the ingest surface profiles, and their risk
    multipliers, so a stamp's `jataayu_policy_version` identifies exactly the
    policy that judged the item and re-screening under a new policy is
    auditable. Changes whenever any of those change; stable otherwise.
    """
    global _policy_version_cache
    if _policy_version_cache is not None:
        return _policy_version_cache
    from jataayu.guards.inbound import (
        _DATA_ONLY_SURFACES,
        INJECTION_PATTERNS,
        SURFACE_MULTIPLIERS,
    )

    payload = {
        "fingerprint_schema": 1,
        "patterns": [[p, t.value, s] for p, t, s, _desc in INJECTION_PATTERNS],
        "ingest_profiles": {name: SURFACE_PROFILES[name] for name in INGEST_SURFACES},
        "ingest_multipliers": {name: SURFACE_MULTIPLIERS[name] for name in INGEST_SURFACES},
        "data_only_surfaces": sorted(_DATA_ONLY_SURFACES),
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()
    _policy_version_cache = f"ingest-v1-{digest[:16]}"
    return _policy_version_cache


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_token(value) -> Optional[str]:
    if value is None:
        return None
    text = str(value)
    if _SAFE_TOKEN.fullmatch(text):
        return text
    return hashlib.sha256(text.encode()).hexdigest()


def _require_ingest_surface(surface: str) -> dict:
    profile = SURFACE_PROFILES.get(surface)
    if surface not in INGEST_SURFACES or profile is None:
        raise ValueError(
            f"unknown ingest surface {surface!r} — expected one of {list(INGEST_SURFACES)}. "
            "An unregistered surface would be screened under the default profile, "
            "which is not the calibrated policy this stamp claims."
        )
    return profile


def _is_quarantined(verdict: Optional[str], surface: str) -> bool:
    if verdict is None:
        return True
    threshold = SURFACE_PROFILES[surface].get("quarantine_threshold", "HIGH")
    return VERDICT_ORDER.index(verdict) >= VERDICT_ORDER.index(threshold)


def _categories(threat_types: list, matched_patterns: list) -> list:
    categories = list(dict.fromkeys(threat_types))
    for pattern_id, category in _DERIVED_CATEGORIES:
        if any(str(tag).startswith(pattern_id) for tag in matched_patterns):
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
) -> dict:
    """Build the §5.3 verdict stamp from a screening result.

    `result` is a ThreatResult or a `jataayu_check_inbound` dict. Projects that
    already screen through `jataayu_check_inbound` can stamp from its dict; the
    pattern-derived categories (e.g. `delimiter_injection`) are only available
    from a ThreatResult, which carries `matched_patterns`.
    """
    _require_ingest_surface(surface)
    if screening_error is not None:
        verdict, categories, risk_score = None, [], None
    elif isinstance(result, ThreatResult):
        verdict = _STATUS_FROM_LEVEL[result.threat_level.value]
        categories = _categories([t.value for t in result.threat_types], result.matched_patterns)
        risk_score = result.risk_score
    else:
        verdict = result["status"]
        categories = _categories(list(result.get("threat_types", [])), [])
        risk_score = result.get("risk_score")
    return {
        "jataayu_verdict": verdict,
        "jataayu_categories": categories,
        "jataayu_version": _jataayu_version(),
        "jataayu_policy_version": ingest_policy_version(),
        "jataayu_project_version": _safe_token(project_version),
        "jataayu_surface": surface,
        "jataayu_screened_at": screened_at or _utc_now(),
        "jataayu_quarantined": True
        if screening_error is not None
        else _is_quarantined(verdict, surface),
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
) -> dict:
    return jataayu_make_verdict_stamp(
        {},
        surface=surface,
        screening_error=type(exc).__name__,
        source=source,
        project_version=project_version,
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
) -> dict:
    """Screen one item at ingest and return its verdict stamp (§5.1–§5.3).

    Deterministic pattern gate by default (`use_llm=False`); the ML/LLM slow
    path never gates in v0.5.0 (§4). Emits one metadata-only receipt (§5.4)
    through the installed decision sink, if any.
    """
    profile = _require_ingest_surface(surface)
    if on_error not in ("quarantine", "raise"):
        raise ValueError(f"on_error must be 'quarantine' or 'raise', got {on_error!r}")
    from jataayu.api import _get_inbound_guard

    try:
        result = _get_inbound_guard(use_llm=use_llm).check(content, surface=surface)
        stamp = jataayu_make_verdict_stamp(
            result, surface=surface, source=source, project_version=project_version
        )
    except Exception as exc:
        if on_error == "raise":
            raise
        stamp = _error_stamp(surface, exc, source=source, project_version=project_version)
    if emit_receipt:
        _emit_receipt(
            stamp,
            project or profile.get("project"),
            item_id,
            source=source,
            project_version=project_version,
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
    profile = _require_ingest_surface(surface)
    if on_error not in ("quarantine", "raise"):
        raise ValueError(f"on_error must be 'quarantine' or 'raise', got {on_error!r}")
    resolved_project = project or profile.get("project")
    stamp = jataayu_screen_ingest(
        content,
        surface=surface,
        project=resolved_project,
        project_version=project_version,
        item_id=item_id,
        source=source,
        use_llm=use_llm,
        on_error=on_error,
        emit_receipt=False,
    )
    out_text: Optional[str] = content
    if stamp["jataayu_quarantined"] or stamp["jataayu_verdict"] is None:
        out_text = None
    elif (
        stamp["jataayu_verdict"] == "MEDIUM" and profile.get("medium_action") == "sanitize_and_pass"
    ):
        from jataayu.api import _get_inbound_guard
        from jataayu.guards.inbound import _DATA_ONLY_SURFACES

        # Data-only surfaces cap command-injection findings to MEDIUM so shell
        # examples in ingested tech articles remain recorded without quarantining.
        # Block excision only targets prompt-injection blocks, so running it on a
        # command-injection-only MEDIUM item would fail closed to quarantine.
        if surface.strip().lower() in _DATA_ONLY_SURFACES and stamp["jataayu_categories"] == [
            "command_injection"
        ]:
            out_text = content
        else:
            try:
                guard = _get_inbound_guard(use_llm=use_llm)
                cleaned = guard.sanitize(content, surface=surface, min_level=ThreatLevel.MEDIUM)
                if not cleaned:
                    stamp = dict(stamp, jataayu_quarantined=True)
                    out_text = None
                else:
                    result = guard.check(cleaned, surface=surface)
                    stamp = jataayu_make_verdict_stamp(
                        result,
                        surface=surface,
                        screened_at=stamp["jataayu_screened_at"],
                        sanitized=True,
                        source=source,
                        project_version=project_version,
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
                stamp = _error_stamp(surface, exc, source=source, project_version=project_version)
                out_text = None
    if emit_receipt:
        _emit_receipt(
            stamp,
            resolved_project,
            item_id,
            source=source,
            project_version=project_version,
        )
    return stamp, out_text


def _classify_steering_status(stamp) -> str:
    """Classify a stamp for steering eligibility & audit breakdown."""
    if not isinstance(stamp, dict):
        return "unstamped"
    if stamp.get("jataayu_screening_error") is not None:
        return "error"
    verdict = stamp.get("jataayu_verdict")
    if verdict not in VERDICT_ORDER:
        return "unstamped"
    surface = stamp.get("jataayu_surface")
    if surface not in INGEST_SURFACES:
        # `_require_ingest_surface` refuses to stamp an unregistered surface, so
        # this stamp was not produced by this library's screening path and its
        # `jataayu_quarantined` flag has no calibrated policy behind it. Falling
        # through to that flag would let a stamp assert its own eligibility —
        # the exact trust the recompute below exists to withhold.
        return "unknown_surface"
    if _is_quarantined(verdict, surface):
        return "quarantined"
    profile = SURFACE_PROFILES[surface]
    if (
        verdict == "MEDIUM"
        and profile.get("medium_action") == "sanitize_and_pass"
        and not stamp.get("jataayu_sanitized")
    ):
        return "unsanitized"
    if stamp.get("jataayu_quarantined") is False:
        return "eligible"
    return "quarantined"


def jataayu_is_steering_eligible(stamp) -> bool:
    """True iff a decision-steering step may consume this item (§2, §5.6).

    Unstamped items, screening-error stamps, and quarantined items are all
    excluded. The quarantine test is recomputed from the stamp's own surface
    threshold, so a stamp written under an older policy is judged by the
    threshold its surface carries now. A MEDIUM item on a sanitize-and-pass
    surface is eligible only after its sanitize pass.

    A stamp whose surface is not in `INGEST_SURFACES` is never eligible. Such a
    stamp cannot have come from this library — `_require_ingest_surface` refuses
    to produce one — so there is no calibrated threshold to recompute against
    and its own `jataayu_quarantined` flag is not evidence of anything.
    """
    return _classify_steering_status(stamp) == "eligible"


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
) -> dict:
    """The §5.4 ledger record for one screening decision."""
    surface = stamp.get("jataayu_surface")
    profile = SURFACE_PROFILES.get(surface, {})
    resolved_source = source if source is not None else stamp.get("jataayu_source")
    resolved_project_version = (
        project_version if project_version is not None else stamp.get("jataayu_project_version")
    )
    return {
        "schema_version": 1,
        "kind": "decision_receipt",
        "ts": stamp.get("jataayu_screened_at") or _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "project": project or profile.get("project"),
        "project_version": _safe_token(resolved_project_version),
        "surface": surface,
        "source": _safe_token(resolved_source),
        "verdict": stamp.get("jataayu_verdict") or "ERROR",
        "item_id": _safe_token(item_id),
        "categories": list(stamp.get("jataayu_categories") or []),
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


def _emit_receipt(stamp: dict, project, item_id, *, source=None, project_version=None) -> None:
    _emit_record(
        make_ingest_receipt(
            stamp,
            project=project,
            project_version=project_version,
            item_id=item_id,
            source=source,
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
) -> dict:
    """Append one receipt as a JSON line to the fleet ledger; returns the record.

    Uses an exclusive advisory file lock (`fcntl.flock`) so concurrent cron
    writers across Sangraha, Arbitrage, and Prahaar do not interleave lines.
    Pass `path=None` to write to `default_fleet_ledger_path()`.
    """
    record = make_ingest_receipt(
        stamp,
        project=project,
        project_version=project_version,
        item_id=item_id,
        source=source,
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
) -> dict:
    profile = _require_ingest_surface(surface)
    return {
        "schema_version": 1,
        "kind": "steering_consumption",
        "ts": _utc_now(),
        "decision_id": uuid.uuid4().hex,
        "project": project or profile.get("project"),
        "surface": surface,
        "step": _safe_token(step) or "unknown_step",
        "mode": mode,
        "jataayu_version": _jataayu_version(),
        "policy_version": ingest_policy_version(),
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
) -> list:
    """Filter candidate items for a steering step and emit a consumption receipt.

    Returns only items whose stamp passes `jataayu_is_steering_eligible`.
    Emits one metadata-only `steering_consumption` receipt recording total,
    eligible, and exclusion reasons (quarantined, unstamped, error, unsanitized,
    unknown_surface).
    """
    _require_ingest_surface(surface)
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
        status = _classify_steering_status(stamp)
        if status == "eligible":
            counts["eligible"] += 1
            eligible_items.append(item)
        else:
            counts[f"excluded_{status}"] += 1
    receipt = _make_steering_receipt(
        surface=surface, step=step, project=project, mode="filter", counts=counts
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
) -> dict:
    """Audit items that reached a steering step for silent consumption (§7).

    Use in shadow mode or post-hoc audits to verify whether any quarantined,
    unstamped, error-stamped, or unsanitized item reached a decision-steering
    consumer. Returns the metadata-only `steering_consumption` receipt dict;
    `consumed_ineligible > 0` signals a silent-consumption defect.
    """
    _require_ingest_surface(surface)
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
        status = _classify_steering_status(stamp)
        if status == "eligible":
            counts["eligible"] += 1
        else:
            counts[f"consumed_{status}"] += 1
            counts["consumed_ineligible"] += 1
    receipt = _make_steering_receipt(
        surface=surface, step=step, project=project, mode="audit", counts=counts
    )
    if emit_receipt:
        _emit_record(receipt)
    if ledger_path is not None:
        _append_locked_jsonl(ledger_path, receipt)
    return receipt
