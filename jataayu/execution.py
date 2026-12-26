"""
Jataayu execution taint, sandbox profile compilers & credential-access gate (v0.6.0 Phase 3).

Implements PRD notes/prd-v0.6.0-artifact-execution-boundary.md §§3.5, 3.6, 5.3, 5.4, 5.5:

  - Deterministic execution taint classification (`jataayu_check_exec_taint`).
  - Declarative `SandboxProfile` compilers (`jataayu_build_sandbox_command`) targeting
    standard OS isolation runners (`bwrap`, `docker`, `podman`, `systemd-run`) — fail-closed
    when the configured runner is unavailable, when paths overlap `forbid_paths`, or when
    `network='allowlist'` lacks an explicitly wired egress firewall/proxy.
  - Tamper-resistant tainted output stamping (`jataayu_stamp_tainted_outputs`,
    `jataayu_is_output_tainted`) and sandboxed execution wrapper (`jataayu_run_sandboxed`)
    that stamps outputs and emits `execution_taint` receipts even on timeout.
  - Deterministic credential-release authorization (`jataayu_authorize_credential`) with
    non-overridable taint/sandbox denial, private issuance verification, and metadata-only
    `credential_release` receipts.
  - Pluggable `CredentialBackend` protocol and reference adapters (`EnvExecBackend`,
    `SystemdCredsBackend`, `CallbackTokenBackend`) — enforcing `O_NOFOLLOW`, backend/mode
    binding, scrubbed child environments, and zero silent fallback to ambient dotfiles.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Protocol, Union, runtime_checkable

from jataayu.artifacts import (
    artifact_policy_version,
    jataayu_is_artifact_loadable,
    make_credential_release_receipt,
    make_execution_taint_receipt,
)
from jataayu.config.policy import (
    Policy,
    SandboxProfile,
    _ENV_NAME_RE,
    _OCI_IMAGE_RE,
    _SENSITIVE_ENV_RE,
    _UNSAFE_MOUNT_CHARS_RE,
)
from jataayu.ingest import _append_locked_jsonl, _emit_record, _resolve_policy, _safe_token

TAINT_MANIFEST_FILENAME = ".jataayu-taint-manifest.json"
VALID_CREDENTIAL_DECISIONS = ("ALLOW_SCOPED", "ALLOW_DIRECT", "DENY")
_SAFE_CRED_FILENAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
_MAX_CRED_FILE_BYTES = 64 * 1024

# Process-local nonce stamped onto genuine CredentialDecision instances produced by
# `jataayu_authorize_credential`, preventing direct instantiation forgery.
_DECISION_ISSUANCE_SECRET = secrets.token_hex(32)


class SandboxUnavailableError(RuntimeError):
    """Raised fail-closed when a required sandbox runner, profile, or egress gate is unavailable."""


class CredentialUnavailableError(RuntimeError):
    """Raised fail-closed when a credential backend cannot safely fulfill an authorized release."""


class CredentialDeniedError(PermissionError):
    """Raised when a backend receives a denied, forged, tainted, or mismatched decision."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _egress_fingerprint(profile: SandboxProfile) -> str:
    payload = {
        "network": profile.network,
        "egress_allowlist": sorted(profile.egress_allowlist),
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return f"egress-v1-{digest[:16]}"


def _paths_overlap(a: Path, b: Path) -> bool:
    """True if resolved paths `a` and `b` are equal or one is an ancestor of the other."""
    ra = os.path.realpath(str(a))
    rb = os.path.realpath(str(b))
    if ra == rb:
        return True
    try:
        common = os.path.commonpath([ra, rb])
    except ValueError:
        return False
    return common == ra or common == rb


def _expand_forbid_paths(forbid_paths: Iterable[str]) -> list[Path]:
    out: list[Path] = []
    for raw in forbid_paths:
        if isinstance(raw, str) and raw.strip():
            out.append(Path(os.path.expanduser(raw.strip())))
    return out


def _validate_safe_mount_path(resolved: str, label: str) -> str:
    if not resolved or not resolved.startswith("/") or resolved.startswith("-"):
        raise ValueError(f"{label} must resolve to an absolute path: {resolved!r}")
    if _UNSAFE_MOUNT_CHARS_RE.search(resolved):
        raise ValueError(
            f"{label} {resolved!r} contains unsafe mount/option characters (whitespace, ':', ',', or control chars)"
        )
    return resolved


# ---------------------------------------------------------------------------
# §3.5 Execution taint & sandbox compilers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExecTaintDecision:
    """Deterministic verdict on whether an execution target is tainted (§3.5)."""

    tainted: bool
    reasons: tuple[str, ...] = ()
    requires_sandbox: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tainted": self.tainted,
            "reasons": list(self.reasons),
            "requires_sandbox": self.requires_sandbox,
        }


def jataayu_check_exec_taint(
    *,
    artifact_stamp: Optional[dict[str, Any]] = None,
    artifact_surface: str = "artifact-skill",
    unmerged_pr: bool = False,
    fetched_script: bool = False,
    in_cooldown: bool = False,
    tainted_inputs: Iterable[Union[str, Path]] = (),
    extra_reasons: Iterable[str] = (),
) -> ExecTaintDecision:
    """Classify whether an execution target is tainted and must run in a sandbox (§3.5).

    Fail-closed: any unstamped, errored, or quarantined artifact stamp, unmerged PR,
    fetched script, package in cooldown, or tainted input marks execution tainted.
    """
    reasons: list[str] = []
    if unmerged_pr:
        reasons.append("unmerged_pr")
    if fetched_script:
        reasons.append("fetched_script")
    if in_cooldown:
        reasons.append("new_release_cooldown")
    if artifact_stamp is not None:
        if not jataayu_is_artifact_loadable(artifact_stamp, surface=artifact_surface):
            reasons.append("artifact_not_loadable")
        cats = artifact_stamp.get("jataayu_categories") if isinstance(artifact_stamp, dict) else ()
        if isinstance(cats, list) and "new_release_cooldown" in cats:
            reasons.append("new_release_cooldown")
    for inp in tainted_inputs:
        if jataayu_is_output_tainted(inp):
            reasons.append("tainted_input")
            break
    for extra in extra_reasons:
        if isinstance(extra, str) and extra.strip():
            reasons.append(_safe_token(extra.strip()))

    deduped = tuple(dict.fromkeys(reasons))
    tainted = bool(deduped)
    return ExecTaintDecision(tainted=tainted, reasons=deduped, requires_sandbox=tainted)


def jataayu_build_sandbox_command(
    profile: SandboxProfile,
    command: list[str],
    *,
    workspace_dir: Optional[Union[str, Path]] = None,
    output_dir: Optional[Union[str, Path]] = None,
    check_runner_available: bool = True,
    runner_path: Optional[str] = None,
    egress_network_enforced: bool = False,
    docker_egress_network: Optional[str] = None,
) -> list[str]:
    """Compile a declarative `SandboxProfile` into exact argv for its runner (§5.4).

    Fail-closed:
      - Rejects empty/non-list commands or NUL bytes.
      - Rejects `workspace_dir`, `output_dir`, or `readonly_binds` overlapping `forbid_paths`,
        or containing unsafe option/mount delimiters (whitespace, `:`, `,`, control chars).
      - Rejects `workspace_dir` overlapping `output_dir`.
      - Refuses `network='allowlist'` unless an external egress firewall/network is explicitly
        wired (`egress_network_enforced=True` or `docker_egress_network`), preventing silent
        downgrade to unrestricted host networking.
      - Raises `SandboxUnavailableError` when `check_runner_available=True` and the
        runner binary is not found (never falls back to host execution).
    """
    if not isinstance(command, (list, tuple)) or not command:
        raise ValueError("command must be a non-empty list of argv strings")
    argv_cmd: list[str] = []
    for tok in command:
        if not isinstance(tok, str) or not tok or "\x00" in tok:
            raise ValueError(f"invalid command argument: {tok!r}")
        argv_cmd.append(tok)

    if profile.network == "allowlist":
        if profile.runner in ("docker", "podman"):
            if not docker_egress_network and not egress_network_enforced:
                raise SandboxUnavailableError(
                    "network='allowlist' requires an explicit filtered container network "
                    "(docker_egress_network=...) or egress_network_enforced=True; refusing "
                    "to grant unrestricted default bridge networking."
                )
            if docker_egress_network and (
                docker_egress_network.startswith("-")
                or _UNSAFE_MOUNT_CHARS_RE.search(docker_egress_network)
            ):
                raise ValueError(f"unsafe docker_egress_network name: {docker_egress_network!r}")
        elif not egress_network_enforced:
            raise SandboxUnavailableError(
                f"runner={profile.runner!r} cannot enforce L7 egress_allowlist natively; "
                f"configure an external egress firewall/proxy and pass egress_network_enforced=True "
                f"or set network='none'."
            )

    resolved_runner = runner_path or shutil.which(profile.runner)
    if check_runner_available and not resolved_runner:
        raise SandboxUnavailableError(
            f"Sandbox runner {profile.runner!r} is not installed/available; "
            f"refusing to fall back to unsandboxed host execution (PRD §5.5)."
        )
    runner_bin = resolved_runner or profile.runner

    forbidden = _expand_forbid_paths(profile.forbid_paths)
    _validate_safe_mount_path(profile.workdir, "workdir")

    ws_str: Optional[str] = None
    if workspace_dir is not None:
        ws_real = os.path.realpath(os.path.expanduser(str(workspace_dir)))
        ws_str = _validate_safe_mount_path(ws_real, "workspace_dir")
        ws_path = Path(ws_str)
        for fb in forbidden:
            if _paths_overlap(ws_path, fb):
                raise ValueError(
                    f"workspace_dir {ws_str!r} overlaps forbidden credential path {str(fb)!r}"
                )

    out_str: Optional[str] = None
    raw_out = output_dir if output_dir is not None else profile.writable_output_dir
    if raw_out is not None:
        out_real = os.path.realpath(os.path.expanduser(str(raw_out)))
        out_str = _validate_safe_mount_path(out_real, "output_dir")
        out_path = Path(out_str)
        for fb in forbidden:
            if _paths_overlap(out_path, fb):
                raise ValueError(
                    f"output_dir {out_str!r} overlaps forbidden credential path {str(fb)!r}"
                )
        if ws_str is not None and _paths_overlap(Path(ws_str), out_path):
            raise ValueError(
                f"output_dir {out_str!r} cannot overlap read-only workspace_dir {ws_str!r}"
            )

    expanded_ro_binds: list[str] = []
    for ro_bind in profile.readonly_binds:
        ro_exp = os.path.expanduser(ro_bind)
        ro_safe = _validate_safe_mount_path(ro_exp, "readonly_binds")
        ro_p = Path(ro_safe)
        for fb in forbidden:
            if _paths_overlap(ro_p, fb):
                raise ValueError(
                    f"readonly_binds entry {ro_bind!r} overlaps forbidden credential path {str(fb)!r}"
                )
        expanded_ro_binds.append(ro_safe)

    if profile.runner == "bwrap":
        args: list[str] = [
            runner_bin,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
        if profile.network == "allowlist":
            args.append("--share-net")
        for ro_safe in expanded_ro_binds:
            args.extend(["--ro-bind-try", ro_safe, ro_safe])
        if ws_str is not None:
            args.extend(["--ro-bind", ws_str, profile.workdir, "--chdir", profile.workdir])
        if out_str is not None:
            args.extend(["--bind", out_str, "/out"])
        for env_key in profile.env_passthrough:
            if env_key in os.environ:
                args.extend(["--setenv", env_key, os.environ[env_key]])
        args.append("--")
        args.extend(argv_cmd)
        return args

    if profile.runner in ("docker", "podman"):
        if not profile.image or not _OCI_IMAGE_RE.fullmatch(profile.image):
            raise ValueError(f"runner={profile.runner!r} requires a valid non-flag profile.image")
        args = [
            runner_bin,
            "run",
            "--rm",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=256",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=256m",
        ]
        if profile.network == "none":
            args.append("--network=none")
        elif docker_egress_network:
            args.append(f"--network={docker_egress_network}")
        if ws_str is not None:
            args.extend(
                [
                    "--mount",
                    f"type=bind,src={ws_str},dst={profile.workdir},readonly",
                    "-w",
                    profile.workdir,
                ]
            )
        if out_str is not None:
            args.extend(["--mount", f"type=bind,src={out_str},dst=/out"])
        for env_key in profile.env_passthrough:
            if env_key in os.environ:
                args.extend(["-e", f"{env_key}={os.environ[env_key]}"])
        args.append(profile.image)
        args.extend(argv_cmd)
        return args

    if profile.runner == "systemd-run":
        args = [
            runner_bin,
            "--user",
            "--wait",
            "--pipe",
            "--collect",
            "-p",
            "ProtectSystem=strict",
            "-p",
            "ProtectHome=yes",
            "-p",
            "PrivateTmp=yes",
            "-p",
            "NoNewPrivileges=yes",
            "-p",
            "LockPersonality=yes",
        ]
        if profile.network == "none":
            args.extend(["-p", "PrivateNetwork=yes"])
        for fb in forbidden:
            fb_real = os.path.realpath(str(fb))
            if not _UNSAFE_MOUNT_CHARS_RE.search(fb_real):
                args.extend(["-p", f"InaccessiblePaths=-{fb_real}"])
        if ws_str is not None:
            args.extend(["-p", f"ReadOnlyPaths={ws_str}", "-p", f"WorkingDirectory={ws_str}"])
        if out_str is not None:
            args.extend(["-p", f"ReadWritePaths={out_str}"])
        # Scrub ambient systemd --user manager environment via `env -i` so only
        # explicitly allowlisted non-secret env vars enter the sandboxed process.
        env_bin = shutil.which("env") or "/usr/bin/env"
        args.append("--")
        args.extend([env_bin, "-i"])
        for env_key in profile.env_passthrough:
            if env_key in os.environ:
                args.append(f"{env_key}={os.environ[env_key]}")
        args.append("--")
        args.extend(argv_cmd)
        return args

    raise ValueError(f"unsupported sandbox runner {profile.runner!r}")


def jataayu_stamp_tainted_outputs(
    output_dir: Union[str, Path],
    *,
    source_run_id: str,
    profile_name: str,
    taint_reasons: Iterable[str] = (),
) -> dict[str, Any]:
    """Stamp all emitted files in `output_dir` as tainted (§3.5).

    Writes `.jataayu-taint-manifest.json` atomically at `output_dir` root (clearing any
    attacker-pre-created dir/symlink at that path) so downstream consumers must re-screen
    outputs before promoting them to skills, packages, or decision inputs.
    """
    root = Path(os.path.realpath(os.path.abspath(str(output_dir))))
    if not root.is_dir():
        raise NotADirectoryError(f"output_dir is not a directory: {root}")
    root_real = str(root)
    entries: dict[str, dict[str, Any]] = {}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for fname in filenames:
            if dirpath == root_real and fname == TAINT_MANIFEST_FILENAME:
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                target_real = os.path.realpath(str(fpath))
                try:
                    common = os.path.commonpath([root_real, target_real])
                except ValueError:
                    common = ""
                if common != root_real:
                    entries[rel] = {"tainted": True, "symlink_escape": True, "sha256": None}
                    continue
                link_target = os.readlink(fpath)
                entries[rel] = {
                    "tainted": True,
                    "symlink": True,
                    "sha256": f"sha256:{hashlib.sha256(link_target.encode('utf-8')).hexdigest()}",
                }
                continue
            if fpath.is_file():
                h = hashlib.sha256()
                with fpath.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                entries[rel] = {
                    "tainted": True,
                    "sha256": f"sha256:{h.hexdigest()}",
                }

    manifest = {
        "schema_version": 1,
        "tainted": True,
        "source_run_id": _safe_token(source_run_id),
        "profile": _safe_token(profile_name),
        "taint_reasons": [
            _safe_token(r) for r in taint_reasons if isinstance(r, str) and r.strip()
        ],
        "stamped_at": _utc_now(),
        "files": entries,
    }
    manifest_path = root / TAINT_MANIFEST_FILENAME
    # Defend against sandboxed process pre-creating manifest_path as a dir or symlink
    if manifest_path.is_symlink():
        manifest_path.unlink()
    elif manifest_path.is_dir():
        shutil.rmtree(manifest_path)

    tmp_path = root / f".{TAINT_MANIFEST_FILENAME}.{uuid.uuid4().hex[:8]}.tmp"
    tmp_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, manifest_path)
    return manifest


def jataayu_is_output_tainted(path: Union[str, Path]) -> bool:
    """Return True if `path` resides under ANY tainted sandbox output manifest (fail-closed).

    Walks all resolved ancestor directories up to `/`. Never short-circuits `False` on a
    child manifest, so a sandboxed process cannot self-untaint files in a subdirectory by
    writing a forged `{"tainted": false}` manifest alongside them.
    """
    resolved = Path(os.path.realpath(os.path.abspath(str(path))))
    cur = resolved if resolved.is_dir() else resolved.parent
    while True:
        manifest_path = cur / TAINT_MANIFEST_FILENAME
        if manifest_path.exists() or manifest_path.is_symlink():
            if manifest_path.is_symlink() or not manifest_path.is_file():
                return True
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or bool(data.get("tainted", True)):
                    return True
            except Exception:
                # Corrupted/unreadable taint manifest -> fail-closed (treat as tainted)
                return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def jataayu_run_sandboxed(
    profile_name: str,
    command: list[str],
    *,
    policy: Optional[Union[Policy, str, Path]] = None,
    policy_file: Optional[Union[str, Path]] = None,
    workspace_dir: Optional[Union[str, Path]] = None,
    output_dir: Optional[Union[str, Path]] = None,
    taint_reason: str = "tainted_execution",
    timeout_seconds: Optional[float] = 300.0,
    dry_run: bool = False,
    check_runner_available: bool = True,
    egress_network_enforced: bool = False,
    docker_egress_network: Optional[str] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> dict[str, Any]:
    """Compile and execute a command inside a named `SandboxProfile` with taint receipting.

    Always stamps outputs and emits the `execution_taint` receipt even if execution times out.
    """
    resolved_pol = _resolve_policy(policy=policy, policy_file=policy_file)
    if resolved_pol is None:
        raise SandboxUnavailableError(
            "Policy with sandbox_profiles is required for sandbox execution"
        )
    profile = resolved_pol.get_sandbox_profile(profile_name)
    if profile is None:
        raise SandboxUnavailableError(f"Sandbox profile {profile_name!r} is not defined in policy")

    argv = jataayu_build_sandbox_command(
        profile,
        command,
        workspace_dir=workspace_dir,
        output_dir=output_dir,
        check_runner_available=check_runner_available and not dry_run,
        egress_network_enforced=egress_network_enforced,
        docker_egress_network=docker_egress_network,
    )
    egress_fp = _egress_fingerprint(profile)
    pol_ver = artifact_policy_version(policy=resolved_pol)
    run_id = uuid.uuid4().hex[:16]

    exit_code: Optional[int] = None
    timed_out = False
    manifest: Optional[dict[str, Any]] = None
    out_dir_eff = output_dir if output_dir is not None else profile.writable_output_dir

    if not dry_run:
        if out_dir_eff is not None:
            Path(os.path.expanduser(str(out_dir_eff))).mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(argv, check=False, timeout=timeout_seconds)
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            exit_code = -1
        finally:
            if profile.stamp_outputs_tainted and out_dir_eff is not None:
                manifest = jataayu_stamp_tainted_outputs(
                    os.path.expanduser(str(out_dir_eff)),
                    source_run_id=run_id,
                    profile_name=profile.name,
                    taint_reasons=[taint_reason, *(["timeout"] if timed_out else [])],
                )
            receipt = make_execution_taint_receipt(
                profile=profile.name,
                runner=profile.runner,
                taint_reason=f"{taint_reason}:timeout" if timed_out else taint_reason,
                exit_code=exit_code,
                egress_policy_fingerprint=egress_fp,
                outputs_tainted=bool(profile.stamp_outputs_tainted),
                policy_version=pol_ver,
            )
            if emit_receipt:
                _emit_record(receipt)
            if ledger_path is not None:
                _append_locked_jsonl(ledger_path, receipt)
    else:
        receipt = make_execution_taint_receipt(
            profile=profile.name,
            runner=profile.runner,
            taint_reason=taint_reason,
            exit_code=None,
            egress_policy_fingerprint=egress_fp,
            outputs_tainted=bool(profile.stamp_outputs_tainted),
            policy_version=pol_ver,
        )
        if emit_receipt:
            _emit_record(receipt)
        if ledger_path is not None:
            _append_locked_jsonl(ledger_path, receipt)

    return {
        "run_id": run_id,
        "profile": profile.name,
        "runner": profile.runner,
        "argv": argv,
        "dry_run": dry_run,
        "timed_out": timed_out,
        "exit_code": exit_code,
        "egress_policy_fingerprint": egress_fp,
        "taint_manifest": manifest,
        "receipt": receipt,
    }


# ---------------------------------------------------------------------------
# §3.6 Credential-access policy & pluggable backend adapters
# ---------------------------------------------------------------------------


def _sign_decision_fields(
    decision: str,
    requester_id: str,
    credential_class: str,
    task_id: str,
    taint_state: str,
    sandbox_active: bool,
    backend: Optional[str],
    max_ttl_seconds: Optional[int],
) -> str:
    msg = json.dumps(
        [
            decision,
            requester_id,
            credential_class,
            task_id,
            taint_state,
            bool(sandbox_active),
            backend,
            max_ttl_seconds,
        ],
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_DECISION_ISSUANCE_SECRET.encode("ascii"), msg, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class CredentialDecision:
    """Deterministic credential-release authorization decision (PRD §3.6)."""

    decision: str  # "ALLOW_SCOPED" | "ALLOW_DIRECT" | "DENY"
    reason: str
    requester_id: str
    credential_class: str
    task_id: str
    taint_state: str
    sandbox_active: bool
    backend: Optional[str] = None
    max_ttl_seconds: Optional[int] = None
    policy_version: str = ""
    _issuance_mac: str = field(default="", repr=False, compare=False)

    @property
    def allowed(self) -> bool:
        return self.decision in ("ALLOW_SCOPED", "ALLOW_DIRECT")

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "allowed": self.allowed,
            "reason": self.reason,
            "requester_id": self.requester_id,
            "credential_class": self.credential_class,
            "task_id": self.task_id,
            "taint_state": self.taint_state,
            "sandbox_active": self.sandbox_active,
            "backend": self.backend,
            "max_ttl_seconds": self.max_ttl_seconds,
            "policy_version": self.policy_version,
        }


def jataayu_authorize_credential(
    *,
    requester_id: str,
    credential_class: str,
    task_id: str,
    taint_state: str = "clean",
    sandbox_active: bool = False,
    policy: Optional[Union[Policy, str, Path]] = None,
    policy_file: Optional[Union[str, Path]] = None,
    emit_receipt: bool = True,
    ledger_path: Optional[Union[str, Path]] = None,
) -> CredentialDecision:
    """Deterministically authorize a credential release request (§3.6).

    Invariants (non-overridable, fail-closed):
      1. If `taint_state != "clean"` or `sandbox_active` is truthy -> `DENY`.
      2. Missing/invalid policy, empty requester/task/class, unknown credential class,
         or requester not in `allowed_requesters` -> `DENY`.
      3. Every decision (ALLOW or DENY) emits a metadata-only `credential_release`
         receipt — NEVER logging secret values.
    """
    req_str = str(requester_id or "").strip()
    cls_str = str(credential_class or "").strip()
    task_str = str(task_id or "").strip()
    taint_norm = taint_state.strip().lower() if isinstance(taint_state, str) else "unknown"
    sbx_flag = bool(sandbox_active)

    # Best-effort policy resolution so denial receipts share the same policy_version
    # cohort as clean decisions under the same policy (taint denial still runs first).
    resolved_pol: Optional[Policy] = None
    pol_load_failed = False
    try:
        resolved_pol = _resolve_policy(policy=policy, policy_file=policy_file)
    except Exception:
        pol_load_failed = True
    pol_ver = (
        artifact_policy_version(policy=resolved_pol)
        if resolved_pol is not None
        else artifact_policy_version()
    )

    def _finalize(
        decision: str,
        reason: str,
        *,
        backend: Optional[str] = None,
        max_ttl: Optional[int] = None,
    ) -> CredentialDecision:
        safe_req = _safe_token(req_str) if req_str else "unknown"
        safe_cls = _safe_token(cls_str) if cls_str else "unknown"
        safe_task = _safe_token(task_str) if task_str else "unknown"
        safe_taint = _safe_token(taint_norm) if taint_norm else "unknown"
        mac = _sign_decision_fields(
            decision, safe_req, safe_cls, safe_task, safe_taint, sbx_flag, backend, max_ttl
        )
        dec = CredentialDecision(
            decision=decision,
            reason=reason,
            requester_id=safe_req,
            credential_class=safe_cls,
            task_id=safe_task,
            taint_state=safe_taint,
            sandbox_active=sbx_flag,
            backend=backend,
            max_ttl_seconds=max_ttl,
            policy_version=pol_ver,
            _issuance_mac=mac,
        )
        rec = make_credential_release_receipt(
            requester=dec.requester_id,
            credential_class=dec.credential_class,
            task_id=dec.task_id,
            taint_state=dec.taint_state,
            decision=dec.decision.lower(),
            backend=dec.backend,
            policy_version=dec.policy_version,
        )
        if emit_receipt:
            _emit_record(rec)
        if ledger_path is not None:
            _append_locked_jsonl(ledger_path, rec)
        return dec

    # Invariant 1: Non-overridable taint & sandbox denial (checked BEFORE policy rules!)
    if taint_norm != "clean" or sbx_flag:
        return _finalize("DENY", "tainted_or_sandboxed_execution_denied")

    # Invariant 2: Required identity fields
    if not req_str or not cls_str or not task_str:
        return _finalize("DENY", "missing_requester_or_task_identity")

    if pol_load_failed:
        return _finalize("DENY", "policy_load_error")
    if resolved_pol is None:
        return _finalize("DENY", "no_credential_policy_configured")

    rule = resolved_pol.credential_policy.get_class(cls_str)
    if rule is None:
        return _finalize("DENY", "unknown_credential_class")

    if rule.mode == "deny":
        return _finalize("DENY", "credential_class_denied", backend=rule.backend)

    if req_str not in rule.allowed_requesters:
        return _finalize("DENY", "requester_not_authorized", backend=rule.backend)

    if rule.mode == "scoped_only":
        return _finalize(
            "ALLOW_SCOPED",
            "authorized_scoped_credential",
            backend=rule.backend,
            max_ttl=rule.max_ttl_seconds,
        )
    if rule.mode == "direct_allowed":
        return _finalize(
            "ALLOW_DIRECT",
            "authorized_direct_credential",
            backend=rule.backend,
            max_ttl=rule.max_ttl_seconds,
        )
    return _finalize("DENY", "unsupported_credential_mode", backend=rule.backend)


def _assert_authorized(
    decision: CredentialDecision,
    *,
    backend_name: str,
    allow_scoped: bool = True,
    allow_direct: bool = True,
) -> None:
    """Defense-in-depth gate inside every CredentialBackend adapter."""
    if not isinstance(decision, CredentialDecision):
        raise CredentialDeniedError("decision must be a CredentialDecision instance")
    expected_mac = _sign_decision_fields(
        decision.decision,
        decision.requester_id,
        decision.credential_class,
        decision.task_id,
        decision.taint_state,
        decision.sandbox_active,
        decision.backend,
        decision.max_ttl_seconds,
    )
    if not decision._issuance_mac or not hmac.compare_digest(decision._issuance_mac, expected_mac):
        raise CredentialDeniedError("forged or externally constructed CredentialDecision rejected")
    if decision.taint_state != "clean" or decision.sandbox_active:
        raise CredentialDeniedError("refusing credential release to tainted or sandboxed execution")
    if decision.backend is not None and decision.backend != backend_name:
        raise CredentialDeniedError(
            f"decision is bound to backend {decision.backend!r}, not {backend_name!r}"
        )
    if decision.decision == "ALLOW_SCOPED":
        if not allow_scoped:
            raise CredentialDeniedError(
                f"backend {backend_name!r} serves static secrets and cannot fulfill ALLOW_SCOPED"
            )
    elif decision.decision == "ALLOW_DIRECT":
        if not allow_direct:
            raise CredentialDeniedError(
                f"backend {backend_name!r} requires ALLOW_SCOPED decision, got 'ALLOW_DIRECT'"
            )
    else:
        raise CredentialDeniedError(
            f"credential request denied ({decision.decision}: {decision.reason})"
        )


@runtime_checkable
class CredentialBackend(Protocol):
    """Pluggable secret-backend protocol (§3.6.5 — Jataayu authorizes; backend supplies)."""

    backend_name: str

    def acquire(self, decision: CredentialDecision) -> dict[str, str]:
        """Return `{ENV_VAR: secret_value}` for an authorized `CredentialDecision`."""
        ...


class EnvExecBackend:
    """Reference adapter injecting ONLY authorized direct credentials into a scrubbed child env (§9.4).

    Never reads ambient dotfiles (`~/.aws`, `~/.ssh`, etc.), never mutates `os.environ`,
    rejects `ALLOW_SCOPED` (which requires a short-lived token backend), and rejects
    credential-shaped env vars in `base_passthrough`.
    """

    backend_name = "env-exec"

    def __init__(self, secret_map: dict[str, dict[str, str]]) -> None:
        validated: dict[str, dict[str, str]] = {}
        for cls_name, env_dict in secret_map.items():
            clean_env: dict[str, str] = {}
            for k, v in env_dict.items():
                if not isinstance(k, str) or not _ENV_NAME_RE.fullmatch(k):
                    raise ValueError(f"EnvExecBackend: invalid env var name {k!r}")
                clean_env[k] = str(v)
            validated[cls_name] = clean_env
        self._secret_map = validated

    def acquire(self, decision: CredentialDecision) -> dict[str, str]:
        _assert_authorized(
            decision, backend_name=self.backend_name, allow_scoped=False, allow_direct=True
        )
        vals = self._secret_map.get(decision.credential_class)
        if not vals:
            raise CredentialUnavailableError(
                f"EnvExecBackend has no secret configured for class {decision.credential_class!r}"
            )
        return dict(vals)

    def build_child_env(
        self,
        decision: CredentialDecision,
        *,
        base_passthrough: Iterable[str] = ("PATH", "LANG", "LC_ALL"),
    ) -> dict[str, str]:
        """Return a minimal scrubbed env dict containing only safe passthrough + authorized creds."""
        safe_pass: list[str] = []
        for k in base_passthrough:
            if not isinstance(k, str) or not _ENV_NAME_RE.fullmatch(k):
                raise ValueError(f"invalid base_passthrough env var name {k!r}")
            if _SENSITIVE_ENV_RE.search(k):
                raise ValueError(f"base_passthrough cannot forward credential-like env var {k!r}")
            safe_pass.append(k)
        secrets_out = self.acquire(decision)
        env: dict[str, str] = {}
        for k in safe_pass:
            if k in os.environ:
                env[k] = os.environ[k]
        env.update(secrets_out)
        return env


class SystemdCredsBackend:
    """Reference adapter reading OS-isolated static secrets from `$CREDENTIALS_DIRECTORY` (§9.4).

    Fail-closed: opens credential files atomically with `O_NOFOLLOW`, refuses `ALLOW_SCOPED`,
    raises `CredentialUnavailableError` when `$CREDENTIALS_DIRECTORY` is unset/missing or a
    symlink/traversal is attempted, and never falls back to reading ambient dotfiles.
    """

    backend_name = "systemd-creds"

    def __init__(
        self,
        class_to_env_and_file: dict[str, tuple[str, str]],
        *,
        credentials_dir: Optional[Union[str, Path]] = None,
    ) -> None:
        validated: dict[str, tuple[str, str]] = {}
        for cls_name, (env_var, fname) in class_to_env_and_file.items():
            if not isinstance(env_var, str) or not _ENV_NAME_RE.fullmatch(env_var):
                raise ValueError(f"SystemdCredsBackend: invalid env var name {env_var!r}")
            validated[cls_name] = (env_var, fname)
        self._mapping = validated
        self._credentials_dir = credentials_dir

    def acquire(self, decision: CredentialDecision) -> dict[str, str]:
        _assert_authorized(
            decision, backend_name=self.backend_name, allow_scoped=False, allow_direct=True
        )
        spec = self._mapping.get(decision.credential_class)
        if spec is None:
            raise CredentialUnavailableError(
                f"SystemdCredsBackend has no mapping for class {decision.credential_class!r}"
            )
        env_var, cred_filename = spec
        if not _SAFE_CRED_FILENAME.fullmatch(cred_filename) or cred_filename in (".", ".."):
            raise CredentialUnavailableError(f"Unsafe credential filename {cred_filename!r}")

        raw_dir = (
            str(self._credentials_dir)
            if self._credentials_dir is not None
            else os.environ.get("CREDENTIALS_DIRECTORY", "")
        )
        if not raw_dir:
            raise CredentialUnavailableError(
                "CREDENTIALS_DIRECTORY is not set; refusing ambient file fallback (PRD §5.5)"
            )
        base_dir = Path(os.path.realpath(raw_dir))
        if not base_dir.is_dir():
            raise CredentialUnavailableError("CREDENTIALS_DIRECTORY does not exist")

        cred_path = base_dir / cred_filename
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(cred_path), flags)
        except OSError:
            raise CredentialUnavailableError(
                f"Credential file {cred_filename!r} is missing, unreadable, or a symlink"
            ) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise CredentialUnavailableError(
                    f"Credential entry {cred_filename!r} is not a regular file"
                )
            with os.fdopen(fd, "rb") as fh:
                fd = -1  # ownership transferred to fh
                raw = fh.read(_MAX_CRED_FILE_BYTES + 1)
            if len(raw) > _MAX_CRED_FILE_BYTES:
                raise CredentialUnavailableError(
                    f"Credential file {cred_filename!r} exceeds maximum size"
                )
            val = raw.decode("utf-8").strip()
        except CredentialUnavailableError:
            raise
        except (OSError, UnicodeDecodeError):
            raise CredentialUnavailableError(
                f"Failed to read UTF-8 credential file {cred_filename!r}"
            ) from None
        finally:
            if fd >= 0:
                os.close(fd)

        if not val:
            raise CredentialUnavailableError(f"Credential file {cred_filename!r} is empty")
        return {env_var: val}


class CallbackTokenBackend:
    """Reference adapter for short-lived scoped tokens (GitHub App / OIDC minting, §9.4).

    Accepts ONLY `ALLOW_SCOPED` decisions bound to this backend (or unbound), and passes
    `(credential_class, task_id, max_ttl_seconds)` to an operator-supplied token minter.
    """

    backend_name = "scoped-token"

    def __init__(
        self,
        env_var: str,
        minter: Callable[[str, str, int], str],
        *,
        backend_name: str = "scoped-token",
    ) -> None:
        if not isinstance(env_var, str) or not _ENV_NAME_RE.fullmatch(env_var):
            raise ValueError(f"CallbackTokenBackend: invalid env var name {env_var!r}")
        self.backend_name = backend_name
        self._env_var = env_var
        self._minter = minter

    def acquire(self, decision: CredentialDecision) -> dict[str, str]:
        _assert_authorized(
            decision, backend_name=self.backend_name, allow_scoped=True, allow_direct=False
        )
        ttl = decision.max_ttl_seconds or 900
        try:
            token = self._minter(decision.credential_class, decision.task_id, ttl)
        except Exception as exc:
            # Never chain `from exc`: upstream exceptions may embed secret tokens.
            raise CredentialUnavailableError(
                f"Scoped token minter failed: {type(exc).__name__}"
            ) from None
        if not isinstance(token, str) or not token.strip():
            raise CredentialUnavailableError("Scoped token minter returned an empty token")
        return {self._env_var: token.strip()}
