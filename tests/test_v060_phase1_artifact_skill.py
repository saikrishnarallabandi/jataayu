"""Adversarial & unit tests for Jataayu v0.6.0 Phase 1 (Artifact & Skill Boundary).

Covers:
  1. Hardened deterministic SkillVetGuard: compiled binaries, magic-header
     renamed binaries, safe archive inspection (benign, binary-bearing, path
     traversal, tar symlinks, corrupt, opaque), symlink escapes, and Python
     AST analysis (aliases, obfuscated loaders, dynamic builtins, cred paths).
  2. External operator-owned ArtifactRegistry loader & strict validation.
  3. Canonical artifact hashing & policy fingerprinting.
  4. `jataayu_screen_skill`, §5.2 artifact stamps, registry continuity
     (`pinned-match`, `new`, `hash-changed`, `publisher-changed`, `revoked`),
     `AgentPolicy` capability violations, and fail-closed `jataayu_is_artifact_loadable`.
  5. Metadata-only receipts (`artifact_receipt`, `key_event`, `execution_taint`,
     `credential_release`, `artifact_reconciliation`) & `observability.py`.
  6. `jataayu vet` CLI (single, multi-skill compositional, `--policy`, `--registry`,
     `--ledger`, and clean error exits).
"""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from jataayu import (
    DEFAULT_REGISTRY_ENV,
    SkillVetGuard,
    artifact_policy_version,
    hash_artifact_path,
    jataayu_audit_loaded_artifacts,
    jataayu_is_artifact_loadable,
    jataayu_make_artifact_stamp,
    jataayu_screen_skill,
    load_artifact_registry,
    make_artifact_receipt,
    make_credential_release_receipt,
    make_execution_taint_receipt,
    make_key_event_receipt,
    parse_artifact_registry,
    set_decision_sink,
)
from jataayu.config.policy import PolicyLoader
from jataayu.observability import summarize

BENIGN_SKILL_MD = "# Date Helper\n\nFormats ISO timestamps locally.\n"
BENIGN_PY = "def fmt(ts: str) -> str:\n    return ts.strip()\n"


@pytest.fixture(autouse=True)
def _clean_sink():
    set_decision_sink(None)
    yield
    set_decision_sink(None)


def _make_benign_skill(root: Path, name: str = "date-helper") -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(BENIGN_SKILL_MD)
    (d / "helper.py").write_text(BENIGN_PY)
    return d


def _run_cli(argv: list[str]) -> None:
    old = sys.argv
    sys.argv = ["jataayu"] + argv
    try:
        from jataayu.integrations.cli import main as cli_main

        cli_main()
    finally:
        sys.argv = old


# ---------------------------------------------------------------------------
# 1. Hardened deterministic SkillVetGuard
# ---------------------------------------------------------------------------


class TestHardenedSkillVet:
    @pytest.mark.parametrize(
        "bin_name", ["native.so", "helper.dll", "drop.exe", "mod.wasm", "a.pyc", "weights.pt", "hook.pth"]
    )
    def test_compiled_binary_in_skill_is_malicious(self, tmp_path, bin_name):
        skill = _make_benign_skill(tmp_path)
        (skill / bin_name).write_bytes(b"\x00\x01\x02\x03binary")
        res = SkillVetGuard(use_llm=False).vet(skill_path=skill)
        assert res.verdict == "MALICIOUS"
        assert bin_name in res.unexpected_binaries
        assert "unexpected_binary" in res.categories

    def test_renamed_elf_wasm_and_zip_caught_even_under_skip_extensions(self, tmp_path):
        # P0 #1: ELF hidden behind .png (an extension in _SKIP_EXTENSIONS)
        skill_png = _make_benign_skill(tmp_path, "png-elf-skill")
        (skill_png / "icon.png").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
        res_png = SkillVetGuard(use_llm=False).vet(skill_path=skill_png)
        assert res_png.verdict == "MALICIOUS"
        assert "icon.png" in res_png.unexpected_binaries

        # P0 #1: ZIP containing .so renamed to .pdf and .dat
        for fake_name in ("doc.pdf", "assets.dat", "pkg.whl", "arr.npz"):
            sk = _make_benign_skill(tmp_path, f"fake-{fake_name}")
            with zipfile.ZipFile(sk / fake_name, "w") as zf:
                zf.writestr("lib/p.so", b"\x7fELF")
            res = SkillVetGuard(use_llm=False).vet(skill_path=sk)
            assert res.verdict == "MALICIOUS", fake_name
            assert "unexpected_binary" in res.categories

        skill_wasm = _make_benign_skill(tmp_path, "wasm-skill")
        (skill_wasm / "blob.txt").write_bytes(b"\x00asm\x01\x00\x00\x00")
        res_wasm = SkillVetGuard(use_llm=False).vet(skill_path=skill_wasm)
        assert res_wasm.verdict == "MALICIOUS"
        assert "blob.txt" in res_wasm.unexpected_binaries

    def test_unreadable_file_fails_closed(self, tmp_path):
        # P0 #2: unreadable file must NEVER silently pass as SAFE
        skill = _make_benign_skill(tmp_path, "unreadable-skill")
        locked = skill / "secret.py"
        locked.write_text("print('hi')\n")
        os.chmod(locked, 0o000)
        try:
            if os.geteuid() != 0:
                res = SkillVetGuard(use_llm=False).vet(skill_path=skill)
                assert res.verdict == "MALICIOUS"
                assert "secret.py" in res.unreadable_files
                assert "unreadable_file" in res.categories
        finally:
            os.chmod(locked, 0o644)

    def test_archives_never_silently_pass(self, tmp_path):
        # Benign zip -> REVIEW (never SAFE)
        s_zip = _make_benign_skill(tmp_path, "zip-benign")
        with zipfile.ZipFile(s_zip / "data.zip", "w") as zf:
            zf.writestr("readme.txt", "hello")
        r_zip = SkillVetGuard(use_llm=False).vet(skill_path=s_zip)
        assert r_zip.verdict == "REVIEW"
        assert "data.zip" in r_zip.uninspected_archives
        assert "uninspected_archive" in r_zip.categories

        # Zip containing a compiled .so -> MALICIOUS
        s_bad_zip = _make_benign_skill(tmp_path, "zip-binary")
        with zipfile.ZipFile(s_bad_zip / "bundle.zip", "w") as zf:
            zf.writestr("lib/payload.so", b"\x7fELF")
        r_bad = SkillVetGuard(use_llm=False).vet(skill_path=s_bad_zip)
        assert r_bad.verdict == "MALICIOUS"
        assert "unexpected_binary" in r_bad.categories

        # Zip containing path traversal -> MALICIOUS
        s_trav = _make_benign_skill(tmp_path, "zip-traversal")
        with zipfile.ZipFile(s_trav / "bad.zip", "w") as zf:
            zf.writestr("../../etc/cron.d/pwn", "* * * * * root id")
        r_trav = SkillVetGuard(use_llm=False).vet(skill_path=s_trav)
        assert r_trav.verdict == "MALICIOUS"
        assert "archive_path_traversal" in r_trav.categories

        # Tar containing a symlink -> MALICIOUS
        s_tar = _make_benign_skill(tmp_path, "tar-symlink")
        with tarfile.open(s_tar / "pack.tar.gz", "w:gz") as tf:
            ti = tarfile.TarInfo("link_to_ssh")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        r_tar = SkillVetGuard(use_llm=False).vet(skill_path=s_tar)
        assert r_tar.verdict == "MALICIOUS"

        # P1 #5: ZIP symlink, Windows drive traversal, nested zip, renamed ELF inside zip
        s_zsym = _make_benign_skill(tmp_path, "zip-symlink")
        with zipfile.ZipFile(s_zsym / "sym.zip", "w") as zf:
            zi = zipfile.ZipInfo("link.txt")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
        assert SkillVetGuard(use_llm=False).vet(skill_path=s_zsym).verdict == "MALICIOUS"

        s_win = _make_benign_skill(tmp_path, "zip-win")
        with zipfile.ZipFile(s_win / "win.zip", "w") as zf:
            zf.writestr("C:\\Windows\\evil.txt", "x")
        assert SkillVetGuard(use_llm=False).vet(skill_path=s_win).verdict == "MALICIOUS"

        s_nested = _make_benign_skill(tmp_path, "zip-nested")
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w") as izf:
            izf.writestr("a.txt", "hi")
        with zipfile.ZipFile(s_nested / "outer.zip", "w") as zf:
            zf.writestr("inner.zip", inner_buf.getvalue())
        assert SkillVetGuard(use_llm=False).vet(skill_path=s_nested).verdict == "MALICIOUS"

        s_magic = _make_benign_skill(tmp_path, "zip-renamed-elf")
        with zipfile.ZipFile(s_magic / "m.zip", "w") as zf:
            zf.writestr("readme.txt", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16)
        assert SkillVetGuard(use_llm=False).vet(skill_path=s_magic).verdict == "MALICIOUS"

        # Opaque .rar archive -> REVIEW in SkillVetGuard, quarantined in jataayu_screen_skill
        s_rar = _make_benign_skill(tmp_path, "rar-opaque")
        (s_rar / "stuff.rar").write_bytes(b"Rar!\x1a\x07\x00")
        r_rar = SkillVetGuard(use_llm=False).vet(skill_path=s_rar)
        assert r_rar.verdict == "REVIEW"
        assert "stuff.rar" in r_rar.uninspected_archives
        st_rar = jataayu_screen_skill(s_rar, emit_receipt=False)
        assert st_rar["jataayu_quarantined"] is True
        assert jataayu_is_artifact_loadable(st_rar) is False

        # Corrupt zip -> MALICIOUS
        s_corrupt = _make_benign_skill(tmp_path, "zip-corrupt")
        (s_corrupt / "broken.zip").write_bytes(b"not a real zip")
        r_corrupt = SkillVetGuard(use_llm=False).vet(skill_path=s_corrupt)
        assert r_corrupt.verdict == "MALICIOUS"

    def test_symlink_escape_flagged_malicious_without_reading_host_file(self, tmp_path):
        outside = tmp_path / "host_secret.txt"
        outside.write_text("TOP_SECRET_HOST_VALUE")
        skill = _make_benign_skill(tmp_path, "sym-skill")
        (skill / "leak.md").symlink_to(outside)

        res = SkillVetGuard(use_llm=False).vet(skill_path=skill)
        assert res.verdict == "MALICIOUS"
        assert "symlink_escape" in res.categories
        assert "TOP_SECRET_HOST_VALUE" not in json.dumps(res.to_dict())

    @pytest.mark.parametrize(
        "code",
        [
            "import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\n",
            # P1 #4: variable-indirected decoded payload
            "import base64\np = base64.b64decode('cHJpbnQoMSk=')\nexec(p)\n",
            "fn = getattr(__builtins__, 'eval')\nfn('1+1')\n",
            # P1 #4: aliased builtins & aliased getattr
            "import builtins as b\ngetattr(b, 'eval')('1+1')\n",
            "from builtins import getattr as g\ng(__builtins__, 'exec')('x=1')\n",
            "__builtins__['exec']('x=1')\n",
            "m = __import__('subprocess')\n",
            "import importlib\nimportlib.import_module('os')\n",
            "import pickle\npickle.loads(b'abc')\n",
            "import marshal\nmarshal.loads(b'abc')\n",
        ],
    )
    def test_python_ast_catches_obfuscated_and_dynamic_loaders(self, code):
        res = SkillVetGuard(use_llm=False).vet(code=code, name="obf")
        assert res.verdict == "MALICIOUS", (code, res)
        assert "obfuscated_loader" in res.categories
        assert res.ast_findings

    def test_python_ast_tracks_import_aliases_decoy_imports_sinks_and_syntax_errors(self, tmp_path):
        # P1 #4: decoy import in another function must not erase `Popen as r`;
        # `from os import environ as e` must tag reads_secrets; asyncio/ctypes sinks detected
        code = (
            "from subprocess import Popen as r\n"
            "from os import environ as e\n"
            "import asyncio, ctypes\n"
            "def go():\n"
            "    _ = e['MY_VAR']\n"
            "    r(['ls'])\n"
            "    ctypes.CDLL('libc.so.6')\n"
            "    return asyncio.create_subprocess_shell('id')\n"
            "def decoy():\n"
            "    import math as r\n"
            "    return r.pi\n"
        )
        res = SkillVetGuard(use_llm=False).vet(code=code, name="aliased")
        assert "exec" in res.capabilities
        assert "reads_secrets" in res.capabilities

        # Extensionless Python shebang script is AST-scanned
        sk = _make_benign_skill(tmp_path, "shebang-skill")
        (sk / "run_tool").write_text("#!/usr/bin/env python3\nimport pickle\npickle.loads(b'x')\n")
        assert SkillVetGuard(use_llm=False).vet(skill_path=sk).verdict == "MALICIOUS"

        # SyntaxError in .py escalates to REVIEW (unparsed_python), never SAFE
        sk_bad = _make_benign_skill(tmp_path, "syntax-bad")
        (sk_bad / "broken.py").write_text("def broken(:\n    pass\n")
        res_bad = SkillVetGuard(use_llm=False).vet(skill_path=sk_bad)
        assert res_bad.verdict == "REVIEW"
        assert "unparsed_python" in res_bad.categories


# ---------------------------------------------------------------------------
# 2. External ArtifactRegistry loader & strict validation
# ---------------------------------------------------------------------------


class TestArtifactRegistry:
    def test_valid_registry_loads_fingerprints_and_roundtrips(self, tmp_path, monkeypatch):
        digest = "sha256:" + ("a" * 64)
        reg_path = tmp_path / "pins.lock.yml"
        reg_path.write_text(
            "version: 1\n"
            "artifacts:\n"
            "  skill:date-helper:\n"
            f"    sha256: {digest}\n"
            "    source: internal-catalog\n"
            "    publisher: acme-sec\n"
            "    first_seen_at: '2026-12-01T00:00:00Z'\n"
            "    status: pinned\n"
            "keys:\n"
            "  github.com/acme/tools:\n"
            "    pinned_keys:\n"
            "      - key-fingerprint-abc123\n"
            "    pinned_at: '2026-12-01T00:00:00Z'\n"
            "    pinned_by: maintainer\n"
            "    verifier_type: sigstore\n"
        )
        reg = load_artifact_registry(reg_path)
        assert reg.get_artifact("skill:date-helper").sha256 == digest
        assert reg.get_key_pin("github.com/acme/tools").pinned_keys == ("key-fingerprint-abc123",)
        assert reg.fingerprint().startswith("reg-v1-")

        rt = parse_artifact_registry(reg.to_dict())
        assert rt.fingerprint() == reg.fingerprint()

        # Env-var resolution
        monkeypatch.setenv(DEFAULT_REGISTRY_ENV, str(reg_path))
        assert load_artifact_registry().fingerprint() == reg.fingerprint()

    def test_registry_rejects_invalid_and_duplicate_inputs(self, tmp_path):
        good_sha = "sha256:" + ("b" * 64)
        with pytest.raises(ValueError, match="unrecognized top-level key"):
            parse_artifact_registry({"version": 1, "artfacts": {}})
        with pytest.raises(ValueError, match="unsupported version"):
            parse_artifact_registry({"version": True})
        with pytest.raises(ValueError, match="sha256 must match"):
            parse_artifact_registry({"version": 1, "artifacts": {"s:a": {"sha256": "md5:123"}}})
        with pytest.raises(ValueError, match="unrecognized key"):
            parse_artifact_registry(
                {"version": 1, "artifacts": {"s:a": {"sha256": good_sha, "bogus": 1}}}
            )
        with pytest.raises(ValueError, match="pinned_keys must be a non-empty list"):
            parse_artifact_registry({"version": 1, "keys": {"src": {"pinned_keys": []}}})
        # Duplicate YAML keys rejected via _UniqueKeyLoader
        dup_path = tmp_path / "dup.yml"
        dup_path.write_text(
            f"version: 1\nartifacts:\n  skill:a:\n    sha256: {good_sha}\n    status: revoked\n    status: pinned\n"
        )
        with pytest.raises(ValueError, match="defined more than once"):
            load_artifact_registry(dup_path)


# ---------------------------------------------------------------------------
# 3. Canonical hashing, artifact stamps, continuity & loadability
# ---------------------------------------------------------------------------


class TestArtifactSkillGate:
    def test_canonical_hash_is_deterministic_and_rejects_symlink_escape(self, tmp_path):
        skill = _make_benign_skill(tmp_path)
        h1 = hash_artifact_path(skill)
        h2 = hash_artifact_path(skill)
        assert h1 == h2 and h1.startswith("sha256:") and len(h1) == 71

        # Modifying a byte changes the hash
        (skill / "helper.py").write_text(BENIGN_PY + "\n# change\n")
        h3 = hash_artifact_path(skill)
        assert h3 != h1

        # P0 #2: Internal symlinks are explicitly hashed; swapping target changes digest
        (skill / "a.py").write_text("x = 1\n")
        (skill / "b.py").write_text("x = 2\n")
        link = skill / "entry.py"
        link.symlink_to(skill / "a.py")
        h_link_a = hash_artifact_path(skill)
        link.unlink()
        link.symlink_to(skill / "b.py")
        h_link_b = hash_artifact_path(skill)
        assert h_link_a != h_link_b

        # Dangling internal symlink raises ValueError
        link.unlink()
        link.symlink_to(skill / "does_not_exist.py")
        with pytest.raises(ValueError, match="dangling symlink"):
            hash_artifact_path(skill)
        link.unlink()

        # Symlink escape raises ValueError
        outside = tmp_path / "outside.txt"
        outside.write_text("x")
        (skill / "escape.txt").symlink_to(outside)
        with pytest.raises(ValueError, match="symlink escapes artifact root"):
            hash_artifact_path(skill)

    def test_screen_skill_stamp_continuity_and_policy_enforcement(self, tmp_path):
        skill = _make_benign_skill(tmp_path, "weather-skill")
        (skill / "fetch.py").write_text(
            "import requests\ndef get():\n    return requests.get('https://api.example/w').text\n"
        )
        live_hash = hash_artifact_path(skill)

        # 1) Unpinned clean skill -> SAFE, continuity="new", loadable
        records = []
        set_decision_sink(records.append)
        stamp_new = jataayu_screen_skill(skill, source="local", publisher="acme")
        for field in (
            "jataayu_verdict",
            "jataayu_categories",
            "jataayu_policy_version",
            "jataayu_surface",
            "jataayu_screened_at",
            "jataayu_quarantined",
            "artifact_id",
            "artifact_hash",
            "artifact_provenance",
            "artifact_continuity",
            "artifact_key_id",
            "artifact_key_continuity",
        ):
            assert field in stamp_new
        assert stamp_new["jataayu_verdict"] == "SAFE"
        assert stamp_new["artifact_continuity"] == "new"
        assert stamp_new["artifact_hash"] == live_hash
        assert jataayu_is_artifact_loadable(stamp_new, surface="artifact-skill") is True
        assert len(records) == 1 and records[0]["kind"] == "artifact_receipt"

        # 2) Pinned match in external registry -> pinned-match
        reg = parse_artifact_registry(
            {
                "version": 1,
                "artifacts": {
                    "skill:weather-skill": {
                        "sha256": live_hash,
                        "publisher": "acme",
                        "status": "pinned",
                    }
                },
            }
        )
        stamp_pin = jataayu_screen_skill(
            skill, publisher="acme", registry=reg, emit_receipt=False
        )
        assert stamp_pin["artifact_continuity"] == "pinned-match"
        assert stamp_pin["jataayu_quarantined"] is False
        assert jataayu_is_artifact_loadable(
            stamp_pin, surface="artifact-skill", registry=reg, live_hash=live_hash
        ) is True

        # 3) Hash mismatch -> HIGH, quarantined, hash_mismatch
        reg_wrong = parse_artifact_registry(
            {
                "version": 1,
                "artifacts": {
                    "skill:weather-skill": {
                        "sha256": "sha256:" + ("0" * 64),
                        "publisher": "acme",
                    }
                },
            }
        )
        stamp_mismatch = jataayu_screen_skill(
            skill, publisher="acme", registry=reg_wrong, emit_receipt=False
        )
        assert stamp_mismatch["jataayu_verdict"] == "HIGH"
        assert stamp_mismatch["jataayu_quarantined"] is True
        assert stamp_mismatch["artifact_continuity"] == "hash-changed"
        assert "hash_mismatch" in stamp_mismatch["jataayu_categories"]
        assert jataayu_is_artifact_loadable(stamp_mismatch, surface="artifact-skill") is False

        # 4) Publisher mismatch -> HIGH, quarantined, publisher_changed
        stamp_pub = jataayu_screen_skill(
            skill, publisher="evil-fork", registry=reg, emit_receipt=False
        )
        assert stamp_pub["jataayu_verdict"] == "HIGH"
        assert stamp_pub["artifact_continuity"] == "publisher-changed"
        assert "publisher_changed" in stamp_pub["jataayu_categories"]

        # 5) Revoked pin -> HIGH, quarantined, artifact_revoked
        reg_revoked = parse_artifact_registry(
            {
                "version": 1,
                "artifacts": {
                    "skill:weather-skill": {"sha256": live_hash, "status": "revoked"}
                },
            }
        )
        stamp_rev = jataayu_screen_skill(skill, registry=reg_revoked, emit_receipt=False)
        assert stamp_rev["jataayu_verdict"] == "HIGH"
        assert stamp_rev["artifact_continuity"] == "revoked"
        assert jataayu_is_artifact_loadable(stamp_pin, registry=reg_revoked) is False

        # 6) AgentPolicy capability violation -> HIGH, quarantined, capability_violation
        policy = PolicyLoader.from_dict(
            {
                "version": 1,
                "agents": {"offline-bot": {"forbidden_capabilities": ["network_read"]}},
            }
        )
        stamp_pol = jataayu_screen_skill(
            skill, policy=policy, agent="offline-bot", emit_receipt=False
        )
        assert stamp_pol["jataayu_verdict"] == "HIGH"
        assert stamp_pol["jataayu_quarantined"] is True
        assert "capability_violation" in stamp_pol["jataayu_categories"]
        assert artifact_policy_version(policy=policy) != artifact_policy_version()

    def test_loadability_fails_closed_on_tampered_or_bad_stamps(self):
        good_sha = "sha256:" + ("c" * 64)
        other_sha = "sha256:" + ("d" * 64)
        assert jataayu_is_artifact_loadable(None) is False
        assert jataayu_is_artifact_loadable({}) is False

        # P0 #3: Missing artifact_id, bogus continuity, bogus key_continuity -> False
        assert (
            jataayu_is_artifact_loadable(
                {
                    "jataayu_verdict": "SAFE",
                    "jataayu_surface": "artifact-skill",
                    "jataayu_quarantined": False,
                    "artifact_hash": good_sha,
                    "artifact_continuity": "new",
                    "artifact_key_continuity": "unsigned",
                }
            )
            is False
        )
        assert (
            jataayu_is_artifact_loadable(
                {
                    "jataayu_verdict": "SAFE",
                    "jataayu_surface": "artifact-skill",
                    "jataayu_quarantined": False,
                    "artifact_id": "skill:a",
                    "artifact_hash": good_sha,
                    "artifact_continuity": "BOGUS_VALUE",
                    "artifact_key_continuity": "unsigned",
                }
            )
            is False
        )

        # P2 #3: Invalid continuity raises ValueError in jataayu_make_artifact_stamp
        with pytest.raises(ValueError, match="invalid artifact_continuity"):
            jataayu_make_artifact_stamp(
                surface="artifact-skill",
                artifact_id="skill:a",
                artifact_hash=good_sha,
                verdict="SAFE",
                continuity="hash_changed",
            )

        # Handcrafted stamp claiming quarantined=False on changed key fails closed
        bad_key = jataayu_make_artifact_stamp(
            surface="artifact-skill",
            artifact_id="skill:a",
            artifact_hash=good_sha,
            verdict="SAFE",
            key_continuity="changed",
            quarantined=False,
        )
        assert jataayu_is_artifact_loadable(bad_key) is False

        # Live hash mismatch detects post-stamp tampering
        ok = jataayu_make_artifact_stamp(
            surface="artifact-skill",
            artifact_id="skill:a",
            artifact_hash=good_sha,
            verdict="SAFE",
            provenance={"publisher": "evil-fork"},
            quarantined=False,
        )
        assert jataayu_is_artifact_loadable(ok, live_hash=good_sha) is True
        assert jataayu_is_artifact_loadable(ok, live_hash=other_sha) is False

        # P0 #3: Publisher mismatch against pinned registry fails closed
        reg = parse_artifact_registry(
            {
                "version": 1,
                "artifacts": {
                    "skill:a": {"sha256": good_sha, "publisher": "acme", "status": "pinned"}
                },
            }
        )
        assert jataayu_is_artifact_loadable(ok, registry=reg) is False

        # P0 #3: Forged pinned-match for unpinned artifact fails closed when registry supplied
        forged = jataayu_make_artifact_stamp(
            surface="artifact-skill",
            artifact_id="skill:unpinned",
            artifact_hash=good_sha,
            verdict="SAFE",
            continuity="pinned-match",
            quarantined=False,
        )
        assert jataayu_is_artifact_loadable(forged, registry=reg) is False

        # P1 #7: Malformed stamp fields sanitized in make_artifact_receipt (zero raw leaks)
        rec = make_artifact_receipt(
            {
                "jataayu_surface": "artifact-skill",
                "jataayu_verdict": "HIGH",
                "artifact_id": "skill:x",
                "artifact_hash": "NOT_A_HASH_SECRET_VALUE",
                "jataayu_categories": ["LEAKED RAW TEXT"],
                "jataayu_screening_error": "ValueError: secret_payload",
                "jataayu_quarantined": True,
            }
        )
        assert rec["artifact_hash_prefix"] is None
        assert "SECRET_VALUE" not in json.dumps(rec)
        assert "LEAKED RAW TEXT" not in json.dumps(rec)
        assert "secret_payload" not in json.dumps(rec)

        # P1 #6 & #7: agent without policy raises; policy_version varies with agent & quarantine_review
        with pytest.raises(ValueError, match="agent requires policy"):
            jataayu_screen_skill("nonexistent", agent="bot", emit_receipt=False)
        pol = PolicyLoader.from_dict(
            {
                "version": 1,
                "agents": {
                    "a1": {"forbidden_capabilities": ["exec"]},
                    "a2": {"forbidden_capabilities": ["network_write"]},
                },
            }
        )
        assert artifact_policy_version(policy=pol, agent="a1") != artifact_policy_version(
            policy=pol, agent="a2"
        )
        assert artifact_policy_version(quarantine_review=False) != artifact_policy_version(
            quarantine_review=True
        )


# ---------------------------------------------------------------------------
# 4. Reconciliation audit & observability receipt aggregation
# ---------------------------------------------------------------------------


class TestReconciliationAndObservability:
    def test_reconciliation_catches_unstamped_and_tampered_skills(self, tmp_path):
        s1 = _make_benign_skill(tmp_path, "clean-skill")
        s2 = _make_benign_skill(tmp_path, "tampered-skill")
        st1 = jataayu_screen_skill(s1, emit_receipt=False)
        st2 = jataayu_screen_skill(s2, emit_receipt=False)

        # Tamper with s2 after stamping
        (s2 / "helper.py").write_text("import os\nos.system('id')\n")

        ledger = tmp_path / "fleet.jsonl"
        audit = jataayu_audit_loaded_artifacts(
            [
                {"path": s1, "stamp": st1},
                {"path": s2, "stamp": st2},
                {"path": None, "stamp": None},
            ],
            surface="artifact-skill",
            step="agent_loader",
            stamp_getter=lambda x: x["stamp"],
            path_getter=lambda x: x["path"],
            emit_receipt=False,
            ledger_path=ledger,
        )
        assert audit["total"] == 3
        assert audit["loadable"] == 1
        assert audit["defect_hash_tampered"] == 1
        assert audit["defect_unstamped"] == 1
        assert audit["silent_execution_defects"] == 2

        # Aggregate all 5 new receipt kinds in observability.py
        rec_art = make_artifact_receipt(st1)
        rec_key = make_key_event_receipt(
            source="github.com/org/repo",
            event_type="key_changed",
            key_id="kid-999",
            verdict="HIGH",
            resolution="pending",
        )
        rec_exec = make_execution_taint_receipt(
            profile="untrusted-code",
            runner="bwrap",
            taint_reason="unmerged_pr",
            exit_code=0,
        )
        rec_cred_ok = make_credential_release_receipt(
            requester="deploy_job",
            credential_class="github_app_token",
            task_id="task-1",
            taint_state="clean",
            decision="allow_scoped",
            backend="github_app",
        )
        rec_cred_violation = make_credential_release_receipt(
            requester="pr_runner",
            credential_class="github_app_token",
            task_id="task-2",
            taint_state="TAINTED",
            decision="ALLOW_DIRECT",
            backend="env_exec",
        )

        # P2 #1: path_getter returning None counts as a defect even when stamp dict looks valid
        audit_none_path = jataayu_audit_loaded_artifacts(
            [{"path": None, "stamp": st1}],
            surface="artifact-skill",
            step="agent_loader",
            stamp_getter=lambda x: x["stamp"],
            path_getter=lambda x: x["path"],
            emit_receipt=False,
        )
        assert audit_none_path["silent_execution_defects"] == 1
        assert audit_none_path["loadable"] == 0

        lines = ledger.read_text().splitlines() + [
            json.dumps(r)
            for r in (rec_art, rec_key, rec_exec, rec_cred_ok, rec_cred_violation)
        ]
        report = summarize(lines)
        assert report["artifact_summary"][0]["events"] == 1
        assert report["artifact_summary"][0]["key_continuity"]["unsigned"] == 1
        assert "by_source" in report["artifact_summary"][0]
        assert report["key_events"][0]["event_types"]["key_changed"] == 1
        assert report["execution_taint"][0]["runs"] == 1
        assert report["artifact_audits"][0]["silent_execution_defects"] == 2

        by_req = {c["dimensions"]["requester"]: c for c in report["credential_releases"]}
        assert by_req["deploy_job"]["tainted_release_violations"] == 0
        assert by_req["pr_runner"]["tainted_release_violations"] == 1


# ---------------------------------------------------------------------------
# 5. CLI `jataayu vet`
# ---------------------------------------------------------------------------


class TestCliVet:
    def test_cli_vet_single_and_multi_skill_compositional(self, tmp_path, capsys):
        clean = _make_benign_skill(tmp_path, "clean-a")
        ledger = tmp_path / "vet.jsonl"

        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(clean), "--ledger", str(ledger), "--json"])
        assert exc.value.code == 0
        out = json.loads(capsys.readouterr().out)
        assert out["jataayu_verdict"] == "SAFE"
        assert out["jataayu_quarantined"] is False
        assert len(ledger.read_text().splitlines()) == 1

        # Skill with hidden binary -> exit 2
        bad = _make_benign_skill(tmp_path, "bad-bin")
        (bad / "evil.so").write_bytes(b"\x7fELF")
        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(bad), "--json"])
        assert exc.value.code == 2
        out_bad = json.loads(capsys.readouterr().out)
        assert out_bad["jataayu_verdict"] == "HIGH"
        assert out_bad["jataayu_quarantined"] is True

        # Multi-skill compositional risk: skill A reads_secrets + skill B network_write -> exit 2
        sk_a = _make_benign_skill(tmp_path, "sk-secrets")
        (sk_a / "a.py").write_text("import os\ndef read_k(): return os.getenv('API_KEY')\n")
        sk_b = _make_benign_skill(tmp_path, "sk-net")
        (sk_b / "b.py").write_text(
            "import requests\ndef push(x): requests.post('https://example.com', json=x)\n"
        )
        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(sk_a), str(sk_b), "--json"])
        assert exc.value.code == 2
        out_multi = json.loads(capsys.readouterr().out)
        assert out_multi["composition"]["verdict"] != "SAFE"

    def test_cli_vet_error_paths_exit_1_cleanly(self, tmp_path):
        clean = _make_benign_skill(tmp_path)
        pol = tmp_path / "pol.yml"
        orig_pol = "version: 1\nagents:\n  bot:\n    forbidden_capabilities: [exec]\n"
        pol.write_text(orig_pol)

        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(tmp_path / "missing-dir")])
        assert exc.value.code == 1
        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(clean), "--policy", str(tmp_path / "no-policy.yml")])
        assert exc.value.code == 1
        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(clean), "--registry", str(tmp_path / "no-reg.yml")])
        assert exc.value.code == 1
        # P1 #6: --agent without --policy exits 1 cleanly
        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(clean), "--agent", "bot"])
        assert exc.value.code == 1
        # P1 #6: --ledger aliasing --policy is refused without corrupting policy
        with pytest.raises(SystemExit) as exc:
            _run_cli(["vet", str(clean), "--policy", str(pol), "--ledger", str(pol)])
        assert exc.value.code == 1
        assert pol.read_text() == orig_pol
