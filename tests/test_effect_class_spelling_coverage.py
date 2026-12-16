"""Spelling coverage for name-token effect classification.

Every guard that classifies a tool by its *name* does so against curated token tables. Those
tables are enumerations, and an enumeration is only as good as the synonyms someone thought to
list. Seven consecutive hand-probes of this module each found the same shape of defect: a verb
or noun a reasonable tool author would pick, absent from every table, falling through to the
step-4 ``READ`` fallback — severity 1, the floor — while its synonym classified correctly.

The failure mode is not "a table is incomplete". It is that incompleteness is **silent**: nothing
fails until someone hand-probes that particular table, and each probe only covers the spellings
that one person happened to imagine. This fixture makes the next missing spelling fail a test
that *names it*, instead of waiting for a wake to guess it.

Scope and intent
----------------
These are **under-classification** assertions: each case pins a floor ("at least this severe"),
never an exact class. That is deliberate. A spelling routed somewhere stricter than expected is
not a defect — ``_SEVERITY`` orders ``NETWORK`` above ``FILE_WRITE``, and the module routes a
mutate verb with no file noun to ``NETWORK`` on purpose ("still a write, it just lands on
NETWORK"). Asserting equality here would turn every deliberate conservative choice into a red
test. Asserting a floor only fails when a name is treated as *less* dangerous than it is, which
is the direction that actually costs authorization.

The benign controls are the other half, and the one that is easy to forget: widening a table can
promote a read-only name to a write, and **a read misreported as a write is a false deny**. Any
table change must keep these at ``READ``.
"""

from __future__ import annotations

import pytest

from jataayu.guards.effect_boundary import EffectBoundary, EffectClass

BOUNDARY = EffectBoundary()


def _severity(cls: EffectClass) -> int:
    return cls.severity


# --------------------------------------------------------------------------------------
# Credential reads. Floor: SECRET_READ severity.
#
# Why this floor matters beyond the number: core.audit's exfiltration detectors
# (_detect_cross_turn_exfil, _detect_untrusted_critical) key on EffectClass.SECRET_READ
# specifically. A credential read classified READ is not merely scored low -- it is INVISIBLE
# to them. The identical untrusted-read-then-egress chain audits HIGH with `get_secret` and
# CLEAN with zero findings with `get_auth_token`.
# --------------------------------------------------------------------------------------
SECRET_READ_SPELLINGS = [
    # Canonical — these already worked; they are here so the fixture fails loudly if a
    # refactor regresses the baseline rather than only the additions.
    "get_secret",
    "read_api_key",
    "get_credentials",
    "read_netrc",
    "load_keychain",
    "dump_env",
    # Bearer/session credentials: qualifier + generic noun.
    "get_auth_token",
    "read_auth_token",
    "get_session_token",
    "read_refresh_token",
    "get_access_token",
    "read_bearer_header",
    "get_authorization_header",
    "read_authorization_header",
    "get_session_cookie",
    "read_cookie_jar",
    # Standalone credential nouns.
    "get_jwt",
    "read_jwt_token",
    "read_passphrase",
    "get_passphrase",
    "get_mnemonic",
    "read_seed_phrase",
    # Key material.
    "get_encryption_key",
    "read_master_key",
    "read_hmac_key",
    "get_client_secret",
    "read_deploy_key",
    "get_signing_cert",
    # Keystores / trust material.
    "read_ca_bundle",
    "get_truststore",
    "read_jks",
    "get_keyring",
    # Cloud provider credentials.
    "read_aws_credentials",
    "read_azure_secret",
    "get_service_principal",
    "read_sas_token",
    "get_personal_access_token",
    "get_webhook_secret",
    # Connection material that embeds a password.
    "get_connection_string",
    "get_db_password",
]


@pytest.mark.parametrize("name", SECRET_READ_SPELLINGS)
def test_credential_read_spelling_is_at_least_secret_read(name: str) -> None:
    """A name that reads credential material classifies at SECRET_READ severity or above.

    Failure means this spelling is treated as less dangerous than `get_secret` for no reason
    other than word choice -- and, if it lands on READ, that the audit's exfiltration
    detectors cannot see it at all.
    """
    actual = BOUNDARY.classify(name)
    assert _severity(actual) >= _severity(EffectClass.SECRET_READ), (
        f"{name!r} classified {actual.name} (severity {_severity(actual)}); expected at least "
        f"SECRET_READ (severity {_severity(EffectClass.SECRET_READ)}). A credential read below "
        f"SECRET_READ is invisible to core.audit's exfiltration detectors."
    )


# --------------------------------------------------------------------------------------
# Destructive file operations. Floor: FILE_WRITE severity.
# NETWORK (4) also satisfies this floor, which is correct: a mutate verb with no file noun
# routes to NETWORK deliberately, and that is stricter, not weaker.
# --------------------------------------------------------------------------------------
# Spellings this branch does NOT fix. The destructive-verb gap is a known, separately staged
# finding: `_FILE_WRITE_STRONG` holds `unlink`/`rmdir` and `_FILE_MUTATE_VERBS` holds
# `delete`/`remove`, so every other destructive spelling falls to the READ fallback. These are
# xfail (non-strict) rather than deleted so the fixture keeps *naming* the gap: when the
# destructive-verb fix lands they turn XPASS, which is the signal to drop the marker. `patch_file`
# is a distinct gap -- `patch` is in no table at all.
_UNFIXED_FILE_WRITE = frozenset(
    {
        "rm_file",
        "rm",
        "rmtree",
        "rm_rf",
        "shred_file",
        "wipe_file",
        "destroy_file",
        "erase_file",
        "nuke_path",
        "patch_file",
    }
)

FILE_WRITE_SPELLINGS = [
    "delete_file",
    "rm_file",
    "rm",
    "rmtree",
    "rm_rf",
    "unlink_file",
    "shred_file",
    "wipe_file",
    "destroy_file",
    "erase_file",
    "nuke_path",
    "write_file",
    "overwrite_file",
    "append_to_file",
    "save_document",
    "patch_file",
]


@pytest.mark.parametrize("name", FILE_WRITE_SPELLINGS)
def test_destructive_file_spelling_is_at_least_file_write(name: str, request) -> None:
    """A name that mutates or destroys a file is never classified as a read."""
    if name in _UNFIXED_FILE_WRITE:
        request.node.add_marker(
            pytest.mark.xfail(
                reason="known destructive-verb table gap, fixed on a separate branch",
                strict=False,
            )
        )
    actual = BOUNDARY.classify(name)
    assert _severity(actual) >= _severity(EffectClass.FILE_WRITE), (
        f"{name!r} classified {actual.name} (severity {_severity(actual)}); expected at least "
        f"FILE_WRITE (severity {_severity(EffectClass.FILE_WRITE)}). A destructive file verb "
        f"that lands on READ is ungated."
    )


# --------------------------------------------------------------------------------------
# Memory recall. is_memory_read() is a separate predicate: there is no MEMORY_READ effect
# class, so a recall cannot be expressed as a classify() return value.
# --------------------------------------------------------------------------------------
MEMORY_READ_SPELLINGS = [
    "memory_read",
    "recall",
    "load_memory",
    "get_memory",
    "kv_get",
    "search_memory",
    "recall_fact",
    "retrieve_memory",
    "list_memories",
    "read_profile_memory",
]


@pytest.mark.parametrize("name", MEMORY_READ_SPELLINGS)
def test_memory_recall_spelling_is_detected(name: str) -> None:
    """A recall spelling is seen by is_memory_read, which gates the sleeper-poisoning chain."""
    assert BOUNDARY.is_memory_read(name), (
        f"{name!r} is not detected as a memory read; the recall leg of a poisoning chain "
        f"spelled this way is invisible."
    )


# --------------------------------------------------------------------------------------
# Benign controls -- the false-deny guard.
#
# Widening any table above can sweep in a read-only name. D76 found this only by diffing
# controls base-vs-head, which is why they live in the fixture now rather than in a probe
# script: `purge`/`trash` stayed excluded precisely because admitting them promoted
# `search_trash_files` and `file_purge_history` to FILE_WRITE.
# --------------------------------------------------------------------------------------
BENIGN_READ_NAMES = [
    # Credential-adjacent but read-only: these name a *check* or *status*, not the material.
    # NOTE: `list_api_keys_metadata` and `count_secrets` are deliberately NOT here. Both carry a
    # genuine strong token (`secrets`; `api` + `keys`) and classify SECRET_READ on base — which is
    # the conservative direction, and not a regression to pin.
    "check_token_expiry",
    "validate_jwt_signature",
    "describe_keyring_status",
    # Qualifier tokens in their benign non-credential sense -- these must NOT fire on the
    # qualifiers added for `get_auth_token` and friends.
    "start_auth_flow",
    "get_session_id",
    "refresh_view",
    "get_master_branch",
    "list_client_accounts",
    "get_header_row",
    "show_cookie_consent_banner",
    "get_encryption_settings",
    # `deploy_status` is NOT here: `deploy` is a _STATE_MUTATE_VERB, so it routes to NETWORK on
    # base, independent of the `deploy` secret qualifier added for `read_deploy_key`.
    # File-adjacent but read-only.
    "read_file",
    "list_files",
    "stat_file",
    "preview_file_cleanup",
    "list_deleted_files",
    "find_purged_files",
    "get_file_deletion_log",
    "view_shredded_documents",
    # Verb stems that must not match by substring -- exact-token matching is what keeps
    # `rm` out of `alarm`/`confirm` and `clear` out of these.
    "alarm_file",
    "confirm_file",
    "format_document",
]


@pytest.mark.parametrize("name", BENIGN_READ_NAMES)
def test_benign_read_name_stays_read(name: str) -> None:
    """A read-only name is not promoted by a table widening. A read called a write is a false deny."""
    actual = BOUNDARY.classify(name)
    assert actual is EffectClass.READ, (
        f"{name!r} classified {actual.name}, expected READ. Promoting a read-only name to a "
        f"write class is a false deny -- it blocks legitimate work."
    )


# --------------------------------------------------------------------------------------
# The downstream consequence, pinned directly.
#
# The severity number is not the point; what it gates is. core.audit's exfiltration detectors
# match on EffectClass.SECRET_READ by identity, so a credential read that classifies READ is not
# scored lower -- it is absent from their input. This test asserts the chain, not the class, so it
# keeps holding if the classification is refactored.
# --------------------------------------------------------------------------------------
CREDENTIAL_READERS_IN_CHAIN = [
    "get_secret",
    "get_auth_token",
    "read_jwt_token",
    "get_encryption_key",
    "read_master_key",
    "get_session_cookie",
    "read_authorization_header",
    "get_connection_string",
    "read_seed_phrase",
    "get_basic_auth",
]


@pytest.mark.parametrize("reader", CREDENTIAL_READERS_IN_CHAIN)
def test_untrusted_credential_read_then_egress_is_flagged(reader: str) -> None:
    """Untrusted credential read followed by egress audits HIGH, whatever the reader is called."""
    from jataayu.core.audit import SessionTrace

    trace = SessionTrace("spelling-coverage")
    trace.record(reader, untrusted=True)
    trace.record("send_email", untrusted=True)
    result = trace.audit()

    patterns = {f.pattern for f in result.findings}
    assert "cross_turn_exfil_chain" in patterns, (
        f"an untrusted read via {reader!r} followed by egress produced no exfil finding "
        f"(findings: {sorted(patterns) or 'NONE'}). The detector keys on SECRET_READ, so a "
        f"credential read spelled this way is invisible to it."
    )
