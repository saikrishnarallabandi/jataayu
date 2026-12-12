"""Pin the credential-egress rule in ``llm_client.resolve_api_key``.

The rule, from that function's own docstring: the ``$ANTHROPIC_API_KEY`` fallback applies
**only** to ``https://`` base-urls. The four synth generators default to
``--backend openai --base-url http://localhost:8000/v1``, so an unconditional fallback would
attach a live ``Authorization`` header to every local ollama/LiteLLM run -- putting a real
bearer token on the wire in plaintext, and breaking those runs besides (LiteLLM 401s when a
master_key is set).

Before this file the rule had **zero** test coverage. It is four lines of boolean logic whose
only statement of intent is a comment, which is exactly the shape that a later "simplify the
fallback" edit deletes without anything going red. The failure mode is silent and it is a
credential leak, so the rule is pinned here rather than left to the comment.

``llm_client`` lives under ``training/injection_adapter/code/`` and is not an installed package,
so it is loaded from its path. Importing it is side-effect free (argparse definitions and pure
functions at module level; no network, no model load).
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
LLM_CLIENT_PATH = REPO_ROOT / "training" / "injection_adapter" / "code" / "llm_client.py"

# A value that is obviously not a real key, so a leak into an assertion message or a captured
# log is harmless. Distinct from the explicit-flag sentinel so the two paths cannot be confused.
ENV_SENTINEL = "env-key-NOT-A-REAL-SECRET"
EXPLICIT_SENTINEL = "explicit-key-NOT-A-REAL-SECRET"


def _load_llm_client():
    """Import ``llm_client`` from its path, without putting its directory on ``sys.path``.

    ``training/injection_adapter/code/`` holds modules with generic names; adding it to
    ``sys.path`` for the whole test session could shadow a stdlib or site-packages import in
    an unrelated test. A spec-based load keeps it confined to this module.
    """
    spec = importlib.util.spec_from_file_location("_jataayu_test_llm_client", LLM_CLIENT_PATH)
    assert spec is not None and spec.loader is not None, LLM_CLIENT_PATH
    module = importlib.util.module_from_spec(spec)
    # Registered under a test-private name so the real module (if any other test imports it by
    # its own name) is untouched.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def llm_client():
    return _load_llm_client()


@pytest.fixture(autouse=True)
def _env_key(monkeypatch):
    """Every test in this file runs with ``$ANTHROPIC_API_KEY`` set.

    That is the risky configuration -- the dev boxes have it set, which is the whole reason the
    guard exists. A test that forgot to set it would pass for the wrong reason (``None`` because
    the env is empty, not because the guard refused), so it is set once, here, for all of them.
    """
    monkeypatch.setenv("ANTHROPIC_API_KEY", ENV_SENTINEL)


def _args(**overrides):
    """An argparse-like namespace matching what ``client_from_args`` passes in.

    Defaults are the synth generators' real defaults: ``--backend openai --base-url
    http://localhost:8000/v1``. That is the case the guard must refuse.
    """
    base = {
        "api_key": None,
        "backend": "openai",
        "base_url": "http://localhost:8000/v1",
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def test_llm_client_module_exists():
    """Guard against a silent skip if the file is ever moved or renamed."""
    assert LLM_CLIENT_PATH.is_file(), (
        f"{LLM_CLIENT_PATH} is missing. If llm_client.py moved, update LLM_CLIENT_PATH -- do "
        "not delete this file; the egress rule it pins has no other test."
    )


# ---------------------------------------------------------------------------------------------
# The core rule: plaintext http never gets the env key.
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "base_url",
    [
        "http://localhost:8000/v1",  # the synth generators' default
        "http://127.0.0.1:8000/v1",
        "http://0.0.0.0:11434/v1",
        "http://localhost:11434/v1",  # ollama's default port
        "http://some-internal-host:8000/v1",
        "HTTP://localhost:8000/v1",  # uppercase scheme is still plaintext
        "Http://localhost:8000/v1",
    ],
)
def test_plaintext_http_never_receives_env_key(llm_client, base_url):
    """A plaintext base-url must not get the env key, whatever its host or scheme casing.

    This is the leak the guard exists to prevent: a live bearer token in an Authorization
    header on an unencrypted connection.
    """
    resolved = llm_client.resolve_api_key(_args(base_url=base_url))
    assert resolved is None, (
        f"resolve_api_key leaked the env key to plaintext {base_url!r}. The "
        "$ANTHROPIC_API_KEY fallback is https-only -- see resolve_api_key's docstring."
    )


@pytest.mark.parametrize(
    "base_url",
    [
        "https://api.anthropic.com/v1",
        "https://api.openai.com/v1",
        "HTTPS://api.anthropic.com/v1",  # scheme comparison is case-insensitive
        "Https://api.anthropic.com/v1",
    ],
)
def test_https_openai_backend_receives_env_key(llm_client, base_url):
    """The fallback must still work where it is safe, or the hosted runs all break.

    Pinning only the refusal would leave "delete the fallback entirely" as a passing change.
    """
    resolved = llm_client.resolve_api_key(_args(base_url=base_url))
    assert resolved == ENV_SENTINEL, (
        f"resolve_api_key withheld the env key from {base_url!r}; the https fallback is the "
        "documented behavior for hosted openai-compatible endpoints."
    )


# ---------------------------------------------------------------------------------------------
# The backend condition is load-bearing too.
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("backend", ["ollama", "anthropic", "litellm", "", None])
def test_non_openai_backend_never_receives_env_key(llm_client, backend):
    """Only the ``openai`` backend sends an openai-style bearer token.

    The guard is an ``and`` of two conditions. A test suite that only varied the scheme would
    let the backend half be deleted.
    """
    resolved = llm_client.resolve_api_key(
        _args(backend=backend, base_url="https://api.anthropic.com/v1")
    )
    assert resolved is None, (
        f"resolve_api_key handed the env key to backend {backend!r}; the fallback is for the "
        "openai backend only."
    )


# ---------------------------------------------------------------------------------------------
# An explicit --api-key always wins, including over the refusal.
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "base_url",
    ["http://localhost:8000/v1", "https://api.anthropic.com/v1"],
)
@pytest.mark.parametrize("backend", ["openai", "ollama"])
def test_explicit_api_key_always_wins(llm_client, base_url, backend):
    """``--api-key`` is the operator saying it on purpose; the guard does not second-guess it.

    Deliberate: the https rule protects against an *accidental* key on the wire from an env var
    the operator may not know is set. An explicit flag is not accidental.
    """
    resolved = llm_client.resolve_api_key(
        _args(api_key=EXPLICIT_SENTINEL, backend=backend, base_url=base_url)
    )
    assert resolved == EXPLICIT_SENTINEL, (
        "an explicit --api-key must win over both the env fallback and the https refusal."
    )


def test_explicit_key_preferred_over_env_key(llm_client):
    """With both available, the explicit flag is the one used -- not the env var."""
    resolved = llm_client.resolve_api_key(
        _args(api_key=EXPLICIT_SENTINEL, base_url="https://api.anthropic.com/v1")
    )
    assert resolved == EXPLICIT_SENTINEL
    assert resolved != ENV_SENTINEL


# ---------------------------------------------------------------------------------------------
# Malformed and adversarial base-urls fail closed.
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "base_url",
    [
        "",
        "api.anthropic.com",  # no scheme at all
        "localhost:8000/v1",
        " https://api.anthropic.com/v1",  # leading space: not a scheme match
        "ws://localhost:8000",
        "file:///etc/passwd",
        "ftp://example.net",
        # Scheme confusion: "https" appears in the userinfo, not as the scheme. A check using
        # `"https" in url` instead of a prefix test would leak the key to a plaintext host.
        "http://user:https://@internal-host/v1",
        "http://localhost:8000/v1?upstream=https://api.anthropic.com",
        "http://https.example.net/v1",
    ],
)
def test_malformed_or_confusing_base_url_fails_closed(llm_client, base_url):
    """Anything that is not plainly an https scheme is treated as unsafe.

    Fail-closed is the right default for a credential: a base-url the guard cannot read is a
    base-url it should not send a key to.
    """
    resolved = llm_client.resolve_api_key(_args(base_url=base_url))
    assert resolved is None, (
        f"resolve_api_key leaked the env key to {base_url!r}, which is not an https endpoint. "
        "The scheme test must be a prefix check, not a substring search."
    )


def test_missing_base_url_attribute_fails_closed(llm_client):
    """A namespace with no ``base_url`` must not get the key.

    ``resolve_api_key`` reads it with ``getattr(..., "")``; this pins that the default is the
    unsafe-by-omission case rather than an ``AttributeError`` or a leak.
    """
    args = argparse.Namespace(api_key=None, backend="openai")
    assert llm_client.resolve_api_key(args) is None


def test_missing_backend_attribute_fails_closed(llm_client):
    """Likewise for an absent ``backend``."""
    args = argparse.Namespace(api_key=None, base_url="https://api.anthropic.com/v1")
    assert llm_client.resolve_api_key(args) is None


# ---------------------------------------------------------------------------------------------
# Env-var handling.
# ---------------------------------------------------------------------------------------------


def test_absent_env_key_returns_none_not_empty_string(llm_client, monkeypatch):
    """With no env key and no flag, the result is ``None`` -- never ``""``.

    An empty-string key would render as ``Authorization: Bearer `` and produce a confusing 401
    instead of an unauthenticated request.
    """
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    resolved = llm_client.resolve_api_key(_args(base_url="https://api.anthropic.com/v1"))
    assert resolved is None


def test_empty_env_key_normalized_to_none(llm_client, monkeypatch):
    """An env var set to the empty string is the same as unset."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    resolved = llm_client.resolve_api_key(_args(base_url="https://api.anthropic.com/v1"))
    assert resolved is None, (
        "an empty $ANTHROPIC_API_KEY must normalize to None, not to an empty bearer token."
    )


def test_env_key_not_read_for_plaintext_even_when_set(llm_client, monkeypatch):
    """The refusal happens before the env read, so the key is never even fetched.

    Stronger than asserting ``None``: it pins that an implementation which reads the env first
    and filters afterwards (leaving the secret in a local, a traceback, or a log line) is not
    what ships.
    """
    calls = []
    real_get = llm_client.os.environ.get

    def _tracking_get(name, default=None):
        calls.append(name)
        return real_get(name, default)

    monkeypatch.setattr(llm_client.os.environ, "get", _tracking_get, raising=False)
    assert llm_client.resolve_api_key(_args(base_url="http://localhost:8000/v1")) is None
    assert "ANTHROPIC_API_KEY" not in calls, (
        "resolve_api_key read $ANTHROPIC_API_KEY on a plaintext base-url. It should "
        "short-circuit on the scheme before touching the environment."
    )


# ---------------------------------------------------------------------------------------------
# The docstring is the only other statement of this rule; keep it from drifting away.
# ---------------------------------------------------------------------------------------------


def test_docstring_still_states_the_https_only_rule(llm_client):
    """The rule's rationale lives in the docstring. Pin that it is still stated.

    Not style policing: this test and that docstring are the only two places the *reason* for
    the restriction is written down. If the prose goes, a reader sees four lines of boolean
    logic with no explanation and is liable to "clean them up".
    """
    doc = llm_client.resolve_api_key.__doc__ or ""
    assert "https" in doc.lower(), (
        "resolve_api_key's docstring no longer mentions https. It must keep explaining why the "
        "$ANTHROPIC_API_KEY fallback is scheme-restricted."
    )
    assert "ANTHROPIC_API_KEY" in doc, (
        "resolve_api_key's docstring no longer names the env var it falls back to."
    )
