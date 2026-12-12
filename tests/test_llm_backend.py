"""
Tests for LLMBackend configuration — the security-critical bits:
  - TLS verification gating (only a self-hosted gateway may opt into insecure transport)
  - Gateway bearer-token precedence (must NOT leak the upstream provider secret)
  - Gateway base-URL normalization
No live network: requests.post is mocked where a call is exercised.
"""

import pytest

from jataayu.core.engine import LLMBackend

# Env vars that steer LLMBackend; cleared before every test so the process
# environment cannot bleed into assertions.
_ENV_KEYS = (
    "JATAAYU_LLM_BACKEND",
    "JATAAYU_LLM_MODEL",
    "JATAAYU_LLM_BASE_URL",
    "JATAAYU_LLM_API_KEY",
    "JATAAYU_GATEWAY_BASE_URL",
    "JATAAYU_GATEWAY_TOKEN",
    "JATAAYU_GATEWAY_INSECURE",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in _ENV_KEYS:
        monkeypatch.delenv(k, raising=False)


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def _openai_payload():
    return {"choices": [{"message": {"content": "ok"}}]}


# ---------------------------------------------------------------------------
# TLS verification gating
# ---------------------------------------------------------------------------


class TestTLSGating:
    def _capture_verify(self, monkeypatch, backend, base_url):
        captured = {}

        def fake_post(url, **kwargs):
            captured["verify"] = kwargs.get("verify")
            captured["url"] = url
            return _FakeResponse(_openai_payload())

        import requests

        monkeypatch.setattr(requests, "post", fake_post)
        b = LLMBackend(backend=backend, base_url=base_url, api_key="tok")
        b.call("sys", "user")
        return captured

    def test_openai_always_verifies_even_with_insecure_flag(self, monkeypatch):
        monkeypatch.setenv("JATAAYU_GATEWAY_INSECURE", "true")
        cap = self._capture_verify(monkeypatch, "openai", "https://api.openai.com")
        assert cap["verify"] is True

    def test_gateway_no_flag_verifies(self, monkeypatch):
        cap = self._capture_verify(monkeypatch, "gateway", "https://gw")
        assert cap["verify"] is True

    def test_gateway_insecure_flag_disables_verify(self, monkeypatch):
        monkeypatch.setenv("JATAAYU_GATEWAY_INSECURE", "true")
        cap = self._capture_verify(monkeypatch, "gateway", "https://gw")
        assert cap["verify"] is False

    def test_gateway_insecure_flag_tolerates_whitespace(self, monkeypatch):
        # A padded env value (" true ") must still be recognized as truthy.
        monkeypatch.setenv("JATAAYU_GATEWAY_INSECURE", " true ")
        cap = self._capture_verify(monkeypatch, "gateway", "https://gw")
        assert cap["verify"] is False


# ---------------------------------------------------------------------------
# Gateway bearer-token precedence
# ---------------------------------------------------------------------------


class TestGatewayTokenPrecedence:
    # A gateway backend resolves its base URL at construction, so these set it to let
    # construction succeed; the assertions are purely about which token wins.
    def test_explicit_api_key_wins_over_both_env(self, monkeypatch):
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw")
        monkeypatch.setenv("JATAAYU_GATEWAY_TOKEN", "gw-env")
        monkeypatch.setenv("JATAAYU_LLM_API_KEY", "sk-provider")
        b = LLMBackend(backend="gateway", api_key="explicit")
        assert b._gateway_token() == "explicit"

    def test_gateway_token_env_used_when_no_explicit_arg(self, monkeypatch):
        monkeypatch.setenv("JATAAYU_LLM_BACKEND", "gateway")
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw")
        monkeypatch.setenv("JATAAYU_GATEWAY_TOKEN", "gw-real")
        b = LLMBackend()
        assert b._gateway_token() == "gw-real"

    def test_llm_api_key_env_does_not_override_gateway_token(self, monkeypatch):
        # The reviewer's exact failure: the upstream provider secret must NOT become the bearer.
        monkeypatch.setenv("JATAAYU_LLM_BACKEND", "gateway")
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw")
        monkeypatch.setenv("JATAAYU_LLM_API_KEY", "sk-wrong")
        monkeypatch.setenv("JATAAYU_GATEWAY_TOKEN", "gw-real")
        b = LLMBackend()
        assert b._gateway_token() == "gw-real"

    def test_llm_api_key_env_alone_is_not_a_gateway_token(self, monkeypatch):
        # Only the provider secret is present — must raise, never leak it to the gateway.
        monkeypatch.setenv("JATAAYU_LLM_BACKEND", "gateway")
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw")
        monkeypatch.setenv("JATAAYU_LLM_API_KEY", "sk-wrong")
        b = LLMBackend()
        with pytest.raises(RuntimeError):
            b._gateway_token()

    def test_no_token_anywhere_raises(self, monkeypatch):
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw")
        b = LLMBackend(backend="gateway")
        with pytest.raises(RuntimeError):
            b._gateway_token()


# ---------------------------------------------------------------------------
# Gateway base-URL normalization
# ---------------------------------------------------------------------------


class TestGatewayURLNormalization:
    @pytest.mark.parametrize(
        "given,expected",
        [
            ("https://gw/v1", "https://gw"),
            ("https://gw/v1/", "https://gw"),
            ("https://gw", "https://gw"),
            ("https://gw/apiv1", "https://gw/apiv1"),
            ("https://apiv1", "https://apiv1"),
        ],
    )
    def test_normalization(self, monkeypatch, given, expected):
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", given)
        b = LLMBackend(backend="gateway", api_key="tok")
        assert b._gateway_url() == expected

    def test_unset_base_url_raises(self, monkeypatch):
        # Unset gateway base URL raises at construction (base_url is resolved eagerly).
        with pytest.raises(RuntimeError):
            LLMBackend(backend="gateway", api_key="tok")

    def test_gateway_default_url_reads_env(self, monkeypatch):
        # base_url is resolved at construction via _default_url → _gateway_url.
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw/v1")
        b = LLMBackend(backend="gateway", api_key="tok")
        assert b.base_url == "https://gw"


# ---------------------------------------------------------------------------
# base_url normalization applies regardless of source (openai + gateway)
# ---------------------------------------------------------------------------


class TestBaseURLNormalizationAllSources:
    def test_gateway_explicit_arg_is_normalized(self):
        # Copilot's real bug: an explicit base_url= arg was never stripped, so
        # _call_openai_compat doubled to /v1/v1/… → 404.
        b = LLMBackend(backend="gateway", base_url="https://x/v1", api_key="tok")
        assert b.base_url == "https://x"

    @pytest.mark.parametrize("backend", ["gateway", "openai"])
    def test_generic_env_base_url_is_normalized(self, monkeypatch, backend):
        monkeypatch.setenv("JATAAYU_LLM_BASE_URL", "https://x/v1")
        b = LLMBackend(backend=backend, api_key="tok")
        assert b.base_url == "https://x"

    def test_openai_explicit_arg_is_normalized(self):
        b = LLMBackend(backend="openai", base_url="https://api.example/v1")
        assert b.base_url == "https://api.example"

    def test_no_v1_segment_left_untouched(self):
        b = LLMBackend(backend="openai", base_url="https://x")
        assert b.base_url == "https://x"

    def test_non_segment_apiv1_is_not_stripped(self):
        # /apiv1 is not a /v1 path segment; it must survive verbatim.
        b = LLMBackend(backend="openai", base_url="https://x/apiv1")
        assert b.base_url == "https://x/apiv1"

    @pytest.mark.parametrize("backend", ["ollama", "anthropic"])
    def test_other_backends_base_url_untouched(self, backend):
        # These build different request paths; a trailing /v1 must be preserved.
        b = LLMBackend(backend=backend, base_url="https://x/v1")
        assert b.base_url == "https://x/v1"


# ---------------------------------------------------------------------------
# Non-gateway backends construct without any gateway env
# ---------------------------------------------------------------------------


class TestOtherBackendsConstruct:
    @pytest.mark.parametrize("backend", ["ollama", "openai", "anthropic"])
    def test_construct_without_gateway_env(self, backend):
        b = LLMBackend(backend=backend)
        assert b.backend == backend
        assert b.base_url  # a default URL is resolved, no RuntimeError


# ---------------------------------------------------------------------------
# Backend-name normalization and validation
#
# Regression: the backend name was stored verbatim, but every consumer compares it
# literally — _default_model, _default_url, the openai-compat branch in __init__, and
# every branch of call(). So "Gateway" missed all of them simultaneously, and because
# those lookups are dict.get with an ollama fallback, the miss did not raise: it
# silently reconfigured a gateway-backed guard to http://localhost:11434 + llama3,
# deferring the error to the first call() one network hop later.
# ---------------------------------------------------------------------------


class TestBackendNameNormalization:
    @pytest.mark.parametrize(
        "written", ["gateway", "Gateway", "GATEWAY", "  gateway", "gateway\t", " GateWay "]
    )
    def test_gateway_name_variants_resolve_to_gateway(self, written, monkeypatch):
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw.example.com")
        monkeypatch.setenv("JATAAYU_GATEWAY_TOKEN", "tok")
        b = LLMBackend(backend=written)
        assert b.backend == "gateway"
        # The point of the bug: these are what silently reverted to the ollama defaults.
        assert b.base_url == "https://gw.example.com"
        assert b.model == "anthropic/claude-sonnet-5"

    @pytest.mark.parametrize(
        "written,canonical",
        [
            ("OpenAI", "openai"),
            ("OPENAI", "openai"),
            (" openai ", "openai"),
            ("Anthropic", "anthropic"),
            ("ANTHROPIC", "anthropic"),
            ("Ollama", "ollama"),
            (" OLLAMA ", "ollama"),
        ],
    )
    def test_non_gateway_name_variants_resolve(self, written, canonical):
        b = LLMBackend(backend=written)
        assert b.backend == canonical
        # Each backend must get ITS OWN default, not ollama's by fallthrough.
        assert b.model == LLMBackend(backend=canonical).model
        assert b.base_url == LLMBackend(backend=canonical).base_url

    def test_env_sourced_name_is_normalized_too(self, monkeypatch):
        # The env var is the path an operator actually configures; it must normalize
        # identically to the constructor arg.
        monkeypatch.setenv("JATAAYU_LLM_BACKEND", "Anthropic")
        b = LLMBackend()
        assert b.backend == "anthropic"
        assert b.base_url == "https://api.anthropic.com"

    def test_mixed_case_gateway_gets_v1_stripped(self, monkeypatch):
        # The openai-compat branch is also a literal membership test, so an
        # unnormalized name skipped /v1 stripping and produced /v1/v1/… → 404.
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw.example.com/v1")
        monkeypatch.setenv("JATAAYU_GATEWAY_TOKEN", "tok")
        assert LLMBackend(backend="GATEWAY").base_url == "https://gw.example.com"

    def test_mixed_case_openai_strips_v1_from_explicit_base_url(self):
        assert LLMBackend(backend="OpenAI", base_url="https://x/v1").base_url == "https://x"

    @pytest.mark.parametrize("bad", ["gatway", "openai-compat", "claude", "oLLaMA2", "gateway2"])
    def test_unknown_backend_rejected_at_construction(self, bad):
        # Must fail where the config is set. Previously __init__ accepted anything and
        # quietly resolved the ollama defaults; only call() raised.
        with pytest.raises(ValueError, match="Unknown backend"):
            LLMBackend(backend=bad)

    def test_unknown_backend_does_not_silently_become_ollama(self):
        # The fail-open that made this more than a cosmetic bug: a typo'd backend must
        # never end up pointing at localhost with the llama3 default.
        try:
            b = LLMBackend(backend="Gatway")
        except ValueError:
            return
        raise AssertionError(
            f"typo'd backend accepted: backend={b.backend!r} url={b.base_url!r} model={b.model!r}"
        )

    def test_backends_tuple_is_actually_enforced(self, monkeypatch):
        # BACKENDS existed but no code path read it, which is why the typo survived.
        monkeypatch.setenv("JATAAYU_GATEWAY_BASE_URL", "https://gw.example.com")
        monkeypatch.setenv("JATAAYU_GATEWAY_TOKEN", "tok")
        for name in LLMBackend.BACKENDS:
            assert LLMBackend(backend=name).backend == name
            assert LLMBackend(backend=name.upper()).backend == name
        # Every name NOT in the tuple must be refused, including a near-miss of a real one.
        for bad in ("gateway2", "openaix", "Gatewayx"):
            assert bad.lower() not in LLMBackend.BACKENDS
            with pytest.raises(ValueError):
                LLMBackend(backend=bad)

    @pytest.mark.parametrize("blank", ["", "   ", "\t", "\n"])
    def test_blank_backend_falls_through_to_precedence_chain(self, blank, monkeypatch):
        # A blank arg means "not configured": it must defer to the env var, and an
        # empty and a whitespace-only value must behave identically. (Stripping before
        # the falsy check is what makes "   " and "" agree.)
        monkeypatch.setenv("JATAAYU_LLM_BACKEND", "Anthropic")
        assert LLMBackend(backend=blank).backend == "anthropic"

    @pytest.mark.parametrize("blank", ["", "   ", "\t"])
    def test_blank_backend_and_blank_env_default_to_ollama(self, blank, monkeypatch):
        monkeypatch.setenv("JATAAYU_LLM_BACKEND", blank)
        b = LLMBackend(backend=blank)
        assert b.backend == "ollama"
        assert b.base_url == "http://localhost:11434"


class TestBackendNameViaPublicConfig:
    """The path an operator actually configures: PrivacyConfig.llm_backend.

    OutboundGuard builds an LLMBackend from these fields, so the normalization must hold
    through the public API, not just the constructor.
    """

    def test_mixed_case_backend_in_config_resolves(self):
        from jataayu.guards.outbound import OutboundGuard, PrivacyConfig

        g = OutboundGuard(config=PrivacyConfig(llm_backend="OpenAI", llm_url="https://y/v1"))
        assert g.llm.backend == "openai"
        # Would previously have been ollama with the /v1 left on.
        assert g.llm.base_url == "https://y"

    def test_unset_backend_in_config_still_defaults(self):
        from jataayu.guards.outbound import OutboundGuard, PrivacyConfig

        # llm_backend is Optional[str]=None; setting only a URL must not raise.
        g = OutboundGuard(config=PrivacyConfig(llm_url="https://x/v1"))
        assert g.llm.backend == "ollama"

    def test_typo_in_config_is_rejected_not_redirected(self):
        from jataayu.guards.outbound import OutboundGuard, PrivacyConfig

        with pytest.raises(ValueError, match="Unknown backend"):
            OutboundGuard(config=PrivacyConfig(llm_backend="gatway", llm_url="https://x"))
