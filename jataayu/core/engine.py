"""
JataayuEngine — base class for Jataayu guards.

Provides:
  - Surface profile resolution
  - LLM backend configuration (Ollama or API)
  - Common utility methods
"""

from __future__ import annotations

import logging
import os
from abc import ABC, abstractmethod
from typing import Optional

from jataayu.core.normalize import normalize_surface
from jataayu.core.threat import ThreatResult
from jataayu.surfaces.profiles import SURFACE_PROFILES

_log = logging.getLogger("jataayu.engine")


def _normalize_openai_compat_base_url(url: str) -> str:
    """Reduce an OpenAI-compatible base URL to the host root.

    _call_openai_compat appends /v1/chat/completions, so the base must NOT already
    carry /v1 — users commonly set …/v1 (the endpoint they see), which would double
    the path to /v1/v1/… → 404. Strip any trailing slashes and a single trailing
    case-insensitive /v1 segment; both https://gw and https://gw/v1 collapse to the
    same base. Idempotent, so it is safe to apply more than once.
    """
    url = url.rstrip("/")
    if url.lower().endswith("/v1"):
        url = url[: -len("/v1")].rstrip("/")
    return url


class LLMBackend:
    """
    Configurable LLM backend for Jataayu guards.

    Priority:
      1. Explicitly passed config
      2. JATAAYU_LLM_BACKEND env var (ollama | openai | anthropic | gateway)
      3. Default: ollama at localhost:11434

    The backend name is matched case-insensitively and ignores surrounding whitespace,
    and an unrecognized name is rejected at construction — never silently downgraded to
    the ollama/localhost defaults.
    """

    BACKENDS = ("ollama", "openai", "anthropic", "gateway")

    def __init__(
        self,
        backend: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
    ):
        # Normalize the backend NAME before anything reads it. Both _default_model and
        # _default_url resolve off self.backend on the next two lines, and every transport
        # branch in call() compares it literally, so an unnormalized name ("Gateway", a
        # copy-pasted " gateway") used to miss every one of those lookups at once. The miss
        # was silent and fail-quiet in the worst direction: dict.get fell through to the
        # ollama defaults, so a backend the operator configured as the gateway constructed
        # itself pointing at http://localhost:11434 with the llama3 default model, and only
        # call() — one network hop later, past guard construction — raised "Unknown backend".
        # Case and surrounding whitespace are the two ways a human writes the same name.
        # A blank value means "not configured" and must fall through the precedence chain
        # rather than become an error: strip FIRST so a whitespace-only arg or env var is
        # treated exactly like an empty one (both are how "unset" arrives in practice —
        # an unquoted shell var, a trailing newline from a secrets file).
        _explicit = (backend or "").strip()
        _from_env = os.environ.get("JATAAYU_LLM_BACKEND", "").strip()
        self.backend = (_explicit or _from_env or "ollama").lower()
        # Validate HERE rather than in call(). BACKENDS existed but nothing read it, which is
        # why the typo survived construction; rejecting at config time means the error names
        # the misconfiguration instead of surfacing as a silent localhost redirect.
        if self.backend not in self.BACKENDS:
            raise ValueError(
                f"Unknown backend: {self.backend!r} (expected one of {', '.join(self.BACKENDS)})"
            )
        self.model = model or os.environ.get("JATAAYU_LLM_MODEL", self._default_model())
        self.base_url = base_url or os.environ.get("JATAAYU_LLM_BASE_URL") or self._default_url()
        # Normalize regardless of source: base_url may arrive from the constructor arg, the
        # generic JATAAYU_LLM_BASE_URL env, or a backend default. _call_openai_compat appends
        # /v1/…, so any /v1 the caller included must be stripped here — not just on the gateway
        # env path. Only the OpenAI-compatible transports build that path; ollama/anthropic use
        # different suffixes and must keep their base URL verbatim.
        if self.backend in ("openai", "gateway"):
            self.base_url = _normalize_openai_compat_base_url(self.base_url)
        # Keep the raw constructor arg BEFORE the env fallback: the gateway token path must be able
        # to tell a programmatically-passed key from one sourced from JATAAYU_LLM_API_KEY (which is
        # the upstream provider secret, NOT the gateway bearer). See _gateway_token.
        self._explicit_api_key = api_key or ""
        self.api_key = api_key or os.environ.get("JATAAYU_LLM_API_KEY", "")

    def _default_model(self) -> str:
        defaults = {
            "ollama": "llama3",
            "openai": "gpt-4o-mini",
            "anthropic": "claude-haiku-4-5",
            "gateway": "anthropic/claude-sonnet-5",
        }
        return defaults.get(self.backend, "llama3")

    def _default_url(self) -> str:
        if self.backend == "gateway":
            return self._gateway_url()
        defaults = {
            "ollama": "http://localhost:11434",
            # base URL is the host root; _call_openai_compat appends /v1/chat/completions.
            # (Must NOT include /v1 here or the request path doubles to /v1/v1/… → 404.)
            "openai": "https://api.openai.com",
            "anthropic": "https://api.anthropic.com",
        }
        return defaults.get(self.backend, "http://localhost:11434")

    def _gateway_url(self) -> str:
        url = os.environ.get("JATAAYU_GATEWAY_BASE_URL", "")
        if not url:
            raise RuntimeError("gateway backend selected but JATAAYU_GATEWAY_BASE_URL is not set")
        return _normalize_openai_compat_base_url(url)

    def _gateway_token(self) -> str:
        # Gateway bearer precedence:
        #   1. Explicit constructor api_key (programmatic config, e.g. PrivacyConfig.llm_token) — wins.
        #   2. JATAAYU_GATEWAY_TOKEN env — the gateway-specific secret.
        #   3. Otherwise raise.
        # Deliberately does NOT fall back to the env-sourced JATAAYU_LLM_API_KEY: that is the
        # upstream provider secret (e.g. sk-ant-…), and sending it to the self-hosted gateway would
        # both break gateway auth and leak the provider key over the (optionally insecure) channel.
        token = self._explicit_api_key or os.environ.get("JATAAYU_GATEWAY_TOKEN", "")
        if not token:
            raise RuntimeError(
                "gateway backend selected but no token provided "
                "(pass api_key or set JATAAYU_GATEWAY_TOKEN)"
            )
        return token

    def call(self, system_prompt: str, user_message: str, max_tokens: int = 1024) -> str:
        """
        Call the configured LLM and return the response text.
        Raises RuntimeError if the backend is unavailable.
        """
        if self.backend == "ollama":
            return self._call_ollama(system_prompt, user_message, max_tokens)
        elif self.backend in ("openai", "gateway"):
            return self._call_openai_compat(system_prompt, user_message, max_tokens)
        elif self.backend == "anthropic":
            return self._call_anthropic(system_prompt, user_message, max_tokens)
        else:
            # Defensive only: __init__ rejects anything outside BACKENDS, so reaching this
            # means self.backend was reassigned after construction. Kept so such a mutation
            # fails loudly here rather than falling through and returning None.
            raise ValueError(f"Unknown backend: {self.backend!r}")

    def _call_ollama(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        import requests

        resp = requests.post(
            f"{self.base_url}/api/chat",
            json={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_message},
                ],
                "stream": False,
                "options": {"num_predict": max_tokens},
            },
            timeout=60,
        )
        resp.raise_for_status()
        return resp.json()["message"]["content"].strip()

    def _call_openai_compat(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        import requests

        headers = {"Content-Type": "application/json"}
        if self.backend == "gateway":
            headers["Authorization"] = f"Bearer {self._gateway_token()}"
        elif self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        # TLS verification is ON by default. The openai backend (talking to api.openai.com) ALWAYS
        # verifies — there is no opt-out. Only a self-hosted gateway may opt into insecure transport,
        # for self-signed localhost certs, and only via an explicit env flag.
        verify = True
        if self.backend == "gateway" and os.environ.get(
            "JATAAYU_GATEWAY_INSECURE", ""
        ).strip().lower() in ("1", "true", "yes"):
            verify = False
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message},
            ],
        }
        # `max_tokens` IS AN AUTHORED REQUEST TRANSPORT OVERRIDE, AND THE GATEWAY'S CODEX
        # HARNESS CANNOT ACCEPT ONE. Sending it makes an OpenClaw gateway reject the request
        # with:
        #     All models failed (2): openai/gpt-5.5: Requested agent harness "codex" does not
        #     support openai/gpt-5.5 (Codex cannot reproduce authored request transport
        #     overrides) | <fallback>: ...
        # which then falls through to the fallback model and, if that is also unhealthy, to
        # "[LLM unavailable]" -- so every rewrite silently degrades to deterministic redaction.
        # Measured on a live deployment: the identical request succeeds with the field omitted
        # and fails with `max_tokens: 32`, nothing else changed. 94 outbound messages were
        # regex-redacted over three weeks because of this one field.
        #
        # The bound is not lost: the gateway applies the agent's own token limits. Only the
        # self-hosted gateway is exempted -- a real OpenAI endpoint has no such constraint and
        # keeps the explicit cap.
        if self.backend != "gateway":
            body["max_tokens"] = max_tokens

        resp = requests.post(
            f"{self.base_url}/v1/chat/completions",
            headers=headers,
            json=body,
            verify=verify,
            timeout=60,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"].strip()

    def _call_anthropic(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        import requests

        resp = requests.post(
            f"{self.base_url}/v1/messages",
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "max_tokens": max_tokens,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_message}],
            },
            timeout=60,
        )
        resp.raise_for_status()
        return resp.json()["content"][0]["text"].strip()


class JataayuEngine(ABC):
    """
    Abstract base class for Jataayu guards.

    Subclasses implement check() with their guard logic.
    Provides surface profile lookup and LLM backend access.
    """

    def __init__(
        self,
        llm_backend: Optional[LLMBackend] = None,
        use_llm: bool = True,
        llm_threshold: float = 0.4,
    ):
        """
        Args:
            llm_backend: LLM backend config. Defaults to env-configured backend.
            use_llm: Whether to use LLM slow path. Default True.
            llm_threshold: Risk score above which to invoke LLM. Default 0.4.
        """
        self.llm = llm_backend or LLMBackend()
        self.use_llm = use_llm
        self.llm_threshold = llm_threshold

    def get_surface_profile(self, surface: str) -> dict:
        """Resolve a surface name to its profile dict.

        The fallback for an unrecognized surface carries the same strictness keys as
        Policy.get_surface_profile()'s fallback (jataayu/config/policy.py), which already
        declares ``inbound_strict: True`` for this exact condition. Omitting them here made
        is_strict_inbound() answer False for every unknown surface — see that method. An
        unknown surface is the *least* trusted input this engine can be handed, so the
        default must be the strict one, and both resolvers must agree on it.
        """
        return SURFACE_PROFILES.get(
            normalize_surface(surface),
            {
                "trust_level": "medium",
                "description": f"Unknown surface: {surface}",
                "watch_for": [],
                "inbound_strict": True,
                "outbound_strict": False,
                "risk_multiplier": 1.0,
            },
        )

    def is_strict_inbound(self, surface: str) -> bool:
        """Whether inbound content on this surface gets strict treatment.

        Defaults to True on a profile that does not say: a surface nobody has classified
        is not evidence that it is safe. Before the fallback above carried
        ``inbound_strict``, this read ``.get("inbound_strict", False)`` against a fallback
        that omitted the key, so an unrecognized surface resolved to non-strict — a
        fail-open that also contradicted Policy's fallback for the same surface.
        """
        return self.get_surface_profile(surface).get("inbound_strict", True)

    def is_strict_outbound(self, surface: str) -> bool:
        """Whether outbound content on this surface gets strict treatment.

        Defaults to False, matching Policy's fallback. Outbound strictness is a property
        of where the text is *going*; an unknown destination gets the ordinary path, and
        the scoring multiplier — not this flag — is what the outbound guard weights by.
        """
        return self.get_surface_profile(surface).get("outbound_strict", False)

    @abstractmethod
    def check(self, text: str, surface: str = "unknown") -> ThreatResult:
        """
        Evaluate text for threats.

        Args:
            text: Content to evaluate.
            surface: The surface context (e.g., "github-issue", "group-chat").

        Returns:
            ThreatResult with findings.
        """
        ...

    def _call_llm(self, system_prompt: str, user_message: str) -> str:
        """Call the LLM backend. Returns "[LLM unavailable: ...]" on failure.

        THE FAILURE IS LOGGED, not only encoded in the return value. Callers reduce this string
        to a bare "llm-unavailable" stage, so without a log the CAUSE is gone: a misconfigured
        backend name and a 402 and a TLS error all look identical from the outside. That is how
        a dead rewrite path survived three weeks and 94 deterministically-redacted messages on a
        live deployment -- every one of them recorded the stage, none recorded the reason.
        """
        try:
            return self.llm.call(system_prompt, user_message)
        except Exception as e:
            _log.warning(
                "LLM call failed (backend=%s model=%s url=%s): %s: %s",
                getattr(self.llm, "backend", "?"),
                getattr(self.llm, "model", "?"),
                getattr(self.llm, "base_url", "?"),
                type(e).__name__,
                e,
            )
            return f"[LLM unavailable: {e}]"
