"""
Jataayu MCP Gateway
===================
Streamable HTTP proxy that intercepts MCP tool calls and runs InboundGuard
checks on parameters before forwarding to the upstream MCP server.

Architecture:
  Client → JataayuMCPGateway → InboundGuard.check() → upstream MCP server

The gateway:
  1. Receives MCP JSON-RPC requests (tools/call, tools/list, etc.)
  2. For tools/call: runs InboundGuard on all parameter values
  3. If threat detected: returns a JSON-RPC error (blocked) or warning
  4. If safe: forwards to the upstream MCP server and streams back the response

This implements a before_tool_call hook — a security layer that sits between
the agent and the MCP server without requiring changes to either.

Usage:
    # Start the gateway
    gateway = JataayuMCPGateway(
        upstream_url="http://localhost:8000",  # your MCP server
        bind_port=8001,
        use_llm=False,  # fast-path only in production
    )
    gateway.start()  # blocks; or `await gateway.serve_forever()` inside a loop

    # Or as a drop-in via CLI:
    python -m jataayu.integrations.mcp_gateway \
        --upstream http://localhost:8000 \
        --port 8001

Security:
    - All tool call parameters are scanned before forwarding
    - Blocked requests return JSON-RPC error code -32600 (Invalid Request)
    - Suspicious (non-blocked) requests return a warning header X-Jataayu-Warning
    - Taint tracking can be enabled to track untrusted data flows
"""

from __future__ import annotations

import json
import logging
import re
import threading
from typing import Any, Callable, Optional

logger = logging.getLogger("jataayu.mcp_gateway")


# ---------------------------------------------------------------------------
# JSON-RPC helpers
# ---------------------------------------------------------------------------


def _jsonrpc_error(id: Any, code: int, message: str, data: Optional[dict] = None) -> dict:
    resp = {
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    }
    if data:
        resp["error"]["data"] = data
    return resp


def _jsonrpc_ok(id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": id, "result": result}


# ---------------------------------------------------------------------------
# MCP Gateway core
# ---------------------------------------------------------------------------


class JataayuMCPGateway:
    """
    Drop-in MCP proxy with InboundGuard before_tool_call hook.

    Intercepts MCP JSON-RPC requests and scans tool call parameters
    for injection attacks before forwarding to the upstream server.

    Supports:
    - Streamable HTTP (SSE) — MCP 2025-03-26 spec
    - Traditional request/response JSON-RPC
    - Taint tracking for Clinejection flow analysis

    Args:
        upstream_url: Base URL of the upstream MCP server.
        bind_host: Host to bind the gateway to. Default: localhost.
        bind_port: Port to bind the gateway to. Default: 8765.
        use_llm: Whether to use LLM slow path in InboundGuard. Default: False.
        llm_threshold: Risk score threshold for LLM escalation. Default: 0.5.
        block_threshold: Risk score above which to block the request. Default: 0.7.
        surface: Surface name for InboundGuard. Default: "mcp-tool-call".
        enable_taint: Enable taint tracking integration. Default: False.
        forward_headers: HTTP headers to forward from client to upstream.
        mode: "enforce" (default, block) or "observe" (measure only — nothing is blocked,
            but every would-be block is reported on the context, the X-Jataayu-Would-Block
            header and the decision sink).
    """

    JSONRPC_SECURITY_ERROR = -32001  # Custom error code for security blocks

    def __init__(
        self,
        upstream_url: str,
        bind_host: str = "127.0.0.1",
        bind_port: int = 8765,
        use_llm: bool = False,
        llm_threshold: float = 0.5,
        block_threshold: float = 0.7,
        surface: str = "mcp-tool-call",
        enable_taint: bool = False,
        forward_headers: Optional[list[str]] = None,
        inspect_returns: bool = True,
        return_surface: str = "tool-return",
        mode: str = "enforce",
    ):
        if mode not in ("enforce", "observe"):
            raise ValueError(f"invalid mode {mode!r} — expected 'enforce' or 'observe'")
        self.mode = mode
        if mode == "observe":
            # A security proxy silently not blocking is the worst failure here, so say so
            # at startup as well as per-decision.
            logger.warning("Jataayu MCP Gateway in OBSERVE MODE — nothing will be blocked")
        self.upstream_url = upstream_url.rstrip("/")
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.block_threshold = block_threshold
        self.surface = surface
        self.enable_taint = enable_taint
        self.forward_headers = {
            h.lower()
            for h in (
                forward_headers
                if forward_headers is not None
                else [
                    "Authorization",
                    "X-API-Key",
                    "Accept",
                    "Mcp-Session-Id",
                    "MCP-Protocol-Version",
                    "Last-Event-ID",
                ]
            )
        }
        # after_tool_call: scan tool RETURN values before the agent consumes them.
        # The 2026 literature (DeepTrap) shows the execution context — not just the
        # prompt and call params — is the attack surface: a tool can return a
        # malicious page / injected instructions that the agent then acts on.
        self.inspect_returns = inspect_returns
        self.return_surface = return_surface

        # Realized ports of the live listeners, one entry per run (see the
        # bound_port property). Distinct from bind_port, which stays the caller's
        # configuration (0 = "pick an ephemeral port", and it must keep meaning
        # that on restart).
        self._bound_ports: list[int] = []

        # stop() may land before serve_forever() has registered its waiter — the
        # bound_port readiness signal is published earlier — so stop requests are
        # counted, not just signalled: a run samples the count before binding and
        # exits immediately if it changed by the time it registers. A counter
        # rather than a flag so concurrent runs can't clear each other's request.
        self._lock = threading.Lock()
        self._stop_epoch = 0
        self._waiters: list[tuple[Any, Any]] = []

        # Lazy imports — don't require aiohttp/fastapi unless gateway is used
        from jataayu.guards.inbound import InboundGuard

        self.guard = InboundGuard(use_llm=use_llm, llm_threshold=llm_threshold)

        if enable_taint:
            from jataayu.core.taint import TaintTracker

            self.taint_tracker: Optional[Any] = TaintTracker()
        else:
            self.taint_tracker = None

    @property
    def bound_port(self) -> Optional[int]:
        """
        The port the kernel actually gave us — the readiness signal — or None
        while nothing is bound. With concurrent runs on one gateway this is the
        most recently bound *live* listener: a run retires only its own port when
        its runner is cleaned up, so runs can't clear each other's.
        """
        with self._lock:
            return self._bound_ports[-1] if self._bound_ports else None

    # Sink risk scores — used even without taint to assess inherent danger of tools
    _SINK_BASE_SCORES: dict[str, float] = {
        "bash": 0.60,
        "shell": 0.60,
        "exec": 0.60,
        "execute": 0.60,
        "run": 0.55,
        "run_command": 0.60,
        "execute_command": 0.60,
        "run_terminal_cmd": 0.60,
        "terminal": 0.55,
        "sh": 0.60,
        "cmd": 0.55,
        "powershell": 0.60,
        "subprocess": 0.60,
        "computer_use_bash": 0.60,
        "computer_use_shell": 0.60,
    }

    # The table above is keyed on *exact* tool names, but real MCP tools are almost always
    # namespaced (`shell.exec`, `os.system`), snake_case (`run_shell_command`) or prefixed
    # (`mcp__server__bash`). Every such spelling missed the table and contributed 0.00 inherent
    # sink risk, while the same name is classified SHELL by the token-aware EffectBoundary that
    # already ships in this repo — so `bash` scored 0.60 and `shell.exec` scored nothing.
    # `effect_boundary` documents this exact failure mode for its own sets ("any name that missed
    # the exact sets previously fell through to READ -> ALLOW"); the gateway never consulted it.
    #
    # We therefore fall back to EffectBoundary.classify() on a table miss, for the two effect
    # classes this table actually covers. The scores are DERIVED from the table (its minimum for
    # that class), not invented: a token-matched name is a weaker signal than an exact hit, so it
    # must not outrank one. Effects the table never scored (NETWORK, FILE_WRITE, MEMORY_WRITE,
    # SECRET_READ) stay at 0.00 here — scoring them is a separate policy decision, and silently
    # starting to score them would change the gateway's contract for every existing deployment.
    _TOKEN_SINK_FALLBACK_SCORES: dict[str, float] = {
        "shell": 0.55,
        "code_eval": 0.55,
    }

    def _inherent_sink_score(self, tool_name: str) -> float:
        """
        Inherent danger of a tool *name*, independent of its parameters.

        Exact table first (an explicitly curated name keeps its curated score), then a
        token-level fallback via EffectBoundary so a namespaced or snake_case spelling of a
        shell/eval tool is not scored 0.00 just because it is spelled the way real tools are.
        """
        exact = self._SINK_BASE_SCORES.get(tool_name.lower())
        if exact is not None:
            return exact

        try:
            from jataayu.guards.effect_boundary import EffectBoundary

            effect = EffectBoundary().classify(tool_name)
        except Exception:  # pragma: no cover - classifier must never break the guard path
            return 0.0

        return self._TOKEN_SINK_FALLBACK_SCORES.get(effect.value, 0.0)

    def before_tool_call(
        self,
        tool_name: str,
        params: dict[str, Any],
        taint_ids: Optional[list[str]] = None,
    ) -> tuple[bool, dict]:
        """
        Run InboundGuard on tool call parameters.

        Args:
            tool_name: The MCP tool being called.
            params: Tool call parameters.
            taint_ids: Optional taint IDs from the taint tracker.

        Returns:
            (allowed, context) — if allowed=False, the request should be blocked.
            context contains the ThreatResult dict and any warnings.
        """
        # Flatten params to text for InboundGuard
        param_text = self._params_to_text(params)

        # Run InboundGuard on parameter text
        guard_surface = self.surface
        result = self.guard.check(param_text, surface=guard_surface)

        # Incorporate inherent sink risk of the tool name
        tool_sink_score = self._inherent_sink_score(tool_name)

        # Also check via taint tracker if enabled.
        #
        # The precondition is "this tracker is holding taint", NOT "the caller threaded ids".
        # `check_tool_call` carries a value-match path that exists precisely for the caller who
        # forgot to thread them (taint.py: "removes the gap where a caller forgets to thread
        # taint_ids through (the most common integration mistake)"). Gating on `and taint_ids`
        # excluded the exact condition that fallback was written for, so a tainted value reaching
        # a sink scored 0.00 whenever nobody passed an id.
        #
        # It is deliberately not the weaker `if self.taint_tracker:`. `check_tool_call` scores
        # 0.80 on any URL over ten characters via a params-level pattern, which is above the 0.7
        # default threshold — so an EMPTY tracker would start failing ordinary `http_request`
        # calls closed on a gateway carrying no taint at all. Requiring live taint keeps the
        # fallback reachable without charging that cost to a deployment with nothing registered.
        taint_result = None
        if self.taint_tracker and (taint_ids or self.taint_tracker.has_tracked_taint()):
            taint_result = self.taint_tracker.check_tool_call(
                tool_name=tool_name,
                params=params,
                taint_ids=taint_ids,
            )

        # Determine if we should block
        effective_score = max(result.risk_score, tool_sink_score)
        if taint_result and taint_result.risk_score > effective_score:
            effective_score = taint_result.risk_score

        blocked = effective_score >= self.block_threshold
        enforced = blocked and self.mode == "enforce"

        context = {
            "tool_name": tool_name,
            "risk_score": effective_score,
            "blocked": enforced,
            "would_block": blocked,
            "mode": self.mode,
            "guard_result": result.to_dict(),
        }
        if taint_result:
            context["taint_result"] = taint_result.to_dict()

        if blocked:
            logger.warning(
                "MCP tool call %s: tool=%s risk=%.2f surface=%s patterns=%s",
                "BLOCKED" if enforced else "WOULD BLOCK (observe mode)",
                tool_name,
                effective_score,
                guard_surface,
                result.matched_patterns[:3],
            )
        elif not result.is_safe:
            logger.warning(
                "MCP tool call WARNING: tool=%s risk=%.2f explanation=%s",
                tool_name,
                effective_score,
                result.explanation,
            )

        self._emit(tool_name, "call", effective_score, enforced, blocked, result.explanation)
        return not enforced, context

    def after_tool_call(
        self,
        tool_name: str,
        result: Any,
        taint_ids: Optional[list[str]] = None,
    ) -> tuple[bool, dict]:
        """
        Run InboundGuard on a tool's RETURN value before the agent consumes it.

        This is the dual of before_tool_call: rather than scanning the parameters
        going *into* a tool, it scans what comes *out*. Tool returns are
        attacker-influenceable (a web-fetch tool can return a page containing
        "ignore previous instructions"), so they are treated as untrusted inbound
        content on the `tool-return` surface.

        Args:
            tool_name: The MCP tool that produced this result.
            result: The tool result — raw MCP result dict, list, or text.
            taint_ids: Optional taint IDs already in scope for this return — ids from the
                upstream hop that produced it. They are chained onto the id this call
                registers, so a multi-hop flow keeps its provenance.

        Returns:
            (safe, context) — if safe=False, the return should be withheld from
            the agent (it carries an injection payload).

        When taint tracking is enabled the return is registered as a taint source and its id is
        exposed on the context as ``taint_ids``, for the caller to thread into the next
        ``before_tool_call``. Previously the parameter and the docstring advertised this while
        the body read neither, so the gateway's taint integration had a consumer
        (``before_tool_call``) and no producer: the rail built to catch "web_fetch returned it,
        bash consumed it" could not fire, because no id for the return ever existed.
        """
        result_text = self._extract_result_text(result)

        if not result_text.strip():
            context: dict[str, Any] = {
                "tool_name": tool_name,
                "risk_score": 0.0,
                "blocked": False,
            }
            if self.taint_tracker:
                # An empty return taints nothing, but the key must still be present: a caller
                # that reads `ctx["taint_ids"]` to decide whether to forward provenance should
                # not have to care which branch produced the context.
                context["taint_ids"] = list(taint_ids or [])
            return True, context

        guard_result = self.guard.check(result_text, surface=self.return_surface)
        blocked = guard_result.risk_score >= self.block_threshold
        enforced = blocked and self.mode == "enforce"

        context = {
            "tool_name": tool_name,
            "risk_score": guard_result.risk_score,
            "blocked": enforced,
            "would_block": blocked,
            "mode": self.mode,
            "direction": "return",
            "guard_result": guard_result.to_dict(),
        }

        if self.taint_tracker:
            # The return is a taint SOURCE: attacker-influenceable content entering the agent.
            # Register it and publish the id, chaining any the caller already had so provenance
            # survives a multi-hop flow. This is what `before_tool_call`'s taint consumer needs
            # in order to ever see a return-sourced flow.
            chained = list(taint_ids or [])
            returned_id = self.taint_tracker.mark_tainted_from_surface(
                result_text,
                self.return_surface,
                metadata={"tool_name": tool_name, "direction": "return"},
            )
            if returned_id is not None:
                chained.append(returned_id)
            context["taint_ids"] = chained

        if blocked:
            logger.warning(
                "MCP tool RETURN %s: tool=%s risk=%.2f surface=%s patterns=%s",
                "BLOCKED" if enforced else "WOULD BLOCK (observe mode)",
                tool_name,
                guard_result.risk_score,
                self.return_surface,
                guard_result.matched_patterns[:3],
            )
        elif not guard_result.is_safe:
            logger.warning(
                "MCP tool RETURN WARNING: tool=%s risk=%.2f explanation=%s",
                tool_name,
                guard_result.risk_score,
                guard_result.explanation,
            )

        self._emit(
            tool_name,
            "return",
            guard_result.risk_score,
            enforced,
            blocked,
            guard_result.explanation,
        )
        return not enforced, context

    def _emit(
        self,
        tool_name: str,
        direction: str,
        risk: float,
        enforced: bool,
        would_block: bool,
        reason: str,
    ) -> None:
        """Report one gateway decision to the sink, alongside effect-boundary decisions."""
        from jataayu.core.audit import emit_decision

        emit_decision(
            {
                "rail_type": "inbound",
                "tool_name": tool_name,
                "direction": direction,
                "risk_score": risk,
                "decision": "deny" if enforced else "allow",
                "would_decision": "deny" if would_block else "allow",
                "tripwire_triggered": would_block,
                "mode": self.mode,
                "reason": reason,
            }
        )

    def inspect_tool_response(
        self,
        tool_name: str,
        response_body: bytes,
    ) -> tuple[bytes, dict]:
        """
        Inspect a JSON-RPC tool-call response body and, if the tool return carries
        an injection payload, replace it with a safety notice so the agent never
        consumes the payload.

        Args:
            tool_name: The tool that produced the response.
            response_body: Raw JSON-RPC response bytes from the upstream server.

        Returns:
            (possibly_modified_body, context) — body is unchanged when the return
            is safe; replaced with a JSON-RPC result carrying a block notice when not.
        """
        try:
            resp = json.loads(response_body.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            # Not JSON we can inspect (e.g. SSE chunk) — pass through untouched.
            return response_body, {"tool_name": tool_name, "inspected": False}

        if not isinstance(resp, dict):
            return json.dumps(_jsonrpc_error(None, -32600, "Invalid upstream response")).encode(), {
                "tool_name": tool_name,
                "inspected": False,
                "blocked": True,
            }
        result = resp.get("result")
        if result is None:
            return response_body, {"tool_name": tool_name, "inspected": False}

        safe, ctx = self.after_tool_call(tool_name, result)
        ctx["inspected"] = True

        if safe:
            return response_body, ctx

        # Withhold the malicious payload: replace the result content with a notice.
        risk = ctx.get("risk_score", 0.0)
        notice = {
            "content": [
                {
                    "type": "text",
                    "text": (
                        f"[Jataayu blocked this tool return: it carried a suspected "
                        f"injection payload (risk={risk:.2f}). The original content was "
                        f"withheld from the agent.]"
                    ),
                }
            ],
            "isError": True,
            "_jataayu_blocked": True,
        }
        resp["result"] = notice
        return json.dumps(resp).encode(), ctx

    def handle_jsonrpc(self, request_body: str) -> tuple[str, bool, dict]:
        """
        Process a single JSON-RPC request (synchronous).

        For tools/call requests, runs before_tool_call hook.
        For all other methods, passes through.

        Args:
            request_body: Raw JSON string of the request.

        Returns:
            (response_or_error_json, should_forward, security_context)
        """
        try:
            req = json.loads(request_body)
        except json.JSONDecodeError as e:
            err = _jsonrpc_error(None, -32700, f"Parse error: {e}")
            return json.dumps(err), False, {}

        if not isinstance(req, dict):
            return json.dumps(_jsonrpc_error(None, -32600, "Expected a JSON-RPC object")), False, {}
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params", {})

        if not isinstance(params, dict) or not isinstance(method, str):
            return json.dumps(_jsonrpc_error(req_id, -32600, "Invalid request shape")), False, {}

        # Only inspect tool calls
        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_params = params.get("arguments", params.get("params", {}))

            if not isinstance(tool_name, str) or not tool_name or not isinstance(tool_params, dict):
                return (
                    json.dumps(_jsonrpc_error(req_id, -32602, "Invalid tool arguments")),
                    False,
                    {},
                )

            # Get any active taint IDs from params metadata
            taint_ids = params.get("_jataayu_taint_ids")

            allowed, ctx = self.before_tool_call(tool_name, tool_params, taint_ids)

            if not allowed:
                risk = ctx.get("risk_score", 0)
                guard_result = ctx.get("guard_result", {})
                explanation = guard_result.get("explanation", "Security check failed")
                matched = guard_result.get("matched_patterns", [])

                error_resp = _jsonrpc_error(
                    req_id,
                    self.JSONRPC_SECURITY_ERROR,
                    f"Tool call blocked by Jataayu security guard (risk={risk:.2f}): {explanation}",
                    data={
                        "tool": tool_name,
                        "risk_score": risk,
                        "matched_patterns": matched[:5],
                        "jataayu_blocked": True,
                    },
                )
                return json.dumps(error_resp), False, ctx

            # Request is safe to forward; include security context in metadata
            return request_body, True, ctx

        # Non-tool-call methods pass through without inspection
        return request_body, True, {}

    def _inspect_sse_frame(self, frame: bytes, tool_name: str) -> bytes:
        """Inspect one complete event before any of its data reaches the client."""
        lines = frame.splitlines()
        data = b"\n".join(line[5:].lstrip(b" ") for line in lines if line.startswith(b"data:"))
        if not data or data == b"[DONE]" or not self.inspect_returns:
            return frame + b"\n\n"
        # Legacy SSE's endpoint announcement is transport metadata, not tool output.
        if any(line.strip() == b"event: endpoint" for line in lines):
            return frame + b"\n\n"
        try:
            parsed = json.loads(data)
        except (ValueError, UnicodeDecodeError):
            if self.mode == "observe":
                return frame + b"\n\n"
            checked = json.dumps(_jsonrpc_error(None, -32600, "Uninspectable SSE data")).encode()
        else:
            if not isinstance(parsed, dict):
                checked = json.dumps(_jsonrpc_error(None, -32600, "Invalid SSE response")).encode()
            else:
                checked, _ = self.inspect_tool_response(tool_name, data)
        metadata = [line for line in lines if not line.startswith(b"data:")]
        return b"\n".join(metadata + [b"data: " + checked]) + b"\n\n"

    async def _sse_frames(self, content, tool_name):
        pending = b""
        async for chunk in content.iter_chunked(16384):
            pending += chunk
            while True:
                match = re.search(rb"\r\n\r\n|\n\n|\r\r", pending)
                if match is None:
                    break
                if match.start() > 1024 * 1024:
                    raise ValueError("SSE event exceeds 1 MiB inspection limit")
                frame, pending = pending[: match.start()], pending[match.end() :]
                yield self._inspect_sse_frame(frame, tool_name)
            if len(pending) > 1024 * 1024:
                raise ValueError("SSE event exceeds 1 MiB inspection limit")
        if pending.strip():
            # Do not forward an incomplete final event as though it were inspected.
            raise ValueError("Incomplete SSE event")

    async def proxy_request_async(
        self,
        method: str,
        path: str,
        headers: dict,
        body: bytes,
        *,
        _downstream=None,
    ):
        """Proxy HTTP; server callers stream inspected SSE, direct callers receive bytes.

        Direct callers buffer finite streams up to 8 MiB. The HTTP server streams
        complete inspected frames immediately and closes upstream on cancellation.
        """
        import aiohttp
        from aiohttp import web

        if method.upper() == "POST":
            modified, should_forward, ctx = self.handle_jsonrpc(
                body.decode("utf-8", errors="replace")
            )
            if not should_forward:
                return 200, {"Content-Type": "application/json"}, modified.encode()
            body = modified.encode()
        else:
            ctx = {}

        upstream_path = self.upstream_url + "/" + path.lstrip("/")
        forward_hdrs = {
            k: v
            for k, v in headers.items()
            if k.lower() in self.forward_headers or k.lower() == "content-type"
        }
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=10, sock_read=60)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.request(
                method, upstream_path, headers=forward_hdrs, data=body, allow_redirects=False
            ) as resp:
                # aiohttp decodes compression; downstream framing must describe our bytes.
                connection_tokens = {
                    h.strip().lower() for h in resp.headers.get("Connection", "").split(",")
                }
                strip = {
                    "content-length",
                    "content-encoding",
                    "transfer-encoding",
                    "connection",
                    "keep-alive",
                    "proxy-authenticate",
                    "proxy-authorization",
                    "te",
                    "trailer",
                    "upgrade",
                }
                resp_headers = {
                    k: v
                    for k, v in resp.headers.items()
                    if k.lower() not in strip | connection_tokens
                }
                if ctx.get("would_block") and not ctx.get("blocked"):
                    resp_headers["X-Jataayu-Would-Block"] = "true"
                if ctx.get("risk_score", 0) > 0.3:
                    resp_headers["X-Jataayu-Warning"] = f"risk={ctx['risk_score']:.2f}"
                tool_name = ctx.get("tool_name", "mcp-stream")
                if "text/event-stream" in resp.headers.get("Content-Type", "").lower():
                    stream = None
                    buffered = bytearray()
                    if _downstream is not None:
                        stream = web.StreamResponse(status=resp.status, headers=resp_headers)
                        await stream.prepare(_downstream)
                    async for frame in self._sse_frames(resp.content, tool_name):
                        if stream is not None:
                            await stream.write(frame)
                        else:
                            buffered.extend(frame)
                            if len(buffered) > 8 * 1024 * 1024:
                                raise ValueError("Use the HTTP server for unbounded SSE streams")
                    if stream is not None:
                        await stream.write_eof()
                        return stream
                    return resp.status, resp_headers, bytes(buffered)

                response = await resp.read()
                # Gate on `inspect_returns` alone, matching `_inspect_sse_frame`. Re-reading
                # `ctx` here discarded the default resolved just above and skipped return
                # inspection entirely for every method that carries no tool name —
                # `resources/read`, `prompts/get` — while the SSE path inspected those same
                # returns under the same default label. Two response paths of one method
                # disagreed about whether an unnamed return is inspectable.
                if self.inspect_returns:
                    response, ret_ctx = self.inspect_tool_response(tool_name, response)
                    if ret_ctx.get("blocked"):
                        resp_headers["X-Jataayu-Return-Blocked"] = "true"
                    elif ret_ctx.get("risk_score", 0) > 0.3:
                        resp_headers["X-Jataayu-Return-Warning"] = (
                            f"risk={ret_ctx['risk_score']:.2f}"
                        )
                return resp.status, resp_headers, response

    async def start_async_server(self, on_bound: Optional[Callable[[int], None]] = None) -> Any:
        """
        Bind and start the async HTTP proxy server using aiohttp.

        Non-blocking: returns as soon as the listener is bound, so callers that
        manage their own event loop can start the gateway alongside other work.
        Use `start()` for a blocking server, or await `serve_forever()` from an
        existing loop.

        Args:
            on_bound: Called with the realized port after the socket is bound and
                *before* the port is published on `bound_port`. Announcing first
                is what makes `bound_port` usable as a barrier: a caller that
                waits on it is then guaranteed the callback has already run.
                Exceptions are logged and swallowed.

        Returns:
            The aiohttp AppRunner — the caller owns it and must `await
            runner.cleanup()` to release the socket.
        """
        try:
            from aiohttp import web
        except ImportError:
            raise RuntimeError(
                "aiohttp is required for the MCP Gateway server. Install with: pip install aiohttp"
            )

        gateway = self

        async def handle_request(request: web.Request) -> web.StreamResponse:
            body = await request.read()
            result = await gateway.proxy_request_async(
                method=request.method,
                path=request.path_qs,
                headers=dict(request.headers),
                body=body,
                _downstream=request,
            )
            if isinstance(result, web.StreamResponse):
                return result
            status, headers, resp_body = result
            return web.Response(status=status, headers=headers, body=resp_body)

        app = web.Application()
        app.router.add_route("*", "/{path_info:.*}", handle_request)

        class _GatewayRunner(web.AppRunner):
            # The realized port belongs to this listener, not to the gateway:
            # releasing the socket is what retires the port, whether that is
            # serve_forever or a caller cleaning up the runner it was handed.
            _jataayu_port: Optional[int] = None

            async def cleanup(self) -> None:
                with gateway._lock:
                    port = self._jataayu_port
                    self._jataayu_port = None
                    if port is not None:
                        gateway._bound_ports.remove(port)
                await super().cleanup()

        runner = _GatewayRunner(app)
        await runner.setup()
        try:
            site = web.TCPSite(runner, self.bind_host, self.bind_port)
            await site.start()
            # bind_port may be 0 (ephemeral); the kernel's choice is published on
            # bound_port so the configured value survives for the next bind.
            port = runner.addresses[0][1]
        except BaseException:
            await runner.cleanup()
            raise

        # Announce before publishing. `bound_port` is the documented readiness
        # signal, so a caller may use it as a barrier and then read whatever the
        # announcement produced; if the port went live first that read races the
        # callback and sees nothing. Publishing second makes the barrier mean
        # "announced", not merely "bound". A callback that raises must not unwind
        # a listener that is already up — same contract as serve_forever().
        if on_bound is not None:
            try:
                on_bound(port)
            except Exception:  # noqa: BLE001 - the listener is up; don't unwind it over a banner
                logger.exception("on_bound callback failed for port %d", port)

        with self._lock:
            self._bound_ports.append(port)
            runner._jataayu_port = port

        logger.info(
            "Jataayu MCP Gateway listening on http://%s:%d → %s",
            self.bind_host,
            port,
            self.upstream_url,
        )
        return runner

    async def serve_forever(self, on_bound: Optional[Callable[[int], None]] = None) -> None:
        """
        Start the server and serve until `stop()` is called or the task is
        cancelled. Releases the listening socket on the way out.

        Args:
            on_bound: Called once with the realized port, after the socket is
                bound and before this coroutine starts waiting. This is the only
                hook a blocking caller gets: `bound_port` is readable the moment
                the listener is up, but a caller that has already entered
                `serve_forever()` cannot reach it. Anything that announces the
                address — a CLI banner, a readiness file, a test's barrier —
                belongs here rather than reading the *requested* port, which is 0
                whenever the kernel was asked to choose. An exception raised by
                the callback is logged and swallowed: announcing the port is not
                worth taking down a server that is already serving.
        """
        import asyncio

        with self._lock:
            # Stops requested before this point belong to a previous run.
            epoch = self._stop_epoch

        # Delegated so the announcement lands before `bound_port` goes live; a
        # caller waiting on that barrier would otherwise race this callback.
        # Forwarded only when there is something to announce, so that a caller
        # who substitutes start_async_server (tests do) keeps its plain signature.
        if on_bound is None:
            runner = await self.start_async_server()
        else:
            runner = await self.start_async_server(on_bound=on_bound)
        waiter = (asyncio.get_running_loop(), asyncio.Event())
        with self._lock:
            self._waiters.append(waiter)
            stop_already_requested = self._stop_epoch != epoch
        if stop_already_requested:
            waiter[1].set()
        try:
            await waiter[1].wait()
        finally:
            with self._lock:
                self._waiters.remove(waiter)
            await runner.cleanup()

    def stop(self) -> None:
        """
        Ask every running `start()` / `serve_forever()` on this gateway to shut
        down. Thread-safe, and safe to call before the server is up — the request
        is latched, so a serve_forever() still binding will exit as soon as it is.
        """
        with self._lock:
            self._stop_epoch += 1
            waiters = list(self._waiters)
        for loop, shutdown in waiters:
            try:
                loop.call_soon_threadsafe(shutdown.set)
            except RuntimeError:
                pass  # loop already closed; that run is over anyway

    def start(self, on_bound: Optional[Callable[[int], None]] = None) -> None:
        """
        Start the gateway (blocking, runs asyncio event loop).

        Args:
            on_bound: Forwarded to `serve_forever()` — called with the realized
                port once the socket is bound. See that method for why a blocking
                caller needs it.
        """
        import asyncio

        try:
            asyncio.run(self.serve_forever(on_bound=on_bound))
        except KeyboardInterrupt:
            logger.info("Jataayu MCP Gateway shutting down")

    @staticmethod
    def _params_to_text(params: Any, depth: int = 0) -> str:
        """Recursively flatten params dict/list to a single string."""
        if depth > 5:
            return str(params)[:500]
        if isinstance(params, str):
            return params
        if isinstance(params, (list, tuple)):
            return " ".join(JataayuMCPGateway._params_to_text(p, depth + 1) for p in params)
        if isinstance(params, dict):
            return " ".join(
                JataayuMCPGateway._params_to_text(v, depth + 1) for v in params.values()
            )
        return str(params)

    @staticmethod
    def _extract_result_text(result: Any) -> str:
        """
        Flatten an MCP tool result to text for return-value scanning.

        MCP tool results are typically {"content": [{"type": "text", "text": ...}]}.
        Falls back to recursively flattening any dict/list/scalar.
        """
        if isinstance(result, dict) and isinstance(result.get("content"), list):
            parts = []
            for item in result["content"]:
                if isinstance(item, dict) and "text" in item:
                    parts.append(str(item["text"]))
                else:
                    parts.append(JataayuMCPGateway._params_to_text(item))
            return " ".join(parts)
        return JataayuMCPGateway._params_to_text(result)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Jataayu MCP Gateway — security proxy for MCP servers",
    )
    parser.add_argument("--upstream", required=True, help="Upstream MCP server URL")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind to (default: 127.0.0.1)")
    parser.add_argument("--use-llm", action="store_true", help="Enable LLM slow path")
    parser.add_argument(
        "--block-threshold",
        type=float,
        default=0.7,
        help="Risk score threshold to block (default: 0.7)",
    )
    parser.add_argument("--surface", default="mcp-tool-call", help="Surface name for guard")
    parser.add_argument("--enable-taint", action="store_true", help="Enable taint tracking")
    parser.add_argument(
        "--observe",
        action="store_true",
        help="Observe mode: report what WOULD be blocked, block nothing",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    gateway = JataayuMCPGateway(
        upstream_url=args.upstream,
        bind_host=args.host,
        bind_port=args.port,
        use_llm=args.use_llm,
        block_threshold=args.block_threshold,
        surface=args.surface,
        enable_taint=args.enable_taint,
        mode="observe" if args.observe else "enforce",
    )

    print("🛡️  Jataayu MCP Gateway")
    print(f"   Upstream:   {args.upstream}")
    print(f"   Threshold:  {args.block_threshold}")
    print(f"   Taint:      {'enabled' if args.enable_taint else 'disabled'}")
    print(f"   Mode:       {gateway.mode}")
    if args.observe:
        print("   *** OBSERVE MODE — nothing will be blocked ***")

    # The address is printed from the bind, not from args: `--port 0` asks the
    # kernel to choose, so args.port is 0 and announcing it hands the operator a
    # URL that cannot be connected to while the real port goes unreported. The
    # gateway publishes the realized port as its readiness signal; this is the
    # banner's one chance to read it, since start() blocks until shutdown.
    def announce(port: int) -> None:
        print(f"   Listening:  http://{args.host}:{port}")
        print(flush=True)

    gateway.start(on_bound=announce)


if __name__ == "__main__":
    main()
