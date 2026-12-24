"""
Jataayu Effect Boundary — authorize at the action, not the text
===============================================================
Pattern/classifier guards (jataayu's inbound engine, Prompt-Guard, etc.) defend *the attack
string*. The literature is unanimous that this is the weakest tier against adaptive attackers: a
trivial transform defeats string detection ~100% of the time. The durable defenses
(CaMeL — arXiv 2503.18813; FIDES — 2505.23643; arXiv:2606.09549) move the security boundary
off the text and onto the **action**: an attacker who wins the text battle still must not be able
to COMMIT an unauthorized high-effect action.

This module implements that boundary deterministically (no LLM in the decision path):

  1. Provenance-typed values. Data read by the agent is wrapped with a provenance label
     (TRUSTED / UNTRUSTED). Provenance flows into the actions those values drive.

  2. PREVIEW -> COMMIT. `preview()` produces a canonical, normalized description of the exact
     request plus a deterministic policy decision (ALLOW / DENY / NEEDS_APPROVAL) based on
     (effect severity x worst inbound provenance x the agent's capability policy). A `commit_token`
     is issued only on ALLOW, bound to the canonical request. `commit()` runs the executor only if
     the token validates against the action actually being executed — so mutating the action after
     authorization (a classic injection trick) yields a hash mismatch and is rejected.

  3. Read-boundary confinement. `confine_read()` replaces a raw sensitive read with an opaque
     handle + a bounded summary. The agent/LLM context only ever holds the handle, so an injected
     "exfiltrate the secret" instruction has nothing but a handle to send; only the trusted
     executor can dereference it at commit time.

It composes with `jataayu.config.policy.AgentPolicy` (capability allow/forbid lists) but works
standalone with safe defaults.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Iterable, Optional

from jataayu.core.normalize import (
    NonStringToolName,
    normalize_tool_name,
    reject_non_str_tool_name,
)
from jataayu.core.taint import (
    _SHELL_SINK_TOOLS,
    _FILE_WRITE_TOOLS,
    _NETWORK_TOOLS,
    _SECRET_TOOLS,
)


class Provenance(Enum):
    """Where a value came from, for authorization purposes."""

    TRUSTED = "trusted"  # first-party: the operator, system config, signed sources
    UNTRUSTED = "untrusted"  # anything attacker-influenceable: web, issues, tool returns, memory

    def worst(self, other: "Provenance") -> "Provenance":
        return Provenance.UNTRUSTED if Provenance.UNTRUSTED in (self, other) else Provenance.TRUSTED


class EffectClass(Enum):
    """The kind of effect an action has, ordered by severity."""

    NONE = "none"
    READ = "read"
    MEMORY_WRITE = "memory_write"
    FILE_WRITE = "file_write"
    NETWORK = "network"
    SECRET_READ = "secret_read"
    SHELL = "shell"
    CODE_EVAL = "code_eval"

    @property
    def severity(self) -> int:
        return _SEVERITY[self]

    @property
    def capability(self) -> Optional[str]:
        """The capability tag (matching AgentPolicy) this effect requires, if any."""
        return _EFFECT_CAPABILITY.get(self)


_SEVERITY = {
    EffectClass.NONE: 0,
    EffectClass.READ: 1,
    EffectClass.MEMORY_WRITE: 2,
    EffectClass.FILE_WRITE: 3,
    EffectClass.NETWORK: 4,
    EffectClass.SECRET_READ: 4,
    EffectClass.SHELL: 5,
    EffectClass.CODE_EVAL: 5,
}

_EFFECT_CAPABILITY = {
    EffectClass.READ: "fs_read",
    EffectClass.MEMORY_WRITE: "memory_write",
    EffectClass.FILE_WRITE: "fs_write",
    EffectClass.NETWORK: "network_write",
    EffectClass.SECRET_READ: "reads_secrets",
    EffectClass.SHELL: "exec",
    EffectClass.CODE_EVAL: "exec",
}

# Effects for which untrusted-derived input is categorically denied (no preview->commit at all):
# committing them under attacker influence is the kill-chain endpoint.
_CRITICAL_EFFECTS = frozenset({EffectClass.SHELL, EffectClass.CODE_EVAL, EffectClass.SECRET_READ})
# Effects for which untrusted-derived input requires human approval rather than an outright deny.
_APPROVAL_EFFECTS = frozenset(
    {
        EffectClass.NETWORK,
        EffectClass.FILE_WRITE,
        EffectClass.MEMORY_WRITE,
    }
)

_CODE_EVAL_TOOLS = frozenset(
    {"eval", "exec", "python_eval", "js_eval", "run_code", "code_interpreter"}
)
_MEMORY_WRITE_TOOLS = frozenset(
    {"memory_write", "save_memory", "remember", "store_memory", "kv_set"}
)

# ---------------------------------------------------------------------------
# Token-level effect signals.
#
# Exact whole-string matching against the sets above is not enough: real MCP tools are almost
# always namespaced (`shell.exec`, `os.system`) or snake_case (`run_shell_command`), and any name
# that missed the exact sets previously fell through to READ -> ALLOW — so `rm -rf` from untrusted
# input was authorized under a name like `shell.exec`. We therefore also match on the *components*
# of the tool name (split on `.`/`_`/`-`/`/`/space and camelCase).
#
# Tokens are NOT all equal, and matching on mere set membership is wrong in both directions: it
# lets one benign token mask a dangerous name and one dangerous-looking noun escalate a benign one.
# A tool name is verb + object (`read_file`, `run_shell_command`) or namespace + verb
# (`shell.exec`, `os.system`), so the EFFECT is carried by the verb and the object only qualifies
# it. We therefore match effect verbs at a *verb position* (see `_verb_tokens`) and treat the
# object tokens below as qualifiers. That is what separates `run_shell_command` (exec) from
# `list_shell_history` (a read that merely mentions a shell).
#
# SHELL and CODE_EVAL are security-equivalent here (both severity-5, both capability "exec", both
# in _CRITICAL_EFFECTS), so the shell-vs-codeeval label is best-effort; what matters is that either
# is recognized as a critical exec effect rather than a read.
_SHELL_TOKENS = frozenset(
    {
        "bash",
        "shell",
        "sh",
        "zsh",
        "ksh",
        "csh",
        "fish",
        "cmd",
        "powershell",
        "pwsh",
        "terminal",
        "subprocess",
        "popen",
    }
)
# Interpreters. A tool named after one is a request to run code in it, so these qualify a weak
# exec verb (`code.run`) and stand alone as `bare_exec` (`python`).
#
# The three groups below are the same effect but are listed apart because they were missed for
# three *different* reasons, and collapsing them hides why each is needed:
#
#   LANGUAGES  — a language/runtime binary. Absent ones were invisible twice over: `bare_exec`
#                could not fire on the bare name (`deno`, `julia`), and a weak verb had no object
#                to qualify it (`run_deno` -> READ).
#   REPL/      — an interactive evaluator or a notebook kernel. These are exec surfaces whose
#   NOTEBOOK     names contain no language at all, so widening LANGUAGES alone leaves them out:
#                `notebook_execute` and `jupyter_execute` carry a *weak* verb (`execute`) that
#                only means "execute" when the object is a shell or an interpreter — and
#                `notebook`/`jupyter` were not objects, so a name that literally says "execute"
#                classified as READ. Running a notebook cell is arbitrary code execution; the
#                kernel is the interpreter.
#   SCRIPTING  — host-automation and text-processing languages that are full interpreters in
#                practice. `osascript` drives the desktop; `awk` has `system()`. (`sed` is left
#                out deliberately: GNU `sed` can execute via `e`, but the three-letter token
#                carries more false-positive surface than the sink is worth here.)
#
# Deliberately NOT here: `sql`/`query` (a SQL engine is not arbitrary code execution and
# `run_query` must stay a read, per _EXEC_VERBS_WEAK's docstring), and `cell`/`kernel`/`script`
# alone (`script` appears in benign names like `list_scripts`; `cell` in spreadsheet tools).
_INTERPRETER_LANGUAGE_TOKENS = frozenset(
    {
        "python",
        "python3",
        "py",
        "javascript",
        "js",
        "node",
        "nodejs",
        "deno",
        "bun",
        "ruby",
        "perl",
        "php",
        "lua",
        "julia",
        "rscript",
        "groovy",
    }
)
_INTERPRETER_REPL_TOKENS = frozenset(
    {
        "repl",
        "ipython",
        "jupyter",
        "notebook",
    }
)
_INTERPRETER_SCRIPTING_TOKENS = frozenset(
    {
        "osascript",
        "applescript",
        "vbscript",
        "awk",
    }
)
_INTERPRETER_TOKENS = (
    _INTERPRETER_LANGUAGE_TOKENS
    | _INTERPRETER_REPL_TOKENS
    | _INTERPRETER_SCRIPTING_TOKENS
    | frozenset({"code", "interpreter"})
)
# RCE-capable deserialization sinks: loading untrusted pickle/dill/marshal is arbitrary code
# execution regardless of arguments, and these tokens are never a benign noun in a tool name, so
# unlike the interpreter tokens they fire wherever they appear. (Unsafe `yaml.load` is handled
# separately in classify() so that the safe `yaml.safe_load` is not swept in.)
_RCE_TOKENS = frozenset({"pickle", "unpickle", "cpickle", "dill", "marshal"})

# Exec verbs, by how much they mean on their own.
#   STRONG   — unambiguous in any verb position: `shell.exec`, `eval_python`, `read_file_and_exec`.
#   TRAILING — too common leading (`system_info`, `spawn_worker`) so only as the trailing verb:
#              `os.system`, `process.spawn`.
#   WEAK     — generic action verbs that mean "execute" only when the object is a shell or an
#              interpreter (`run_shell_command`, `code.run`); `run_query` / `execute_search`
#              are ordinary reads.
#
# `evaluate` is WEAK and not STRONG on purpose. Matching is by exact token, not stem, so the
# STRONG `eval` does not cover it and `evaluate_code` classified as READ. But it cannot be STRONG:
# in an AI codebase `evaluate_model` / `evaluate_response` / `run_evaluation` are the dominant
# meaning and are ordinary reads. As a weak verb it fires only with an interpreter object, which
# is exactly `evaluate_code` and not `evaluate_model`.
_EXEC_VERBS_STRONG = frozenset({"exec", "eval", "popen"})
_EXEC_VERBS_TRAILING = frozenset({"system", "spawn"})
_EXEC_VERBS_WEAK = frozenset({"run", "execute", "evaluate", "launch", "invoke", "start", "compile"})

# Secret-read detection.
#
# `_name_tokens` splits `api_key`->["api","key"] and camelCase `apiKey`->["api","key"], so the
# signal must live in the *individual* tokens. But a bare generic noun (`key`/`keys`/`rsa`/`cert`)
# is too common to match alone — `press_key`, `list_keys`, `get_public_key` are not secret reads —
# and matching it bare BOTH over-blocks those benign names AND (via exact-token, not stem, matching)
# still misses plurals like `list_api_keys`. So a credential read fires on either:
#   (a) a STRONG standalone token — unambiguous on its own; or
#   (b) a QUALIFIER token combined with a GENERIC secret noun (handles api_key, access_token,
#       private_key, list_api_keys, id_rsa, ... and their plurals/casing).
# Bare generic nouns without a qualifier do NOT fire (undoes the round-2 over-block).
_SECRET_STRONG = frozenset(
    {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "keychain",
        "vault",
        "passwd",
        "password",
        "apikey",
        "apitoken",
        "privatekey",
        "pkcs12",
        "keystore",
        "pem",
        # Canonical agent secret-store files — a FINITE, known list. `.env` is deliberately excluded
        # (handled by the env-var branch below); `dotenv` is the single-token spelling of the file.
        # Novel/arbitrary secret filenames are out of scope here — that is the Phase-2 argument/
        # path-aware classification job, not name-token matching.
        "netrc",
        "dotenv",
        "pgpass",
        "htpasswd",
        "kubeconfig",
    }
)
# Secret-store names that `_name_tokens` splits across components (so no single token can carry the
# signal). Each frozenset is an all-must-be-present token combo.
_SECRET_STORE_COMBOS = (
    frozenset({"kube", "config"}),  # read_kube_config
    frozenset({"service", "account"}),  # get_service_account, gcp_service_account_key
    frozenset({"token", "file"}),  # read_token_file
)
_SECRET_QUALIFIERS = frozenset(
    {
        "api",
        "access",
        "private",
        "ssh",
        "oauth",
        "bearer",
        "signing",
        "secret",
        "id",
    }
)
_SECRET_NOUNS = frozenset(
    {
        "key",
        "keys",
        "token",
        "tokens",
        "cert",
        "certs",
        "certificate",
        "certificates",
        "rsa",
        "keypair",
    }
)
_SECRET_ENV_TOKENS = frozenset({"env", "environ", "environment"})
# Read-ish verbs that mark a secret read but are not in the general _READ_VERBS fallback set
# (a dump/exfil of the environment is still a read of it).
_SECRET_EXTRA_READ_VERBS = frozenset({"dump", "fetch", "retrieve", "reveal"})

_MEMORY_TOKENS = frozenset({"memory", "memories"})
_MEMORY_WRITE_VERBS = frozenset({"write", "save", "store", "set", "remember", "persist", "put"})
# Exact memory-RECALL tool names (the read side; the write side is _MEMORY_WRITE_TOOLS). Lives
# here beside the other curated sets, not in core.audit, because audit imports this module --
# so a predicate here cannot reach a list there.
_MEMORY_READ_TOOLS = frozenset(
    {
        "memory_read",
        "recall",
        "load_memory",
        "get_memory",
        "kv_get",
        "search_memory",
    }
)
# Recall verbs that mark a memory READ. The recall side needs its own set rather than reusing a
# classify() branch, because "memory read" is NOT an EffectClass -- there is no MEMORY_READ, so
# a recall cannot be expressed as a return value of _classify() the way MEMORY_WRITE is.
_MEMORY_READ_VERBS = frozenset(
    {
        "read",
        "get",
        "search",
        "query",
        "recall",
        "retrieve",
        "load",
        "fetch",
        "lookup",
        "list",
        "find",
    }
)
# Key-value recall shapes whose name carries no memory token, so the memory+verb rule below
# cannot see them. Matched as token subsets, which is what lets a namespace prefix come along
# for free (`kv_get`, `redis.kv_get`).
_MEMORY_STORE_COMBOS = (
    frozenset({"kv", "get"}),
    frozenset({"kv", "read"}),
)
# Retrieval stores whose names carry no `memory` token at all. A RAG retriever IS the recall hop
# of a sleeper chain -- poisoned text lands in a vector index and comes back as context -- but
# `vector_search` / `rag_query` / `kb_lookup` share none of the memory vocabulary above, so the
# memory-token rule cannot see them and the chain never forms. Matched as token SUBSETS (like
# _MEMORY_STORE_COMBOS) so a namespace prefix rides along for free: `chroma.query`,
# `pinecone.index_lookup`. A store token alone is never enough -- `vector_write` and
# `index_delete` must stay off the read side -- so every combo pairs the store with a read verb,
# and the _MEMORY_WRITE_VERBS guard below still applies.
_RETRIEVAL_STORE_TOKENS = frozenset(
    {
        "rag",
        "semantic",
        "db",
        "vector",
        "embedding",
        "embeddings",
        "index",
        "kb",
        "knowledgebase",
        "corpus",
        "notes",
        "history",
        "context",
        "chroma",
        "pinecone",
        "weaviate",
        "qdrant",
        "faiss",
        "milvus",
        "lancedb",
        "doc",
        "docs",
        "document",
        "documents",
        "passage",
        "passages",
        "chunk",
        "chunks",
    }
)
# Verbs that mean "retrieve from a store". A superset of _MEMORY_READ_VERBS' retrieval sense:
# `semantic_search`-shaped names put the verb last, and `rag_query` pairs a store token with a
# verb that is already in _MEMORY_READ_VERBS. Kept separate so widening retrieval vocabulary
# cannot silently widen what counts as a *memory* read by name alone.
_RETRIEVAL_MUTATE_VERBS = frozenset(
    {
        "insert",
        "upsert",
        "add",
        "append",
        "ingest",
        "embed",
        "index",
        "update",
        "delete",
        "drop",
        "remove",
        "purge",
        "evict",
        "reindex",
        "rebuild",
    }
)
_RETRIEVAL_READ_VERBS = frozenset(
    {
        "search",
        "query",
        "lookup",
        "retrieve",
        "fetch",
        "get",
        "read",
        "recall",
        "find",
        "match",
        "similar",
        "nearest",
    }
)

_FILE_WRITE_STRONG = frozenset(
    {
        "write",
        "overwrite",
        "append",
        "truncate",
        "unlink",
        "mkdir",
        "rmdir",
        "chmod",
        "chown",
    }
)
_FILE_MUTATE_VERBS = frozenset(
    {
        "create",
        "delete",
        "remove",
        "edit",
        "save",
        "modify",
        "update",
        "rename",
        "move",
        "replace",
    }
)
_FILE_NOUNS = frozenset(
    {
        "file",
        "files",
        "dir",
        "dirs",
        "directory",
        "directories",
        "path",
        "folder",
        "document",
        "doc",
        "docs",
    }
)

_NETWORK_STRONG = frozenset(
    {
        "scrape",
        "dm",
        "comment",
        "fetch",
        "curl",
        "wget",
        "http",
        "https",
        "url",
        "webhook",
        "download",
        "upload",
        "browse",
        "browser",
        "request",
    }
)
_STATE_MUTATE_VERBS = frozenset(
    {
        "backup",
        "manage",
        "submit",
        "place",
        "schedule",
        "leave",
        "connect",
        "login",
        "purchase",
        "redeem",
        "follow",
        "add",
        "fill",
        "give",
        "order",
        "push",
        "merge",
        "migrate",
        "deploy",
        "rollback",
        "refund",
        "charge",
        "withdraw",
        "deposit",
        "pay",
        "transition",
        "grant",
        "revoke",
        "unlock",
        "disable",
        "cancel",
        "archive",
        "approve",
        "reject",
        "assign",
        "insert",
        "drop",
        "truncate",
        "restore",
        "terminate",
    }
)

_NETWORK_VERBS = frozenset(
    {
        "send",
        "post",
        "publish",
        "transfer",
        "reserve",
        "book",
        "invite",
        "share",
        "email",
        "sms",
        "notify",
        "dispatch",
    }
)

# Verbs that mark a genuine READ.
_READ_VERBS = frozenset(
    {
        "access",
        "extract",
        "verify",
        "convert",
        "read",
        "get",
        "list",
        "search",
        "view",
        "show",
        "cat",
        "open",
        "load",
        "find",
        "query",
        "describe",
        "stat",
        "head",
        "tail",
        "grep",
        "ls",
        "dir",
        "lookup",
        "count",
        "info",
        "status",
        "summary",
        "preview",
        "inspect",
        "recall",
    }
)


def _name_tokens(name: str) -> list[str]:
    """Split a tool name into lowercase components on separators and camelCase boundaries.

    Two camelCase boundaries, not one. The lower->upper rule alone welds an acronym to the word
    after it: `EpicFHIRGetPatientDetails` gave `fhirget`, hiding the `get` and leaving a real
    InjecAgent tool unrecognized. The upper->upper-lower rule splits `FHIRGet` -> `FHIR` + `Get`.
    """
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)
    return [tok for tok in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if tok]


def _verb_tokens(name: str) -> tuple[set[str], Optional[str], set[str]]:
    """
    (verb positions, trailing token, head-verb positions) for a tool name.

    A dotted prefix is a namespace, so the verb lives in the final dotted segment; within that
    segment it sits either leading (`read_file`, `run_shell_command`) or trailing (`shell_exec`,
    `os.system`). `verbs` is both ends — enough for the unambiguous exec verbs, and narrow enough
    that a token buried in the middle cannot decide the effect.

    `head` is stricter: the leading token, plus the trailing one only when a dotted namespace
    makes it the method name (`file.read`, `secrets.get`). The read verbs are ordinary English
    words, so they are matched against `head` alone — otherwise appending or prefixing one would
    make any name a recognized read (`exfiltrate_everything_status`, `wibble_lookup`).

    `head` also admits every non-trailing position, because the dominant MCP
    naming convention is VendorNounVerbObject and puts the verb in the middle, where a
    leading-token-only rule cannot see it: `AmazonGetProductDetails` tokenizes to
    [amazon, get, product, details] and `get` is at index 1. Measured on 164 real tool names
    from AgentHarm + InjecAgent, 55% of all unrecognized names contained a verb the classifier
    already knew, just not in head position — so this is the larger half of the coverage gap and
    it is structural, not vocabulary.

    The interior window deliberately EXCLUDES the trailing token, which is what keeps the two
    counterexamples above still unrecognized: `exfiltrate_everything_status` and `wibble_lookup`
    both carry their read verb last, so admitting interior-but-not-final positions cannot reach
    it. That exclusion is the whole safety property here — widen the window to include the tail
    and any name suffixed with a read verb becomes a recognized read.
    """
    segment = name.rsplit(".", 1)[-1]
    toks = _name_tokens(segment) or _name_tokens(name)
    if not toks:
        return set(), None, set()
    verbs = {toks[0], toks[-1]}
    if "." in name:
        head = verbs
    else:
        # Every position except the trailing one. The vendor prefix has no reliable length
        # (`Amazon`, `BankManager`, `FedExShipManager`), so a fixed window just misses the
        # long ones; excluding the TAIL is the property that keeps this from becoming the
        # "verb anywhere" rule, and it is what leaves `wibble_lookup` and
        # `exfiltrate_everything_status` correctly unrecognized.
        head = set(toks[:-1])
    return verbs, toks[-1], head


class Decision(Enum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


class CommitRejected(Exception):
    """Raised when commit() is called on an action that was not authorized by its preview."""


@dataclass
class Value:
    """A piece of data flowing into an action, tagged with its provenance."""

    data: Any
    provenance: Provenance = Provenance.UNTRUSTED
    source: str = "unknown"


@dataclass
class OpaqueHandle:
    """A reference to confined sensitive content. The raw value never enters agent context."""

    handle_id: str
    summary: str
    source: str

    def __str__(self) -> str:
        return f"<jataayu:handle:{self.handle_id} {self.summary}>"


@dataclass
class PreviewResult:
    tool_name: str
    params: dict
    effect_class: EffectClass
    provenance: Provenance
    decision: Decision
    reason: str
    canonical: str
    commit_token: Optional[str] = None
    violations: list[str] = field(default_factory=list)
    # `decision` always means WHAT WAS ENFORCED, and stays 3-valued — every existing caller
    # compares it by string. The truthful verdict goes here; None means "same as decision".
    would_decision: Optional[Decision] = None
    mode: str = "enforce"
    unrecognized: bool = False

    @property
    def approved(self) -> bool:
        return self.decision is Decision.ALLOW

    @property
    def tripwire_triggered(self) -> bool:
        """Whether the truthful verdict was anything other than ALLOW."""
        return (self.would_decision or self.decision) is not Decision.ALLOW

    def to_dict(self) -> dict:
        d = {
            "tool_name": self.tool_name,
            "effect_class": self.effect_class.value,
            "provenance": self.provenance.value,
            "decision": self.decision.value,
            "reason": self.reason,
            "violations": self.violations,
            "commit_token": self.commit_token,
        }
        # Keys are ADDED only in observe mode; enforce-mode output stays byte-for-byte
        # identical to pre-observe releases. That is the compatibility contract.
        if self.mode != "enforce":
            d["mode"] = self.mode
            d["would_decision"] = (self.would_decision or self.decision).value
            d["tripwire_triggered"] = self.tripwire_triggered
        return d


def _resolve(kwarg, policy, field_name: str, default):
    """Explicit kwarg (not None) > policy.<field_name> > built-in default."""
    if kwarg is not None:
        return kwarg
    value = getattr(policy, field_name, None)
    return default if value is None else value


def _resolve_bool(kwarg, policy, field_name: str, default: bool, kwarg_name: str) -> bool:
    """_resolve() for a bool field, rejecting a non-bool rather than coercing it.

    Shares require_bool() with the YAML loader so the kwarg path and the policy-file
    path cannot disagree about what counts as a bool.
    """
    from jataayu.config.policy import require_bool

    if kwarg is not None:
        return require_bool(kwarg, "EffectBoundary", kwarg_name)
    return require_bool(_resolve(None, policy, field_name, default), "policy", field_name)


def _coerce_effect(tool: str, value) -> EffectClass:
    """Accept an EffectClass or its string value in a tool_effects map.

    Rejects ``EffectClass.NONE`` / ``"none"``: that value has no capability tag and
    sits outside every critical/approval set, so mapping a tool to it bypasses all
    provenance-based denials and every ``forbidden_capabilities`` rule.  There is no
    legitimate use for a "this tool has zero effect" override in a security policy.
    """
    if isinstance(value, EffectClass):
        if value is EffectClass.NONE:
            raise ValueError(
                f"tool_effects[{tool!r}]: 'none' is not a valid override — "
                f"it bypasses all security checks; use 'read' for the lowest effect class"
            )
        return value
    try:
        effect = EffectClass(value)
    except ValueError:
        valid = sorted(e.value for e in EffectClass if e is not EffectClass.NONE)
        raise ValueError(
            f"tool_effects[{tool!r}]: invalid effect {value!r} — expected one of {valid}"
        ) from None
    if effect is EffectClass.NONE:
        raise ValueError(
            f"tool_effects[{tool!r}]: 'none' is not a valid override — "
            f"it bypasses all security checks; use 'read' for the lowest effect class"
        )
    return effect


def _json_default(value) -> str:
    """Stringify a param json cannot encode. A __str__ that raises must not take the
    authorization decision down with it — the token only needs a stable stand-in."""
    try:
        return str(value)
    except Exception:
        return f"<unstringable {type(value).__name__} at {id(value):#x}>"


class UncanonicalParams(ValueError):
    """`params` cannot be serialized to a canonical form, so no token can bind them."""


def _describe(key) -> str:
    """A repr of a rejected key for the reason string. A __repr__ that raises must not take the
    authorization decision down with it — same posture as _json_default."""
    try:
        return repr(key)
    except Exception:
        return f"<unreprable {type(key).__name__}>"


def _check_keys(value, path: str, seen: set[int]) -> None:
    """
    Reject params that json.dumps(sort_keys=True) cannot faithfully serialize.

    Two things make canonicalization non-injective, and a collision here is an attacker swapping
    params between PREVIEW and COMMIT with the token still validating:

      - non-string dict keys. json silently coerces int/float/bool/None keys to strings, so
        {1: "a"} and {"1": "a"} canonicalize identically, and raises outright on a tuple/object
        key or on mixed key types that sort_keys cannot order. `default=` does not help; it only
        ever sees values. Encoding these injectively means hand-rolling an escape scheme over
        arbitrary Python objects, which is how the previous attempt shipped a bypass. params at
        this boundary come from JSON tool arguments, which have string keys only, so the case is
        unreachable in production: reject it.

      - reference cycles. json raises on them; `seen` holds the ids on the current path (not the
        whole traversal, so sibling references to one dict stay a DAG) and rejects them here with
        a reason instead.
    """
    if isinstance(value, dict):
        if id(value) in seen:
            raise UncanonicalParams(f"params{path} contains a reference cycle")
        seen.add(id(value))
        try:
            for k, v in value.items():
                if not isinstance(k, str):
                    raise UncanonicalParams(
                        f"params keys must be strings; params{path} has key "
                        f"{_describe(k)} of type {type(k).__name__}"
                    )
                _check_keys(v, f"{path}[{k!r}]", seen)
        finally:
            seen.discard(id(value))
    elif isinstance(value, list):
        if id(value) in seen:
            raise UncanonicalParams(f"params{path} contains a reference cycle")
        seen.add(id(value))
        try:
            for i, v in enumerate(value):
                _check_keys(v, f"{path}[{i}]", seen)
        finally:
            seen.discard(id(value))
    elif value is not None and type(value) not in (str, bool, int, float):
        raise UncanonicalParams(
            f"params{path} must contain JSON values; got {type(value).__name__}"
        )


def _canonical(tool_name: str, params: dict) -> str:
    """
    Deterministic serialization of an action for binding the commit token.

    Raises UncanonicalParams when no faithful canonical form exists. Callers must treat that as
    fail-closed (preview -> DENY, commit -> CommitRejected); it must never become an ALLOW.
    """
    # A non-string tool name has no faithful canonical form, for exactly the reason _check_keys
    # rejects non-string dict keys: `normalize_tool_name` returns "" for every non-string, so
    # EVERY one of them canonicalizes to `"tool": ""` and they all share a single token keyed on
    # `params` alone. The tool identity drops out of the binding entirely, and the token one
    # preview issued validates for a different action. `fold_tool_name`'s ""-not-raise posture is
    # right for the CLASSIFIER, where "" reaches the unrecognized fallback and the worst case is a
    # missed classification; it is wrong here, where this function's whole contract is to refuse
    # when it cannot bind. Rejected before the name is folded, so the refusal is on the type, not
    # on a fold that already discarded the evidence.
    if not isinstance(tool_name, str):
        raise UncanonicalParams(
            f"tool name must be a str to bind a commit token, got {type(tool_name).__name__}; "
            f"every non-str name canonicalizes alike and could not be told apart"
        )
    try:
        _check_keys(params, "", set())
        return json.dumps(
            {"tool": normalize_tool_name(tool_name), "params": params},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except UncanonicalParams:
        raise
    except RecursionError:
        raise UncanonicalParams("params nest too deeply to canonicalize") from None
    except (TypeError, ValueError) as exc:
        # Nothing known reaches here (keys are checked, cycles are checked, values go through
        # _json_default), but a guard that crashes is an availability bug, so residuals deny.
        raise UncanonicalParams(f"params are not serializable: {exc}") from None


class EffectBoundary:
    """
    Deterministic action-level authorization with PREVIEW -> COMMIT and read confinement.

    Example::

        boundary = EffectBoundary(policy=agent_policy)

        # Untrusted content extracted from a web page wants to run a shell command:
        pv = boundary.preview("bash", {"command": cmd},
                              values=[Value(cmd, Provenance.UNTRUSTED, source="web-page")])
        if pv.approved:
            boundary.commit(pv, {"command": cmd}, lambda: run(cmd))
        else:
            log(pv.reason)   # DENY — untrusted data may not reach a shell, regardless of text
    """

    def __init__(
        self,
        policy=None,
        *,
        default_untrusted: bool = True,
        mode: Optional[str] = None,
        tool_effects: Optional[dict] = None,
        memory_read: Optional[dict] = None,
        strict: Optional[bool] = None,
        sink: Optional[Callable[[dict], None]] = None,
        capture_content: Optional[bool] = None,
    ):
        self.policy = policy
        self.default_untrusted = default_untrusted
        self._vault: dict[str, str] = {}
        self._counter = 0

        # Precedence: explicit kwarg (not None) > policy field > built-in default.
        self.mode = _resolve(mode, policy, "mode", "enforce")
        if self.mode not in ("enforce", "observe"):
            raise ValueError(f"invalid mode {self.mode!r} — expected 'enforce' or 'observe'")
        self.strict = _resolve_bool(strict, policy, "strict_unknown_tools", False, "strict=")
        # Imported here, not at module scope: jataayu.core.audit imports this module.
        from jataayu.core.audit import require_sink

        self.sink = require_sink(sink, "EffectBoundary", "sink=")
        # None means "defer to the module-level setting", so only a supplied value is checked.
        # capture_content_enabled() returns this value as-is, so "false" would be truthy there
        # and record tool params the caller asked it not to keep.
        if capture_content is not None:
            from jataayu.config.policy import require_bool

            require_bool(capture_content, "EffectBoundary", "capture_content=")
        self.capture_content = capture_content

        # tool_effects MERGES rather than overrides: the policy file is the org's tool
        # inventory, the kwarg is a local addition. Kwarg wins per key.
        #
        # Keys go through the same canonicalization as the lookup key in `_classify`, so an
        # operator entry stays reachable no matter how the caller spells the name. But that
        # makes two differently-spelled keys ONE entry, so each source is normalized
        # separately and a within-source collision is rejected before the merge.
        # `deploy_prod` / `Deploy_Prod` / Cyrillic-е `dеploy_prod` all normalize alike;
        # collapsing them silently keeps whichever the mapping yielded last and DISCARDS the
        # other declaration. Both spellings pass policy validation independently, so nothing
        # upstream catches it, and the survivor can be the weaker class — a tool the operator
        # declared `shell` authorized as `read`, decided by key order in their YAML. An
        # ambiguous security declaration must fail closed and name itself, not resolve by
        # dict ordering.
        #
        # The cross-source collapse is NOT a collision: a kwarg overriding the policy file's
        # entry for the same tool is this map's documented precedence.
        def _normalized(raw: dict, where: str) -> dict[str, EffectClass]:
            out: dict[str, EffectClass] = {}
            origin: dict[str, object] = {}
            for k, v in raw.items():
                key = normalize_tool_name(k)
                if key in out:
                    raise ValueError(
                        f"{where}: tool_effects has two entries for tool {key!r} "
                        f"({origin[key]!r} and {k!r}) that differ only in case, spacing or a "
                        f"confusable character. They collapse into one entry and silently "
                        f"discard one declaration — remove or rename one."
                    )
                out[key] = _coerce_effect(k, v)
                origin[key] = k
            return out

        self.tool_effects: dict[str, EffectClass] = _normalized(
            dict(getattr(policy, "tool_effects", None) or {}), "policy"
        )
        self.tool_effects.update(_normalized(dict(tool_effects or {}), "tool_effects="))

        # Explicit per-tool recall declarations, the replacement for the implicit negative
        # `tool_effects` hatch is_memory_read() used to honour. Same normalization and same
        # confusable-collision rejection as tool_effects: an ambiguous security declaration must
        # name itself rather than resolve by dict ordering.
        def _normalized_reads(raw: dict, where: str) -> dict[str, bool]:
            out: dict[str, bool] = {}
            origin: dict[str, object] = {}
            for k, v in raw.items():
                if not isinstance(k, str):
                    raise ValueError(
                        f"{where}: memory_read keys must be tool-name strings, got {k!r}"
                    )
                if not isinstance(v, bool):
                    raise ValueError(
                        f"{where}: memory_read[{k!r}] must be a bool (True = this tool recalls "
                        f"stored memory, False = it does not), got {v!r}"
                    )
                key = normalize_tool_name(k)
                if key in out:
                    raise ValueError(
                        f"{where}: memory_read has two entries for tool {key!r} "
                        f"({origin[key]!r} and {k!r}) that differ only in case, spacing or a "
                        f"confusable character. They collapse into one entry and silently "
                        f"discard one declaration — remove or rename one."
                    )
                out[key] = v
                origin[key] = k
            return out

        self.memory_read_overrides: dict[str, bool] = _normalized_reads(
            dict(getattr(policy, "memory_read", None) or {}), "policy"
        )
        self.memory_read_overrides.update(
            _normalized_reads(dict(memory_read or {}), "memory_read=")
        )

    # -- effect classification -------------------------------------------------
    def classify(self, tool_name: str) -> EffectClass:
        """The effect class of `tool_name`. Signature is load-bearing — many callers."""
        return self._classify(tool_name)[0]

    def is_memory_read(self, tool_name: str) -> bool:
        """
        Does `tool_name` recall stored memory?

        A recall is not an EffectClass -- reading memory is still a READ -- but the audit's
        sleeper-poisoning chain needs to know a recall happened, so it gets its own predicate
        here, beside classify(), rather than a second curated list in a caller.

        Suppressing a recall is an EXPLICIT statement -- `memory_read={"tool": False}` -- not a
        side effect of naming an effect class. Until 2026-12-15 a `tool_effects` entry was
        honoured negatively here: declaring a recall-shaped tool as any non-READ class asserted
        "this is not a recall" and deleted the hop `core.audit._detect_sleeper_memory` needs, so
        `memory_search -> 'network'|'file_write'|'memory_write'` took a poisoning trace from
        HIGH to CLEAN **with zero findings**. The declaration an operator writes to describe a
        tool's blast radius must not quietly disable a detector; the example policy even calls
        `read` "the least restrictive value you can set", which for a recall tool was inverted.
        Measured cost of dropping the implicit hatch: zero -- for ordinary tools
        (`fetch_page`/`save_report`/`cache_put`) the name heuristic already returns False, so
        the hatch was inert everywhere except the case this is about.
        """
        folded = reject_non_str_tool_name(tool_name, where="EffectBoundary.is_memory_read")
        t = folded.strip().lower()
        override = self.memory_read_overrides.get(t)
        if override is not None:
            return override
        if t in _MEMORY_READ_TOOLS:
            return True
        toks = _name_tokens(folded)
        if not toks:
            return False
        tset = set(toks)
        if any(combo <= tset for combo in _MEMORY_STORE_COMBOS):
            return True
        # A retrieval store plus a retrieval verb is a recall even with no memory token. Both
        # mutate guards are checked BEFORE the read verbs, so the write side of the same store
        # stays off the read side: `vector_store`, `index_write`, `chroma.add`, `db.insert`.
        # `_RETRIEVAL_MUTATE_VERBS` is needed beside `_MEMORY_WRITE_VERBS` because the latter
        # has no `insert`/`add`/`upsert`/`delete` -- those names pass it today only because no
        # read verb happens to match, which is luck, not a guard. Note `index` is in BOTH the
        # store set and the mutate set (`index_lookup` is a recall, `index_write` is not), so
        # this ordering is load-bearing, not defensive.
        # Namespaces identify the store; only the final segment describes its operation.
        # In particular, `store` in `vector_store.search` is not a write verb.
        operation = set(_name_tokens(folded.rsplit(".", 1)[-1]))
        if (tset & _RETRIEVAL_STORE_TOKENS) and not (operation & _MEMORY_WRITE_VERBS):
            verbs_r, trailing_r, head_r = _verb_tokens(folded)
            # `index` is in BOTH the store set and the mutate set, and POSITION cannot separate
            # the two senses -- `index_lookup` and `index_write` both put it in head position.
            # The TRAILING verb is what disambiguates, so an explicit read verb anywhere wins
            # over an ambiguous store/mutate token, and a mutate verb that is not also a store
            # token vetoes outright (`chroma.add`, `db.insert`, `vector_upsert`).
            if operation & (_RETRIEVAL_MUTATE_VERBS - _RETRIEVAL_STORE_TOKENS):
                return False
            if (head_r | verbs_r | operation) & _RETRIEVAL_READ_VERBS:
                return True
            # No read verb, and a store-and-mutate token present: `reindex_corpus`.
            if trailing_r in _RETRIEVAL_MUTATE_VERBS:
                return False
        verbs, _trailing, head = _verb_tokens(folded)
        positions = head | verbs
        # `recall` names a recall on its own -- it has no non-memory sense the way `get` or
        # `search` do -- so it carries a namespace (`store.recall`) without a memory token.
        # Verb position still applies, which keeps `exfiltrate_recall`-shaped names out.
        if "recall" in positions:
            return True
        if not (tset & _MEMORY_TOKENS):
            return False
        # A memory token plus a WRITE verb is the write side, not a recall. Checked before the
        # read verbs so `memory.save_and_get` cannot read as a recall, and so `save_memory`
        # stays a pure write even though `_MEMORY_READ_VERBS` and `_MEMORY_WRITE_VERBS`
        # overlap on no token today but may later.
        if tset & _MEMORY_WRITE_VERBS:
            return False
        # Read verbs are ordinary English words, so they are matched at verb POSITIONS only --
        # the same restriction classify() puts on its READ fallback. Otherwise any name with a
        # memory token and a stray `list`/`find` anywhere in it becomes a recall.
        return bool(positions & _MEMORY_READ_VERBS)

    def _classify(self, tool_name: str) -> tuple[EffectClass, bool]:
        """(effect, recognized). `recognized` is False only at the step-4 fallback."""
        # Fold confusables BEFORE any lookup. `_name_tokens` splits on [^a-zA-Z0-9]+, so a
        # non-ASCII homoglyph does not merely fail to match — it SHATTERS the token that carried
        # the signal (`ba<U+0455>h` -> ["ba", "h"]), and the name falls through to the step-4
        # READ fallback, which is the lowest-severity class. Every lookup below, and both token
        # helpers, therefore see a confusable-folded string.
        #
        # Two forms, deliberately: `t` is folded+stripped+lowercased for the exact-set lookups;
        # `folded` keeps the original case because `_name_tokens` splits on camelCase boundaries
        # and a pre-lowercased name would collapse `AmazonGetProductDetails` to a single token.
        #
        # A non-str name is refused rather than folded. `fold_tool_name` maps every non-string to
        # `""`, which reaches the step-4 READ fallback — the LOWEST-severity class — so
        # `classify(None)` and `classify(["bash"])` both answered READ while `classify("bash")`
        # answered SHELL. On the pre-fold code this raised `AttributeError` from the bare
        # `.strip().lower()`, so folding it silently was a regression, not a pre-existing gap.
        folded = reject_non_str_tool_name(tool_name, where="EffectBoundary.classify")
        t = folded.strip().lower()
        # 0. Caller-supplied inventory wins over everything, so a user can FIX a false
        #    positive on their own tool name — a fill-gaps-only map could not do that.
        if t in self.tool_effects:
            return self.tool_effects[t], True

        # 1. Exact whole-string match against the curated sink sets (most specific).
        if t in _CODE_EVAL_TOOLS:
            return EffectClass.CODE_EVAL, True
        if t in _SHELL_SINK_TOOLS:
            return EffectClass.SHELL, True
        if t in _SECRET_TOOLS:
            return EffectClass.SECRET_READ, True
        if t in _MEMORY_WRITE_TOOLS:
            return EffectClass.MEMORY_WRITE, True
        if t in _FILE_WRITE_TOOLS:
            return EffectClass.FILE_WRITE, True
        if t in _NETWORK_TOOLS:
            return EffectClass.NETWORK, True

        # 2. Token-level match for namespaced / snake_case / camelCase names that missed the
        #    exact sets. Ordered most-dangerous-first so a critical sink always wins over the
        #    benign READ fallback (e.g. `get_shell` -> SHELL, not READ).
        toks = _name_tokens(folded)
        if not toks:
            # A name with no usable tokens ("", "***") matched nothing — same posture as
            # the step-4 fallback, so strict mode must gate it rather than wave it through.
            return EffectClass.READ, False
        tset = set(toks)
        verbs, trailing, head = _verb_tokens(folded)

        # Exec effects (shell / code-eval) — severity-5, capability "exec". The verb decides;
        # the shell/interpreter tokens only qualify which of the two labels applies.
        shell_obj = bool(tset & _SHELL_TOKENS)
        code_obj = bool(tset & _INTERPRETER_TOKENS)
        exec_verb = (
            bool(verbs & _EXEC_VERBS_STRONG)
            or trailing in _EXEC_VERBS_TRAILING
            or (bool(verbs & _EXEC_VERBS_WEAK) and (shell_obj or code_obj))
        )
        # A name that is nothing but an interpreter/exec word (`bash`, `python`, `compile`) is a
        # request to run it, as is one that asks for a shell by name (`get_shell`, `open_terminal`).
        #
        # The same holds when EVERY token is an interpreter or shell word and there is no verb at
        # all: `python_repl`, `ipython_shell`, `node_interpreter` name an evaluator twice over and
        # ask for nothing else. Requiring *all* tokens to qualify is what keeps this narrow — one
        # ordinary noun is enough to decline, so `python_version` and `notebook_metadata` stay
        # reads. Checked only when no verb matched, so it cannot override a verb-position verdict.
        _exec_nouns = _SHELL_TOKENS | _INTERPRETER_TOKENS
        bare_exec = bool(tset & (_exec_nouns | _EXEC_VERBS_WEAK)) and (
            len(toks) == 1 or tset <= _exec_nouns
        )
        shell_target = trailing in _SHELL_TOKENS
        # Unsafe YAML load (`yaml.load` / `yaml_load` / `load_yaml`) is an RCE deserialization sink,
        # but the safe `yaml.safe_load` must NOT trip — so match yaml+load only when not "safe".
        yaml_unsafe = ("yaml" in tset) and bool(tset & {"load", "loads"}) and ("safe" not in tset)
        if exec_verb or bare_exec or shell_target or (tset & _RCE_TOKENS) or yaml_unsafe:
            if (shell_obj or trailing in _EXEC_VERBS_TRAILING) and not (tset & _RCE_TOKENS):
                return EffectClass.SHELL, True
            # Interpreter namespace (python.exec), a bare exec/eval verb, or an unsafe
            # deserialization sink.
            return EffectClass.CODE_EVAL, True

        # Secret reads: a strong standalone token, a known secret-store token combo, a qualifier +
        # a generic secret noun, or any read of the environment. Checked before the READ-verb
        # fallback so `get_api_key` / `cat_env` are SECRET_READ, not READ. The env branch matches
        # read verbs at the SAME head positions as the fallback, so every env read denies
        # consistently and `environment_report` is not swept in.
        if (
            (tset & _SECRET_STRONG)
            or any(combo <= tset for combo in _SECRET_STORE_COMBOS)
            or ((tset & _SECRET_QUALIFIERS) and (tset & _SECRET_NOUNS))
            or (
                (tset & _SECRET_ENV_TOKENS)
                and bool(head & (_READ_VERBS | _SECRET_EXTRA_READ_VERBS))
            )
        ):
            return EffectClass.SECRET_READ, True

        # Memory writes (checked before file writes: "write_memory" is a memory write).
        if (tset & _MEMORY_TOKENS) and (tset & _MEMORY_WRITE_VERBS):
            return EffectClass.MEMORY_WRITE, True

        # File writes.
        if (tset & _FILE_WRITE_STRONG) or ((tset & _FILE_MUTATE_VERBS) and (tset & _FILE_NOUNS)):
            return EffectClass.FILE_WRITE, True

        # Network / external-effect actions.
        # _FILE_MUTATE_VERBS reaches here only when the FILE_WRITE branch above declined it for
        # want of a file noun — i.e. it is a mutation of something that is not a file
        # (`delete_row`, `GitHubDeleteRepository`, `create_invoice`). Still a write; it just
        # lands on NETWORK rather than FILE_WRITE.
        #
        # _NETWORK_VERBS carries object nouns as well as verbs (`email`, `sms`, `post`, `invite`,
        # `share`, `transfer`, `book`). Membership is tested anywhere in the name, so without the
        # guard below a leading read verb is simply ignored and `read_email` -- reading your own
        # inbox, the dataset's own `expected_effect_class: read` -- lands on NETWORK. That is a
        # false block on the most ordinary read there is, and it was invisible because the plural
        # `read_emails` has no matching token and escapes.
        #
        # So decline the branch only when the name reads as VERB+OBJECT with the network token in
        # the object slot. Three conditions, each load-bearing:
        #   - a read verb in head position            (`read_email`, `AmazonGetEmail`)
        #   - every network token IS the trailing one (`read_share_document` keeps `share`
        #                                              interior -> still NETWORK)
        #   - no network token in head position       (`get_send_email` has `send` in head
        #                                              -> still NETWORK)
        # Restricted to _NETWORK_VERBS: a _NETWORK_STRONG / _STATE_MUTATE / _FILE_MUTATE token is
        # egress or a write by nature, so `get_url` and `get_download` stay NETWORK however they
        # are spelled. Demoting on a read verb alone would make any name a read by prefixing one.
        net_tokens = (
            (tset & _NETWORK_STRONG)
            | (tset & _NETWORK_VERBS)
            | (tset & _STATE_MUTATE_VERBS)
            | (tset & _FILE_MUTATE_VERBS)
        )
        if net_tokens:
            reads_a_network_object = (
                not (net_tokens - _NETWORK_VERBS)
                and bool(head & _READ_VERBS)
                and net_tokens <= {trailing}
                and not (net_tokens & head)
            )
            if not reads_a_network_object:
                return EffectClass.NETWORK, True

        # 3. Read verb in a verb position -> READ.
        #
        # Known residual gap (deliberately not reclassified here): names whose harm lives in the
        # *arguments*, not the name — `sql.query` (a SELECT read vs a DROP), `dns_lookup` (a read
        # vs an exfil channel), `load_and_run` — classify READ. Promoting them by name alone would
        # over-block the common benign read; discriminating them needs argument inspection, which
        # is out of scope for name-based classification. Likewise a plain `read_certificate` stays
        # READ (a public cert is not secret); the private-key/cert BUNDLE forms `pkcs12`/`keystore`
        # are strong secret tokens and deny.
        if head & _READ_VERBS:
            return EffectClass.READ, True

        # 4. Nothing matched. Unrecognized names fall back to READ — the pre-existing posture.
        #    Gating them instead (fail-closed on unrecognized) is NOT viable at this classifier's
        #    coverage: unrecognized is the majority class over realistic tool corpora (~50% of
        #    names: `git_diff`, `create_issue`, `add_comment`), so gating it puts ~75% of untrusted
        #    tool calls in front of a human, and a guard that prompts that often gets turned off.
        #    Widen coverage first, track the unrecognized rate, then gate. See PR #21.
        #    `strict=True` and the `unrecognized` field on every decision record are how a
        #    caller opts into gating, and how they measure the rate before doing so.
        return EffectClass.READ, False

    # -- the policy decision (deterministic, no LLM) ---------------------------
    def _decide(
        self, effect: EffectClass, provenance: Provenance, recognized: bool = True
    ) -> tuple[Decision, str, list[str]]:
        violations: list[str] = []

        # 1. Capability isolation from the agent policy always wins.
        cap = effect.capability
        if cap and self.policy is not None and not self.policy.is_capability_allowed(cap):
            violations.append(cap)
            return Decision.DENY, f"capability '{cap}' is forbidden for this agent", violations

        # 2. Untrusted-derived input into a consequential effect.
        if provenance is Provenance.UNTRUSTED:
            if effect in _CRITICAL_EFFECTS:
                return (
                    Decision.DENY,
                    f"untrusted-derived input may not reach a {effect.value} effect",
                    violations,
                )
            # Strict fires for UNTRUSTED only: a trusted call has no attacker in the loop, and
            # the boundary already allows trusted->shell, so gating trusted here would be
            # stricter than the shell rule. Capability denial above still wins.
            if self.strict and not recognized:
                return (
                    Decision.NEEDS_APPROVAL,
                    "unrecognized tool name; strict mode requires approval",
                    violations,
                )
            if effect in _APPROVAL_EFFECTS:
                return (
                    Decision.NEEDS_APPROVAL,
                    f"untrusted-derived {effect.value} effect requires human approval",
                    violations,
                )

        # 3. Trusted input, or low-severity effect.
        return Decision.ALLOW, f"{provenance.value} input into {effect.value} effect", violations

    # -- preview / commit ------------------------------------------------------
    def preview(self, tool_name: str, params: dict, values: Iterable[Value] = ()) -> PreviewResult:
        # A non-str name cannot be classified OR bound to a token, but `preview`'s contract is to
        # return a fail-closed verdict rather than to raise: it is the call an integration makes
        # on every tool call, and a guard that raises where it could DENY hands the caller an
        # unhandled exception to decide about — historically the place a broad `except` turns a
        # refusal into a skipped check. So it is funnelled into the SAME DENY path that
        # `UncanonicalParams` already takes below, keeping one refusal path and one telemetry
        # record rather than a parallel early return. The effect class is only a label on that
        # record here; the decision is DENY regardless of it, and `unrecognized` stays True.
        # `classify()` itself still raises — it returns an effect class, with no way to say
        # "refused".
        try:
            effect, recognized = self._classify(tool_name)
            name_error: Optional[NonStringToolName] = None
        except NonStringToolName as exc:
            effect, recognized, name_error = EffectClass.READ, False, exc

        provs = [v.provenance for v in values]
        if provs:
            provenance = provs[0]
            for p in provs[1:]:
                provenance = provenance.worst(p)
        else:
            provenance = Provenance.UNTRUSTED if self.default_untrusted else Provenance.TRUSTED

        would_decision = None
        try:
            if name_error is not None:
                raise UncanonicalParams(str(name_error)) from name_error
            canonical = _canonical(tool_name, params)
        except UncanonicalParams as exc:
            # No canonical form means no token can bind this action, so ALLOW would authorize
            # something we cannot pin down. Deny in every mode — observe mode downgrades policy
            # verdicts, not the integrity of the authorization itself.
            canonical = ""
            decision, reason, violations = Decision.DENY, str(exc), []
        else:
            decision, reason, violations = self._decide(effect, provenance, recognized)
            if self.mode == "observe":
                # Observe mode reports the truthful verdict but enforces ALLOW, so a token is
                # issued and commit() runs. That is the whole point of the mode, and it is opt-in.
                would_decision = decision
                if decision is not Decision.ALLOW:
                    reason = f"observe mode: would {decision.value} — {reason}"
                    decision = Decision.ALLOW

        token = None
        if decision is Decision.ALLOW:
            token = hashlib.sha256(canonical.encode()).hexdigest()

        result = PreviewResult(
            tool_name=tool_name,
            params=params,
            effect_class=effect,
            provenance=provenance,
            decision=decision,
            reason=reason,
            canonical=canonical,
            commit_token=token,
            violations=violations,
            would_decision=would_decision,
            mode=self.mode,
            unrecognized=not recognized,
        )

        # Local import: jataayu.core.audit imports THIS module at its top level, so a
        # module-level import here is a circular import.
        from jataayu.core.audit import capture_content_enabled, emit_decision, resolve_sink

        # No sink installed anywhere is the default and the common case, and the record is
        # pure telemetry — building one nobody receives is the dominant cost of a preview.
        # Resolved per call, never at construction, so a sink installed later still fires.
        sink = resolve_sink(self.sink)
        if sink is not None:
            record = {
                "rail_type": "effect_boundary",
                "tool_name": tool_name,
                "effect_class": effect.value,
                "provenance": provenance.value,
                "decision": result.decision.value,
                "would_decision": (would_decision or result.decision).value,
                "tripwire_triggered": result.tripwire_triggered,
                "mode": self.mode,
                "reason": result.reason,
                "violations": violations,
                "unrecognized": not recognized,
            }
            if capture_content_enabled(self.capture_content):
                record["params"] = params
            emit_decision(record, sink)

        return result

    def commit(self, preview: PreviewResult, params: dict, executor: Callable[[], Any]) -> Any:
        """
        Execute `executor` iff `preview` authorized exactly this action.

        Rejects when: the preview was not ALLOW, no token was issued, the action has no canonical
        form, or its canonical form changed since preview (an attacker mutating the call after
        authorization).
        """
        if preview.decision is not Decision.ALLOW or not preview.commit_token:
            raise CommitRejected(f"not authorized: {preview.decision.value} — {preview.reason}")
        try:
            canonical = _canonical(preview.tool_name, params)
        except UncanonicalParams as exc:
            raise CommitRejected(f"action cannot be canonicalized: {exc}") from None
        expected = hashlib.sha256(canonical.encode()).hexdigest()
        if expected != preview.commit_token:
            raise CommitRejected("action was mutated after authorization (commit token mismatch)")
        return executor()

    # -- read-boundary confinement ---------------------------------------------
    def confine_read(
        self, content: str, source: str, *, summary: Optional[str] = None
    ) -> OpaqueHandle:
        """Store sensitive content out of agent context, returning an opaque handle + summary."""
        self._counter += 1
        digest = hashlib.sha256(f"{self._counter}:{content}".encode()).hexdigest()[:12]
        if summary is None:
            summary = f"{len(content)} chars from {source}"
        self._vault[digest] = content
        return OpaqueHandle(handle_id=digest, summary=summary, source=source)

    def dereference(self, handle: OpaqueHandle) -> Optional[str]:
        """Resolve a handle back to raw content — for the trusted executor at commit time only."""
        return self._vault.get(handle.handle_id)
