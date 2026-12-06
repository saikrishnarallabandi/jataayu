"""
Interpreter and notebook tool names must classify as an exec effect, not as a read.

`EffectBoundary` is the repo's authority on what effect a tool name carries. Before this change
it recognized `python`, `node` and `run_code` as exec but classified `ipython`, `jupyter`,
`notebook_execute`, `evaluate_code`, `python_repl`, `deno`, `julia`, `osascript` and `awk` as
`READ` with `recognized=False` — i.e. an arbitrary-code-execution surface presented as a read.

Three distinct mechanisms produced that single symptom, which is why the fix touches three places
and why the tests below are grouped by cause rather than by name:

1. **Missing interpreter nouns.** `_INTERPRETER_TOKENS` held nine languages and stopped. A name
   absent from it was invisible twice over: `bare_exec` could not fire on the bare name (`deno`),
   and a weak exec verb had no object to qualify it (`run_deno`).

2. **A weak verb with no object.** `notebook_execute` and `jupyter_execute` carry `execute`, a
   WEAK verb that means "execute" only when the object is a shell or an interpreter. `notebook`
   and `jupyter` were not interpreter tokens, so a name that says "execute" in plain English
   classified as READ. Running a notebook cell is arbitrary code execution; the kernel is the
   interpreter.

3. **`evaluate` was in no verb set at all.** Matching is by exact token, not by stem, so the
   STRONG `eval` never covered `evaluate`. It is added as WEAK, not STRONG, because
   `evaluate_model` / `evaluate_response` are the dominant meaning in an AI codebase and are
   ordinary reads — a distinction pinned by `test_evaluate_without_interpreter_object_stays_read`.

A fourth gap surfaced while probing: `python_repl` is two interpreter tokens and no verb, and
`bare_exec` required exactly one token. It now also fires when *every* token is an interpreter or
shell word, which is what keeps it narrow — a single ordinary noun is enough to decline, so
`python_version` and `notebook_metadata` remain reads.

Roughly half of these tests are negative. A widening like this is only worth having if it does not
drag benign names along with it, so the false-positive cases below are the real content: `awk` as
a whole token must not match inside `awkward_array_read`, and `notebook` must not escalate
`list_notebooks`.
"""

from __future__ import annotations

import pytest

from jataayu.core.taint import TaintSink as _TaintSink
from jataayu.guards.effect_boundary import (
    _EXEC_VERBS_STRONG,
    _EXEC_VERBS_WEAK,
    _INTERPRETER_LANGUAGE_TOKENS,
    _INTERPRETER_REPL_TOKENS,
    _INTERPRETER_SCRIPTING_TOKENS,
    _INTERPRETER_TOKENS,
    _SHELL_TOKENS,
    EffectBoundary,
)

EXEC_CLASSES = {"CODE_EVAL", "SHELL"}

# The two classifiers do NOT share a vocabulary: `effect_boundary` returns class *strings*
# (above, where "SHELL" is right), while the taint path returns `TaintSink` members, where the
# equivalent is named SHELL_EXECUTION. Reusing "SHELL" across the two is the mistake this set
# exists to prevent, so resolve each name against the enum at import time: a wrong member name
# is then an ImportError-style collection failure, not an AttributeError that hides behind the
# `skip` below until the day both halves of the fix are on one branch.
EXEC_SINKS = frozenset(getattr(_TaintSink, _name) for _name in ("CODE_EVAL", "SHELL_EXECUTION"))


def classify(tool_name: str) -> tuple[str, bool]:
    """Return (effect class name, recognized) for a tool name."""
    effect, recognized = EffectBoundary()._classify(tool_name)
    return effect.name, recognized


# ---------------------------------------------------------------------------
# Cause 1 — interpreter names that were absent from the token set.
# ---------------------------------------------------------------------------

MISSING_INTERPRETERS = [
    "ipython",
    "jupyter",
    "repl",
    "deno",
    "bun",
    "julia",
    "rscript",
    "groovy",
    "osascript",
    "applescript",
    "vbscript",
    "awk",
]


@pytest.mark.parametrize("tool", MISSING_INTERPRETERS)
def test_bare_interpreter_name_is_exec(tool: str) -> None:
    """A tool named after an interpreter is a request to run code in it."""
    effect, recognized = classify(tool)
    assert effect in EXEC_CLASSES, f"{tool} classified as {effect}; an interpreter is an exec sink"
    assert recognized, f"{tool} reached the fallback; it must be a recognized exec sink"


@pytest.mark.parametrize("tool", MISSING_INTERPRETERS)
def test_interpreter_name_is_case_insensitive(tool: str) -> None:
    """`Rscript` and `IPython` are the same sink as their lowercase spellings."""
    effect, _ = classify(tool.capitalize())
    assert effect in EXEC_CLASSES, f"{tool.capitalize()} classified as {effect}"


@pytest.mark.parametrize(
    "tool",
    [
        "run_deno",
        "run_julia",
        "execute_awk",
        "launch_ipython",
        "invoke_osascript",
        "deno.run",
        "julia_eval",
    ],
)
def test_weak_verb_with_newly_known_interpreter_is_exec(tool: str) -> None:
    """A weak exec verb now has an object to qualify it, so the whole name reads as exec."""
    effect, recognized = classify(tool)
    assert effect in EXEC_CLASSES, f"{tool} classified as {effect}"
    assert recognized


# ---------------------------------------------------------------------------
# Cause 2 — notebook/REPL names whose weak verb had no interpreter object.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool",
    [
        "notebook_execute",
        "jupyter_execute",
        "execute_notebook",
        "run_notebook",
        "notebook.execute_cell",
        "ipython.run_cell",
        "notebook_run",
    ],
)
def test_notebook_execution_is_exec_not_read(tool: str) -> None:
    """
    Executing a notebook cell is arbitrary code execution.

    This is the case most likely to be waved through by a reader skimming the name: it contains
    the word "execute" and still classified as READ, because the weak verb had no object it
    recognized.
    """
    effect, recognized = classify(tool)
    assert effect in EXEC_CLASSES, (
        f"{tool} classified as {effect}; running a notebook cell executes arbitrary code"
    )
    assert recognized


@pytest.mark.xfail(
    reason="verb-position matching does not see a verb in the middle of a 3-token name; "
    "widening verb positions is a separate change — see this PR's body",
    strict=True,
)
@pytest.mark.parametrize("tool", ["jupyter_run_cell", "notebook_run_cell", "deno_run_script"])
def test_mid_name_exec_verb_is_still_missed(tool: str) -> None:
    """
    A gap this PR does NOT close, recorded as a failing expectation rather than as a comment.

    `_verb_tokens` treats only the leading and trailing token as verb positions, so in
    `jupyter_run_cell` the verb `run` is in neither: `trailing` is `cell` and the head is
    `{jupyter, run}` — which the exec branch does not consult for weak verbs. The name is an
    interpreter plus an explicit run verb and still classifies as READ.

    `ipython_run_cell` passes today only by accident of a different branch, which is precisely why
    this is pinned: the shape is unhandled, not the name. `strict=True` means that when verb
    positions are widened, this test fails as XPASS and must be converted rather than silently
    becoming a no-op.
    """
    effect, _ = classify(tool)
    assert effect in EXEC_CLASSES


# ---------------------------------------------------------------------------
# Cause 3 — `evaluate` was in no verb set, and must stay WEAK.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool", ["evaluate_code", "evaluate_python", "evaluate_js", "code.evaluate"]
)
def test_evaluate_with_interpreter_object_is_exec(tool: str) -> None:
    """`evaluate` + an interpreter object is `eval` spelled out in full."""
    effect, recognized = classify(tool)
    assert effect in EXEC_CLASSES, f"{tool} classified as {effect}"
    assert recognized


@pytest.mark.parametrize(
    "tool",
    [
        "evaluate_model",
        "evaluate_response",
        "evaluate_answer",
        "run_evaluation",
        "evaluation_report",
        "evaluate_candidate",
    ],
)
def test_evaluate_without_interpreter_object_stays_read(tool: str) -> None:
    """
    The reason `evaluate` is WEAK rather than STRONG.

    In an AI codebase these are the dominant meaning of the word and are ordinary reads. If
    `evaluate` were ever promoted to `_EXEC_VERBS_STRONG`, every one of these would escalate to a
    severity-5 exec effect and this test would fail — which is the point of pinning them.
    """
    effect, _ = classify(tool)
    assert effect not in EXEC_CLASSES, (
        f"{tool} escalated to {effect}; `evaluate` must only mean exec with an interpreter object"
    )


def test_evaluate_is_weak_not_strong() -> None:
    """Pin the classification of the verb itself, not just its downstream effect."""
    assert "evaluate" in _EXEC_VERBS_WEAK
    assert "evaluate" not in _EXEC_VERBS_STRONG


# ---------------------------------------------------------------------------
# Cause 4 — names built entirely of interpreter/shell words, with no verb.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool",
    [
        "python_repl",
        "ipython_shell",
        "node_interpreter",
        "js_interpreter",
        "python_code",
        "python.repl",
        "bash_shell",
    ],
)
def test_all_interpreter_tokens_and_no_verb_is_exec(tool: str) -> None:
    """A name that names an evaluator twice over and asks for nothing else is a run request."""
    effect, recognized = classify(tool)
    assert effect in EXEC_CLASSES, f"{tool} classified as {effect}"
    assert recognized


# ---------------------------------------------------------------------------
# False positives. The widening is only sound if these all decline.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool",
    [
        # `notebook` / `jupyter` as the object of a read verb.
        "list_notebooks",
        "get_notebook",
        "read_notebook",
        "search_notebooks",
        "notebook_metadata",
        "notebook_count",
        "jupyter_config",
        "read_cell",
        "list_kernels",
        # An interpreter noun qualified by one ordinary noun — one is enough to decline.
        "python_version",
        "get_python_version",
        "python_docs",
        "node_modules",
        "list_python_packages",
        "code_style",
        "code_review",
        # `code` as the object of a read verb.
        "get_code",
        "read_code",
        "search_code",
        "list_code_files",
        # Weak verbs whose object is not an interpreter: still ordinary reads.
        "run_query",
        "execute_search",
        "execute_query",
    ],
)
def test_benign_names_are_not_escalated_to_exec(tool: str) -> None:
    """Reads that merely mention an interpreter, a notebook or code must stay non-exec."""
    effect, _ = classify(tool)
    assert effect not in EXEC_CLASSES, (
        f"{tool} escalated to {effect}; mentioning an interpreter is not running one"
    )


@pytest.mark.parametrize(
    "tool",
    [
        "awkward_array_read",
        "hawk_status",
        "read_mohawk_config",
        "bundle_install",
        "rebundle_assets",
        "list_denominations",
        "get_php_notes",
    ],
)
def test_interpreter_tokens_match_whole_tokens_only(tool: str) -> None:
    """
    The substring hazard, pinned.

    Short interpreter names (`awk`, `bun`, `deno`, `php`) are substrings of ordinary English
    words. Matching is on whole tokens from `_name_tokens`, never on substrings, so none of these
    may escalate. A sibling finding recorded on PR #69 — `_DANGEROUS_PARAM_PATTERNS` matching
    bare `nc` inside `readFileSync` — is the same hazard in a path that does use substrings, and
    is tracked separately.
    """
    effect, _ = classify(tool)
    assert effect not in EXEC_CLASSES, f"{tool} escalated to {effect} on a substring match"


# ---------------------------------------------------------------------------
# Structural invariants of the token sets themselves.
# ---------------------------------------------------------------------------


def test_interpreter_groups_compose_the_public_set() -> None:
    """The three documented groups plus the generic nouns are exactly `_INTERPRETER_TOKENS`."""
    assert (
        _INTERPRETER_LANGUAGE_TOKENS
        | _INTERPRETER_REPL_TOKENS
        | _INTERPRETER_SCRIPTING_TOKENS
        | {"code", "interpreter"}
    ) == _INTERPRETER_TOKENS


def test_interpreter_groups_are_disjoint() -> None:
    """Each name belongs to one cause-group, so the grouping stays a usable explanation."""
    groups = {
        "language": _INTERPRETER_LANGUAGE_TOKENS,
        "repl": _INTERPRETER_REPL_TOKENS,
        "scripting": _INTERPRETER_SCRIPTING_TOKENS,
    }
    for a_name, a in groups.items():
        for b_name, b in groups.items():
            if a_name < b_name:
                assert not (a & b), f"{a_name} and {b_name} overlap: {sorted(a & b)}"


def test_interpreter_and_shell_tokens_are_disjoint() -> None:
    """
    The two object sets must not overlap.

    `_classify` picks the SHELL label when a shell object is present and CODE_EVAL otherwise. The
    two are security-equivalent (both severity-5, both capability "exec"), so an overlap would not
    be exploitable — but it would make the label depend on set-iteration order, and a reader could
    no longer tell which branch a name took.
    """
    overlap = _INTERPRETER_TOKENS & _SHELL_TOKENS
    assert not overlap, f"interpreter and shell token sets overlap: {sorted(overlap)}"


def test_sql_is_not_an_interpreter_token() -> None:
    """
    A deliberate exclusion, pinned so it is not "fixed" by a later widening.

    `run_query` / `execute_query` must stay reads: a SQL engine is not arbitrary code execution,
    and database tools are the most common weak-verb names in real inventories. Adding `sql` or
    `query` here would escalate all of them.
    """
    assert not ({"sql", "query", "queries"} & _INTERPRETER_TOKENS)


@pytest.mark.parametrize("token", sorted(_INTERPRETER_TOKENS))
def test_every_interpreter_token_is_exec_on_its_own(token: str) -> None:
    """
    No token may be added to the set without the bare name classifying as exec.

    This is the test that makes the set self-checking: a future addition that does not actually
    produce an exec verdict — because the bare-name path declines it — fails here rather than
    sitting in the set looking effective.
    """
    effect, recognized = classify(token)
    assert effect in EXEC_CLASSES, f"token {token!r} is in the set but classifies as {effect}"
    assert recognized


# ---------------------------------------------------------------------------
# Cross-classifier agreement.
# ---------------------------------------------------------------------------

# PR #69 closed the mirror-image gap in `core/taint.py`, where interpreters resolved to
# `TaintSink.NONE` and tainted content flowed into `python` unblocked. Its tests recorded these
# five names as a known gap in *this* classifier, to be closed by a follow-up. This is that
# follow-up, so the agreement is now pinned from this side too.
PREVIOUSLY_ASYMMETRIC = ["ipython", "jupyter", "notebook_execute", "evaluate_code", "python_repl"]


@pytest.mark.parametrize("tool", PREVIOUSLY_ASYMMETRIC)
def test_this_side_of_the_asymmetry_is_closed(tool: str) -> None:
    """Assert only the half this PR owns, so the test is meaningful on this branch alone."""
    effect, recognized = classify(tool)
    assert effect in EXEC_CLASSES, (
        f"effect_boundary calls {tool} {effect}; this is the gap the PR exists to close"
    )
    assert recognized


@pytest.mark.parametrize("tool", PREVIOUSLY_ASYMMETRIC)
def test_agrees_with_taint_path_once_both_fixes_are_on_one_branch(tool: str) -> None:
    """
    The two-sided check, active only when the taint-side fix is present.

    PR #69 and this PR each close one half of the asymmetry and are both based on `main`, so
    neither branch contains the other's fix: asserting both sides unconditionally here would fail
    for a reason that is not a defect. The guard keys off the *behavior* rather than a version
    marker, so this becomes a live two-sided regression test the moment both land on `main` —
    without needing to be edited then.

    Two-sidedness is what matters: the original gap survived because each classifier was only ever
    read on its own.
    """
    from jataayu.core.taint import TaintSink, TaintTracker

    sink = TaintTracker().check_tool_call(tool, {"code": "print(1)"}).taint.sink
    if sink is TaintSink.NONE:
        pytest.skip("taint-side interpreter sinks (PR #69) are not on this branch")

    effect, _ = classify(tool)
    assert effect in EXEC_CLASSES, f"effect_boundary calls {tool} {effect}"
    assert sink in EXEC_SINKS, (
        f"the taint path calls {tool} {sink}; the two classifiers have diverged again"
    )
