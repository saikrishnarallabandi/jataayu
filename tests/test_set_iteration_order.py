"""No set-ordered iteration may reach a verdict, a score, or a committed artifact.

Python randomizes string hashing per process (PEP 456), so iterating a `set` of strings
gives a different order in every interpreter. That is invisible until the order reaches
something someone compares across runs -- a serialized artifact, a fingerprint, a rule
evaluation order, a tie-broken score.

This class is not hypothetical here. `benchmarks/generators/gen_effect_boundary_v1.py`
built `per_effect = {e: [] for e in HIGH_EFFECT}` over a `set`, which decided the order
attack rows were emitted into the corpus. Its docstring promised "Re-running reproduces
the exact file"; two runs under different `PYTHONHASHSEED`s in fact disagreed at all 300
rows, and the committed artifact reproduced under no seed at all. Two benchmarks and two
tests consume that corpus. The fix was one `sorted()`, and the bug had been live since the
generator was written.

That one was found by generalizing an unrelated guard, not by looking for it. This test
looks for it, so the next instance fails in CI instead of waiting to be stumbled over.

What it enforces: a module-level name bound to a set literal or `frozenset(...)` /
`set(...)` call is never iterated unguarded in the library or in a corpus generator. An
allowed use wraps it in `sorted()`, since that makes the order explicit and stable.

What it deliberately does NOT enforce:
  - Membership tests (`x in SOME_SET`) -- order-free, and the reason sets are correct here.
  - Iteration over tuples, lists, or dict literals. Those are ordered by construction and
    the repo uses them on purpose for rule order (`_INJECTION_BLOCK_RES`, `_PII_PATTERNS`,
    `_EXFIL_BEACON_HOSTS`, `_SECRET_STORE_COMBOS`); pinning them is a different invariant.
  - Set *comprehensions* consumed by `sorted(...)` on the next line, e.g. policy.py's
    `valid = {e.value for e in EffectClass}` printed as `sorted(valid)`.

Scope is the shipped library plus the generators that write committed corpora. Benchmark
runner scripts and tests are excluded: their output is not a committed artifact, and a
report whose rows are set-ordered is cosmetic, not a defect.

AST-only. Nothing is imported or executed, so a module with heavy import-time work (model
loads, dataset downloads) costs nothing here.
"""

import ast
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]

# Directories whose set-ordered iteration would reach a verdict or a committed file.
SCANNED_DIRS = [
    REPO / "jataayu",
    REPO / "benchmarks" / "data",  # the gen_*.py corpus generators live here
]


def _python_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for root in SCANNED_DIRS:
        if not root.exists():
            continue
        files.extend(
            p
            for p in sorted(root.rglob("*.py"))
            if ".venv" not in p.parts and "__pycache__" not in p.parts
        )
    return files


def _is_set_expr(node: ast.expr, known: set[str]) -> bool:
    """True if this expression is unambiguously an unordered set at runtime.

    `known` carries the set names already bound earlier in the module, because this repo
    composes most of its sets from other sets (`HIGH_EFFECT = CRITICAL | APPROVAL`). A
    detector that recognized only literals passed on the real `gen_effect_boundary_v1.py`
    defect -- its set was a BinOp -- so operator composition is resolved here.
    """
    if isinstance(node, (ast.Set, ast.SetComp)):  # {"a", "b"} / {x for x in ...}
        return True
    if isinstance(node, ast.Name):  # ALIAS = SOME_SET
        return node.id in known
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        # frozenset({...}) / set(...) -- still hash-ordered on iteration.
        return node.func.id in {"frozenset", "set"}
    if isinstance(node, ast.BinOp) and isinstance(
        node.op, (ast.BitOr, ast.Sub, ast.BitAnd, ast.BitXor)
    ):
        # Set algebra yields a set if either side is one; `-`/`&` need only the left.
        if isinstance(node.op, (ast.Sub, ast.BitAnd)):
            return _is_set_expr(node.left, known)
        return _is_set_expr(node.left, known) or _is_set_expr(node.right, known)
    return False


def _module_level_set_names(tree: ast.Module) -> set[str]:
    """Names bound at module level to a set/frozenset, including composed ones.

    Walks the body in source order so a set composed from earlier sets resolves.
    """
    names: set[str] = set()
    for node in tree.body:
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        if value is None or not _is_set_expr(value, names):
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                names.add(target.id)
    return names


def _iterated_unguarded(tree: ast.Module, set_names: set[str]) -> list[tuple[int, str]]:
    """Find `for ... in NAME` / comprehensions over NAME without a `sorted()` wrap.

    A `sorted(NAME)` iterable parses as a Call, not a Name, so guarded sites simply never
    match -- the guard needs no special case.
    """
    hits: list[tuple[int, str]] = []

    def check(iter_node: ast.expr) -> None:
        if isinstance(iter_node, ast.Name) and iter_node.id in set_names:
            hits.append((iter_node.lineno, iter_node.id))

    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.AsyncFor)):
            check(node.iter)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            for gen in node.generators:
                check(gen.iter)
    return hits


@pytest.mark.parametrize("path", _python_files(), ids=lambda p: str(p.relative_to(REPO)))
def test_no_unguarded_set_iteration(path: pathlib.Path) -> None:
    """A module-level set is iterated only through `sorted()`."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    set_names = _module_level_set_names(tree)
    if not set_names:
        pytest.skip("no module-level set constants")

    hits = _iterated_unguarded(tree, set_names)
    assert not hits, (
        f"{path.relative_to(REPO)}: iterating a module-level set gives a different order in "
        "every interpreter (PEP 456 string-hash randomization). If that order reaches an "
        "artifact, a fingerprint, a score, or a rule-evaluation order, the result is not "
        "reproducible across runs.\n"
        + "\n".join(
            f"  line {line}: for ... in {name}  ->  use sorted({name})" for line, name in hits
        )
        + "\nIf the order genuinely cannot matter here, make the constant a tuple so the "
        "intent is in the type."
    )


def test_guard_detects_a_planted_violation() -> None:
    """Negative control: the detector must actually fire on the shape it claims to catch.

    This is the exact shape of the `gen_effect_boundary_v1.py` defect -- a dict
    comprehension keyed by a module-level set -- so a detector that silently stopped
    matching (an ast API change, a refactor of the walk) fails here rather than passing
    the whole suite by finding nothing anywhere.
    """
    source = (
        "CRITICAL = {'shell'}\n"
        "APPROVAL = frozenset({'network'})\n"
        "HIGH_EFFECT = CRITICAL | APPROVAL\n"  # the real generator's shape: a BinOp
        "ORDERED = ('shell', 'network')\n"
        "def build():\n"
        "    per_effect = {e: [] for e in HIGH_EFFECT}\n"
        "    guarded = [e for e in sorted(HIGH_EFFECT)]\n"
        "    fine = [e for e in ORDERED]\n"
        "    return per_effect, guarded, fine\n"
    )
    tree = ast.parse(source)
    set_names = _module_level_set_names(tree)
    assert set_names == {"CRITICAL", "APPROVAL", "HIGH_EFFECT"}, (
        "a set composed with `|` from other sets is still a set -- missing this is exactly "
        f"why an earlier version of this guard passed on the real defect; got {set_names}"
    )
    assert "ORDERED" not in set_names, "tuple must not be mistaken for a set"

    hits = _iterated_unguarded(tree, set_names)
    assert [name for _, name in hits] == ["HIGH_EFFECT"], (
        "detector must flag the unguarded comprehension exactly once, and must not flag "
        f"the sorted() wrap or the tuple; got {hits}"
    )


@pytest.mark.parametrize("root", SCANNED_DIRS, ids=lambda p: p.name)
def test_scanned_directory_exists(root: pathlib.Path) -> None:
    """A renamed or mistyped scan root must fail loudly, not scan nothing.

    `_python_files` skips a missing root so the suite survives a partial checkout. That
    same skip once pointed this guard at `benchmarks/generators/`, which does not exist --
    the generators are in `benchmarks/data/` -- so it silently excluded the very directory
    holding the defect it was written for, and still passed.
    """
    assert root.exists(), f"scan root {root.relative_to(REPO)} does not exist -- fix SCANNED_DIRS"
    assert any(root.rglob("*.py")), f"scan root {root.relative_to(REPO)} contains no Python files"


def test_generators_are_in_scope() -> None:
    """The corpus generators specifically must be scanned -- they write committed files."""
    scanned = {p.name for p in _python_files()}
    generators = {p.name for p in (REPO / "benchmarks" / "data").glob("gen_*.py")}
    assert generators, "expected gen_*.py corpus generators under benchmarks/data"
    assert generators <= scanned, f"generators not scanned: {sorted(generators - scanned)}"


def test_scan_actually_covered_the_library() -> None:
    """A guard that scanned nothing passes vacuously -- assert it had something to scan."""
    files = _python_files()
    assert len(files) > 20, f"expected the library to be scanned, found {len(files)} files"

    with_sets = [
        p for p in files if _module_level_set_names(ast.parse(p.read_text(encoding="utf-8")))
    ]
    assert len(with_sets) >= 5, (
        "expected several modules to define module-level set constants; "
        f"found {len(with_sets)} -- the detector may have stopped recognizing them"
    )
