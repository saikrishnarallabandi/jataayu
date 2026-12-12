"""The results spine: one append-only row per run, in `RESULTS.jsonl` at the repo root.

WHY THIS EXISTS. A survey of every result file tracked in this repo (45 of them, across
`benchmarks/results/` and `training/injection_adapter/eval/results/`) found that **36 carry no
provenance at all** — no timestamp, no commit, no record of what produced them. Exactly one
records when it was generated; two more carry a timestamp only in their filename. So today the
question "is this number current, and what code produced it?" is unanswerable without archaeology,
and it has already cost real retractions: effect-boundary-v2's 83.9->98.2% turned out to be a fit
artifact, and a delimiter result reported as a headline did not replicate.

WHAT IT DOES NOT DO. It does not normalise metrics. The same survey found no common schema — the
most frequent key (`latency_ms`) appears in 16 of 44 files, `benchmark` in 13, `dataset` in 14 —
because a latency percentile, an ROC-AUC and an unrecognized-rate are not the same shape and
should not be forced into one. `metrics` is therefore a free-form dict, and `artifact` points at
the full result file. The spine carries IDENTITY and PROVENANCE; the artifact carries the numbers.

STALENESS IS THE POINT. Each row records the paths whose content defines the run (`steps`) and a
hash over them. A row whose code has changed since it ran is STALE, and the leaderboard says so
instead of presenting it as current. Recording `steps` per row, rather than hashing a fixed
directory, is what lets this survive the move to `recipes/<topic>/` — the paths change, the
mechanism does not.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS = REPO_ROOT / "RESULTS.jsonl"

#: A row that was written by a runner and carries its own provenance.
RECORDED = "recorded"
#: A row backfilled from a result file that predates the spine. Its `steps` are not known, so its
#: staleness is NOT computable — it is never reported as current, and never as stale either.
UNATTRIBUTED = "unattributed"

REQUIRED = ("run_id", "topic", "recipe", "task", "metrics", "provenance", "created_utc")


def utc_now() -> str:
    """ISO-8601 Z. Storage is always UTC; only human-facing output converts."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_id(recipe: str, task: str, when: str | None = None) -> str:
    """`<recipe>-<task>-<compact UTC>-<nonce>`, extending the result-filename convention.

    The timestamp alone is NOT unique. `utc_now()` is second-granular, and two runs of the same
    recipe and task inside one second are ordinary — a sweep over tasks, a retry, a parametrised
    harness. Both rows then land in the append-only ledger under one id, and any consumer that
    keys or dedupes by `run_id` silently drops a real result. The timestamp stays leading so the
    id still sorts chronologically and still reads like the filenames it mirrors; the nonce only
    breaks ties within the second.
    """
    stamp = (when or utc_now()).replace("-", "").replace(":", "")
    return f"{recipe}-{task}-{stamp}-{uuid.uuid4().hex[:8]}"


#: Hashed in place of a step path that resolves outside the repo root. A row carrying one is
#: never reported as current: `status()` calls it stale with an explicit reason.
ESCAPED = b"\0ESCAPED\0"

#: Directory names skipped when hashing a DIRECTORY step. These hold artefacts that running the
#: step produces, so counting them would make the fingerprint a function of having run: import a
#: module under a recipe directory once and CPython writes `__pycache__` into it, changing the
#: hash and staling the row that the run just recorded. Every directory step would then read as
#: stale from its second run on, and a staleness signal that fires on everything carries nothing.
#: Scoped to *discovery inside a directory* — a path the row names explicitly is always hashed.
GENERATED_DIRS = frozenset({"__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"})


def _is_generated(p: Path, step_root: Path) -> bool:
    """True if `p` sits under a generated-artefact directory somewhere below `step_root`."""
    return any(part in GENERATED_DIRS for part in p.relative_to(step_root).parts)


def _contained(rel, root: Path) -> Path | None:
    """`root / rel` if it resolves inside `root`, else None.

    A step path is DATA — it arrives from a JSONL row that any runner, or anything that can append
    to `RESULTS.jsonl`, may have written. Two ways it escapes: an absolute path, which pathlib's
    `/` adopts wholesale and silently discards `root`; and `..` segments, which walk out. Either
    one would otherwise reach `read_bytes()` below and turn the leaderboard into a file-read
    primitive that runs in CI. Resolving first and comparing against the resolved root catches
    both, and symlinks pointing out, in one check.
    """
    try:
        p = (root / str(rel)).resolve()
    except (OSError, ValueError, RuntimeError):
        return None
    return p if p == root or root in p.parents else None


def _descended_escapes(rel, root: Path) -> list[str]:
    """Paths inside DIRECTORY step `rel` that resolve outside `root`, relative to `root`.

    Empty for a file step, for a missing path, and for a step that itself escapes — those are the
    step-level cases `_contained` already answers. This covers only what `steps_hash` reaches by
    walking a directory, so `status()` can name a row whose hash carries an `ESCAPED` sentinel
    instead of publishing it as `ok`.
    """
    p = _contained(rel, root)
    if p is None or not p.is_dir():
        return []
    out = []
    for q in sorted(p.rglob("*")):
        if not q.is_file() or _is_generated(q, p):
            continue
        try:
            under = q.relative_to(root)
        except ValueError:
            continue
        if _contained(under, root) is None:
            out.append(str(under))
    return out


def steps_hash(steps, root: Path | None = None) -> str:
    """sha256 over the CONTENT of each step path, order-independent.

    Missing paths hash as a sentinel rather than raising, so a row whose code was deleted or moved
    reads as stale instead of crashing the leaderboard. Directories hash over the files inside
    them, sorted, so a recipe directory can be named directly once recipes/ exists.

    A path that escapes `root` is hashed as a sentinel and never read. It is not an exception: a
    hostile row must not be able to crash the leaderboard either, and `status()` already has the
    vocabulary to report it.

    Inside a directory step, `GENERATED_DIRS` are skipped: their contents are produced BY the run,
    so hashing them would stale the row that the run just wrote. A step naming such a file
    directly is still hashed — the row said that file defines it.

    Containment is re-checked on every DESCENDED file, not just on the step. `_contained` is the
    single authority on what counts as out of root, and a directory step reaches files the step
    path itself cannot vouch for.
    """
    root = (root or REPO_ROOT).resolve()
    h = hashlib.sha256()
    for rel in sorted(steps, key=str):
        h.update(str(rel).encode())
        p = _contained(rel, root)
        if p is None:
            h.update(ESCAPED)
            continue
        if p.is_dir():
            files = sorted(q for q in p.rglob("*") if q.is_file() and not _is_generated(q, p))
        else:
            files = [p]
        for q in files:
            # Key on the path relative to `root`, never the absolute one: an absolute path embeds
            # the checkout location, so identical content would read as stale on another machine.
            h.update(str(q.relative_to(root)).encode())
            # Ask `_contained` about the FILE, not only about the step. rglob walks into a
            # directory step, so a symlink inside it can point outside the repo even though the
            # step resolves inside — and `read_bytes()` follows it. Guarding only the step left
            # exactly the file-read primitive `_contained` exists to close: named directly the
            # symlink is refused, reached by descending its parent it was read.
            if _contained(q.relative_to(root), root) is None:
                h.update(ESCAPED)
                continue
            h.update(q.read_bytes() if q.is_file() else b"\0MISSING\0")
    return "sha256:" + h.hexdigest()


def _git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, timeout=10
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def build_row(
    *,
    topic: str,
    recipe: str,
    task: str,
    metrics: dict,
    steps,
    model: str | None = None,
    artifact: str | None = None,
    when: str | None = None,
) -> dict:
    """Assemble a `recorded` row. Callers pass the paths that DEFINE the run as `steps`."""
    created = when or utc_now()
    steps = list(steps)
    return {
        "run_id": run_id(recipe, task, created),
        "topic": topic,
        "recipe": recipe,
        "task": task,
        "model": model,
        "metrics": metrics,
        "artifact": artifact,
        "steps": steps,
        "steps_hash": steps_hash(steps),
        "git_sha": _git("rev-parse", "HEAD"),
        "git_dirty": bool(_git("status", "--porcelain")),
        "created_utc": created,
        "provenance": RECORDED,
    }


def unattributed_row(*, topic: str, recipe: str, task: str, artifact: str, **kw) -> dict:
    """A row for a result file that predates the spine.

    It gets no `steps` and no `steps_hash` ON PURPOSE. Inventing a plausible producer for a file
    whose lineage is unknown is worse than recording the gap, because it converts an admitted
    unknown into an assertion nobody will re-check.
    """
    created = kw.pop("when", None) or utc_now()
    return {
        "run_id": run_id(recipe, task, created),
        "topic": topic,
        "recipe": recipe,
        "task": task,
        "model": kw.pop("model", None),
        "metrics": kw.pop("metrics", {}),
        "artifact": artifact,
        "steps": [],
        "steps_hash": None,
        "git_sha": None,
        "git_dirty": None,
        "created_utc": created,
        "provenance": UNATTRIBUTED,
    }


def _assert_jsonl(path: Path) -> None:
    """Raise unless `path` is absent, empty, or already valid JSONL.

    The ledger is append-only, and `append` opens in `"a"` — which creates whatever it is
    pointed at and never looks at the existing content. A runner that resolves its artifact
    path and its ledger path to the same file therefore truncates the ledger with a pretty-
    printed JSON document, appends one valid row after it, and exits 0 reporting success. Run
    from the repo root with `--out RESULTS.jsonl` that silently destroys the real provenance
    record: observed 1 valid line and 66 invalid ones, with no error anywhere.

    Checking the destination is a better guard than comparing the two paths in each runner.
    Path equality is only the common *cause*; the failure is "this is not a ledger", which also
    covers a symlink, a bind mount, a `~`-expansion collision and the next runner nobody has
    written yet. And it catches the collision in either order — the artifact may be written
    before or after the row, and a pre-write check on equal paths only catches one of those.

    Only the first invalid line is reported: a truncated ledger produces one error per line of
    the JSON document that replaced it, and 66 near-identical messages bury the one fact that
    matters.
    """
    if not path.exists():
        return
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            json.loads(line)
        except json.JSONDecodeError:
            raise ValueError(
                f"{path} is not a JSONL ledger (line {n} is not valid JSON); refusing to "
                f"append. A runner pointed its artifact and its ledger at the same file."
            ) from None


def assert_distinct_artifact(artifact: Path | str, ledger: Path | str | None = None) -> None:
    """Raise if the artifact path and the ledger path are the same file.

    Call this BEFORE writing the artifact. `_assert_jsonl` protects the ledger from the *append*,
    but the artifact write is the destructive half and it lands first: a runner that does
    `Path(args.out).write_text(...)` has already truncated the ledger by the time any append is
    attempted. Pointing `--out` at the repo's `RESULTS.jsonl` cost 67 insertions and 2 deletions
    with the append guard alone in place, so the two checks cover different halves of the same
    defect and both are load-bearing.

    `None` means the caller is using the default ledger, which the default artifact path never
    collides with; it is still compared, so a runner whose `--out` names RESULTS.jsonl is caught.

    Identity is `(st_dev, st_ino)`, not the resolved path. `Path.resolve()` collapses symlinks
    but **not** hard links: two hard-linked names share one inode while resolving to different
    strings, so a path comparison let `--out` destroy the ledger through a second name for it.
    Reproduced before this check existed: `same inode? True` / `resolve equal? False`, the guard
    passed, and the ledger read `{"overwritten": true}` afterwards. The inode pair catches hard
    links, symlinks and `~`-expansion collisions alike, because it asks the question the defect
    is actually about — "is this the ledger?" — rather than "is this spelled like the ledger?".

    Falls back to the resolved-path comparison when either side cannot be stat'd. The artifact
    normally does **not** exist yet (this is a pre-write check), and a non-existent path cannot
    be an alias for the ledger, so that branch is the ordinary case, not a weakening.
    """
    artifact_path = Path(artifact)
    ledger_path = Path(ledger) if ledger is not None else RESULTS
    target = ledger_path.resolve()

    try:
        artifact_id = artifact_path.stat()
        ledger_id = ledger_path.stat()
    except OSError:
        same_file = artifact_path.resolve() == target
    else:
        same_file = (artifact_id.st_dev, artifact_id.st_ino) == (
            ledger_id.st_dev,
            ledger_id.st_ino,
        )

    if same_file:
        raise ValueError(
            f"refusing to run: the artifact path and the results ledger are the same file "
            f"({target}). Writing the artifact would truncate the append-only provenance "
            f"ledger. Pass a different --out (or --results)."
        )


def append(row: dict, path: Path | None = None) -> dict:
    missing = [k for k in REQUIRED if k not in row]
    if missing:
        raise ValueError(f"row is missing required field(s): {missing}")
    path = path or RESULTS
    _assert_jsonl(path)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")
    return row


def archive_artifact(artifact: Path | str, run_id_: str) -> Path:
    """Copy `artifact` to an immutable, run-ID-specific sibling and return that path.

    WHY. `--out` defaults to one fixed path per runner, so a second default run overwrites the
    first run's result file in place. The row is not what loses the data — the row's summary
    metrics survive — but only the artifact carries the repeat count and the per-run
    distribution, and after a rerun both rows point at the *later* run's artifact. Row N then
    opens run N+1's numbers while still reading `ok`, because `status()` hashes the producing
    code, not the artifact: nothing in the spine notices that the file moved underneath the row.
    Measured on the real runner (two runs, `--repeat 2` then `--repeat 3`): row 1's artifact
    reported 3 repeats and row 1's state was `ok`.

    The copy is named for the `run_id` that will appear in the row, so the row and its artifact
    are bound by construction rather than by convention. `--out` keeps its meaning as the latest
    snapshot, so anything that reads the stable filename is unaffected.

    Refusing to clobber is deliberate. A `run_id` carries a UUID suffix, so a collision means the
    caller passed a `run_id` it did not get from `build_row` — reusing one archive for two runs
    would recreate exactly the defect this function exists to close, so it fails loudly instead.
    """
    artifact = Path(artifact)
    archive = artifact.with_name(f"{artifact.stem}.{run_id_}{artifact.suffix}")
    if archive.exists():
        raise ValueError(
            f"{archive} already exists; refusing to overwrite a run-specific archive. "
            f"run_id {run_id_!r} is not unique to this run."
        )
    archive.write_bytes(artifact.read_bytes())
    return archive


#: Ways the README names an artifact it publishes numbers from. Both forms are load-bearing and
#: neither subsumes the other: the latency and surface tables carry the producing command inline
#: with its `--out`, while the sink-overhead and normalization sections link the saved file as
#: prose (`([saved result](benchmarks/results/sink_overhead.json))`) and give the command without
#: an `--out` at all. A gate that knew only the command form was structurally blind to the second
#: group -- which is exactly how the sink-overhead table drifted for 140 days.
_CITATION_PATTERNS = (
    # `--out <path>` / `--out=<path>`, anywhere in a backticked reproduce command.
    re.compile(r"--out[=\s]+([\w./-]+\.json)"),
    # A markdown link to a result file: [saved result](benchmarks/results/x.json)
    re.compile(r"\]\(([\w./-]+\.json)\)"),
)


def readme_cited_artifacts(readme: Path | None = None) -> set[str]:
    """Repo-relative paths of every `.json` artifact the README cites.

    This is the set of files whose contents the README makes claims about. It is derived from the
    README rather than from a hand-maintained list on purpose: a list is a second place to forget,
    and the failure this guards against *is* forgetting.
    """
    readme = readme or (REPO_ROOT / "README.md")
    if not readme.exists():
        return set()
    text = readme.read_text(encoding="utf-8")
    # Exclude the generated leaderboard block: it lists every tracked artifact including
    # unattributed legacy rows whose numbers are withheld, not hand-cited README figures.
    text = re.sub(
        r"<!-- LEADERBOARD:START -->.*?<!-- LEADERBOARD:END -->",
        "",
        text,
        flags=re.DOTALL,
    )
    return {m.group(1) for pat in _CITATION_PATTERNS for m in pat.finditer(text)}


def warn_if_published_artifact_changed(
    artifact: Path | str,
    new_content: str | bytes,
    *,
    readme: Path | None = None,
    root: Path | None = None,
) -> str | None:
    """Return a warning if overwriting `artifact` would change a file the README publishes.

    WHY THIS EXISTS. `cbbaf7b` re-ran the sink-overhead benchmark, rewrote
    `benchmarks/results/sink_overhead.json` with slower numbers, and exited 0. The README kept
    publishing the previous run's figures, and the drift -- every cell understated, p99 by up to
    3.1x -- survived until a later audit read the two side by side. The same failure mode had
    already forced one table to be withdrawn. In both cases the run that invalidated the published
    number was the only moment anyone was looking at both the artifact and the README, and it said
    nothing.

    So the check is: the run is about to replace a file the README quotes, and the new bytes differ
    from the old. That is not an error -- re-running a benchmark is the correct thing to do, and
    numbers are *supposed* to move. It is a prompt to update the prose in the same change, which is
    the step that was missed. A runner that fails here would punish the measurement; one that warns
    puts the fact in front of the only person positioned to act on it.

    Returns None when there is nothing to say: the artifact is not cited, does not exist yet (a
    first run publishes nothing), or the new content is byte-identical (a confirming re-run).
    """
    root = (root or REPO_ROOT).resolve()
    path = Path(artifact)
    try:
        rel = str(path.resolve().relative_to(root))
    except ValueError:
        # Outside the repo: the README cannot be citing it.
        return None
    if rel not in readme_cited_artifacts(readme):
        return None
    if not path.exists():
        return None
    old = path.read_bytes()
    new = new_content.encode("utf-8") if isinstance(new_content, str) else new_content
    if old == new:
        return None
    return (
        f"{rel} is cited by README.md and its contents changed. Any figure the README quotes "
        f"from this file is now unverified -- update the README in the same change, or the "
        f"published number silently describes the previous run."
    )


def write_artifact(
    artifact: Path | str,
    content: str,
    *,
    readme: Path | None = None,
    root: Path | None = None,
    stream=None,
) -> str | None:
    """Write `content` to `artifact`, warning first if the README publishes what it replaces.

    One call so that every runner gets the check by construction instead of by remembering to ask.
    Returns the warning text (also printed to `stream`, default stderr) or None.
    """
    warning = warn_if_published_artifact_changed(artifact, content, readme=readme, root=root)
    if warning:
        print(f"[results] WARNING: {warning}", file=stream if stream is not None else sys.stderr)
    Path(artifact).write_text(content, encoding="utf-8")
    return warning


def load(path: Path | None = None) -> list[dict]:
    path = path or RESULTS
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def status(row: dict, root: Path | None = None) -> tuple[str, str]:
    """(state, reason) where state is 'ok', 'stale', or 'unattributed'.

    'unattributed' is deliberately NOT 'stale': the row's code is unknown, not known-changed.
    Collapsing the two would let a genuinely stale row hide among rows that were merely never
    instrumented.
    """
    if row.get("provenance") == UNATTRIBUTED:
        return UNATTRIBUTED, "row predates the spine; staleness is not computable"
    if not row.get("steps"):
        # A `recorded` row with no steps is NOT the same as one that predates the spine: a runner
        # claimed provenance and then recorded nothing to pin it to. Collapsing it into
        # 'unattributed' would let an instrumentation bug read as a known historical gap.
        return "stale", "row claims provenance but recorded no steps; runner is not instrumented"
    root = (root or REPO_ROOT).resolve()
    escaped = [str(s) for s in row["steps"] if _contained(s, root) is None]
    if escaped:
        return "stale", f"step path(s) resolve outside the repo: {', '.join(sorted(escaped))}"
    # A directory step can contain a file that escapes even when the step itself does not.
    # `steps_hash` hashes such a file as a sentinel, so the fingerprint no longer describes the
    # tree; reporting it stale here keeps the two from disagreeing about the same row.
    inner = sorted({e for s in row["steps"] for e in _descended_escapes(s, root)})
    if inner:
        return (
            "stale",
            f"path(s) inside a directory step resolve outside the repo: {', '.join(inner)}",
        )
    missing = [str(s) for s in row["steps"] if not (root / str(s)).exists()]
    if missing:
        return "stale", f"step path(s) no longer exist: {', '.join(sorted(missing))}"
    now = steps_hash(row["steps"], root)
    if now != row.get("steps_hash"):
        return "stale", "producing code changed since this run"
    return "ok", ""
