# Contributing

## Setup

```bash
pip install -e ".[dev]"
pytest -q          # ~1,070 tests, ~16s, no network or GPU required
ruff check jataayu tests examples demo benchmarks training
ruff format --check jataayu tests examples demo benchmarks training
python examples/quickstart.py   # the README's Quick Start, executable and self-asserting
```

All four run in CI on Python 3.10 / 3.11 / 3.12.

### Verifying in a git worktree

`pip install -e` records an editable finder that hard-codes the checkout it was run from. If you
reproduce something in a `git worktree` (the right way to answer "is this mine, or was `main`
already broken?"), that finder can resolve `jataayu.*` back to the *original* checkout — whatever
branch it happens to be sitting on — instead of the tree you are testing.

Plain `python` and `pytest` are fine: the current directory takes precedence. **`python -I` is
not.** `-I` implies `-P`/`-E`, which removes the script directory and the current directory from
`sys.path`, leaving the editable install to win:

| run from a worktree | `jataayu.guards.inbound` resolves to |
|---|---|
| `python -c` / `pytest` | the worktree |
| `python -I -c` | the checkout `pip install -e` was run from |

The failure is silent, and it is not uniform across the tree. Only installed packages are
redirected; a top-level directory that is *not* one (`utils/`, `benchmarks/`) is not on the path at
all under `-I` and fails to import outright. So a probe that touches both either dies on the
unpackaged import or — once a `sys.path` entry is added by hand to get past that — reads `utils/`
from the worktree while everything importing `jataayu.*` silently comes from the other checkout.
That result looks coherent and describes no single commit.

So assert the path before trusting a probe:

```python
import jataayu.guards.inbound as m
assert m.__file__.startswith(WORKTREE), m.__file__
```

If you want isolation from `$PYTHONPATH` and user site-packages without losing the worktree, use
`python -E -s` rather than `python -I`. To test a worktree under `-I`, reinstall into it or set
`PYTHONPATH` explicitly.

## Where things live

| Path | What |
|------|------|
| `jataayu/` | The package. `core/` is primitives (effect boundary, taint, audit); `guards/` are the layers built on them. |
| `tests/` | Unit suite. Fast, offline, deterministic. |
| `examples/` | User-facing, runnable. `quickstart.py` asserts everything the README's Quick Start teaches, and CI runs it — change a documented behavior and it fails there. Keep it out of `tests/`: it is written to be read. |
| `benchmarks/` | Scores the library against *external* datasets. Slow, may need network or a GPU. Not part of CI. |
| `demo/` | The HuggingFace Space source. |
| `training/` | Detector training pipelines. |

The distinction between `tests/` and `benchmarks/` is load-bearing: a test asserts a fixed
behavior and fails; a benchmark reports a number and is read by a human.

## What a good change looks like

**The guarantee lives at the effect boundary, not in the detector.** Patches that improve the
regex tier are welcome, but the project's claim is that action authorization is what holds when
detection fails. A change that makes the detector look better while weakening the boundary is
going the wrong way.

**Bring a measurement, not an assertion.** If you claim a change improves detection, run the
relevant benchmark before and after and put both numbers in the PR. `benchmarks/README.md`
explains how. Numbers without a committed dataset and a runnable command are not reviewable.

**Say what the change does *not* cover.** The most useful part of a security patch is often its
stated limits. This repo documents its own failures (see the over-defense section in
`README.md`) — write in that register.

## Evaluation changes

Two rules, both learned the hard way:

1. **Do not reimplement a scorer.** If a canonical implementation exists, import it. Training and
   evaluation must compute the same thing or the numbers drift silently.
2. **Do not select on a single metric.** Recall at a fixed FPR rewards a model that keys on
   trigger words. Counterfactual paired accuracy is what penalises that shortcut. A checkpoint
   that wins on one and loses on the other is not an improvement.

If you add a benchmark, it needs a committed dataset (or a deterministic generator), a single
command that reproduces the result, and output in the same JSON shape as its neighbours.

## Reporting a vulnerability

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Style

Ruff is the only required style tool: use `ruff check ...` for linting and `ruff format ...` for formatting. There is no separate style guide. Match the surrounding code. Comments
should explain *why*, not restate the line — the existing source is the reference for the level
of comment the project expects.
