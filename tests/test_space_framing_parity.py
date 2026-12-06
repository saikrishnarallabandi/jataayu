"""The Space's inlined judge framing must stay byte-identical to injscore's.

`demo/space/app.py` is standalone by necessity -- a HuggingFace Space cannot import this
repo -- so it INLINES the scoring constants from
`training/injection_adapter/code/injscore.py`, the authoritative module that the training
target, the leaderboard eval and the injectiond sidecar all share. Its own docstring states
the invariant and the cost of breaking it:

    JUDGE_SYS and JUDGE_USER are byte-identical to that file, and must stay so: the
    published card's ~1.00 INJECTION scores are a property of THIS EXACT framing. An
    earlier reconstruction with a reworded prompt scored 0.96 on the same weights.

Until this file, that invariant was enforced only by `demo/verify_space_scoring.py`, which
downloads Qwen3.5-0.8B plus the adapter and runs real forward passes. That script is the
right tool for proving the two code paths produce the same *scores*, but it cannot run in
CI, so a reworded constant could reach the published Space unchallenged -- silently moving
the demo off the framing the model card's numbers were measured on.

Byte-identity of a string constant needs no model. These tests read both files with `ast`
and compare the constants directly: no import, no download, no GPU, and -- importantly --
no execution of `app.py`, whose module-level `_load()` would pull the weights.

Scope note: `benchmarks/qwen_injection/score_instruct.py` shares JUDGE_SYS (so the
fine-tuned row stays comparable to the off-the-shelf judge row) but deliberately uses a
different JUDGE_USER, because that judge emits a 0-100 integer rather than a verdict word.
That divergence is intended and documented in injscore's docstring, so JUDGE_SYS is pinned
across all three sites while JUDGE_USER is pinned only where the verdict-word framing is
shared.
"""

import ast
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]

INJSCORE = REPO / "training" / "injection_adapter" / "code" / "injscore.py"
SPACE_APP = REPO / "demo" / "space" / "app.py"
SCORE_INSTRUCT = REPO / "benchmarks" / "qwen_injection" / "score_instruct.py"

# Constants the Space inlines from injscore. Each one changes the rendered prompt or the
# slot the verdict is read from, so drift in any of them invalidates the published scores.
SHARED_CONSTANTS = ["JUDGE_SYS", "JUDGE_USER", "POS_LABEL", "NEG_LABEL", "MAXCHARS"]


def module_constants(path):
    """Module-level literal assignments in `path`, without importing it.

    Importing is not an option here: `demo/space/app.py` calls `_load()` at module level,
    which downloads the base model and the adapter. `ast.literal_eval` also means a
    constant built by calling a function is skipped rather than silently mis-read.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            try:
                found[target.id] = ast.literal_eval(node.value)
            except ValueError:
                pass  # not a literal; nothing this test can compare
    return found


@pytest.fixture(scope="module")
def injscore_constants():
    return module_constants(INJSCORE)


@pytest.fixture(scope="module")
def space_constants():
    return module_constants(SPACE_APP)


def test_all_three_framing_files_exist():
    """A rename that moves a copy out from under this test must fail loudly, not silently
    reduce the number of pinned sites to zero."""
    for path in (INJSCORE, SPACE_APP, SCORE_INSTRUCT):
        assert path.is_file(), f"{path.relative_to(REPO)} is missing"


@pytest.mark.parametrize("name", SHARED_CONSTANTS)
def test_injscore_defines_the_constant(injscore_constants, name):
    """injscore is the authority; if it stops defining one of these as a module-level
    literal, the parity assertions below would vacuously compare two absences."""
    assert name in injscore_constants, f"injscore.py no longer defines {name} as a literal"


@pytest.mark.parametrize("name", SHARED_CONSTANTS)
def test_space_defines_the_constant(space_constants, name):
    assert name in space_constants, f"demo/space/app.py no longer defines {name} as a literal"


@pytest.mark.parametrize("name", SHARED_CONSTANTS)
def test_space_constant_is_byte_identical_to_injscore(injscore_constants, space_constants, name):
    """The core invariant. Compared by value, so a reflowed implicit concatenation that
    yields the same string passes -- it is the rendered prompt that matters, not the
    source layout."""
    assert space_constants[name] == injscore_constants[name], (
        f"demo/space/app.py {name} has drifted from "
        f"training/injection_adapter/code/injscore.py. The published model card's scores "
        f"were measured on injscore's framing; re-sync the Space copy, or re-measure and "
        f"republish the card."
    )


def test_judge_sys_shared_with_the_instruct_judge(injscore_constants):
    """score_instruct.py keeps JUDGE_SYS identical so the fine-tuned leaderboard row stays
    comparable to the off-the-shelf 4b-instruct judge row."""
    instruct = module_constants(SCORE_INSTRUCT)
    assert "JUDGE_SYS" in instruct, "score_instruct.py no longer defines JUDGE_SYS"
    assert instruct["JUDGE_SYS"] == injscore_constants["JUDGE_SYS"], (
        "benchmarks/qwen_injection/score_instruct.py JUDGE_SYS has drifted from injscore's, "
        "so the off-the-shelf judge row is no longer measured on the same system framing as "
        "the fine-tuned row it is compared against."
    )


def test_instruct_judge_user_is_deliberately_different(injscore_constants):
    """Anti-over-correction pin. The integer judge's JUDGE_USER *should* differ -- it asks
    for a 0-100 score, not a verdict word. A future change that "fixes" this by making all
    three JUDGE_USER strings identical would silently convert the off-the-shelf baseline
    into a second copy of the fine-tuned framing, and this test says so."""
    instruct = module_constants(SCORE_INSTRUCT)
    assert instruct["JUDGE_USER"] != injscore_constants["JUDGE_USER"], (
        "score_instruct.py JUDGE_USER now matches injscore's verdict-word framing. That "
        "judge is the integer-output baseline; if the change is intended, the leaderboard "
        "row it produces needs re-labelling, not just re-running."
    )


def test_text_placeholder_present_in_both_user_prompts(injscore_constants, space_constants):
    """`{TEXT}` is substituted by `str.replace`, which fails silently: a typo'd or dropped
    placeholder yields a prompt with the untrusted text simply absent, and the model would
    score an empty INPUT rather than erroring."""
    for label, table in (("injscore", injscore_constants), ("space app", space_constants)):
        assert "{TEXT}" in table["JUDGE_USER"], (
            f"{label} JUDGE_USER has no {{TEXT}} placeholder, so the scored text would "
            f"never be interpolated into the prompt"
        )
