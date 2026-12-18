"""A duplicate mapping key in a policy file silently dropped the earlier value.

`from_dir()` logs a WARNING when one file replaces another file's agent entry, on the
stated principle that a complete replacement is never silent. The identical replacement
written inside a *single* file was entirely silent: YAML (and the JSON fallback) resolve
a repeated key by last-wins, so

    agents:
      prod:
        forbidden_capabilities: [exec]
      prod:
        mode: observe

parsed clean and produced an agent with no forbidden capabilities. Nothing in the loaded
Policy recorded that a line had been discarded. Measured on the base commit: 7 of 8
duplicate shapes silently dropped a security setting; the 8th raised only because its
surviving value happened to be an unsupported version number.

The fix refuses a duplicate key at parse time, for both the YAML and JSON paths. These
tests assert the *behaviour* (the load raises, naming the key) rather than the loader
class, so re-admitting last-wins through any route fails by name.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from jataayu.config.policy import PolicyLoader

# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------


def _write(tmp_path: Path, body: str, name: str = "policy.yml") -> Path:
    path = tmp_path / name
    path.write_text(body)
    return path


def _load(tmp_path: Path, body: str):
    return PolicyLoader.from_file(_write(tmp_path, body))


# --------------------------------------------------------------------------------------
# The defect: every duplicate shape that silently dropped a security setting
# --------------------------------------------------------------------------------------

# (label, yaml body) — each of these parsed clean on the base commit, keeping only the
# last value. The comment on each names the setting that went missing.
DUPLICATE_SHAPES = [
    pytest.param(
        "version: 1\n"
        "agents:\n"
        "  prod:\n"
        "    forbidden_capabilities: [exec, shell]\n"
        "  prod:\n"
        "    mode: observe\n",
        "prod",
        id="agent-key-twice-drops-whole-entry",
    ),
    pytest.param(
        "version: 1\n"
        "agents:\n"
        "  prod:\n"
        "    forbidden_capabilities: [exec]\n"
        "    forbidden_capabilities: []\n",
        "forbidden_capabilities",
        id="forbidden-capabilities-twice-drops-the-ban",
    ),
    pytest.param(
        "version: 1\nagents:\n  prod:\n    mode: enforce\n    mode: observe\n",
        "mode",
        id="mode-twice-downgrades-enforce-to-observe",
    ),
    pytest.param(
        "version: 1\nagents:\n  prod:\n    tool_effects: {bash: shell}\n    tool_effects: {}\n",
        "tool_effects",
        id="tool-effects-twice-drops-the-effect-map",
    ),
    pytest.param(
        "version: 1\ndefaults:\n  protected_names: [Alice]\ndefaults:\n  protected_names: []\n",
        "defaults",
        id="defaults-block-twice",
    ),
    pytest.param(
        "version: 1\ndefaults:\n  protected_names: [Alice, Bob]\n  protected_names: []\n",
        "protected_names",
        id="protected-names-twice-drops-the-names",
    ),
    pytest.param(
        "version: 1\n"
        "agents:\n"
        "  prod:\n"
        "    forbidden_capabilities: [exec]\n"
        "agents:\n"
        "  dev:\n"
        "    mode: observe\n",
        "agents",
        id="agents-block-twice-drops-every-agent-in-the-first",
    ),
    pytest.param(
        "version: 1\nversion: 1\nagents:\n  prod: {mode: enforce}\n",
        "version",
        id="version-twice",
    ),
]


@pytest.mark.parametrize("body,expected_key", DUPLICATE_SHAPES)
def test_duplicate_key_raises_naming_the_key(tmp_path, body, expected_key):
    """A repeated key raises, and the message names it so the line can be found."""
    with pytest.raises(ValueError) as excinfo:
        _load(tmp_path, body)
    message = str(excinfo.value)
    assert repr(expected_key) in message, message
    assert "more than once" in message, message


@pytest.mark.parametrize("body,expected_key", DUPLICATE_SHAPES)
def test_duplicate_key_message_names_the_file(tmp_path, body, expected_key):
    """The operator needs to know *which* file to edit, not just which key."""
    with pytest.raises(ValueError) as excinfo:
        _load(tmp_path, body)
    assert "policy.yml" in str(excinfo.value)


def test_duplicate_message_explains_the_consequence(tmp_path):
    """The message says a value was going to be dropped — not just 'invalid YAML'.

    An operator who only reads "duplicate key" may assume it is a style complaint and
    delete whichever line is convenient. The earlier line is the one carrying the
    setting that would have been lost.
    """
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\nagents:\n  prod:\n    mode: enforce\n    mode: observe\n",
        )
    message = str(excinfo.value)
    assert "last value" in message
    assert "without warning" in message


def test_duplicate_in_from_dir_also_raises(tmp_path):
    """from_dir() shares _load_yaml, so the directory entry point is covered too."""
    (tmp_path / "00-base.yml").write_text("version: 1\ndefaults:\n  protected_names: [Alice]\n")
    (tmp_path / "01-prod.yml").write_text(
        "version: 1\nagents:\n  prod:\n    mode: enforce\n    mode: observe\n"
    )
    with pytest.raises(ValueError) as excinfo:
        PolicyLoader.from_dir(tmp_path)
    assert "01-prod.yml" in str(excinfo.value)
    assert "'mode'" in str(excinfo.value)


def test_duplicate_raises_before_any_policy_is_returned(tmp_path):
    """Fail closed: no Policy object is produced from a file with a dropped line."""
    path = _write(
        tmp_path,
        "version: 1\nagents:\n  prod:\n    forbidden_capabilities: [exec]\n  prod:\n    mode: observe\n",
    )
    with pytest.raises(ValueError):
        PolicyLoader.from_file(path)


# --------------------------------------------------------------------------------------
# Negative controls — these all load on the base commit and must keep loading
# --------------------------------------------------------------------------------------

VALID_POLICIES = [
    pytest.param(
        "version: 1\nagents:\n  a:\n    mode: enforce\n  b:\n    mode: observe\n",
        id="same-key-in-different-agents",
    ),
    pytest.param(
        "version: 1\ndefaults:\n  mode: enforce\nagents:\n  a:\n    mode: observe\n",
        id="same-key-at-different-nesting-levels",
    ),
    pytest.param(
        "version: 1\n"
        "defaults:\n"
        "  protected_names: &names [Alice]\n"
        "agents:\n"
        "  a:\n"
        "    protected_names: *names\n",
        id="anchor-and-alias-reuse",
    ),
    pytest.param(
        "version: 1\ndefaults:\n  protected_names: [Alice, Alice, Bob]\n",
        id="repeated-list-items-are-not-keys",
    ),
    pytest.param(
        "version: 1\n"
        "agents:\n"
        "  a:\n"
        "    tool_effects: {bash: shell}\n"
        "  b:\n"
        "    tool_effects: {bash: shell}\n",
        id="same-tool-mapped-in-two-agents",
    ),
    pytest.param("", id="empty-file"),
    pytest.param(
        "version: 1\nagents: {a: {mode: enforce}, b: {mode: observe}}\n",
        id="flow-mapping-with-distinct-keys",
    ),
]


@pytest.mark.parametrize("body", VALID_POLICIES)
def test_valid_policies_still_load(tmp_path, body):
    """No false positives: a key repeated in a *different* block is not a duplicate."""
    assert _load(tmp_path, body) is not None


def test_shipped_example_policy_still_loads():
    """The repo's own example file is the realistic regression check."""
    example = Path(__file__).resolve().parent.parent / "examples" / "jataayu-policy.example.yml"
    if not example.exists():  # pragma: no cover - layout guard
        pytest.skip("example policy not present in this checkout")
    assert PolicyLoader.from_file(example) is not None


# --------------------------------------------------------------------------------------
# Merge keys — the feature the first draft of this fix broke
# --------------------------------------------------------------------------------------


def test_merge_key_overlay_still_works(tmp_path):
    """`<<: *base` plus an explicit override is the normal use and must keep working.

    After flatten_mapping() the override and the merged-in value are two pairs with the
    same key, so a duplicate check placed after the flatten rejects it. The check runs
    on the node's own keys instead, skipping the `<<` pairs.
    """
    policy = _load(
        tmp_path,
        "version: 1\n"
        "agents:\n"
        "  base: &base\n"
        "    mode: enforce\n"
        "    forbidden_capabilities: [exec]\n"
        "  prod:\n"
        "    <<: *base\n"
        "    mode: observe\n",
    )
    prod = policy.get_agent_policy("prod")
    # YAML semantics: the explicit key wins, the un-overridden one is inherited.
    assert prod.mode == "observe"
    assert prod.forbidden_capabilities == ["exec"]


def test_merge_key_without_override_inherits(tmp_path):
    policy = _load(
        tmp_path,
        "version: 1\n"
        "agents:\n"
        "  base: &base\n"
        "    mode: enforce\n"
        "    forbidden_capabilities: [exec]\n"
        "  prod:\n"
        "    <<: *base\n",
    )
    prod = policy.get_agent_policy("prod")
    assert prod.mode == "enforce"
    assert prod.forbidden_capabilities == ["exec"]


def test_duplicate_alongside_a_merge_key_still_raises(tmp_path):
    """Skipping `<<` must not open a hole: a real duplicate in the same block raises."""
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\n"
            "agents:\n"
            "  base: &base\n"
            "    mode: enforce\n"
            "  prod:\n"
            "    <<: *base\n"
            "    mode: observe\n"
            "    mode: enforce\n",
        )
    assert "'mode'" in str(excinfo.value)


# --------------------------------------------------------------------------------------
# Structural guards — so the check cannot be narrowed back silently
# --------------------------------------------------------------------------------------


def test_json_fallback_path_rejects_duplicates_too(tmp_path):
    """The PyYAML-less path used json.load(), which is last-wins in exactly the same way.

    Exercised through the hook directly: the fallback only runs when PyYAML is absent,
    which cannot be arranged here without unloading an installed module.
    """
    from jataayu.config.policy import _no_duplicate_pairs

    pairs = json.JSONDecoder(object_pairs_hook=lambda p: p).decode('{"mode": "enforce"}')
    assert _no_duplicate_pairs(pairs) == {"mode": "enforce"}

    with pytest.raises(ValueError) as excinfo:
        _no_duplicate_pairs([("mode", "enforce"), ("mode", "observe")])
    assert "'mode'" in str(excinfo.value)


def test_quoted_and_bare_spelling_of_one_key_is_a_duplicate(tmp_path):
    """`prod:` and `'prod':` are the same key — quoting does not make it a new one."""
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\nagents:\n  prod: {mode: enforce}\n  'prod': {mode: observe}\n",
        )
    assert "'prod'" in str(excinfo.value)


def test_duplicate_detection_survives_a_deeply_nested_block(tmp_path):
    """The check runs at every mapping level, not only the top one."""
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\n"
            "agents:\n"
            "  prod:\n"
            "    tool_effects:\n"
            "      bash: shell\n"
            "      bash: read\n",
        )
    assert "'bash'" in str(excinfo.value)


def test_cross_file_agent_replacement_still_only_warns(tmp_path, caplog):
    """The documented overlay pattern is unchanged — a *file* boundary still warns.

    This is the premise the fix rests on: within one file there is no overlay pattern a
    duplicate could express, so it raises; across files there is, so it warns. If this
    ever starts raising, the two cases have been conflated.
    """
    (tmp_path / "00-a.yml").write_text(
        "version: 1\nagents:\n  prod:\n    forbidden_capabilities: [exec]\n"
    )
    (tmp_path / "01-b.yml").write_text("version: 1\nagents:\n  prod:\n    mode: observe\n")
    with caplog.at_level("WARNING", logger="jataayu.config.policy"):
        policy = PolicyLoader.from_dir(tmp_path)
    assert policy.get_agent_policy("prod").mode == "observe"
    assert any("multiple files" in record.getMessage() for record in caplog.records)


# --------------------------------------------------------------------------------------
# Inside a merge operand: the same silence, one level down
# --------------------------------------------------------------------------------------
#
# The check above runs on a mapping's own keys and skips the `<<` pairs, so the normal
# overlay keeps working. But flatten_mapping() copies an operand's pairs into the parent
# WITHOUT ever constructing the operand, so construct_mapping() is never called on it and
# a key repeated inside it was never seen — the exact silent drop this module exists to
# stop, surviving inside the construct added to stop it. "Skip the `<<` pair" has to mean
# "do not pool the operand's keys with the parent's", not "do not look inside it".


def test_duplicate_inside_an_inline_merge_operand_raises(tmp_path):
    """`<<: {k: [exec], k: []}` dropped the ban and loaded clean."""
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\n"
            "agents:\n"
            "  prod:\n"
            "    <<: {forbidden_capabilities: [exec], forbidden_capabilities: []}\n",
        )
    assert "'forbidden_capabilities'" in str(excinfo.value)


def test_duplicate_inside_an_anchored_merge_operand_raises(tmp_path):
    """Same drop when the operand is an anchor defined elsewhere in the file."""
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\n"
            "agents:\n"
            "  base: &base\n"
            "    forbidden_capabilities: [exec]\n"
            "    forbidden_capabilities: []\n"
            "  prod:\n"
            "    <<: *base\n",
        )
    assert "'forbidden_capabilities'" in str(excinfo.value)


def test_duplicate_inside_one_operand_of_a_merge_sequence_raises(tmp_path):
    """`<<: [*a, *b]` is a sequence of mappings; every member is a human-written block."""
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\n"
            "agents:\n"
            "  a: &a\n"
            "    mode: enforce\n"
            "  b: &b\n"
            "    forbidden_capabilities: [exec]\n"
            "    forbidden_capabilities: []\n"
            "  prod:\n"
            "    <<: [*a, *b]\n",
        )
    assert "'forbidden_capabilities'" in str(excinfo.value)


def test_merge_sequence_with_an_override_still_works(tmp_path):
    """The widened check must not start rejecting a multi-source overlay.

    This is the false-positive guard for the three tests above: descending into each
    operand must not pool its keys with the parent's, or the normal `<<: [*a, *b]` plus
    an explicit override becomes a parse error.
    """
    policy = _load(
        tmp_path,
        "version: 1\n"
        "agents:\n"
        "  a: &a\n"
        "    mode: enforce\n"
        "  b: &b\n"
        "    forbidden_capabilities: [exec]\n"
        "  prod:\n"
        "    <<: [*a, *b]\n"
        "    mode: observe\n",
    )
    prod = policy.get_agent_policy("prod")
    assert prod.mode == "observe"
    assert prod.forbidden_capabilities == ["exec"]


# --------------------------------------------------------------------------------------
# The `=` key: a tag the check has to normalize because it runs before the flatten
# --------------------------------------------------------------------------------------
#
# PyYAML resolves a bare `=` to tag:yaml.org,2002:value, which SafeConstructor has no
# constructor for; flatten_mapping() is what rewrites the tag to a plain string. Checking
# before the flatten means construct_object() meets the raw tag and raises — so a policy
# naming a tool `=` stopped loading at all. That is a parse error standing in for a
# duplicate, which is a worse failure than the one being fixed.


def test_bare_equals_key_still_loads(tmp_path):
    policy = _load(
        tmp_path,
        "version: 1\nagents:\n  prod:\n    tool_effects: {=: shell}\n",
    )
    assert policy.get_agent_policy("prod").tool_effects == {"=": "shell"}


def test_bare_equals_written_twice_is_still_a_duplicate(tmp_path):
    """Normalizing the tag must not exempt the key from the check."""
    with pytest.raises(ValueError) as excinfo:
        _load(
            tmp_path,
            "version: 1\nagents:\n  prod:\n    tool_effects: {=: shell, =: write}\n",
        )
    assert "'='" in str(excinfo.value)
