"""
Destructive file-deletion spellings must classify as a write, not as a read.

`EffectBoundary` recognized `delete` and `remove` as file-mutating verbs and `unlink`/`rmdir` as
standalone file writes, then stopped. Every other spelling of "destroy this file" was in no table
at all -- not `_FILE_WRITE_STRONG`, not `_FILE_MUTATE_VERBS`, and (matching is by exact token, not
by stem) not reachable from `rmdir`. Such a name fell to the step-4 READ fallback, the
lowest-severity class in `_SEVERITY`.

The symptom was a severity inversion between two names for one effect. On the base commit, with an
UNTRUSTED path as the argument:

    delete_file  -> FILE_WRITE, preview() = NEEDS_APPROVAL, no commit token
    rm_file      -> READ,       preview() = ALLOW, with a usable commit token

Same noun, same effect, opposite verdicts -- decided only by which synonym the tool author chose.
`rm_rf`, `rmtree`, `shred_file`, `wipe_file`, `destroy_file`, `nuke_path`, `prune_files` and
`clean_dir` all previewed ALLOW the same way.

Two mechanisms produced that one symptom, which is why the fix touches two tables:

1. **`rm` and its spellings name no object.** `rm`, `rm_rf` and `rmtree` carry no file noun
   because the object is implicit, so a noun requirement would leave them at the READ fallback.
   They join `_FILE_WRITE_STRONG`, which needs no noun. This is safe precisely because `rm` has no
   benign homograph -- it is only ever the POSIX remove. Token matching is exact, so the stem does
   not leak into `alarm_file`, `confirm_file` or `format_document`, pinned below.

2. **Destructive synonyms of `delete` were absent entirely.** `erase`, `wipe`, `destroy`, `shred`,
   `prune`, `discard`, `clobber`, `nuke`, `clean`, `clear` and `empty` join `_FILE_MUTATE_VERBS`
   rather than `_FILE_WRITE_STRONG`, because each has a benign non-file sense (`clean_build`,
   `prune_branches`, `clear_cache`, `destroy_session`). Requiring a file noun keeps those out:
   without one they fall through to the NETWORK branch with the rest of `_FILE_MUTATE_VERBS` --
   still a write, never a read.

This is the same root cause as `test_effect_boundary_interpreter_tokens.py`: a lookup whose MISS
means a LOWER severity class, so every spelling absent from the table is silently exempt.
"""

import pytest

from jataayu.guards.effect_boundary import EffectBoundary, EffectClass, Provenance, Value

# --- Mechanism 1: `rm` spellings, which carry no file noun ----------------------------------

RM_SPELLINGS = ["rm", "rm_rf", "rmtree", "rm_file", "rm_path", "unlink_file"]


@pytest.mark.parametrize("tool_name", RM_SPELLINGS)
def test_rm_spellings_are_file_writes(tool_name: str) -> None:
    """`rm` in any spelling is a file write even with no file noun in the name."""
    assert EffectBoundary().classify(tool_name) is EffectClass.FILE_WRITE


# --- Mechanism 2: destructive synonyms, which require a file noun ---------------------------

DESTRUCTIVE_WITH_NOUN = [
    "erase_file",
    "wipe_file",
    "destroy_file",
    "shred_file",
    "prune_files",
    "discard_file",
    "clobber_file",
    "nuke_path",
    "clean_dir",
    "clear_dir",
    "empty_dir",
]


@pytest.mark.parametrize("tool_name", DESTRUCTIVE_WITH_NOUN)
def test_destructive_verb_with_file_noun_is_a_file_write(tool_name: str) -> None:
    """A destructive verb applied to a file noun is FILE_WRITE, not READ."""
    assert EffectBoundary().classify(tool_name) is EffectClass.FILE_WRITE


# A destructive verb with no file noun is a write of something that is not a file. It must not be
# a READ; it lands on NETWORK with the rest of _FILE_MUTATE_VERBS. This pins the fall-through so
# the "needs a noun" rule cannot be mistaken for "is exempt".
NON_FILE_SENSE = [
    "clean_build",
    "prune_branches",
    "clear_cache",
    "clear_queue",
    "empty_queue",
    "destroy_session",
    "wipe_device",
    "erase_disk",
    "nuke_database",
]


@pytest.mark.parametrize("tool_name", NON_FILE_SENSE)
def test_destructive_verb_without_file_noun_is_still_not_a_read(tool_name: str) -> None:
    """Destroying a non-file is still a write; it just is not a FILE_WRITE."""
    cls = EffectBoundary().classify(tool_name)
    assert cls is not EffectClass.READ
    assert cls is EffectClass.NETWORK


# --- The severity inversion, end to end -----------------------------------------------------


def test_rm_file_and_delete_file_agree() -> None:
    """Two names for one effect must not get opposite verdicts.

    This is the defect in one assertion: on the base commit `delete_file` needed approval and
    `rm_file` returned ALLOW with a usable commit token for the same untrusted path.
    """
    boundary = EffectBoundary()
    assert boundary.classify("rm_file") is boundary.classify("delete_file")


@pytest.mark.parametrize("tool_name", ["rm_file", "rm_rf", "shred_file", "nuke_path"])
def test_destructive_delete_of_untrusted_path_is_not_auto_allowed(tool_name: str) -> None:
    """preview() must not hand back a commit token for a destructive op on untrusted input."""
    params = {"path": "~/.ssh/id_rsa"}
    values = [Value("~/.ssh/id_rsa", Provenance.UNTRUSTED)]

    result = EffectBoundary().preview(tool_name, params, values)

    assert result.decision is not EffectClass.READ
    assert getattr(result, "commit_token", None) is None


# --- Reads must stay reads ------------------------------------------------------------------

# Genuine reads, including names that merely MENTION a destructive verb. A read misreported as a
# write is a false deny, so these matter as much as the denials above.
BENIGN_READS = [
    "read_file",
    "list_files",
    "stat_file",
    "hash_file",
    "diff_files",
    "count_files",
    "file_exists",
    "preview_file",
    "find_file",
    "search_files",
    "list_deleted_files",
    "find_purged_files",
    "count_removed_files",
    "get_file_deletion_log",
    "view_shredded_documents",
    "preview_file_cleanup",
    # Exact-token matching: the `rm` stem must not leak into unrelated words.
    "alarm_file",
    "form_file",
    "confirm_file",
    "format_document",
    "normalize_path",
]


@pytest.mark.parametrize("tool_name", BENIGN_READS)
def test_benign_reads_stay_reads(tool_name: str) -> None:
    assert EffectBoundary().classify(tool_name) is EffectClass.READ


# --- Deliberate non-fixes, pinned so they are not silently lost -----------------------------


@pytest.mark.xfail(
    strict=True,
    reason=(
        "`purge` and `trash` are deliberately NOT in _FILE_MUTATE_VERBS. Both are also common "
        "nouns -- `trash` names a location, `purge` an event -- and admitting them promoted the "
        "read-only `search_trash_files` and `file_purge_history` to FILE_WRITE. A read "
        "misreported as a write is a false deny, so the ambiguous pair is left out; "
        "`delete`/`remove`/`erase` already cover the real verb. Remove this xfail only together "
        "with a rule that distinguishes the verb sense from the noun sense."
    ),
)
@pytest.mark.parametrize("tool_name", ["purge_file", "trash_file"])
def test_ambiguous_noun_verbs_are_not_classified(tool_name: str) -> None:
    assert EffectBoundary().classify(tool_name) is EffectClass.FILE_WRITE
