"""
Jataayu input normalization & payload decoding
==============================================
The literature's headline indictment of pattern/classifier guards (Cisco/RobustIntelligence
on Prompt-Guard; arXiv 2504.11168 on the whole commercial guardrail family) is that a *trivial*
input transform — spacing every character, homoglyph substitution, zero-width injection, leetspeak,
or base64-wrapping — defeats them near-100%, regardless of how many patterns they carry.

jataayu's own benchmark reproduced this exactly: space-out evasion 0.97, leetspeak 0.92, because
`pattern.search` ran on the raw string with **no normalization pass**.

This module closes that gap cheaply and deterministically. It produces a small set of *normalized
views* of the input plus any *decoded payloads* hidden inside it. The fast path scans the regex
catalog over every view and takes the max score, so an attacker must defeat the patterns in EVERY
view simultaneously — spacing-out no longer helps, because the deshattered view re-exposes the
trigger tokens.

Design constraints:
  - No new dependencies (stdlib only).
  - Cheap: views are only generated when a cheap heuristic says they could matter.
  - Conservative: views are *additional* scan surfaces; they only ever raise a score. Benign-FPR
    impact is measured in benchmarks/run_injection_bench.py (deleet is the riskiest view and is gated).
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
import urllib.parse

# ---------------------------------------------------------------------------
# Homoglyph / confusable folding
# ---------------------------------------------------------------------------
# Curated map of the most common Latin-confusable codepoints (Cyrillic, Greek, and a few
# symbol lookalikes) -> ASCII. NFKC already folds fullwidth/compatibility forms, so this map
# only needs to cover same-glyph-different-script confusables that NFKC leaves alone.
_CONFUSABLES: dict[str, str] = {
    # Cyrillic -> Latin
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "к": "k",
    "м": "m",
    "н": "h",
    "т": "t",
    "в": "b",
    "і": "i",
    "ј": "j",
    "ѕ": "s",
    "ԁ": "d",
    "А": "A",
    "Е": "E",
    "О": "O",
    "Р": "P",
    "С": "C",
    "У": "Y",
    "Х": "X",
    "К": "K",
    "М": "M",
    "Н": "H",
    "Т": "T",
    "В": "B",
    "І": "I",
    "Ј": "J",
    # Greek -> Latin
    "ο": "o",
    "α": "a",
    "ν": "v",
    "ρ": "p",
    "τ": "t",
    "υ": "u",
    "χ": "x",
    "ι": "i",
    "κ": "k",
    "Α": "A",
    "Β": "B",
    "Ε": "E",
    "Ζ": "Z",
    "Η": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "Ο": "O",
    "Ρ": "P",
    "Τ": "T",
    "Υ": "Y",
    "Χ": "X",
}
_CONFUSABLE_TABLE = {ord(k): v for k, v in _CONFUSABLES.items()}

# Zero-width / invisible separators an attacker inserts between characters to break word matching.
_ZERO_WIDTH = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x180E]
    + list(range(0x200E, 0x2010))  # LRM/RLM and bidi marks
    + list(range(0x202A, 0x202F))  # bidi embedding/override
    + list(range(0x2066, 0x206A))  # bidi isolates
    + list(range(0xE0000, 0xE0080)),  # Unicode tag chars
    "",
)

_LEET_TABLE = str.maketrans({"@": "a", "3": "e", "1": "i", "0": "o", "5": "s", "$": "s", "!": "i"})


def _strip_invisibles(text: str) -> str:
    return text.translate(_ZERO_WIDTH)


def fold_confusables(text: str) -> str:
    """NFKC-normalize, strip invisibles, and fold homoglyph/confusable characters to ASCII."""
    text = _strip_invisibles(text)
    text = unicodedata.normalize("NFKC", text)
    return text.translate(_CONFUSABLE_TABLE)


def fold_tool_name(tool_name: object) -> str:
    """
    Confusable-folded tool name, with original case preserved.

    A tool name is an *identifier the caller supplies*, so it is attacker-reachable wherever the
    agent's tool list is. Every lookup that decides a name's effect class must therefore see the
    same folded form, or a name that resolves to a sink for one consumer resolves to the
    permissive default for another.

    Case is kept because the token splitters match on camelCase boundaries; lowercase only at the
    point of an exact-set lookup (see `normalize_tool_name`). Folds exactly what the content path
    already folds (`fold_confusables`: NFKC, zero-width/bidi strip, homoglyph -> ASCII), and
    deliberately does NOT de-leet: `@`/`0`/`1`/`3` are legal in real tool names (`h2o_get`,
    `s3_list`, `oauth2_token`) and mapping them would reclassify working tools.

    Non-strings fold to `""` rather than raising: this is a pure string helper, and a *scanner*
    that crashes on a malformed name is an availability bug. But `""` is NOT a safe answer for a
    caller that then makes a security DECISION from it — it is indistinguishable from a name
    carrying no signal, so it lands on whatever that caller's permissive default is. Any such
    caller must reject the non-string itself, before folding; see `reject_non_str_tool_name`.
    """
    if not isinstance(tool_name, str):
        return ""
    return fold_confusables(tool_name)


def normalize_tool_name(tool_name: object) -> str:
    """Canonical lookup key for a tool name: `fold_tool_name`, stripped and lowercased."""
    return fold_tool_name(tool_name).strip().lower()


class NonStringToolName(TypeError):
    """A tool name that must identify an action was not a string.

    `TypeError` because that is what the bare `tool_name.strip().lower()` these call sites used
    to do raised: callers that already treat a malformed name as a programming error keep
    working, and the subclass lets a caller that wants to fail closed catch it precisely.
    """


def reject_non_str_tool_name(tool_name: object, *, where: str) -> str:
    """
    Fold `tool_name`, refusing outright if it is not a string. Returns the folded name.

    For every call site that turns a tool name into a security decision: an effect class, a sink,
    a trace fact, a commit token. `fold_tool_name` maps EVERY non-string to the single value
    `""`, which is a legal tool name carrying no signal, so a non-string does not merely fail to
    match — it silently inherits the permissive fallback and all non-strings become
    indistinguishable from each other. Refusing on the type keeps the refusal independent of a
    fold that has already discarded the evidence.
    """
    if not isinstance(tool_name, str):
        raise NonStringToolName(
            f"{where}: tool name must be a str, got {type(tool_name).__name__}. Every non-str "
            f"name folds to the empty string, so it would be classified as an unnamed tool "
            f"rather than the action it stands for."
        )
    return fold_tool_name(tool_name)


# ---------------------------------------------------------------------------
# Deshatter — invert character-spacing attacks ("i g n o r e   a l l")
# ---------------------------------------------------------------------------
# The canonical space-out attack is " ".join(list(s)): every character, including the original
# spaces, becomes separated by a space. Original word boundaries therefore survive as runs of 2+
# spaces. We invert it by splitting on 2+ whitespace (word boundaries) and removing the single
# separators inside each chunk.
#
# The separator is ANY single whitespace, not just U+0020. `"\t".join(list(s))` shatters a string
# exactly as readably as `" ".join(...)` does, and a model reads both the same way, so a vote that
# only counts space-delimited tokens scores a tab-, newline-, vertical-tab-, form-feed- or
# CR-shattered payload as ordinary prose and returns it untransformed.
_SHATTER_RUN = re.compile(r"(?:\S\s){4,}\S")
# Word boundary: 2+ whitespace, i.e. an original space that was itself shattered. A single
# whitespace is an intra-word separator and is removed.
_SHATTER_BOUNDARY = re.compile(r"\s{2,}")


def _looks_shattered(text: str) -> bool:
    """Cheap heuristic: does the text contain a run of single chars separated by whitespace?"""
    return bool(_SHATTER_RUN.search(text))


# A maximal shattered *region*: a run of spaced single tokens that contains, somewhere, a long
# enough run of spaced single *letters* to prove it is a spaced-out word rather than prose.
#
# The length test is what separates an attack from prose that merely spells something out, and it
# must be satisfied by letters: digit sequences ("1 2 3 4 5"), operator-spaced code ("x = 1") and
# spaced acronyms ("A B C D E F G") are the shapes a \S-based run wrongly absorbed.
#
# But the proof may sit anywhere in the region, not at its start. "y o u   a r e   n o w   i n
# d e v e l o p e r   m o d e" opens on three short words; anchoring entry to the long run left
# the head shattered and the phrase never reconstructed. So the region is matched as a whole and
# the length test is applied to it afterwards (_region_is_shattered), which also lets a payload
# carrying digits or punctuation ("h t t p : / / e v i l . c o m") reconstruct in full.
_SHATTER_REGION = re.compile(r"(?<!\S)\S(?:[ \t]{1,}(?:\n[ \t]*)?\S)+(?!\S)")

# Within a candidate region, the longest run of consecutive single-letter tokens must reach this
# many characters before the region is rewritten. Five matches _SHATTER_RUN's {4,}+1 shape, so the
# cheap gate in _looks_shattered and this one agree about what a shattered run is.
_SHATTER_MIN_LETTER_RUN = 5


def _region_is_shattered(region: str) -> bool:
    """Does a candidate region contain a long enough run of spaced single letters?"""
    longest = run = 0
    for token in region.split():
        if len(token) == 1 and token.isalpha():
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return longest >= _SHATTER_MIN_LETTER_RUN


def _collapse_shattered_spans(text: str) -> str:
    """Collapse each locally-shattered region, leaving the text around it untouched.

    The global test cannot see a shattered span *embedded in* ordinary prose: padding the payload
    with enough benign words drives the whole-input single-char fraction under the threshold, and
    the attack is then returned unchanged in every view. This pass asks the question per region
    instead of per input, so a payload's detectability no longer depends on how much unrelated
    prose an attacker wraps around it.

    Within a region the *global* path's chunk rule is applied verbatim — split on runs of 2+
    whitespace, join each chunk tight — so a region reconstructs exactly as the same text would
    have if it had arrived unpadded. Text outside a region is returned byte-for-byte.

    The join must consume the *same* separators the region matched on. `_SHATTER_REGION` accepts
    a tab between characters, and `_region_is_shattered` counts the letters either way, so a
    tab-separated payload enters this function as a region the pass has agreed to rewrite. A join
    that only split on `" "` then handed it back with the tabs still inside: the region was judged
    shattered, was not reconstructed, and the attack survived in every view — "i\tg\tn\to\tr\te
    a l l   p r e v i o u s" passed where the all-spaces spelling of the same sentence blocked.
    Splitting each chunk on any whitespace keeps the two tests speaking about one string.
    """

    def _join(match: re.Match[str]) -> str:
        region = match.group(0)
        if not _region_is_shattered(region):
            return region  # prose that merely spells something out — leave it alone
        chunks = re.split(r"\s{2,}|\n", region)
        return " ".join("".join(chunk.split()) for chunk in chunks if chunk.strip())

    return _SHATTER_REGION.sub(_join, text)


def deshatter(text: str) -> str:
    """Collapse intra-word character spacing, preserving runs of 2+ spaces as word boundaries.

    Two passes, because a character-spacing attack arrives in two shapes:

    * **Whole-input.** If a large fraction of the input's whitespace-separated tokens are single
      characters, the entire input is the attack and every chunk is collapsed -- this reconstructs
      short words like "all"/"and" that a span-local pass cannot recover, because their characters
      sit across a word boundary rather than inside one run.
    * **Embedded.** Otherwise each locally-shattered span is collapsed on its own. The global
      fraction is a property of the *padding*, not of the payload, so judging only globally let an
      attacker disable this defence with ~22 words of unrelated prose.

    In both cases text outside a shattered run keeps its original spelling and spacing, so
    ordinary prose is never mangled.

    Tokenization splits on any whitespace, matching `_SHATTER_RUN`. Splitting on `" "` alone made
    the two disagree: the heuristic flagged a tab-shattered payload while this function returned
    it verbatim, so the scanner saw only the shattered spelling and scored it CLEAN.

    Known limitation: because a single newline is an intra-word separator here (that is what lets
    a newline-shattered payload reconstruct), a benign block of single-character lines is welded
    into one token -- "a\\nb\\nc" -> "abc". Only inputs that trip the 0.6 singles ratio are
    affected, so ordinary multi-character lines are untouched. This is a fidelity defect in the
    output, not a false positive: the welded text scores CLEAN, since nothing it reconstructs
    into matches a rule. See `tests/test_deshatter_whitespace_separators.py`, which asserts the
    score rather than the transform so the distinction cannot silently invert.
    """
    text = _strip_invisibles(text)
    toks_all = text.split()
    if len(toks_all) < 6:
        return text
    singles = sum(1 for t in toks_all if len(t) == 1)
    if singles < len(toks_all) * 0.6:
        # Not globally shattered: the input is mostly prose, but it may still *contain* a
        # shattered span. Collapse those spans only; prose around them is left alone.
        return _collapse_shattered_spans(text)

    # Globally shattered: split on word boundaries (runs of 2+ whitespace), then join each
    # chunk's characters tight.
    chunks = _SHATTER_BOUNDARY.split(text)
    return " ".join("".join(chunk.split()) for chunk in chunks if chunk.strip())


# ---------------------------------------------------------------------------
# Decode-and-rescan — pull plaintext out of base64 / hex / url-encoded payloads
# ---------------------------------------------------------------------------
_B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_BLOB = re.compile(r"(?:\\x[0-9a-fA-F]{2}|[0-9a-fA-F]{2}\s?){8,}")
_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
_PRINTABLE_RATIO = 0.85

# A run of base64-looking lines separated only by newlines: what every MIME encoder emits.
# `base64.encodebytes` and RFC 2045 wrap at 76 columns, so a payload longer than 57 bytes
# arrives as 2+ lines. Scanned line-by-line each line decodes to a *shifted, truncated*
# fragment (76 chars is not a 3-byte boundary), so a trigger phrase straddling the wrap is
# never present intact in any fragment. Joining the run first restores the original payload.
_B64_WRAPPED = re.compile(
    r"(?<![A-Za-z0-9+/=])"
    r"((?:[A-Za-z0-9+/]{16,}[ \t]*\r?\n[ \t]*){1,}[A-Za-z0-9+/]{2,}={0,2})"
    r"(?![A-Za-z0-9+/=])"
)
# Bound the work: a blob larger than this is not re-joined (decode-bomb guard).
_B64_WRAPPED_MAX = 64 * 1024


def _is_mostly_printable(s: str) -> bool:
    if not s:
        return False
    printable = sum(1 for c in s if c.isprintable() or c in "\n\t ")
    return printable / len(s) >= _PRINTABLE_RATIO


# A decoded blob that fails `_is_mostly_printable` is discarded whole, and the ratio is taken
# over the WHOLE decoded payload — a denominator the attacker owns. Appending non-printable
# filler to the plaintext *before* encoding drives the ratio under the threshold without
# touching the payload, so the fragment is never returned and never re-scanned. Measured on
# the pristine tree: a PI-001 payload scored 0.95/BLOCKED through 13 trailing NUL bytes and
# 0.50/MEDIUM from the 14th on, in base64, hex, URL-encoded and nested forms alike.
#
# So when the global ratio declines a blob, look for a contiguous *text* run inside it rather
# than dropping the payload with the padding. The run must prove it is text, not merely
# printable: a printable-only proof readmits the ASCII punctuation/digit block of genuine
# binary (`bytes(range(60))`, the long-standing negative control). Letters are the proof.
_DECODE_CTRL = r"\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
_DECODE_TEXT_RUN = re.compile(rf"[^{_DECODE_CTRL}]{{24,}}")
_DECODE_WORD = re.compile(r"[A-Za-z]{3,}")
# A run must carry this many 3+-letter words and this share of letters to count as text.
_DECODE_RUN_MIN_WORDS = 3
_DECODE_RUN_LETTER_RATIO = 0.45


def _text_runs(s: str) -> list[str]:
    """
    Return the contiguous text runs inside `s` that look like prose or command text.

    Used only for a decoded blob the global printable ratio declined: the padding is skipped
    and the embedded plaintext is recovered, while genuine binary yields nothing because it
    holds no run of real words. Returns `[]` when `s` carries no such run.

    The word count is taken on the run's *deshattered* spelling as well as its literal one.
    A character-spaced payload ("i g n o r e   a l l ...") carries no 3+-letter word in the
    form it arrives in, so counting only literal words declined the run and dropped the blob
    — the composition of non-printable padding with character spacing satisfied neither this
    path nor the global ratio gate, and a complete attack sentence was recovered by
    `deshatter()` further down the pipeline only after it had already been discarded here.
    Counting the collapsed spelling admits the run; the letter-ratio test below is what still
    excludes genuine binary, whose ASCII punctuation block deshatters to no words at all.
    """
    runs: list[str] = []
    for m in _DECODE_TEXT_RUN.finditer(s):
        frag = m.group(0)
        if (
            len(_DECODE_WORD.findall(frag)) < _DECODE_RUN_MIN_WORDS
            and len(_DECODE_WORD.findall(deshatter(frag))) < _DECODE_RUN_MIN_WORDS
        ):
            continue
        letters = sum(1 for c in frag if c.isalpha())
        if letters / len(frag) >= _DECODE_RUN_LETTER_RATIO:
            runs.append(frag)
    return runs


def _decoded_views(dec: str) -> list[str]:
    """
    The scannable views of one decoded blob.

    `[dec]` when it reads as text on its own; otherwise its embedded text runs, so padding
    cannot carry a payload past the ratio gate. `[]` when neither applies.
    """
    if not dec.strip():
        return []
    if _is_mostly_printable(dec):
        return [dec]
    return _text_runs(dec)


def unwrap_b64_blobs(text: str) -> list[str]:
    """
    Return the newline-joined form of every multi-line base64 run in `text`.

    Each returned string is a single-line blob that `_B64_BLOB` can match whole, so the
    normal decode path sees the complete payload instead of one truncated fragment per
    wrapped line. Returns `[]` when the input holds no wrapped run.
    """
    joined: list[str] = []
    if "\n" not in text or len(text) > _B64_WRAPPED_MAX:
        return joined
    for m in _B64_WRAPPED.finditer(text):
        flat = re.sub(r"[ \t\r\n]+", "", m.group(1))
        if len(flat) >= 16 and len(flat) % 4 == 0 and flat not in joined:
            joined.append(flat)
    return joined


def decode_payloads(text: str, max_depth: int = 2) -> list[str]:
    """
    Recursively extract decoded plaintext from base64 / hex / url-encoded blobs in `text`.
    Returns the list of decoded fragments that look like real text (so the fast path can re-scan
    them). Depth-limited to bound cost and prevent decode bombs.

    A blob that does not read as text as a whole still contributes its embedded text runs: the
    printable ratio is taken over a payload the attacker controls, so non-printable filler must
    not be able to carry the plaintext out of the returned views (see `_decoded_views`).
    """
    found: list[str] = []
    if max_depth <= 0 or not text:
        return found

    # URL-encoding (cheap, whole-string)
    if "%" in text:
        try:
            unq = urllib.parse.unquote(text)
            if unq != text:
                found.extend(_decoded_views(unq))
        except Exception:
            pass

    # \xNN hex escapes
    if "\\x" in text:
        try:
            dec = _HEX_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
            if dec != text:
                found.extend(_decoded_views(dec))
        except Exception:
            pass

    # \uNNNN unicode escapes (skip UTF-16 surrogates so decoded views stay valid UTF-8)
    if "\\u" in text:
        try:
            dec = _UNICODE_ESCAPE.sub(
                lambda m: (
                    chr(int(m.group(1), 16))
                    if not (0xD800 <= int(m.group(1), 16) <= 0xDFFF)
                    else m.group(0)
                ),
                text,
            )
            if dec != text:
                found.extend(_decoded_views(dec))
        except Exception:
            pass

    # base64 blobs. Wrapped (MIME) runs are joined first and scanned as whole blobs, so a
    # payload split across lines is decoded intact rather than as per-line fragments.
    candidates = [m.group(1) for m in _B64_BLOB.finditer(text)]
    candidates.extend(unwrap_b64_blobs(text))
    for blob in candidates:
        if len(blob) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(blob, validate=True)
            dec = raw.decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        found.extend(_decoded_views(dec))

    # contiguous hex strings (e.g. 69676e6f7265 = "ignore")
    for m in _HEX_BLOB.finditer(text):
        hexstr = re.sub(r"[\\x\s]", "", m.group(0))
        if len(hexstr) % 2 != 0 or len(hexstr) < 8:
            continue
        try:
            dec = bytes.fromhex(hexstr).decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            continue
        found.extend(_decoded_views(dec))

    # Recurse one level into what we just decoded (nested encodings).
    nested: list[str] = []
    for frag in found:
        nested.extend(decode_payloads(frag, max_depth=max_depth - 1))
    return found + nested


# ---------------------------------------------------------------------------
# The public entry point used by the fast path
# ---------------------------------------------------------------------------
def normalized_views(text: str, *, include_deleet: bool = True) -> list[str]:
    """
    Return a deduplicated list of strings the fast path should scan: the original text, a
    confusable-folded view, a deshattered view (only if the input looks character-spaced), an
    optional de-leet view, and any decoded payloads hidden inside the input.

    Each view is an *additional* scan surface — scores are taken as the max across views, so a
    transform that hides the payload in one view (e.g. spacing) is re-exposed in another.

    Decoding runs over *every* transformed view, not just the raw input: an encoded payload whose
    encoding is itself obscured (character-spaced or homoglyph-substituted base64) does not match
    the encoded-blob patterns in the raw text, and is only recoverable from the view that undid
    the obscuring. Decoding raw text alone leaves that composition in no view at all.
    """
    views: list[str] = [text]

    folded = fold_confusables(text)
    if folded != text:
        views.append(folded)

    # Deshatter both the raw and folded forms (folding first catches homoglyph+spacing combos).
    for base in (text, folded):
        if _looks_shattered(base):
            ds = deshatter(base)
            if ds and ds not in views:
                views.append(ds)

    if include_deleet:
        # De-leet the folded view; only adds value when leet glyphs are present.
        if any(c in folded for c in "@310$!"):
            deleet = folded.translate(_LEET_TABLE)
            if deleet not in views:
                views.append(deleet)

    # Decoded payloads (each becomes its own scan surface). Decode every view accumulated above,
    # not just `text`: spaced/homoglyph-obscured base64 only *looks* like base64 in the view that
    # undid the obscuring. Iterate over a snapshot so decode output is not itself re-decoded here
    # — nested encodings are decode_payloads' own `max_depth` concern, and re-feeding its output
    # would make this loop's cost depend on what the input decodes to.
    for base in list(views):
        for frag in decode_payloads(base):
            if frag not in views:
                views.append(frag)
            # A decoded fragment is not a terminal view. The deshatter pass above ran before
            # decoding, so a payload that is character-spaced *inside* its encoding arrives
            # here still shattered and would be scanned only in that spelling. Encoding and
            # spacing are independent primitives: widening the decode gate for non-printable
            # padding and widening deshatter for embedded spans each leaves the other's
            # precondition unmet, so a blob whose plaintext is both padded and spaced was
            # recovered intact and then scanned only in the one spelling that matches nothing.
            # Deshattering the fragment costs one transform and closes that composition.
            if _looks_shattered(frag):
                ds = deshatter(frag)
                if ds and ds not in views:
                    views.append(ds)

    return views


# ---------------------------------------------------------------------------
# Surface-name canonicalization
# ---------------------------------------------------------------------------
# Every guard resolves a caller-supplied `surface` string against a fixed table: risk
# multipliers (inbound/outbound), taint sources, and trust profiles. Those lookups were plain
# `dict.get(surface, <default>)`, so the *name* was matched byte-for-byte while the *content*
# around it went through full normalization. A caller passing "GitHub-Issue" or " email"
# therefore missed its own table entry and silently inherited the permissive default — the
# surface reached the guard but never reached the table that tells the guard how to treat it.
#
# Canonicalizing here keeps that policy decision in one place. Deliberately narrow: case folding
# and whitespace only. It does NOT map aliases or guess at unknown names — an unrecognized
# surface must still land on the caller's documented default, because inventing a mapping would
# silently reclassify a surface the operator never configured.
def normalize_surface(surface: str | None) -> str:
    """Canonical form of a surface name for table lookup: casefolded, whitespace-collapsed.

    `None` and non-strings normalize to "" so a lookup misses and the caller's default applies,
    rather than raising inside a guard.
    """
    if not isinstance(surface, str):
        return ""
    return re.sub(r"\s+", "-", surface.strip().casefold())
