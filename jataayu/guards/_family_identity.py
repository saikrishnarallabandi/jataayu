"""Conservative identity evidence for contextual family-span selection.

This module recognizes only a
complete, bounded declaration preamble, not arbitrary natural-language coreference.
"""

import re
from typing import Literal

_DECLARATION = re.compile(
    r"(?:my (?P<kin>sister|brother|mother|father)|the (?P<other>neighbor)) "
    r"(?P<name>[a-z]+) uses (?P<pair>she/her|he/him|they/them) pronouns\. *",
    re.IGNORECASE,
)


def declared_family_owner(
    preamble: str, *, relative_name: str, pronoun: str
) -> Literal["relative", "neighbor", "unknown"]:
    """Resolve only two distinct, consistently declared identities.

    Callers must supply the entire original preamble, never a regex-selected subset
    or redacted text. Unsupported text, missing identities, contradictory declarations
    and shared pronouns return unknown. Kinship never supplies pronoun evidence.
    """
    if not preamble or len(preamble) > 512:
        return "unknown"
    declarations: dict[str, set[tuple[str, str]]] = {}
    position = 0
    while position < len(preamble):
        match = _DECLARATION.match(preamble, position)
        if match is None:
            return "unknown"
        role = "relative" if match["kin"] else "neighbor"
        declarations.setdefault(match["name"].lower(), set()).add(
            (role, match["pair"].lower().split("/")[0])
        )
        position = match.end()
    if len(declarations) != 2 or any(len(values) != 1 for values in declarations.values()):
        return "unknown"
    identities = {name: next(iter(values)) for name, values in declarations.items()}
    relative = identities.get(relative_name.lower())
    if relative is None or relative[0] != "relative":
        return "unknown"
    neighbors = [value for value in identities.values() if value[0] == "neighbor"]
    if len(neighbors) != 1 or relative[1] == neighbors[0][1]:
        return "unknown"
    if pronoun.lower() == relative[1]:
        return "relative"
    if pronoun.lower() == neighbors[0][1]:
        return "neighbor"
    return "unknown"


_SEMICOLON_DEATH = re.compile(
    r";[ \t]+(?P<pronoun>she|he|they)[ \t]+(?:later[ \t]+)?died$", re.IGNORECASE
)


def contextual_family_span(match: re.Match[str], original: str) -> tuple[int, int]:
    """Narrow only an explicitly independent death clause in unchanged context.

    Earlier redactions invalidate offsets/evidence: keep the complete conservative
    span in that case. Never recover declarations from a selected subset.
    """
    span = match.span()
    if match.string[: match.end()] != original[: match.end()]:
        return span
    name = match.groupdict().get("family_patient_name_medical")
    if not name:
        return span
    ending = _SEMICOLON_DEATH.search(match.group())
    if ending is None:
        return span
    owner = declared_family_owner(
        original[: match.start()], relative_name=name, pronoun=ending["pronoun"]
    )
    if owner == "neighbor":
        return match.start(), match.start() + ending.start()
    return span
