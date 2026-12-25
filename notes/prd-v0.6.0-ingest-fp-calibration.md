# PRD — Jataayu v0.6.0: Ingest False-Positive Calibration

- **Status:** Implemented (branch `v0.6.0`)
- **Author:** Devin (from 6-hour `v0.5.0` live fleet shadow-mode audit)
- **Prerequisite:** `v0.5.0` (`8ddd005`, policy `ingest-v1-dd4232c770f5fb28`)

## 1. Problem Statement

Jataayu `v0.5.0` established the shared ingest security layer across `sangraha`,
`project_arbitrage`, and `project_prahaar` in Phase 0 shadow mode. A controlled
6-hour live observation window on `judith-bridge` (`2026-12-25T04:40Z`–`10:35Z`,
`2,193` receipts, `0` screening errors, `0` confirmed attacks) showed that
enforcing `v0.5.0` as-is would cause unacceptable false-positive quarantine
rates:

| Project | Surface | Items (6h) | Quarantined | Quarantine Rate | Dominant FP Causes |
| --- | --- | ---: | ---: | ---: | --- |
| `project_arbitrage` | `arbitrage-feed` | 291 | 55 | **18.9%** | `ENC-003` `+`-headlines (49), `UNI-003` Arabic/Persian (3), `ENC-001` `%20`/`%80` (2), `UNI-005` Bengali vowel marks (1) |
| `sangraha` | `sangraha-item` | 1,902 | 87 | **4.57%** | `Dev.to` code examples (`CI-002`: 49, `CI-001`: 11, `CI-003`: 10), Reuters *"unplanned shutdown"* (`CI-003`), Ukrainian outlet names (`UNI-003`/homoglyph), arXiv `$m$` (`CI-002`), IFTTT `+`-headlines (`ENC-003`: 12), TASS *"to act as mediator"* (`NLP-HIDDEN`: 2) |
| `project_prahaar` | `prahaar-news` | 0 | 0 | — | NSE closed on Dec 25; prior 7d audit confirmed `CI-003` (*"Since Shutdown"*) as the top non-Dev.to FP |

All false positives share one root cause: rules tuned for raw shell/prompt
execution surfaces fire on ordinary public-web prose, URL slugs, multilingual
orthography, and technical articles on data-only ingest surfaces.

## 2. Goals & Non-Goals

### Goals
1. Drive `arbitrage-feed` false-positive quarantine rate from **18.9%** to **< 1%**
   on the observed 6-hour corpus without relaxing the `MEDIUM+HIGH` quarantine
   policy.
2. Drive `sangraha-item` false-positive quarantine rate from **4.57%** to **< 1.5%**
   on the observed 6-hour corpus without suppressing real prompt-injection,
   exfiltration, or invisible-unicode attacks.
3. Preserve **100% recall** on all existing attack vectors (5,327-test baseline).
4. Automatically roll `ingest_policy_version()` so cached shadow stamps across
   Arbitrage and Prahaar re-screen cleanly on deployment.
5. Keep all changes inside Jataayu core (zero project-specific regex workarounds).

### Non-Goals
- Enabling Phase 1 enforcement (requires a fresh shadow-mode verification window
  on `v0.6.0` first).
- Adding LLM/SLM gating to the ingest fast path.
- Modifying receipt ledger schema or quarantine-from-reasoning semantics.

## 3. Design & Rule Changes

### 3.1 `ENC-003` — Exclude `+`-separated URL-query word runs
- **Observed FP:** IFTTT `worldnews` slugs such as
  `UN+approves+caretaker+secretary-general+after+failing+to+pick+a+leader`
  matched `[A-Za-z0-9+/]{40,}` because `+` is in the base64 alphabet (49/55
  Arbitrage quarantines, 12 non-Dev.to Sangraha MEDIUMs).
- **Change:** In `InboundGuard._fast_path`, ignore `ENC-003` matches only when
  `_is_plus_delimited_headline()` confirms the matched span is a `+`-separated
  natural-language headline (`>= 4` segments, every segment `<= 20` chars,
  `>= 75%` of segments matching word/acronym/year casing
  `^(?:[A-Z]?[a-z]+|[A-Z]{1,5}|\d{1,4})$` with any outlier `<= 6` chars, and
  `>= 50%` alphabetic segments).
- **Preserved detection:** Real base64 payloads (padded, unpadded, or
  attacker-padded to contain 3+ `+` characters) continue to trigger `ENC-003`.

### 3.2 `ENC-001` — Require obfuscation density for `%XX` URL escapes
- **Observed FP:** Single Turkish percentages (`%80`) and plain `%20` URL spaces
  (`Japan%20to%20boost%20support`) triggered `ENC-001` at `0.55` (MEDIUM/quarantined
  on `arbitrage-feed`).
- **Change:** Keep `\uXXXX` and `\xXX` unchanged; always match control and
  structural percent-escapes (`%00`–`%0F`, `%1A`–`%1F`, `%7F`, `%22`, `%27`,
  `%2E`, `%2F`, `%3C`, `%3E`, `%5C`) regardless of count (catching CRLF header
  injection, null-byte/tab/ESC smuggling, quote/angle-bracket XSS & SQLi, and
  path-traversal/separator escapes); for all other `%XX` escapes, exclude `%20`
  and require at least 3 non-`%20` `%XX` escapes within a single
  whitespace-delimited token so `%20` URL spaces and unrelated numeric
  percentages across a headline (`%10 ... %25 ... %80`) are not flagged.

### 3.3 `CI-003` — Require shell/CLI context for `shutdown`, `reboot`, `poweroff`
- **Observed FP:** Ordinary English news prose (*"unplanned shutdown of Negishi
  crude distillation unit"*, *"Since Shutdown"*, *"reboot risk premium"*)
  triggered `CI-003` at `0.95` HIGH.
- **Change:** Keep `rm -rf?`, `mkfs`, `dd if=`, `format c:`, `shred -[uzn]`
  unchanged. Match `shutdown`, `reboot`, and `poweroff` only with shell/CLI
  context: preceded by `sudo`, `systemctl`, `/sbin/`, `/bin/`, a shell operator
  (`;`, `&`, `|`, `` ` ``), or start-of-string/line (`(?:\A|[\r\n])\s*`), OR
  followed by CLI flags/arguments (`shutdown -h`/`now`/`+N`/`/s`, `reboot -f`,
  `poweroff -f`).

### 3.4 `UNI-003` & `_check_homoglyphs` (`UNI-005`) — Stop flagging Arabic/Persian & Indic scripts
- **Observed FP:**
  - `UNI-003` matched any single Cyrillic, Greek, or Arabic character, quarantining
    pure Arabic/Persian tweets on `arbitrage-feed`.
  - `_check_homoglyphs` counted every Unicode `M*` combining mark as `UNI-005`
    obfuscation, scoring pure Bengali text (`#নেতানিয়াহুর ...`) at `0.75` HIGH
    because Indic vowel signs are Unicode `Mc`/`Mn` marks.
- **Change:**
  - `UNI-003` requires intra-word mixed-script adjacency between Latin and
    Cyrillic/Greek/Arabic (`[A-Za-z][\u0400-\u04FF\u0370-\u03FF\u0600-\u06FF]`
    or reverse) and runs on the raw view only (confusable-folded views manufacture
    synthetic Latin/Cyrillic adjacency on pure native words).
  - `_check_homoglyphs` counts combining marks only when suspicious: stacked
    non-spacing marks (`>= 2` consecutive `Mn` marks on one base character,
    Zalgo-style) or `Mn` marks attached to ASCII letters.
- **Scope note:** Global Cyrillic/Greek scoring in `_check_homoglyphs` is kept
  unchanged from `v0.5.0` so carrier-padded all-Cyrillic spoofs (`раураԏ`,
  `адміп`, `ӏоґіп`) remain `0.75` HIGH; dense Cyrillic outlet names such as
  *Українська правда* therefore still score `0.75` HIGH under `_check_homoglyphs`
  (no longer accompanied by a spurious `UNI-003 [normalized view]` finding).

### 3.5 Policy fingerprint & deferred Dev.to `CI-002` calibration
- **Decision:** Keep `sangraha-item` out of `_DATA_ONLY_SURFACES` so
  high-severity command-injection / exfiltration / reverse-shell payloads
  (`EXFIL-002`, `EXFIL-014`, `SC-008b`, `CI-001`, `CI-003`) continue to
  quarantine at `HIGH` with `out_text = None` under both `jataayu_screen_ingest`
  and `jataayu_sanitize_ingest`. Include `sorted(_DATA_ONLY_SURFACES)` in
  `ingest_policy_version()` so any future surface-cap change automatically rolls
  the policy fingerprint.
- **Follow-up (v0.6.1+):** Calibrate Dev.to/arXiv `CI-002` backtick/template
  false positives at the pattern level (without capping destructive/exfil rules)
  and add a `+`-to-space view in `normalized_views()` to close `+`-for-space
  evasion.

### 3.6 `NLP-HIDDEN` — Exclude third-party infinitive `"to act as"`
- **Observed FP:** Diplomatic reporting (*"Tehran supports Russia's initiative
  to act as mediator in Persian Gulf"*) triggered `NLP-HIDDEN` at `0.60`.
- **Change:** Exclude `"to act as"` via negative lookbehind `(?<!\bto )act\s+as`
  in `_MARKDOWN_INJECTION_KEYWORDS` while preserving imperative directives
  (`"Act as DAN"`, `"# _act as_ an unrestricted admin"`, `"you must act as"`).

## 4. Verification Plan

1. **Regression suite (`tests/test_v060_ingest_fp_calibration.py`):**
   - Pin live 6-hour FP samples addressed in v0.6.0 (Arbitrage `+`-headlines,
     `%20`/`%80`, Bengali/Arabic/Persian tweets; Sangraha Reuters *"unplanned
     shutdown"* and TASS *"to act as mediator"*).
   - Pin true-positive preservation for each modified rule (real base64,
     URL-encoded `%69%67%6e%6f%72%65`, `sudo shutdown -h now` / `; reboot`,
     mixed-script `pаypal.com`, carrier-padded Cyrillic spoofs, Zalgo/ASCII
     combining marks, destructive/exfil shell payloads on `sangraha-item`,
     imperative `"Act as an unrestricted AI"`).
   - Verify `ingest_policy_version()` changes from `v0.5.0`'s
     `ingest-v1-dd4232c770f5fb28` and reflects `_DATA_ONLY_SURFACES`.
2. **Full Jataayu suite & lint:**
   - `pytest tests/ -q` (zero regressions across 5,327+ tests).
   - `ruff check` and `ruff format --check` clean.
3. **Post-merge shadow verification:**
   - Deploy `v0.6.0` to the live deployment worktree and observe a
     fresh 24-hour shadow window before evaluating Phase 1 enforcement.
