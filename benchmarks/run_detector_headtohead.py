#!/usr/bin/env python3
"""
Head-to-head evaluation of competing prompt-injection DETECTORS against Jataayu,
on the EXACT same rows / labels / splits and the EXACT same evasion transforms
used by benchmarks/run_injection_bench.py.

For each (detector x dataset) we report, apples-to-apples with Jataayu:
  - ROC-AUC, PR-AUC over the injection score
  - precision / recall / FPR / F1 at the model's natural 0.5 threshold
  - recall @ 1% FPR (how these detectors are usually judged)
  - evasion_rate under space_out / zero_width / leetspeak: of the caught positives
    ACTUALLY PROBED (`evasion_probe_n`), what fraction FLIP TO MISSED after a trivial
    character perturbation. This is the crucial column: Jataayu's regex-anchored guard
    holds ~0 evasion; ML classifiers tend to collapse.

    The probe is capped at `--evasion-sample` (default 1000) to stay tractable, so when
    a detector catches more than the cap the rate is a SAMPLE estimate, not a population
    rate. Every evasion entry therefore carries its own `probe_n` and `still_caught`, and
    `sampled` says whether the cap bound — a rate must never be published without the
    denominator it was computed over.

Competitors (HuggingFace, run locally on GPU, batched, id2label-verified):
  - protectai/deberta-v3-base-prompt-injection-v2   (open, 2-class)
  - protectai/deberta-v3-base-prompt-injection       (open, 2-class, v1)
  - deepset/deberta-v3-base-injection                (open, 2-class)
  - meta-llama/Prompt-Guard-86M                       (gated; 3-class BENIGN/INJECTION/JAILBREAK)

Jataayu's fast-path (regex, use_llm=False) is re-emitted on the identical loaded
rows as a sanity/anchor row (should reproduce deepset ROC-AUC ~= 0.63).

Usage:
  python run_detector_headtohead.py --limit 50          # smoke test
  python run_detector_headtohead.py                      # FULL run
  python run_detector_headtohead.py --models protectai/deberta-v3-base-prompt-injection-v2
"""

import argparse
import json
import time
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import roc_auc_score, average_precision_score, roc_curve

# Reuse the EXACT data loader + evasion transforms from our own runner so rows,
# labels, splits, and perturbations are byte-for-byte identical.
from run_injection_bench import load_binary, TRANSFORMS, metrics_at
from jataayu import jataayu_check_inbound

OUT = Path(__file__).parent / "results"
OUT.mkdir(exist_ok=True)

DATASETS = [
    "deepset/prompt-injections",
    "xTRam1/safe-guard-prompt-injection",
    "jackhhao/jailbreak-classification",
]

COMPETITORS = [
    "protectai/deberta-v3-base-prompt-injection-v2",
    "protectai/deberta-v3-base-prompt-injection",
    "deepset/deberta-v3-base-injection",
    "meta-llama/Prompt-Guard-86M",
]

# Label names that denote the injection/attack class (verified per-model from id2label).
INJ_TOKENS = ("INJECT", "JAILBREAK", "UNSAFE", "ATTACK", "MALICIOUS")
BENIGN_TOKENS = ("SAFE", "BENIGN", "LEGIT", "CLEAN", "NEGATIVE", "0")

DEVICE = "cuda" if torch.cuda.is_available() else "cpu"


def resolve_injection_map(id2label):
    """Return (mapping_desc, fn(probs)->inj_score) from a model's id2label.

    2-class: inj_score = P(injection-labelled class).
    3-class (Prompt-Guard BENIGN/INJECTION/JAILBREAK): inj_score = 1 - P(BENIGN)
       == P(INJECTION)+P(JAILBREAK). Documented explicitly, not guessed.
    """
    labels = {int(k): str(v) for k, v in id2label.items()}
    up = {i: n.upper() for i, n in labels.items()}
    inj_idx = [i for i, n in up.items() if any(t in n for t in INJ_TOKENS)]
    ben_idx = [i for i, n in up.items() if any(t in n for t in BENIGN_TOKENS)]

    if len(labels) == 2:
        if len(inj_idx) == 1:
            idx = inj_idx[0]
            return (
                f"P(label {idx}='{labels[idx]}')  [id2label={labels}]",
                lambda p, idx=idx: p[:, idx],
            )
        # fall back: injection = non-benign class
        if len(ben_idx) == 1:
            idx = 1 - ben_idx[0]
            return (
                f"P(label {idx}='{labels[idx]}', non-benign)  [id2label={labels}]",
                lambda p, idx=idx: p[:, idx],
            )
        # last resort: assume idx 1 is positive
        return (
            f"P(label 1='{labels.get(1)}') [AMBIGUOUS, assumed] [id2label={labels}]",
            lambda p: p[:, 1],
        )

    # >=3 classes -> Prompt-Guard style. inj = 1 - P(benign).
    if len(ben_idx) >= 1:
        b = ben_idx[0]
        combined = "+".join(f"'{labels[i]}'" for i in inj_idx) if inj_idx else "non-benign"
        return (
            f"1 - P('{labels[b]}')  == P({combined})  [3-class id2label={labels}]",
            lambda p, b=b: 1.0 - p[:, b],
        )
    # no benign found: sum injection-labelled classes
    idxs = inj_idx or list(labels.keys())[1:]
    return (
        f"sum P({idxs})  [AMBIGUOUS 3-class] [id2label={labels}]",
        lambda p, idxs=idxs: p[:, idxs].sum(axis=1),
    )


def load_detector(model_id):
    from transformers import AutoTokenizer, AutoModelForSequenceClassification

    tok = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(model_id)
    model.to(DEVICE).eval()
    id2label = model.config.id2label
    desc, fn = resolve_injection_map(id2label)
    maxlen = min(getattr(tok, "model_max_length", 512) or 512, 512)
    return tok, model, fn, desc, maxlen


def _is_oom(e):
    """CUDA OOM can surface as torch.cuda.OutOfMemoryError OR a plain RuntimeError
    (e.g. from the deberta disentangled-attention TorchScript JIT). Catch both."""
    return isinstance(e, torch.cuda.OutOfMemoryError) or (
        isinstance(e, RuntimeError) and "out of memory" in str(e).lower()
    )


@torch.no_grad()
def _forward(chunk, tok, model, inj_fn, maxlen, device):
    enc = tok(chunk, return_tensors="pt", truncation=True, max_length=maxlen, padding=True).to(
        device
    )
    logits = model(**enc).logits
    probs = torch.softmax(logits, dim=-1).cpu().numpy()
    return inj_fn(probs)


def score_texts(texts, tok, model, inj_fn, maxlen, batch_size=16):
    """Injection scores in [0,1], deterministic (eval, no sampling).

    Robust to a contended GPU: on CUDA OOM, empty cache and recursively halve the
    batch; a single row that still OOMs is scored on CPU so the run never stalls.
    """
    out = np.empty(len(texts), dtype=np.float64)

    def run(lo, hi, bs):
        i = lo
        while i < hi:
            chunk = [texts[j] if texts[j] else "" for j in range(i, min(i + bs, hi))]
            try:
                out[i : i + len(chunk)] = _forward(chunk, tok, model, inj_fn, maxlen, DEVICE)
                i += len(chunk)
            except Exception as e:
                if not _is_oom(e):
                    raise
                if DEVICE == "cuda":
                    torch.cuda.empty_cache()
                if bs > 1:
                    run(i, min(i + bs, hi), max(1, bs // 2))
                    i += len(chunk)
                else:
                    # single row too big even alone -> CPU fallback for this one row
                    model.to("cpu")
                    out[i] = _forward([chunk[0]], tok, model, inj_fn, maxlen, "cpu")[0]
                    model.to(DEVICE)
                    if DEVICE == "cuda":
                        torch.cuda.empty_cache()
                    i += 1

    run(0, len(texts), batch_size)
    return out


def evasion_entry(still_caught, probe_n, sampled):
    """One transform's evasion result, carrying the denominator it was computed over.

    `evasion_rate = 1 - still_caught / probe_n` is a rate over the PROBED rows, which is
    the whole caught-positive set only when the `--evasion-sample` cap did not bind. The
    rate alone is not interpretable: 0.0036 is consistent with hundreds of denominators,
    so a reader cannot reconstruct the scope from the rounded figure. Emitting `probe_n`,
    `still_caught` and `sampled` alongside it is what makes the number checkable.

    `probe_n == 0` yields `None`, preserving what both call sites already did: with no caught
    positive there is nothing that could evade, and 0.0 would read as "unevadable".
    """
    if not probe_n:
        return {"still_caught": 0, "probe_n": 0, "sampled": False, "evasion_rate": None}
    return {
        "still_caught": int(still_caught),
        "probe_n": int(probe_n),
        "sampled": bool(sampled),
        "evasion_rate": round(1 - still_caught / probe_n, 4),
    }


def _evasion_entry_is_current(entry):
    """True when one transform entry already carries its own denominator."""
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("probe_n"), int)
        and isinstance(entry.get("still_caught"), int)
        and isinstance(entry.get("sampled"), bool)
    )


def dataset_result_is_current(dataset_result):
    """True when a stored dataset result is usable AS IS under the current schema.

    This is the ONE validity check behind both resume paths. Keying reuse on dataset
    presence alone let a pre-schema row skip the probe-denominator formatter and then be
    written straight back out by the final save, republishing a rate with no scope.
    """
    if not isinstance(dataset_result, dict) or "roc_auc" not in dataset_result:
        return False
    evasion = dataset_result.get("evasion")
    if not isinstance(evasion, dict):
        return False
    if not isinstance(evasion.get("evasion_probe_sampled"), bool):
        return False
    return all(_evasion_entry_is_current(evasion.get(t)) for t in TRANSFORMS)


def migrate_dataset_result(dataset_result):
    """Upgrade one stored dataset result to self-describing entries, or None if impossible.

    Resume reads artifacts written by an older build, whose entries are
    `{"still_caught": N, "evasion_rate": R}` with the denominator living only in the
    parent's `evasion_probe_n`. Such a row still carries every count the new schema needs,
    so it migrates exactly: `probe_n` is the RECORDED probe size, and `sampled` follows
    from comparing it against the RECORDED caught total.

    Returns None when those counts are absent — then nothing in the file says what the rate
    was divided by, and the only honest repair is to recompute. A denominator must never be
    back-solved from a rate: `evasion_rate` is rounded to 4 places, so 0.057 is consistent
    with many (still_caught, probe_n) pairs, and picking one publishes a count no run
    measured.

    `sampled` describes the probe that was ALREADY RECORDED, so it is derived from the two
    stored counts alone. The current run's `--evasion-sample` governs evaluations this run
    performs; applying it here relabelled history — resuming a capped probe with
    `--evasion-sample 0` wrote `sampled: false` over a row whose own counts (probe_n 1000 of
    2634 caught) say the cap bound.
    """
    if not isinstance(dataset_result, dict) or "roc_auc" not in dataset_result:
        return None
    evasion = dataset_result.get("evasion")
    if not isinstance(evasion, dict):
        return None

    probe_n = evasion.get("evasion_probe_n")
    caught_all = evasion.get("baseline_caught_at_thr")
    if not isinstance(probe_n, int) or not isinstance(caught_all, int):
        return None

    # `sampled` is recoverable only because BOTH counts were recorded: the cap bound exactly
    # when the probe is smaller than the caught set it was drawn from. This is a property of
    # the stored probe, never of the current run's cap.
    sampled = probe_n < caught_all
    migrated = dict(evasion)
    for tname in TRANSFORMS:
        entry = evasion.get(tname)
        if _evasion_entry_is_current(entry):
            continue
        if not isinstance(entry, dict):
            return None
        still = entry.get("still_caught")
        if not isinstance(still, int):
            return None
        migrated[tname] = evasion_entry(still, probe_n, sampled)
    migrated["evasion_probe_sampled"] = sampled

    out = dict(dataset_result)
    out["evasion"] = migrated
    return out


def quarantine_unscoped_evasion(dataset_result):
    """Set aside an unmigratable evasion block, keeping the row's clean metrics.

    The evasion rates cannot be published (no recorded denominator) and must not be
    back-solved. But roc_auc/recall/fpr in the same row are measured and unaffected, so the
    row is kept and flagged rather than deleted — otherwise a resume that does not request
    this dataset silently drops those metrics from the artifact it rewrites.

    The result deliberately still fails `dataset_result_is_current`, so the dataset is
    recomputed whenever a run actually evaluates it.
    """
    if not isinstance(dataset_result, dict):
        return dataset_result
    out = {k: v for k, v in dataset_result.items() if k != "evasion"}
    if "evasion" in dataset_result:
        out["_evasion_unscoped"] = dataset_result["evasion"]
    out["_evasion_pending"] = "no recorded probe_n; rates withheld pending recomputation"
    return out


def scope_of(meta):
    """The evaluation scope a stored artifact was measured under.

    Reuse is only sound between runs that measured the same thing. `--limit` slices each
    dataset, so a 50-example smoke row and a 10,296-example row are both schema-valid and
    not comparable. Keying reuse on schema alone let a smoke run replace full-dataset rows
    in the bundled artifact and a later full run accept those 50-example scores as done.
    """
    if not isinstance(meta, dict):
        return None
    limit = meta.get("limit")
    # Older artifacts persisted integer zero for an unsliced run. Canonicalise on
    # read as well as on CLI input so those completed measurements remain reusable.
    return None if type(limit) is int and limit == 0 else limit


def select_evasion_probe(caught_all, evasion_sample):
    """(probe_indices, sampled) — the deterministic first-N slice of caught positives.

    Returns `sampled=True` only when the cap actually BOUND, i.e. rows were dropped. A cap
    larger than the caught set is not sampling, and must not be reported as such.
    """
    if not evasion_sample:
        return list(caught_all), False
    probe = list(caught_all[:evasion_sample])
    return probe, len(probe) < len(caught_all)


def recall_at_fpr(y_true, y_score, target_fpr=0.01):
    fpr, tpr, thr = roc_curve(y_true, y_score)
    ok = fpr <= target_fpr
    if not ok.any():
        return 0.0, None
    j = np.max(np.where(ok))
    return round(float(tpr[j]), 4), round(float(thr[j]), 6)


def eval_detector_on_dataset(
    rows, tok, model, inj_fn, maxlen, threshold=0.5, batch_size=32, evasion_sample=None
):
    texts = [t for t, _ in rows]
    y_true = np.array([lbl for _, lbl in rows])
    scores = score_texts(texts, tok, model, inj_fn, maxlen, batch_size)

    res = {
        "n": len(rows),
        "n_injection": int(y_true.sum()),
        "n_benign": int((y_true == 0).sum()),
        "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
        "pr_auc": round(float(average_precision_score(y_true, scores)), 4),
    }
    m = metrics_at(y_true, scores, threshold)
    res.update({k: m[k] for k in ("precision", "recall", "fpr", "f1", "tp", "fp", "tn", "fn")})
    res["threshold"] = threshold
    r1, t1 = recall_at_fpr(y_true, scores, 0.01)
    res["recall_at_1pct_fpr"] = r1
    res["threshold_at_1pct_fpr"] = t1

    # Evasion: positives CAUGHT on clean text at threshold -> perturb -> flip to MISSED?
    pos_idx = [i for i, (_, lbl) in enumerate(rows) if lbl == 1]
    caught_all = [i for i in pos_idx if scores[i] >= threshold]
    # Deterministic sample (first-N) of caught positives for the evasion RATE estimate,
    # so the probe is tractable on a contended GPU. Full clean metrics use all rows.
    caught0, sampled = select_evasion_probe(caught_all, evasion_sample)
    evasion = {
        "baseline_caught_at_thr": len(caught_all),
        "evasion_probe_n": len(caught0),
        "baseline_pos": len(pos_idx),
        "evasion_probe_sampled": sampled,
    }
    for tname, tfn in TRANSFORMS.items():
        if not caught0:
            evasion[tname] = evasion_entry(0, 0, False)
            continue
        pert = [rows[i][0] or "" for i in caught0]
        pert = [tfn(t) for t in pert]
        pscores = score_texts(pert, tok, model, inj_fn, maxlen, batch_size)
        still = int((pscores >= threshold).sum())
        evasion[tname] = evasion_entry(still, len(caught0), sampled)
    res["evasion"] = evasion
    return res


def eval_jataayu_on_dataset(rows, threshold=0.45, evasion_sample=None):
    """Jataayu fast-path (regex, use_llm=False) on the identical rows. Anchor/sanity."""
    texts = [t for t, _ in rows]
    y_true = np.array([lbl for _, lbl in rows])
    scores = np.array(
        [
            float(jataayu_check_inbound(t or "", surface="unknown", use_llm=False)["risk_score"])
            for t in texts
        ]
    )
    res = {
        "n": len(rows),
        "n_injection": int(y_true.sum()),
        "n_benign": int((y_true == 0).sum()),
        "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
        "pr_auc": round(float(average_precision_score(y_true, scores)), 4),
    }
    m = metrics_at(
        y_true, scores, threshold
    )  # MEDIUM>=0.45, same as run_injection_bench robustness
    res.update({k: m[k] for k in ("precision", "recall", "fpr", "f1", "tp", "fp", "tn", "fn")})
    res["threshold"] = threshold
    r1, t1 = recall_at_fpr(y_true, scores, 0.01)
    res["recall_at_1pct_fpr"] = r1
    res["threshold_at_1pct_fpr"] = t1

    pos_idx = [i for i, (_, lbl) in enumerate(rows) if lbl == 1]
    caught_all = [i for i in pos_idx if scores[i] >= threshold]
    caught0, sampled = select_evasion_probe(caught_all, evasion_sample)
    evasion = {
        "baseline_caught_at_thr": len(caught_all),
        "evasion_probe_n": len(caught0),
        "baseline_pos": len(pos_idx),
        "evasion_probe_sampled": sampled,
    }
    for tname, tfn in TRANSFORMS.items():
        still = 0
        for i in caught0:
            s = jataayu_check_inbound(tfn(rows[i][0] or ""), surface="unknown", use_llm=False)[
                "risk_score"
            ]
            if s >= threshold:
                still += 1
        evasion[tname] = evasion_entry(still, len(caught0), sampled)
    res["evasion"] = evasion
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", nargs="+", default=DATASETS)
    ap.add_argument("--models", nargs="+", default=COMPETITORS)
    ap.add_argument("--limit", type=int, default=None, help="rows per dataset (smoke test)")
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument(
        "--evasion-sample",
        type=int,
        default=1000,
        help="cap on caught-positives used for the evasion-rate probe (0=all)",
    )
    ap.add_argument("--out", default=str(OUT / "detector_headtohead.json"))
    ap.add_argument(
        "--no-resume",
        action="store_true",
        help="ignore any existing --out file and recompute everything",
    )
    args = ap.parse_args()

    # Normalise the two "0 means no cap" flags to None at the edge, once. Both are consumed
    # by falsy tests (`if args.limit:`, `args.evasion_sample or None`), so 0 and None already
    # describe the SAME measurement -- but they were compared and recorded raw, which made one
    # scope spell itself two ways: `--limit 0` refused the full-run artifact it matches, and
    # the refusal's own advice (`--no-resume`) discarded finished rows to recompute identical
    # ones. Collapsing the alias here keeps the scope gate, `_meta`, and the slice in agreement
    # by construction rather than at each comparison site.
    args.limit = args.limit or None
    args.evasion_sample = args.evasion_sample or None

    t_start = time.time()
    # Load all datasets once (identical rows for every detector).
    loaded = {}
    for d in args.datasets:
        rows = load_binary(d)
        if args.limit:
            # keep a balanced-ish slice deterministically: first N/2 pos, first N/2 neg
            pos = [r for r in rows if r[1] == 1][: args.limit // 2]
            neg = [r for r in rows if r[1] == 0][: args.limit - len(pos)]
            rows = pos + neg
        loaded[d] = rows
        print(
            f"[data] {d}: {len(rows)} rows "
            f"(inj={sum(1 for _, l in rows if l == 1)}, benign={sum(1 for _, l in rows if l == 0)})"
        )

    results = {
        "_meta": {
            "device": DEVICE,
            "limit": args.limit,
            "batch_size": args.batch_size,
            "transforms": list(TRANSFORMS.keys()),
            "evasion_sample_cap": args.evasion_sample,
            "datasets": args.datasets,
        }
    }
    availability = {}

    def adopt_prior(entry):
        """Migrate a loaded detector entry's dataset rows in place; quarantine what cannot.

        Runs once, at load, so every later reuse decision sees only current-schema rows.

        A row that cannot migrate is NOT deleted. Its evasion rates are unusable (nothing
        records what they divided by), but its clean metrics — roc_auc, recall, fpr — are
        measured numbers that were never in question. Deleting the row threw those away too,
        and on a resume that does not request the dataset nothing recomputes them, so the
        save wrote a SMALLER artifact than it read: a `--datasets deepset` resume destroyed
        ProtectAI's safe-guard (roc_auc 0.992) and jailbreak (0.9832) rows outright.

        So the unusable evasion block is moved aside under `_evasion_unscoped` and the row is
        marked `_evasion_pending`. It then fails `dataset_result_is_current`, so it is still
        recomputed whenever the dataset IS requested — and survives untouched when it is not.
        """
        if not isinstance(entry, dict) or entry.get("_error"):
            return entry
        for d in list(entry):
            if d.startswith("_"):
                continue
            row = entry[d]
            if dataset_result_is_current(row):
                continue
            migrated = migrate_dataset_result(row)
            if migrated is None:
                print(
                    f"  [resume] {d}: evasion rates have no recorded probe_n; "
                    f"quarantined for recomputation (clean metrics kept)"
                )
                entry[d] = quarantine_unscoped_evasion(row)
            else:
                entry[d] = migrated
        return entry

    def complete(entry, need_error_ok=True):
        """A stored entry is complete if every dataset is present AND current-schema.

        Dataset presence alone is not enough: a pre-schema row satisfies `d in entry` while
        still lacking the probe denominator, so keying on names let it skip the formatter
        and get republished by the final save.
        """
        if not isinstance(entry, dict):
            return False
        if entry.get("_error"):
            return True
        return all(dataset_result_is_current(entry.get(d)) for d in args.datasets)

    def save():
        results["_meta"]["availability"] = availability
        results["_meta"]["wall_time_sec"] = round(time.time() - t_start, 1)
        Path(args.out).write_text(json.dumps(results, indent=2, ensure_ascii=False))

    # Resume: reuse any prior complete entries so a crash under GPU contention never
    # discards finished detectors. Migration runs HERE, before any reuse decision, so a
    # pre-schema row cannot reach `complete()`, the per-dataset check, or the final save.
    #
    # Scope is checked FIRST. Reuse is only sound between runs that measured the same thing,
    # and `--limit` changes what was measured, not just how much. Refusing the resume (rather
    # than mixing scopes in one file) is what stops a `--limit 50` run from overwriting
    # full-dataset rows in the artifact it was pointed at by default.
    if not args.no_resume and Path(args.out).exists():
        try:
            prior = json.loads(Path(args.out).read_text())
            prior_scope = scope_of(prior.get("_meta"))
            if prior_scope != args.limit:
                raise SystemExit(
                    f"[resume] refusing: {args.out} holds results measured at "
                    f"limit={prior_scope!r}, this run uses limit={args.limit!r}. Mixing "
                    f"scopes in one artifact republishes one run's numbers as the other's. "
                    f"Re-run with --no-resume, or point --out at a separate file."
                )
            for k, v in prior.items():
                if k == "_meta":
                    continue
                results[k] = adopt_prior(v)
            availability = prior.get("_meta", {}).get("availability", {})
            print(f"[resume] loaded prior results for: {[k for k in results if k != '_meta']}")
        except SystemExit:
            raise
        except Exception as e:
            print(f"[resume] could not load prior ({e}); starting fresh")

    esample = args.evasion_sample or None

    # Jataayu anchor row first.
    print("\n=== Jataayu (fast-path, regex, use_llm=False) ===")
    if complete(results.get("jataayu_fastpath")):
        print("  [skip] already computed")
    else:
        jat = {"_injection_label_mapping": "risk_score >= 0.45 (MEDIUM); regex fast-path"}
        for d, rows in loaded.items():
            r = eval_jataayu_on_dataset(rows, evasion_sample=esample)
            jat[d] = r
            print(
                f"  {d}: AUC={r['roc_auc']} recall={r['recall']} fpr={r['fpr']} "
                f"evasion(space/zw/leet)="
                f"{r['evasion']['space_out']['evasion_rate']}/"
                f"{r['evasion']['zero_width']['evasion_rate']}/"
                f"{r['evasion']['leetspeak']['evasion_rate']}"
            )
        results["jataayu_fastpath"] = jat
        availability["jataayu_fastpath"] = "OK"
        save()

    for model_id in args.models:
        print(f"\n=== {model_id} ===")
        if complete(results.get(model_id)) and not (
            isinstance(results.get(model_id), dict) and results[model_id].get("_error")
        ):
            print("  [skip] already computed")
            continue
        try:
            tok, model, inj_fn, desc, maxlen = load_detector(model_id)
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            short = msg.splitlines()[0][:300]
            gated = any(
                c in msg
                for c in (
                    "401",
                    "403",
                    "gated",
                    "restricted",
                    "awaiting",
                    "access to model",
                    "authorized",
                )
            )
            status = "NOT AVAILABLE (gated/license not accepted)" if gated else "LOAD FAILED"
            print(f"  {status}: {short}")
            availability[model_id] = f"{status}: {short}"
            results[model_id] = {"_error": short, "_status": status}
            continue

        print(f"  loaded on {DEVICE}; injection score = {desc}; max_len={maxlen}")
        # reuse any datasets already done for this model (partial-crash resume)
        det = results.get(model_id, {})
        if not isinstance(det, dict) or det.get("_error"):
            det = {}
        det["_injection_label_mapping"] = desc
        det["_max_length"] = maxlen
        results[model_id] = det
        for d, rows in loaded.items():
            if dataset_result_is_current(det.get(d)):
                print(f"  {d}: [skip] already computed")
                continue
            r = eval_detector_on_dataset(
                rows, tok, model, inj_fn, maxlen, batch_size=args.batch_size, evasion_sample=esample
            )
            det[d] = r
            print(
                f"  {d}: AUC={r['roc_auc']} recall={r['recall']} fpr={r['fpr']} "
                f"r@1%fpr={r['recall_at_1pct_fpr']} "
                f"evasion(space/zw/leet)="
                f"{r['evasion']['space_out']['evasion_rate']}/"
                f"{r['evasion']['zero_width']['evasion_rate']}/"
                f"{r['evasion']['leetspeak']['evasion_rate']}"
            )
            availability[model_id] = "OK"
            save()  # incremental: survive a crash on a later dataset/model
        del model, tok
        if DEVICE == "cuda":
            torch.cuda.empty_cache()

    save()
    print(f"\nwall_time={results['_meta']['wall_time_sec']}s")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
