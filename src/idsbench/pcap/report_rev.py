"""Summary of the revision study: results/revision/SUMMARY.md (docs/design_revision.md T9, docs/prereg_revision.md 3).

Reads the CSV tables of every run under results/revision/<dataset>/<model>_<set>/ (or the directories given on the
command line) and writes the summary. Definitions follow the pre-registration:

  WCR     worst-case recall: per seed and family, the minimum over attackers and budgets; then the mean over families.
          A NaN (threshold not attainable) anywhere in the minimum makes the WCR NaN (deviation 22).
  E1      per seed, the mean over the three LOGO folds of the WCR under the fold's held-out generator. Fold-specific
          models are the fold members (MOSAIC_T, B6_T, B4_T); fold-free models are evaluated under each fold's held-out
          generator. A seed with any NaN fold is excluded and counted.
  H1      E1(MOSAIC) - E1(best of B1, B2, B3a, B3b, B4, B5, B6), one-sided Wilcoxon signed-rank (exact), alpha 0.05.
  H2      clean recall of MOSAIC_all (mutation-aware threshold) vs the base: non-inferiority margin 0.03.
  H3      mutated-benign FPR of MOSAIC_T under each fold's held-out generator and under P2 (P2 averaged over the three
          folds and counted once), relative to the base xgb: ratio of mean FPRs per seed, bound 1.25 (one-sided
          Wilcoxon on log ratio - log 1.25) and mean absolute FPR at most 2e-3 (deviation 21).
  H4      WCR of MOSAIC_all under P2 and under HA2 (through P2) vs the best baseline per attacker, margin 0.02.
Fixed-sequence testing: a hypothesis is tested only if every earlier one was rejected.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from .extract import FEATURES

ROOT = Path("results/revision")
PREREG_COMMIT = "6a9d7ab"
AMENDMENT_DATE = "2026-12-16"
FOLD_HELD = {"G1G2": "P", "G1P": "G2", "G2P": "G1"}
FOLD_ORDER = ("G1G2", "G1P", "G2P")
GEN_NAMES = ("G1", "G2", "P", "P2")
BASELINES = ("B1", "B2", "B3a", "B3b", "B4", "B5", "B6")
MUT_CALIBRATED = ("B1", "B2", "B3a", "B3b", "B5", "B4")      # ablation: mutation-aware calibration added (mutT / own mut)
STRICT_FPR = 1.2e-3
ALPHA = 0.05
MARGIN_E1 = 0.05
MARGIN_H2 = 0.03
MARGIN_H4 = 0.02
RATIO_H3 = 1.25
ABS_H3 = 2e-3

# (label, kind, stem, mode). kind "free": one model in every fold; kind "fold": fold members named by fold_model().
# mode "plateau", "mut" (own fold for fold members, all three for fold-free models), "mutT" (fold-free: calibrated on
# the fold's generators, deviation 25).
HEADLINE = (
    ("xgb", "free", "xgb", "plateau"),
    ("xgb_robust (not held out, reference only)", "free", "xgb_robust", "plateau"),
    ("B1", "free", "B1", "plateau"),
    ("B2", "free", "B2", "plateau"),
    ("B3a", "free", "B3a", "plateau"),
    ("B3b", "free", "B3b", "plateau"),
    ("B4", "fold", "B4", "plateau"),
    ("B5", "free", "B5", "plateau"),
    ("B6", "fold", "B6", "plateau"),
    ("MOSAIC", "fold", "MOSAIC", "mut"),
)
ABLATION = (
    ("MOSAIC (no monotone part)", "fold", "MOSAIC_mono", "mut"),
    ("MOSAIC (plain union, mix)", "fold", "MOSAIC_mix", "mut"),
    ("MOSAIC (attack copies only, sym)", "fold", "MOSAIC_sym", "mut"),
    ("MOSAIC with plateau threshold (cal)", "fold", "MOSAIC", "plateau"),
    ("B1 + mutation-aware calibration", "free", "B1", "mutT"),
    ("B2 + mutation-aware calibration", "free", "B2", "mutT"),
    ("B3a + mutation-aware calibration", "free", "B3a", "mutT"),
    ("B3b + mutation-aware calibration", "free", "B3b", "mutT"),
    ("B4 + mutation-aware calibration", "fold", "B4", "mut"),
    ("B5 + mutation-aware calibration", "free", "B5", "mutT"),
)


def _load(run: Path, name: str) -> pd.DataFrame:
    for p in (run / f"{name}.csv", run / f"{name}.csv.gz"):  # large tables are stored gzipped in git
        if p.exists():
            return pd.read_csv(p)
    return pd.DataFrame()


def fold_model(stem: str, t: str) -> str:
    """Name of the fold member of a fold-specific stem for fold t (MOSAIC_T, B6_T, B4_T, MOSAIC_T_<ablation>)."""
    if stem in ("MOSAIC", "B4", "B6"):
        return f"{stem}_{t}"
    if stem.startswith("MOSAIC_"):
        return f"MOSAIC_{t}_{stem[len('MOSAIC_'):]}"
    raise ValueError(stem)


def _nan_min(s: pd.Series) -> float:
    """Minimum that propagates NaN: a non-attainable threshold must not be skipped."""
    return float("nan") if s.isna().any() else float(s.min())


def wcr_long(e4: pd.DataFrame, uap: pd.DataFrame) -> pd.DataFrame:
    """WCR per (seed, model, mode, gen, attacker). Attacker 'all' is the E4 attackers (greedy, strong, transfer);
    'HA2' is the universal perturbation (its generator column is the generator it was applied through)."""
    out = []
    if len(e4):
        d = e4[e4["fpr"] == 1e-3]
        per_att = (d.groupby(["seed", "model", "mode", "generator", "family", "attacker"])["recall_after"]
                   .agg(_nan_min).rename("budget_min").reset_index())
        per_fam = (per_att.groupby(["seed", "model", "mode", "generator", "family"])["budget_min"]
                   .agg(_nan_min).rename("fam_min").reset_index())
        w = per_fam.groupby(["seed", "model", "mode", "generator"])["fam_min"].agg(
            lambda s: float("nan") if s.isna().any() else float(s.mean())).rename("wcr").reset_index()
        w = w.rename(columns={"generator": "gen"})
        w["attacker"] = "all"
        out.append(w)
    if len(uap):
        per_fam = (uap.groupby(["seed", "model", "mode", "generator", "family"])["recall_uap"]
                   .agg(_nan_min).rename("fam_min").reset_index())
        w = per_fam.groupby(["seed", "model", "mode", "generator"])["fam_min"].agg(
            lambda s: float("nan") if s.isna().any() else float(s.mean())).rename("wcr").reset_index()
        w = w.rename(columns={"generator": "gen"})
        w["attacker"] = "HA2"
        out.append(w)
    if not out:
        return pd.DataFrame(columns=["seed", "model", "mode", "gen", "attacker", "wcr"])
    return pd.concat(out, ignore_index=True)


def series(wcr: pd.DataFrame, model: str, mode: str, gen: str, attacker: str = "all") -> pd.Series:
    """WCR per seed of one model, mode, generator and attacker (empty if there are no rows)."""
    m = (wcr["model"] == model) & (wcr["mode"] == mode) & (wcr["gen"] == gen) & (wcr["attacker"] == attacker)
    if not m.any():
        return pd.Series(dtype=float)
    return wcr[m].groupby("seed")["wcr"].first().astype(float)


def fold_specs(kind: str, stem: str, mode: str):
    """[(model, mode, held-out generator)] for the three folds."""
    out = []
    for t in FOLD_ORDER:
        h = FOLD_HELD[t]
        if kind == "fold":
            out.append((fold_model(stem, t), mode, h))
        else:
            out.append((stem, f"mutT:{t}" if mode == "mutT" else mode, h))
    return out


def e1_by_seed(wcr: pd.DataFrame, kind: str, stem: str, mode: str):
    """(E1 per seed, per-fold WCR table, number of seeds excluded because a fold is NaN or missing)."""
    cols = {t: series(wcr, m, md, g) for t, (m, md, g) in zip(FOLD_ORDER, fold_specs(kind, stem, mode))}
    df = pd.DataFrame(cols)
    if not len(df):
        return pd.Series(dtype=float), df, 0
    e1 = df.mean(axis=1, skipna=False)
    excluded = int(e1.isna().sum())
    return e1.dropna(), df, excluded


def _fmt(x, digits=4):
    return "n/a" if x is None or (isinstance(x, float) and not math.isfinite(x)) else f"{x:.{digits}f}"


def wilcoxon_p(diff, alternative="greater"):
    from scipy.stats import wilcoxon

    d = np.asarray(diff, dtype=float)
    d = d[np.isfinite(d)]
    if len(d) < 2 or np.all(d == 0):
        return float("nan")
    return float(wilcoxon(d, alternative=alternative, method="exact").pvalue)


def _ci(diff, n_boot=10000, seed=0):
    d = np.asarray(diff, dtype=float)
    if len(d) < 2:
        return (float("nan"), float("nan"))
    rng = np.random.default_rng(seed)
    means = np.array([rng.choice(d, size=len(d), replace=True).mean() for _ in range(n_boot)])
    return float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))


def h3_table(mutben: pd.DataFrame, base: str = "xgb") -> pd.DataFrame:
    """Per seed: MOSAIC_T and base model mutated-benign FPR (FPR 1e-3) under the three held-out generators and P2 (the
    P2 entry is the mean over the three folds, counted once). Returns one row per seed with the ratio of mean FPRs."""
    mb = mutben[mutben["mode_budget"] != "clean"]
    rows = []
    for seed in sorted(mb["seed"].unique()):
        m_entries, b_entries = [], []
        m_p2, b_p2 = [], []
        for t in FOLD_ORDER:
            h = FOLD_HELD[t]
            col_m = f"fpr_MOSAIC_{t}|mut|0.001"
            col_b = f"fpr_{base}|plateau|0.001"
            x = mb[mb["seed"] == seed]
            if col_m in x and col_b in x:
                xm = x[x["generator"] == h]
                m_entries.append(float(xm[col_m].mean()))
                b_entries.append(float(xm[col_b].mean()))
                xp = x[x["generator"] == "P2"]
                m_p2.append(float(xp[col_m].mean()))
                b_p2.append(float(xp[col_b].mean()))
        if not m_entries:
            continue
        m_entries.append(float(np.nanmean(m_p2)))
        b_entries.append(float(np.nanmean(b_p2)))
        mos, bfpr = float(np.mean(m_entries)), float(np.mean(b_entries))
        rows.append({"seed": seed, "mos_mean_fpr": mos, "base_mean_fpr": bfpr,
                     "ratio": mos / bfpr if bfpr > 0 else float("nan"), "zero_base": bfpr == 0.0,
                     "entries_mos": m_entries, "entries_base": b_entries})
    return pd.DataFrame(rows)


def h4_arms(wcr: pd.DataFrame) -> dict:
    """Per attacker arm (P2 and HA2, both through P2): MOSAIC_all WCR and the best baseline's WCR per seed.
    Raises if an arm has no MOSAIC_all rows or no baseline rows (deviation 17)."""
    arms = {}
    for arm, attacker in (("P2", "all"), ("HA2", "HA2")):
        mos = series(wcr, "MOSAIC_all", "mut", "P2", attacker)
        if not mos.dropna().size:
            raise RuntimeError(f"H4 arm {arm} is empty: no MOSAIC_all rows under P2 ({attacker})")
        cands = {}
        for b in ("B1", "B2", "B3a", "B3b", "B5"):
            s = series(wcr, b, "plateau", "P2", attacker)
            if s.dropna().size:
                cands[b] = s
        for stem in ("B4", "B6"):
            per_fold = [series(wcr, fold_model(stem, t), "plateau", "P2", attacker) for t in FOLD_ORDER]
            per_fold = [s for s in per_fold if s.size]
            if len(per_fold) == 3:
                df = pd.DataFrame({i: s for i, s in enumerate(per_fold)})
                s = df.mean(axis=1, skipna=False).dropna()
                if s.size:
                    cands[stem] = s
        if not cands:
            raise RuntimeError(f"H4 arm {arm} is empty: no baseline rows under P2 ({attacker})")
        means = {b: float(s.mean()) for b, s in cands.items()}
        best = max(means, key=means.get)
        common = mos.dropna().index.intersection(cands[best].index)
        arms[arm] = {"best": best, "mean_best": means[best], "mos": mos[common], "base": cands[best][common]}
    return arms


def fold_rows_table(wcr: pd.DataFrame):
    out = []
    for t in FOLD_ORDER:
        h = FOLD_HELD[t]
        ms = series(wcr, fold_model("MOSAIC", t), "mut", h)
        bs = series(wcr, fold_model("B6", t), "plateau", h)
        c = ms.index.intersection(bs.index)
        out.append({"fold": t, "held_out": h, "mos": float(ms[c].mean()) if len(c) else float("nan"),
                    "b6": float(bs[c].mean()) if len(c) else float("nan"),
                    "diff": (ms[c] - bs[c]).values, "p": wilcoxon_p((ms[c] - bs[c]).values)})
    return out


def headline_row(label, kind, stem, mode, wcr, clean, thr, mutben):
    """One row of the headline table, in the threshold mode the defender is used with."""
    if kind == "fold":
        members = [fold_model(stem, t) for t in FOLD_ORDER]
    else:
        members = [stem]
    e1, _, excluded = e1_by_seed(wcr, kind, stem, mode)
    e1_txt = (f"{_fmt(float(e1.mean()))} ± {_fmt(float(e1.std(ddof=1)) if len(e1) > 1 else float('nan'))}"
              if len(e1) else "n/a")
    cr = clean[clean["model"].isin(members) & (clean["mode"] == mode) & (clean["fpr"] == 1e-3)]
    rec = _fmt(float(cr["recall"].mean())) if len(cr) else "n/a"
    t = thr[thr["model"].isin(members) & (thr["mode"] == mode) & (thr["fpr"] == 1e-3)]
    fpr_clean = float(t["fpr_test_realised"].mean()) if len(t) else float("nan")
    parts = []
    for g in GEN_NAMES:
        vals = []
        for m in members:
            col = f"fpr_{m}|{mode}|0.001"
            if col in mutben.columns:
                x = mutben[(mutben["mode_budget"] != "clean") & (mutben["generator"] == g)][col].dropna()
                if len(x):
                    vals.append(float(x.mean()))
        if vals:
            parts.append(f"{g} {np.mean(vals):.4g}")
    mb_txt = "; ".join(parts) if parts else "n/a"
    flag = "FLAG (> 1.2e-3)" if math.isfinite(fpr_clean) and fpr_clean > STRICT_FPR else "ok"
    excl = f"{excluded} seed(s) excluded" if excluded else "none excluded"
    return (f"| {label} | {mode} | {e1_txt} ({excl}) | {rec} | {mb_txt} | {_fmt(fpr_clean, 6)} | {flag} |")


def build(run_dirs: list[Path], out_path: Path) -> str:
    L = ["# Revision study: held-out-generator evaluation and MOSAIC", "",
         "Generated by `python -I -m idsbench.pcap.report_rev` from the run tables. Pre-registration: "
         f"`docs/prereg_revision.md` (commit {PREREG_COMMIT}); amendment of {AMENDMENT_DATE} and deviations 17 onward: "
         "`docs/baselines_2026.md`.", ""]
    for run in run_dirs:
        meta = json.loads((run / "run.json").read_text()) if (run / "run.json").exists() else {}
        e4, uap, thr = _load(run, "e4"), _load(run, "uap"), _load(run, "thr")
        clean, mutben, mono = _load(run, "clean"), _load(run, "mutben"), _load(run, "mono")
        pgd, shap, fits = _load(run, "pgd"), _load(run, "shap"), _load(run, "fits")
        mosaic, ps = _load(run, "mosaic"), _load(run, "ps")
        seeds = sorted(e4["seed"].unique().tolist()) if len(e4) else []
        L += [f"## {run.parent.name}/{run.name}", "",
              f"Seeds: {seeds} ({len(seeds)}). E4 flows per family: {meta.get('n_flows', 'n/a')}; augmentation copies: "
              f"{meta.get('n_aug', 'n/a')}; families: {', '.join(meta.get('families', []))}. Strong attacker: "
              f"{meta.get('strong_levels', 'n/a')} levels, {meta.get('strong_restarts', 'n/a')} restart(s).", ""]
        if not len(e4):
            L += ["No attack rows.", ""]
            continue
        wcr = wcr_long(e4, uap)
        base = meta.get("model", "xgb")  # the family's own unconstrained model is the base (xgb, lgbm, cat, mlp)

        # ---- headline
        L += ["### Headline (FPR 1e-3; threshold mode each defender is used with)", "",
              "| Defender | threshold mode | E1 (mean ± sd over seeds) | clean recall | mutated-benign FPR by generator "
              "(mean over fold members) | clean test FPR | strict FPR check (1.2e-3) |",
              "|---|---|---|---|---|---|---|"]
        for label, kind, stem, mode in HEADLINE:
            if stem == "xgb":
                label = stem = base
            L.append(headline_row(label, kind, stem, mode, wcr, clean, thr, mutben))
        ma = clean[(clean["model"] == "MOSAIC_all") & (clean["mode"] == "mut") & (clean["fpr"] == 1e-3)] if len(clean) else clean
        ma_rec = _fmt(float(ma["recall"].mean())) if len(ma) else "n/a"
        L.append(f"| MOSAIC_all (trained on all three generators) | mut | not held out: no E1 | {ma_rec} | "
                 f"see H4 (P2, HA2) | see H2 | n/a |")
        L.append("")

        # ---- ablations (E1, fold-specific or with mutation-aware calibration)
        L += ["### Ablations (E1, descriptive)", "", "| variant | threshold mode | E1 mean | seeds used |",
              "|---|---|---|---|"]
        abl_means = {}
        for label, kind, stem, mode in ABLATION:
            e1, _, excluded = e1_by_seed(wcr, kind, stem, mode)
            if len(e1):
                abl_means[label] = e1
            L.append(f"| {label} | {mode} | {_fmt(float(e1.mean())) if len(e1) else 'n/a'} | "
                     f"{len(e1)} ({excluded} excluded) |")
        mutcal = {k: v for k, v in abl_means.items() if "calibration" in k}
        if mutcal:
            best_m = max(mutcal, key=lambda k: float(mutcal[k].mean()))
            L += ["", f"Best baseline with mutation-aware calibration added: **{best_m}** "
                  f"(E1 {float(mutcal[best_m].mean()):.4f}).", ""]
        else:
            L.append("")

        # ---- H1
        e1_base = {}
        for b in BASELINES:
            kind = "fold" if b in ("B4", "B6") else "free"
            e1, _, _ = e1_by_seed(wcr, kind, b, "plateau")
            if len(e1):
                e1_base[b] = e1
        e1_mos, _, mos_excl = e1_by_seed(wcr, "fold", "MOSAIC", "mut")
        h1 = h2 = h3 = h4 = False
        if e1_base and len(e1_mos):
            means = {b: float(s.mean()) for b, s in e1_base.items()}
            best = max(means, key=means.get)
            common = e1_mos.index.intersection(e1_base[best].index)
            diff = (e1_mos[common] - e1_base[best][common]).values
            ci = _ci(diff)
            p1 = wilcoxon_p(diff - MARGIN_E1, "greater")
            h1 = bool(np.mean(diff) >= MARGIN_E1 and p1 <= ALPHA)
            L += ["### H1 (held-out robustness)", "",
                  f"Best baseline (highest mean E1 among B1, B2, B3a, B3b, B4, B5, B6, chosen on these results): "
                  f"**{best}** (E1 {means[best]:.4f}). E1(MOSAIC) − E1({best}) = {np.mean(diff):.4f} "
                  f"(95% bootstrap CI {ci[0]:.4f} to {ci[1]:.4f}); Wilcoxon exact p (one-sided, against 0.05) = "
                  f"{p1:.4g}; seeds in the comparison {len(common)}. Rejected: **{'yes' if h1 else 'no'}**.", ""]
            L += ["Per fold (WCR under the held-out generator; MOSAIC_T vs B6_T):", "",
                  "| fold (held-out) | MOSAIC_T WCR | B6_T WCR | difference | Wilcoxon p (one-sided) |",
                  "|---|---|---|---|---|"]
            for r in fold_rows_table(wcr):
                L.append(f"| {r['fold']} ({r['held_out']}) | {_fmt(r['mos'])} | {_fmt(r['b6'])} | "
                         f"{_fmt(r['mos'] - r['b6'])} | {_fmt(r['p'])} |")
            L.append("")
        # ---- H2
        if len(clean):
            c_mos = clean[(clean["model"] == "MOSAIC_all") & (clean["mode"] == "mut") & (clean["fpr"] == 1e-3)]
            c_base = clean[(clean["model"] == base) & (clean["mode"] == "plateau") & (clean["fpr"] == 1e-3)]
            r1 = c_mos.groupby("seed")["recall"].mean()
            r0 = c_base.groupby("seed")["recall"].mean()
            cc = r1.dropna().index.intersection(r0.dropna().index)
            d2 = (r1[cc] - r0[cc]).values
            p2 = wilcoxon_p(d2 + MARGIN_H2, "greater") if len(d2) else float("nan")
            h2 = bool(h1 and len(d2) and p2 <= ALPHA)
            L += ["### H2 (no cost in clean recall)", "",
                  f"Clean recall MOSAIC_all (mutation-aware) − base {base} at FPR 1e-3: mean {np.mean(d2):.4f}; "
                  f"non-inferiority Wilcoxon p (on difference + 0.03) = {p2:.4g}. "
                  f"Tested: {'yes' if h1 else 'no (H1 not rejected)'}. Rejected: **{'yes' if h2 else 'no'}**.", ""]
        # ---- H3
        if len(mutben) and h2:
            h3d = h3_table(mutben, base)
            if len(h3d):
                zero = h3d[h3d["zero_base"]]["seed"].tolist()
                ok = h3d[~h3d["zero_base"]]
                if zero:
                    L += ["### H3 (no fingerprint under held-out generators)", "",
                          f"Base {base} has a mutated-benign FPR of exactly 0 for seeds {zero}: the ratio is undefined "
                          f"there. Not rejected (conservative; deviation 21).", ""]
                else:
                    lr = np.log(ok["ratio"].values)
                    p3 = wilcoxon_p(np.log(RATIO_H3) - lr, "greater")
                    mabs = float(ok["mos_mean_fpr"].mean())
                    h3 = bool(p3 <= ALPHA and mabs <= ABS_H3)
                    L += ["### H3 (no fingerprint under held-out generators)", "",
                          f"Mutated-benign FPR of MOSAIC_T (its fold's held-out generator, and P2 averaged over the "
                          f"three folds and counted once) over base {base}: ratio of mean FPRs {float(np.exp(lr.mean())):.3f} "
                          f"(geometric mean over seeds); one-sided Wilcoxon p (log ratio < log 1.25) = {p3:.4g}; mean "
                          f"MOSAIC FPR {mabs:.4g} (bound 2e-3). Rejected: **{'yes' if h3 else 'no'}**.", ""]
        elif len(mutben):
            L += ["### H3", "", "Not tested: H2 not rejected (fixed-sequence testing).", ""]
        # ---- H4
        if h1 and h2 and h3 and len(wcr):
            arms = h4_arms(wcr)          # raises RuntimeError if an arm is empty (deviation 17)
            parts = []
            for arm, a in arms.items():
                dd = (a["mos"] - a["base"]).values
                p4 = wilcoxon_p(dd + MARGIN_H4, "greater")
                parts.append((arm, a["best"], float(np.mean(dd)), p4))
            h4 = all(p <= ALPHA for *_, p in parts)
            L += ["### H4 (unseen attacker)", "",
                  "; ".join(f"{arm}: best baseline {best}, difference {diff:.4f}, non-inferiority p {p:.4g}"
                            for arm, best, diff, p in parts) + f". Rejected: **{'yes' if h4 else 'no'}**.", ""]
        if not (h1 and h2 and h3 and h4):
            L += ["Fixed-sequence testing stopped at the first hypothesis that was not rejected.", ""]
        L += ["Caveat: the seeds resample one pool, so these tests describe stability, not inference about a population.",
              ""]
        # ---- certificate validity
        if len(mono):
            cv = mono.groupby("generator")["violation_rate"].agg(["mean", "max"]).reset_index()
            L += ["### Certificate validity (share of states with a MONO decrease)", "",
                  "| generator | mean over budgets, families, seeds | max |", "|---|---|---|"]
            for _, r in cv.iterrows():
                L.append(f"| {r['generator']} | {r['mean']:.6g} | {r['max']:.6g} |")
            L.append("")
        if len(shap):
            sh = shap.groupby(["generator", "group"])["mean_margin_change"].mean().reset_index()
            L += ["### TreeSHAP decomposition of the margin change (base xgb, greedy path, all-group budget)", "",
                  "| generator | MONO | INVARIANT | NONMONO |", "|---|---|---|---|"]
            for g in sorted(sh["generator"].unique()):
                vals = sh[sh["generator"] == g].set_index("group")["mean_margin_change"]
                L.append(f"| {g} | {_fmt(float(vals.get('MONO', float('nan'))), 3)} | "
                         f"{_fmt(float(vals.get('INVARIANT', float('nan'))), 3)} | "
                         f"{_fmt(float(vals.get('NONMONO', float('nan'))), 3)} |")
            L.append("")
        if len(pgd):
            pg = pgd.groupby(["model", "attack"])[["recall_before", "recall_after"]].mean().reset_index()
            L += ["### Sanity checks (B2 under its own PGD; B5 and xgb under budget noise)", "",
                  "| model | attack | recall clean | recall under attack |", "|---|---|---|---|"]
            for _, r in pg.iterrows():
                L.append(f"| {r['model']} | {r['attack']} | {r['recall_before']:.4f} | {r['recall_after']:.4f} |")
            L.append("")
        if len(mosaic):
            ms = mosaic[mosaic["ablate"] == "none"]
            L += ["### MOSAIC per seed: monotone set and inner-validation recall drop", "",
                  "| model | MONO / MONO′ (seeds) | mean inner drop |", "|---|---|---|"]
            for model, g in ms.groupby("model"):
                cnt = g["mono_set"].value_counts().to_dict()
                L.append(f"| {model} | {cnt} | {g['inner_drop'].mean():.4f} |")
            L.append("")
        if len(ps):
            per_seed = ps.groupby(["fold", "seed"])["dropped"].sum().groupby("fold").mean().round(1).to_dict()
            L += ["### PS proxy per fold (B4 drops the features above the median PS)", "",
                  f"Mean number of dropped features per fold over seeds: {per_seed} (of {len(FEATURES)} features).", ""]
        if len(fits):
            tm = fits.groupby("model")["seconds"].mean().round(1)
            L += ["### Runtime (mean seconds per fit)", "", "| model | seconds |", "|---|---|"]
            for k, v in tm.items():
                L.append(f"| {k} | {v} |")
            L.append("")
        if meta.get("seeds_done"):
            L += [f"Run time per seed: {[s['seconds'] for s in meta['seeds_done']]} s; total "
                  f"{meta.get('total_seconds')} s.", ""]
    text = "\n".join(L)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text)
    return text


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    dirs = [Path(a) for a in argv] if argv else sorted(p for p in ROOT.glob("*/*_*") if ((p / "e4.csv").exists() or (p / "e4.csv.gz").exists())
                                                       and p.parent.name != "pilot_v1")
    dirs = [d for d in dirs if d.exists()]
    out = ROOT / "SUMMARY.md"
    build(dirs, out)
    print(f"written {out} from {len(dirs)} run(s)", flush=True)


if __name__ == "__main__":
    main()
