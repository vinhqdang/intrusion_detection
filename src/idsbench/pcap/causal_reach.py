"""Causal reach of a client-side attacker (docs/causal_reach_plan.md, analyses A1 to A4).

    python -I -m idsbench.pcap.causal_reach a1 --seeds 0-4 --out results/causal_reach/pcap2017
    python -I -m idsbench.pcap.causal_reach a2 --out results/causal_reach/pcap2017
    python -I -m idsbench.pcap.causal_reach a3 --seeds 0-2 --out results/causal_reach/pcap2017 --resume
    python -I -m idsbench.pcap.causal_reach a4 --seeds 0-4 --out results/causal_reach/pcap2017 --resume

A1 (reach per operation) and A3 (false-alarm revert attribution) and A4 (subsets of features) reuse the machinery of
``evaluate_rev.run_seed_rev`` with the same arguments, so their numbers are comparable with results/revision/pcap2017/
xgb_full. A2 reads that run's tables and trains nothing. A3 and A4 read the class table written by A1 (reach_class.csv)
from the output directory, so run a1 first.

Output directory (tables in the root, one run.json per analysis in its own subdirectory):
  a1: reach_feature.csv, reach_class.csv, mono_P.csv, families_used.csv, a1/run.json
  a2: price.csv, a2/run.json
  a3: fa_attrib.csv, fa_feature.csv, fa_shap.csv, families_used.csv, a3/run.json
  a4: subset_clean.csv, subset_e4.csv, subset_mutben.csv, subset_cols.csv, families_used.csv, a4/run.json

Resume: ``--resume`` keeps the seeds listed in <analysis>/run.json and runs the others. Without it, an existing
run.json is refused, so no table is silently overwritten.
"""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import roc_auc_score

from idsbench.econ import mutation as _mutation
from idsbench.econ.mutation import apply_group, attack_path, build_group_index, recall_at, recall_from_scores, strong_attack
from idsbench.feasibility.common import BENIGN
from idsbench.feasibility.e2_lofo import _split_sets
from idsbench.robust.defenders import fit_known, random_budget_mutate
from idsbench.robust.evaluate import budget_label, budget_units, plateau_threshold
from idsbench.robust.gen2 import BUDGETS, G2

from .baselines2026 import adv_sym, build_b4, fit_clean, ps_drop_columns, ps_fold, ps_rows, ps_share
from .evaluate import MIN_FAMILY_ROWS, MUTBEN_N, Config, _crc, family_names
from .evaluate_rev import CAL_POOL_TAG, GEN_NAMES, T_GENS, recall_or_nan
from .extract import FEATURES
from .monotone import INVARIANT, MONO
from .mosaic import build_mosaic, cal_pool_rows, greedy_copies, mutation_aware_threshold
from .pgen import PGen
from .pgen2 import PGen2
from .replicate import analysis_families, load_dataset
from .report_rev import FOLD_HELD, _ci, _load, fold_model, series, wcr_long

ANALYSES = ("a1", "a2", "a3", "a4")
DEFAULT_SEEDS = {"a1": "0-4", "a3": "0-2", "a4": "0-4"}
DATASET = "pcap2017"
OUT_DEFAULT = Path("results/causal_reach/pcap2017")
REVISION_XGB = Path("results/revision/pcap2017/xgb_full")
CR_TAG = 4242                   # tag of the check-row mutations (A1); no other code uses it
MOD_TAG = 4243                  # tag of the benign pool mutations (A3)
CHECK_N = 2000                  # rows per side of the check set (plan A1)
CHECK_SEED = 5151               # the row draw of evaluate.p_changed_columns
SHARE_MIN = 0.001               # "more than 0.1% of the rows"
TOL = 1e-9                      # the change tolerance of evaluate.p_changed_columns
LEVELS = (1.5, 2.0, 4.0)
OPS = ("count", "length", "timing")
FPR = 1e-3
E4_FLOWS = 300
STRONG_LEVELS = 5               # as in revision.py (replication run)
STRONG_RESTARTS = 1
SUBSETS = ("U", "U+C", "D", "All")
CLASS_ORDER = ("direct", "coupled", "unreachable")          # tie-break: the more reachable class first
FWD_COL = FEATURES.index("Total Fwd Packets")
BWD_COL = FEATURES.index("Total Backward Packets")
TABLES = {
    "a1": ("reach_feature",),
    "a3": ("fa_attrib", "fa_feature", "fa_shap"),
    "a4": ("subset_clean", "subset_e4", "subset_mutben"),
}


def log(msg: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def parse_seeds(text: str) -> list[int]:
    """'0-4' -> [0, 1, 2, 3, 4]; '0,3' -> [0, 3]; mixed forms are allowed."""
    out: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(part))
    return sorted(out)


# ----------------------------------------------------------------------------- pure helpers (tested)
def classify(features, share_direct, share_p) -> list[str]:
    """Class of each feature: direct if G1 or G2 changes it on more than 0.1% of the rows, else coupled if P or P2
    does, else unreachable. ``share_direct`` is the larger of the G1 and G2 shares, ``share_p`` the larger of the P
    and P2 shares (both aligned with ``features``)."""
    out = []
    for j, _ in enumerate(features):
        if share_direct[j] > SHARE_MIN:
            out.append("direct")
        elif share_p[j] > SHARE_MIN:
            out.append("coupled")
        else:
            out.append("unreachable")
    return out


def false_alarms(clean_scores, mut_scores, thr: float) -> np.ndarray:
    """A false alarm: clean score at most the threshold, mutated score above it. Not attainable -> none."""
    if not np.isfinite(thr):
        return np.zeros(len(clean_scores), dtype=bool)
    return (np.asarray(clean_scores) <= thr) & (np.asarray(mut_scores) > thr)


def revert_cleared(score, Xf, Yf, thr: float, cols) -> np.ndarray:
    """Per row: True when reverting the columns ``cols`` of the mutated rows Yf to their clean values in Xf brings the
    score to at most the threshold (the false alarm is cleared)."""
    cols = np.asarray(sorted(set(int(c) for c in cols)), dtype=int)
    Z = np.array(Yf, dtype=float, copy=True)
    if len(cols):
        Z[:, cols] = np.asarray(Xf, dtype=float)[:, cols]
    return np.asarray(score(Z)) <= thr


def subset_score(fn, cols):
    """Score function over full-width rows that uses only the columns ``cols`` (the others are ignored)."""
    cols = np.asarray(cols, dtype=int)
    return lambda Z, fn=fn, cols=cols: fn(np.asarray(Z, dtype=float)[:, cols])


def mechanism_tokens(shares: dict) -> str:
    """Mechanism label from the shares of each operation: ``shares`` maps count, length, timing_shift, timing_cut to
    the largest share (over levels) of rows changed by that operation. Tokens with a share above 0.1% are kept."""
    tokens = [k for k in ("count", "length", "timing_shift", "timing_cut") if shares.get(k, 0.0) > SHARE_MIN]
    return "+".join(tokens) if tokens else "-"


def _majority(values, order=None) -> str:
    """Most common value; a tie goes to the value that comes first in ``order`` (else in ``values``)."""
    c = Counter(values)
    best = max(c.values())
    tied = [v for v in c if c[v] == best]
    if order is not None:
        tied.sort(key=lambda v: order.index(v) if v in order else len(order))
    return tied[0]


def class_table(rf: pd.DataFrame, features=FEATURES) -> pd.DataFrame:
    """reach_class.csv from reach_feature.csv rows: per seed, the class of every feature from the random-budget
    shares over both sides; the majority over seeds is reported (ties: the more reachable class). Mechanism labels
    are the majority of the per-seed labels."""
    feats = list(features)
    b = rf[(rf["op"] == "budget") & (rf["part"] == "all") & (rf["side"] == "both")]
    sh = b.pivot_table(index=["seed", "feature"], columns="generator", values="share", aggfunc="first")
    per = {}
    for seed in sorted(set(rf["seed"])):
        s = sh.loc[seed].reindex(feats)
        cls = classify(feats, np.maximum(s["G1"].to_numpy(), s["G2"].to_numpy()),
                       np.maximum(s["P"].to_numpy(), s["P2"].to_numpy()))
        per[seed] = dict(zip(feats, cls))
    # mechanisms of the P operations, per seed and feature
    mech = {}
    p = rf[(rf["generator"] == "P") & (rf["side"] == "both")]
    for seed in per:
        ps = p[p["seed"] == seed]
        lookup = {}
        for (op, part), g in ps.groupby(["op", "part"]):
            lookup[(op, part)] = g.groupby("feature")["share"].max()
        mech[seed] = {}
        for f in feats:
            sh_f = {"count": lookup.get(("count", "all"), pd.Series(dtype=float)).get(f, 0.0),
                    "length": lookup.get(("length", "all"), pd.Series(dtype=float)).get(f, 0.0),
                    "timing_shift": lookup.get(("timing", "not_truncated"), pd.Series(dtype=float)).get(f, 0.0),
                    "timing_cut": lookup.get(("timing", "truncated"), pd.Series(dtype=float)).get(f, 0.0)}
            mech[seed][f] = mechanism_tokens(sh_f)
    pb = rf[(rf["op"] == "budget") & (rf["part"] == "all")]

    def share_of(gen, side):
        x = pb[(pb["generator"] == gen) & (pb["side"] == side)].groupby("feature")["share"].mean()
        return x.reindex(feats)

    out = []
    for f in feats:
        cls = [per[s][f] for s in per]
        mechs = [mech[s][f] for s in per]
        c = _majority(cls, CLASS_ORDER)
        m = _majority(mechs) if c == "coupled" else "-"
        out.append({"feature": f, "class": c, "mechanism": m,
                    "in_INVARIANT": f in INVARIANT, "in_MONO": f in MONO,
                    "share_P_benign": share_of("P", "benign")[f], "share_P_attack": share_of("P", "attack")[f],
                    "share_P2_benign": share_of("P2", "benign")[f], "share_P2_attack": share_of("P2", "attack")[f],
                    "share_G1_both": share_of("G1", "both")[f], "share_G2_both": share_of("G2", "both")[f],
                    "n_seeds": len(per), "classes_by_seed": "|".join(cls),
                    "mechanisms_by_seed": "|".join(mechs)})
    return pd.DataFrame(out)


# ----------------------------------------------------------------------------- shared setup
def _split(cache, label, seed):
    names = family_names(cache)
    fam = names[label]
    y = (label > 0).astype(int)
    sets, fams = _split_sets(fam, seed, MIN_FAMILY_ROWS)
    pool_rows = np.flatnonzero(cache["pool_row"] >= 0)
    return y, sets, fams, pool_rows


def _generators(cache, X, seed):
    gi = build_group_index(FEATURES)
    g2 = G2(FEATURES)
    pg = PGen(cache, X, seed)
    pg2 = PGen2(cache, X, seed)
    gens = {"G1": lambda Z, g, lv: apply_group(Z, gi, g, lv), "G2": g2.apply, "P": pg, "P2": pg2}
    return gens, g2


def _reset(ap):
    if hasattr(ap, "reset"):
        ap.reset()


def _mutate(ap, X, seed, tag):
    """random_budget_mutate with the generator reset before and after, as in run_seed_rev."""
    _reset(ap)
    Y = random_budget_mutate(ap, X, seed, tag=tag)
    _reset(ap)
    return Y


def check_rows(sets, pool_rows, seed):
    """Check rows of A1: CHECK_N benign and CHECK_N attack training rows with packets, drawn as in
    evaluate.p_changed_columns (same generator and order; attack rows restricted to rows with packets)."""
    rng = np.random.default_rng([seed, CHECK_SEED])
    atk_all = np.concatenate([sets[f]["train"] for f in sets if f != BENIGN])
    atk = atk_all[np.isin(atk_all, pool_rows)]
    pool_train = np.intersect1d(sets[BENIGN]["train"], pool_rows)
    a = rng.choice(atk, size=min(CHECK_N, len(atk)), replace=False)
    b = rng.choice(pool_train, size=min(CHECK_N, len(pool_train)), replace=False)
    return b, a


# ----------------------------------------------------------------------------- A1
def change_records(seed, gen, op, level, X, Y, side, part, mask, features=FEATURES) -> list[dict]:
    """Share of rows changed and median relative change (|Y-X| / max(|X|, 1), changed rows) per feature, for each side
    (benign, attack, both) of the rows in ``mask``."""
    ch = np.abs(Y - X) > TOL * np.maximum(np.abs(X), 1.0)
    rel = np.abs(Y - X) / np.maximum(np.abs(X), 1.0)
    rows = []
    for sname, smask in (("benign", side == "benign"), ("attack", side == "attack"),
                         ("both", np.ones(len(side), dtype=bool))):
        m = mask & smask
        n = int(m.sum())
        c, r = ch[m], rel[m]
        share = c.mean(axis=0) if n else np.full(X.shape[1], np.nan)
        for j, feat in enumerate(features):
            med = float(np.median(r[c[:, j], j])) if n and c[:, j].any() else float("nan")
            rows.append({"seed": seed, "generator": gen, "op": op, "level": level, "part": part, "side": sname,
                         "feature": feat, "share": float(share[j]), "med_rel": med, "n_rows": n})
    return rows


def _emit_call(rows, seed, gen, op, level, X, Y, side, split_truncation: bool):
    """Records of one mutation call: all rows, and (for timing and the random budget of P) the truncated and
    not-truncated parts. A flow is truncated when the mutated flow has fewer forward or backward packets."""
    all_mask = np.ones(len(X), dtype=bool)
    rows.extend(change_records(seed, gen, op, level, X, Y, side, "all", all_mask))
    if split_truncation:
        trunc = (Y[:, FWD_COL] < X[:, FWD_COL]) | (Y[:, BWD_COL] < X[:, BWD_COL])
        rows.extend(change_records(seed, gen, op, level, X, Y, side, "truncated", trunc))
        rows.extend(change_records(seed, gen, op, level, X, Y, side, "not_truncated", ~trunc))


def a1_seed(cache, X, label, seed: int) -> dict:
    y, sets, fams, pool_rows = _split(cache, label, seed)
    gens, _ = _generators(cache, X, seed)
    pg = gens["P"]
    b, a = check_rows(sets, pool_rows, seed)
    idx = np.concatenate([b, a])
    Xc = X[idx]
    side = np.concatenate([np.full(len(b), "benign"), np.full(len(a), "attack")])
    log(f"[a1] seed={seed} check rows: {len(b)} benign, {len(a)} attack")
    rows: list[dict] = []
    for gname in GEN_NAMES:
        t = time.time()
        Y = _mutate(gens[gname], Xc, seed, CR_TAG)
        _emit_call(rows, seed, gname, "budget", "random", Xc, Y, side, split_truncation=gname in ("P", "P2"))
        log(f"[a1] seed={seed} random budget {gname} ({time.time() - t:.1f}s)")
    for op in OPS:
        for lev in LEVELS:
            t = time.time()
            _reset(pg)
            Y = pg(Xc, op, lev)
            _reset(pg)
            _emit_call(rows, seed, "P", op, lev, Xc, Y, side, split_truncation=(op == "timing"))
            log(f"[a1] seed={seed} P {op} level={lev:g} ({time.time() - t:.1f}s)")
    return {"reach_feature": rows}


def a1_after(acc: dict, out: Path) -> None:
    """Derived tables of A1: the class table from all finished seeds, and the MONO decrease rate under P, reused from
    the revision run (not recomputed)."""
    if acc.get("reach_feature"):
        rf = pd.DataFrame(acc["reach_feature"])
        class_table(rf).to_csv(out / "reach_class.csv", index=False)


def write_mono_p(out: Path) -> None:
    mono = _load(REVISION_XGB, "mono")
    if not len(mono):
        log(f"[a1] no mono table under {REVISION_XGB}; mono_P.csv not written")
        return
    m = mono[mono["generator"] == "P"]
    t = (m.groupby("budget")["violation_rate"].agg(["mean", "min", "max", "count"]).reset_index()
         .rename(columns={"count": "n_families_seeds"}))
    t.to_csv(out / "mono_P.csv", index=False)


# ----------------------------------------------------------------------------- A3
def booster_of(fn):
    """(booster, kept columns or None) of a score function built by the study (closures over an xgboost model, with
    an optional column index array as default argument). (None, None) when the booster is not reachable."""
    defaults = getattr(fn, "__defaults__", None) or ()
    models = [d for d in defaults if hasattr(d, "get_booster")]
    if len(models) != 1:
        return None, None
    keeps = [d for d in defaults if isinstance(d, np.ndarray)]
    return models[0].get_booster(), (keeps[0] if keeps else None)


def class_margin_change(booster, keep, n_cols: int, Xc, Yc, cls_of_col) -> dict:
    """TreeSHAP margin change (mutated minus clean, mean over the rows), summed over the classes of the features."""
    cols = np.arange(n_cols) if keep is None else np.asarray(keep, dtype=int)
    C0 = booster.predict(xgb.DMatrix(np.asarray(Xc, dtype=float)[:, cols]), pred_contribs=True)
    C1 = booster.predict(xgb.DMatrix(np.asarray(Yc, dtype=float)[:, cols]), pred_contribs=True)
    dl = (C1 - C0)[:, :-1]
    out = {}
    for c in CLASS_ORDER:
        m = np.array([cls_of_col[j] == c for j in cols], dtype=bool)
        out[c] = float(dl[:, m].sum(axis=1).mean()) if m.any() and len(dl) else 0.0
    out["total"] = float(dl.sum(axis=1).mean()) if len(dl) else 0.0
    return out


def a3_seed(cache, X, label, cfg: Config, seed: int, classes: dict, limit: int) -> dict:
    t0 = time.time()
    y, sets, fams, pool_rows = _split(cache, label, seed)
    gens, g2 = _generators(cache, X, seed)
    pg = gens["P"]
    apply1 = gens["G1"]
    ben_tr, ben_te, cal = sets[BENIGN]["train"], sets[BENIGN]["test"], sets[BENIGN]["cal"]
    pool_test = np.intersect1d(ben_te, pool_rows)
    if limit:
        pool_test = np.sort(np.random.default_rng([seed, 4343]).choice(pool_test, size=min(limit, len(pool_test)),
                                                                        replace=False))
    T = T_GENS["G1G2"]
    Tg = {g: gens[g] for g in T}
    cls_of_col = [classes[f] for f in FEATURES]

    # models of fold G1G2 (held out: P), built as in run_seed_rev
    ctx = {"ridx": None, "apply1": apply1, "apply2": g2.apply, "n_aug": cfg.n_aug}
    fns = fit_known(X, y, sets, fams, seed, ctx, which=("xgb",))
    base_fn = fns["xgb"]
    D = {"xgb": base_fn}
    boost = {"xgb": booster_of(base_fn)}
    log(f"[a3] seed={seed} xgb trained ({time.time() - t0:.0f}s)")
    ps_r = ps_rows(sets, fams, pool_rows, seed)
    ps_T = ps_fold({g: ps_share(gens[g], X[ps_r]) for g in T}, T)     # fold G1G2 uses G1 and G2 only
    D["B4_G1G2"] = build_b4(X, y, sets, fams, seed, ps_T)
    boost["B4_G1G2"] = booster_of(D["B4_G1G2"])
    log(f"[a3] seed={seed} B4_G1G2 trained: drop {len(ps_drop_columns(ps_T))} columns ({time.time() - t0:.0f}s)")
    gc = greedy_copies(base_fn, X, sets, fams, seed, Tg, n_max=cfg.n_aug)
    _reset(pg)
    D["B6_G1G2"] = adv_sym("xgb", X, y, sets, fams, seed, base_fn, Tg, np.intersect1d(ben_tr, pool_rows), cfg.n_aug)
    boost["B6_G1G2"] = booster_of(D["B6_G1G2"])
    _reset(pg)
    log(f"[a3] seed={seed} B6_G1G2 trained ({time.time() - t0:.0f}s)")
    f_m, _ = build_mosaic("xgb", X, y, family_names(cache)[label], sets, fams, seed, base_fn, list(T), gens, gc,
                          np.intersect1d(ben_tr, pool_rows), FEATURES, log=log)
    D["MOSAIC_G1G2"] = f_m
    boost["MOSAIC_G1G2"] = booster_of(f_m)
    _reset(pg)
    log(f"[a3] seed={seed} MOSAIC_G1G2 trained ({time.time() - t0:.0f}s)")

    # thresholds at FPR 1e-3: plateau for the base, B4 and B6; mutation-aware over T for MOSAIC (as in the headline)
    S = {d: fn(X) for d, fn in D.items()}
    calpool = cal_pool_rows(sets, pool_rows, seed)
    Yc = {g: _mutate(gens[g], X[calpool], seed, CAL_POOL_TAG + k) for k, g in enumerate(("G1", "G2")) if g in T}
    thr = {}
    for d in ("xgb", "B4_G1G2", "B6_G1G2"):
        t, ok, _, _ = plateau_threshold(S[d][cal], FPR)
        thr[d] = float(t) if ok else float("inf")
    sc_cal = {g: D["MOSAIC_G1G2"](Yc[g]) for g in T}
    tm, okm = mutation_aware_threshold(S["MOSAIC_G1G2"][cal], sc_cal, alpha=FPR)
    thr["MOSAIC_G1G2"] = tm if okm else float("inf")
    log(f"[a3] seed={seed} thresholds: " + ", ".join(f"{d}={thr[d]:.4g}" for d in D))

    rows = {"fa_attrib": [], "fa_feature": [], "fa_shap": []}
    for g in ("P", "P2"):
        Ym = _mutate(gens[g], X[pool_test], seed, MOD_TAG)
        for d in D:
            sc, sm = S[d][pool_test], D[d](Ym)
            fa = false_alarms(sc, sm, thr[d])
            n_fa = int(fa.sum())
            Xf, Yf = X[pool_test[fa]], Ym[fa]
            cleared = {}
            for name, cols in (("coupled", [j for j, f in enumerate(FEATURES) if classes[f] == "coupled"]),
                               ("direct", [j for j, f in enumerate(FEATURES) if classes[f] == "direct"]),
                               ("both", [j for j, f in enumerate(FEATURES) if classes[f] != "unreachable"]),
                               ("all_changed", [j for j in range(X.shape[1]) if n_fa and np.any(Yf[:, j] != Xf[:, j])])):
                cleared[name] = int(revert_cleared(D[d], Xf, Yf, thr[d], cols).sum()) if n_fa else 0
            rows["fa_attrib"].append({
                "seed": seed, "model": d, "generator": g, "n_rows": len(pool_test), "n_fa": n_fa,
                "threshold": thr[d], "cleared_coupled": cleared["coupled"], "cleared_direct": cleared["direct"],
                "cleared_both": cleared["both"], "cleared_all_changed": cleared["all_changed"],
                "share_coupled": cleared["coupled"] / n_fa if n_fa else float("nan"),
                "share_direct": cleared["direct"] / n_fa if n_fa else float("nan"),
                "share_both": cleared["both"] / n_fa if n_fa else float("nan")})
            if n_fa:
                changed = [j for j in range(X.shape[1]) if np.any(Yf[:, j] != Xf[:, j])]
                for j in changed:
                    k = int(revert_cleared(D[d], Xf, Yf, thr[d], [j]).sum())
                    rows["fa_feature"].append({"seed": seed, "model": d, "generator": g,
                                               "feature": FEATURES[j], "class": classes[FEATURES[j]],
                                               "cleared_alone": k, "share_alone": k / n_fa})
                bst, keep = boost[d]
                if bst is not None:
                    ch = class_margin_change(bst, keep, X.shape[1], Xf, Yf, cls_of_col)
                    # check: the TreeSHAP total equals the margin change of the mutated rows
                    err = float(np.max(np.abs(ch["total"] - float(np.mean(sm[fa] - sc[fa])))))
                    for c in (*CLASS_ORDER, "total"):
                        rows["fa_shap"].append({"seed": seed, "model": d, "generator": g, "class": c,
                                                "mean_margin_change": ch[c], "n_fa": n_fa,
                                                "shap_total_abs_err": err if c == "total" else float("nan")})
                else:
                    log(f"[a3] seed={seed} {d}: booster not reachable, SHAP omitted")
            log(f"[a3] seed={seed} {d} {g}: {n_fa} false alarms of {len(pool_test)} benign rows, "
                f"cleared coupled={cleared['coupled']} direct={cleared['direct']} both={cleared['both']}")
    log(f"[a3] seed={seed} done in {time.time() - t0:.0f}s")
    return rows


# ----------------------------------------------------------------------------- A4
def e4_rows(seed, D, thr, S, gens, sets, fams, X, n_flows: int, base_name: str) -> list[dict]:
    """E4 attack loop of run_seed_rev (greedy, strong, transfer from the strong attack on ``base_name``) for every
    defender in D through all four generators, at FPR 1e-3 (plateau threshold). ``S`` holds the clean scores."""
    rows = []
    held_none = "none"
    for f in fams:
        ft = sets[f]["test"]
        rng = np.random.default_rng([seed, _crc(f)])
        idx = np.sort(rng.choice(ft, size=min(n_flows, len(ft)), replace=False))
        Xf = X[idx]
        for gname in GEN_NAMES:
            ap = gens[gname]
            for groups, mult in BUDGETS:
                bl = budget_label(groups, mult)
                strong = {}
                for d in list(D) + [base_name]:
                    if d in strong:
                        continue
                    _reset(ap)
                    srng = np.random.default_rng([seed, _crc(f), _crc(bl), _crc(gname), _crc("strong"), _crc(d)])
                    strong[d] = strong_attack(D[d], Xf, None, groups, mult, srng, apply=ap)
                X_src = strong[base_name][1]
                for d in D:
                    _reset(ap)
                    path, _ = attack_path(D[d], Xf, None, groups, mult, "score", apply=ap)
                    transfer = D[d](X_src)
                    t = thr[d]
                    ok_t = bool(np.isfinite(t))
                    base = {"seed": seed, "model": d, "mode": "plateau", "fpr": FPR, "family": f,
                            "generator": gname, "budget": bl, "groups": "+".join(groups), "multiplier": mult,
                            "units": budget_units(groups, mult), "n_flows": len(idx), "held_out": held_none,
                            "recall_before": recall_or_nan(S[d][idx], t)}
                    nan = float("nan")
                    rows.append({**base, "attacker": "greedy",
                                 "recall_after": recall_at(path, t, True) if ok_t else nan})
                    rows.append({**base, "attacker": "strong",
                                 "recall_after": recall_from_scores(strong[d][0], t, True) if ok_t else nan})
                    rows.append({**base, "attacker": "transfer",
                                 "recall_after": recall_from_scores(transfer, t, True) if ok_t else nan})
                _reset(ap)
        log(f"[a4] seed={seed} E4 family={f} done")
    return rows


def a4_seed(cache, X, label, cfg: Config, seed: int, classes: dict) -> dict:
    t0 = time.time()
    y, sets, fams, pool_rows = _split(cache, label, seed)
    gens, _ = _generators(cache, X, seed)
    ben_te, cal = sets[BENIGN]["test"], sets[BENIGN]["cal"]
    pool_test = np.intersect1d(ben_te, pool_rows)
    cols = {"U": [j for j, f in enumerate(FEATURES) if classes[f] == "unreachable"],
            "U+C": [j for j, f in enumerate(FEATURES) if classes[f] != "direct"],
            "D": [j for j, f in enumerate(FEATURES) if classes[f] == "direct"],
            "All": list(range(X.shape[1]))}
    D = {}
    for name in SUBSETS:
        c = cols[name]
        if not c:
            log(f"[a4] seed={seed} subset {name} is empty: skipped")
            continue
        fn, _ = fit_clean("xgb", X[:, c], y, sets, fams, seed)
        D[name] = subset_score(fn, c)
        log(f"[a4] seed={seed} subset {name} ({len(c)} columns) trained ({time.time() - t0:.0f}s)")
    S = {d: fn(X) for d, fn in D.items()}
    thr = {}
    for d in D:
        t, ok, _, _ = plateau_threshold(S[d][cal], FPR)
        thr[d] = float(t) if ok else float("inf")
    rows = {"subset_clean": [], "subset_e4": [], "subset_mutben": []}
    for f in fams:
        ft = sets[f]["test"]
        for d in D:
            auc = float(roc_auc_score(np.r_[np.zeros(len(ben_te)), np.ones(len(ft))],
                                      np.r_[S[d][ben_te], S[d][ft]]))
            rows["subset_clean"].append({"seed": seed, "model": d, "family": f, "recall": recall_or_nan(S[d][ft], thr[d]),
                                         "auroc": auc, "n_family_test": len(ft), "threshold": thr[d],
                                         "fpr_test_realised": float(np.mean(S[d][ben_te] > thr[d]))
                                         if np.isfinite(thr[d]) else float("nan")})
    log(f"[a4] seed={seed} clean recall and AUROC done ({time.time() - t0:.0f}s)")
    rows["subset_e4"] = e4_rows(seed, D, thr, S, gens, sets, fams, X, cfg.n_flows, "All")
    log(f"[a4] seed={seed} E4 done ({time.time() - t0:.0f}s)")
    # mutated benign: the same rows and draws as run_seed_rev (MUTBEN_N rows, random budgets, tag as there)
    rs_pool = np.random.default_rng([seed, 6060])
    pool_test_s = np.sort(rs_pool.choice(pool_test, size=min(MUTBEN_N, len(pool_test)), replace=False))
    Xb = X[pool_test_s]
    for d in D:
        k = int(np.sum(S[d][pool_test_s] > thr[d])) if np.isfinite(thr[d]) else float("nan")
        rows["subset_mutben"].append({"seed": seed, "generator": "none", "mode_budget": "clean", "model": d,
                                      "threshold": thr[d], "n": len(pool_test_s), "k": k,
                                      "fpr": k / len(pool_test_s) if np.isfinite(thr[d]) else float("nan")})
    for gname in GEN_NAMES:
        Yr = _mutate(gens[gname], Xb, seed, _crc(gname) & 0xFF)
        for d in D:
            sc = D[d](Yr)
            k = int(np.sum(sc > thr[d])) if np.isfinite(thr[d]) else float("nan")
            rows["subset_mutben"].append({"seed": seed, "generator": gname, "mode_budget": "random", "model": d,
                                          "threshold": thr[d], "n": len(pool_test_s), "k": k,
                                          "fpr": k / len(pool_test_s) if np.isfinite(thr[d]) else float("nan")})
    log(f"[a4] seed={seed} mutated benign done ({time.time() - t0:.0f}s)")
    return rows


# ----------------------------------------------------------------------------- A2 (existing tables only)
def price_rows(run_dir: Path) -> pd.DataFrame:
    """Price of not knowing the attacker, from the tables of the revision run (no training).
    WCR per seed as in report_rev.wcr_long, attacker "all"; FPR under the target generator from mutben.csv."""
    e4, mutben = _load(run_dir, "e4"), _load(run_dir, "mutben")
    wcr = wcr_long(e4, pd.DataFrame())
    wcr = wcr[wcr["attacker"] == "all"]
    fold_of = {v: k for k, v in FOLD_HELD.items()}           # held-out generator -> fold that does not contain it
    rnd = mutben[mutben["mode_budget"] == "random"] if len(mutben) else mutben
    fcol = lambda d, m: f"fpr_{d}|{m}|{FPR:g}"

    def fpr_series(gen, model, mode):
        m = rnd[rnd["generator"] == gen].set_index("seed")
        return m[fcol(model, mode)].astype(float) if fcol(model, mode) in m.columns else pd.Series(dtype=float)

    specs = []
    for h in ("G1", "G2", "P"):
        t = fold_of[h]
        for stem, mode in (("MOSAIC", "mut"), ("B6", "plateau")):
            specs.append({"target": h, "informed": [("MOSAIC_all", "mut", h)],
                          "held": (fold_model(stem, t), mode, h)})
    for stem, mode in (("MOSAIC", "mut"), ("B6", "plateau")):
        specs.append({"target": "P2", "informed": [(fold_model(stem, "G1P"), mode, "P2"),
                                                   (fold_model(stem, "G2P"), mode, "P2")],
                      "held": (fold_model(stem, "G1G2"), mode, "P2")})
    out = []
    for sp in specs:
        inf = pd.concat([series(wcr, m, md, g) for m, md, g in sp["informed"]], axis=1).mean(axis=1, skipna=False)
        hm, hd, hg = sp["held"]
        held = series(wcr, hm, hd, hg)
        both = pd.concat([inf.rename("inf"), held.rename("held")], axis=1).dropna()
        gap = both["inf"] - both["held"]
        lo, hi = _ci(gap.to_numpy())
        f_inf = pd.concat([fpr_series(g, m, md) for m, md, g in sp["informed"]], axis=1).mean(axis=1, skipna=False)
        f_held = fpr_series(hg, hm, hd)
        out.append({"target": sp["target"],
                    "model_informed": "+".join(m for m, _, _ in sp["informed"]),
                    "mode_informed": sp["informed"][0][1],
                    "model_heldout": hm, "mode_heldout": hd,
                    "wcr_informed": float(both["inf"].mean()), "wcr_heldout": float(both["held"].mean()),
                    "gap": float(gap.mean()), "gap_lo": lo, "gap_hi": hi,
                    "residual": float(1.0 - both["inf"].mean()),
                    "fpr_informed": float(f_inf.dropna().mean()) if f_inf.notna().any() else float("nan"),
                    "fpr_heldout": float(f_held.dropna().mean()) if f_held.notna().any() else float("nan"),
                    "n_seeds": int(len(both))})
    return pd.DataFrame(out)


# ----------------------------------------------------------------------------- drivers
def read_classes(out: Path) -> dict:
    p = out / "reach_class.csv"
    if not p.exists():
        raise SystemExit(f"{p} not found: run the a1 analysis first (A3 and A4 read the class table)")
    t = pd.read_csv(p)
    return dict(zip(t["feature"], t["class"]))


def drive(analysis: str, out: Path, seeds: list[int], resume: bool, settings: dict, run_seed, tables: tuple,
          after=None) -> dict:
    """Seed loop shared by a1, a3 and a4: tables and run.json are written after every finished seed."""
    d = out / analysis
    d.mkdir(parents=True, exist_ok=True)
    meta_p = d / "run.json"
    acc = {t: [] for t in tables}
    done: list[dict] = []
    if meta_p.exists():
        if not resume:
            raise SystemExit(f"{meta_p} exists; pass --resume to keep its finished seeds")
        prev = json.loads(meta_p.read_text())
        if prev["settings"] != settings:
            raise SystemExit(f"--resume: {meta_p} holds a run with different settings {prev['settings']}")
        done = prev["seeds_done"]
        for t in tables:
            if (out / f"{t}.csv").exists():
                acc[t] = pd.read_csv(out / f"{t}.csv").to_dict("records")
        log(f"[{analysis}] resuming: seeds already done {[x['seed'] for x in done]}")
    finished = {x["seed"] for x in done}
    t0 = time.time()
    for seed in seeds:
        if seed in finished:
            continue
        ts = time.time()
        rows = run_seed(seed)
        for t, v in rows.items():
            acc[t].extend(v)
        for t in tables:
            if acc[t]:
                pd.DataFrame(acc[t]).to_csv(out / f"{t}.csv", index=False)
        if after is not None:
            after(acc, out)
        done.append({"seed": seed, "seconds": round(time.time() - ts, 1)})
        meta_p.write_text(json.dumps({"analysis": analysis, "settings": settings, "seeds_done": done,
                                      "total_seconds": round(sum(x["seconds"] for x in done), 1),
                                      "wall_seconds_this_call": round(time.time() - t0, 1)}, indent=2))
        log(f"[{analysis}] seed {seed} done in {done[-1]['seconds']} s")
    return {"seeds": done}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.causal_reach")
    ap.add_argument("analysis", choices=ANALYSES)
    ap.add_argument("--seeds", default=None, help="e.g. 0-4 (defaults: a1 0-4, a3 0-2, a4 0-4)")
    ap.add_argument("--out", default=str(OUT_DEFAULT))
    ap.add_argument("--dataset", default=DATASET, help="pcap2017 (primary), cicids2017_wed or pcap2018 (a1 only)")
    ap.add_argument("--resume", action="store_true", help="keep the finished seeds of an interrupted run")
    ap.add_argument("--n-flows", type=int, default=E4_FLOWS, help="E4 flows per family (a4)")
    ap.add_argument("--n-aug", type=int, default=2000, help="augmentation copies (a3, a4)")
    ap.add_argument("--limit-benign", type=int, default=0,
                    help="a3 smoke tests only: use this many benign test rows (0 = all)")
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    seeds = parse_seeds(args.seeds or DEFAULT_SEEDS.get(args.analysis, "0")) if args.analysis != "a2" else []
    t0 = time.time()
    log(f"[{args.analysis}] start: out {out}" + (f", seeds {seeds}" if seeds else " (existing tables only)"))

    if args.analysis == "a2":
        table = price_rows(REVISION_XGB)
        table.to_csv(out / "price.csv", index=False)
        pd.set_option("display.width", 200)
        print(table.to_string(index=False, float_format=lambda x: f"{x:.4f}"), flush=True)
        d = out / "a2"
        d.mkdir(parents=True, exist_ok=True)
        seeds_used = sorted(set(_load(REVISION_XGB, "e4")["seed"].unique().tolist()))
        (d / "run.json").write_text(json.dumps({"analysis": "a2", "source": str(REVISION_XGB),
                                                "seeds_used": seeds_used,
                                                "seconds": round(time.time() - t0, 1)}, indent=2))
        log(f"[a2] written to {out / 'price.csv'}: {round(time.time() - t0, 1)} s")
        return

    _mutation.STRONG_LEVELS = STRONG_LEVELS
    _mutation.STRONG_RESTARTS = STRONG_RESTARTS
    dataset = args.dataset
    if dataset != DATASET and args.analysis != "a1":
        raise SystemExit("--dataset other than pcap2017 is supported for a1 only")
    cache, _, fams, _, _ = load_dataset(dataset)
    used, table, view, X, label = analysis_families(cache, fams)
    table.to_csv(out / "families_used.csv", index=False)
    log(f"[{args.analysis}] {dataset}: families {', '.join(used)}; rows {len(X)}")

    if args.analysis == "a1":
        if dataset == DATASET:
            write_mono_p(out)
        drive("a1", out, seeds, args.resume, {"dataset": dataset, "seeds": seeds},
              lambda s: a1_seed(view, X, label, s), TABLES["a1"], after=a1_after)
    elif args.analysis == "a3":
        classes = read_classes(out)
        drive("a3", out, seeds, args.resume,
              {"dataset": DATASET, "n_aug": args.n_aug, "limit_benign": args.limit_benign},
              lambda s: a3_seed(view, X, label, Config(seed=s, n_flows=E4_FLOWS, n_aug=args.n_aug), s, classes,
                                args.limit_benign), TABLES["a3"])
    elif args.analysis == "a4":
        classes = read_classes(out)
        members = {"U": {"unreachable"}, "U+C": {"unreachable", "coupled"}, "D": {"direct"},
                   "All": set(CLASS_ORDER)}
        pd.DataFrame([{"subset": name, "feature": f, "class": classes[f]}
                      for name in SUBSETS for f in FEATURES if classes[f] in members[name]]
                     ).to_csv(out / "subset_cols.csv", index=False)
        drive("a4", out, seeds, args.resume,
              {"dataset": DATASET, "n_flows": args.n_flows, "n_aug": args.n_aug,
               "strong_levels": STRONG_LEVELS, "strong_restarts": STRONG_RESTARTS},
              lambda s: a4_seed(view, X, label, Config(seed=s, n_flows=args.n_flows, n_aug=args.n_aug), s, classes),
              TABLES["a4"])
    log(f"[{args.analysis}] finished in {round(time.time() - t0, 1)} s")


if __name__ == "__main__":
    main()
