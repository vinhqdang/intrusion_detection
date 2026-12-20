"""Defences configured from the packet-derived reach (docs/jnsm_extensions.md, experiment B).

Each defence of the study needs to know what the attacker can change. The published versions take that knowledge from
feature-space attackers (G1 = Scale, G2 = Add). Here the same four defences take it from the packet-level attacker
P (Packet) alone, the attacker that the reach analysis uses:

  defence     feature-space source (FS)            packet source (PK)
  Monotone    +1 constraints on MONO (B1)          MONO minus the features that P decreases on >0.1% of the
                                                    perturbability rows (``mono_pk``)
  Removal     B4 with PS from G1 and G2            B4 with PS from P
  Symmetric   B6 trained on G1 and G2 copies       B6 trained on P copies
  Combined    MOSAIC_{G1,G2}                       MOSAIC_{P}

Every model is attacked through all four attackers (G1, G2, P, P2) with greedy, strong and transfer search over the
21 budgets, and benign test flows are altered by each attacker at random budgets (altered-benign FPR). Burst (P2) is
unseen by every model, so it is the common held-out test. Thresholds: split-conformal at FPR 1e-3 on clean
calibration; Combined uses the mutation-aware threshold over its own training attackers, as in the study.

    python -I -m idsbench.pcap.reach_defences --seeds 0-9 --out results/reach_defences
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd

from idsbench.econ import mutation as _mutation
from idsbench.econ.mutation import apply_group, attack_path, build_group_index, recall_at, recall_from_scores, strong_attack
from idsbench.feasibility.common import BENIGN
from idsbench.robust.defenders import fixed_budget_mutate, random_budget_mutate
from idsbench.robust.evaluate import budget_label, plateau_threshold
from idsbench.robust.gen2 import BUDGETS, G2

from .baselines2026 import adv_sym, build_b4, fit_clean, ps_drop_columns, ps_fold, ps_rows, ps_share
from .causal_reach import _split, log, parse_seeds
from .evaluate import MUTBEN_N, Config, _crc, family_names
from .evaluate_rev import CAL_POOL_TAG, GEN_NAMES
from .extract import FEATURES
from .monotone import MONO, abbasi_spec, mono_index
from .mosaic import build_mosaic, cal_pool_rows, greedy_copies, mutation_aware_threshold
from .pgen import PGen
from .pgen2 import PGen2
from .replicate import analysis_families, load_dataset

SOURCES = {"FS": ("G1", "G2"), "PK": ("P",)}
ALL_SOURCES = {**SOURCES, "BOTH": ("G1", "G2", "P")}
SHARE_MIN = 0.001
STRONG_LEVELS = 5
STRONG_RESTARTS = 1
FPR = 1e-3


def mono_decrease_share(apply, X_rows: np.ndarray, names=MONO) -> dict:
    """Per MONO feature, the largest share (over the 21 budgets) of rows in which it decreases under ``apply``."""
    idx = mono_index(FEATURES, names=names)
    worst = np.zeros(len(idx))
    for groups, mult in BUDGETS:
        if hasattr(apply, "reset"):
            apply.reset()
        Y = fixed_budget_mutate(apply, X_rows, groups, mult)
        x, yv = X_rows[:, idx], Y[:, idx]
        dec = yv < x - 1e-9 * np.maximum(np.abs(x), 1.0)
        worst = np.maximum(worst, dec.mean(axis=0))
    if hasattr(apply, "reset"):
        apply.reset()
    return {FEATURES[j]: float(w) for j, w in zip(idx, worst)}


def mono_pk(dec: dict, share_min: float = SHARE_MIN) -> tuple:
    """MONO without the features that the packet-level attacker decreases on more than ``share_min`` of the rows."""
    return tuple(f for f in MONO if dec.get(f, 0.0) <= share_min)


def run_seed(view, X, label, seed: int, n_flows: int = 300, n_aug: int = 2000, sources=("FS", "PK"),
             monotone: bool = True) -> dict:
    t0 = time.time()
    cfg = Config(seed=seed, n_flows=n_flows, n_aug=n_aug)
    y, sets, fams, pool_rows = _split(view, label, seed)
    fam = family_names(view)[label]
    gi = build_group_index(FEATURES)
    g2 = G2(FEATURES)
    pg, pg2 = PGen(view, X, seed), PGen2(view, X, seed)
    gens = {"G1": lambda Z, g, lv: apply_group(Z, gi, g, lv), "G2": g2.apply, "P": pg, "P2": pg2}
    ben_tr, ben_te, cal = sets[BENIGN]["train"], sets[BENIGN]["test"], sets[BENIGN]["cal"]
    pool_train = np.intersect1d(ben_tr, pool_rows)
    pool_test = np.intersect1d(ben_te, pool_rows)
    rows = {k: [] for k in ("info", "clean", "e4", "mutben")}

    base_fn = fit_clean("xgb", X, y, sets, fams, seed)[0]
    D = {"xgb": base_fn}
    T_of = {"xgb": ()}
    # reach source: PS shares and MONO decreases on the perturbability rows of the seed
    ps_r = ps_rows(sets, fams, pool_rows, seed)
    shares = {g: ps_share(gens[g], X[ps_r]) for g in ("G1", "G2", "P")}
    dec = mono_decrease_share(pg, X[ps_r])
    mpk = mono_pk(dec)
    rows["info"].append({"seed": seed, "item": "mono_pk", "value": "|".join(mpk)})
    rows["info"].append({"seed": seed, "item": "mono_dropped", "value": "|".join(f for f in MONO if f not in mpk)})
    rows["info"].append({"seed": seed, "item": "mono_decrease", "value": json.dumps(dec)})
    if monotone:
        D["Monotone-FS"] = fit_clean("xgb", X, y, sets, fams, seed, monotone=abbasi_spec(FEATURES))[0]
        D["Monotone-PK"] = fit_clean("xgb", X, y, sets, fams, seed, monotone=abbasi_spec(FEATURES, names=mpk))[0]
        T_of["Monotone-FS"] = SOURCES["FS"]
        T_of["Monotone-PK"] = SOURCES["PK"]
    gc = greedy_copies(base_fn, X, sets, fams, seed, {g: gens[g] for g in ("G1", "G2", "P")}, n_max=n_aug)
    pg.reset()
    for src in sources:
        T = ALL_SOURCES[src]
        ps_T = ps_fold(shares, T)
        drop = [FEATURES[j] for j in ps_drop_columns(ps_T)]
        rows["info"].append({"seed": seed, "item": f"removal_drop_{src}", "value": "|".join(drop)})
        D[f"Removal-{src}"] = build_b4(X, y, sets, fams, seed, ps_T)
        D[f"Symmetric-{src}"] = adv_sym("xgb", X, y, sets, fams, seed, base_fn, {g: gens[g] for g in T},
                                        pool_train, n_aug)
        D[f"Combined-{src}"] = build_mosaic("xgb", X, y, fam, sets, fams, seed, base_fn, list(T), gens, gc,
                                            pool_train, FEATURES, log=log)[0]
        for k in ("Removal", "Symmetric", "Combined"):
            T_of[f"{k}-{src}"] = T
        pg.reset()
    log(f"[reachdef] seed={seed} trained {', '.join(D)}; MONO-PK drops {[f for f in MONO if f not in mpk]} "
        f"({time.time() - t0:.0f}s)")

    # thresholds
    S = {d: fn(X) for d, fn in D.items()}
    calpool = cal_pool_rows(sets, pool_rows, seed)
    Yc = {}
    for k, g in enumerate(("G1", "G2", "P")):
        if hasattr(gens[g], "reset"):
            gens[g].reset()
        Yc[g] = random_budget_mutate(gens[g], X[calpool], seed, tag=CAL_POOL_TAG + k)
        if hasattr(gens[g], "reset"):
            gens[g].reset()
    thr = {}
    for d in D:
        if d.startswith("Combined"):
            t, ok = mutation_aware_threshold(S[d][cal], {g: D[d](Yc[g]) for g in T_of[d]}, alpha=FPR)
        else:
            t, ok, _, _ = plateau_threshold(S[d][cal], FPR)
        thr[d] = float(t) if ok else float("inf")
        rows["clean"].append({"seed": seed, "model": d, "family": "", "metric": "fpr_clean_test",
                              "value": float(np.mean(S[d][ben_te] > thr[d]))})
    for f in fams:
        ft = sets[f]["test"]
        for d in D:
            rows["clean"].append({"seed": seed, "model": d, "family": f, "metric": "clean_recall",
                                  "value": float(np.mean(S[d][ft] > thr[d]))})

    # attacks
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
                for d in D:
                    if hasattr(ap, "reset"):
                        ap.reset()
                    srng = np.random.default_rng([seed, _crc(f), _crc(bl), _crc(gname), _crc("strong"), _crc(d)])
                    strong[d] = strong_attack(D[d], Xf, None, groups, mult, srng, apply=ap)
                X_src = strong["xgb"][1]
                for d in D:
                    if hasattr(ap, "reset"):
                        ap.reset()
                    path, _ = attack_path(D[d], Xf, None, groups, mult, "score", apply=ap)
                    t = thr[d]
                    ok = bool(np.isfinite(t))
                    rows["e4"].append({"seed": seed, "model": d, "family": f, "generator": gname, "budget": bl,
                                       "greedy": recall_at(path, t, ok),
                                       "strong": recall_from_scores(strong[d][0], t, ok),
                                       "transfer": recall_from_scores(D[d](X_src), t, ok)})
                if hasattr(ap, "reset"):
                    ap.reset()
        log(f"[reachdef] seed={seed} family={f} ({time.time() - t0:.0f}s)")

    # altered benign
    rs = np.random.default_rng([seed, 6060])
    pts = np.sort(rs.choice(pool_test, size=min(MUTBEN_N, len(pool_test)), replace=False))
    for gname in GEN_NAMES:
        ap = gens[gname]
        if hasattr(ap, "reset"):
            ap.reset()
        Yr = random_budget_mutate(ap, X[pts], seed, tag=_crc(gname) & 0xFF)
        if hasattr(ap, "reset"):
            ap.reset()
        for d in D:
            k = int(np.sum(D[d](Yr) > thr[d])) if np.isfinite(thr[d]) else -1
            rows["mutben"].append({"seed": seed, "model": d, "generator": gname, "n": len(pts), "k": k,
                                   "fpr": k / len(pts) if k >= 0 else float("nan")})
    log(f"[reachdef] seed={seed} done in {time.time() - t0:.0f}s")
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.reach_defences")
    ap.add_argument("--seeds", default="0-9")
    ap.add_argument("--out", default="results/reach_defences")
    ap.add_argument("--n-flows", type=int, default=300)
    ap.add_argument("--sources", default="FS,PK", help="comma-separated: FS, PK, BOTH")
    ap.add_argument("--no-monotone", action="store_true")
    args = ap.parse_args(argv)
    _mutation.STRONG_LEVELS = STRONG_LEVELS
    _mutation.STRONG_RESTARTS = STRONG_RESTARTS
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cache, _, fams, _, _ = load_dataset("pcap2017")
    used, _t, view, X, label = analysis_families(cache, fams)
    for seed in parse_seeds(args.seeds):
        d = out / f"seed{seed}"
        if (d / "done.json").exists():
            log(f"[reachdef] seed {seed} done, skipped")
            continue
        t0 = time.time()
        rows = run_seed(view, X, label, seed, n_flows=args.n_flows, sources=tuple(args.sources.split(",")),
                        monotone=not args.no_monotone)
        d.mkdir(parents=True, exist_ok=True)
        for k, v in rows.items():
            pd.DataFrame(v).to_csv(d / f"{k}.csv", index=False)
        (d / "done.json").write_text(json.dumps({"seed": seed, "seconds": round(time.time() - t0, 1)}))


if __name__ == "__main__":
    main()
