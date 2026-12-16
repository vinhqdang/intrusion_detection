"""Per-seed evaluation of the revision study (docs/design_revision.md T8, docs/prereg_revision.md).

``run_seed_rev`` generalises ``evaluate_family.run_seed_family``. It builds the defenders of one model family:

  fold-free (no generator of the held-out set): base, xgb_robust (xgb only; NOT held out, reference only, its columns
      are derived from P and G2), B1, B2, B3a (xgb only), B3b, B5 (xgb only, xgb_had), MOSAIC_all;
  per LOGO fold T (held-out generator h): B6_T, MOSAIC_T and, for the full set, the ablations MOSAIC_T_mono,
      MOSAIC_T_mix, MOSAIC_T_sym; B4_T (xgb only: its PS proxy is computed from the training rows and the generators
      of T only, deviation 20).

Attacks: greedy, strong (query the defender) and transfer (strong rows built against the xgb base) on G1, G2, P and P2.
Fold-free defenders are attacked through all four generators; fold-specific ones through their held-out generator
and P2 only (the design's compute plan). Threshold modes (the attack paths are shared by all of them):
  plateau          the clean split-conformal threshold of ``robust.evaluate.plateau_threshold``;
  mut              ``mosaic.mutation_aware_threshold`` over the training generators of the defender's fold (T_fold,
                   or all three for fold-free models that are not fold-specific);
  mutT:<fold>      fold-free defenders only: the mutation-aware threshold calibrated on the generators of fold <fold>
                   (the "best baseline with mutation-aware calibration" ablation, FPR 1e-3 only).
A threshold that is not finite is not attainable: its recall, FPR and E4 entries are NaN (deviation 22).

Rows are plain dicts; ``revision`` writes them as CSV files.
"""

from __future__ import annotations

import time

import numpy as np
import xgboost as xgb
from sklearn.metrics import roc_auc_score

from idsbench.econ.mutation import apply_group, attack_path, build_group_index, recall_at, recall_from_scores, strong_attack
from idsbench.feasibility.common import BENIGN
from idsbench.feasibility.e2_lofo import _split_sets
from idsbench.robust.defenders import fit_known, fixed_budget_mutate, random_budget_mutate, robust_columns
from idsbench.robust.evaluate import budget_label, budget_units, plateau_threshold, wilson
from idsbench.robust.gen2 import BUDGETS, G2, TOUCHED

from .baselines2026 import (adv_sym, build_b2_mlp, build_b2_xgb, build_b3, build_b4, fit_clean, ps_drop_columns,
                            ps_fold, ps_rows, ps_share)
from .evaluate import MIN_FAMILY_ROWS, MUTBEN_N, FPRS, Config, _crc, family_names, p_changed_columns
from .extract import FEATURES
from .had import fit_had
from .heldout import apply_vector, surrogate, uap_eval, uap_search
from .models import fit
from .monotone import MONO, abbasi_spec, invariant_index, mono_index, violation_rate
from .mosaic import benign_copies, build_mosaic, cal_pool_rows, greedy_copies, mutation_aware_threshold
from .noise import noise_mutate
from .pgd import group_index, pgd_attack
from .pgen import PGen
from .pgen2 import PGen2

GEN_NAMES = ("G1", "G2", "P", "P2")
T_GENS = {"G1G2": ("G1", "G2"), "G1P": ("G1", "P"), "G2P": ("G2", "P"), "all": ("G1", "G2", "P")}
FOLDS = (("G1G2", "P"), ("G1P", "G2"), ("G2P", "G1"))         # (training set T, held-out generator h)
ABLATIONS = ("mono", "mix", "sym")
ATTACKERS = ("greedy", "strong", "transfer")
CAL_POOL_TAG = 31
REDUCED_FAMILY = ("lgbm", "cat", "mlp")
FOLD_FREE_BASELINES = ("B1", "B2", "B3a", "B3b", "B5")       # fold-free baselines that also get a mutT:<fold> threshold
SANITY_NOISE_TAG = 4141


def recall_or_nan(scores: np.ndarray, t: float) -> float:
    """Share of scores above the threshold; NaN when the threshold is not attainable (not finite)."""
    return float(np.mean(scores > t)) if np.isfinite(t) else float("nan")


def threshold_T(d: str, mode: str, fold_of: dict) -> tuple:
    """Generators whose mutated calibration sets the threshold of a mode (empty for plateau)."""
    if mode.startswith("mutT:"):
        return T_GENS[mode[len("mutT:"):]]
    if mode == "mut":
        return T_GENS[fold_of[d]] if d in fold_of else T_GENS["all"]
    return ()


def _timed_fit(name, fn, fits, seed):
    t = time.time()
    out = fn()
    fits.append({"seed": seed, "model": name, "seconds": round(time.time() - t, 1)})
    return out


def run_seed_rev(cache: dict, X: np.ndarray, label: np.ndarray, cfg: Config, family: str = "xgb",
                 model_set: str = "full", log=print) -> dict:
    t0 = time.time()
    seed = cfg.seed
    names = family_names(cache)
    fam = names[label]
    y = (label > 0).astype(int)
    sets, fams = _split_sets(fam, seed, MIN_FAMILY_ROWS)
    pool_rows = np.flatnonzero(cache["pool_row"] >= 0)
    gi = build_group_index(FEATURES)
    g2 = G2(FEATURES)
    apply1 = lambda Z, g, lv: apply_group(Z, gi, g, lv)
    pg = PGen(cache, X, seed)
    pg2 = PGen2(cache, X, seed)
    gens = {"G1": apply1, "G2": g2.apply, "P": pg, "P2": pg2}
    ben_tr, ben_te, cal = sets[BENIGN]["train"], sets[BENIGN]["test"], sets[BENIGN]["cal"]
    pool_train = np.intersect1d(ben_tr, pool_rows)
    pool_test = np.intersect1d(ben_te, pool_rows)
    log(f"[rev:{family}/{model_set}] seed={seed} families={fams} benign train/cal/test={len(ben_tr)}/{len(cal)}/"
        f"{len(ben_te)} pool train/test={len(pool_train)}/{len(pool_test)} ({time.time() - t0:.0f}s)")

    fits: list[dict] = []
    rows = {k: [] for k in ("thr", "clean", "e4", "mutben", "mono", "uap", "pgd", "shap", "stats", "fits", "mosaic",
                            "ps")}
    changed = p_changed_columns(X, sets, pool_train, pg, seed, log)
    robust_names = list(TOUCHED) + [c.lower() for c in changed]
    ridx = robust_columns(gi, robust_names)
    ctx = {"ridx": ridx, "apply1": apply1, "apply2": g2.apply, "n_aug": cfg.n_aug}
    D: dict = {}                    # defender name -> score function
    fold_of: dict = {}              # defender name -> training set T (fold-specific) or absent (fold-free)
    gens_for: dict = {}             # defender name -> generators it is attacked through

    if family == "xgb":
        fns = _timed_fit("xgb", lambda: fit_known(X, y, sets, fams, seed, ctx, which=("xgb", "xgb_robust")),
                         fits, seed)
        base_fn = fns["xgb"]
        D["xgb"] = base_fn
        D["xgb_robust"] = fns["xgb_robust"]
        base_mlp = _timed_fit("mlp_base", lambda: fit_clean("mlp", X, y, sets, fams, seed)[0], fits, seed)
    else:
        base_fn, _ = _timed_fit(family, lambda: fit_clean(family, X, y, sets, fams, seed), fits, seed)
        D[family] = base_fn
        base_mlp = None
    ben_idx = np.concatenate([ben_tr] + [sets[f]["train"] for f in fams])

    def mosaic(name, tname, T, ablate=()):
        """Fit one MOSAIC model and record its per-seed information (MONO choice, inner recall drop, copy counts)."""
        f, info = build_mosaic(family, X, y, fam, sets, fams, seed, base_fn, T, gens, gc, pool_train, FEATURES,
                               ablate=frozenset(ablate), log=log)
        rows["mosaic"].append({"seed": seed, "model": name, "fold": tname or "all",
                               "ablate": "+".join(sorted(ablate)) or "none", "T": "+".join(info["T"]),
                               "mono_set": info["mono_set"], "inner_drop": info["inner_drop"],
                               "n_atk": info["n_atk"], "n_ben": info["n_ben"]})
        return f

    # ---- fold-free baselines and MOSAIC_all
    if family != "mlp":          # B1 is a tree constraint; the MLP has only the soft penalty of MOSAIC
        D["B1"] = _timed_fit("B1", lambda: fit(family, X[ben_idx], y[ben_idx], seed,
                                               monotone=abbasi_spec(FEATURES)), fits, seed)
    if family == "xgb":
        D["B2"] = _timed_fit("B2", lambda: build_b2_xgb(X, y, sets, fams, seed, base_mlp=base_mlp,
                                                        n_rows=cfg.n_aug)[0], fits, seed)
    elif family == "mlp":
        D["B2"] = _timed_fit("B2", lambda: build_b2_mlp(X, y, sets, fams, seed), fits, seed)
    D["B3b"] = _timed_fit("B3b", lambda: build_b3(family, X, y, sets, fams, seed, cfg.n_aug, "sym"), fits, seed)
    ps_shares = {}
    if family == "xgb":
        D["B3a"] = _timed_fit("B3a", lambda: build_b3("xgb", X, y, sets, fams, seed, cfg.n_aug, "aug"), fits, seed)
        D["B5"] = _timed_fit("B5", lambda: fit_had(X, y, sets, fams, seed, FEATURES)[0], fits, seed)
        # B4 (fold-specific): PS proxy per generator on the packet-bearing training rows of this seed, then per fold
        ps_r = ps_rows(sets, fams, pool_rows, seed)
        ps_shares = {g: ps_share(gens[g], X[ps_r]) for g in ("G1", "G2", "P")}
        for tname, _h in FOLDS:
            ps_T = ps_fold(ps_shares, T_GENS[tname])
            drop = set(ps_drop_columns(ps_T).tolist())
            D[f"B4_{tname}"] = _timed_fit(f"B4_{tname}", lambda: build_b4(X, y, sets, fams, seed, ps_T),
                                          fits, seed)
            fold_of[f"B4_{tname}"] = tname
            for j, feat in enumerate(FEATURES):
                rows["ps"].append({"seed": seed, "fold": tname, "feature": feat, "PS": float(ps_T[j]),
                                   "dropped": j in drop, "n_rows": len(ps_r)})

    # greedy copies, computed once per seed and shared by every fold (against the clean base of the family)
    gc = _timed_fit("greedy_copies", lambda: greedy_copies(base_fn, X, sets, fams, seed,
                                                           {"G1": apply1, "G2": g2.apply, "P": pg},
                                                           n_max=cfg.n_aug), fits, seed)
    pg.reset()
    for tname, h in FOLDS:
        T = list(T_GENS[tname])
        Tg = {g: gens[g] for g in T}
        D[f"B6_{tname}"] = _timed_fit(f"B6_{tname}", lambda: adv_sym(family, X, y, sets, fams, seed, base_fn, Tg,
                                                                     pool_train, cfg.n_aug), fits, seed)
        D[f"MOSAIC_{tname}"] = _timed_fit(f"MOSAIC_{tname}", lambda: mosaic(f"MOSAIC_{tname}", tname, T),
                                          fits, seed)
        fold_of[f"B6_{tname}"] = tname
        fold_of[f"MOSAIC_{tname}"] = tname
        if model_set == "full":
            for ab in ABLATIONS:
                nm = f"MOSAIC_{tname}_{ab}"
                D[nm] = _timed_fit(nm, lambda: mosaic(nm, tname, T, (ab,)), fits, seed)
                fold_of[nm] = tname
    D["MOSAIC_all"] = _timed_fit("MOSAIC_all", lambda: mosaic("MOSAIC_all", None, list(T_GENS["all"])),
                                 fits, seed)
    pg.reset()
    held = dict(FOLDS)
    for d in D:
        gens_for[d] = list(GEN_NAMES) if d not in fold_of else [held[fold_of[d]], "P2"]
    log(f"[rev:{family}] seed={seed} defenders trained: {', '.join(D)} ({time.time() - t0:.0f}s)")

    # ---- clean scores and thresholds (plateau, mutation-aware, and mutation-aware on each fold for fold-free models)
    S = {d: fn(X) for d, fn in D.items()}
    calpool = cal_pool_rows(sets, pool_rows, seed)
    Yc = {}
    for k, g in enumerate(("G1", "G2", "P")):
        if hasattr(gens[g], "reset"):
            gens[g].reset()
        Yc[g] = random_budget_mutate(gens[g], X[calpool], seed, tag=CAL_POOL_TAG + k)
        if hasattr(gens[g], "reset"):
            gens[g].reset()
    SC = {d: {g: D[d](Yc[g]) for g in ("G1", "G2", "P")} for d in D}
    thr: dict = {}                  # defender -> mode -> {fpr: threshold}
    for d in D:
        t_group = threshold_T(d, "mut", fold_of)
        thr[d] = {"plateau": {}, "mut": {}}
        for fpr in FPRS:
            t, ok, _, _ = plateau_threshold(S[d][cal], fpr)
            thr[d]["plateau"][fpr] = float(t) if ok else float("inf")
            tm, okm = mutation_aware_threshold(S[d][cal], {g: SC[d][g] for g in t_group}, alpha=fpr)
            thr[d]["mut"][fpr] = tm if okm else float("inf")
        if d in FOLD_FREE_BASELINES:
            for tname, _h in FOLDS:
                tm, okm = mutation_aware_threshold(S[d][cal], {g: SC[d][g] for g in T_GENS[tname]}, alpha=1e-3)
                thr[d][f"mutT:{tname}"] = {1e-3: tm if okm else float("inf")}
    for d in [d for d in ("B3a", "B3b") if d in D]:
        rows["thr"].append({"seed": seed, "model": d, "mode": "margin0", "fpr": float("nan"), "threshold": 0.0,
                            "attainable": True, "fpr_test_realised": float(np.mean(S[d][ben_te] > 0.0)),
                            "fpr_test_ci_lo": float("nan"), "fpr_test_ci_hi": float("nan"),
                            "n_benign_test": len(ben_te), "fold": "none", "T": ""})
    for d in D:
        for mode, tf in thr[d].items():
            for fpr, tt in tf.items():
                ok_t = bool(np.isfinite(tt))
                k_test = float(np.sum(S[d][ben_te] > tt)) if ok_t else float("nan")
                lo, hi = wilson(k_test, len(ben_te)) if ok_t else (float("nan"), float("nan"))
                rows["thr"].append({"seed": seed, "model": d, "mode": mode, "fpr": fpr, "threshold": tt,
                                    "attainable": ok_t,
                                    "fpr_test_realised": k_test / len(ben_te) if ok_t else float("nan"),
                                    "fpr_test_ci_lo": lo, "fpr_test_ci_hi": hi, "n_benign_test": len(ben_te),
                                    "fold": fold_of.get(d, "none"),
                                    "T": "+".join(threshold_T(d, mode, fold_of))})
    log(f"[rev:{family}] seed={seed} thresholds set ({time.time() - t0:.0f}s)")

    # ---- clean recall and AUROC
    for f in fams:
        ft = sets[f]["test"]
        for d in D:
            auc = float(roc_auc_score(np.r_[np.zeros(len(ben_te)), np.ones(len(ft))],
                                      np.r_[S[d][ben_te], S[d][ft]]))
            for mode, tf in thr[d].items():
                for fpr, t in tf.items():
                    rows["clean"].append({"seed": seed, "model": d, "mode": mode, "fpr": fpr, "family": f,
                                          "recall": recall_or_nan(S[d][ft], t),
                                          "n_family_test": len(ft), "auroc": auc})

    # ---- attacks (E4) on sampled test flows of every family
    base_name = "xgb" if family == "xgb" else family
    for f in fams:
        ft = sets[f]["test"]
        rng = np.random.default_rng([seed, _crc(f)])
        idx = np.sort(rng.choice(ft, size=min(cfg.n_flows, len(ft)), replace=False))
        Xf = X[idx]
        for gname in GEN_NAMES:
            ap = gens[gname]
            for groups, mult in BUDGETS:
                bl = budget_label(groups, mult)
                defs = [d for d in D if gname in gens_for[d]]
                strong = {}
                for d in defs + [base_name]:
                    if d in strong:
                        continue
                    if hasattr(ap, "reset"):
                        ap.reset()
                    srng = np.random.default_rng([seed, _crc(f), _crc(bl), _crc(gname), _crc("strong"), _crc(d)])
                    strong[d] = strong_attack(D[d], Xf, None, groups, mult, srng, apply=ap)
                X_src = strong[base_name][1]
                for d in defs:
                    if hasattr(ap, "reset"):
                        ap.reset()
                    path, _ = attack_path(D[d], Xf, None, groups, mult, "score", apply=ap)
                    transfer = D[d](X_src)
                    for mode, tf in thr[d].items():
                        for fpr, t in tf.items():
                            if fpr == 1e-4 and mode != "plateau":
                                continue
                            ok_t = bool(np.isfinite(t))
                            base = {"seed": seed, "model": d, "mode": mode, "fpr": fpr, "family": f,
                                    "generator": gname, "budget": bl, "groups": "+".join(groups),
                                    "multiplier": mult, "units": budget_units(groups, mult), "n_flows": len(idx),
                                    "held_out": held[fold_of[d]] if d in fold_of else "none",
                                    "recall_before": recall_or_nan(S[d][idx], t)}
                            nan = float("nan")
                            rows["e4"].append({**base, "attacker": "greedy",
                                               "recall_after": recall_at(path, t, True) if ok_t else nan})
                            rows["e4"].append({**base, "attacker": "strong",
                                               "recall_after": recall_from_scores(strong[d][0], t, True) if ok_t else nan})
                            rows["e4"].append({**base, "attacker": "transfer",
                                               "recall_after": recall_from_scores(transfer, t, True) if ok_t else nan})
                if hasattr(ap, "reset"):
                    ap.reset()
        log(f"[rev:{family}] seed={seed} E4 family={f} ({time.time() - t0:.0f}s)")

        # MONO-violation rows: share of states with a MONO decrease, per generator and budget (certificate check)
        mono_idx = mono_index(FEATURES, names=MONO)
        for gname in GEN_NAMES:
            ap = gens[gname]
            for groups, mult in BUDGETS:
                if hasattr(ap, "reset"):
                    ap.reset()
                Y = fixed_budget_mutate(ap, Xf, groups, mult)
                rows["mono"].append({"seed": seed, "family": f, "generator": gname,
                                     "budget": budget_label(groups, mult),
                                     "violation_rate": violation_rate(Xf, Y, mono_idx)})
            if hasattr(ap, "reset"):
                ap.reset()

        # PGD sanity (B2's own attack): PGD crafted against the clean base MLP, scored by the base and B2
        src_fn = base_mlp if base_mlp is not None else (base_fn if family == "mlp" else None)
        if src_fn is not None:
            net, std = src_fn.parts
            adv = pgd_attack(net, std, Xf, m=5.0, steps=10, seed=seed, gi=group_index())
            for name in ((family, "B2") if family in ("xgb", "mlp") else ()):
                if name not in D:
                    continue
                t = thr[name]["plateau"][1e-3]
                rows["pgd"].append({"seed": seed, "family": f, "model": name, "attack": "pgd_base_mlp",
                                    "recall_after": recall_or_nan(D[name](adv), t),
                                    "recall_before": recall_or_nan(S[name][idx], t)})
        # B5's in-distribution sanity (its own surrogate class is budget noise): recall of noise-mutated test attacks
        if "B5" in D:
            nz = noise_mutate(Xf, np.random.default_rng([seed, _crc(f), SANITY_NOISE_TAG]), "budget")
            for name in ("xgb", "B5"):
                t = thr[name]["plateau"][1e-3]
                rows["pgd"].append({"seed": seed, "family": f, "model": name, "attack": "budget_noise",
                                    "recall_after": recall_or_nan(D[name](nz), t),
                                    "recall_before": recall_or_nan(S[name][idx], t)})

    # mutated benign (clean, random and fixed budgets), every generator including P2
    rs_pool = np.random.default_rng([seed, 6060])
    pool_test_s = np.sort(rs_pool.choice(pool_test, size=min(MUTBEN_N, len(pool_test)), replace=False))
    Xb = X[pool_test_s]

    def counts_row(gname, mode, budget, groups, mult, scores):
        r = {"seed": seed, "generator": gname, "mode_budget": mode, "budget": budget, "groups": groups,
             "multiplier": mult, "n": len(pool_test_s)}
        for d in scores:
            for tm, tf in thr[d].items():
                for fpr, t in tf.items():
                    if np.isfinite(t):
                        k = int(np.sum(scores[d] > t))
                        r[f"k_{d}|{tm}|{fpr:g}"] = k
                        r[f"fpr_{d}|{tm}|{fpr:g}"] = k / r["n"]
                    else:
                        r[f"k_{d}|{tm}|{fpr:g}"] = float("nan")
                        r[f"fpr_{d}|{tm}|{fpr:g}"] = float("nan")
        return r

    rows["mutben"].append(counts_row("none", "clean", "none", "", float("nan"),
                                     {d: S[d][pool_test_s] for d in D}))
    for gname in GEN_NAMES:
        ap = gens[gname]
        if hasattr(ap, "reset"):
            ap.reset()
        Yr = random_budget_mutate(ap, Xb, seed, tag=_crc(gname) & 0xFF)
        rows["mutben"].append(counts_row(gname, "random", "random", "", float("nan"),
                                         {d: D[d](Yr) for d in D if gname in gens_for[d]}))
        for groups, mult in BUDGETS:
            if hasattr(ap, "reset"):
                ap.reset()
            Yfx = fixed_budget_mutate(ap, Xb, groups, mult)
            rows["mutben"].append(counts_row(gname, "fixed", budget_label(groups, mult), "+".join(groups), mult,
                                             {d: D[d](Yfx) for d in D if gname in gens_for[d]}))
        if hasattr(ap, "reset"):
            ap.reset()
    log(f"[rev:{family}] seed={seed} mutated benign done ({time.time() - t0:.0f}s)")

    # HA2: universal perturbations through P and through P2 (no defender queried)
    sur_fn, sur_thr = surrogate(X, y, sets, fams, seed)
    thresholds = {d: {mode: tf[1e-3] for mode, tf in thr[d].items() if 1e-3 in tf} for d in D}
    for gname in ("P", "P2"):
        ap = gens[gname]
        if hasattr(ap, "reset"):
            ap.reset()
        vec = uap_search(ap, sur_fn, sur_thr, X, sets, fams, seed)
        for r in uap_eval(ap, vec, X, sets, fams, cfg.n_flows, seed, D, thresholds):
            r["generator"] = gname
            rows["uap"].append(r)
        if hasattr(ap, "reset"):
            ap.reset()
    log(f"[rev:{family}] seed={seed} HA2 done ({time.time() - t0:.0f}s)")

    # TreeSHAP decomposition of the base xgb evading drops (MONO, INVARIANT, NONMONO), greedy path under G1 and P
    if family == "xgb":
        mono_i = mono_index(FEATURES, names=MONO)
        inv_i = invariant_index(FEATURES)
        base_model = fns["base"]
        f0 = sets[fams[0]]["test"] if fams else None
        if f0 is not None:
            sel = np.sort(np.random.default_rng([seed, 5858]).choice(f0, size=min(cfg.n_flows, len(f0)),
                                                                     replace=False))
            Xs = X[sel]
            for gname in ("G1", "P"):
                ap = gens[gname]
                if hasattr(ap, "reset"):
                    ap.reset()
                _, Xm = attack_path(base_fn, Xs, None, BUDGETS[-1][0], BUDGETS[-1][1], "score", apply=ap)
                booster = base_model.get_booster()
                C0 = booster.predict(xgb.DMatrix(np.asarray(Xs, dtype=float)), pred_contribs=True)
                C1 = booster.predict(xgb.DMatrix(np.asarray(Xm, dtype=float)), pred_contribs=True)
                dl = (C1 - C0)[:, :-1]                 # per-feature change of the margin, last column = bias
                for name, cols in (("MONO", mono_i), ("INVARIANT", inv_i),
                                   ("NONMONO", np.setdiff1d(np.arange(X.shape[1]), np.r_[mono_i, inv_i]))):
                    rows["shap"].append({"seed": seed, "generator": gname, "group": name,
                                         "mean_margin_change": float(np.mean(dl[:, cols].sum(axis=1)))})
                if hasattr(ap, "reset"):
                    ap.reset()

    rows["stats"].append({"seed": seed, "p_states": pg.stats["states"],
                          "p_resplit_states": pg.stats["resplit_states"],
                          "p2_states": pg2.stats["states"], "p2_resplit_states": pg2.stats["resplit_states"]})
    rows["fits"].extend(fits)
    log(f"[rev:{family}] seed={seed} done in {time.time() - t0:.0f}s")
    return rows


def ps_documentation(cache: dict, X: np.ndarray, label: np.ndarray, seed: int = 0) -> dict:
    """PS proxy per LOGO fold for one seed, as documentation (configs/ps_cicflowmeter.csv). Uses the same rows and
    generators as ``run_seed_rev``; the per-seed values are also written to the ``ps`` table of every run."""
    names = family_names(cache)
    fam = names[label]
    sets, fams = _split_sets(fam, seed, MIN_FAMILY_ROWS)
    pool_rows = np.flatnonzero(cache["pool_row"] >= 0)
    gi = build_group_index(FEATURES)
    g2 = G2(FEATURES)
    gens = {"G1": lambda Z, g, lv: apply_group(Z, gi, g, lv), "G2": g2.apply, "P": PGen(cache, X, seed)}
    ps_r = ps_rows(sets, fams, pool_rows, seed)
    shares = {g: ps_share(gens[g], X[ps_r]) for g in ("G1", "G2", "P")}
    return {t: ps_fold(shares, T_GENS[t]) for t, _h in FOLDS}
