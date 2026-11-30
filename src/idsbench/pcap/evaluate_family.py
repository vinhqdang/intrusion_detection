"""Per-seed evaluation of one new model family (design/design_pcap2.md section 2.1).

For a family F (lgbm, cat, mlp or ftt) the defenders are built on F's own clean base, with the attack copies greedy
against that base:
  F                  clean base;
  F_adv_naive_G1     + G1 attack copies;
  F_adv_sym_G1G2     + G1 and G2 attack and benign copies, half each;
  F_adv_sym_P        + P attack and benign copies (oracle).
Attackers on each defender: greedy and strong (5 levels, 1 restart) query the defender's own score; transfer uses the
strong rows built against the xgb reference, scored by the defender. The generic pieces (splits, thresholds, attackers,
recall, mutated-benign counts) are the ones of ``evaluate.run_seed``. Dataset-level tables (realism, relative errors,
timing check) come from the xgb run of the same dataset and are not repeated here.
"""

from __future__ import annotations

import time

import numpy as np
from sklearn.metrics import roc_auc_score

from idsbench.econ.mutation import apply_group, attack_path, build_group_index, recall_at, recall_from_scores, strong_attack
from idsbench.feasibility.common import BENIGN
from idsbench.feasibility.e2_lofo import _split_sets
from idsbench.robust.defenders import _random_budget, augment_attacks, augment_benign, fixed_budget_mutate, random_budget_mutate
from idsbench.robust.evaluate import budget_label, plateau_threshold, wilson
from idsbench.robust.gen2 import BUDGETS, G2

from .evaluate import (MIN_FAMILY_ROWS, MUTBEN_N, N_AUG, N_BENIGN_PKT_TRAIN, FPRS, Config, _crc, _reset,
                       family_names)
from .extract import FEATURES
from .models import LAST, fit
from .pgen import PGen


def defender_names(family: str) -> tuple[str, ...]:
    return (family, f"{family}_adv_naive_G1", f"{family}_adv_sym_G1G2", f"{family}_adv_sym_P")


def _fit_aug(family, X, y, idx, attacks, benign, seed, log=None):
    parts = [X[idx], attacks]
    labels = [y[idx], np.ones(len(attacks), dtype=int)]
    if benign is not None and len(benign):
        parts.append(benign)
        labels.append(np.zeros(len(benign), dtype=int))
    return _timed(family, np.vstack(parts), np.concatenate(labels), seed, log)


def _timed(family, X, y, seed, log=None):
    """Fit one model; returns (score function, seconds, epochs (NaN for tree models))."""
    LAST.clear()
    t = time.time()
    f = fit(family, X, y, seed, log)
    return f, round(time.time() - t, 1), LAST.get("epochs", float("nan"))


def build_defenders(family, X, y, sets, fams, seed, n_aug, pg, apply1, g2, log=print):
    """Score functions of the four defenders of one family, plus the xgb reference (transfer source)."""
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + [sets[f]["train"] for f in fams])
    xgb_fn, _, _ = _timed("xgb", X[idx], y[idx], seed)
    base_fn, sec, ep = _timed(family, X[idx], y[idx], seed, log)
    fits = [{"seed": seed, "model": family, "seconds": sec, "epochs": ep}]
    out = {family: base_fn, "xgb": xgb_fn}
    # adv_naive_G1
    a1 = augment_attacks(base_fn, X, sets, fams, apply1, seed, tag=1, n_max=n_aug)
    out[f"{family}_adv_naive_G1"], sec, ep = _fit_aug(family, X, y, idx, a1, None, seed, log)
    fits.append({"seed": seed, "model": f"{family}_adv_naive_G1", "seconds": sec, "epochs": ep})
    # adv_sym_G1G2: half G1, half G2 attack copies, each with the same number of benign copies
    a1h = augment_attacks(base_fn, X, sets, fams, apply1, seed, tag=2, n_max=n_aug // 2)
    a2h = augment_attacks(base_fn, X, sets, fams, g2.apply, seed, tag=3, n_max=n_aug // 2)
    b1h = augment_benign(X, ben_tr, len(a1h), apply1, seed, tag=2)
    b2h = augment_benign(X, ben_tr, len(a2h), g2.apply, seed, tag=3)
    out[f"{family}_adv_sym_G1G2"], sec, ep = _fit_aug(family, X, y, idx, np.vstack([a1h, a2h]),
                                                       np.vstack([b1h, b2h]), seed, log)
    fits.append({"seed": seed, "model": f"{family}_adv_sym_G1G2", "seconds": sec, "epochs": ep})
    # adv_sym_P (oracle): P attack copies greedy against the same base, P benign copies with random budgets
    att_p = augment_attacks(base_fn, X, sets, fams, pg, seed, tag=4, n_max=n_aug)
    pool_train = np.intersect1d(ben_tr, np.flatnonzero(pg.base_a >= 0))
    rng = np.random.default_rng([seed, 4444])
    src = rng.choice(pool_train, size=min(N_BENIGN_PKT_TRAIN, len(pool_train)), replace=False)
    pick = src[rng.integers(0, len(src), size=len(att_p))]
    ben_p = _random_budget(pg, X[pick], rng)
    tr_idx = np.concatenate([ben_tr] + [sets[f]["train"] for f in fams])
    out[f"{family}_adv_sym_P"], sec, ep = _fit_aug(family, X, y, tr_idx, att_p, ben_p, seed, log)
    fits.append({"seed": seed, "model": f"{family}_adv_sym_P", "seconds": sec, "epochs": ep})
    pg.reset()
    log("    fits: " + ", ".join("%s %.0f s" % (f["model"], f["seconds"]) for f in fits))
    return out, fits


def run_seed_family(cache: dict, X: np.ndarray, label: np.ndarray, cfg: Config, family: str, log=print) -> dict:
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
    gens = {"G1": apply1, "G2": g2.apply, "P": pg}
    ben_te = sets[BENIGN]["test"]
    cal = sets[BENIGN]["cal"]
    pool_test = np.intersect1d(ben_te, pool_rows)
    log(f"[pcap:{family}] seed={seed} families={fams} benign test={len(ben_te)} pool test={len(pool_test)}")

    fns, fits = build_defenders(family, X, y, sets, fams, seed, cfg.n_aug, pg, apply1, g2, log)
    defs = defender_names(family)
    S = {m: fns[m](X) for m in defs}
    rows = {k: [] for k in ("thr", "clean", "e4", "mutben", "stats", "fits")}
    rows["fits"].extend(fits)
    thr = {}
    for m in defs:
        thr[m] = {}
        cal_scores = S[m][cal]
        for fpr in FPRS:
            t, ok, rc, pl = plateau_threshold(cal_scores, fpr)
            if not ok:
                raise RuntimeError(f"seed {seed}: {m} at FPR {fpr:g} not attainable")
            k_test = float(np.sum(S[m][ben_te] > t))
            lo, hi = wilson(k_test, len(ben_te))
            thr[m][fpr] = t
            rows["thr"].append({"seed": seed, "model": m, "fpr": fpr, "threshold": t, "fpr_cal_realised": rc,
                                "plateau_moved": pl, "fpr_test_realised": k_test / len(ben_te),
                                "fpr_test_ci_lo": lo, "fpr_test_ci_hi": hi, "n_benign_test": len(ben_te)})

    for f in fams:
        ft = sets[f]["test"]
        for m in defs:
            auc = float(roc_auc_score(np.r_[np.zeros(len(ben_te)), np.ones(len(ft))],
                                      np.r_[S[m][ben_te], S[m][ft]]))
            for fpr in FPRS:
                rows["clean"].append({"seed": seed, "model": m, "fpr": fpr, "family": f,
                                      "recall": float(np.mean(S[m][ft] > thr[m][fpr])), "n_family_test": len(ft),
                                      "auroc": auc})
    log(f"[pcap:{family}] seed={seed} clean recall done ({time.time() - t0:.0f}s)")

    for f in fams:
        ft = sets[f]["test"]
        rng = np.random.default_rng([seed, _crc(f)])
        idx = np.sort(rng.choice(ft, size=min(cfg.n_flows, len(ft)), replace=False))
        Xf = X[idx]
        for gname, ap in gens.items():
            for groups, mult in BUDGETS:
                bl = budget_label(groups, mult)
                strong = {}
                for m in list(defs) + ["xgb"]:
                    _reset(ap)
                    srng = np.random.default_rng([seed, _crc(f), _crc(bl), _crc(gname), _crc("strong"), _crc(m)])
                    strong[m] = strong_attack(fns[m], Xf, None, groups, mult, srng, apply=ap)
                X_src = strong["xgb"][1]
                for m in defs:
                    _reset(ap)
                    path, _ = attack_path(fns[m], Xf, None, groups, mult, "score", apply=ap)
                    transfer = fns[m](X_src)
                    for fpr in FPRS:
                        t = thr[m][fpr]
                        base = {"seed": seed, "model": m, "fpr": fpr, "family": f, "generator": gname,
                                "budget": bl, "groups": "+".join(groups), "multiplier": mult,
                                "n_flows": len(idx), "recall_before": float(np.mean(S[m][idx] > t))}
                        rows["e4"].append({**base, "attacker": "greedy", "recall_after": recall_at(path, t, True)})
                        rows["e4"].append({**base, "attacker": "strong",
                                           "recall_after": recall_from_scores(strong[m][0], t, True)})
                        rows["e4"].append({**base, "attacker": "transfer",
                                           "recall_after": recall_from_scores(transfer, t, True)})
                _reset(ap)
        log(f"[pcap:{family}] seed={seed} E4 family={f} ({time.time() - t0:.0f}s)")

    rs_pool = np.random.default_rng([seed, 6060])
    pool_test = np.sort(rs_pool.choice(pool_test, size=min(MUTBEN_N, len(pool_test)), replace=False))
    Xb = X[pool_test]

    def counts_row(gname, mode, budget, groups, mult, scores):
        r = {"seed": seed, "generator": gname, "mode": mode, "budget": budget, "groups": groups,
             "multiplier": mult, "n": len(next(iter(scores.values())))}
        for m in defs:
            for fpr in FPRS:
                k = int(np.sum(scores[m] > thr[m][fpr]))
                r[f"k_{m}_{fpr:g}"] = k
                r[f"fpr_{m}_{fpr:g}"] = k / r["n"]
        return r

    rows["mutben"].append(counts_row("none", "clean", "none", "", float("nan"), {m: S[m][pool_test] for m in defs}))
    for gname, ap in gens.items():
        _reset(ap)
        Yr = random_budget_mutate(ap, Xb, seed, tag=_crc(gname) & 0xFF)
        rows["mutben"].append(counts_row(gname, "random", "random", "", float("nan"), {m: fns[m](Yr) for m in defs}))
        for groups, mult in BUDGETS:
            _reset(ap)
            Yfx = fixed_budget_mutate(ap, Xb, groups, mult)
            rows["mutben"].append(counts_row(gname, "fixed", budget_label(groups, mult), "+".join(groups), mult,
                                             {m: fns[m](Yfx) for m in defs}))
        _reset(ap)
    log(f"[pcap:{family}] seed={seed} mutated benign done ({time.time() - t0:.0f}s)")
    st = pg.stats
    rows["stats"].append({"seed": seed, "p_states": st["states"], "p_timing_states": st["timing_states"],
                          "p_resplit_states": st["resplit_states"], "p_calls": st["calls"]})
    log(f"[pcap:{family}] seed={seed} done in {time.time() - t0:.0f}s")
    return rows
