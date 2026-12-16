"""MOSAIC: monotone constraints, worst-of-mixture symmetric augmentation and mutation-aware calibration
(docs/prereg_revision.md section 1). Each piece has an ablation switch in ``build_mosaic``.

  greedy_copies         one greedy full-budget copy per training attack flow and generator, computed once per seed
                        against the clean base model of the family (cached and reused by every fold).
  select_worst          per flow, keep the copy with the lowest base score among the generators of T.
  inner_val_mono_rule   80/20 inner split: MONO, or MONO′ if constraining MONO costs more than 0.10 macro clean
                        recall at FPR 1e-3.
  mutation_aware_threshold   tau = max(q(cal_clean), max over g in T of q(g(cal_pool))), q the split-conformal order
                        statistic (plateau rule of robust.evaluate).
"""

from __future__ import annotations

import numpy as np

from idsbench.econ.mutation import GROUPS, attack_path
from idsbench.feasibility.common import BENIGN
from idsbench.robust.defenders import _random_budget, augment_benign
from idsbench.robust.evaluate import plateau_threshold
from idsbench.robust.gen2 import BUDGETS

from .models import fit
from .monotone import MONO, MONO_PRIME, mono_index

N_FLOWS = 2000
MONO_DROP_LIMIT = 0.10
ALPHA = 1e-3
POOL_CAL_ROWS = 30_000


def _pick_flows(sets, fams, seed: int, n_max: int = N_FLOWS):
    rng = np.random.default_rng([seed, 7071])
    rows, fam_of = [], []
    for f in fams:
        idx = sets[f]["train"]
        take = np.sort(rng.choice(idx, size=min(n_max, len(idx)), replace=False))
        rows.append(take)
        fam_of.append(np.full(len(take), f, dtype=object))
    return np.concatenate(rows) if rows else np.empty(0, dtype=int), (np.concatenate(fam_of) if fam_of else None)


def greedy_copies(base_fn, X, sets, fams, seed: int, gens: dict, n_max: int = N_FLOWS, m: float = 5.0):
    """Cached per-seed greedy copies: {'rows', 'copies': {g: (mutated rows, base score)}}."""
    rows, fam_of = _pick_flows(sets, fams, seed, n_max)
    out = {}
    for g, ap in gens.items():
        if hasattr(ap, "reset"):
            ap.reset()
        _, Xm = attack_path(base_fn, X[rows], None, GROUPS, m, "score", apply=ap)
        if hasattr(ap, "reset"):
            ap.reset()
        out[g] = (Xm, base_fn(Xm))
    return {"rows": rows, "fam": fam_of, "copies": out}


def select_worst(cache: dict, T) -> np.ndarray:
    """One copy per flow: the copy of the generator in T with the lowest base score."""
    names = list(T)
    S = np.stack([cache["copies"][g][1] for g in names])          # (k, n)
    pick = np.argmin(S, axis=0)
    X_all = np.stack([cache["copies"][g][0] for g in names])      # (k, n, d)
    return X_all[pick, np.arange(X_all.shape[1])]


def benign_copies(X, sets, seed: int, T, gens: dict, n: int, pool_train, tag: int = 9) -> np.ndarray:
    """Benign copies, the same number as the attack copies, split equally over T, with random budgets.
    P copies come from the packet pool (``pool_train``)."""
    ben_tr = sets[BENIGN]["train"]
    k = len(T)
    parts = []
    for i, g in enumerate(T):
        share = n // k + (1 if i < n % k else 0)
        ap = gens[g]
        if g == "P":
            rng = np.random.default_rng([seed, 4444, tag, i])
            src = rng.choice(pool_train, size=min(share, len(pool_train)), replace=False)
            pick = src[rng.integers(0, len(src), size=share)]
            parts.append(_random_budget(ap, X[pick], rng))
            if hasattr(ap, "reset"):
                ap.reset()
        else:
            parts.append(augment_benign(X, ben_tr, share, ap, seed, tag=tag + i))
    return np.vstack(parts) if parts else np.empty((0, X.shape[1]))


def mix_split(fam_flow, T, seed: int) -> list:
    """Flow positions copied by each generator of T in the plain-union ablation. Within every family the flows are
    permuted with a seeded rng and split as equally as possible over T, so each generator gets half of every family
    (for two generators). Returns one sorted index array per generator, in the order of T."""
    rng = np.random.default_rng([seed, 7272])
    fam_flow = np.asarray(fam_flow, dtype=object)
    parts = [[] for _ in T]
    for f in list(dict.fromkeys(fam_flow.tolist())):
        ix = np.flatnonzero(fam_flow == f)
        perm = rng.permutation(ix)
        for k, chunk in enumerate(np.array_split(perm, len(T))):
            parts[k].append(chunk)
    return [np.sort(np.concatenate(p)).astype(int) if p else np.empty(0, dtype=int) for p in parts]


def mono_vector(names, features) -> np.ndarray:
    v = np.zeros(len(features), dtype=int)
    v[mono_index(features, names=names)] = 1
    return v


def macro_recall_at(score, y, fam, cal_mask, val_mask, fpr: float = ALPHA) -> float:
    """Macro clean recall over the attack families at the plateau threshold of the benign calibration rows."""
    t, ok, _, _ = plateau_threshold(score[cal_mask & (y == 0)], fpr)
    if not ok:
        return 0.0
    rec = []
    for f in np.unique(fam[val_mask & (y == 1)]):
        m = val_mask & (fam == f) & (y == 1)
        rec.append(float(np.mean(score[m] > t)))
    return float(np.mean(rec)) if rec else 0.0


def inner_val_mono_rule(family: str, Xt, yt, ft, seed: int, features, log=None):
    """Return (names used, drop): MONO unless constraining it costs more than MONO_DROP_LIMIT macro recall."""
    rng = np.random.default_rng([seed, 8080])
    perm = rng.permutation(len(yt))
    cut = int(0.8 * len(perm))
    tr, va = perm[:cut], perm[cut:]
    cal_mask = np.zeros(len(yt), bool)
    val_mask = np.zeros(len(yt), bool)
    cal_mask[va] = True
    val_mask[va] = True
    # inner training rows: the first 80%; scores are evaluated on the 20% inner validation rows
    tr_mask = np.zeros(len(yt), bool)
    tr_mask[tr] = True
    pen = {"mono_penalty": 1.0} if family == "mlp" else {}
    f_free = fit(family, Xt[tr], yt[tr], seed)
    s_free = np.full(len(yt), np.nan)
    s_free[va] = f_free(Xt[va])
    f_mono = fit(family, Xt[tr], yt[tr], seed, monotone=mono_vector(MONO, features), **pen)
    s_mono = np.full(len(yt), np.nan)
    s_mono[va] = f_mono(Xt[va])
    fam = np.asarray(ft, dtype=object)
    r_free = macro_recall_at(np.nan_to_num(s_free), yt, fam, cal_mask, val_mask)
    r_mono = macro_recall_at(np.nan_to_num(s_mono), yt, fam, cal_mask, val_mask)
    drop = r_free - r_mono
    names = MONO if drop <= MONO_DROP_LIMIT else MONO_PRIME
    if log:
        log(f"    inner validation ({family}, seed {seed}): macro recall unconstrained {r_free:.4f}, "
            f"MONO {r_mono:.4f}, drop {drop:.4f} -> {'MONO' if names is MONO else 'MONO_PRIME'}")
    return names, float(drop)


def mutation_aware_threshold(score_cal_clean: np.ndarray, score_cal_pool: dict, alpha: float = ALPHA):
    """tau = max(q(clean calibration), max over the training generators of q(their mutated benign calibration))."""
    t0, ok0, _, _ = plateau_threshold(score_cal_clean, alpha)
    if not ok0:
        return float("inf"), False
    t = t0
    for _, s in score_cal_pool.items():
        tg, okg, _, _ = plateau_threshold(s, alpha)
        if not okg:
            return float("inf"), False
        t = max(t, tg)
    return float(t), True


def cal_pool_rows(sets, pool_rows: np.ndarray, seed: int) -> np.ndarray:
    """Benign calibration rows with packets, a fixed seeded subsample of at most POOL_CAL_ROWS rows."""
    cal = np.intersect1d(sets[BENIGN]["cal"], pool_rows)
    rng = np.random.default_rng([seed, 9191])
    return np.sort(rng.choice(cal, size=min(POOL_CAL_ROWS, len(cal)), replace=False)) if len(cal) else cal


def build_mosaic(family: str, X, y, fam_names, sets, fams, seed: int, base_fn, T, gens: dict, cache: dict,
                 pool_train, features, n_copies_per_family: int = N_FLOWS, ablate=frozenset(), log=None):
    """Train MOSAIC_T. ``cache`` is ``greedy_copies`` output for the seed (computed once).

    ablate may contain 'mono' (no monotone part), 'mix' (plain union: half of the copies from each generator, no
    worst-of-mixture selection), 'sym' (no benign copies) and 'cal' (no mutation-aware calibration, used by the caller).
    Returns (score function, info dict).
    """
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + [sets[f]["train"] for f in fams])
    info = {"T": list(T), "ablate": sorted(ablate)}
    fam_flow = cache["fam"]
    if "mix" in ablate:
        # plain union: every generator of T copies an equal share of the flows of every family (deviation 23)
        sels = mix_split(fam_flow, T, seed)
        atk = np.vstack([cache["copies"][g][0][sel] for g, sel in zip(T, sels)])
        fam_atk = np.concatenate([fam_flow[sel] for sel in sels])
    else:
        atk = select_worst(cache, T)
        fam_atk = fam_flow
    if "sym" in ablate:
        ben = np.empty((0, X.shape[1]))
    else:
        ben = benign_copies(X, sets, seed, T, gens, len(atk), pool_train)
    Xt = np.vstack([X[idx], atk, ben])
    yt = np.concatenate([y[idx], np.ones(len(atk), dtype=int), np.zeros(len(ben), dtype=int)])
    ft = np.concatenate([fam_names[idx], np.asarray(fam_atk, dtype=object),
                         np.asarray(["_ben"] * len(ben), dtype=object)])
    if "mono" in ablate:
        names, drop = None, 0.0
        mono_vec = None
    else:
        names, drop = inner_val_mono_rule(family, Xt, yt, ft, seed, features, log)
        mono_vec = mono_vector(names, features)
    info.update({"mono_set": "none" if names is None else ("MONO" if names is MONO else "MONO_PRIME"),
                 "inner_drop": drop, "n_atk": int(len(atk)), "n_ben": int(len(ben))})
    if family in ("mlp",):
        f = fit(family, Xt, yt, seed, monotone=mono_vec, mono_penalty=1.0 if mono_vec is not None else 0.0)
    else:
        f = fit(family, Xt, yt, seed, monotone=mono_vec)
    return f, info
