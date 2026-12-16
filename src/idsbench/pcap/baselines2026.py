"""Reimplemented 2026 baselines B1 to B4 and B6 (docs/design_revision.md section 1).

Every builder takes the same training rows as the robustness study (the training folds of a seed) and returns score
functions Z -> margin (or logit), so ``robust.evaluate.plateau_threshold`` applies unchanged. B5 (HAD) lives in
``pcap.had``.

  B1  monotone certified GBDT: xgb with +1 constraints on the MONO set (``pcap.monotone``), clean training rows.
  B2  constraint-projected PGD: xgb_pgd_at (xgb on clean rows + PGD copies of training attack flows crafted against the
      base MLP) and mlp_pgd_at (``pgd.fit_mlp_pgd_at``).
  B3  ROBUSTIDS noise augmentation: noise_aug (xgb, attack copies) and noise_sym (attack copies + benign copies).
  B4  perturb-ability-score selection, xgb only: ps_select drops the features with PS above the median. PS is a
      proxy computed per fold from the training rows and the training generators of the fold (``ps_share``,
      ``ps_fold``; see configs/ps_cicflowmeter.csv and docs/baselines_2026.md, deviation 20).
  B5  HAD-style defence: see ``pcap.had``.
  B6  symmetric union of training generators: ``adv_sym(T)`` for T in {G1G2, G1P, G2P}.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

from idsbench.econ.mutation import GROUPS
from idsbench.feasibility.common import BENIGN, xgb_binary, xgb_margin
from idsbench.robust.defenders import _random_budget, augment_attacks, augment_benign

from .evaluate_family import _fit_aug
from .extract import FEATURES
from .models import fit
from .monotone import abbasi_spec
from .noise import noise_mutate
from .pgd import fit_mlp_pgd_at, group_index, pgd_attack

PS_CSV = Path("configs/ps_cicflowmeter.csv")   # per-fold documentation (deviation 20)
N_PGD_ROWS_PER_FAMILY = 2000       # PGD copies per training attack family (B2)
N_BENIGN_PKT_TRAIN = 4000
PS_PROXY_ROWS = 2000


def _families_rows(sets, fams):
    return [sets[f]["train"] for f in fams]


def fit_clean(family: str, X, y, sets, fams, seed: int, **kw):
    """Clean training of one family on the training folds (benign training rows and the attack training rows)."""
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + _families_rows(sets, fams))
    return fit(family, X[idx], y[idx], seed, **kw), idx


# ----------------------------------------------------------------------------- B1
def build_b1(X, y, sets, fams, seed: int, features=FEATURES):
    """Monotone certified GBDT (xgb): constraint +1 on MONO, 0 elsewhere, clean training rows."""
    spec = abbasi_spec(list(features))
    f, _ = fit_clean("xgb", X, y, sets, fams, seed, monotone=spec)
    return f


# ----------------------------------------------------------------------------- B2
def pgd_copies(base_fn, X, sets, fams, seed: int, n_rows: int = N_PGD_ROWS_PER_FAMILY, m: float = 5.0,
               tag: int = 5):
    """PGD copies of up to n_rows training attack flows per family, crafted against the base MLP ``base_fn``."""
    net, std = base_fn.parts
    gi = group_index()
    rng = np.random.default_rng([seed, 5050, tag])
    out = []
    for f in fams:
        idx = sets[f]["train"]
        take = np.sort(rng.choice(idx, size=min(n_rows, len(idx)), replace=False))
        out.append(pgd_attack(net, std, X[take], m=m, steps=10, seed=seed + tag, gi=gi))
    return np.vstack(out) if out else np.empty((0, X.shape[1]))


def build_b2_xgb(X, y, sets, fams, seed: int, base_mlp=None, n_rows: int = N_PGD_ROWS_PER_FAMILY):
    """xgb_pgd_at: clean training rows + PGD copies (labelled attack) crafted against the clean base MLP."""
    if base_mlp is None:
        base_mlp, _ = fit_clean("mlp", X, y, sets, fams, seed)
    atk = pgd_copies(base_mlp, X, sets, fams, seed, n_rows=n_rows)
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + _families_rows(sets, fams))
    Xt = np.vstack([X[idx], atk])
    yt = np.concatenate([y[idx], np.ones(len(atk), dtype=int)])
    m = xgb_binary(seed).fit(Xt, yt)
    return (lambda Z, m=m: xgb_margin(m, Z)), len(atk)


def build_b2_mlp(X, y, sets, fams, seed: int):
    """mlp_pgd_at: MLP with on-the-fly PGD adversarial training on the training folds."""
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + _families_rows(sets, fams))
    return fit_mlp_pgd_at(X[idx], y[idx], seed)


# ----------------------------------------------------------------------------- B3
def noise_attack_copies(X, sets, fams, seed: int, n_max: int, regime: str = "budget", tag: int = 6):
    rng = np.random.default_rng([seed, 6161, tag])
    out = []
    for f in fams:
        idx = sets[f]["train"]
        take = rng.choice(idx, size=min(n_max, len(idx)), replace=False)
        out.append(noise_mutate(X[take], rng, regime))
    return np.vstack(out) if out else np.empty((0, X.shape[1]))


def build_b3(family: str, X, y, sets, fams, seed: int, n_aug: int, variant: str, regime: str = "budget"):
    """noise_aug (variant 'aug', attack copies only) or noise_sym (variant 'sym', plus benign copies)."""
    atk = noise_attack_copies(X, sets, fams, seed, n_aug, regime)
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + _families_rows(sets, fams))
    if variant == "sym":
        rng = np.random.default_rng([seed, 6262])
        src = rng.choice(ben_tr, size=min(len(atk), len(ben_tr)), replace=False)
        ben = noise_mutate(X[src], rng, regime)
        return _fit_aug(family, X, y, idx, atk, ben, seed)[0]
    return _fit_aug(family, X, y, idx, atk, None, seed)[0]


# ----------------------------------------------------------------------------- B4
def ps_rows(sets, fams, pool_rows, seed: int, n_rows: int = PS_PROXY_ROWS) -> np.ndarray:
    """Training rows (benign and attack, of the seed's training folds) that have packets, a seeded sample of at most
    n_rows. Packet-level generators (P) only act on these rows, so the same rows are used for every generator."""
    idx = np.concatenate([sets[BENIGN]["train"]] + [sets[f]["train"] for f in fams])
    cand = np.intersect1d(idx, pool_rows)
    rng = np.random.default_rng([seed, 4040])
    return np.sort(rng.choice(cand, size=min(n_rows, len(cand)), replace=False))


def ps_share(apply, X_rows: np.ndarray) -> np.ndarray:
    """Share of rows whose feature j changes under one generator, averaged over the 21 budgets (no labels used)."""
    from idsbench.robust.defenders import fixed_budget_mutate
    from idsbench.robust.gen2 import BUDGETS

    shares = []
    for groups, mult in BUDGETS:
        if hasattr(apply, "reset"):
            apply.reset()
        Y = fixed_budget_mutate(apply, X_rows, groups, mult)
        ch = np.abs(Y - X_rows) > 1e-9 * np.maximum(np.abs(X_rows), 1.0)
        shares.append(ch.mean(axis=0))
    if hasattr(apply, "reset"):
        apply.reset()
    return np.mean(np.vstack(shares), axis=0)


def ps_fold(shares_by_gen: dict, T) -> np.ndarray:
    """PS proxy of a fold: the mean over the training generators T (and their budgets) of the per-generator shares.
    Fold T = {G1, G2} is the G1G2 value of the study; no generator outside T is used."""
    return np.mean(np.vstack([shares_by_gen[g] for g in T]), axis=0)


def write_ps_config(path: Path, ps_by_fold: dict, features=FEATURES, source: str = ""):
    """Documentation of the PS proxy per fold (one row per fold and feature)."""
    import csv

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["fold", "feature", "PS", "source"])
        for fold, ps in ps_by_fold.items():
            for f, v in zip(features, ps):
                w.writerow([fold, f, f"{float(v):.6f}", source])


def ps_drop_columns(ps: np.ndarray) -> np.ndarray:
    """Columns with PS above the median (dropped by ps_select)."""
    return np.flatnonzero(ps > np.median(ps))


def build_b4(X, y, sets, fams, seed: int, ps: np.ndarray):
    """ps_select: xgb on the training rows without the columns whose PS is above the median (B4b, ps_mask, is not run:
    for trees it is identical to dropping the column, deviation 18)."""
    drop = ps_drop_columns(ps)
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + _families_rows(sets, fams))
    keep = np.setdiff1d(np.arange(X.shape[1]), drop)
    m = xgb_binary(seed).fit(X[idx][:, keep], y[idx])
    return lambda Z, m=m, keep=keep: xgb_margin(m, Z[:, keep])


# ----------------------------------------------------------------------------- B6
def adv_sym(family: str, X, y, sets, fams, seed: int, base_fn, gens: dict, pool_train, n_aug: int, log=None):
    """Symmetric union of the generators in ``gens`` (name -> apply callable): half of the attack copies and half of
    the benign copies from each generator, the same total count as a single-generator defender.

    Tags follow ``robust.defenders.fit_known`` for G1G2 (attack tags 2 and 3, benign tags 2 and 3), so that
    adv_sym(G1G2) equals adv_sym_G1G2 of the robustness study on the same rows.
    """
    names = list(gens)
    per = n_aug // len(names)
    ben_tr = sets[BENIGN]["train"]
    atk_parts, ben_parts = [], []
    for k, g in enumerate(names):
        ap = gens[g]
        tag = 2 + k
        a = augment_attacks(base_fn, X, sets, fams, ap, seed, tag=tag, n_max=per)
        if g == "P":
            rng = np.random.default_rng([seed, 4444])
            src = rng.choice(pool_train, size=min(N_BENIGN_PKT_TRAIN, len(pool_train)), replace=False)
            pick = src[rng.integers(0, len(src), size=len(a))]
            b = _random_budget(ap, X[pick], rng)
            ap.reset()
        else:
            b = augment_benign(X, ben_tr, len(a), ap, seed, tag=tag)
        atk_parts.append(a)
        ben_parts.append(b)
    idx = np.concatenate([ben_tr] + _families_rows(sets, fams))
    return _fit_aug(family, X, y, idx, np.vstack(atk_parts), np.vstack(ben_parts), seed)[0]
