"""Closed-form model of the flow cut caused by client delays, checked against the timeout sweep.

Model (paper, Section "A model of client-side reach"). For a flow f, let t_k be the time (from the first packet) of
the last packet that the extractor keeps in the clean flow, n_k the number of client data packets after the first
up to and including position k, and delta the mean delay per delayed packet of the Packet attacker at level m,
delta = (m - 1) * FwdIATTotal(f) / n_d(f). The timing action adds independent Exp(delta) delays before each of these
packets and shifts every later packet by the delays before it. Then:

  flow timeout T:     the altered flow loses packets  <=>  t_k + D_k > T,   D_k ~ Gamma(n_k, delta),
                      so P(cut) = 1 - F_Gamma(T - t_k; n_k, delta)                                   (exact)
  inactive timeout I: a delayed packet j with clean gap g_j <= I ends the flow if g_j + Exp(delta) > I,
                      so P(no inactive cut) = prod_j (1 - exp(-(I - g_j) / delta))                    (exact)
  both:               P(cut) ~= 1 - (1 - P_T)(1 - P_I)                                  (independence approximation)

The share of cut flows predicted by the model is compared with the share measured by re-extraction in
results/timeout_sweep/<config>/reach_feature.csv.gz (op 'timing', levels 1.5, 2 and 4, five seeds).

    python -I -m idsbench.pcap.cut_model --out results/timeout_sweep/cut_model.csv
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import gamma

from . import pgen as P
from .causal_reach import LEVELS, _split, check_rows, log, parse_seeds
from .pgen import PGen, timing_delta
from .replicate import analysis_families, load_dataset
from .timeout_sweep import CONFIGS, US, cut_mask

SWEEP = Path("results/timeout_sweep")


def predict_cut(M: np.ndarray, seg: np.ndarray, S: int, m: float, T_us: int, I_us: int | None) -> np.ndarray:
    """Probability, per flow, that the timing action at level m makes the extractor keep fewer packets than in the
    clean flow under timeouts (T_us, I_us). M, seg: the original (base) packets, sorted by (seg, ts)."""
    lt = np.full(S, float(m))
    delta = timing_delta(M, seg, lt, S)                       # microseconds; 0 when no packet is delayed
    keep = cut_mask(seg, M[:, P.TS], T_us, I_us)              # the clean flow under (T, I)
    starts = np.flatnonzero(np.r_[True, seg[1:] != seg[:-1]])
    pos = np.arange(len(M)) - np.repeat(starts, np.diff(np.r_[starts, len(M)]))
    rel = M[:, P.TS] - np.repeat(M[starts, P.TS], np.diff(np.r_[starts, len(M)]))
    delayed = (M[:, P.DIR] == 0) & (M[:, P.PAY] > 0) & (pos > 0) & keep
    # flow timeout: last kept packet and number of delayed packets up to it
    last_rel = np.zeros(S)
    np.maximum.at(last_rel, seg[keep], rel[keep].astype(np.float64))
    n_k = np.bincount(seg[delayed], minlength=S).astype(np.float64)
    slack = T_us - last_rel
    p_T = np.zeros(S)
    ok = (n_k > 0) & (delta > 0)
    p_T[ok] = gamma.sf(slack[ok], a=n_k[ok], scale=delta[ok])
    if I_us is None:
        return p_T
    # inactive timeout: each delayed kept packet's gap may grow beyond I
    gap = np.zeros(len(M))
    gap[1:] = (M[1:, P.TS] - M[:-1, P.TS]).astype(np.float64)
    d_of = delta[seg]
    with np.errstate(divide="ignore", over="ignore"):
        surv = np.where(delayed & (d_of > 0), 1.0 - np.exp(-np.maximum(I_us - gap, 0.0) / np.maximum(d_of, 1e-12)), 1.0)
    log_s = np.zeros(S)
    np.add.at(log_s, seg, np.log(np.clip(surv, 1e-300, 1.0)))
    p_I = 1.0 - np.exp(log_s)
    return 1.0 - (1.0 - p_T) * (1.0 - p_I)


def observed(config: str) -> pd.DataFrame:
    rf = pd.read_csv(SWEEP / config / "reach_feature.csv.gz")
    t = rf[(rf["op"] == "timing") & (rf["feature"] == rf["feature"].iloc[0])]
    a = t[t["part"] == "all"].set_index(["seed", "level", "side"])["n_rows"]
    c = t[t["part"] == "truncated"].set_index(["seed", "level", "side"])["n_rows"]
    o = (c / a).rename("observed").reset_index()
    o["level"] = o["level"].astype(float)
    return o


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.cut_model")
    ap.add_argument("--seeds", default="0-4")
    ap.add_argument("--out", default=str(SWEEP / "cut_model.csv"))
    args = ap.parse_args(argv)
    cache, _, fams, _, _ = load_dataset("pcap2017")
    used, _t, view, X, label = analysis_families(cache, fams)
    rows = []
    for seed in parse_seeds(args.seeds):
        _y, sets, _f, pool_rows = _split(view, label, seed)
        b, a = check_rows(sets, pool_rows, seed)
        pg = PGen(view, X, seed)
        for side, idx in (("benign", b), ("attack", a)):
            M, seg = pg._packets(idx)
            for name, (T, A, I) in CONFIGS.items():
                if A != 5:
                    continue                                   # the activity timeout does not move flow boundaries
                for m in LEVELS:
                    p = predict_cut(M, seg, len(idx), m, int(T * US), None if I is None else int(I * US))
                    rows.append({"config": name, "T_s": T, "I_s": I if I is not None else "", "seed": seed,
                                 "level": m, "side": side, "predicted": float(p.mean()), "n": len(idx)})
        log(f"[cut_model] seed {seed} done")
    pr = pd.DataFrame(rows)
    obs = pd.concat([observed(c).assign(config=c) for c in pr["config"].unique()])
    out = pr.merge(obs, on=["config", "seed", "level", "side"], how="left")
    out.to_csv(args.out, index=False)
    s = out.groupby(["config", "level", "side"])[["predicted", "observed"]].mean().reset_index()
    pd.set_option("display.width", 200)
    print(s.to_string(index=False, float_format=lambda x: f"{x:.4f}"))
    err = (out["predicted"] - out["observed"]).abs()
    print(f"mean abs error {err.mean():.4f}, max {err.max():.4f}; corr {out[['predicted', 'observed']].corr().iloc[0, 1]:.4f}")


if __name__ == "__main__":
    main()
