"""Extractor timeouts as security parameters (docs/jnsm_extensions.md, experiment A).

The causal reach of a client depends on the extractor that turns its packets into features. This module recomputes
the reach map (the A1 analysis of ``causal_reach``) and, for a subset of configurations, the robustness of two
detectors, under other extractor timeouts:

  T  flow (active) timeout: a packet more than T after the first packet of a flow starts a new flow (CICFlowMeter and
     NetFlow "active timeout");
  A  activity timeout: a gap above A separates active and idle periods (CICFlowMeter only; it changes the Active and
     Idle features, never the flow boundary);
  I  inactive timeout (NetFlow/IPFIX): a gap above I ends the flow. CICFlowMeter has none (I = None).

Population. The flows are the connection flows of the primary study (CIC-IDS2017 Tuesday and Friday, extracted with
T = 120 s and no inactive timeout). Each configuration re-extracts the clean and the altered flows from the cached
packets of these flows, scoring the first sub-flow when a timeout cuts a flow. For T above 120 s the clean flows are
therefore unchanged, and only the altered flows can last longer; flows that a longer timeout would merge in a fresh
capture are not merged. The map answers "which features can a client reach on these connections under timeouts
(T, A, I)", not "what dataset would a different extractor have produced".

    python -I -m idsbench.pcap.timeout_sweep reach --seeds 0-4 --out results/timeout_sweep
    python -I -m idsbench.pcap.timeout_sweep detect --seeds 0-2 --out results/timeout_sweep
"""

from __future__ import annotations

import argparse
import contextlib
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd

from idsbench.econ import mutation as _mutation
from idsbench.econ.mutation import attack_path, recall_at, recall_from_scores, strong_attack
from idsbench.feasibility.common import BENIGN
from idsbench.robust.defenders import random_budget_mutate
from idsbench.robust.evaluate import budget_label, plateau_threshold
from idsbench.robust.gen2 import BUDGETS

from . import extract as _extract
from . import pgen as _pgen
from . import pgen2 as _pgen2
from .baselines2026 import fit_clean
from .causal_reach import _split, a1_seed, class_table, log, parse_seeds
from .evaluate import MUTBEN_N, _crc
from .extract import FEATURES
from .monotone import INVARIANT, MONO, abbasi_spec
from .pgen import PGen
from .pgen2 import PGen2
from .replicate import analysis_families, load_dataset

US = 1_000_000
# name -> (T seconds, A seconds, I seconds or None)
CONFIGS = {
    "cic_T120_A5": (120, 5, None),          # the primary study (CICFlowMeter defaults)
    "T15": (15, 5, None),
    "T30": (30, 5, None),
    "T60": (60, 5, None),
    "T300": (300, 5, None),
    "T1800": (1800, 5, None),
    "A1": (120, 1, None),
    "A15": (120, 15, None),
    "nf_T60_I15": (60, 5, 15),               # a short active timeout with the common 15 s inactive timeout
    "nf_T1800_I15": (1800, 5, 15),           # Cisco NetFlow defaults: 30 min active, 15 s inactive
    "nf_T120_I15": (120, 5, 15),
    "nf_T1800_I60": (1800, 5, 60),
}
DETECT_CONFIGS = ("cic_T120_A5", "T30", "T300", "nf_T60_I15", "nf_T1800_I15")
E4_FLOWS = 300
STRONG_LEVELS = 5
STRONG_RESTARTS = 1
FPR = 1e-3
_ORIG = {"features": _extract.features, "act": _extract.ACTIVITY_TIMEOUT_US,
         "pgen_T": _pgen.FLOW_TIMEOUT_US, "pgen2_T": _pgen2.FLOW_TIMEOUT_US}


# ----------------------------------------------------------------------------- pure helpers (tested)
def cut_mask(seg: np.ndarray, ts: np.ndarray, T_us: int, I_us: int | None) -> np.ndarray:
    """Packets kept in the first sub-flow of each flow: within T_us of the flow's first packet and before the first
    gap above I_us (no inactive cut when I_us is None). Packets must be sorted by (seg, ts)."""
    seg = np.asarray(seg)
    ts = np.asarray(ts, dtype=np.int64)
    N = len(seg)
    if N == 0:
        return np.zeros(0, dtype=bool)
    new = np.ones(N, dtype=bool)
    new[1:] = seg[1:] != seg[:-1]
    starts = np.flatnonzero(new)
    first_ts = np.repeat(ts[starts], np.diff(np.r_[starts, N]))
    keep = (ts - first_ts) <= T_us
    if I_us is not None:
        gap = np.zeros(N, dtype=np.int64)
        gap[1:] = ts[1:] - ts[:-1]
        brk = (~new) & (gap > I_us)
        # cumulative breaks within the flow: keep the packets before the first break
        cb = np.cumsum(brk)
        base = np.repeat(cb[starts] - brk[starts], np.diff(np.r_[starts, N]))
        keep &= (cb - base) == 0
    return keep


def make_features(T_us: int, I_us: int | None):
    """``extract.features`` behind the cut of ``cut_mask`` (same signature)."""
    orig = _ORIG["features"]

    def features(seg, ts, d, pay, ipl, hdr, tph, flg, win, proto, F):
        k = cut_mask(seg, ts, T_us, I_us)
        if k.all():
            return orig(seg, ts, d, pay, ipl, hdr, tph, flg, win, proto, F)
        return orig(seg[k], ts[k], d[k], pay[k], ipl[k], hdr[k], tph[k], flg[k], win[k], proto[k], F)
    return features


@contextlib.contextmanager
def extractor_config(T: float, A: float, I: float | None):
    """Patch the extractor and both packet-level attackers to timeouts (T, A, I), in seconds."""
    T_us, A_us = int(T * US), int(A * US)
    I_us = None if I is None else int(I * US)
    f = make_features(T_us, I_us)
    try:
        _extract.ACTIVITY_TIMEOUT_US = A_us
        _pgen.FLOW_TIMEOUT_US = T_us
        _pgen2.FLOW_TIMEOUT_US = T_us
        _pgen.features = f
        _pgen2.features = f
        yield
    finally:
        _extract.ACTIVITY_TIMEOUT_US = _ORIG["act"]
        _pgen.FLOW_TIMEOUT_US = _ORIG["pgen_T"]
        _pgen2.FLOW_TIMEOUT_US = _ORIG["pgen2_T"]
        _pgen.features = _ORIG["features"]
        _pgen2.features = _ORIG["features"]


def reextract(cache: dict, X: np.ndarray, block: int = 50_000) -> np.ndarray:
    """Feature rows of every row with packets, recomputed with the extractor as currently patched."""
    pg = PGen(cache, X, 0)
    out = np.array(X, dtype=np.float64, copy=True)
    rows = pg.rows
    for a in range(0, len(rows), block):
        r = rows[a:a + block]
        M, seg = pg._packets(r)
        P = _pgen
        out[r] = P.features(seg, M[:, P.TS], M[:, P.DIR], M[:, P.PAY], M[:, P.IPL], M[:, P.HDR], M[:, P.TPH],
                            M[:, P.FLG], M[:, P.WIN], M[:, P.PRO], len(r))
    return out


# ----------------------------------------------------------------------------- reach under one configuration
def summary_row(name: str, cfg: tuple, ct: pd.DataFrame, rf: pd.DataFrame, X0: np.ndarray, Xc: np.ndarray) -> dict:
    T, A, I = cfg
    cls = ct.set_index("feature")["class"]
    mech = ct[ct["class"] == "coupled"]["mechanism"].value_counts().to_dict()
    b = rf[(rf["generator"] == "P") & (rf["op"] == "budget") & (rf["side"] == "benign") & (rf["feature"] == FEATURES[0])]
    a = rf[(rf["generator"] == "P") & (rf["op"] == "budget") & (rf["side"] == "attack") & (rf["feature"] == FEATURES[0])]

    def cut_share(t):
        tot = t[t["part"] == "all"].groupby("seed")["n_rows"].first()
        tr = t[t["part"] == "truncated"].groupby("seed")["n_rows"].first()
        return float((tr / tot).mean())

    changed = np.abs(Xc - X0) > 1e-9 * np.maximum(np.abs(X0), 1.0)
    return {"config": name, "T_s": T, "A_s": A, "I_s": I if I is not None else "",
            "direct": int((cls == "direct").sum()), "coupled": int((cls == "coupled").sum()),
            "unreachable": int((cls == "unreachable").sum()),
            "reachable": int((cls != "unreachable").sum()),
            "coupled_INVARIANT": int(sum(cls[f] == "coupled" for f in INVARIANT)),
            "coupled_MONO": int(sum(cls[f] == "coupled" for f in MONO)),
            "mech_cut_only": int(mech.get("timing_cut", 0)),
            "mech_other": int(sum(v for k, v in mech.items() if k != "timing_cut")),
            "P_cut_share_benign": cut_share(b), "P_cut_share_attack": cut_share(a),
            "clean_rows_changed_vs_primary": float(changed.any(axis=1).mean())}


def run_reach(view, X, label, seeds, out: Path, configs) -> None:
    out.mkdir(parents=True, exist_ok=True)
    summ = []
    sp = out / "reach_summary.csv"
    if sp.exists():
        summ = pd.read_csv(sp).to_dict("records")
    done = {r["config"] for r in summ}
    for name in configs:
        if name in done:
            log(f"[sweep] {name}: done, skipped")
            continue
        cfg = CONFIGS[name]
        t0 = time.time()
        with extractor_config(*cfg):
            Xc = reextract(view, X)
            rows = []
            for s in seeds:
                rows.extend(a1_seed(view, Xc, label, s)["reach_feature"])
        rf = pd.DataFrame(rows)
        ct = class_table(rf)
        d = out / name
        d.mkdir(parents=True, exist_ok=True)
        rf.to_csv(d / "reach_feature.csv.gz", index=False)
        ct.to_csv(d / "reach_class.csv", index=False)
        summ.append(summary_row(name, cfg, ct, rf, X, Xc))
        pd.DataFrame(summ).to_csv(sp, index=False)
        log(f"[sweep] {name} {cfg}: {summ[-1]['direct']} direct, {summ[-1]['coupled']} coupled, "
            f"{summ[-1]['unreachable']} unreachable ({time.time() - t0:.0f}s)")


# ----------------------------------------------------------------------------- detectors under one configuration
def detect_seed(view, X, label, seed: int, n_flows: int = E4_FLOWS) -> list[dict]:
    """Undefended xgb and Monotone (B1) on the re-extracted rows: clean recall, worst-case recall under P and P2
    (greedy and strong, 21 budgets, min over budgets and attackers per family), and altered-benign FPR."""
    y, sets, fams, pool_rows = _split(view, label, seed)
    ben_te, cal = sets[BENIGN]["test"], sets[BENIGN]["cal"]
    models = {"xgb": fit_clean("xgb", X, y, sets, fams, seed)[0],
              "B1": fit_clean("xgb", X, y, sets, fams, seed, monotone=abbasi_spec(FEATURES))[0]}
    gens = {"P": PGen(view, X, seed), "P2": PGen2(view, X, seed)}
    rows = []
    thr = {}
    for m, fn in models.items():
        t, ok, _, _ = plateau_threshold(fn(X[cal]), FPR)
        thr[m] = float(t) if ok else float("inf")
        rows.append({"seed": seed, "model": m, "metric": "fpr_clean_test", "generator": "", "family": "",
                     "value": float(np.mean(fn(X[ben_te]) > thr[m]))})
    for f in fams:
        ft = sets[f]["test"]
        rng = np.random.default_rng([seed, _crc(f)])
        idx = np.sort(rng.choice(ft, size=min(n_flows, len(ft)), replace=False))
        Xf = X[idx]
        for m, fn in models.items():
            rows.append({"seed": seed, "model": m, "metric": "clean_recall", "generator": "", "family": f,
                         "value": float(np.mean(fn(X[ft]) > thr[m]))})
        for g, ap in gens.items():
            for m, fn in models.items():
                worst = 1.0
                for groups, mult in BUDGETS:
                    ap.reset()
                    path, _ = attack_path(fn, Xf, None, groups, mult, "score", apply=ap)
                    ap.reset()
                    srng = np.random.default_rng([seed, _crc(f), _crc(budget_label(groups, mult)), _crc(g), _crc(m)])
                    sc, _ = strong_attack(fn, Xf, None, groups, mult, srng, apply=ap)
                    ap.reset()
                    worst = min(worst, recall_at(path, thr[m], True), recall_from_scores(sc, thr[m], True))
                rows.append({"seed": seed, "model": m, "metric": "wcr", "generator": g, "family": f, "value": worst})
        log(f"[detect] seed={seed} family={f} done")
    pool_test = np.intersect1d(ben_te, pool_rows)
    rs = np.random.default_rng([seed, 6060])
    pts = np.sort(rs.choice(pool_test, size=min(MUTBEN_N, len(pool_test)), replace=False))
    for g, ap in gens.items():
        ap.reset()
        Y = random_budget_mutate(ap, X[pts], seed, tag=_crc(g) & 0xFF)
        ap.reset()
        for m, fn in models.items():
            rows.append({"seed": seed, "model": m, "metric": "fpr_altered_benign", "generator": g, "family": "",
                         "value": float(np.mean(fn(Y) > thr[m]))})
    return rows


def run_detect(view, X, label, seeds, out: Path, configs) -> None:
    _mutation.STRONG_LEVELS = STRONG_LEVELS
    _mutation.STRONG_RESTARTS = STRONG_RESTARTS
    p = out / "detect.csv"
    acc = pd.read_csv(p).to_dict("records") if p.exists() else []
    done = {(r["config"], int(r["seed"])) for r in acc}
    for name in configs:
        cfg = CONFIGS[name]
        with extractor_config(*cfg):
            Xc = None
            for s in seeds:
                if (name, s) in done:
                    continue
                if Xc is None:
                    Xc = reextract(view, X)
                t0 = time.time()
                for r in detect_seed(view, Xc, label, s):
                    r["config"] = name
                    acc.append(r)
                pd.DataFrame(acc).to_csv(p, index=False)
                log(f"[detect] {name} seed={s} ({time.time() - t0:.0f}s)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.timeout_sweep")
    ap.add_argument("what", choices=("reach", "detect", "check"))
    ap.add_argument("--seeds", default="0-4")
    ap.add_argument("--out", default="results/timeout_sweep")
    ap.add_argument("--configs", default="", help="comma-separated names (default: all, or DETECT_CONFIGS)")
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cache, _, fams, _, _ = load_dataset("pcap2017")
    used, _table, view, X, label = analysis_families(cache, fams)
    seeds = parse_seeds(args.seeds)
    if args.what == "check":
        with extractor_config(*CONFIGS["cic_T120_A5"]):
            Xc = reextract(view, X)
        diff = np.abs(Xc - X) / np.maximum(np.abs(X), 1.0)
        print(json.dumps({"rows": len(X), "max_rel_diff": float(diff.max()),
                          "rows_differing": int((diff > 1e-9).any(axis=1).sum())}), flush=True)
        return
    if args.what == "reach":
        names = args.configs.split(",") if args.configs else list(CONFIGS)
        run_reach(view, X, label, seeds, out, names)
    else:
        names = args.configs.split(",") if args.configs else list(DETECT_CONFIGS)
        run_detect(view, X, label, seeds, out, names)


if __name__ == "__main__":
    main()
