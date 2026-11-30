"""Confound analysis of the packet-level datasets (results/pcap2018/confound.csv and the 2018 SUMMARY section).

    python -I -m idsbench.pcap.confound

Population: the analysis population of each dataset (connection flows with a primary label of an analysed family or
benign, after the dedup of ``evaluate.dedup_indices``), the same rows as ``evaluate.select_view``. The per-family counts
are checked against results/pcap2018/families_used.csv.

Columns, per analysed family and for BENIGN:
  share_victim_capture  CSE-CIC-IDS2018: share of flows captured on a victim-server capture (pcap/UCAP*); the rest come
                        from client-host captures (pcap/cap*). CIC-IDS2017 is one network capture per day, so its
                        flows all share one vantage point (share_single_capture = 1).
  udp_share             share of flows whose first packet is UDP.
  auroc_iw_fwd / auroc_iw_bwd
                        single-feature AUROC of Init_Win_bytes_forward / Init_Win_bytes_backward, family (positive)
                        against benign; 0.5 is chance, values below 0.5 mean the family has smaller values.
  recall_fpr1e3         mean over seeds of the recall at FPR 1e-3 of the xgb_robust defender (P-invariant columns),
                        from the run tables (results/pcap2018/pcap_xgb_robust.csv, results/pcap/pcap_xgb_robust.csv).
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from .extract import FEATURES, TCP, UDP  # noqa: F401  (UDP documents the protocol code of udp_share)
from .label import LABELS

BENIGN = "BENIGN"
DAYS_2018 = ("Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018", "Thursday-22-02-2018",
             "Friday-23-02-2018", "Friday-02-03-2018")
CACHE_2018 = Path("data/pcap2018/cache")
RESULTS_2018 = Path("results/pcap2018")
CACHE_2017 = {"tuesday": Path("data/pcap/cache/tuesday.npz"), "friday": Path("data/pcap/cache/friday.npz")}
RESULTS_2017 = Path("results/pcap")
OUT = RESULTS_2018 / "confound.csv"
FEAT_FWD = FEATURES.index("Init_Win_bytes_forward")
FEAT_BWD = FEATURES.index("Init_Win_bytes_backward")
FPR_KEY = "1e-3"


def _dedup(X: np.ndarray, fam: np.ndarray) -> np.ndarray:
    from .evaluate import dedup_indices

    kept, _ = dedup_indices(X, fam)
    return np.asarray(kept, dtype=np.int64)


def _flow_proto(z) -> np.ndarray:
    off = z["pkt_off"]
    n = len(off) - 1
    first = np.full(n, -1, dtype=np.int64)
    has = off[1:] > off[:-1]
    first[has] = z["pkt_proto"][off[:-1][has]]
    return first


def _rows_2018(keep: tuple[str, ...]) -> tuple[pd.DataFrame, np.ndarray]:
    """Analysis rows of CSE-CIC-IDS2018 (all days, the kept families and benign), dedup applied as in the analysis."""
    frames, Xs = [], []
    for d in DAYS_2018:
        p = CACHE_2018 / f"{d}.npz"
        if not p.exists():
            continue
        z = np.load(p)
        fam_all = z["families_all"]
        lab = z["label"]
        names = np.where(lab >= 0, fam_all[np.maximum(lab, 0)], "DROPPED")
        sel = np.isin(names, (BENIGN,) + tuple(keep)) & z["connection"]
        build = json.loads((RESULTS_2018 / f"build_{d}.json").read_text())["captures"]
        cap_names = np.array([c["capture"] for c in build])
        cap = cap_names[z["capture"][sel].astype(np.int64)]
        idx = np.flatnonzero(sel)
        Xs.append(z["X"][idx])
        frames.append(pd.DataFrame({
            "fam": names[idx], "day": d, "udp": _flow_proto(z)[idx] == UDP,
            "vantage": np.where(np.char.startswith(cap.astype(str), "pcap/UCAP"), "victim", "client")}))
    df = pd.concat(frames, ignore_index=True)
    X = np.vstack(Xs)
    kept = _dedup(X, df["fam"].to_numpy())
    return df.iloc[kept].reset_index(drop=True), X[kept]


def _rows_2017(fams: tuple[str, ...]) -> tuple[pd.DataFrame, np.ndarray]:
    frames, Xs = [], []
    for day, p in CACHE_2017.items():
        z = np.load(p)
        names = np.asarray(LABELS)[z["label"]]
        sel = np.isin(names, (BENIGN,) + tuple(fams)) & z["connection"]
        idx = np.flatnonzero(sel)
        Xs.append(z["X"][idx])
        frames.append(pd.DataFrame({"fam": names[idx], "day": day, "udp": _flow_proto(z)[idx] == UDP,
                                    "vantage": "single"}))
    df = pd.concat(frames, ignore_index=True)
    X = np.vstack(Xs)
    kept = _dedup(X, df["fam"].to_numpy())
    return df.iloc[kept].reset_index(drop=True), X[kept]


def _auroc(X: np.ndarray, fam: np.ndarray, f: str, col: int) -> float:
    m = (fam == f) | (fam == BENIGN)
    y = (fam[m] == f).astype(int)
    return float(roc_auc_score(y, X[m, col]))


def _recall_table(path: Path) -> dict:
    """family -> (mean over seeds, number of seeds) of the recall at FPR 1e-3 of xgb_robust."""
    if not path.exists():
        return {}
    t = pd.read_csv(path)
    out = {}
    for c in t.columns:
        if c.startswith("recall "):
            out[c[len("recall "):]] = (float(t[c].mean()), int(len(t)))
    return out


def analyse(dataset: str, df: pd.DataFrame, X: np.ndarray, fams: tuple[str, ...], recall: dict) -> list[dict]:
    rows = []
    fam = df["fam"].to_numpy()
    for f in (BENIGN,) + tuple(fams):
        m = fam == f
        sub = df[m]
        r = {"dataset": dataset, "group": f, "role": "benign" if f == BENIGN else "attack", "n_flows": int(m.sum()),
             "share_victim_capture": float((sub["vantage"] == "victim").mean()) if len(sub) else np.nan,
             "share_client_capture": float((sub["vantage"] == "client").mean()) if len(sub) else np.nan,
             "share_single_capture": float((sub["vantage"] == "single").mean()) if len(sub) else np.nan,
             "udp_share": float(sub["udp"].mean()) if len(sub) else np.nan,
             "auroc_iw_fwd": np.nan, "auroc_iw_bwd": np.nan, "recall_fpr1e3": np.nan, "recall_seeds": 0}
        if f != BENIGN:
            r["auroc_iw_fwd"] = _auroc(X, fam, f, FEAT_FWD)
            r["auroc_iw_bwd"] = _auroc(X, fam, f, FEAT_BWD)
            if f in recall:
                r["recall_fpr1e3"], r["recall_seeds"] = recall[f]
        rows.append(r)
    return rows


def run(write: bool = True) -> pd.DataFrame:
    used = pd.read_csv(RESULTS_2018 / "families_used.csv")
    fams18 = tuple(used.loc[used["evaluated"], "family"])
    counts = dict(zip(used["family"], used["rows_after_dedup"]))
    df18, X18 = _rows_2018(tuple(used["family"]))
    got = df18["fam"].value_counts().to_dict()
    for f in fams18:
        if got.get(f, 0) != counts[f]:
            raise RuntimeError(f"{f}: {got.get(f, 0)} rows after dedup here, {counts[f]} in families_used.csv")
    rec18 = _recall_table(RESULTS_2018 / "pcap_xgb_robust.csv")
    rows = analyse("pcap2018", df18, X18, fams18, rec18)
    fams17 = tuple(c[len("recall "):] for c in pd.read_csv(RESULTS_2017 / "pcap_xgb_robust.csv").columns
                   if c.startswith("recall "))
    df17, X17 = _rows_2017(fams17)
    rec17 = _recall_table(RESULTS_2017 / "pcap_xgb_robust.csv")
    rows += analyse("pcap2017", df17, X17, fams17, rec17)
    out = pd.DataFrame(rows)
    if write:
        RESULTS_2018.mkdir(parents=True, exist_ok=True)
        out.to_csv(OUT, index=False)
    return out


def summary_md(df: pd.DataFrame) -> str:
    """Markdown of the confound table for the 2018 SUMMARY (numbers from the table)."""
    from .report import md

    cols = ["dataset", "group", "n_flows", "share_victim_capture", "share_client_capture", "share_single_capture",
            "udp_share", "auroc_iw_fwd", "auroc_iw_bwd", "recall_fpr1e3", "recall_seeds"]
    return md(df[cols].fillna(np.nan), "{:.3f}")


if __name__ == "__main__":
    t = run()
    print(t.to_string(), flush=True)
    print("written", OUT, flush=True)
