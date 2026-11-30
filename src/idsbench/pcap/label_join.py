"""Joins of the screening datasets' flow labels to flows of the captures (design/design_pcap3.md section 2, S1).

Two joins are used:
  * ``match_endpoints``: direction-free endpoint pairs (IP and port of both ends). Several candidate rows for one
    flow are resolved by the flow duration: the candidates with the smallest |duration difference| decide. If they
    carry more than one label, the flow is a conflict and is dropped (counted, never labelled).
  * ``match_time``: endpoint pairs plus a start-time window of ``tol_s`` seconds (used when the source has timestamps).

Both return, for every flow, the index of the chosen label row (-1 if none) and a status: ``NONE``, ``CONFLICT`` or
``OK``. Labels are then mapped to codes by the caller.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

NONE, CONFLICT, OK = -1, -2, 0


def endpoint(ip: np.ndarray, port: np.ndarray) -> np.ndarray:
    """One 64-bit value per (IPv4 address, port) pair."""
    return (np.asarray(ip, dtype=np.uint64) << np.uint64(16)) | np.asarray(port, dtype=np.uint64)


def canonical_pair(ip_a, port_a, ip_b, port_b) -> tuple[np.ndarray, np.ndarray]:
    """Direction-free key of a flow: the smaller and the larger endpoint value."""
    ea, eb = endpoint(ip_a, port_a), endpoint(ip_b, port_b)
    return np.minimum(ea, eb), np.maximum(ea, eb)


def match_endpoints(f_lo, f_hi, f_dur, r_lo, r_hi, r_dur, r_label):
    """Resolve each flow to one label row by its direction-free endpoint pair.

    f_lo, f_hi, f_dur: per-flow keys and durations (seconds). r_lo, r_hi, r_dur, r_label: per-row keys, durations and
    label values (any hashable dtype that numpy can compare). Returns (row index per flow, status per flow, and the
    number of candidate rows per flow).
    """
    fr = pd.DataFrame({"f": np.arange(len(f_lo)), "lo": f_lo, "hi": f_hi, "fd": f_dur})
    rr = pd.DataFrame({"r": np.arange(len(r_lo)), "lo": r_lo, "hi": r_hi, "rd": r_dur, "lab": r_label})
    m = fr.merge(rr, on=["lo", "hi"], how="inner")
    row = np.full(len(f_lo), -1, dtype=np.int64)
    status = np.full(len(f_lo), NONE, dtype=np.int64)
    ncand = np.zeros(len(f_lo), dtype=np.int64)
    if len(m) == 0:
        return row, status, ncand
    m["d"] = (m["fd"] - m["rd"]).abs()
    ncand_s = m.groupby("f").size()
    ncand[ncand_s.index.to_numpy()] = ncand_s.to_numpy()
    dmin = m.groupby("f")["d"].transform("min")
    best = m[m["d"] <= dmin + 1e-12]
    nlab = best.groupby("f")["lab"].nunique()
    first = best.groupby("f").first()
    ok_f = nlab.index[nlab.to_numpy() == 1].to_numpy()
    conflict_f = nlab.index[nlab.to_numpy() > 1].to_numpy()
    row[ok_f] = first.loc[ok_f, "r"].to_numpy()
    status[ok_f] = OK
    status[conflict_f] = CONFLICT
    row[conflict_f] = -1
    return row, status, ncand


def match_time(f_lo, f_hi, f_start, r_lo, r_hi, r_start, r_label, tol_s: float):
    """Resolve each flow to the label row with the same endpoint pair whose start is within ``tol_s`` seconds.

    Several rows inside the window: the nearest start decides; if the labels of the nearest rows differ, the flow is a
    conflict. Returns (row index per flow, status per flow, number of candidates per flow).
    """
    fr = pd.DataFrame({"f": np.arange(len(f_lo)), "lo": f_lo, "hi": f_hi, "fs": f_start})
    rr = pd.DataFrame({"r": np.arange(len(r_lo)), "lo": r_lo, "hi": r_hi, "rs": r_start, "lab": r_label})
    m = fr.merge(rr, on=["lo", "hi"], how="inner")
    m["d"] = (m["fs"] - m["rs"]).abs()
    m = m[m["d"] <= tol_s]
    row = np.full(len(f_lo), -1, dtype=np.int64)
    status = np.full(len(f_lo), NONE, dtype=np.int64)
    ncand = np.zeros(len(f_lo), dtype=np.int64)
    if len(m) == 0:
        return row, status, ncand
    cnt = m.groupby("f").size()
    ncand[cnt.index.to_numpy()] = cnt.to_numpy()
    dmin = m.groupby("f")["d"].transform("min")
    best = m[m["d"] <= dmin + 1e-12]
    nlab = best.groupby("f")["lab"].nunique()
    first = best.groupby("f").first()
    ok_f = nlab.index[nlab.to_numpy() == 1].to_numpy()
    conflict_f = nlab.index[nlab.to_numpy() > 1].to_numpy()
    row[ok_f] = first.loc[ok_f, "r"].to_numpy()
    status[ok_f] = OK
    status[conflict_f] = CONFLICT
    return row, status, ncand
