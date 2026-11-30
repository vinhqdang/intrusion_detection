"""Labels for CTU-13 (design/design_pcap3.md section 2, D5). One capture per scenario, one family per malware.

The ``.binetflow.2format`` file of a scenario has one row per bidirectional flow: StartTime, Proto, SrcAddr, Sport,
DstAddr, Dport, and a Label. ``flow=From-Botnet...`` and ``flow=To-Botnet...`` are the scenario's attack, ``Normal``
is benign and ``Background`` is excluded. The join is on the direction-free 5-tuple with a start-time window of 1 s
(``label_join.match_time``). The label clock of the Argus files is not the pcap clock, so the offset is estimated per
capture over whole hours (the same way as the CIC-IDS2017 and CSE-CIC-IDS2018 joins) and recorded.

Truncated captures: the public ``*.truncated.pcap.bz2`` keeps 54 bytes of each TCP packet. Lengths come from the IP
total length in the extractor, so flow features are not affected; a test covers this.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from . import label_join as J

PROTO = {"tcp": 6, "udp": 17}
SHIFT_HOURS = range(-12, 13)
TOL_S = 1.0


def read_binetflow(path: Path) -> pd.DataFrame:
    """Rows of a binetflow file with start time (epoch seconds, label clock), protocol and canonical endpoint keys."""
    df = pd.read_csv(path, usecols=lambda c: c.strip() in ("StartTime", "Proto", "SrcAddr", "Sport", "DstAddr", "Dport",
                                                           "Label"), low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df["Label"] = df["Label"].astype(str).str.strip()
    df["Proto"] = df["Proto"].astype(str).str.strip().str.lower()
    df = df[df["Proto"].isin(PROTO)].copy()
    st = pd.to_datetime(df["StartTime"].astype(str).str.strip(), format="%Y/%m/%d %H:%M:%S.%f", errors="coerce")
    if st.isna().any():
        st = pd.to_datetime(df["StartTime"].astype(str).str.strip(), errors="coerce")
    df = df[st.notna().to_numpy()].copy()
    df["start"] = ((st[st.notna()] - pd.Timestamp("1970-01-01")) / pd.Timedelta(seconds=1)).to_numpy(dtype=np.float64)
    from .label_hikari import _ip_int

    df["sport"] = pd.to_numeric(df["Sport"], errors="coerce").fillna(-1).astype(np.int64)
    df["dport"] = pd.to_numeric(df["Dport"], errors="coerce").fillna(-1).astype(np.int64)
    df = df[(df.sport >= 0) & (df.dport >= 0)].copy()
    from .label_hikari import is_ipv4

    df = df[is_ipv4(df["SrcAddr"]) & is_ipv4(df["DstAddr"])].copy()    # IPv6 rows cannot match the IPv4 captures
    lo, hi = J.canonical_pair(_ip_int(df["SrcAddr"]), df.sport.to_numpy(), _ip_int(df["DstAddr"]), df.dport.to_numpy())
    proto_bits = df["Proto"].map(PROTO).to_numpy(dtype=np.uint64) << np.uint64(56)
    df["lo"], df["hi"] = lo | proto_bits, hi | proto_bits
    return df.reset_index(drop=True)


def label_class(label: pd.Series) -> np.ndarray:
    """0 benign, 1 botnet (attack of the scenario), -1 excluded (background or anything else)."""
    s = label.str.lower()
    out = np.full(len(s), -1, dtype=np.int64)
    out[s.str.contains("normal").to_numpy()] = 0
    out[s.str.contains("botnet").to_numpy()] = 1
    return out


def _flow_keys(pk: dict, meta: dict):
    lo, hi = J.canonical_pair(meta["init_src"], meta["init_sport"], meta["init_dst"], meta["init_dport"])
    proto_bits = meta["proto"].astype(np.uint64) << np.uint64(56)
    return lo | proto_bits, hi | proto_bits


def estimate_offset_hours(f_lo, f_hi, f_start, rows: pd.DataFrame, sample: int = 200_000) -> dict:
    """Whole-hour offset of the label clock that maximises the number of matched flows (coarse search)."""
    rng = np.random.default_rng(0)
    idx = np.arange(len(f_lo)) if len(f_lo) <= sample else np.sort(rng.choice(len(f_lo), sample, replace=False))
    scores = {}
    for h in SHIFT_HOURS:
        r_start = rows["start"].to_numpy() - h * 3600.0
        _, status, _ = J.match_time(f_lo[idx], f_hi[idx], f_start[idx], rows["lo"].to_numpy(),
                                    rows["hi"].to_numpy(), r_start, rows["Label"].to_numpy(), TOL_S)
        scores[h] = int((status == J.OK).sum())
    best = max(scores, key=lambda h: (scores[h], -abs(h)))
    return {"shift_hours": best, "matched_at_best": scores[best], "matched_at_zero": scores[0]}


def make_labeller(binetflow: Path, family_code: int, family: str):
    """Labeller of one scenario capture: botnet rows give ``family_code``, normal rows 0, the rest -1."""
    rows_cache: dict = {}

    def labeller(cname: str, pk: dict, meta: dict):
        from .build_screen import flow_duration_s  # noqa: F401 (kept for symmetry with the other labellers)

        if "rows" not in rows_cache:
            rows = read_binetflow(binetflow)
            rows["cls"] = label_class(rows["Label"])
            rows_cache["rows"] = rows
        rows = rows_cache["rows"]
        f_lo, f_hi = _flow_keys(pk, meta)
        f_start = meta["first_ts"].astype(np.float64) / 1e6
        est = estimate_offset_hours(f_lo, f_hi, f_start, rows)
        r_start = rows["start"].to_numpy() - est["shift_hours"] * 3600.0
        row, status, ncand = J.match_time(f_lo, f_hi, f_start, rows["lo"].to_numpy(), rows["hi"].to_numpy(), r_start,
                                          rows["cls"].to_numpy(), TOL_S)
        codes = np.full(len(f_lo), -1, dtype=np.int64)
        ok = status == J.OK
        cls = rows["cls"].to_numpy()[row[ok]]
        codes[ok] = np.where(cls == 0, 0, np.where(cls == 1, family_code, -1))
        botnet = rows["cls"].to_numpy() == 1
        used = np.zeros(len(rows), dtype=bool)
        used[row[ok]] = True
        info = {"join": {family: {"csv_rows": int(botnet.sum()), "matched_rows": int((used & botnet).sum())}},
                "per_capture": {"flows": int(len(f_lo)), "matched": int(ok.sum()),
                                "unmatched": int((status == J.NONE).sum()), "conflict": int((status == J.CONFLICT).sum()),
                                "offset": est, "binetflow_rows": int(len(rows)),
                                "binetflow_classes": {str(k): int(v) for k, v in
                                                      zip(*np.unique(rows["cls"].to_numpy(), return_counts=True))}}}
        return codes, info

    return labeller
