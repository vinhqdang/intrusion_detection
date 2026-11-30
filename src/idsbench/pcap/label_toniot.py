"""Labels for TON_IoT network data (Hugging Face mirror mtasfi/ton-iot-with-pcap-payload; design/design_pcap3.md, D4).

Each ``Network_dataset_<i>.csv`` is a Zeek connection log of a time window of the dataset: ``ts`` (epoch seconds),
``src_ip``, ``src_port``, ``dst_ip``, ``dst_port``, ``proto``, ``label`` (0 or 1) and ``type`` (normal, password, xss,
injection, backdoor, ddos, scanning, ransomware, mitm, dos). The join is on the 5-tuple and ``ts`` with a tolerance of
1 s (``label_join.match_time``). Codes: ``normal`` is benign; the four study types are families; every other type
(and conflicting or unmatched flows) is excluded.

The denominator of the attack match rate of a family is the family's CSV rows whose time lies in the capture window
(``first packet - 1 s`` to ``last packet + 1 s``): the CSV is a sample of the whole dataset, and only the rows of the
captured windows could be matched.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from . import label_join as J

FAMILIES = ("password", "xss", "injection", "backdoor")
TOL_S = 1.0
COLUMNS = ["ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "label", "type"]


def load_rows(paths) -> pd.DataFrame:
    """TCP and UDP rows of the given CSVs with canonical keys (protocol folded into the key) and a class per row."""
    from .label_hikari import _ip_int, is_ipv4

    frames = []
    for p in paths:
        df = pd.read_csv(p, usecols=COLUMNS)
        df = df[df["proto"].astype(str).str.lower().isin(["tcp", "udp"])]
        df = df[is_ipv4(df["src_ip"]) & is_ipv4(df["dst_ip"])]
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    lo, hi = J.canonical_pair(_ip_int(df["src_ip"]), df["src_port"].to_numpy(), _ip_int(df["dst_ip"]),
                              df["dst_port"].to_numpy())
    bits = np.where(df["proto"].str.lower() == "tcp", np.uint64(6), np.uint64(17)).astype(np.uint64) << np.uint64(56)
    df = df.assign(lo=lo | bits, hi=hi | bits, ts=df["ts"].to_numpy(dtype=np.float64))
    typ = df["type"].astype(str).str.lower()
    code = np.full(len(df), -1, dtype=np.int64)
    code[((df["label"].to_numpy() == 0) & (typ == "normal")).to_numpy()] = 0
    for k, f in enumerate(FAMILIES):
        code[((df["label"].to_numpy() == 1) & (typ == f)).to_numpy()] = k + 1
    df = df.assign(code=code)
    # duplicated rows of the same flow and label are kept once (they do not conflict)
    return df.reset_index(drop=True)


def make_labeller(csv_paths):
    rows_holder: dict = {}

    def labeller(cname: str, pk: dict, meta: dict):
        from .build_screen import flow_duration_s  # noqa: F401

        if "rows" not in rows_holder:
            rows_holder["rows"] = load_rows(csv_paths)
        rows = rows_holder["rows"]
        f_lo, f_hi = J.canonical_pair(meta["init_src"], meta["init_sport"], meta["init_dst"], meta["init_dport"])
        bits = meta["proto"].astype(np.uint64) << np.uint64(56)
        f_lo, f_hi = f_lo | bits, f_hi | bits
        f_start = meta["first_ts"].astype(np.float64) / 1e6
        row, status, ncand = J.match_time(f_lo, f_hi, f_start, rows["lo"].to_numpy(), rows["hi"].to_numpy(),
                                          rows["ts"].to_numpy(), rows["code"].to_numpy(), TOL_S)
        codes = np.full(len(f_lo), -1, dtype=np.int64)
        ok = status == J.OK
        codes[ok] = rows["code"].to_numpy()[row[ok]]
        t0 = pk["ts"].min() / 1e6 - TOL_S
        t1 = pk["ts"].max() / 1e6 + TOL_S
        in_win = ((rows["ts"] >= t0) & (rows["ts"] <= t1)).to_numpy()
        used = np.zeros(len(rows), dtype=bool)
        used[row[ok]] = True
        join = {}
        for k, f in enumerate(FAMILIES):
            is_f = rows["code"].to_numpy() == k + 1
            join[f] = {"csv_rows": int((is_f & in_win).sum()), "matched_rows": int((used & is_f & in_win).sum())}
        info = {"join": join, "per_capture": {"flows": int(len(f_lo)), "matched": int(ok.sum()),
                                              "unmatched": int((status == J.NONE).sum()),
                                              "conflict": int((status == J.CONFLICT).sum()),
                                              "window_rows": int(in_win.sum()), "csv_files": len(csv_paths)}}
        return codes, info

    return labeller
