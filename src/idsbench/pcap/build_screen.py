"""Cache builder for the screening datasets of design/design_pcap3.md (section 2 and section 4).

A screened dataset is a list of captures (pcap or pcapng files) and a labeller. The labeller gives every flow of a
capture a code: 0 benign, k in 1..F for the k-th family of the dataset, -1 excluded (background, unmatched, conflicting
or out-of-scope traffic). The builder is the two-pass scheme of ``build2018``:
  pass 1  extracts the flows of every capture and labels them; the benign connection flows of every capture are
          counted (the vantage check of S3 uses these counts);
  pass 2  re-extracts each capture (deterministic), keeps every attack flow and at most ``BENIGN_CAP`` sampled benign
          connection flows over the dataset, with their packets for the packet-level generator.
The result is written as ``<cache>/<name>.npz`` with the layout of the 2018 day caches, so ``build2018.load_dataset``
and ``replicate`` read it unchanged. Raw captures are not deleted here; the caller does that after the cache is
written and the provenance is recorded.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable

import numpy as np

from . import build2018 as B
from . import extract as E
from .build import consistency_check

SEED = 3300
BENIGN_CAP = 300_000
PKT_DTYPES = B.PKT_DTYPES
Labeller = Callable[[str, dict, dict], tuple[np.ndarray, dict]]


def flow_duration_s(pk: dict, meta: dict) -> np.ndarray:
    """Flow duration in seconds: last packet minus first packet (packets of a flow are contiguous and time-sorted)."""
    last = pk["ts"][meta["starts"] + meta["n_packets"] - 1]
    return (last - meta["first_ts"]).astype(np.float64) / 1e6


def build_dataset(name: str, captures: list[tuple[str, str]], families: tuple[str, ...], labeller: Labeller,
                  cache: Path, results: Path, log=print) -> dict:
    """Build ``<cache>/<name>.npz`` from the captures; write ``<results>/build_<name>.json`` and return its stats."""
    t0 = time.time()
    fam_names = (B.L.BENIGN,) + tuple(families)
    stats: dict = {"dataset": name, "families": list(fam_names), "captures": []}
    codes_l, metas_l, benign_conn = [], [], []
    join_all: dict = {}
    # pass 1: labels and the benign connection population
    for cname, path in captures:
        pk, X, meta, d_all, skips = B.capture_flows(path, log)
        codes, info = labeller(cname, pk, meta)
        codes = np.asarray(codes, dtype=np.int64)
        assert len(codes) == len(meta["first_ts"])
        codes_l.append(codes)
        metas_l.append({k: meta[k] for k in ("first_ts", "k1", "k2", "n_packets", "connection", "starts", "proto",
                                             "init_src")})
        bc = int(((codes == 0) & meta["connection"]).sum())
        benign_conn.append(bc)
        udp_conn = int(((meta["proto"] == E.UDP) & meta["connection"]).sum())
        s = {"capture": cname, "flows": int(len(codes)), "connection_flows": int(meta["connection"].sum()),
             "benign_connection_flows": bc, "udp_connection_flows": udp_conn,
             "packets": int(len(pk["ts"])), "skips": skips,
             "codes": {("excluded" if k < 0 else fam_names[k]): int(c)
                       for k, c in zip(*np.unique(codes, return_counts=True))}}
        s["labeller"] = info.get("per_capture", {})
        for fam, v in info.get("join", {}).items():
            agg = join_all.setdefault(fam, {"csv_rows": 0, "matched_rows": 0})
            agg["csv_rows"] = max(agg["csv_rows"], v["csv_rows"])
            agg["matched_rows"] += v["matched_rows"]
        stats["captures"].append(s)
        log(f"  pass1 {cname}: flows {len(codes):,}, benign conn {bc:,}, "
            f"attack {int(((codes > 0)).sum()):,}")
        del pk, X, d_all
    stats["join"] = join_all
    total_bc = sum(benign_conn)
    rng = np.random.default_rng([SEED, len(name)])
    n_keep = min(BENIGN_CAP, total_bc)
    chosen = np.sort(rng.choice(total_bc, size=n_keep, replace=False)) if n_keep else np.zeros(0, np.int64)
    stats.update({"benign_connection_flows": total_bc, "benign_sampled": int(n_keep)})
    # pass 2: features and packets of the kept flows
    cols = {k: [] for k in ("X", "label", "connection", "k1", "k2", "first_ts", "n_packets", "capture", "proto", "src")}
    pkts = {c: [] for c in PKT_DTYPES}
    off_all = [np.zeros(1, dtype=np.int64)]
    offset = 0
    bounds = np.cumsum([0] + benign_conn)
    for ci, (cname, path) in enumerate(captures):
        lo, hi = bounds[ci], bounds[ci + 1]
        sel_here = chosen[(chosen >= lo) & (chosen < hi)] - lo
        codes = codes_l[ci]
        mc = metas_l[ci]
        ben_conn_idx = np.flatnonzero((codes == 0) & mc["connection"])
        keep = np.flatnonzero(codes > 0)
        keep = np.union1d(keep, ben_conn_idx[sel_here]).astype(np.int64)
        if len(keep) == 0:
            continue
        pk, X, meta, d_all, _ = B.capture_flows(path, lambda m: None)
        assert len(meta["first_ts"]) == len(codes), "pass 2 flow count differs from pass 1"
        off, arrays = B.gather_packets(pk, d_all, meta["starts"], meta["n_packets"], keep)
        rel = consistency_check(X, pk, meta["starts"], meta["n_packets"], keep[: min(300, len(keep))], d_all)
        stats["captures"][ci]["reextraction_max_rel_diff"] = rel
        cols["X"].append(X[keep])
        cols["label"].append(codes[keep])
        cols["connection"].append(meta["connection"][keep])
        cols["k1"].append(meta["k1"][keep])
        cols["k2"].append(meta["k2"][keep])
        cols["first_ts"].append(meta["first_ts"][keep])
        cols["n_packets"].append(meta["n_packets"][keep])
        cols["capture"].append(np.full(len(keep), ci, dtype=np.int16))
        cols["proto"].append(meta["proto"][keep].astype(np.int16))
        cols["src"].append(meta["init_src"][keep].astype(np.uint32))
        for c in PKT_DTYPES:
            pkts[c].append(arrays[f"pkt_{c}"])
        off_all.append(off[1:] + offset)
        offset += off[-1]
        stats["captures"][ci]["kept_flows"] = int(len(keep))
        log(f"  pass2 {cname}: kept {len(keep):,} ({time.time() - t0:.0f}s)")
        del pk, X, d_all, meta
    out = {k: np.concatenate(v) for k, v in cols.items()}
    n_rows = len(out["label"])
    cache.mkdir(parents=True, exist_ok=True)
    np.savez(
        cache / f"{name}.npz", X=out["X"], label=out["label"], label_drop=out["label"],
        connection=out["connection"], k1=out["k1"], k2=out["k2"], first_ts=out["first_ts"],
        n_packets=out["n_packets"], capture=out["capture"], proto=out["proto"], src=out["src"],
        pool_row=np.arange(n_rows, dtype=np.int64), pkt_off=np.concatenate(off_all),
        families_all=np.array(fam_names),
        **{f"pkt_{c}": np.concatenate(pkts[c]) for c in PKT_DTYPES},
    )
    stats["rows_cached"] = int(n_rows)
    stats["cache_file"] = str(cache / f"{name}.npz")
    stats["runtime_s"] = round(time.time() - t0, 1)
    results.mkdir(parents=True, exist_ok=True)
    (results / f"build_{name}.json").write_text(json.dumps(stats, indent=2, default=float))
    log(f"[{name}] cache written: {n_rows:,} rows in {stats['runtime_s']} s")
    return stats
