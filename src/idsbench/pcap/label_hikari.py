"""Labels for HIKARI-2021 (Zenodo 5199540; design/design_pcap3.md section 2, D3).

The ALLFLOWMETER CSV has one row per flow of the whole dataset with ``originh``, ``originp``, ``responh``, ``responp``,
``flow_duration`` (seconds) and ``traffic_category``. It has no timestamp and no protocol column, so the join is on the
direction-free endpoint pair, and the flow duration resolves several candidate rows (``label_join.match_endpoints``).

Codes: ``Benign`` is 0; the two brute-force categories are the families; ``Background`` (unlabelled traffic), the
probing and mining categories (outside the study) and conflicting or unmatched flows are excluded (-1).
"""

from __future__ import annotations

import ipaddress
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

from . import label_join as J

CSV_ZIP = Path("data/hikari/raw/ALLFLOWMETER_HIKARI2021.csv.zip")
CSV_MEMBER = "ALLFLOWMETER_HIKARI2021.csv"
FAMILIES = ("Bruteforce", "Bruteforce-XML")      # HTTPS brute force and XML brute force
BENIGN_CATEGORY = "Benign"
EXCLUDED_CATEGORIES = ("Background", "Probing", "XMRIGCC CryptoMiner")
COLUMNS = ["originh", "originp", "responh", "responp", "flow_duration", "traffic_category"]
_cache: dict = {}


def _ip_int(series: pd.Series) -> np.ndarray:
    """IPv4 addresses as integers (the rows of the table are IPv4-only; see ``load_rows``)."""
    uniq = pd.unique(series)
    lookup = {s: int(ipaddress.IPv4Address(s)) for s in uniq}
    return series.map(lookup).to_numpy(dtype=np.uint64)


def is_ipv4(series: pd.Series) -> np.ndarray:
    return ~series.astype(str).str.contains(":", regex=False).to_numpy()


def load_rows(path: Path = CSV_ZIP) -> pd.DataFrame:
    """Rows of the CSV with canonical endpoint keys. Cached per process."""
    key = str(path)
    if key not in _cache:
        with zipfile.ZipFile(path) as z:
            with z.open(CSV_MEMBER) as fh:
                df = pd.read_csv(fh, usecols=COLUMNS)
        # IPv6 endpoints cannot match the IPv4 flows of the captures (and are counted, not labelled)
        v4 = is_ipv4(df.originh) & is_ipv4(df.responh)
        _cache[key + "#ipv6_rows_dropped"] = int((~v4).sum())
        df = df[v4].reset_index(drop=True)
        lo, hi = J.canonical_pair(_ip_int(df.originh), df.originp.to_numpy(), _ip_int(df.responh),
                                  df.responp.to_numpy())
        df = df.assign(lo=lo, hi=hi, dur=df.flow_duration.to_numpy(dtype=np.float64))
        _cache[key] = df
    return _cache[key]


def labeller(capture: str, pk: dict, meta: dict, path: Path = CSV_ZIP):
    """Codes of the flows of one capture (0 benign, 1..2 families, -1 excluded) and the join statistics."""
    from .build_screen import flow_duration_s

    rows = load_rows(path)
    f_lo, f_hi = J.canonical_pair(meta["init_src"], meta["init_sport"], meta["init_dst"], meta["init_dport"])
    f_dur = flow_duration_s(pk, meta)
    cats = rows.traffic_category.to_numpy()
    row, status, ncand = J.match_endpoints(f_lo, f_hi, f_dur, rows.lo.to_numpy(), rows.hi.to_numpy(),
                                           rows.dur.to_numpy(), cats)
    code_of = {BENIGN_CATEGORY: 0, **{f: k + 1 for k, f in enumerate(FAMILIES)}}
    codes = np.full(len(f_lo), -1, dtype=np.int64)
    ok = status == J.OK
    lab = cats[row[ok]]
    if ok.any():
        codes[ok] = np.array([code_of.get(c, -1) for c in lab], dtype=np.int64)
    # join statistics: CSV rows of each family and the rows that resolved a flow of this capture
    used = np.zeros(len(rows), dtype=bool)
    used[row[ok]] = True
    join = {}
    for f in FAMILIES:
        is_f = rows.traffic_category.to_numpy() == f
        join[f] = {"csv_rows": int(is_f.sum()), "matched_rows": int((used & is_f).sum())}
    info = {"join": join, "per_capture": {"ipv6_csv_rows_dropped": _cache.get(str(path) + "#ipv6_rows_dropped", 0),
                                          "flows": int(len(f_lo)), "matched": int(ok.sum()),
                                          "unmatched": int((status == J.NONE).sum()),
                                          "conflict": int((status == J.CONFLICT).sum()),
                                          "with_candidates_gt1": int((ncand > 1).sum())}}
    return codes, info
