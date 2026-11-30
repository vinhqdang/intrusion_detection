"""Labels of CIC-IDS2017 Wednesday and Thursday (design/design_pcap3.md section 1, D1 and D2).

The same CIC flow table and the same join as the Tuesday and Friday study (``label.py``): the start-time shift is
estimated per capture, candidates share the 5-tuple and a start window, and every flow is labelled by its candidate
rows. The 2017 pattern rule (``primary_labels``) is defined only for the Tuesday and Friday families, so these days use
the unambiguous-label rule of ``assign_labels``: a flow whose candidate rows carry more than one label, or only
excluded labels, is dropped. Labels of the other attacks (Heartbleed on Wednesday, Infiltration unless it has enough
flows) are excluded. Recorded as a deviation.

Families: Wednesday, the four DoS families; Thursday, the three web attacks and Infiltration (kept only if it has at
least 500 connection flows, a rule applied in the screen).
"""

from __future__ import annotations

import numpy as np

from . import label as L

DASH = "–"
DAY_FAMILIES = {
    "wednesday": ("DoS slowloris", "DoS Slowhttptest", "DoS Hulk", "DoS GoldenEye"),
    "thursday": (f"Web Attack {DASH} Brute Force", f"Web Attack {DASH} XSS", f"Web Attack {DASH} Sql Injection",
                 "Infiltration"),
}
KIND = {
    "DoS slowloris": "slow", "DoS Slowhttptest": "slow", "DoS Hulk": "web", "DoS GoldenEye": "web",
    f"Web Attack {DASH} Brute Force": "web", f"Web Attack {DASH} XSS": "web",
    f"Web Attack {DASH} Sql Injection": "web", "Infiltration": "c2",
}
MIN_CONN_FAMILY = {"Infiltration": 500}


def make_labeller(day: str, cic_path: str = L.CIC_PATH):
    names = DAY_FAMILIES[day]
    state: dict = {}

    def labeller(cname: str, pk: dict, meta: dict):
        if "cic" not in state:
            state["cic"] = L.load_cic(day, cic_path)
        cic = state["cic"]
        first, k1, k2 = meta["first_ts"], meta["k1"], meta["k2"]
        shift = L.estimate_shift(first, k1, k2, cic)
        pair_flow, pair_row = L.candidate_pairs(first, k1, k2, cic, shift["shift_us"])
        allowed = ("BENIGN",) + names
        out = L.assign_labels(len(first), pair_flow, pair_row, cic, labels=allowed, strict=False)
        codes = out["label"].copy()
        codes[codes < 0] = -1
        # join statistics: CIC rows of each family with at least one candidate flow in this capture
        hits = np.bincount(pair_row, minlength=len(cic))
        lab = cic["label"].to_numpy()
        join = {}
        for f in names:
            is_f = lab == f
            join[f] = {"csv_rows": int(is_f.sum()), "matched_rows": int(np.count_nonzero(is_f & (hits > 0)))}
        info = {"join": join, "per_capture": {"shift_hours": shift["shift_hours"], "shift_us": shift["shift_us"],
                                              "flows_with_candidate": int(len(np.unique(pair_flow))),
                                              "cic_rows_day": int(len(cic)),
                                              "flows_ambiguous": int((out["label"] == -2).sum()),
                                              "flows_excluded_or_unmatched": int((out["label"] == -1).sum())}}
        return codes, info

    return labeller
