"""Confound summary: vantage shares, UDP share and single-feature AUROC on a synthetic analysis population."""
import numpy as np
import pandas as pd

from idsbench.pcap import confound as C


def test_analyse_reports_vantage_udp_and_auroc_for_each_group():
    df = pd.DataFrame({
        "fam": ["BENIGN"] * 4 + ["Atk"] * 4,
        "vantage": ["client", "client", "victim", "client", "victim", "victim", "victim", "victim"],
        "udp": [True, False, False, False, False, False, False, False],
    })
    X = np.zeros((8, 76))
    X[4:, C.FEAT_FWD] = 10.0                     # attack flows: larger forward initial window than every benign flow
    X[:4, C.FEAT_FWD] = [1.0, 2.0, 3.0, 4.0]
    X[4:, C.FEAT_BWD] = 0.0
    X[:4, C.FEAT_BWD] = 0.0
    rows = {r["group"]: r for r in C.analyse("pcap2018", df, X, ("Atk",), {"Atk": (0.75, 10)})}
    assert rows["BENIGN"]["share_victim_capture"] == 0.25 and rows["BENIGN"]["udp_share"] == 0.25
    assert rows["Atk"]["share_victim_capture"] == 1.0 and rows["Atk"]["udp_share"] == 0.0
    assert rows["Atk"]["auroc_iw_fwd"] == 1.0           # every attack value above every benign value
    assert rows["Atk"]["auroc_iw_bwd"] == 0.5           # constant feature: chance
    assert rows["Atk"]["recall_fpr1e3"] == 0.75 and rows["Atk"]["recall_seeds"] == 10
