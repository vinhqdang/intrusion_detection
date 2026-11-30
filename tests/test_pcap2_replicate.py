"""Family lists of a dataset are passed through the headline and the merge (no CIC-IDS2017 global is read)."""
import json

import numpy as np
import pandas as pd
import pytest

from idsbench.pcap import replicate as RP
from idsbench.pcap.evaluate import FPR_REF
from idsbench.pcap.evaluate_family import defender_names

FAM_A, FAM_B = "ZetaFTP", "ZetaSSH"          # names that are not CIC-IDS2017 families
MODEL = "lgbm"
MULT = 2.0


def _tables(seed: int):
    defs = defender_names(MODEL)
    clean = [{"seed": seed, "model": d, "fpr": FPR_REF, "family": f, "recall": r, "n_family_test": 10, "auroc": 0.9}
             for d in defs for f, r in ((FAM_A, 0.5), (FAM_B, 0.1))]
    e4 = [{"seed": seed, "model": d, "fpr": FPR_REF, "family": f, "generator": g, "multiplier": MULT,
           "recall_after": r}
          for d in defs for f, r in ((FAM_A, 0.5), (FAM_B, 0.1)) for g in ("G1", "G2", "P")]
    mut = {"seed": seed, "generator": "G1", "mode": "random", "budget": "random", "groups": "", "multiplier": np.nan,
           "n": 100}
    mut.update({f"fpr_{d}_{FPR_REF:g}": 0.01 for d in defs})
    mut.update({f"fpr_{d}_{FPR_REF:g}_k": 1 for d in defs})
    thr = [{"seed": seed, "model": d, "fpr": FPR_REF, "threshold": 0.0, "fpr_test_realised": 0.001} for d in defs]
    stats = [{"seed": seed, "p_states": 1, "p_timing_states": 1, "p_resplit_states": 1, "p_calls": 1}]
    fits = [{"seed": seed, "model": MODEL, "seconds": 1.0, "epochs": float("nan")}]
    return {"clean": pd.DataFrame(clean), "e4": pd.DataFrame(e4), "mutben": pd.DataFrame([mut]),
            "thr": pd.DataFrame(thr), "stats": pd.DataFrame(stats), "fits": pd.DataFrame(fits)}


def _write_part(d, seed: int):
    d.mkdir(parents=True, exist_ok=True)
    tabs = _tables(seed)
    for k, f in RP.POOL_NAMES.items():
        tabs[k].to_csv(d / f, index=False)
    (d / "run.json").write_text(json.dumps({"family": MODEL, "seconds": 2.0}))


def test_headline_uses_the_given_family_lists():
    t = _tables(0)
    head = RP.headline_generic(t["clean"], t["e4"], t["mutben"], t["thr"], defender_names(MODEL),
                               fams=(FAM_A, FAM_B), brute=(FAM_B,), nobot=(FAM_A,))
    got = head[head.model == MODEL].set_index("variant").clean_recall
    assert got["all"] == pytest.approx(0.3)            # mean of 0.5 and 0.1
    assert got["bruteforce"] == pytest.approx(0.1)     # only the brute-force family of the dataset
    assert got["no_bot"] == pytest.approx(0.5)         # only the no-bot family of the dataset
    # the family lists of a dataset that are not CIC-IDS2017 names must give non-empty variants
    assert (head.variant == "bruteforce").any()


def test_merge_parts_rebuilds_headline_with_dataset_lists(tmp_path):
    outdir = tmp_path / MODEL
    _write_part(outdir, seed=0)
    pd.DataFrame([{"family": FAM_A, "rows_after_dedup": 9, "evaluated": True, "reason": ""},
                  {"family": FAM_B, "rows_after_dedup": 9, "evaluated": True, "reason": ""}]).to_csv(
        outdir / "families_used.csv", index=False)
    _write_part(outdir / "seeds_1_1", seed=1)
    run = RP.merge_parts(outdir, MODEL, ["seeds_1_1"], fams=(FAM_A, FAM_B), brute=(FAM_B,), nobot=(FAM_A,))
    assert run["seed_list"] == [0, 1]
    head = pd.read_csv(outdir / "pcap_headline.csv")
    bf = head[(head.variant == "bruteforce") & (head.model == MODEL)]
    assert sorted(bf.seed.tolist()) == [0, 1], "the bruteforce variant must not be empty after a merge"
    assert np.allclose(bf.clean_recall, 0.1)


def test_dataset_lists_come_from_the_dataset_gate(tmp_path, monkeypatch):
    (tmp_path / "pcap2018").mkdir()
    (tmp_path / "pcap2018" / "gate.json").write_text(json.dumps({
        "FTP-BruteForce": {"decision": "kept"}, "SSH-Bruteforce": {"decision": "kept"},
        "Bot": {"decision": "kept"}, "Hulk": {"decision": "dropped"}}))
    monkeypatch.setitem(RP.OUT_OF, "pcap2018", tmp_path / "pcap2018")
    out, fams, brute, nobot = RP.dataset_lists("pcap2018")
    assert fams == ("FTP-BruteForce", "SSH-Bruteforce", "Bot")
    assert brute == ("FTP-BruteForce", "SSH-Bruteforce")
    assert nobot == ("FTP-BruteForce", "SSH-Bruteforce")


def test_iot_no_go_dataset_is_not_evaluated(tmp_path, monkeypatch):
    (tmp_path / "pcapiot").mkdir()
    (tmp_path / "pcapiot" / "gate.json").write_text(json.dumps({"DictionaryBruteForce": {"decision": "dropped"}}))
    monkeypatch.setitem(RP.OUT_OF, "pcapiot", tmp_path / "pcapiot")
    with pytest.raises(SystemExit, match="no-go"):
        RP.dataset_lists("pcapiot")
