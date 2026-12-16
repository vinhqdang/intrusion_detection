import json

import pandas as pd

from idsbench.pcap import revision


def test_resume_skips_finished_seeds(tmp_path, monkeypatch):
    calls = []

    def fake_seed(view, X, label, cfg, model, model_set, log):
        calls.append(cfg.seed)
        return {k: ([{"seed": cfg.seed, "v": 1.0}] if k == revision.TABLES[0] else []) for k in revision.TABLES}

    monkeypatch.setattr(revision, "run_seed_rev", fake_seed)
    monkeypatch.setattr(revision, "load_dataset", lambda d: (None, None, None, None, None))
    monkeypatch.setattr(revision, "analysis_families",
                        lambda c, f: (["A"], pd.DataFrame({"family": ["A"]}), None, [], None))
    out = tmp_path / "run"
    revision.run("pcap2017", "xgb", "full", [0, 1], 10, 20, out, log=lambda m: None)
    assert calls == [0, 1]
    revision.run("pcap2017", "xgb", "full", [0, 1, 2], 10, 20, out, log=lambda m: None, resume=True)
    assert calls == [0, 1, 2]
    meta = json.loads((out / "run.json").read_text())
    assert [d["seed"] for d in meta["seeds_done"]] == [0, 1, 2]
    df = pd.read_csv(out / f"{revision.TABLES[0]}.csv")
    assert sorted(df["seed"]) == [0, 1, 2]
