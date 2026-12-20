import numpy as np

from idsbench.pcap.reach_defences import mono_pk
from idsbench.pcap.timeout_sweep import cut_mask
from idsbench.pcap.monotone import MONO

US = 1_000_000


def test_cut_mask_active_timeout():
    seg = np.array([0, 0, 0, 1, 1])
    ts = np.array([0, 50, 130, 10, 20]) * US
    assert cut_mask(seg, ts, 120 * US, None).tolist() == [True, True, False, True, True]


def test_cut_mask_inactive_timeout_drops_after_first_long_gap():
    seg = np.array([0, 0, 0, 0, 1, 1])
    ts = np.array([0, 1, 20, 21, 100, 101]) * US
    assert cut_mask(seg, ts, 1800 * US, 15 * US).tolist() == [True, True, False, False, True, True]


def test_cut_mask_inactive_gap_resets_per_flow():
    seg = np.array([0, 0, 1, 1])
    ts = np.array([0, 30, 31, 32]) * US          # the 1 s gap at the start of flow 1 is not a break
    assert cut_mask(seg, ts, 1800 * US, 15 * US).tolist() == [True, False, True, True]


def test_cut_mask_no_cut_at_identity():
    seg = np.array([0, 0, 1])
    ts = np.array([0, 100, 5]) * US
    assert cut_mask(seg, ts, 120 * US, None).all()


def test_mono_pk_drops_only_above_threshold():
    dec = {f: 0.0 for f in MONO}
    dec["Bwd IAT Min"] = 0.05
    dec["Flow Duration"] = 0.001
    out = mono_pk(dec)
    assert "Bwd IAT Min" not in out and "Flow Duration" in out and len(out) == len(MONO) - 1
