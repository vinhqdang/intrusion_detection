"""Rule labels of CSE-CIC-IDS2018, the 12-hour CSV clock and the measured UTC offset (design/design_pcap2.md 1.1)."""
import numpy as np
import pandas as pd

from idsbench.pcap import label2018 as L


def _names():
    return (L.BENIGN,) + L.family_names()


def _ip(s):
    return int.from_bytes(bytes(int(x) for x in s.split(".")), "big")


def test_rule_labels_window_port_and_endpoints():
    names = _names()
    day = "Wednesday-14-02-2018"
    att, vic = _ip("18.221.219.4"), _ip("172.31.69.25")
    inside = L.utc_us("2018-02-14 15:00:00")
    outside = L.utc_us("2018-02-14 16:30:00")
    src = [att, att, att, _ip("1.2.3.4")]
    dst = [vic, vic, vic, vic]
    dport = [21, 22, 21, 21]
    proto = [6, 6, 6, 6]
    t = [inside, inside, outside, inside]
    code = L.rule_codes(day, src, dst, dport, proto, t, names)
    ftp = names.index("FTP-BruteForce")
    assert code.tolist() == [ftp, 0, 0, 0]


def test_rule_labels_dropped_family_is_excluded_not_benign():
    names = (L.BENIGN, "SSH-Bruteforce")        # FTP-BruteForce dropped at the gate
    att, vic = _ip("18.221.219.4"), _ip("172.31.69.25")
    code = L.rule_codes("Wednesday-14-02-2018", [att], [vic], [21], [6], [L.utc_us("2018-02-14 15:00:00")], names)
    assert code.tolist() == [-1]


def test_csv_twelve_hour_clock(tmp_path):
    p = tmp_path / "c.csv"
    pd.DataFrame({"Dst Port": ["22", "22", "21", "80"],
                  "Timestamp": ["14/02/2018 02:01:50", "14/02/2018 10:03:00", "14/02/2018 02:01:50", "14/02/2018 02:01:50"],
                  "Label": ["SSH-Bruteforce", "SSH-Bruteforce", "FTP-BruteForce", "SSH-Bruteforce"]}).to_csv(p, index=False)
    counts, info = L.csv_minutes(str(p), "SSH-Bruteforce", 22)
    expect_14 = L.utc_us("2018-02-14 14:01:00") // 60_000_000
    expect_10 = L.utc_us("2018-02-14 10:03:00") // 60_000_000
    assert counts.to_dict() == {expect_14: 1, expect_10: 1}
    assert info["csv_label_rows"] == 2 and info["csv_unparsed_rows"] == 0


def test_measure_shift_recovers_known_offset():
    rng = np.random.default_rng(0)
    utc = pd.Series(rng.poisson(0.3, size=600), index=np.arange(600) + 20_000_000)
    utc = utc[utc > 0]
    local = utc.copy()
    local.index = local.index - 4 * 60                 # UTC minus local = 4 h
    res = L.measure_shift(utc, local)
    assert res["shift_hours"] == 4
    assert res["corr_at_shift"] > 0.99
