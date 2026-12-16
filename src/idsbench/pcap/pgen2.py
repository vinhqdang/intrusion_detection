"""Packet-level held-out generator P2 ("burst allocation", docs/prereg_revision.md HA1).

P2 has P's threat model and expected budget, and allocates it differently. It subclasses ``PGen`` (same registry, same
base flows, same count -> length -> timing composition) and overrides the three operations with new salts:

  timing  the total added delay is D = (m - 1) I, I the original Fwd IAT Total. All of D is placed before ONE client
          data packet, chosen uniformly among the delayable ones; every later packet shifts causally. The 120 s cut
          is applied as in P.
  length  each client data packet is padded with probability 1/2 to min(MSS, m size); otherwise unchanged. The
          expected added bytes equal P's (P pads uniformly up to the same bound).
  count   k = ceil((m - 1) n_fwd) pure ACKs with P's handshake gating. They are inserted as one burst that starts at a
          uniform time in P's insertion window and is spaced 1 ms apart (compressed to fit before the last packet).
"""

from __future__ import annotations

import numpy as np

from ..pcap.extract import FLOW_TIMEOUT_US, MSS, TCP, features
from .pgen import (DIR, FLG, HDR, IPL, PAY, PKT_COLS, PRO, PGen, TPH, TS, WIN, F_ACK, F_SYN, FWD_IAT_FLOOR_US,
                   GROUPS, _seg_starts, _u01, row_keys)

SALT_B0, SALT_LEN2, SALT_TSEL = 0x44, 0x55, 0x66
TRAFFIC_BURST_US = FWD_IAT_FLOOR_US     # 1 ms between burst packets


def _burst_count(M, seg, base, lv, S, seed):
    N = len(M)
    d = M[:, DIR]
    starts = _seg_starts(seg, S)
    lens = np.bincount(seg, minlength=S)
    ends = starts + lens
    fidx = np.flatnonzero(d == 0)
    nf = np.bincount(seg[fidx], minlength=S)
    k = np.where(nf > 0, np.ceil((lv - 1.0) * nf - 1e-9), 0).astype(np.int64)
    k = np.maximum(k, 0)
    if k.sum() == 0:
        return M, seg
    first_syn = (M[starts, PRO] == TCP) & (M[starts, DIR] == 0) & ((M[starts, FLG] & F_SYN) > 0)
    synack = np.bincount(seg[((M[:, FLG] & (F_SYN | F_ACK)) == (F_SYN | F_ACK)) & (d == 1)], minlength=S) > 0
    hs = first_syn & synack & (lens >= 3)
    k = np.where(hs, k, 0)
    third = np.minimum(starts + 2, ends - 1)
    t_lo = M[third, TS]
    last_ts = M[ends - 1, TS]
    span = (last_ts - t_lo).astype(np.float64)
    k = np.where(span >= 2.0, k, 0)
    if k.sum() == 0:
        return M, seg
    last_f_pos = np.searchsorted(seg[fidx], np.arange(S), side="right") - 1
    lastf = fidx[np.clip(last_f_pos, 0, max(len(fidx) - 1, 0))]
    # burst start: uniform in [t_lo + 1, last - 1]
    u0 = _u01(seed, base, SALT_B0, np.zeros(S, dtype=np.int64))
    t_b = (t_lo + 1 + np.floor(u0 * (span - 1.0))).astype(np.int64)
    avail = np.maximum((last_ts - t_b).astype(np.float64), 1.0)
    new_seg = np.repeat(np.arange(S), k)
    K = len(new_seg)
    j = np.arange(K) - np.repeat(np.cumsum(k) - k, k)
    kk = np.maximum(k, 1)[new_seg].astype(np.float64)
    step = np.minimum(TRAFFIC_BURST_US, avail[new_seg] / kk)
    ts_new = (t_b[new_seg] + np.floor(j * step)).astype(np.int64)
    tpl = lastf[new_seg]
    pro = M[starts[new_seg], PRO]
    new = np.zeros((K, len(PKT_COLS)), dtype=np.int64)
    new[:, TS] = ts_new
    new[:, DIR] = 0
    new[:, PAY] = 0
    new[:, HDR] = M[tpl, HDR]
    new[:, IPL] = M[tpl, HDR]
    new[:, TPH] = M[tpl, TPH]
    new[:, FLG] = np.where(pro == TCP, F_ACK, 0)
    new[:, WIN] = M[tpl, WIN]
    new[:, PRO] = pro
    M2 = np.vstack([M, new])
    seg2 = np.concatenate([seg, new_seg])
    is_new = np.concatenate([np.zeros(N, dtype=np.int64), np.ones(K, dtype=np.int64)])
    order = np.lexsort((is_new, M2[:, TS], seg2))
    return M2[order], seg2[order]


def _burst_length(M, seg, base, lv, S, seed):
    starts = _seg_starts(seg, S)
    pos = np.arange(len(M)) - starts[seg]
    pay = M[:, PAY].astype(np.float64)
    cand = (M[:, DIR] == 0) & (pay > 0)
    if not cand.any():
        return M, seg
    mss = np.where(M[:, PRO] == TCP, MSS[TCP], MSS[17])
    upper = np.minimum(mss, lv[seg] * pay)
    u = _u01(seed, base[seg], SALT_LEN2, pos)
    pad = cand & (u < 0.5) & (upper > pay)
    newpay = np.where(pad, np.floor(upper), pay)
    M = M.copy()
    delta = (newpay - pay).astype(np.int64)
    M[:, PAY] = newpay.astype(np.int64)
    M[:, IPL] = M[:, IPL] + delta
    return M, seg


def original_fwd_iat(M, seg, S):
    """Fwd IAT Total of each state, from the ORIGINAL packets (before any insertion)."""
    fwd = M[:, DIR] == 0
    fidx = np.flatnonzero(fwd)
    nf = np.bincount(seg[fidx], minlength=S)
    fs = np.searchsorted(seg[fidx], np.arange(S), side="left")
    t_f0 = M[fidx[np.clip(fs, 0, max(len(fidx) - 1, 0))], TS].astype(np.float64)
    t_f1 = M[fidx[np.clip(fs + nf - 1, 0, max(len(fidx) - 1, 0))], TS].astype(np.float64)
    return np.where(nf >= 2, t_f1 - t_f0, 0.0)


def _burst_timing(M, seg, base, lt, I, S, seed):
    """Total delay D = (lt - 1) I, with I from ``original_fwd_iat``, placed before one delayable packet."""
    N = len(M)
    starts = _seg_starts(seg, S)
    pos = np.arange(N) - starts[seg]
    fwd = M[:, DIR] == 0
    D = np.where(lt > 1.0, (lt - 1.0) * I, 0.0)
    cand = fwd & (M[:, PAY] > 0) & (pos > 0) & (lt[seg] > 1.0)
    n_c = np.bincount(seg[cand], minlength=S)
    ok = (D > 0) & (n_c > 0)
    if not ok.any():
        return M, seg, 0
    cs = np.cumsum(cand)
    before = cs[starts] - cand[starts]
    rank = cs - before[seg] - 1                       # rank of each candidate among its state's candidates
    u = _u01(seed, base, SALT_TSEL, np.zeros(S, dtype=np.int64))
    r = np.floor(u * np.maximum(n_c, 1)).astype(np.int64)
    chosen = cand & (rank == r[seg]) & ok[seg]
    cpos = np.full(S, np.iinfo(np.int64).max, dtype=np.int64)
    cpos[seg[chosen]] = pos[chosen]
    shift_mask = ok[seg] & (pos >= cpos[seg])
    M = M.copy()
    M[:, TS] = M[:, TS] + np.where(shift_mask, np.rint(D[seg]), 0).astype(np.int64)
    rel = M[:, TS] - M[starts[seg], TS]
    keep = rel <= FLOW_TIMEOUT_US
    cut_states = np.bincount(seg[~keep], minlength=S) > 0
    return M[keep], seg[keep], int(cut_states.sum())


class PGen2(PGen):
    """Held-out generator P2 as ``apply(X, group, level)``; same registry and contract as ``PGen``."""

    def __call__(self, X, group: str, level) -> np.ndarray:
        if group not in GROUPS:
            raise ValueError(f"unknown group {group!r}")
        X = np.asarray(X, dtype=np.float64)
        lev = np.asarray(level, dtype=np.float64)
        lev = np.full(len(X), float(lev)) if lev.ndim == 0 else lev.reshape(len(X))
        if not np.all(np.isfinite(lev)) or np.any(lev < 1.0):
            raise ValueError("level must be >= 1 (attacker changes are increase-only)")
        out = X.copy()
        act = np.flatnonzero(lev > 1.0)
        if len(act) == 0:
            return out
        keys = row_keys(X[act])
        entries = [self._lookup(int(k)) for k in keys]
        bases = np.array([e[0] for e in entries], dtype=np.int64)
        lv = np.stack([np.array([e[1] for e in entries]), np.array([e[2] for e in entries]),
                       np.array([e[3] for e in entries])])
        lv[GROUPS.index(group)] = lev[act]
        S = len(act)
        M, seg = self._packets(bases)
        lc, ll, lt = lv[0], lv[1], lv[2]
        I = original_fwd_iat(M, seg, S)
        if lc.max() > 1.0:
            M, seg = _burst_count(M, seg, bases, lc, S, self.seed)
        if ll.max() > 1.0:
            M, seg = _burst_length(M, seg, bases, ll, S, self.seed)
        cut = 0
        if lt.max() > 1.0:
            M, seg, cut = _burst_timing(M, seg, bases, lt, I, S, self.seed)
            self.stats["timing_states"] += int(np.count_nonzero(lt > 1.0))
        feats = features(seg, M[:, TS], M[:, DIR], M[:, PAY], M[:, IPL], M[:, HDR], M[:, TPH], M[:, FLG],
                         M[:, WIN], M[:, PRO], S)
        fk = row_keys(feats)
        for s in range(S):
            self.mut_reg[int(fk[s])] = (int(bases[s]), float(lv[0, s]), float(lv[1, s]), float(lv[2, s]))
        out[act] = feats
        self.stats["calls"] += 1
        self.stats["states"] += S
        self.stats["resplit_states"] += cut
        return out
