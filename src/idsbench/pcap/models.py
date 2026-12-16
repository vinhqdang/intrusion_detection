"""Model families of the replication study (docs/design_pcap2.md section 2.1).

Every family is a function ``fit(X, y, seed) -> score`` where ``score(Z)`` returns the attack logit (float64). The
conformal and plateau thresholds of ``robust.evaluate`` apply unchanged to every family.

  xgb   gradient-boosted trees (reference; the existing XGBoost settings of ``feasibility.common``)
  lgbm  LightGBM, 500 trees, 63 leaves, learning rate 0.05
  cat   CatBoost, 500 iterations, depth 6
  mlp   MLP 256-128-64, ReLU, batch norm, dropout 0.1, Adam
  ftt   FT-Transformer (Gorishniy et al., 2021), d = 64, 3 blocks, 4 heads

Neural inputs: signed log, ``sign(x) log1p(|x|)``, then standardised with the training mean and standard deviation.
Neural training: class-balanced weighting (positive weight = benign / attack count in the training rows), batch 1024,
Adam (learning rate 1e-3), at most 30 epochs, early stopping with patience 3 on a 10% holdout of the training rows
(the best epoch's weights are kept). Every run uses a fixed seed.
"""

from __future__ import annotations

import time

import numpy as np

FAMILIES = ("xgb", "lgbm", "cat", "mlp", "ftt")
NEW_FAMILIES = ("lgbm", "cat", "mlp", "ftt")
NEURAL = ("mlp", "ftt")
BATCH = 1024
MAX_EPOCHS = 30
PATIENCE = 3
LR = 1e-3
HOLDOUT = 0.10
LAST: dict = {}          # diagnostics of the most recent neural fit (epochs, holdout loss, seconds)


def signed_log(X: np.ndarray) -> np.ndarray:
    X = np.asarray(X, dtype=np.float64)
    return np.sign(X) * np.log1p(np.abs(X))


class _Standard:
    def __init__(self, X):
        Z = signed_log(X)
        self.mu = Z.mean(axis=0)
        sd = Z.std(axis=0)
        self.sd = np.where(sd > 0, sd, 1.0)

    def __call__(self, X):
        return ((signed_log(X) - self.mu) / self.sd).astype(np.float32)


def _mono_list(monotone):
    return None if monotone is None else [int(v) for v in np.asarray(monotone).ravel()]


def fit_tree(family: str, X, y, seed: int, *, monotone=None, sample_weight=None):
    """Tree families. ``monotone`` is one constraint per column (+1 non-decreasing, 0 free); ``sample_weight`` is
    per row. Both default to None, which reproduces the unconstrained, unweighted model."""
    mono = _mono_list(monotone)
    if family == "xgb":
        from idsbench.feasibility.common import xgb_binary, xgb_margin

        kw = {} if mono is None else {"monotone_constraints": tuple(mono)}
        m = xgb_binary(seed, **kw).fit(X, y, sample_weight=sample_weight)
        return lambda Z, m=m: xgb_margin(m, Z)
    if family == "lgbm":
        import lightgbm as lgb

        kw = {} if mono is None else {"monotone_constraints": mono}
        m = lgb.LGBMClassifier(n_estimators=500, num_leaves=63, learning_rate=0.05, random_state=seed, n_jobs=4,
                               verbose=-1, **kw)
        m.fit(X, y, sample_weight=sample_weight)
        return lambda Z, m=m: np.asarray(m.predict(Z, raw_score=True), dtype=np.float64)
    if family == "cat":
        from catboost import CatBoostClassifier

        kw = {} if mono is None else {"monotone_constraints": mono}
        m = CatBoostClassifier(iterations=500, depth=6, random_seed=seed, verbose=0, thread_count=4,
                                allow_writing_files=False, **kw)
        m.fit(X, y, sample_weight=sample_weight)
        return lambda Z, m=m: np.asarray(m.predict(Z, prediction_type="RawFormulaVal"), dtype=np.float64)
    raise ValueError(family)


# ----------------------------------------------------------------------------- neural
def _mlp(d_in: int):
    import torch.nn as nn

    return nn.Sequential(
        nn.Linear(d_in, 256), nn.BatchNorm1d(256), nn.ReLU(), nn.Dropout(0.1),
        nn.Linear(256, 128), nn.BatchNorm1d(128), nn.ReLU(), nn.Dropout(0.1),
        nn.Linear(128, 64), nn.BatchNorm1d(64), nn.ReLU(), nn.Dropout(0.1),
        nn.Linear(64, 1), _squeeze_module(),
    )


def _squeeze_module():
    import torch.nn as nn

    class Squeeze(nn.Module):
        def forward(self, x):
            return x.squeeze(-1)

    return Squeeze()



def _ftt(d_in: int, d: int = 64, blocks: int = 3, heads: int = 4):
    """FT-Transformer: per-feature tokens (weight and bias per feature), a [CLS] token, pre-norm attention blocks."""
    import torch
    import torch.nn as nn

    class Tokenizer(nn.Module):
        def __init__(self):
            super().__init__()
            self.w = nn.Parameter(torch.empty(d_in, d).uniform_(-1 / d**0.5, 1 / d**0.5))
            self.b = nn.Parameter(torch.zeros(d_in, d))
            self.cls = nn.Parameter(torch.zeros(1, 1, d))

        def forward(self, x):
            t = x.unsqueeze(-1) * self.w + self.b
            return torch.cat([self.cls.expand(x.shape[0], -1, -1), t], dim=1)

    class Block(nn.Module):
        def __init__(self):
            super().__init__()
            self.n1 = nn.LayerNorm(d)
            self.att = nn.MultiheadAttention(d, heads, batch_first=True)
            self.n2 = nn.LayerNorm(d)
            self.ff = nn.Sequential(nn.Linear(d, 2 * d), nn.ReLU(), nn.Dropout(0.1), nn.Linear(2 * d, d))

        def forward(self, x):
            h = self.n1(x)
            x = x + self.att(h, h, h, need_weights=False)[0]
            return x + self.ff(self.n2(x))

    class Net(nn.Module):
        def __init__(self):
            super().__init__()
            self.tok = Tokenizer()
            self.blocks = nn.Sequential(*[Block() for _ in range(blocks)])
            self.head = nn.Sequential(nn.LayerNorm(d), nn.Linear(d, 1))

        def forward(self, x):
            h = self.blocks(self.tok(x))
            return self.head(h[:, 0]).squeeze(-1)

    return Net()


def fit_neural(family: str, X, y, seed: int, log=None, *, monotone=None, sample_weight=None, mono_penalty=0.0,
               batch_hook=None):
    """Neural families. ``batch_hook(rows, net, std)``, if given, may return replacement standardised inputs for the
    batch (used for on-the-fly adversarial training); None keeps the batch. With ``mono_penalty`` > 0 and a ``monotone`` vector, the loss adds
    mono_penalty x mean over the +1 columns of ReLU(-ds/dx_j), evaluated on each batch plus 256 uniform
    interpolations between batch rows (a soft penalty, not a certificate). ``sample_weight`` weights the BCE.
    With the defaults the training loop is the unchanged one."""
    import torch
    import torch.nn as nn

    torch.manual_seed(seed)
    rng = np.random.default_rng([seed, 31])
    std = _Standard(X)
    Xs = std(X)
    yt = np.asarray(y, dtype=np.float32)
    perm = rng.permutation(len(Xs))
    n_hold = int(HOLDOUT * len(Xs))
    hold, tr = perm[:n_hold], perm[n_hold:]
    n_pos = float(yt[tr].sum())
    pos_weight = torch.tensor([(len(tr) - n_pos) / max(n_pos, 1.0)], dtype=torch.float32)
    net = _mlp(Xs.shape[1]) if family == "mlp" else _ftt(Xs.shape[1])
    opt = torch.optim.Adam(net.parameters(), lr=LR)
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    Xt = torch.from_numpy(Xs)
    Yt = torch.from_numpy(yt)
    mono_idx = None if monotone is None else np.flatnonzero(np.asarray(monotone).ravel() == 1)
    use_pen = mono_penalty > 0 and mono_idx is not None and len(mono_idx) > 0
    Wt = None
    if sample_weight is not None:
        Wt = torch.from_numpy(np.asarray(sample_weight, dtype=np.float32))
        wfn = nn.BCEWithLogitsLoss(pos_weight=pos_weight, reduction="none")
    best, best_state, bad, epochs = np.inf, None, 0, 0
    t0 = time.time()
    for ep in range(MAX_EPOCHS):
        net.train()
        order = tr[rng.permutation(len(tr))]
        for i in range(0, len(order), BATCH):
            b = torch.from_numpy(order[i:i + BATCH])
            if len(b) < 2:
                continue
            opt.zero_grad()
            inp = Xt[b]
            if batch_hook is not None:
                zb = batch_hook(order[i:i + BATCH], net, std)
                if zb is not None:
                    inp = torch.from_numpy(np.asarray(zb, dtype=np.float32))
                    net.train()
            if Wt is None:
                loss = loss_fn(net(inp), Yt[b])
            else:
                loss = (wfn(net(inp), Yt[b]) * Wt[b]).sum() / Wt[b].sum()
            if use_pen:
                loss = loss + mono_penalty * _mono_penalty(net, inp, mono_idx, rng)
            loss.backward()
            opt.step()
        net.eval()
        with torch.no_grad():
            hb = torch.from_numpy(hold)
            hv = float(loss_fn(torch.cat([net(Xt[hb[i:i + 8192]]) for i in range(0, len(hb), 8192)]),
                               Yt[hb]).item())
        epochs = ep + 1
        if hv < best - 1e-6:
            best, bad = hv, 0
            best_state = {k: v.detach().clone() for k, v in net.state_dict().items()}
        else:
            bad += 1
            if bad >= PATIENCE:
                break
    net.load_state_dict(best_state)
    net.eval()
    if log:
        log(f"    {family} trained: {epochs} epochs, holdout loss {best:.4f}, {time.time() - t0:.0f} s")
    LAST.clear()
    LAST.update({"epochs": epochs, "holdout_loss": best, "seconds": time.time() - t0})

    def score(Z, net=net, std=std):
        Zs = torch.from_numpy(std(Z))
        out = []
        with torch.no_grad():
            for i in range(0, len(Zs), 8192):
                out.append(net(Zs[i:i + 8192]))
        return torch.cat(out).numpy().astype(np.float64)

    score.parts = (net, std)          # (torch module, standardiser) for attacks crafted against the network
    return score


def _mono_penalty(net, xb, mono_idx, rng, n_interp: int = 256):
    """mean over the monotone columns of ReLU(-ds/dx_j) on the batch and on n_interp interpolations of batch rows."""
    import torch

    i1 = torch.from_numpy(rng.integers(0, len(xb), size=n_interp))
    i2 = torch.from_numpy(rng.integers(0, len(xb), size=n_interp))
    t = torch.from_numpy(rng.uniform(0.0, 1.0, size=(n_interp, 1)).astype(np.float32))
    pts = torch.cat([xb, xb[i1] * (1 - t) + xb[i2] * t], dim=0).clone().requires_grad_(True)
    s = net(pts)
    g, = torch.autograd.grad(s.sum(), pts, create_graph=True)
    return torch.relu(-g[:, mono_idx]).mean()


def fit(family: str, X, y, seed: int, log=None, *, monotone=None, sample_weight=None, mono_penalty=0.0):
    """Score function of one family trained on (X, y). Keyword arguments default to the unconstrained model."""
    if family in NEURAL:
        return fit_neural(family, X, y, seed, log, monotone=monotone, sample_weight=sample_weight,
                          mono_penalty=mono_penalty)
    return fit_tree(family, X, y, seed, monotone=monotone, sample_weight=sample_weight)
