"""Figure: predicted vs measured share of cut flows (cut model vs re-extraction).

Reads results/timeout_sweep/cut_model.csv (written by python -I -m idsbench.pcap.cut_model). One point per
configuration, delay level, side and seed. Run: python -I paper/jnsm/figures/make_cutmodel.py
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ROOT = "/home/user/intrusion_detection"
d = pd.read_csv(os.path.join(ROOT, "results/timeout_sweep/cut_model.csv"))
INK, INK2 = "#191919", "#666666"
plt.rcParams.update({"pdf.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 7.5, "axes.labelsize": 8,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
                     "axes.edgecolor": INK2, "xtick.color": INK2, "ytick.color": INK2})
fig, ax = plt.subplots(figsize=(3.3, 3.0))
ax.plot([0, 0.65], [0, 0.65], color=INK2, lw=0.8, ls="--", zorder=1)
for side, col, mk in (("benign", "#257de0", "o"), ("attack", "#f47230", "s")):
    s = d[d["side"] == side]
    ax.scatter(s["predicted"], s["observed"], s=14, color=col, marker=mk, edgecolor="white", linewidth=0.5,
               label=f"{side} flows", zorder=2)
err = (d["predicted"] - d["observed"]).abs()
r = d[["predicted", "observed"]].corr().iloc[0, 1]
ax.text(0.02, 0.60, f"n = {len(d)} \nPearson r = {r:.3f}\nmean |error| = {err.mean():.3f}", fontsize=6.8,
        color=INK, va="top")
ax.set_xlabel("Predicted share of cut flows (model)")
ax.set_ylabel("Measured share of cut flows (re-extraction)")
ax.set_xlim(0, 0.65)
ax.set_ylim(0, 0.65)
ax.set_aspect("equal")
ax.grid(True, color="#e6e6e6", lw=0.5)
ax.set_axisbelow(True)
ax.legend(loc="lower right", frameon=False)
fig.tight_layout()
out = os.path.join(ROOT, "paper/jnsm/figures/cutmodel.pdf")
fig.savefig(out, bbox_inches="tight")
print("wrote", out, r, err.mean(), err.max())
