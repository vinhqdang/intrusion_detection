"""Figure: defences configured from three sources of attacker knowledge, against the unseen Burst attacker.

Reads results/reach_defences/summary.csv and results/reach_defences_both/summary.csv (10 seeds each), written by
``python -I -m idsbench.pcap.report_jnsm``. Run from the repository root: python -I paper/jnsm/figures/make_sources.py
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = "/home/user/intrusion_detection"
OUT = os.path.join(ROOT, "paper/jnsm/figures/sources.pdf")
t = pd.concat([pd.read_csv(os.path.join(ROOT, "results/reach_defences/summary.csv")),
               pd.read_csv(os.path.join(ROOT, "results/reach_defences_both/summary.csv"))]).drop_duplicates("model")
t = t.set_index("model")
DEFS = ["Removal", "Symmetric", "Combined"]
SRC = [("FS", "Scale and Add", "#257de0"), ("PK", "Packet", "#f47230"), ("BOTH", "Scale, Add and Packet", "#00b894")]
INK, INK2 = "#191919", "#666666"

plt.rcParams.update({"pdf.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 7.5, "axes.labelsize": 8,
                     "xtick.labelsize": 7.5, "ytick.labelsize": 7, "legend.fontsize": 7,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
                     "axes.edgecolor": INK2, "xtick.color": INK2, "ytick.color": INK2, "text.color": INK,
                     "axes.labelcolor": INK})
fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.4))
x = np.arange(len(DEFS))
w = 0.26
for k, (src, label, col) in enumerate(SRC):
    wcr = [t.loc[f"{d}-{src}", "wcr_P2"] for d in DEFS]
    fpr = [t.loc[f"{d}-{src}", "worst_fpr"] * 1e3 for d in DEFS]
    for ax, vals, fmt in ((axes[0], wcr, "{:.2f}"), (axes[1], fpr, "{:.1f}")):
        bars = ax.bar(x + (k - 1) * w, vals, w - 0.03, color=col, label=label, edgecolor="white", linewidth=1.0)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, b.get_height(), fmt.format(v), ha="center", va="bottom",
                    fontsize=6, color=INK)
axes[0].set_ylabel("Worst-case recall under Burst")
axes[0].set_ylim(0, 1.05)
axes[1].set_ylabel(r"Worst altered-benign FPR ($\times10^{-3}$)")
tl = axes[1].axhline(1.0, color=INK2, lw=0.8, ls="--", label="_target")
axes[1].legend([tl], [r"target $10^{-3}$"], loc="upper right", frameon=False, fontsize=6.5)
axes[1].set_ylim(0, 6.5)
for ax, tag in zip(axes, ("(a)", "(b)")):
    ax.set_xticks(x)
    ax.set_xticklabels(DEFS)
    ax.yaxis.grid(True, color="#e6e6e6", lw=0.5)
    ax.set_axisbelow(True)
    ax.set_title(tag, loc="left", fontsize=8)
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="upper center", ncol=3, frameon=False, title="Attacker knowledge taken from",
           title_fontsize=7, bbox_to_anchor=(0.5, 1.07))
fig.tight_layout(rect=(0, 0, 1, 0.88))
fig.savefig(OUT, bbox_inches="tight")
print("wrote", OUT)
