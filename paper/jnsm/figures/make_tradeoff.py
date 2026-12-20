"""Trade-off figure: E1 against the worst-case mutated-benign FPR, xgb on CIC-IDS2017 Tuesday/Friday.

Ten seeds, FPR 1e-3. Values are hardcoded from the per-generator table in Section 5.2 of the paper
(results/revision/SUMMARY.md, pcap2017/xgb_full, Headline table):
  - E1: mean over seeds.
  - Worst: maximum over the four mutated-benign FPRs G1, G2, P and P2, where P2 is the mean over the three folds.
The thin line joins the non-dominated defenders (MOSAIC, B6, B4): no other defender has both higher E1
and a lower worst-case FPR.
Run with: python -I paper/figures/make_tradeoff.py
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

HERE = "/home/user/intrusion_detection/paper/jnsm/figures"
OUT = os.path.join(HERE, "tradeoff.pdf")

# name: (E1, worst-case mutated-benign FPR, colour, marker, label offset in points)
DATA = {
    "Undefended":    (0.125, 1.38e-3, "#7a7a7a", "o", (-4, -10)),
    "Monotone":     (0.256, 4.06e-3, "#E69F00", "o", (5, -2)),
    "PGD-AT":     (0.370, 5.14e-3, "#56B4E9", "o", (5, 2)),
    "Noise-A":    (0.421, 1.16e-2, "#009E73", "o", (5, 2)),
    "Noise-S":    (0.443, 3.37e-3, "#CC79A7", "o", (-30, 3)),
    "Removal":     (0.699, 5.91e-3, "#0072B2", "o", (5, 2)),
    "Surrogate":     (0.214, 9.90e-3, "#D55E00", "o", (5, -2)),
    "Symmetric":     (0.540, 2.11e-3, "#7F3C8D", "o", (5, -2)),
    "Combined": (0.446, 1.27e-3, "#000000", "*", (-16, 6)),
}
FRONTIER = ["Combined", "Symmetric", "Removal"]

plt.rcParams.update({
    "pdf.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 7.5,
    "axes.labelsize": 8, "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 6.5,
    "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
})

fig, ax = plt.subplots(figsize=(3.45, 2.9))  # single column, elsarticle

ax.axvline(1e-3, color="#444444", linestyle="--", linewidth=0.8, zorder=1)
ax.text(1.05e-3, 0.02, r"target $10^{-3}$", fontsize=6.5, color="#444444", va="bottom", ha="left")

fx = [DATA[n][1] for n in FRONTIER]
fy = [DATA[n][0] for n in FRONTIER]
ax.plot(fx, fy, color="#333333", linewidth=0.5, zorder=2)

for name, (e1, worst, col, mk, off) in DATA.items():
    size = 70 if mk == "*" else 26
    ax.scatter([worst], [e1], s=size, color=col, marker=mk, zorder=4, edgecolors="white", linewidths=0.4)
    ax.annotate(name, (worst, e1), xytext=off, textcoords="offset points", fontsize=6.5, color="#191919")

ax.set_xscale("log")
ax.set_xlim(8e-4, 2e-2)
ax.set_ylim(0.0, 0.8)
ax.set_xlabel("Worst-case mutated-benign FPR (log scale)")
ax.set_ylabel("Held-out worst-case recall")
ax.grid(True, which="major", color="#e6e6e6", linewidth=0.5)
ax.set_axisbelow(True)

handles = [
    Line2D([0], [0], marker="o", color="w", markerfacecolor="#555555", markersize=4.5, label="defender"),
    Line2D([0], [0], marker="*", color="w", markerfacecolor="#000000", markersize=6, label="Combined"),
]
ax.legend(handles=handles, loc="lower right", frameon=False, handletextpad=0.3, borderaxespad=0.2)

fig.tight_layout(pad=0.3)
fig.savefig(OUT)
print("wrote", OUT)
