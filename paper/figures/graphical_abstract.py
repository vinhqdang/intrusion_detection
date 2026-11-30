"""Graphical abstract (single landscape panel, 18 x 7.2 cm, Computers & Security spec).

Heatmap values: packet-level worst-case recall at FPR 1e-3, primary variant 'all',
mean over 10 seeds, from results/pcap/pcap_headline.csv (same source as fig1_heatmap.py).
Note value: mutated-benign FPR, attack-only AT (adv_naive_G1) vs xgb on P-mutated benign,
0.00407 / 0.00141 = 2.9 (results/pcap/pcap_mutben_seeds.csv).
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import pandas as pd, numpy as np
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import FancyBboxPatch, Circle, Arc, Rectangle
from _style import RESULTS, HERE, BLUE_RAMP, TEXT, GREY, SLOT, style

style()
plt.rcParams.update({"axes.grid": False, "font.size": 8})

W_CM, H_CM = 18.0, 7.2
W_IN, H_IN = W_CM / 2.54, H_CM / 2.54
ORANGE = "#e76624"          # categorical slot 2, dark-step value: threat strokes on white
BLUE = SLOT[1]              # #257de0: defence accents
LIGHT_BLUE = BLUE_RAMP[0]   # #cce3fd
BORDER = "#8c8c8c"

# ---- data ---------------------------------------------------------------
h = pd.read_csv(f"{RESULTS}/pcap/pcap_headline.csv")
h = h[h.variant == "all"]
rows = [("xgb", "No defence"), ("adv_naive_G1", "AT (G1 attacks only)"),
        ("adv_sym_G1G2", "Sym. AT (G1+G2)"), ("adv_sym_P", "Sym. AT (P, oracle)")]
cols = [("worst_G1", "G1"), ("worst_G2", "G2"), ("worst_P", "P")]
M = np.array([[h[h.model == m][c].mean() for c, _ in cols] for m, _ in rows])
cmap = LinearSegmentedColormap.from_list("blue", BLUE_RAMP)

# ---- canvas: 100 x 40 units, equal scale in x and y -----------------------
fig = plt.figure(figsize=(W_IN, H_IN))
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, 100); ax.set_ylim(0, 40); ax.axis("off")


def box(x, y, w, h_, fc="white", ec=BORDER, lw=0.8, r=0.9):
    ax.add_patch(FancyBboxPatch((x, y), w, h_, boxstyle=f"round,pad=0,rounding_size={r}",
                                fc=fc, ec=ec, lw=lw))


def arrow(x0, y0, x1, y1, color=GREY, lw=1.0):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                arrowprops=dict(arrowstyle="-|>,head_length=0.5,head_width=0.25",
                                color=color, lw=lw, shrinkA=0, shrinkB=0))


# ---- 1. threat ------------------------------------------------------------
# Client-side attacker (icon-like box)
box(1, 20.5, 12.5, 13, fc="white", ec=ORANGE, lw=1.0)
ax.add_patch(Circle((7.25, 31.2), 1.0, fc=ORANGE, ec="none"))
ax.add_patch(Arc((7.25, 27.4), 5.0, 4.4, theta1=0, theta2=180, color=ORANGE, lw=1.6))
ax.text(7.25, 22.4, "Client-side\nattacker", ha="center", va="center", fontsize=7.5,
        color=TEXT, fontweight="bold", linespacing=1.2)

# three labelled manipulation arrows
for y, lab in [(30.0, "delay packets"), (26.6, "pad payload"), (23.2, "add packets")]:
    arrow(13.8, y, 26.6, y, color=ORANGE, lw=1.1)
    ax.text(14.0, y + 0.9, lab, ha="left", va="bottom", fontsize=7.2, color=TEXT)

# Flow features
box(27, 20.5, 12, 13)
ax.text(33, 27, "Flow\nfeatures", ha="center", va="center", fontsize=7.8, color=TEXT,
        fontweight="bold", linespacing=1.25)
arrow(39.3, 27, 44.2, 27, color=GREY, lw=1.0)

# ML-NIDS
box(44.5, 19.5, 18, 15, fc=LIGHT_BLUE, ec=BLUE, lw=1.1)
ax.text(53.5, 27, "ML-NIDS\n(XGBoost),\nFPR $10^{-3}$", ha="center", va="center",
        fontsize=7.8, color=TEXT, fontweight="bold", linespacing=1.25)

# ---- 2. mutation generators -----------------------------------------------
ax.text(1, 15.2, "Mutation generators (craft the attacks)", ha="left", va="bottom",
        fontsize=7.4, color=GREY)
gens = [(1, "G1 feature-space\n(proportional)"),
        (21, "G2 feature-space\n(additive)"),
        (41, "P packet-level\n(real captures)")]
for x, lab in gens:
    box(x, 6.0, 18.5, 7.0, fc="white", ec=GREY, lw=0.7)
    ax.text(x + 9.25, 9.5, lab, ha="center", va="center", fontsize=7.2, color=TEXT,
            linespacing=1.2)

# ---- 3. heatmap ----------------------------------------------------------
hx0, cw, rh = 80.0, 5.2, 3.75         # heatmap left edge (cells), cell width, row height
top = 29.0
ax.text(63.5, 35.6, "Worst-case recall (FPR $10^{-3}$)", ha="left", va="center",
        fontsize=8.2, color=TEXT, fontweight="bold")
for j, (_, cl) in enumerate(cols):
    ax.text(hx0 + cw * (j + 0.5), top + 1.2, cl, ha="center", va="center", fontsize=7.6,
            color=TEXT, fontweight="bold")
for i, (_, rl) in enumerate(rows):
    yc = top - rh * (i + 0.5)
    ax.text(hx0 - 0.9, yc, rl, ha="right", va="center", fontsize=7.4, color=TEXT)
    for j in range(len(cols)):
        v = M[i, j]
        rgba = cmap(np.clip(v, 0, 1))
        ax.add_patch(Rectangle((hx0 + cw * j + 0.12, top - rh * (i + 1) + 0.12),
                               cw - 0.24, rh - 0.24, fc=rgba, ec="none"))
        ax.text(hx0 + cw * (j + 0.5), yc, f"{v:.2f}", ha="center", va="center",
                fontsize=7.6, color="white" if v > 0.55 else TEXT,
                fontweight="bold" if v > 0.55 else "normal")

# ---- 4. take-home ---------------------------------------------------------
ax.text(63.5, 10.6, "Robustness holds only for the\ngenerator used in training\n(CIC-IDS2017 Tue/Fri)",
        ha="left", va="center", fontsize=8.2, color=TEXT, fontweight="bold", linespacing=1.3)
ax.text(63.5, 4.2, "Attack-only AT raises false alarms\non packet-mutated benign traffic (~2.9x)",
        ha="left", va="center", fontsize=7.4, color=GREY, linespacing=1.3)

os.makedirs(HERE, exist_ok=True)
fig.savefig(f"{HERE}/../graphical_abstract.pdf", dpi=300)
fig.savefig(f"{HERE}/../graphical_abstract.png", dpi=300, facecolor="white")
fig.savefig(f"{HERE}/../graphical_abstract.tif", dpi=300, facecolor="white",
            pil_kwargs={"compression": "tiff_lzw"})
print(np.round(M, 2))
