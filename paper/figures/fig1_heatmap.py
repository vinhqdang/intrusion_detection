"""Figure 1: cross-generator heatmap, packet level. Worst-case recall at FPR 1e-3, mean over 10 seeds."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import pandas as pd, numpy as np
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from _style import RESULTS, HERE, BLUE_RAMP, TEXT, style

style()
h = pd.read_csv(f"{RESULTS}/pcap/pcap_headline.csv")
h = h[h.variant == "all"]
rows = [("xgb", "xgb"), ("xgb_robust", "xgb_robust"), ("adv_naive_G1", "adv_naive_G1"),
        ("adv_sym_G1", "adv_sym_G1"), ("adv_sym_G1G2", "adv_sym_G1G2"), ("adv_sym_P", "adv_sym_P")]
cols = [("worst_G1", "G1"), ("worst_G2", "G2"), ("worst_P", "P")]
M = np.array([[h[h.model == m][c].mean() for c, _ in cols] for m, _ in rows])
cmap = LinearSegmentedColormap.from_list("blue", BLUE_RAMP)

fig, ax = plt.subplots(figsize=(3.6, 2.9))
im = ax.imshow(M, cmap=cmap, vmin=0, vmax=1, aspect="auto")
for i in range(M.shape[0]):
    for j in range(M.shape[1]):
        v = M[i, j]
        ax.text(j, i, f"{v:.3f}", ha="center", va="center", fontsize=7.5,
                color="white" if v > 0.55 else TEXT)
ax.set_xticks(range(len(cols)))
ax.set_xticklabels([l for _, l in cols])
ax.set_yticks(range(len(rows)))
ax.set_yticklabels([l for _, l in rows])
ax.set_xlabel("Generator used for the worst-case attack")
ax.set_ylabel("Defender")
ax.grid(False)
for s in ax.spines.values():
    s.set_visible(False)
cb = fig.colorbar(im, ax=ax, fraction=0.05, pad=0.03)
cb.set_label("Worst-case recall (FPR $10^{-3}$)")
cb.outline.set_visible(False)
fig.tight_layout()
fig.savefig(f"{HERE}/fig1_heatmap.pdf")
print(M.round(3))
