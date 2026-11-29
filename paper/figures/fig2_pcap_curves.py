"""Figure 2: recall versus budget per generator, packet level (pcap_curves.csv).
Macro over the five families of the per-family worst case (min over attackers and group subsets at each multiplier),
mean over 10 seeds. Thin lines are the individual families."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import pandas as pd
import matplotlib.pyplot as plt
from _style import RESULTS, HERE, SLOT, style

style()
c = pd.read_csv(f"{RESULTS}/pcap/pcap_curves.csv")
models = [("xgb", SLOT[1], "xgb"), ("adv_sym_G1G2", SLOT[2], "adv_sym_G1G2")]
gens = ["G1", "G2", "P"]
fig, axes = plt.subplots(1, 3, figsize=(7.0, 2.4), sharey=True)
for ax, g in zip(axes, gens):
    for m, col, lab in models:
        d = c[(c.model == m) & (c.generator == g)]
        for fam, f in d.groupby("family"):
            f = f.sort_values("multiplier")
            ax.plot(f.multiplier, f.worst_recall_mean, color=col, lw=0.6, alpha=0.35)
        macro = d.groupby("multiplier").worst_recall_mean.mean()
        ax.plot(macro.index, macro.values, color=col, lw=1.8, marker="o", ms=3.5, label=lab)
        ax.annotate(lab, (macro.index[-1], macro.values[-1]), xytext=(4, 0),
                    textcoords="offset points", va="center", fontsize=7, color=col)
    ax.set_title({"G1": "Generator G1", "G2": "Generator G2", "P": "Generator P (packet)"}[g])
    ax.set_xscale("log")
    ax.set_xticks([1.5, 2, 5])
    ax.set_xticklabels(["1.5", "2", "5"])
    ax.minorticks_off()
    ax.set_xlim(1.35, 9.5)
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("Budget multiplier $m$")
axes[0].set_ylabel("Worst-case recall")
fig.tight_layout()
fig.savefig(f"{HERE}/fig2_pcap_curves.pdf")
print(c[c.model.isin(["xgb", "adv_sym_G1G2"])].groupby(["model", "generator", "multiplier"]).worst_recall_mean.mean().unstack().round(3))
