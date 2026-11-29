"""Figure 3: recall versus multiplier in feature space (robust_curves.csv).
Macro over families of the worst case (min over attackers and group subsets), mean over 10 seeds."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import pandas as pd
import matplotlib.pyplot as plt
from _style import RESULTS, HERE, SLOT, style

style()
c = pd.read_csv(f"{RESULTS}/robust/robust_curves.csv")
models = [("xgb", SLOT[1], "xgb"), ("adv_naive_G1", SLOT[2], "adv_naive_G1"),
          ("adv_sym_G1", SLOT[3], "adv_sym_G1"), ("adv_sym_G1G2", SLOT[4], "adv_sym_G1G2")]
fig, axes = plt.subplots(2, 2, figsize=(6.6, 4.6), sharex=True, sharey=True)
for r, ds in enumerate(["cicids2017", "cicids2018"]):
    for k, g in enumerate(["G1", "G2"]):
        ax = axes[r, k]
        for m, col, lab in models:
            d = c[(c.dataset == ds) & (c.model == m) & (c.generator == g)]
            macro = d.groupby("multiplier").worst_recall.mean()
            ax.plot(macro.index, macro.values, color=col, lw=1.6, marker="o", ms=3.2, label=lab)
        # reference: Zaro-style small-budget regime is x1.5; mark it
        ax.axvline(1.5, color="#999999", lw=0.6, ls=":")
        ax.set_xscale("log")
        ax.set_xticks([1.5, 2, 5])
        ax.set_xticklabels(["1.5", "2", "5"])
        ax.minorticks_off()
        ax.set_xlim(1.35, 5.8)
        ax.set_ylim(-0.02, 1.02)
        ds_lab = "CIC-IDS2017" if ds == "cicids2017" else "CSE-CIC-IDS2018"
        ax.set_title(f"{ds_lab}, generator {g}")
        if r == 1:
            ax.set_xlabel("Budget multiplier $m$")
        if k == 0:
            ax.set_ylabel("Worst-case recall")
handles, labels = axes[0, 0].get_legend_handles_labels()
fig.legend(handles, [l for l in labels], loc="lower center", ncol=4, frameon=False,
           bbox_to_anchor=(0.5, -0.01))
fig.tight_layout(rect=(0, 0.06, 1, 1))
fig.savefig(f"{HERE}/fig3_robust_curves.pdf")
print(c.groupby(["dataset", "model", "generator", "multiplier"]).worst_recall.mean().unstack().round(3).to_string())
