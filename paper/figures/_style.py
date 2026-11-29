"""Shared plotting style: colour-blind-safe palette (dataviz reference, light mode), vector PDF output."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RESULTS = "/home/user/intrusion_detection/results"
HERE = "/home/user/intrusion_detection/paper/figures"

# Categorical slots 1-4 (light mode), validated with scripts/validate_palette.js
SLOT = {1: "#257de0", 2: "#f47230", 3: "#00b894", 4: "#f2a600"}
# Sequential blue ramp steps 100 -> 700
BLUE_RAMP = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#257de0", "#1b64be", "#0f4a96", "#0e3d7e"]
TEXT = "#191919"
GREY = "#666666"

def style():
    plt.rcParams.update({
        "pdf.fonttype": 42, "ps.fonttype": 42,
        "font.family": "DejaVu Sans", "font.size": 8,
        "axes.titlesize": 8.5, "axes.labelsize": 8, "xtick.labelsize": 7.5, "ytick.labelsize": 7.5,
        "legend.fontsize": 7.5, "axes.edgecolor": "#999999", "axes.linewidth": 0.6,
        "xtick.major.width": 0.6, "ytick.major.width": 0.6, "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": "#e6e6e6", "grid.linewidth": 0.5, "axes.axisbelow": True,
    })
