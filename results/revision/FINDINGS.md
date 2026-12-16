# Revision study: outcome of the pre-registered tests

Pre-registration: `docs/prereg_revision.md` (commit 6a9d7ab). Amendment before the 10-seed runs: deviations 17-28 in
`docs/baselines_2026.md` (2026-12-16). All numbers below are read from `SUMMARY.md` (seeds 0-9, FPR 1e-3).

## Primary result (xgb, CIC-IDS2017 Tuesday/Friday)

- **H1 is not rejected.** E1(MOSAIC) = 0.446; best baseline B4 (perturb-ability selection, per fold) = 0.699.
  Difference -0.253 (95% bootstrap CI -0.317 to -0.185), one-sided Wilcoxon p = 1.
- Per fold, MOSAIC_T is below B6_T (symmetric union) under every held-out generator: P 0.339 vs 0.489, G2 0.466 vs
  0.587, G1 0.534 vs 0.545.
- Fixed-sequence testing stops at H1, so H2-H4 are not tested. The pre-registered wording for a failed H1 applies:
  this is an evaluation result, and MOSAIC is reported as the strongest combination tried, not as an improvement.

## Secondary analyses (descriptive)

- **Families (rule: same sign in at least 2 of 3, mean difference at least 0.025).** E1(MOSAIC) minus the best
  baseline: lgbm -0.143 (B6), cat -0.301 (B6), mlp -0.060 (B6). The negative direction replicates in 3 of 3 families.
- **Wednesday (xgb).** Ceiling as expected: base xgb E1 0.836, best baseline B3b 0.899, B4 0.893, MOSAIC 0.645.
- **Ablations (xgb Tue/Fri).** MOSAIC with the plateau threshold instead of mutation-aware calibration: E1 0.611.
  Without the monotone part: 0.382. Plain union: 0.415. Attack copies only: 0.079. B4 with mutation-aware calibration
  on its fold's generators: 0.591 (2 seeds unattainable).
- **Trade-off seen in the mutated-benign FPR (H3 not tested; descriptive).** Under P, at its operating threshold,
  B4's mutated-benign FPR is 5.9e-3 (5.9 times the nominal 1e-3), against 1.4e-3 for base xgb, 5.5e-4 for B6 and
  2.5e-4 for MOSAIC. The most robust baseline buys its recall with false alarms on altered benign traffic; MOSAIC holds
  the FPR bound under held-out generators and pays in recall. Its realised clean FPR is 1.1e-4, well under the target.
- **Certificate validity.** MONO decreases occur in 0 states under G1 and G2, and in 0.14% (P) and 0.04% (P2).
- **Strict-FPR check.** No defender exceeds a mean clean test FPR of 1.2e-3 in any run.
