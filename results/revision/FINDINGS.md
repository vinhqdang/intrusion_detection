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
- **Trade-off seen in the mutated-benign FPR (H3 not tested; descriptive).** Per held-out generator, at each
  defender's own threshold (fold defenders under each fold's held-out generator; P2 averaged over folds), no defender
  keeps the 1e-3 target under its worst held-out attacker, not even base xgb (1.38e-3). Taking E1 against the
  worst-case mutated-benign FPR, three defenders are not dominated: MOSAIC (E1 0.446, worst 1.27e-3), B6 (0.540,
  2.11e-3) and B4 (0.699, 5.91e-3, under P). B1, B2, B3a, B3b and B5 have lower E1 than B6 and worst-case FPRs of
  3.4e-3 to 1.16e-2. MOSAIC's realised clean FPR is 1.1e-4, well under the target.
- **Certificate validity.** MONO decreases occur in 0 states under G1 and G2, and in 0.14% (P) and 0.04% (P2).
- **Strict-FPR check.** No defender exceeds a mean clean test FPR of 1.2e-3 in any run.
