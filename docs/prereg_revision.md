# Pre-registration: held-out-generator evaluation and MOSAIC

Status: pre-registration v1, 2026-12-16. Companion to [`design_revision.md`](design_revision.md), which holds the
baselines (B1–B6), the implementation plan and the paper plan.

This document was committed before any run on seeds 0–9. The commit hash is recorded in results/revision/SUMMARY.md.
Pilot runs (seeds 100–101) may precede this commit. Pilot results never change hyperparameters: only bug fixes and
the compute fallbacks of section 4 are allowed.

## 1. Proposed method: MOSAIC (MOnotone, Symmetric mixture Augmentation, Inflation-aware Calibration)

### Principle

An increase-only client attacker lowers a detector's score in two ways:
- **(a) through action-monotone features.** A monotonicity constraint removes this effect for every generator, so
  it can be certified without reference to a generator;
- **(b) through non-monotone derived features.** No constraint covers these, and the effect differs by generator
  (the G-vs-P fingerprint AUROC is about 0.985).

MOSAIC does three things:
1. It removes (a) by constraint.
2. It trains against (b) on the worst copy across a mixture of feature-space and packet-space generators, with
   matched benign copies, so that "mutated" carries no label information.
3. It sets the threshold so that the FPR bound holds on benign traffic mutated by every training generator, not
   only on clean benign traffic.

Each of the three parts has its own ablation. The union baseline B6 uses the same training generators, so the gain
over B6 is the contribution.

### Training data

These steps run per seed. T is the set of training generators: two of them under leave-one-generator-out (LOGO),
all three for MOSAIC_all.

1. **Base rows.** The clean training rows, unchanged.
2. **Attack copies, worst over generators.**
   - For each attack family, draw n_aug = 2000 training attack flows.
   - For each flow and each generator g in T, compute the greedy full-budget copy (m = 5, `augment_attacks`
     logic) against the clean base model of the same family.
   - Keep the copy with the lowest base score. This gives one copy per flow, the same count as B6.
   - Greedy copies for G1, G2 and P are computed once per seed and reused by every fold.
3. **Benign copies.**
   - The same number as the attack copies, split equally over the generators in T.
   - Budgets are random, uniform over the 21 budgets, as in `augment_benign`.
   - P copies come from `pool_train`.
4. **Sample weights.** All set to 1. Weights are not tuned.

### Model and loss

- **Trees (xgb, lgbm, cat).** Standard log-loss with all features kept. The monotonicity constraint is +1 on MONO and
  0 on everything else. MONO is the analytic set of action-monotone features defined in `pcap/monotone.py`. It is
  independent of the generators and identical across folds.
- **MLP.**
  - Loss: BCE, class-balanced as at present, plus λ_mono × mean over j in MONO of ReLU(−∂s/∂x̃_j), with λ_mono = 1.0.
  - The inputs x̃ are standardised signed-log values, which is a monotone transform.
  - The penalty is evaluated on each batch plus 256 uniform interpolations between batch rows.
  - This penalty is not a certificate, and the paper says so.
- **Fallback rule.** It is decided automatically, per seed, before any test scoring.
  - Split the training rows 80/20 to make an inner validation set.
  - If constraining MONO costs more than 0.10 macro clean recall at FPR 1e-3 on the inner validation set, compared
    with the same model without the constraint, that seed uses MONO′ instead.
  - MONO′ = {Total Fwd Packets, Total Length of Fwd Packets, Subflow Fwd Packets, Subflow Fwd Bytes, Fwd Header
    Length}.
  - The set used by each seed is logged.

### Calibration

`mutation_aware_threshold(score, cal_clean, cal_pool, T, α = 1e-3)` sets the threshold as

τ = max( q(cal_clean), max over g in T of q(g(cal_pool)) ).

- **q** is the split-conformal order statistic k = ⌈(n+1)(1−α)⌉, with the existing plateau rule.
- **g(cal_pool)** is 30,000 benign calibration rows with packets, mutated at random budgets. It uses a different rng
  tag from training and test.
- **Guarantee.** The marginal FPR is at most α on clean benign traffic and on the mutated-benign distribution of each
  training generator. There is no guarantee for held-out generators. Hypothesis H3 tests exactly that.
- **Sensitivity analysis.** An Alshammari-style certified order statistic, which chooses k so that
  P(FPR > α) ≤ 0.1 under the Binomial law.

### Fixed in advance (not tuned)

| Setting | Value |
|---|---|
| Augmented attack copies per family (n_aug) | 2000 |
| Copy budget m | 5 |
| Number of budgets | 21 |
| α | 1e-3 |
| λ_mono | 1 |
| Monotone set | MONO, falling back to MONO′ by the rule above |
| Model hyperparameters | each family's base settings |

## 2. Held-out evaluation (no defender sees its test generator)

### Leave-one-generator-out (LOGO)

There are three folds:
- {G1, G2} → P
- {G1, P} → G2
- {G2, P} → G1

In each fold, the fold-specific defenders (B6_T, MOSAIC_T and the ablations) train only on T. The fold-free
baselines B1–B5 are the same model in every fold.

### HA1: a new packet generator, P2 ("burst allocation")

P2 has the same threat model and expected budget as P but allocates the budget differently. It is implemented as
`class PGen2(PGen)` in `pcap/pgen2.py`, overriding P's three operations with new salts. The operations compose as in
P: count, then length, then timing.

- **Timing.**
  - The total added delay is D = (m−1)·I, where I is the original Fwd IAT Total. The total equals P's, but it is
    deterministic.
  - All of it is placed before one client data packet, chosen uniformly among the delayable ones.
  - Later packets shift causally, and the 120 s cut is applied.
- **Length.** Each client data packet is padded with probability 1/2 to min(MSS, m·size); otherwise it is unchanged.
  The expected added bytes equal P's.
- **Count.**
  - The number of inserted packets is k = ⌈(m−1)·n_fwd⌉, with the same handshake gating as P.
  - The pure ACKs are inserted as one burst, 1 ms apart (compressed to span/k if needed).
  - The burst starts at a uniform time in the insertion window.
- **Attackers.** Greedy, strong (5 levels, 1 restart) and transfer, as for every other generator.

### HA2: a FlowUAP-style universal perturbation per family

The perturbation is applied through P and through P2. It makes no queries to any defender.

1. **Surrogate.** An xgb model with seed + 1000, trained on a random 50% of the training rows.
2. **Search.**
   - For each family f and each of the 21 budgets, the candidates form a grid of `linspace(1, m, 4)` levels for each
     group in the budget.
   - At most 64 vectors are tried.
3. **Selection.** Pick the vector that minimises the surrogate's recall, at the surrogate's own 1e-3 threshold, on 300
   training flows of family f. Ties are broken by mean score.
4. **Evaluation.**
   - Apply that one vector, unchanged, to every test flow of family f and score each defender.
   - Worst-case recall is the minimum over the 21 budgets.

### HA3 (optional, priority 3): hard-label random search over P

- Levels are continuous, drawn uniformly in [1, m] for each group.
- The attack makes up to Q = 50 label-only queries at the defender's threshold and stops at the first evasion.
- Only the three all-group budgets are used.

## 3. Hypotheses

### Primary scope

xgb on CIC-IDS2017 Tuesday and Friday, at FPR 1e-3.

### Metrics

- **Worst-case recall (WCR).** For each seed and each family, take the minimum over attackers and budgets. Then take
  the equal-weight mean over families.
- **E1 (primary endpoint).** For each seed, the mean over the three LOGO folds of WCR under the held-out generator.
- **Best baseline.** The baseline with the highest mean E1 among B1–B6, chosen on the test results. This choice
  favours the baselines.

### Statistics

- **Test.** An exact one-sided Wilcoxon signed-rank test, paired over 10 seeds. The smallest attainable p is about
  0.001.
- **Confidence interval.** A percentile bootstrap 95% CI over seeds for the mean difference.
- **Multiplicity.** Fixed-sequence testing at α = 0.05 in the order H1 → H2 → H3 → H4. A hypothesis is tested only if
  every earlier one was rejected.
- **Caveat.** The seeds resample one pool, so these tests describe stability, not inference about a population.

### Hypotheses

- **H1 (held-out robustness).**
  - E1(MOSAIC) − E1(best baseline) ≥ 0.05 in the mean, with a Wilcoxon p ≤ 0.05.
  - MOSAIC_T must also beat B6_T in each fold. This is reported per fold.
- **H2 (no cost in clean recall).**
  - MOSAIC_all's clean recall, at its mutation-aware threshold, is at least the base xgb's minus 0.03.
  - This is a non-inferiority test: a Wilcoxon test on (difference + 0.03).
- **H3 (no fingerprint under held-out generators).**
  - Under each fold's held-out generator and under P2, MOSAIC's mutated-benign FPR is at most 1.25 × the base
    xgb's.
  - The test is a one-sided Wilcoxon test that log(ratio) − log 1.25 < 0.
  - The mean absolute FPR must also be at most 2e-3.
  - On the training generators, the mutated-benign FPR is at most α by construction. That value is reported but not
    claimed.
- **H4 (unseen attacker).**
  - MOSAIC_all's WCR under P2 and under HA2 is at least the best baseline's minus 0.02 (non-inferiority).
  - The best baseline is chosen separately for each attacker.
- **Strict-FPR check (not a hypothesis).** The realised clean test FPR is at most 1.2e-3 on average for every
  defender. Violations are flagged.

### Secondary analyses (descriptive only, no claims of significance)

1. **Ablations per fold.** MOSAIC without the monotone part, without the worst-of-mixture selection (a plain union),
   without symmetry (attack copies only), and without mutation-aware calibration. Also the best baseline with
   mutation-aware calibration added.
2. **Model families.** The direction of H1–H3 for lgbm, cat and mlp. The paper says "replicates" only if at least 2
   of 3 families have the same sign and a mean difference ≥ 0.025.
3. **Wednesday.** Direction only, because there the generators already transfer (a ceiling effect).
4. **Certificate validity.** The share of B1 and MOSAIC test states in which a MONO feature decreases, per generator.
   The expectation is 0 under G1 and G2 and above 0 under P and P2.
5. **TreeSHAP decomposition (xgb).** Each evading score drop is split into its MONO, INVARIANT and NONMONO
   contributions.
6. **Generator disagreement.** The per-feature disagreement between the training generators is compared, by Spearman
   correlation, with the disagreement between the training generators and the held-out one.
7. **Baselines at their own operating points.** B1 at FPR 1e-2 and B3 at margin 0, reported next to FPR 1e-3.

### Wording fixed in advance for failed hypotheses

- **If H1 fails.** We report that neither the reimplemented 2026 defences nor any combination of their mechanisms
  closes the held-out-generator gap. The paper then becomes an evaluation paper. MOSAIC is reported as the strongest
  combination tried, with its ablations, and is not called an improvement.
- **If H1 holds and H2 fails.** We report the trade-off between robustness and clean recall at FPR 1e-3 as the
  result. We do not switch to an ablation after the fact.
- **If H3 fails.** We report that symmetric mixture training does not remove the fingerprint for unseen generators.

## 4. Experimental matrix and compute

- **Generators.** G1, G2, P and P2, each with the greedy, strong and transfer attackers; plus HA2 (transfer only).
- **Test flows.** 300 E4 flows per family.
- **Mutated-benign FPR.** Measured on 30,000 pool rows per generator.

| Run | Defenders | Estimate |
|---|---|---|
| xgb, Tue/Fri (all baselines) | Fold-free: xgb, xgb_robust, B1, B2-xgb, B3a, B3b, B4a, B4b, B5-xgb, MOSAIC_all. Per fold: B6_T, MOSAIC_T. Ablations per fold, on the held-out generator and P2 | ≈ 3.9 h |
| mlp, Tue/Fri (reduced) | mlp, B2-mlp, B5-mlp, B3b, B6_T ×3, MOSAIC_T ×3, MOSAIC_all | ≈ 4.3 h |
| lgbm and cat, Tue/Fri (reduced) | base, B1, B3b, B6_T ×3, MOSAIC_T ×3, MOSAIC_all | ≈ 1.9 h each |
| xgb, Wednesday | as for xgb on Tue/Fri | ≈ 3.6 h |

**Pilot.** Seeds 100–101, 100 flows and 300 copies, xgb on Tue/Fri. It is used only to fix bugs and measure timing.

**Fallbacks.** They are applied in this order, and each one applied is logged:
1. Reduced families use 200 E4 flows instead of 300.
2. Ablations use 5 seeds.
3. For P2 on the reduced families, the strong attacker is dropped (greedy and transfer are kept).
4. HA3 is dropped.
5. Wednesday is run with xgb only.
6. For mlp, MOSAIC_all and the G1P fold are dropped.

**Never cut:** the 10 seeds for H1–H4, the held-out generator, and the FPR 1e-3 threshold.
