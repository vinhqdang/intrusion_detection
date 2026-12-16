# Baselines 2026: implementation notes and deviations

Companion to [`design_revision.md`](design_revision.md) (section 1, baselines) and
[`prereg_revision.md`](prereg_revision.md). Each deviation is numbered; the numbers are referred to in the results.
Phase A covers T1 to T9 and the tests. B5 (HAD) and HA3 are not implemented yet (see deviation 11).

## Reading of the sources

1. **Full texts not consulted in this phase.** The design asks the implementer to read the open full texts (Abbasi,
   ROBUSTIDS, PS) before coding, and B4 forbids downloading anything. The mechanisms below follow the design's
   description of each paper and the survey `lit_2026.md`. Details that only the full text would settle are listed as
   open items before any result is interpreted. Reason: the phase-A task excludes downloads.

## Deviations

2. **B1 (monotone certified GBDT), not reproducible here**, as the design states: the record reconstruction, the TTL
   shortcut (CICFlowMeter has no TTL feature), the original datasets, and the decoy-connection extension.
   Implemented: the MONO, INVARIANT and NONMONO sets of `pcap/monotone.py`, with +1 constraints on MONO only. The
   constraint is passed to xgb, lgbm and cat as `monotone_constraints`. The CatBoost build installed here accepts the
   constraint (tested in `tests/test_revision_models.py`). The MLP has no B1; MOSAIC uses the soft penalty only.
   The T2 check moved no feature to NONMONO: the violation rate is exactly 0 under G1 and under G2 over 2,000 cached
   rows and all 21 budgets (`tests/test_revision_monotone.py`; `MOVED` is empty).

3. **B4 (perturb-ability score), proxy.** The PS formula of arXiv 2409.07448 v4 could not be applied exactly without
   the full text, and nothing was downloaded. `configs/ps_cicflowmeter.csv` holds a documented proxy, labelled
   "approximation": PS_j is the share of rows whose feature j changes, averaged over the 21 budgets of G1 and G2, on
   2,000 seeded rows of the Tuesday cache (no labels used). Consequence: the median PS is 0, so "above the median"
   drops every feature with PS > 0, which is 37 of 76 features. This follows the rule as written, and it is a
   different selection from a true PS median.

4. **B3 (ROBUSTIDS noise), budget-matched regime.** The design says "every controllable primitive grows by U(1, m)".
   Implemented as an independent factor per primitive column and row, with one m per row drawn from {1.5, 2, 5}.
   Packet counts are rounded up, dependent features are recomputed by `pgd.consistency`. The realizable regime
   (only Flow Duration, Total Fwd Packets and Total Length of Fwd Packets, factor U(1, 1.2)) is implemented in
   `noise.noise_mutate(..., "realizable")` and tested, but the revision driver does not run it (sensitivity analysis,
   not in the planned runs).

5. **B2 (constraint-projected PGD).**
   - The attack is multiplicative: x' = x exp(d) with d in [0, log 5], so x' is in [x, 5x]; zero values stay zero.
   - Each iterate is projected (box, length cap, count rounding, consistency). The step is a sign step in log space;
     10 steps; the iterate with the lowest base score is kept.
   - The length cap of 1500 applies to the primitive length columns only. The derived Fwd Packet Length Mean is
     recomputed, not capped.
   - `consistency` recomputes the rates, Fwd Packet Length Mean, Avg Fwd Segment Size, Fwd IAT Mean, and Packet Length
     Mean and Average Packet Size (delta form relative to X0, as in `econ.mutation`) directly, not through G1's
     group operations.
   - mlp_pgd_at: on-the-fly adversarial training through the new `batch_hook` argument of `models.fit_neural`. Each
     attack row of a batch is replaced by its PGD version with probability 0.5, against the current network.

6. **B6 and `adv_sym`.** The design asks to generalise the G1G2 block of `evaluate_family.build_defenders`. The
   generalisation is a new function, `baselines2026.adv_sym`, with the same tags as `robust.defenders.fit_known`
   (attack tags 2 and 3, benign tags 2 and 3), so adv_sym(G1G2) draws the same copies as adv_sym_G1G2. The existing
   function is not changed, so the existing results stay as they are.

7. **Threshold modes for fold-free baselines.** The design does not say which training set calibrates the
   mutation-aware threshold of a fold-free model. Used: all three training generators (G1, G2, P) for the fold-free
   baselines and MOSAIC_all, and T_fold for the fold-specific ones. The "best baseline with mutation-aware calibration"
   of the secondary analysis uses the all-generator threshold.

8. **Strong attacker.** 5 levels and 1 restart, the same settings as the replication run (`replicate.main`, non-quick).
   The design does not fix them. Applied to every attacker of the revision runs.

9. **Evaluation scope.** Fold-free defenders are attacked through G1, G2, P and P2. Fold-specific defenders are
   attacked through their held-out generator and P2 only, as the design's compute plan states (the other training
   generators are not part of the held-out test). Mutated-benign rows cover all four generators for every defender.

10. **MOSAIC details.**
    - Greedy copies: one per training attack flow and generator (n_aug flows per family), computed once per seed
      against the clean base of the family, and reused by every fold.
    - Plain-union ablation (`mix`): the flows are split equally over T, and each part is copied by its own generator.
    - The mutation-aware threshold uses the benign calibration rows with packets, a seeded subsample of at most 30,000
      rows (the number available is in the run logs).
    - The MONO inner rule (80/20 split of the training matrix, drop limit 0.10) is evaluated on the same matrix as the
      model, with copies included. Its outcome per seed is in the run logs.

11. **Not implemented in phase A.**
    - **B5 (HAD, `pcap/had.py`)**: lowest priority. Only the abstract was available, so its architecture and EP
      definition would have to be assumed. Consequence: H1 currently chooses the best baseline among B1 to B4 and B6.
      B5 must be added before the H1 claim is final.
    - **HA3 (hard-label random search)**: optional, priority 3.
    - **Disagreement analysis (secondary 6)**: not part of T8, so it is not computed.

12. **Compute.** `--set full` runs every defender of the xgb plan, including the three MOSAIC ablations per fold. The
    design allows the fallbacks of prereg section 4; none is applied yet. The pilot measures whether they are needed.

## Notes from the pilot (seeds 100 and 101, `results/revision/pilot/`)

13. **B4 is optimistic by construction.** The proxy PS of deviation 3 is computed from the G1 and G2 budget changes,
    so the features that B4 drops are exactly those that the feature-space generators change. In the pilot, B4a and
    B4b have the highest E1 of all baselines (0.81), and the H1 comparison selects B4a as the best baseline. This is an
    effect of the proxy, not evidence about PS. Open decision before the full run: keep the proxy (as documented here)
    or derive PS from a source that is independent of G1 and G2. Changing it changes a pre-registered baseline, so it
    needs the authors' decision and must be logged as a new deviation.

14. **MOSAIC_all has no E1.** It is trained on all three training generators, so under a fold's held-out generator
    it is not held out. Its results enter H2 (clean recall) and H4 (P2 and HA2, both unseen), not E1.

15. **xgb_robust, plateau threshold at +inf on one seed.** On seed 101, the benign calibration scores of xgb_robust tie
    at their maximum, so the FPR 1e-3 plateau rule moves the threshold to +inf. Its recall is 0 on that seed by
    construction. This is the existing threshold rule (`robust.evaluate.plateau_threshold`), not a new one.

16. **Pilot runtime** (per seed, 100 E4 flows, 300 copies, xgb full, 24 defenders including xgb): 830 s and
    708 s. About 40% is training, 35% E4, 13% mutated-benign rows, 6% HA2. Extrapolation in the phase-A report.

## Amendment before the 10-seed runs (2026-12-16)

The code review of the pilot (seeds 100 and 101, results moved to `results/revision/pilot_v1/` and deleted after the
amended pilot) found the issues below. The author decided each fix. The pre-registration (`docs/prereg_revision.md`) and
its hyperparameters, thresholds and margins are unchanged. Deviations 13 and 15 are resolved by 20 and 22. Deviation 11
is superseded for B5 by 19 (mlp_had is still not implemented).

17. **H4 arm and the HA2 grouping (report).**
    - What changed: the HA2 rows of the WCR table were grouped by `generator` while the rest of the code reads `gen`, so
      the HA2 arm was NaN and the H4 filter selected nothing; H4 then skipped the arm silently. The HA2 rows now carry
      `gen` (the generator the vector was applied through, P2 for H4). H4 raises `RuntimeError` when an arm is empty.
      The undefended base xgb is no longer a candidate for the "best baseline" of H4 (it is not a baseline; H1 never
      included it).
    - Why: a silently empty arm can hide a failed non-inferiority test.
    - Expected effect: H4 now tests the HA2 arm for the first time. Excluding the base xgb lowers the best-baseline bar
      wherever xgb has the highest WCR under an attacker, so it makes H4 easier to pass there. It follows the
      pre-registered list (B1 to B6); the base is not a baseline. This direction is stated so that a pass is read with it.

18. **B4b removed.**
    - What changed: the run has one B4 (ps_select). The ps_mask code path is removed.
    - Why: for trees, masking a column to its training median and dropping it give the same model when the masked column
      is constant in training. Both variants therefore give the same splits, and the pilot confirms it (B4a and B4b
      identical to four decimals).
    - Expected effect: no change to B4's results; one fewer fit per fold and seed.

19. **B5 (xgb_had) implemented; mlp_had not implemented.** New module `pcap/had.py`.
    - What changed: EP_j is the variance of the sign-aware log change, log(|y|+1) - log(|x|+1), of feature j under
      budget-matched `noise_mutate` on 5,000 training rows. High-EP features are the non-invariant features above the
      median of the non-invariant EPs. The surrogate class is 2,000 malicious training flows per family with their
      high-EP columns replaced by their noise-mutated values. The model is a three-class `multi:softprob` xgb (benign,
      malicious, surrogate) with the base hyperparameters. Score = logit(1 − P(benign)). B5 is fold-free, uses no
      generator, and is in the best-baseline selection. The sanity check of the design (B5 on budget-noise attacks,
      with xgb for comparison) is in the sanity table.
    - Why: the design requires B5. The paper's architecture and EP are not read (only the abstract), so these
      definitions are assumptions of this implementation.
    - Not done: mlp_had (encoder, SupCon loss, class-balanced sampler). It is dropped from the reduced mlp run.
    - Expected effect: B5 becomes an additional strong or weak baseline; its effect on H1 depends on the result.

20. **B4 proxy is fold-specific (leakage fix, blocker).**
    - What changed: the PS proxy is computed per fold from the training rows of the seed (benign and attack training
      rows that have packets, a seeded sample of 2,000, the same rows for every generator, because P acts only on rows
      with packets) and only from the generators of the fold T. For each generator g, its share is the share of rows whose
      feature changes, averaged over the 21 budgets, as before. PS_T is the mean over g in T. B4_T is trained for each
      fold and attacked through its held-out generator and P2. E1(B4) is the mean over folds of B4_T's WCR under the
      held-out generator. `configs/ps_cicflowmeter.csv` is regenerated as documentation: one row per fold and feature,
      seed-0 values (`revision --dataset pcap2017 --ps-config`); the per-seed values are in the `ps` table of each run.
    - Why: the pilot PS used G1 and G2 on all rows, including test rows, so the features B4 dropped were the ones the
      feature-space generators change. That leaked held-out information into a baseline. This supersedes deviation 3
      for the B4 results, and the open decision of deviation 13 is resolved in this way.
    - Expected effect: B4's E1 falls from its pilot value (0.81, optimistic by construction). The size of the fall is
      not predicted here; the per-fold PS values are in the `ps` table.

21. **H3 rewritten (report).**
    - What changed: for fold T, the MOSAIC_T mutated-benign FPR (in the mutation-aware mode it is used with) under the
      held-out generator h_T is compared with the base xgb under h_T. P2 is counted once as the mean over the three
      folds of MOSAIC_T's P2 FPR. Per seed, the ratio is the ratio of mean FPRs over the four entries. The per-row log
      ratios with a 1e-12 floor are gone. A seed with a zero base FPR has an undefined ratio: it is reported, and H3 is not
      rejected if any seed has one (no silent floor). The margin 1.25, the one-sided Wilcoxon test and the 2e-3 absolute
      bound are unchanged.
    - Expected effect: the ratio is no longer dominated by generators with tiny FPRs. The zero-base case is explicit.

22. **Unattainable thresholds are NaN, not zero (xgb_robust).**
    - What changed: a threshold that is +inf (plateau or mutation-aware) is recorded as not attainable. Its recall, FPR,
      E4 and HA2 entries are NaN, so they are never read as zero. A seed with a NaN fold is excluded from E1 and the
      count of excluded seeds is reported in the headline. xgb_robust is labelled "not held out (reference only)": its
      columns come from P and G2. It is not a B1–B6 baseline and stays out of the best-baseline selection.
    - Why: on pilot seed 101, xgb_robust's plateau threshold was +inf, so its recall of 0 was an artefact of the rule.
    - Expected effect: xgb_robust's E1 is the mean over the seeds where its threshold is attainable. The pilot value
      (0.3040 ± 0.4299) is replaced by that mean and an exclusion count.

23. **MOSAIC mix ablation fixed (`mosaic.mix_split`).**
    - What changed: the flows are no longer split by `np.linspace` slicing over family-blocked rows, which gave each
      generator different families. Within every family the flows are permuted with a seeded rng and split as equally as
      possible over T, so each generator of T copies half of every family.
    - Why: the old split confounded the generator with the family, so MOSAIC_mix measured the family mix, not a union.
    - Expected effect: MOSAIC_mix changes in both directions; it is an ablation and is reported descriptively.

24. **Strict-FPR check and headline FPR columns in the mode used.**
    - What changed: each defender's headline clean FPR and mutated-benign FPR are in its headline threshold mode (the
      mutation-aware mode for MOSAIC variants, plateau otherwise). For fold-specific defenders the values are averaged over
      the fold members, not the first member. Strict check: a defender whose mean realised clean test FPR exceeds 1.2e-3
      is flagged.
    - Why: the previous table used the plateau mode for MOSAIC and showed only one fold member.
    - Expected effect: MOSAIC's clean FPR is reported at its mutation-aware threshold, which is higher, so its realised
      FPR should be at or below the plateau value.

25. **Ablations: cal and mutation-aware calibration added.**
    - What changed: (a) `cal`: MOSAIC_T with the plateau threshold (the same model, no new fit). (b) For each fold-free
      baseline (B1, B2, B3a, B3b, B5), a mutation-aware threshold calibrated only on the generators of each training set T
      (mode `mutT:<fold>`, FPR 1e-3), applied to the held-out generator of that fold. For B4_T the mutation-aware threshold
      of its own fold is used. The best of these is reported in the ablation table. B6 is not included (it is fold-specific
      and not a fold-free baseline).
    - Why: pre-registered secondary analysis 1. The extra work is no extra fit and no extra attack: only threshold
      evaluations on scores that are already computed. Its runtime share is in the timing of the pilot, not estimated here.
    - Expected effect: a higher threshold for baselines that fingerprint the generators, so lower clean recall and a
      smaller mutated-benign gap under the held-out generator.

26. **MOSAIC per-seed information saved (`mosaic.csv`).**
    - What changed: each MOSAIC model's seed, fold, ablation, T, chosen monotone set (MONO or MONO′), inner-validation
      recall drop and copy counts are written to the run directory. Previously they were discarded.
    - Expected effect: none on results; the MONO/MONO′ decision is now auditable.

27. **Run directory guard and summary header (`revision.py`, `report_rev.py`).**
    - What changed: a run directory that already holds results is refused unless `--overwrite` is given; with
      `--overwrite`, its old tables are removed first. `--out` is accepted only under `results/revision/` (for smoke tests).
      SUMMARY.md states the pre-registration commit (6a9d7ab) and the amendment date (2026-12-16).
    - Expected effect: no change to results; prevents silent mixing of runs.

28. **Wednesday (`--dataset cicids2017_wed`).**
    - What changed: the CLI accepts `cicids2017_wed`. It uses the existing screened-dataset loader (the Wednesday cache
      from `data/cicids2017_wed/cache`, families and kinds from `results/screen/cicids2017_wed/screen.json`:
      DoS slowloris, DoS Slowhttptest, DoS Hulk, DoS GoldenEye). Outputs go to `results/revision/cicids2017_wed/`.
    - Smoke test: 1 seed, 3 flows per family, 20 copies, xgb full set, written under `results/revision/smoke/` and deleted
      afterwards. It runs end to end; its numbers are meaningless and are not reported.
    - Expected effect: the Wednesday analysis is secondary (direction only), as the design states.
