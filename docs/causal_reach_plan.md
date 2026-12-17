# Causal reach of a client-side attacker: four analyses

Status: design, 2026-12-17. Data: CIC-IDS2017 Tuesday/Friday packet cache (`pcap2017`), xgb family, the five
analysis families of `results/revision/pcap2017/xgb_full/run.json`. Code: `src/idsbench/pcap/causal_reach.py`.
Outputs: `results/causal_reach/pcap2017/`.

## Thesis to test

A client that controls only its own packets reaches more of the flow record than a feature-space threat model
says. The extra reach is causal: the extractor and the protocol couple client actions to server-side and
window-level features (server packets shift in time when client packets are delayed; delays open idle windows; a
flow longer than the timeout is cut, which drops server packets from the scored record; inserted packets are pure ACKs that raise the ACK count
and break idle gaps; note added after review: they copy the header length and window of the last client packet,
not its flags). Defences designed against a feature-space model (G1, G2) assume those features
fixed, so they (i) miss the reach of a packet-level attacker, and (ii) raise false alarms on benign flows moved
along the same coupled features.

Feature classes (fixed per seed, then reported as the majority over seeds):

- direct: changed by G1 or G2 on more than 0.1% of the check rows;
- coupled: not direct, changed by P or P2 on more than 0.1% of the check rows;
- unreachable: changed by none of G1, G2, P, P2 on more than 0.1% of the check rows.

Check rows: 2,000 benign pool training rows and 2,000 attack pool training rows (rows with packets), drawn as in
`p_changed_columns` (same tolerance `|Y - X| > 1e-9 * max(|X|, 1)`), mutated by `random_budget_mutate(g, X, seed,
tag=CR_TAG)` with a tag that no other code uses (CR_TAG = 4242).

## A1. Reach per operation and mechanism

For seeds 0-4, on the check rows, for each feature:

1. share changed and median |relative change| among changed rows, under G1, G2, P, P2 (random budget), separately
   for benign and attack rows;
2. for P only, per operation: `pg(Xc, op, level)` with op in (count, length, timing) and level in (1.5, 2, 4),
   called on the base rows directly (one operation at a time, `pg.reset()` between calls);
3. for the timing operation, split rows into truncated (the mutated flow has fewer forward or fewer backward
   packets than the base flow: the 120 s cut removed packets) and not truncated, and report the share changed per
   feature in each part.

Mechanism label of a coupled feature: the operation(s) that change it on more than 0.1% of rows; for timing, add
"shift" (changed on non-truncated rows) and/or "cut" (changed on truncated rows). Also report which features of
`monotone.INVARIANT` and `monotone.MONO` are coupled (the invariance and monotonicity assumptions that a client-only
attacker breaks) and the MONO decrease rate under P (already in mono.csv; reuse).

Tables: `reach_feature.csv` (seed, generator, op, level, part, side, feature, share, med_rel), `reach_class.csv`
(feature, class, mechanism, in_INVARIANT, in_MONO, share_P_benign, share_P_attack, share_P2_benign,
share_P2_attack; majority over seeds).

## A2. Price of not knowing the attacker (from existing tables only)

From `results/revision/pcap2017/xgb_full` (no new training). WCR per seed as in `report_rev.wcr_long` (attacker
"all"). For each target generator h in (G1, G2, P) and for P2 (held out for every model):

- held-out: MOSAIC_T (mut) and B6_T (plateau) for the fold T that does not contain h;
- informed: MOSAIC_all (mut) under h, and for P2 the fold models whose T contains P (B6_G1P, B6_G2P, MOSAIC_G1P,
  MOSAIC_G2P) versus the one whose T does not (G1G2);
- gap = informed - held-out (price of not knowing the generator); residual = 1 - informed (what knowing the
  generator does not buy).

Each with the mutated-benign FPR under h of the same models and modes (random budget, FPR target 1e-3, from
mutben.csv) so the comparison is at stated false-alarm cost. Mean and 95% bootstrap CI over seeds.
Key question: does knowing *a* packet-level attacker (P) transfer to a different packet-level attacker (P2) while
knowing feature-space attackers (G1, G2) does not? If yes, what matters is the mechanism class, not the attacker.

Table: `price.csv` (target, model_informed, model_heldout, wcr_informed, wcr_heldout, gap, gap_lo, gap_hi,
fpr_informed, fpr_heldout).

## A3. Where the false alarms come from (counterfactual revert attribution)

Seeds 0-2. Train for fold G1G2 (held out: P) exactly as `evaluate_rev.run_seed_rev` does: xgb (fit_known),
B4_G1G2, B6_G1G2, MOSAIC_G1G2; thresholds at FPR 1e-3: plateau for xgb, B4, B6; mutation-aware over T = (G1, G2)
for MOSAIC (as in the headline). Benign pool test rows (`pool_test`) mutated by P and by P2 at random budget
(tag 4243). A false alarm is a row with clean score <= t and mutated score > t.

For each false alarm, revert feature subsets to their clean values and rescore:
revert(coupled), revert(direct), revert(coupled and direct). Report the share of false alarms cleared by each,
and per feature the share cleared by reverting that feature alone (top 10). Also TreeSHAP margin change
(`pred_contribs` of the xgboost booster, mutated minus clean), summed over each class, when the booster is
reachable from the score function; otherwise omit SHAP and keep the revert attribution.

Tables: `fa_attrib.csv` (seed, model, generator, n_rows, n_fa, cleared_coupled, cleared_direct, cleared_both),
`fa_feature.csv` (seed, model, generator, feature, cleared_alone), optional `fa_shap.csv`.

## A4. What a detector can see that the client cannot touch

Seeds 0-4. xgb with the base hyperparameters (`fit("xgb", ...)` as in `fit_clean`) on column subsets:
U (unreachable), U+C (unreachable and coupled), D (direct only), and All. Plateau threshold at FPR 1e-3 on the
calibration set. Report per family: clean recall, AUROC; WCR under G1, G2, P, P2 with the E4 attack loop of
`run_seed_rev` (greedy and strong attackers, BUDGETS, n_flows 300; transfer from the strong attack on All);
mutated-benign FPR under each generator (random budget, benign pool test rows).

Expected: U is robust by construction under G1/G2 and nearly so under P, but weak clean recall; U+C is what a
feature-space defender believes robust, and P breaks it. This is the empirical ceiling of "drop what the attacker
can change" (B4 is the PS-driven version of this idea).

Tables: `subset_clean.csv`, `subset_e4.csv`, `subset_mutben.csv`, and the feature lists `subset_cols.csv`.

## Runtime and robustness

One process per analysis; `--seeds`, `--out`, `--resume` (skip seeds already in `run.json`). Expected: A1 < 10 min,
A3 about 15 min per seed, A4 about 10 min per seed. Long runs under nohup with a log in the output directory.
Tests in `tests/test_causal_reach.py`: class partition covers all 76 features with no overlap; the revert of all
mutated columns clears every false alarm; a subset score function ignores the dropped columns.
