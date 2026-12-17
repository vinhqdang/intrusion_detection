# Causal reach: findings (pcap2017, xgb)

Exploratory analyses run after the pre-registered revision. Plan: `docs/causal_reach_plan.md`.
Code: `src/idsbench/pcap/causal_reach.py`. Tables: `pcap2017/`.

- A1 (seeds 0-4). 76 features: 37 direct (changed by G1 or G2), 25 coupled (changed only by P or P2), 14
  unreachable (9 of them constant in the population). Coupled mechanisms: flow cut at the 120 s timeout (16),
  shift and cut (2), insertion and cut (ACK Flag Count), insertion, shift and cut (6 Active/Idle). 12 of the 15
  INVARIANT features and 2 of the 15 MONO features are coupled. Cut features move mainly on benign flows (up to
  6.8%), insertion and shift features on attack flows (up to 57%).
- A2 (10 seeds, existing tables). Price of not knowing the generator for MOSAIC: G1 0.106, G2 0.204, P 0.351;
  under P2, MOSAIC trained with P 0.711 vs without 0.315 (gap 0.396), all at mutated-benign FPR <= 1e-3. The B6 P2
  gap (0.417) comes with FPR 3.1e-3 for the informed models. The B6 rows for G1, G2 and P in `price.csv` compare
  MOSAIC_all with B6_T and mix defence type with knowledge; they are not used in the paper.
- A3 (seeds 0-2, fold G1G2). False alarms under P on 317,460 mutated benign flows: xgb 386, B4 1671, B6 158,
  MOSAIC 96. Resetting the coupled features clears 100% of B4's (B4_G1G2 drops exactly the 37 direct features),
  44% of xgb's, 17% of B6's and 39% of MOSAIC's; B6 and MOSAIC alarms sit mostly on direct features.
- A4 (seeds 0-4). U+C (39 features) clean recall 0.966, WCR 0.967 under G1/G2 (by construction), 0.522 under P,
  mutated-benign FPR under P 5.5e-3 (matches B4_G1G2). D alone collapses. U alone attains no finite threshold at
  FPR 1e-3 (8.8% of benign calibration scores tie at the maximum on seed 0); AUROC 0.926.
- Review: no bug that changes a reported number. Prose fix: inserted packets are pure ACKs (they copy header length
  and window, not flags).
