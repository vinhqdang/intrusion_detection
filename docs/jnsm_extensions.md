# Extensions for the JNSM version (experiments A, B, C)

Exploratory analyses added after the IJIS rejection, to test claims that the paper previously stated only as
recommendations. None is pre-registered.

## A. Extractor timeouts as security parameters (`idsbench.pcap.timeout_sweep`)

Question: how does the client's reach change with the extractor's timeouts?

- Configurations (seconds): flow/active timeout T in {15, 30, 60, 120, 300, 1800}; CICFlowMeter activity timeout A in
  {1, 5, 15}; NetFlow/IPFIX inactive timeout I in {none, 15, 60}, combined as listed in `CONFIGS`.
- Population: the connection flows of the primary study. Clean and altered flows are re-extracted from the cached
  packets under each configuration (first sub-flow scored when a timeout cuts a flow). For T > 120 s clean flows are
  unchanged and only altered flows can be longer; flows that a longer timeout would merge in a fresh capture are not
  merged. Check: at (120, 5, none) the re-extraction equals the published-study features on all 623,253 rows.
- Reach: the A1 analysis (5 seeds, 4,000 check rows, 0.1% threshold) under each configuration.
- Detectors (5 configurations, 3 seeds): undefended XGBoost and Monotone trained on the re-extracted rows; worst-case
  recall under Packet and Burst (greedy and strong, 21 budgets); altered-benign FPR at the 1e-3 threshold.

## B. Defences configured from the packet-derived reach (`idsbench.pcap.reach_defences`)

Question: does taking a defence's knowledge of the attacker from packets instead of from feature-space attackers
improve it against an unseen packet-level attacker?

- Four defences, two sources each: Monotone (constraint set), Removal (PS selection), Symmetric (augmentation),
  Combined (MOSAIC). FS source = Scale and Add; PK source = Packet only.
- All models are attacked by Scale, Add, Packet and Burst (greedy, strong, transfer; 21 budgets; 300 flows per
  family); Burst is unseen by every model. 10 seeds. Altered-benign FPR on 30,000 benign test flows.
- Pre-stated comparison: per defence, PK vs FS on (i) WCR under Burst, (ii) worst altered-benign FPR over the four
  attackers, (iii) WCR under the attackers each variant did not use.

## C. Reach map on other captures (`causal_reach a1 --dataset`)

Question: is the reach map specific to Tuesday/Friday of CIC-IDS2017?

- A1 on CIC-IDS2017 Wednesday and on CSE-CIC-IDS2018 (6 days), 5 seeds. CSE-CIC-IDS2018 cannot rank defences
  (negative control) but its extraction mechanics are the same, so its reach map is informative.

## Results (see also results/*/summary files)

- C (5 seeds): Wednesday 37 direct / 26 coupled / 13 unreachable, 75 of 76 classes agree with Tuesday+Friday
  (SYN Flag Count becomes coupled). CSE-CIC-IDS2018 37 / 24 / 15, 73 agree (SYN coupled; Bwd Packet Length Min and
  min_seg_size_forward unreachable). The direct class is identical on all three.
- A reach (5 seeds, `results/timeout_sweep/reach_summary.csv`): coupled 23-25 for T in 15..300 s; T = 1800 s with no
  inactive timeout: 9 coupled (no cut features; 0 Monotone-fixed features coupled); any configuration with I = 15 s or
  60 s: 24 coupled. Activity timeout 1 s and 15 s: same classes as 5 s. Share of altered attack flows cut by Packet:
  19.0% at T = 15 s vs 0.5% at 120 s; 11.3% with I = 15 s.
- A detect (3 seeds, `results/timeout_sweep/detect_summary.csv`): WCR of xgb 0.18-0.21 at every configuration; worst
  altered-benign FPR of xgb 1.6e-3 (T 120) -> 2.6e-3 (T 30) and 3.1-3.4e-3 (I = 15 s); Monotone up to 7.4e-3 (T 30).
- B (10 seeds, `results/reach_defences/summary.csv`, `results/reach_defences_both/summary.csv`): WCR under Burst,
  PK minus FS: Removal +0.17 [0.09, 0.25], Symmetric +0.38 [0.34, 0.43], Combined +0.40 [0.34, 0.46]; PK loses
  0.08-0.49 under Scale and Add. Monotone-PK drops all 15 MONO features on every seed (identical to xgb).
  BOTH: Symmetric >= 0.89 on all attackers (Burst 0.93) at worst FPR 2.9e-3; Combined >= 0.64 on all at worst FPR
  0.9e-3; Removal-BOTH drops the 37 direct features and ACK Flag Count (Burst 0.54).

## D. Closed-form cut model

`python -I -m idsbench.pcap.cut_model` predicts, per flow, the probability that the Packet attacker's timing action
cuts the flow, from the clean timestamps only: under a flow/active timeout T the cut happens iff t_k + D_k > T with
D_k ~ Gamma(n_k, delta) (exact); under an inactive timeout I, P(no cut) = prod_j (1 - exp(-(I - g_j)/delta)) (exact);
with both, 1 - (1 - P_T)(1 - P_I) (independence approximation). Compared with the share of cut flows measured by
re-extraction in the timeout sweep (10 configurations with A = 5 s, levels 1.5/2/4, benign and attack, 5 seeds; 300
points): correlation 0.999, mean absolute error 0.003, max 0.05 (T60 + I15, attack, level 4). Output:
`results/timeout_sweep/cut_model.csv`; figure `paper/jnsm/figures/cutmodel.pdf`. Tests in
`tests/test_jnsm_extensions.py` check the formula against Monte Carlo simulation.
