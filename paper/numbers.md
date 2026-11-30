# Numbers in the paper and their sources

All values were recomputed from the CSV files in `results/` on 2026-11-29 unless marked "summary". Recomputation used pandas: per-seed rows averaged over seeds; bootstrap intervals are 5,000 resamples over seeds (percentile). Where a number appears only in a SUMMARY file, that is stated. Paths are relative to the repository root.

## Packet level (`results/pcap/`)

| Paper location | Value(s) | Source and method |
|---|---|---|
| Table 2 (headline), all rows | clean, worst G1, worst G2, worst P | `pcap_headline.csv`, variant `all`, mean over 10 seeds (macro over 5 families per seed). Recomputed to 3 decimals. |
| Table 2, xgb worst P CI | 0.177 [0.175, 0.179] | `pcap_headline.csv`, bootstrap over seeds (matches the SUMMARY) |
| Table 2, mutated-benign FPR (P) | 0.00141 [0.00116, 0.00172] xgb; 0.00407 adv_naive; 0.00055 adv_sym_G1; 0.00058 adv_sym_G1G2; 0.00300 adv_sym_P; 0.00000 xgb_robust | `pcap_mutben_seeds.csv`, column `seed_mean`, bootstrap CI |
| Table 2, seeds above xgb | 10, 1, 0, 10, 0 | `pcap_mutben_seeds.csv`, `seeds_above_xgb` |
| Section 4.1, FPR ratio "2.9 times" | 0.00407 / 0.00141 = 2.89 | derived |
| Section 4.1, oracle FPR excess "2.9 times clean" | 0.00300 / 0.00103 = 2.91 | `pcap_mutben_seeds.csv` (clean row for adv_sym_P, 0.00103) |
| Section 4.1, per-family xgb worst P | FTP 0.000, SSH 0.000, Bot 0.004, DDoS 0.022, PortScan 0.860 | `pcap_per_family.csv` (model xgb, column worst_P) |
| Section 4.1, macro curves | xgb G1 0.406 / 0.347 / 0.109; G2 0.390 / 0.292 / 0.088; P 0.686 / 0.464 / 0.177; adv_sym_G1G2 P 0.938 / 0.878 / 0.489 at m = 1.5 / 2 / 5 | `pcap_curves.csv`, macro over the 5 families of `worst_recall_mean` |
| Section 4.1, per-family G1 at m = 1.5 | Bot 0.056, DDoS 0.018, FTP 0.078, PortScan 0.900, SSH 0.977 | `pcap_curves.csv` (xgb, G1) |
| Section 4.1, xgb_robust | 5 seeds with threshold inf; seeds 3, 4 zero recall; seeds 1, 6, 8 with about 1.0 on FTP/SSH/Bot, about 0.1 PortScan, 0 DDoS; 7 of 10 seeds with worst P equal clean (others within 0.001); 15-16 columns remain, 8 constant | `pcap_xgb_robust.csv`, `pcap_headline.csv`, `pcap_xgb_robust_columns.csv` (summary table) |
| Section 4.1, label/population table | xgb 0.968 / 0.177, 0.941 / 0.146, 0.998 / 0.306; adv_naive 0.270, 0.451, 0.504; adv_sym_G1G2 0.489, 0.418, 0.738; adv_sym_G1 P 0.242, 0.438, 0.512 (not shown) | `pcap_headline.csv` in `results/pcap/`, `all_flows/` and `drop_ambiguous/` (variant `all`) |
| Section 4.1, DDoS ambiguity | 20,716 of 85,295 (24.3%); clean DDoS recall xgb 0.861 primary, 0.998 dropped; 79.7% full FIN-FIN close vs 0.5% | summary (`pcap/SUMMARY.md`, section 6, labels); DDoS counts from `pcap_population.csv` |
| Table 1, population | 529,098; 2,979; 3,973; 738; 85,295; 1,170 | `pcap_population.csv` and `pcap_dedup.csv` |
| Table 1, duplicate share | benign 0.070, PortScan 0.005, others 0.000 | `pcap_dedup.csv` (`duplicate_share`) |
| Section 3.3, PortScan 0.74% | 1,170 / 158,822 = 0.74% | population and summary flow counts |
| Section 3.3, extractor agreement | 30 of 76 features | summary (`pcap/SUMMARY.md` section 2; from the extractor validation CSVs) |
| Section 3.3, attack match rates | 99.7% Friday, 91.5% Tuesday; shift +3.0 h | summary (section 6 deviations), `build_*.json` |
| Section 3.3, Tue/Fri file sizes and SHA-256 | 11.0 GB, 8.8 GB | `pcap/SUMMARY.md` section 1 (bytes 11,048,283,608 and 8,839,309,056) |
| Section 4.1, timing check | 0.783, 0.782, 0.751 | `pcap_timing_check.csv` (`mean_added_over_expected`) |
| Section 4.1, timeout re-split | 3.76% (1,211,141 of 32,219,434) | `pcap_resplit.csv` (sum over seeds of counts) |
| Section 4.1, timeout cut benign 14.4%, attack 3.3% at m=5 | 14.4%: cache decomposition; 3.3%: cache | summary (cache-based, not in CSVs; flagged as such in the text where needed) |
| Section 4.2, fingerprint AUROC | P vs clean 0.904; G1 vs P 0.983; G2 vs P 0.984; G1 vs clean 0.994; G2 vs clean 0.987 | `pcap_realism.csv`, mean over 10 seeds |
| Section 4.2, unchanged rows 17.8%, changed-row AUROC 0.970 | cache one-off check | summary (cache), flagged in text |
| Table 4 (realism), relative errors | G1 count 0.61, length 0.22, timing 0.39; G2 count 0.29, length 0.45, timing 0.27 | `pcap_relerr.csv`: median over budgets per feature, mean over features in group, mean over seeds (recomputed) |

## Feature space (`results/robust/`)

| Paper location | Value(s) | Source and method |
|---|---|---|
| Table 5 (feature headline) | clean, worst G1, worst G2, mut.-benign FPR G1/G2, realised FPR, both datasets, all 7 models | `robust_headline.csv`, variant `all`, mean over seeds (recomputed; rounded to 3 decimals, 4 for the smaller FPR values) |
| Table 5 xgb_robust 2017 worst | 0.556 | recomputed (0.5562) |
| Section 4.2, CIs for xgb CIC-2017 | clean 0.993 [0.991, 0.994]; worst G1 0.695 [0.663, 0.729]; worst G2 0.447 [0.425, 0.470] | recomputed bootstrap |
| Section 4.2, no-Infiltration 2018 xgb worst | 0.349 (G1), 0.345 (G2) | summary (`robust/SUMMARY.md`, Infiltration-free table); not recomputed from CSV |
| Section 4.2, no-Infiltration xgb_robust 0.949 vs xgb 0.999 | | summary (Infiltration-free table) |
| Section 4.2, Fingerprint AUROC feature space | 2017: G1 0.984, G2 0.978; 2018: G1 0.990, G2 0.989; cross G1 vs G2 0.990 (2017), 0.993 (2018) | `robust_fingerprint.csv` (rows with group `all` and the cross_auroc column); summary |
| Figure 3 and text, macro curves | xgb CIC-2017 G1 0.962 / 0.887 / 0.695; G2 0.691 / 0.595 / 0.447; CSE-2018 G1 0.795 / 0.577 / 0.285; G2 0.806 / 0.578 / 0.282 | `robust_curves.csv`, macro over families of `worst_recall`, mean over seeds |
| Section 4.2, per-family first-below-0.5 | G2 WebAttack 0.108 at 1.5; G2 Bot 0.500 and G2 BruteForce 0.441 at 2; G1 BruteForce 0.411 at 5; CSE G1 BruteForce 0.002 at 2; CSE G2 Bot 0.309 at 2 | `robust_curves.csv` (values); `robust_curves_first_below_half.csv` (locations) |
| Section 4.2, G1 at 1.5 minimum 0.895 | Bot 0.895 | `robust_curves.csv` |
| Section 4.2, L-inf medians | G1 timing 0.083, 0.161, 0.384 (2017); 0.097, 0.184, 0.426 (2018); G1 count 0.452 at 1.5; G2 timing 1.982 at 1.5; G1 length 0.192 at 1.5 | `robust_linf.csv` (median column) |
| Table 6 (RQ2) | 2017 realised cal FPR 1.64e-4 both; ref 0.556 [0.542, 0.571]; xgb matched 0.937 [0.926, 0.948]. 2018 9.53e-4 both; ref 0.776 [0.775, 0.777]; xgb matched 0.824 [0.823, 0.825] | `robust_rq2_matched.csv` at fpr 0.001, bootstrap over seeds (recomputed) |
| Section 4.2, RQ2 at nominal 1e-2 | 2017 0.895 vs 0.998; 2018 0.807 vs 0.854 | `robust_rq2_matched.csv` at fpr 0.01 (recomputed) |
| Section 4.2, mutated-benign FPR, adv_naive_G1 | 2017: 0.0182 (G1), 0.0141 (G2); 2018: 0.330 (G1), 0.120 (G2) | `robust_headline.csv` (recomputed) |
| Section 4.2, factors 18, 14, 330, 120 | 0.0182/0.001, 0.0141/0.001, 0.330/0.001, 0.120/0.001 | derived. **The outline said "9-330 times nominal"; the lower bound computed from the CSV is 14 (G2, CIC-IDS2017). The text uses 14 to 330.** |
| Section 4.2, adv_sym_G1 mut-benign | 0.0023 (G1, 2017), 0.0164 (G1, 2018), 0.0074 (G2, 2018) | `robust_headline.csv` |
| Section 4.2, adv_sym_G1G2 mut-benign 2018 | 0.0169 (G1), 0.0162 (G2) | `robust_headline.csv` |
| Section 4.2, cross-generator gap and paired test | gap 0.248 (adv_sym_G1), 0.161 (adv_sym_G1G2); worst G2 0.804 vs 0.720, diff -0.084, Holm 0.008 | gap recomputed from `robust_headline.csv`; test from `robust_stats.csv` (p_holm) |
| Section 4.2, xgb_robust mut-benign | 0.0001 (2017), 0.0010 (2018) | `robust_headline.csv` |

## Cost lens (`results/robust/game/` and `results/econ/`)

| Paper location | Value(s) | Source and method |
|---|---|---|
| Table 7 (equilibrium, lam=1, rho=0) | CIC-2017 xgb_robust 10/10, mean loss 10,450.5; FPR upper edge 10/10; B closed form 10/10; abstain 10/10. CSE-2018 adv_sym_G1 5, adv_sym_G1G2 5, mean loss 45,773.5; FPR 5e-4 10/10; B upper edge 10/10; reuse 10/10 | `game_equilibrium.csv` filtered to `setting == "lam=1,rho=0"`, recomputed. CI values from the robust game summary (bootstrap over seeds). |
| Section 4.3, rho sensitivity | CSE-2018 rho 0.1: loss 47,222.0, xgb 8 seeds (adv_sym_G1 1, fusion 1); rho 0.2: 47,299.7, xgb 9 seeds; CIC-2017 unchanged | `game_rho_sensitivity.csv`, filtered to lam=1 (recomputed) |
| Section 4.3, reference parameters | V=1000, P=2000, L=1000, w=0.5, cB=2, kM=100, kN=3000, pi=0.5, N_benign=1e6, N_attack=50 | `robust/game/SUMMARY_GAME.md` header |
| Section 4.3, round-3 Kendall tau | 0.928 [0.885, 0.949] (CIC-2017), 0.874 [0.834, 0.907] (CIC-2018) | `econ/x2.csv`, `kendall_tau_mean`, CI columns (recomputed) |
| Section 4.3, round-3 xgb_adv fingerprint | 0.66 (length x5), 0.0014 xgb, CSE-2018 seed 0 | `econ/OPEN_ISSUES.md` (table, summary-level, the source table is in that file) |
| Section 4.3, round-3 loss rows | xgb 786.2, xgb_adv 633.7 on CIC-2017; xgb 47,723.4, xgb_adv 46,363.5 on CIC-2018 | `econ/x2.csv` |

## Other statements

| Statement | Source |
|---|---|
| Zaro's detection 90.9 to 99.7% at 1% FPR; leave-one-attack-out XGB 0.402 | `docs/lit_review_adversarial_nids.md` addendum (read in full by the authors of that file); not a CSV |
| Domico et al. alert inflation FPR 0.09-0.24 | lit review (summary-level). Not used in the text as a number. |
| XGBoost settings: 300 trees, depth 8, learning rate 0.1, hist, logloss, seeded | `src/idsbench/feasibility/common.py` (`xgb_binary`) |
| Split 60/20/20 benign, 70/30 attack, 10 seeds, 1,000 E4 flows (feature), 300 (packet), 2,000 augmentation copies | `src/idsbench/robust/run_all.py` config, `robust_run.json`, `pcap_run.json` |
| Packet run analysis time about 96 min | `pcap_run.json` runtime_s = 5745.3 |
| Feature-space run about 199 min | `robust_run.json` minutes = 199.14. **The robust SUMMARY deviations section says 232.6 min, which conflicts with the run file; the paper uses 199.** |

## Discrepancies found while recomputing

1. **Multiplier vs Zaro (outline wording).** The outline says "x1.5 agrees with Zaro; x2 and x5 collapse". On CIC-2017 the G1 worst case at x1.5 agrees, but under G2 WebAttack is at 0.108 at x1.5. On packets the G1 macro is already 0.406 at x1.5 (three families below 0.1). The text reports this and does not use the outline wording.
2. **Mutated-benign FPR lower bound.** Outline says 9-330 times nominal. CSV gives 14 (G2, CIC-2017). Text uses 14.
3. **xgb_robust "worst = clean".** Holds on 7 of 10 seeds (packets); differs within 0.001 on the others. Text says so.
4. **Packet relative-error caption.** The SUMMARY table reports count/length/timing for G1 and G2 only; the "none" group is excluded in the paper table.
5. **Round-3 "Kendall close to cost-optimal".** Uses the round-3 model set including xgb_adv, which the OPEN_ISSUES review says is largely a fingerprint. The paper gives it as secondary with that caveat.
6. **Feature-space runtime.** See above.

## Revision 2 additions (peer review)

All values below were recomputed from the CSVs named, on 2026-11-29, unless marked "summary".

| Paper location | Value | Source and method |
|---|---|---|
| Abstract, C2, Discussion: ratio of naive to xgb on P-mutated benign | mean 0.00407 / 0.00141 = 2.9; per seed 4.11, 5.38, 1.61, 1.56, 1.73, 2.06, 2.74, 3.74, 4.88, 4.00 (range 1.6 to 5.4) | `pcap/pcap_mutben.csv`: rows with `mode == random` and `generator == P`, `fpr_xgb_0.001` and `fpr_adv_naive_G1_0.001`, per-seed means over budget rows |
| C2: G1 and G2 mutated ratio 10.5 | 0.01266 / 0.00120 = 10.5; 0.00263 / 0.00025 = 10.5 | `pcap/pcap_mutben_seeds.csv` (seed_mean) |
| Table 3 (mutben per generator) | all 15 cells, CI, seeds above xgb, Wilcoxon p | `pcap/pcap_mutben_seeds.csv` (seed_mean, boot CI, seeds_above_xgb, p_wilcoxon_vs_xgb) |
| Section 4.1, adv_sym_P above xgb on 9 seeds (G1) and 10 (G2) | 9 of 10; 10 of 10 | `pcap_mutben_seeds.csv` |
| Section 4.1, adv_sym_G1G2 under G2 0.00161 vs xgb 0.00025, 10 of 10 | | `pcap_mutben_seeds.csv` |
| Table 5 (packet per family) | xgb: FTP 0.000/0.000/0.000; SSH 0.040/0.003/0.000; Bot 0.049/0.003/0.004; DDoS 0.000/0.000/0.022; PortScan 0.457/0.435/0.860. adv_sym_G1G2: FTP 0.981/0.994/0.013; SSH 0.986/0.985/0.009; Bot 0.959/0.910/0.876; DDoS 0.793/0.792/0.613; PortScan 0.969/0.965/0.933 | `pcap/pcap_per_family.csv` (variant all, FPR 1e-3) |
| Packet test sizes | Bot 222; DDoS, FTP, PortScan, SSH 300 | `pcap/pcap_e4.csv`, `n_flows` by family (min = max within family) |
| Packet benign re-split shares | 9.4, 11.6, 15.2% (benign), 0.03, 0.08, 3.3% (attack) | summary (`pcap/summary_text.md`, cache-based); not in CSVs |
| Packet realism AUROCs | 10-seed means, as before | `pcap/pcap_realism.csv` (10 seeds) |
| Feature fingerprint: seed 0 only; fingerprint classifier 200 trees, depth 6, on one half, tested on other half, 20,000 benign training rows | | code: `src/idsbench/robust/fingerprint.py` (`_auc_fit`, `fingerprint_rows`), `robust/run_all.py` (`_fingerprint_dataset` uses `cfg.seeds[0]`) |
| Fingerprint row sampling | single group: multiplier drawn per row from {1.5, 2, 5}; all groups: one of 21 budgets per row | code: `_per_row_group`, and the `g == "all"` branch of `fingerprint_rows` |
| Packet length rule | per packet, uniform between its size and min(MSS, m × size) | code: `pcap/pgen.py::_op_length` |
| Packet count rule | TCP handshake gated (client SYN and server SYN-ACK), at least 3 packets, span >= 2 s; inserts pure ACKs between third packet and last packet; UDP never gets count insertions | code: `pcap/pgen.py::_op_count` (`first_syn`, `hs`, `span >= 2.0`) |
| Table 8 (feature per family), all budgets | CIC-2017 xgb G1/G2: Bot 0.566/0.338; BruteForce 0.411/0.044; DDoS 0.708/0.654; DoS 0.932/0.944; PortScan 0.636/0.632; WebAttack 0.920/0.068. adv_sym_G1G2: Bot 0.844/0.750; BruteForce 0.996/0.997; DDoS 0.998/0.978; DoS 0.978/0.978; PortScan 0.993/0.987; WebAttack 0.983/0.134. CSE-2018 xgb G1/G2: Bot 0.012/0.032; BruteForce 0.002/0.002; DDoS 0.554/0.517; DoS 0.828/0.828; Infiltration 0.027/0.030. adv_sym_G1G2: Bot 0.990/0.990; BruteForce 1.000/1.000; DDoS 0.950/0.958; DoS 0.993/0.996; Infiltration 0.081/0.092 | `robust/robust_e4.csv.gz`, fpr 0.001, min over attackers and budgets per (seed, family), mean over seeds (recomputed). Check: macro over the six CIC-2017 families reproduces xgb G1 0.695 |
| WebAttack, adv_sym_G1G2, G2, m = 1.5 | 0.136 | `robust_e4.csv.gz`, multiplier 1.5 only |
| Feature test sizes | CIC-2017: Bot 420, BruteForce/DDoS/DoS 1,000, PortScan 555, WebAttack 643; CSE-2018: all 1,000 | `robust/robust_clean.csv` (`n_family_test`) and `robust_e4.csv.gz` (`n_flows`) |
| iForest macro recall, known scenario | FPR 1e-3: 0.0000 (2017), 0.0003 (2018); FPR 1e-2: 0.0411 [0.0291, 0.0546] (2017), 0.0038 [0.0035, 0.0041] (2018) | `robust/robust_clean.csv`, model iforest, kind known, mean over families, mean over seeds |
| iForest AUROC macro | 0.7137 (2017), 0.6337 (2018) | `robust_clean.csv` (`auroc`, mean over families, mean over seeds) |
| Realised test FPR at nominal 1e-2 | xgb 0.01012 (2017), 0.01011 (2018); xgb_robust 0.00670 (2017), 0.00989 (2018) | `robust/robust_thresholds.csv` (fpr 0.01) |
| Worst-case recall at nominal 1e-2 | 2017: xgb G1 0.975, G2 0.814; xgb_robust 0.895 both; adv_sym_G1G2 G1 0.998, G2 0.939. 2018: xgb 0.315 / 0.304; xgb_robust 0.807 both; adv_sym_G1G2 0.825 / 0.828 | `robust/robust_e4.csv.gz` (fpr 0.01, min over attackers and budgets per family and seed, macro over families, mean over seeds) |
| Game alert volume and capacity at equilibrium (2017) | eq_A mean 6,746 (xgb_robust); eq_B mean 3,539 | `robust/game/game_equilibrium.csv`, setting lam=1,rho=0 |
| Implied alert volume for xgb at 1e-2 | A = 0.01012 × 10^6 + 50 ≈ 10,170; min(1, B/A) ≈ 0.52 (xgb_robust), ≈ 0.35 (xgb, using the same B) | derived; a calculation, not a game solve |
| xgb_robust realised FPR as "very low" | 0.0067 at 1e-2 on CIC-2017 is 34% below xgb, not "very low"; the claim is restated as an alert-volume effect | derived |
| Zaro 90th percentile, G1 timing | m = 2: 0.187 (2017), 0.231 (2018) | `robust/robust_linf.csv` (linf_p90) |
| Matched gap | 0.937 − 0.556 = 0.381 | `robust_rq2_matched.csv` (fpr 0.001), recomputed |
| Holm 1979 | JSTOR URL returns a bot-challenge page (not resolvable with curl); Crossref has no record; metadata from coordinator | see refs_verification.md |
| SaTML DOI | 10.1109/SaTML54575.2023.00031, pages 339–364 | Crossref (confirmed authors and title) |

## Revision 3 additions (review findings)

Recomputed on 2026-11-30 with `python -I` from the CSVs named. "Mean over seeds" is the mean of per-seed values. Where a family's defender is prefixed (for example `cat_adv_sym_P`), the unprefixed name is the XGBoost one.

| Paper location | Value | Source and method |
|---|---|---|
| Abstract, C3, Conclusion, Section 4.2 (Wednesday, second half of the cross-generator check): worst G1 of the packet oracle `adv_sym_P` | mean over seeds: xgb 0.966, cat 0.948, lgbm 0.976, mlp 0.785; range 0.785 to 0.976 | `results/pcap_cicids2017_wed/pcap_headline.csv` (xgb) and `cat/`, `lgbm/`, `mlp/pcap_headline.csv`; column `worst_G1`, variant `all` |
| Abstract, Section 4.2 (Wednesday): mutated-benign FPR on P of `adv_sym_G1G2` over the base model | ratio of seed means: xgb 1.54, cat 1.24, lgbm 1.36, mlp 1.21; range 1.21 to 1.54 | same files; column `mutben_fpr_P`, ratio of the two means (not the mean of per-seed ratios, which gives 1.42 to 1.75) |
| Section 4.2 (Wednesday), realised test FPR at the threshold | range of seed means over the 16 non-robust defenders present in all four families: 0.000848 (mlp) to 0.000917 (xgb `adv_naive_G1`), i.e. 0.00085 to 0.00092. `adv_sym_G1` (XGBoost only) and `xgb_robust` are excluded | same files; column `fpr_test_realised` |
| Abstract, Intro, Conclusion, cover letter (Tuesday and Friday): base models | xgb clean 0.968, worst P 0.177; lgbm worst P 0.206, cat 0.194, mlp 0.241 (0.19 to 0.24 for the three other families); `adv_sym_G1G2` worst G1/G2 mean 0.937/0.929 (0.93), worst P 0.489 (0.49); `adv_sym_P` worst P 0.834 (0.83), worst G1 0.463 (0.46) | `results/pcap/pcap_headline.csv` and `lgbm/`, `cat/`, `mlp/pcap_headline.csv`; columns `clean_recall`, `worst_P`, `worst_G1`, `worst_G2`, variant `all` |
| Section 4.2 Wednesday S4 (3 seeds), table and text | macro clean recall at FPR 1e-3: xgb 0.9952 (0.995), xgb_robust 0.2589 (0.259); ratio 0.260 | `results/screen/cicids2017_wed/s4/pcap_clean.csv` (rows with fpr 0.001, mean over the four families per seed, then mean over seeds); `results/screen/cicids2017_wed/s4.json` (ratio 0.2601) |
| Footnote, Section 4.2 Wednesday: 10-seed run | xgb_robust 0.2631 (0.263); xgb 0.9962 | `results/pcap_cicids2017_wed/pcap_clean.csv`, same method, fpr 0.001 |
| Section 4.2 Wednesday, ratio at FPR 1e-2 (10 seeds) | xgb 0.9998, xgb_robust 0.7406; ratio 0.74 | `results/pcap_cicids2017_wed/pcap_clean.csv`, fpr 0.01 |
| Screening table, CTU-13 ratio at FPR 1e-2 (3 seeds, labelled) | xgb 0.9981, xgb_robust 0.9348; ratio 0.937 | `results/screen/ctu13/s4/pcap_clean.csv`, fpr 0.01, mean over seeds |
| Section 4.2 CTU-13, ratio at FPR 1e-3 (3 seeds, S4 verdict) | xgb 0.6598, xgb_robust 0.2287; ratio 0.347 | `results/screen/ctu13/s4/pcap_clean.csv` (fpr 0.001); `results/screen/ctu13/s4.json` (ratio 0.34663) |
| Section 4.2 CTU-13, 10-seed diagnostic run (after the S4 verdict) | at FPR 1e-3, xgb mean 0.818 (per seed 0.000 to 0.996), xgb_robust mean 0.297 (0.000 to 0.581); at FPR 1e-2, xgb 0.9981, xgb_robust 0.9122, ratio 0.91 | `results/pcap_ctu13/pcap_clean.csv`, same method |
| Section 4.2 CTU-13, calibration FPR | 0.000394 = 1 / 2537 benign test flows; seed 0, xgb `fpr_cal_realised` | `results/pcap_ctu13/pcap_thresholds.csv` (seed 0, model xgb, column `fpr_cal_realised`; `n_benign_test` = 2537) |
| Discussion, TON_IoT XSS S4 ratio | xgb 0.9999, xgb_robust 0.9978; ratio 0.998 (3 seeds) | `results/screen/toniot/s4.json` (ratio 0.99791) |
| Section 3 (datasets), CIC-IDS2017 unambiguous-label rule, Heartbleed | Heartbleed is an excluded label on Wednesday; flows with mixed candidate labels are dropped | code: `src/idsbench/pcap/label_cic2017.py` (module docstring) and `label.py` (`assign_labels`, ambiguous = -2); deviation 3 in `results/screen/SUMMARY.md` |
| Section 3 (datasets), behaviour classes | Hulk and GoldenEye as web attacks; Infiltration as C2 | `results/screen/SUMMARY.md`, family table (kinds); deviation 10 |
| Section 3 (datasets), S4 size | 300 E4 flows and 300 augmentation copies per seed | code: `src/idsbench/pcap/replicate.py` (`REDUCED_E4_FLOWS = 300`) and `screen.py` (augmentation argument 300); deviation 11 |
| Section 3 (datasets), S2 design value | design note states 300 | `docs/design_pcap3.md`, line 71 (S2) |
| Section 3, CTU-13 scenario numbers | captures 46, 48, 52, 53 = scenarios 5 (Virut), 7 (Sogou), 11 (RBot), 12 (NSIS.ay) | capture naming in `results/screen/ctu13/` (CTU-Malware-Capture-Botnet-N); scenario N = capture N + 41 |
| Cover letter: screening count | 6 new sources: 1 passes, 2 inconclusive, 3 fail; with CSE-CIC-IDS2018 and CIC-IoT2023, 7 of 8 give no interpretable test | `results/screen/SUMMARY.md` (decisions table); `results/pcap2018/SUMMARY.md`; `results/pcapiot/SUMMARY.md` |
