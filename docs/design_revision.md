# Design: revision study with 2026 baselines and a held-out-generator evaluation

Status: design v1, 2026-12-16. This design follows the Computer Networks rejection (COMNET-D-26-10109: "limited
innovation, contribution not sufficiently demonstrated"). It builds on [`lit_2026.md`](lit_2026.md).

The proposed method (MOSAIC), the held-out attackers, the hypotheses and the compute plan are in
[`prereg_revision.md`](prereg_revision.md).

## 0. What the code shows

- **Generators share one interface, `apply(X, group, level)`.** G1 is `econ.mutation.apply_group`, G2 is
  `robust.gen2.G2.apply` and P is `pcap.pgen.PGen`.
- **P must be applied first.** P is a registry adapter: it only mutates rows whose bit pattern it knows. Applying P
  after G1 or G2 raises `KeyError`.
- **Where defenders are built.**
  - xgb: `robust.defenders.fit_known` and `_fit_aug`, plus `pcap.evaluate.run_seed` for adv_sym_P.
  - lgbm, cat and mlp: `pcap.evaluate_family.build_defenders`.
  - Every model is fitted through `pcap.models.fit` or `feasibility.common.xgb_binary`.
- **Thresholds.** `robust.evaluate.plateau_threshold` sets them on the benign calibration split, which has about
  106,000 rows on Tue/Fri.
- **Runtime of the replication run on Tue/Fri, 10 seeds.**

  | Family | Run time | Cost per defender × generator × seed |
  |---|---|---|
  | xgb | 1867 s | ≈ 10.4 s |
  | lgbm | 2211 s | ≈ 15 s |
  | cat | 1925 s | ≈ 13 s |
  | mlp | 2329 s | ≈ 15.5 s |

- **Generator realism.** The G-vs-P fingerprint AUROC is about 0.985 (`results/pcap/pcap_realism.csv`).
- **Wednesday is a ceiling case.** On Wednesday, check F3 fails for all four families, so held-out gains there will
  be near the ceiling. Wednesday is therefore secondary.

## 1. Baselines

### Common rules

- **Same protocol as our defenders.** Every baseline uses the same splits and seeds, unchanged XGB settings (300
  trees, depth 8, learning rate 0.1, hist), a raw-margin score, and `plateau_threshold` at the clean calibration FPR.
- **Own operating point as well.** Each baseline is also reported at the operating point of its own paper: FPR 1e-2
  for Abbasi, and margin 0 (p = 0.5) for ROBUSTIDS.
- **Held out by construction.** B1–B5 use no generator from G1, G2 or P, so they are held out against all three.
- **Reimplementations, not reproductions.** Every baseline reimplements the mechanism its paper states. None
  reproduces the published numbers, because the datasets differ.
- **Deviations are logged.** The implementer reads the open full texts before coding and records every deviation in
  `docs/baselines_2026.md`. The open full texts are Abbasi (MDPI), ROBUSTIDS (Frontiers) and PS (arXiv 2409.07448 v4).
- **In-distribution sanity check.** Before reading any cross-generator result, each baseline must reproduce a claim
  from its own paper in our setting:
  - B1: zero evasion under G1 and G2.
  - B2: PGD adversarial training restores recall under its own PGD.
  - B3: noise augmentation is about equal to adversarial training on the same perturbation.
  - B5: HAD detects its own surrogate class.

### B1. Monotone certified GBDT (Abbasi et al., Electronics 2026)

New module `pcap/monotone.py`. It defines three feature sets.

- **MONO: features that are non-decreasing under every action** (delay, padding up to the MSS, insertion):
  - Flow Duration; Total Fwd Packets; Total Length of Fwd Packets; Subflow Fwd Packets; Subflow Fwd Bytes.
  - Fwd Packet Length Max; Max Packet Length; Fwd IAT Total; Fwd Header Length; act_data_pkt_fwd; ACK Flag Count.
  - Bwd IAT Total, Mean, Max and Min. These are non-decreasing because the causal shift is cumulative.
- **INVARIANT: features that no action changes.** Server sizes and counts, Init_Win_bytes_*, min_seg_size_forward, and
  the SYN, FIN and RST counts.
- **NONMONO: every other client-dependent feature.** Means, standard deviations, minima and rates; Flow IAT; Fwd IAT
  Mean, Std, Min and Max; Active and Idle; Down/Up Ratio; Fwd Packet Length Min.

The module also provides two functions:
- `abbasi_spec(FEATURES)` keeps MONO ∪ INVARIANT and returns a constraint vector of +1 on MONO and 0 elsewhere.
- `violation_rate(X, Y, mono_idx)` reports the share of mutated states in which some MONO feature decreased.

`pcap/models.py` gains the keyword-only arguments `monotone=None` and `sample_weight=None`. With the defaults, every
model is reproduced bit for bit. The constraint maps onto each library as follows:
- xgb: `monotone_constraints`, through `xgb_binary(seed, **kw)`.
- lgbm: `monotone_constraints`.
- cat: `monotone_constraints`, if the CPU build supports it. If it does not, cat runs without B1 and without MOSAIC's
  monotone part, and the paper reports this.

Families: xgb, lgbm and cat.

Not reproducible here:
- the record reconstruction;
- the TTL shortcut (CICFlowMeter has no TTL feature);
- the original datasets;
- the decoy-connection extension.

Added test: the single-flow assumption of the certificate under P and P2. P splits flows at the 120 s timeout, so
totals can decrease. The violation rate is reported per generator.

### B2. Constraint-projected PGD adversarial training (Abdel-Nabi, ISMSIT 2026; RobustSec)

New module `pcap/pgd.py` with `pgd_attack(net, std, X, ctrl_idx, m=5.0, steps=10, step=log(m)/4, rand_start=True)`.

- **Attack space.** The controllable primitive columns, optimised in log space with log x' − log x ∈ [0, log m]
  (multiplicative and increase-only).
- **Projection after each step, by `project()`:**
  - clip to the box;
  - cap lengths at 1500;
  - round packet counts up to integers;
  - freeze all other columns;
  - recompute the dependent features through `consistency(X0, X)`. These are the rates, Fwd Pkt Len Mean, Avg Fwd
    Segment Size, Fwd IAT Mean, Packet Length Mean and Average Packet Size.

Two defenders use it:
- **mlp_pgd_at.** On-the-fly adversarial training: in each batch, each attack row is replaced by its PGD version with
  probability 0.5.
- **xgb_pgd_at.** xgb trained on clean rows plus PGD copies of 2,000 training attack flows per family. The copies are
  crafted against the base MLP and transferred to xgb.

### B3. ROBUSTIDS random-noise augmentation (Mohamed and Taherdoost, Frontiers in Big Data 2026)

New module `pcap/noise.py` with `noise_mutate(X, rng, regime)`. It has two regimes:
- **Faithful regime ("realizable"):** only Flow Duration, Total Fwd Packets and Total Length of Fwd Packets grow, by
  multipliers drawn from U(1, 1.2). Dependent features are recomputed with `pgd.consistency`. This regime is a
  sensitivity analysis.
- **Budget-matched regime (primary):** every controllable primitive grows by U(1, m), with m drawn from {1.5, 2, 5}.

Two defenders use it:
- **noise_aug:** 2,000 noise-mutated attack copies per family.
- **noise_sym:** the same attack copies plus the same number of noise-mutated benign copies.

Families: xgb uses both defenders. lgbm, cat and mlp use noise_sym only.

### B4. Perturb-ability-score selection and masking (ElShehaby and Matrawy, JISA 2026)

The scores are stored in `configs/ps_cicflowmeter.csv` (feature, PS, source) and follow the definition in arXiv v4.
If that formula cannot be applied exactly, a documented proxy is used instead and labelled "approximation".

Two defenders use them:
- **ps_select:** drop the features whose PS is above the median.
- **ps_mask:** set those features to their training median, at training and test time.

Family: xgb only. The GA wrapper of Alshahrani (Sensors 2026) is not run, because it is infeasible at 10 seeds.

### B5. HAD-style manipulable-feature contrastive defence (Yang et al., TIFS 2026)

New module `pcap/had.py`.

- **Evasion potential.** EP_j is the variance of the log-change of feature j under budget-matched `noise_mutate`, on
  5,000 training rows. "High-EP" features are those whose EP is above the median among the non-invariant features.
- **Surrogate class.** Malicious training flows with their high-EP features perturbed by noise, 2,000 per family.

Two defenders use them:
- **mlp_had:**
  - an encoder of 256, 128 and 64 units, a 32-dimensional projection head and a classification head;
  - loss = BCE(alert) + 0.5 × SupCon (τ = 0.1) over three classes (benign, malicious and surrogate);
  - a class-balanced batch sampler with at least 128 rows per class;
  - alert score = logit of P(malicious ∪ surrogate);
  - training budget: 30 epochs, patience 3.
- **xgb_had:** a three-class `multi:softprob` model, with score = logit(1 − P(benign)).

Only the abstract was read, so the paper's hierarchical architecture and its own definition of EP are not reproduced.

### B6. Symmetric union of the training generators

`adv_sym_T` for T in {G1G2, G1P, G2P}. Half the copies come from each generator in T, for attack and benign traffic,
with the same total count. This is the direct union competitor: MOSAIC must beat it in every fold.

## 5. Implementation plan

### Reproducibility rules

- New outputs go under `results/revision/<dataset>/<family>/`.
- Existing results directories are never written.
- Existing functions gain only keyword arguments, and their defaults keep the current behaviour.

### Tasks

| # | Task |
|---|---|
| T0 | Commit `docs/prereg_revision.md` before any run on seeds 0–9. |
| T1 | Add `xgb_binary(seed, **kw)`, and `fit(..., monotone=None, sample_weight=None, mono_penalty=0.0)` in `pcap/models.py`. Tests: (a) the default outputs equal today's outputs; (b) raising any MONO column never lowers the score, for xgb, lgbm and cat. |
| T2 | Add `pcap/monotone.py`. Test: the violation rate under G1 and G2 is exactly 0 over 2,000 cached rows × 21 budgets. Any feature that fails moves to NONMONO, and the move is logged. |
| T3 | Add `pcap/pgen2.py` with `PGen2`. Tests: mutations are increase-only; the same k as P; total added delay = (m−1)·I; added bytes within 5% of P's; a registry round trip with `strong_attack`. |
| T4 | Add `pcap/noise.py`, `pcap/pgd.py` and `pcap/had.py`. Tests: the projection invariants and the `consistency` identities. |
| T5 | Add `pcap/baselines2026.py` and `configs/ps_cicflowmeter.csv`. For B6, generalise the G1G2 block of `evaluate_family.build_defenders` into `adv_sym(gens_T)`. |
| T6 | Add `pcap/mosaic.py`: `greedy_copies` (cached per seed), `build_mosaic(family, T, ablate=set())`, `inner_val_mono_rule` and `mutation_aware_threshold`. |
| T7 | Add `pcap/heldout.py` with `uap_search` and `uap_eval` (HA2), and optionally `hardlabel_random` (HA3). |
| T8 | Add `pcap/evaluate_rev.run_seed_rev`, which generalises `run_seed_family`. It supports a threshold mode per defender, the generators {G1, G2, P, P2}, a generator subset per defender, UAP rows, mutated-benign rows (P2 included), MONO-violation rows and TreeSHAP rows. Extend `_reset` to cover `PGen2`. |
| T9 | Add `pcap/revision.py` (the CLI, with `--seed-start` and `--merge-parts`) and `pcap/report_rev.py`. The report covers the headline, per-fold E1, the fixed-sequence tests and the ablations, and is written to `results/revision/SUMMARY.md`. |
| T10 | Regression: the existing tests must pass, and `python -I -m idsbench.pcap.report` must regenerate `results/replication/SUMMARY.md` unchanged. |

### Commands

```
python -I -m idsbench.pcap.revision --dataset pcap2017 --model xgb --set full --pilot
python -I -m idsbench.pcap.revision --dataset pcap2017 --model xgb  --set full    --seeds 10
python -I -m idsbench.pcap.revision --dataset pcap2017 --model mlp  --set reduced --seeds 10
python -I -m idsbench.pcap.revision --dataset pcap2017 --model lgbm --set reduced --seeds 10
python -I -m idsbench.pcap.revision --dataset pcap2017 --model cat  --set reduced --seeds 10
python -I -m idsbench.pcap.revision --dataset cicids2017_wed --model xgb --set full --seeds 10
python -I -m idsbench.pcap.report_rev
```

## 6. Paper restructuring (target about 30 pages)

### Title

- **Option A (if H1 holds):** "Robust to Which Attacker? Held-Out-Generator Evaluation of 2026 NIDS Defences and a
  Monotone, Mutation-Calibrated Detector".
- **Option B (if H1 fails):** "Robust to Which Attacker? Held-Out-Generator Evaluation of Client-Side Evasion Defences
  for ML Network Intrusion Detection".

### Contributions

1. **A protocol and a benchmark.**
   - A leave-one-generator-out evaluation across feature and packet space, plus two attackers that no defender saw.
   - Mutated-benign FPR at a strict, resolvable FPR of 1e-3.
   - A separability and resolution precondition for datasets.
   - Applied to five reimplemented 2026 defences on CIC-IDS2017 packet captures, with four model families.
2. **MOSAIC.** Monotone constraints, worst-of-mixture symmetric augmentation, and a threshold calibrated on mutated
   benign traffic. It is reported with ablations and a union control in every fold.
3. **Findings.**
   - Which 2026 robustness claims survive held-out generators and a strict FPR.
   - When the monotone certificate breaks at packet level.
   - Whether the mutation fingerprint also appears in contrastive and random-noise defences.

### Related-work comparison table

The rows are the 2026 papers; columns follow `lit_2026.md`. Planned rows:

| Paper | Role in this study |
|---|---|
| Abbasi et al. (Electronics 2026) | baseline B1 |
| ROBUSTIDS (Mohamed and Taherdoost, Frontiers in Big Data 2026) | baseline B3 |
| Abdel-Nabi (ISMSIT 2026) | baseline B2 |
| ElShehaby and Matrawy (JISA 2026) | baseline B4 |
| HAD (Yang et al., TIFS 2026) | baseline B5 |
| FlowUAP (TIFS 2026) | held-out attacker HA2 |
| NetMasquerade (NDSS 2026) | cited |
| Verkerken et al. (AsiaCCS 2026) | cited |
| Le et al. (Sensors 2026) | cited |
| Alshammari (Mathematics 2026) | cited |
| This paper | — |

### Position statement

> 2026 defences for ML-NIDS are validated against the perturbation process used to build them, on clean benign
> traffic, at loose thresholds. For a detector that a client can evade, a robustness claim means something only when
> the attacker's generator is held out from training, false alarms are counted on benign traffic mutated in the same
> way, and the operating point is strict and resolvable.

### Cuts (from about 50 to about 30 pages)

- **Remove:**
  - the Stackelberg cost lens: Section 4.5, Section 2.5 and its paragraph in the introduction;
  - contribution C5 (the reconciliation with Zaro), keeping one sentence in the Discussion.
- **Shorten:**
  - the feature-space study to one paragraph and one table;
  - the screening to one table and one paragraph;
  - the realism section to the fingerprint table.
- **Move to an appendix or supplement:**
  - the G2 equations;
  - the per-source screening details.

### Claims pre-empted by 2026 work

- **C2.** ROBUSTIDS already measures perturbed-benign false alarms, with random noise. We extend this to
  generator-matched mutation at FPR 1e-3, re-extracted from packets, across four model families, and we rerun their
  noise control as B3.
- **Robust feature sets.** Present them as a measured contrast with B1 (Abbasi) and B4 (PS), not as a new idea.
- **C3 (cross-generator gap).** Narrow it: Abbasi shows that adversarial training transfers poorly across budgets; we
  test transfer across generators. Qualify "not reported" by naming the 44 verified records we screened.
- **References.**
  - Label Zaro and Domico as preprints.
  - Cite Wolf et al. (Computer Networks 2026) and Verkerken et al. (AsiaCCS 2026).
