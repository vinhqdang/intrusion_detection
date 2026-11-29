# Paper blueprint (configuration confirmed 2026-11-29)

**Configuration**
- Target: Computers & Security (Elsevier).
- Format: LaTeX `elsarticle` (`preprint,12pt` or `review`), numeric citations (`elsarticle-num`), compiled with pdflatex and
  bibtex.
- Length: about 9,000–10,000 words in the body, 5–7 tables, 3–4 figures.
- Abstract in English only (about 250 words) and 6 keywords.
- **Exactly 6 numbered sections**, the user's decision. No AI-use statement (author's standing instruction).
- Author: Quang-Vinh Dang, British University Vietnam, Hung Yen, Vietnam, vinh.dq4@buv.edu.vn,
  ORCID 0000-0002-3877-8024.

**Working title:** *Robustness Is Generator-Specific: Client-Side Evasion, Mutation Fingerprints, and Cross-Generator
Evaluation of Machine-Learning Network Intrusion Detectors*

## Thesis

Adversarial robustness claims for flow-based ML-NIDS are only as good as the mutation generator used to obtain and to
test them.

We evaluate under a strict, realistic threat: an attacker who controls only the client end of a connection and can
only delay packets, pad payload, or add packets. Under this threat:
1. standard detectors collapse, both in feature space and on real packets;
2. naive attack-only adversarial training learns a *mutation fingerprint*, which shows up as false alarms on mutated
   benign traffic;
3. symmetric augmentation removes the fingerprint but not the generator dependence;
4. robustness obtained with any one generator does not transfer to another generator. That includes the
   packet-level generator.

We therefore propose an evaluation protocol: a mutated-benign FPR control plus cross-generator held-out testing.
Every robustness claim should report both.

## Contributions (wording rules: never "first" or "novel"; "to our knowledge" only for C2/C3)

- **C1. Threat model and three generators.** A client-side-only threat model, instantiated by three independent
  mutation generators:
  - G1: proportional, feature space;
  - G2: additive and coupled, feature space;
  - P: packet level, on raw CIC-IDS2017 captures, with causal timing and re-extraction.

  P comes with a CICFlowMeter-style extractor and a label join to the CIC flow table.
- **C2. Mutated-benign FPR control.** Naive adversarial training raises the FPR on mutated benign traffic: about 9–330×
  nominal in feature space, and about 3× xgb on packets (10/10 seeds). Prior AT-for-NIDS work measures false alarms
  only on unmutated benign data.
- **C3. Cross-generator protocol.**
  - In feature space: a model trained with G1+G2 reaches about 0.93 worst-case recall under G1/G2, but 0.49 under P.
  - The packet-level oracle reaches 0.83 under P but 0.46 under G1.
  - Feature-space generators are far from P (fingerprint AUROC G vs P ≈ 0.98).
- **C4. Budget-resolved reconciliation.** Small budgets (×1.5) agree with the high robustness reported by Zaro (2026);
  larger, still cheap, budgets produce the collapse. We also show that removing client-controllable features costs a
  lot of clean recall, and on packets leaves no behavioural feature set at all.
- Secondary: a Stackelberg cost lens. AUROC-based selection is close to cost-optimal, but a 10% share of
  mutated-looking benign traffic changes the equilibrium detector on CSE-CIC-IDS2018.

## Section plan

### 1. Introduction (about 1,100 words)

- **Motivation.** ML-NIDS reach AUROC near 1 on the CIC datasets, but deployment needs strict operating points (FPR
  ≤ 1e-3) and robustness to cheap manipulations. Real attackers do not compute gradients (Apruzzese et al.).
- **Gap.**
  - AT studies for NIDS report robustness gains with "no FP increase" (Vitorino et al. 2022, 2024a, 2024b), measured
    on unmutated benign traffic and against the same generator used in training.
  - Zaro (2026) reports high robustness at small ε. Domico et al. (2026) report evasion with learned policies.
- **What we do.** Run the study, list the contributions C1–C4, and give the section roadmap.
- **Headline numbers** (from the CSVs): xgb 0.968 → 0.177 (P, worst case, FPR 1e-3). The rest of the cross-generator
  table appears in §4.1.

### 2. Background and Related Work (about 1,300 words)

- **2.1 Flow-based NIDS and evaluation pitfalls.**
  - CICFlowMeter and the CIC datasets.
  - Known labelling and extraction flaws (Engelen et al. 2021; Lanvin et al. 2023, verify).
  - Pragmatic evaluation (Apruzzese et al. SoK 2023); low-FPR operating points.
  - Leakage and duplicates.
- **2.2 Adversarial attacks on NIDS.**
  - Problem-space attacks (Pierazzi et al. 2020).
  - Constrained feature-space attacks (Chernikova & Oprea FENCE; Sheatsley et al.; Teuffenbach et al.).
  - Packet-level attacks (Hashemi et al. 2019).
  - Realism and practicality (Apruzzese et al. 2022 DTRAP; elShehaby & Matrawy 2023).
  - Learned evasion and alert inflation (Domico et al. 2026). Contrast their benign-side *attack* with our
    benign-side *control*.
  - Small-ε robustness (Zaro 2026).
- **2.3 Defences.**
  - Adversarial training for NIDS (Vitorino et al. A2PM; benchmark; feature selection).
  - Perturb-ability score and feature masking (elShehaby & Matrawy 2024).
  - Detection of adversarial flows (Debicha et al.).
  - Surveys.
- **2.4 Generator overfitting and shortcuts in adversarial training.**
  - Label leaking (Kurakin et al.).
  - Catastrophic overfitting (Wong et al.).
  - AT can hurt generalization (Raghunathan et al.).
  - AT effectiveness in malware (Bostani et al.).
  - Feature-space AT vs problem space (Labaca-Castro et al.).
  - Shortcut learning (Geirhos et al. 2020, verify).
- **2.5 Security games for operating points** (Lisý et al. 2014; Schlenker et al. 2017). One paragraph.

### 3. Threat Model and Methodology (about 2,300 words)

- **3.1 Threat model.**
  - Client-side only. Allowed: delay, pad up to the MTU/MSS, add packets. Not allowed: reducing any quantity, or
    touching server packets or flags (server packets shift in time causally under P).
  - Knowledge levels:
    - score access: greedy and strong attackers;
    - none: transfer from xgb;
    - label only: weak baseline, feature-space econ study only.
  - Budget: group subsets (timing, length, count) × m ∈ {1.5, 2, 5}, giving 21 budgets.
- **3.2 Three generators.**
  - G1 (proportional, delta updates, Bhatia–Davis bound), G2 (additive and coupled, delta form) and P (packet level).
  - Give the equations for the G2 timing δ and the P timing budget (δ from the original packet list; total added
    delay = G2's).
  - Count inserts ACKs only after the handshake. Length pads client data packets only.
  - Composition order: count → length → timing.
  - The realism diagnostics (fingerprint AUROC, cross-generator AUROC, relative error) are defined here.
- **3.3 Packet pipeline.**
  - Captures with SHA-256 digests.
  - Extractor: CICFlowMeter-style, with trailing-packet absorption; 120 s timeout; active/idle 5 s.
  - Label join: minute window, 12-hour-clock correction, +3 h shift; primary label rule vs drop-ambiguous.
  - Connection population (handshake and ≥3 packets).
  - Dedup before the split.
  - Extractor agreement with CIC (about 30/76 features).
- **3.4 Defenders.**
  - xgb, fusion (feature-space only) and iforest (feature-space only).
  - xgb_robust.
  - adv_naive_G1, adv_sym_G1, adv_sym_G1G2.
  - adv_sym_P (packet level, oracle).
  - Augmentation uses training folds only. Benign copies get random budgets; attack copies are greedy against the
    base xgb.
- **3.5 Evaluation protocol** (the proposed protocol, stated as a numbered checklist).
  1. Strict-FPR thresholds on calibration data, plateau-aware, with the realised test FPR reported.
  2. Worst-case recall per generator: per-seed minimum over attackers × budgets, then the macro over families, then the
     mean over seeds.
  3. Mutated-benign FPR at the clean threshold, per generator.
  4. Cross-generator gap.
  5. Matched-FPR comparison for plateau models.
  6. Statistics:
     - 10 seeds;
     - bootstrap CIs;
     - Wilcoxon with Holm correction;
     - caveat: the seeds resample one pool.
- **3.6 Datasets and setup.**
  - CIC-IDS2017 and CSE-CIC-IDS2018 flow tables (feature space).
  - Benign cap 600k, family cap 10k, 1,000 E4 flows per family.
  - Packet study: Tuesday and Friday captures, families FTP-Patator, SSH-Patator, Bot, DDoS, PortScan; 300 E4 flows
    per family.
  - XGBoost settings (read them from the code).
  - Compute.

### 4. Results (about 2,800 words)

**4.1 Packet level (primary evidence).**
- **Table 1: headline.**
  - Defenders: xgb, xgb_robust, adv_naive_G1, adv_sym_G1, adv_sym_G1G2, adv_sym_P.
  - Columns: clean, worst G1, worst G2, worst P, P-mutated FPR [CI], and seeds above xgb.
- **Table 2: realism.** Fingerprint AUROC and relative error by group.
- **Figure 1:** cross-generator heatmap. Rows are defenders, columns are G1/G2/P, the cell is worst-case recall.
- **Figure 2:** recall vs budget m per generator for xgb and adv_sym_G1G2 (`pcap_curves.csv`).
- **Findings:**
  - xgb collapses: brute force falls to 0.
  - Fingerprint on packets.
  - Generator specificity.
  - Oracle asymmetry.
  - xgb_robust is degenerate.
  - Sensitivity to the label rule and population (all_flows, drop_ambiguous).
  - The ordering of the middle models flips under all_flows.

**4.2 Feature space on CIC-IDS2017 and CSE-CIC-IDS2018 (extension).**
- **Table 3:** headline from `results/robust` (clean, worst G1, worst G2, mutated-benign FPR G1/G2, realised FPR).
- **Table 4:** RQ2 matched-FPR comparison (xgb_robust vs xgb).
- **Figure 3:** recall vs multiplier (`robust_curves.csv`). Also give the smallest multiplier below 0.5
  (`robust_curves_first_below_half.csv`) and the L∞ signed-log distance (`robust_linf.csv`), to reconcile with
  Zaro's ε.
- **Reconciliation with Zaro:** ×1.5 agrees; ×2 and ×5 collapse.
- **Fingerprint in feature space:**
  - adv_naive_G1 mutated-benign FPR 0.018 (2017) and 0.330 (2018);
  - adv_sym_G1 0.0023 / 0.0164;
  - cross-generator gap.

**4.3 Cost lens (secondary, about 400 words).**
- Bayesian Stackelberg setup in one paragraph. Cite `docs/design_econ_game.md` for details.
- Results:
  - The equilibrium detector is xgb_robust on 2017, and adv_sym on 2018.
  - Indicator (d): ρ 0 → 0.1 moves the 2018 equilibrium to xgb.
  - Round-3 finding: AUROC ranking is close to cost-optimal (Kendall τ 0.93 / 0.87).
- State that the parameters are illustrative.

### 5. Discussion and Limitations (about 1,200 words)

- **Implications.**
  - Report the mutated-benign FPR and cross-generator results for every AT claim.
  - A feature-space generator is not a substitute for packet-level validation.
  - Use generator diversity.
  - The robust-feature route is a dead end on CIC-style features: the remaining columns are host-stack shortcuts.
- **Why the fingerprint arises.** Shortcut learning; asymmetric augmentation.
- **Limitations, honestly:**
  - two days of one dataset at packet level;
  - extractor fidelity;
  - label join;
  - P's timeout cut breaks no-reduction in a few states;
  - P is still a model (no live server reaction to padding or ACKs; protocol feasibility is discussed, not enforced);
  - seeds resample one pool;
  - the worst-case minimum is biased downward;
  - family macro weights;
  - the adv_sym_P FPR excess was not ablated;
  - tabular XGBoost only;
  - CIC-IDS2017 is uncorrected in the feature-space study.
- **Ethics and dual use:** public data, no new attack tooling, defensive aim.

### 6. Conclusion (about 300 words)

### Back matter

- **CRediT:** Quang-Vinh Dang. Conceptualization, Methodology, Software, Formal analysis, Investigation, Data curation,
  Writing (original draft, review and editing), Visualization.
- **Declaration of competing interest:** none.
- **Funding:** "This research did not receive any specific grant from funding agencies in the public, commercial, or
  not-for-profit sectors."
- **Data availability:** public datasets; code and result CSVs in the project repository (URL placeholder
  `[repository URL]`); the raw captures are from CIC (and the mirror).
- **Ethics:** public, anonymised datasets; no human subjects.

## Evidence rules

- Every number must come from `results/**` CSVs or SUMMARY files. Recompute from the CSV when the number is in a table.
- Keep `paper/numbers.md` mapping each number in the paper to its file.
- Cite our own design docs only as "supplementary material", or not at all. Do not cite results/ paths in the paper
  body. Use a "code and data availability" statement instead.
- **Citations:**
  - verify every reference via DOI (Crossref API) or an arXiv id before adding it to `refs.bib`;
  - mark any unverifiable reference and drop it;
  - no invented references;
  - entries come from the novelty check in `docs/lit_review_adversarial_nids.md`, plus standard dataset papers
    (Sharafaldin et al. 2018 ICISSP, CIC-IDS2017; Engelen et al. 2021 for corrected CIC-IDS2017; XGBoost, Chen &
    Guestrin 2016; Isolation Forest, Liu et al. 2008; conformal, Vovk et al. or Angelopoulos & Bates; Wilcoxon; Holm
    1979; Saltelli/Sobol for the game sensitivity analysis).
- **Style:**
  - plain, precise academic English;
  - no "delve", "crucial", "novel", "first", "paradigm";
  - no em dashes for asides;
  - claims are calibrated: "on CIC-IDS2017 captures", "under our generators".

## Figures

- Python matplotlib scripts in `paper/figures/*.py` read the CSVs and write PDFs to `paper/figures/`.
- Colour-blind-safe palette; vector PDF; fonts matching the text size.
