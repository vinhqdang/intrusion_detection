# Paper rewrite plan (evaluation paper, after the revision study)

Status: H1 of the pre-registration (`docs/prereg_revision.md`, commit 6a9d7ab) was not rejected. Following the
wording fixed in advance, the paper becomes an evaluation paper. MOSAIC is reported as the strongest combination of
2026 mechanisms that we tried, with ablations, and is never called an improvement.

Sources of every number: `results/revision/SUMMARY.md`, `results/revision/FINDINGS.md`, the held-out FPR table
below (computed from `results/revision/*/mutben.csv`), and `paper/numbers.md` for the earlier results that are kept.
Do not introduce a number that is not in one of these.

## Title

Robust to Which Attacker? A Held-Out-Generator Evaluation of 2026 Defences for Machine-Learning Network Intrusion
Detection under Client-Side Evasion

## Position (one paragraph, used in abstract, introduction and conclusion)

Defences for ML-NIDS published in 2026 are validated against the perturbation process used to build them, with false
alarms counted on clean benign traffic. We evaluate seven reimplemented 2026 defences and the strongest combination of
their mechanisms under a protocol that holds the attacker's generator out of training and counts false alarms on
benign traffic mutated the same way, at FPR 1e-3. No defence keeps both recall and the false-alarm bound under a
held-out generator: under its worst held-out attacker no defender keeps the mutated-benign FPR at the target, and the
non-dominated defenders form a trade-off from MOSAIC (E1 0.446, worst FPR 1.27e-3) through B6 (0.540, 2.11e-3) to
B4 (0.699, 5.91e-3). (Revised after review: the earlier fold-mean wording was wrong; see results 5.3.) Robustness claims for client-side
evasion should be reported as this trade-off, not as a single recall number.

## Contributions

1. **Protocol.** Leave-one-generator-out evaluation over two feature-space generators (G1, G2) and one packet-level
   generator (P), plus two attackers that no defender saw (P2, burst allocation at packet level; HA2, a universal
   perturbation). Mutated-benign FPR at a strict, resolvable FPR of 1e-3. Preconditions for a dataset: label and
   population screens, at least 10/FPR benign test flows, and a separability check on features no attacker can change.
2. **Evaluation of 2026 defences.** Reimplementations of monotone constraints (Abbasi et al., Electronics 2026),
   constraint-projected PGD adversarial training (Abdel-Nabi, 2026), noise augmentation in two variants (ROBUSTIDS,
   Frontiers in Big Data 2026), perturbability-score feature selection (ElShehaby and Matrawy, JISA 2026), a
   contrastive surrogate-class defence in its XGBoost form (HAD, TIFS 2026), and symmetric adversarial training on the
   union of the training generators. Four model families, 10 seeds, pre-registered tests.
3. **Finding: a recall versus false-alarm trade-off under held-out generators.** Stated with the numbers below.
4. **A pre-registered negative result.** MOSAIC (monotone constraint, worst-of-mixture symmetric augmentation,
   mutation-calibrated threshold) does not beat the best baseline (H1 not rejected), with the failure decomposed by
   ablation: the strict threshold costs most of the gap.

## Structure (6 sections, target 28 to 32 pages in elsarticle preprint 12pt)

Files: `paper/sections/{abstract,intro,related,method,results,discussion}.tex`, assembled by `paper/main.tex`.

1. **Introduction** (about 2.5 pages). Problem; why the 2026 claims are not comparable (in-distribution generator,
   clean-benign FPR, loose thresholds); what we do; contributions 1 to 4; summary of findings with the headline
   numbers; outline.
2. **Background and related work** (about 4 pages).
   - 2.1 Flow-based NIDS, datasets and evaluation pitfalls: Arp et al. (USENIX Security 2022), Apruzzese et al. SoK
     (EuroS&P 2023), Flood et al. (EuroS&P 2024), Engelen et al. Keep the user's own papers paragraph (dang*).
   - 2.2 Adversarial evasion of NIDS: problem space versus feature space (Pierazzi et al., Apruzzese et al. 2022
     DTRAP and SaTML 2023, NetMasquerade NDSS 2026, FlowUAP TIFS 2026, Verkerken et al. AsiaCCS 2026, Zaro and Domico as
     preprints).
   - 2.3 2026 defences: table with one row per defence (mechanism, threat model, perturbation used to validate,
     benign FPR measured on clean or perturbed traffic, operating point, role here B1 to B6). Say explicitly that
     ROBUSTIDS already measures perturbed-benign false alarms with random noise on UNSW-NB15, and that Abbasi et al.
     study monotone GBDTs under a client-side threat at FPR 1e-2.
   - 2.4 Evaluation studies of robustness: Tramèr et al. (NeurIPS 2020) as the model for "defences evaluated against
     the attack they were built for"; Tasfia, Chennamaneni and Nag (IJIS 25(6):184, 2026): feature-space ART attacks
     (AutoAttack, APGD, HopSkipJump, C&W), robustness falls with test-set scale, no held-out generator and no
     perturbed-benign FPR (state only what the abstract supports); Ntako Koungni, Siracusa and Doriguzzi-Corin (arXiv
     2612.16552, Dec 2026, preprint): packet-level random tc perturbations against LUCID on CIC-IDS2017, adversarial
     training evaluated with the same perturbation parameters used for training, no false-positive measurement;
     Wolf et al. review (Computer Networks 2026). Close with the gap: none holds the generator out and counts false
     alarms on mutated benign traffic at a strict FPR.
   - Drop the Stackelberg/security-games subsection.
3. **Threat model and evaluation protocol** (about 6 pages).
   - 3.1 Client-side threat model (keep current text, shortened).
   - 3.2 Generators G1, G2, P (keep; move G2 equations to an appendix), held-out attackers P2 and HA2.
   - 3.3 Packet pipeline and datasets (short; the screening becomes one table and one paragraph in 5.6).
   - 3.4 Metrics: worst-case recall (WCR), E1, mutated-benign FPR, plateau-aware split-conformal threshold at 1e-3,
     strict-FPR check, resolution rule (10/FPR benign test flows).
   - 3.5 Leave-one-generator-out protocol: fold-free defenders are evaluated on all three held-out generators; fold
     defenders (B4, B6, MOSAIC) are built from the two training generators of each fold only.
   - 3.6 Pre-registration and statistics: H1 to H4, fixed sequence, exact Wilcoxon, bootstrap CI, 10 seeds; the
     amendment before the 10-seed runs (deviations 17 to 28) and why (leakage found in review, e.g. B4's score
     computed from the held-out generators).
4. **Defences under test** (about 4 pages).
   - 4.1 Reimplemented 2026 baselines B1 to B6, each with its source, mechanism, our deviations (full texts not read
     for some; proxies labelled), and in-distribution sanity check (B2 under its own PGD: recall 0.997; B5 under budget
     noise: 0.998 against 0.634 for base xgb).
   - 4.2 MOSAIC: the three components, the MONO set and MONO' fallback (MONO used on every seed), the calibration rule.
     Present it as "the strongest combination of the 2026 mechanisms", not as a contribution of a new method.
5. **Results** (about 9 pages).
   - 5.1 Motivation, kept short from the earlier paper: base collapse at FPR 1e-3 (clean 0.968 to worst-P 0.177 for
     xgb; 0.958 to 0.970 clean and 0.177 to 0.241 worst-P across families), attack-only adversarial training raises the
     mutated-benign FPR (2.889 times under P), cross-generator gap (adv_sym_G1G2: 0.937/0.929 under G1/G2, 0.489 under
     P; adv_sym_P: 0.834 under P, 0.463 under G1).
   - 5.2 Held-out evaluation (Table: xgb Tue/Fri, rows xgb, B1, B2, B3a, B3b, B4, B5, B6, MOSAIC; columns E1 mean ±
     sd, clean recall, mutated-benign FPR under the held-out generator, under P2, clean test FPR). E1 values: xgb 0.125,
     B1 0.256, B2 0.370, B3a 0.421, B3b 0.443, B4 0.699, B5 0.214, B6 0.540, MOSAIC 0.446.
   - 5.3 The trade-off (Figure: E1 against held-out mutated-benign FPR, one point per defender, xgb; dashed line at
     1e-3). Held-out FPR (mean over folds of the FPR under each fold's held-out generator; P2 in brackets): xgb 9.4e-4
     (1.24e-3), B1 2.51e-3 (3.17e-3), B2 2.87e-3 (1.95e-3), B3a 5.41e-3 (2.27e-3), B3b 2.45e-3 (2.44e-3), B4 2.44e-3
     (3.94e-3), B5 3.80e-3 (1.23e-3), B6 8.6e-4 (2.11e-3), MOSAIC 5.7e-4 (5.6e-4). Under P specifically (fold G1G2) B4
     reaches 5.9e-3. B6 keeps the bound on the held-out generators but not on P2. MOSAIC is the only defender under the
     bound on both, in every family except mlp (2.35e-3, still the lowest of the mlp defenders).
   - 5.4 Pre-registered tests and ablations: H1 not rejected (E1 difference −0.253, CI −0.317 to −0.185, p = 1; best
     baseline B4); per fold MOSAIC_T vs B6_T: P 0.339 vs 0.489, G2 0.466 vs 0.587, G1 0.534 vs 0.545. H2 to H4 not
     tested (fixed sequence). Ablations: plateau threshold instead of calibration 0.611; no monotone 0.382; plain union
     0.415; attack copies only 0.079; B4 with mutation-aware calibration 0.591 (2 seeds unattainable). Unseen
     attackers, descriptive: under P2 B6 0.768 and MOSAIC_all 0.663; under HA2 B6 0.796 and MOSAIC_all 0.798.
     Certificate: no MONO decrease under G1 or G2, 0.14% of states under P, 0.04% under P2.
   - 5.5 Families and Wednesday: E1(MOSAIC) minus best baseline: lgbm −0.143 (B6 0.593 vs 0.450), cat −0.301 (B6 0.597
     vs 0.296), mlp −0.060 (B6 0.393 vs 0.334). Wednesday (xgb) ceiling: base 0.836, B3b 0.899, B4 0.893, MOSAIC
     0.645. Strict-FPR check passed in every run.
   - 5.6 Which benchmarks can test this (one table, one paragraph): the screening of nine sources.
   - Cut the cost lens section; compress the feature-space study to one paragraph pointing at the earlier results.
6. **Discussion, limitations and conclusion** (about 3 pages). Why feature removal (B4) generalises in recall but not
   in false alarms (the remaining features shift under mutation of benign traffic); why calibration on training
   generators does not transfer its guarantee; recommendations (report the pair recall / mutated-benign FPR under a
   held-out generator; resolve the operating point; screen datasets). Limitations: one primary capture
   (CIC-IDS2017), reimplementations from abstracts for some baselines, proxies (B4 PS, B5 EP), the seeds resample one
   pool, mlp_had not run, HA3 not run. Ethics. Conclusion.

## Rules for writers

- English, formal, no first-person singular, "we" is fine. British spelling as in the current paper (defence).
- No AI attribution anywhere. Keep the existing "Declaration of generative AI" section as it is.
- Cite only keys present in `paper/refs.bib` after the merge (the 2026 keys come from `docs/lit_2026.bib`; new keys:
  arp2022dos, tramer2020adaptive, ntakokoungni2026windows).
- Every number must come from the sources listed at the top.
- Never claim MOSAIC improves on the baselines. Never claim H2 to H4 hold.
