# Submission history

## 2026-12-01: submitted to Computers & Security

- **Journal:** Computers & Security (Elsevier), via Editorial Manager (https://www.editorialmanager.com/cose/).
- **Article type:** Research Paper (Full Length Article).
- **Title:** Robustness Is Generator-Specific: Client-Side Evasion, Mutation Fingerprints, and Cross-Generator Evaluation of Machine-Learning Network Intrusion Detectors.
- **Author:** Quang-Vinh Dang (sole author), British University Vietnam.
- **Manuscript number:** COSE-D-26-07789.
- **Submitted version:** commit `da8980b` on `main`. The files sent are in `paper/submission/`:
  - `manuscript.pdf`, 50 pages;
  - `latex_source.zip`;
  - `cover_letter.pdf`;
  - `highlights.txt`;
  - `graphical_abstract.tif`;
  - `declaration_of_competing_interest.txt`.
- **Abstract:** 248 words.
- **Keywords:** adversarial robustness; network intrusion detection; flow features; adversarial training; evasion; cross-generator evaluation.

### State of the evidence at submission

- **Primary study:** CIC-IDS2017 Tuesday and Friday packet captures, generators G1, G2 and P, and four model families (XGBoost, LightGBM, CatBoost, MLP) over 10 seeds.
- **Screening:** nine packet sources in total.
  - Interpretable: CIC-IDS2017 Tue/Fri and Wednesday.
  - Negative control: CSE-CIC-IDS2018.
  - Inconclusive: CTU-13 scenario 12 and TON_IoT.
  - Failed: CIC-IDS2017 Thursday, HIKARI-2021, Zenodo 24560977 and CIC-IoT2023.
- **Wednesday replication:** partial. The collapse holds for 2 of 4 families, the fingerprint for 2, and the full cross-generator check for none.
- **Post-hoc rules, disclosed in the paper:**
  - the resolution rule (at least 10,000 benign test flows);
  - the FPR grid reduction for small sources;
  - the S2 threshold of 500 flows, where the design note says 300.

### Points reviewers are likely to raise

- Only one testbed (CIC-IDS2017) yields an interpretable test.
- The title's "generator-specific" claim holds on Tue/Fri, but not on Wednesday.
- The packet generator works on captured traffic, not on a live system, and does not check protocol-level feasibility.
- Linear models and an FT-Transformer were not run.

## Log

| date | event |
|---|---|
| 2026-12-01 | Submitted to Computers & Security (COSE-D-26-07789) |
| 2026-12-02 | Desk rejected for scope by the Editor-in-Chief (Prof. Steven Furnell). Since early 2024, COSE has a moratorium on submissions where AI/ML is a significant component. Papers that apply AI/ML to security are not considered, and the security of AI/ML systems is out of scope. The manuscript was not reviewed. |
| 2026-12-02 | Prepared for submission to Computer Networks |
| 2026-12-02 | Submitted to Computer Networks (Elsevier), COMNET-D-26-10109. Submitted version: commit `273564f`, files in `paper/submission/`. |
| 2026-12-16 | Rejected by Computer Networks: limited innovation, and the contribution is not sufficiently demonstrated |
| 2026-12-17 | Submitted to the International Journal of Information Security (Springer). Submitted version: commit `384ac80`, files in `paper/submission_ijis/`. |
| 2026-12-20 | Rejected by IJIS (editor decision, clarity); transfer offered |
| 2026-12-20 | Transferred and submitted to the Journal of Network and Systems Management (Springer). Submitted version: commit `f6f9e1e`, files in `paper/jnsm/submission/`. |

## 2026-12-02: prepared for Computer Networks (Elsevier)

- The manuscript was moved to Computer Networks after the Computers & Security scope rejection.
- `\journal{}` in main.tex and the cover letter are retargeted. The cover letter states the earlier submission and the reason for the desk rejection.
- The Elsevier template, highlights, graphical abstract and declarations are unchanged.
- The Computer Networks Guide for Authors could not be fetched (ScienceDirect blocks automated access). Check its abstract, highlights and graphical-abstract rules in Editorial Manager when submitting.
- The journal publishes ML-based intrusion detection: for example, Computer Networks vol. 278 (2026), doi 10.1016/j.comnet.2026.112100.

## 2026-12-16: rejected by Computer Networks (COMNET-D-26-10109)

- Decision: reject, from Area Editor Sabrina Sicari.
- Comment in the decision email: "The paper would benefit from a more thorough review and analysis. While the study presents some interesting findings, the level of innovation appears limited and the contribution to the existing literature is not sufficiently demonstrated."
- Full reviewer reports, if there are any, are in Editorial Manager under "Submissions with a Decision". They have not been read yet.

## 2026-12-17: rewritten as an evaluation paper and prepared for the International Journal of Information Security

- Response to the Computer Networks rejection ("limited innovation"): a pre-registered revision study
  (`docs/prereg_revision.md`, commit 6a9d7ab) with six reimplemented 2026 defences, the symmetric union B6 and a
  combined method (MOSAIC), evaluated with the attacker's generator held out. Results: `results/revision/`.
- Pre-registered H1 failed (MOSAIC did not beat the best baseline), so the paper became an evaluation paper, as fixed
  in advance. New title: "Robust to Which Attacker? A Held-Out-Generator Evaluation of Recent Defences for
  Machine-Learning Network Intrusion Detection under Client-Side Evasion". Main finding: a recall versus
  mutated-benign false-alarm trade-off under held-out attackers.
- Sources: `paper/main_ijis.tex` (Springer svjour3, twocolumn, 18 pages) with `paper/sections/`. The elsarticle
  version `paper/main.tex` shares the section files; the Computer Networks version is kept as
  `paper/main_v1_comnet.tex`.
- Self-citations reduced to three (dang2023transfer, dang2022multiple, dang2026fuzzyconformal), following the
  journal's guidance on self-citation.
- LLM use documented in the Methods section and in Statements and Declarations, as Springer requires.
- Submission package: `paper/submission_ijis/` (manuscript.pdf, latex_source.zip, Fig1.eps, cover_letter.pdf,
  README.txt with the submission-system fields).
- Submission link: https://submission.nature.com/new-submission/10207/3

## 2026-12-17: rewrite around causal reach; submitted to IJIS

- Reason: the evaluation version read as a benchmark without an explanation.
- Four exploratory analyses (`docs/causal_reach_plan.md`, `src/idsbench/pcap/causal_reach.py`,
  `results/causal_reach/`): reach map (37 direct, 25 coupled, 14 unreachable features; 12 of 15 INVARIANT features
  coupled), price of not knowing the generator, false-alarm attribution, subset detectors.
- New title: "The Causal Reach of a Client-Side Attacker and the Limits of Feature-Space Defences for
  Machine-Learning Network Intrusion Detection". Abstract, introduction, results, discussion, cover letter and
  `paper/submission_ijis/` updated. The held-out evaluation and the pre-registered result are unchanged.

- Submitted on 2026-12-17 to the International Journal of Information Security (Springer), regular contribution,
  section "Applied Cryptography - Network Security". Authors: Quang-Vinh Dang (corresponding), Dat Le (Ho Chi Minh City
  University of Economics and Finance), Minh Ngoc Dinh (Millennia Education). Manuscript number: pending.
- Final changes before submission: co-authors and author contributions, limitations rewritten, concept figure
  (Figure 1), citations for the 1e-3 operating point (Axelsson 2000; Sommer and Paxson 2010), reference titles
  printed (`spphys_t.bst`). Submitted files: `paper/submission_ijis/` at commit 384ac80.

## 2026-12-20: rejected by IJIS (editor decision, no reviewer reports)

- Editor: Savio Sciancalepore. Reason: the contribution is not communicated clearly; the text is "highly compressed
  and convoluted", the links between research problem, analysis and security insight are not explained, and several
  central findings are stated ambiguously, so it is hard to tell what is demonstrated and how it advances the state
  of the art. The editor called the problem relevant. A transfer to another Springer journal was offered (journal
  not named in the email).

## 2026-12-20: rewritten for and submitted to the Journal of Network and Systems Management

- Springer transfer options: Scientific Reports, J. Supercomputing, JNSM, JCEN, Discover Computing, Discover Applied
  Sciences. JNSM chosen (flow monitoring and operations fit).
- Complete rewrite in `paper/jnsm/` for clarity: three questions (which features can a client reach; what this means
  for defences; what operators should do), each answered in plain words before the evidence; attacker and defence
  names in words (Scale, Add, Packet, Burst; Monotone, Removal, Symmetric, Combined); pre-registration, ablations and
  model families moved to the appendix; NetFlow/IPFIX timeouts discussed; 13 pages.
- New title: "Which Flow Features Can a Client-Side Attacker Change? A Packet-Level Analysis of Defences for
  Machine-Learning Intrusion Detection". Package in `paper/jnsm/submission/`.
- Same day, before submission: the draft was judged too thin (diagnosis only). Three exploratory analyses added
  (docs/jnsm_extensions.md): reach map on CIC-IDS2017 Wednesday and CSE-CIC-IDS2018 (75/76 and 73/76 classes agree);
  12 extractor timeout configurations including NetFlow-style inactive timeouts (a 15 s inactive timeout keeps 24
  coupled features even with a 30 min active timeout); defences rebuilt from packet-level vs feature-space attackers
  (+0.17 to +0.40 worst-case recall under the unseen Burst attacker; Combined from all three attackers >= 0.639 on
  every attacker within the 1e-3 altered-benign target). Related work expanded (53 references). A threshold-
  sensitivity sentence was corrected (1%: 58 reachable / 21 coupled; 5%: 45 / 8). Manuscript now 17 pages.
- Then judged to lack formal content. Added Section 4 "A Model of Client-Side Reach": definitions of reach and
  feature classes, a cut lemma, closed-form (Erlang) cut probability with a Markov bound, an inactive-timeout product
  formula, a sufficient condition for monotone certificates, Algorithm 1 (reach estimation) and Algorithm 2 (Combined
  defence from an attacker set); metric equations in Section 3; validation of the cut model against re-extraction
  (300 points, r = 0.999, mean abs. error 0.003; src/idsbench/pcap/cut_model.py). Manuscript now 21 pages.
- Submitted on 2026-12-20 to JNSM (Springer) via transfer from IJIS. Title as above; authors Quang-Vinh Dang
  (corresponding), Dat Le, Minh Ngoc Dinh. Submitted version: commit `f6f9e1e`; files in `paper/jnsm/submission/`
  (manuscript.pdf, latex_source.zip, Fig1-4.eps, cover_letter.pdf, README.txt with the submission-system fields).
  Manuscript number: not yet recorded.

## Lessons

- State the novelty against the closest prior work early and explicitly, as a contrast table in the introduction; listing findings is not enough.
- Before submitting, check the journal's Guide for Authors for scope policies on AI/ML. Computers & Security does not consider ML-based security papers.
- Clarity is a rejection reason on its own: one question, one claim per section, each finding stated once in plain
  words with its number, and the link from problem to analysis to security insight spelled out before the details.
