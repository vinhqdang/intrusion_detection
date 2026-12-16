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

## Lessons

- State the novelty against the closest prior work early and explicitly, as a contrast table in the introduction; listing findings is not enough.
- Before submitting, check the journal's Guide for Authors for scope policies on AI/ML. Computers & Security does not consider ML-based security papers.
