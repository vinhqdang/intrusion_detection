Submission package: Journal of Network and Systems Management (Springer), transferred from IJIS

manuscript.pdf      compiled manuscript (svjour3)
latex_source.zip    full LaTeX source: main_jnsm.tex, sections/, figures/, refs.bib, main_jnsm.bbl,
                    svjour3.cls, svglov3.clo, spphys_t.bst (compile: pdflatex, bibtex, pdflatex x2)
Fig1.eps            Figure 1 (concept: what a client-side attacker can reach) in EPS (vector)
Fig2.eps            Figure 2 (held-out recall vs worst altered-benign false alarms) in EPS (vector)
cover_letter.pdf    cover letter

Submission system fields:
Title: Which Flow Features Can a Client-Side Attacker Change? A Packet-Level Analysis of Defences for Machine-Learning Intrusion Detection
Article type: Original Research
Authors:
  1. Quang-Vinh Dang (corresponding), British University Vietnam, Hung Yen, Vietnam; vinh.dq4@buv.edu.vn; ORCID 0000-0002-3877-8024
  2. Dat Le, Ho Chi Minh City University of Economics and Finance; datla@uef.edu.vn
  3. Minh Ngoc Dinh, Millennia Education, Vietnam; minh.dinh@maeducation.com
Keywords: network intrusion detection; flow monitoring; adversarial evasion; threat model; false alarms; machine learning
Competing interests: none. Funding: none.
Author contributions: Q.-V.D. conceived the study and designed the threat model, the attackers, the evaluation protocol and the causal-reach analyses; implemented the software; ran the experiments; and wrote the original draft. D.L. reviewed the related work on defences for network intrusion detection, checked the implementation of the defences against their published descriptions, and contributed to the interpretation of the results. M.N.D. validated the reported numbers against the result files, checked the figures and tables, and contributed to the interpretation of the results. All authors reviewed and edited the manuscript and approved the final version.

Abstract:
Defences for machine-learning flow classifiers often start by deciding, feature by feature, which flow features an attacker can change. An attacker who controls only the client side of a connection, however, writes packets, not features. The flow extractor computes the features from the client's packets, the server's replies and its own timeouts, so a client action can change features the client never writes. On CIC-IDS2017 packet captures, a client that only delays, pads and inserts its own packets changes 62 of 76 flow features. Twenty-five of them are not changed by attackers that edit features directly; most change because a delay makes the extractor split the flow at its 120 s timeout. Twelve of the 25 are features that a published monotone defence treats as unchangeable. We then test eight defence configurations against attackers left out of their training, at a false-positive rate of 10^-3, and pass benign traffic through each attacker. Every configuration exceeds 10^-3 false alarms on this altered benign traffic for at least one attacker. In exploratory analyses, a combined defence loses 0.35 of its worst-case recall when the packet-level attacker is left out of its training. A detector that uses only the features a feature-space threat model considers safe resists feature-space attackers completely, but loses half its recall to packet-level ones and raises 5.5 times the target false-alarm rate. Threat models for flow-based detection should therefore be derived from packets, with the detector's own extractor.
