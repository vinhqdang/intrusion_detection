Submission package: Journal of Network and Systems Management (Springer), transferred from IJIS

manuscript.pdf      compiled manuscript (svjour3)
latex_source.zip    full LaTeX source: main_jnsm.tex, sections/, figures/, refs.bib, main_jnsm.bbl,
                    svjour3.cls, svglov3.clo, spphys_t.bst (compile: pdflatex, bibtex, pdflatex x2)
Fig1.eps            Figure 1 (concept: what a client-side attacker can reach) in EPS (vector)
Fig2.eps            Figure 2 (cut model: predicted vs measured share of cut flows) in EPS (vector)
Fig3.eps            Figure 3 (held-out recall vs worst altered-benign false alarms) in EPS (vector)
Fig4.eps            Figure 4 (defences rebuilt from three sources of attacker knowledge) in EPS (vector)
cover_letter.pdf    cover letter

Submission system fields:
Title: Which Flow Features Can a Client-Side Attacker Change? A Packet-Level Analysis of Defences for Machine-Learning Intrusion Detection
Article type: Original Research
Authors:
  1. Quang-Vinh Dang (corresponding), British University Vietnam, Hung Yen, Vietnam; vinh.dq4@buv.edu.vn; ORCID 0000-0002-3877-8024
  2. Dat Le, Ho Chi Minh City University of Economics and Finance; datla@uef.edu.vn
  3. Minh Ngoc Dinh, Millennia Education, Vietnam; minh.dinh@maeducation.com
Keywords: network intrusion detection; flow monitoring; NetFlow/IPFIX timeouts; adversarial evasion; threat model; false alarms
Competing interests: none. Funding: none.
Author contributions: Q.-V.D. conceived the study and designed the threat model, the attackers, the evaluation protocol and the causal-reach analyses; developed the formal model of client-side reach and its proofs; implemented the software; ran the experiments; and wrote the original draft. D.L. reviewed the related work on defences for network intrusion detection, checked the implementation of the defences against their published descriptions, and contributed to the interpretation of the results. M.N.D. validated the reported numbers against the result files, checked the figures and tables, and contributed to the interpretation of the results. All authors reviewed and edited the manuscript and approved the final version.

Abstract:
Defences for machine-learning flow classifiers decide feature by feature what an attacker can change. A client-side attacker, however, writes packets, and the exporter computes features from both sides' packets and its own timeouts. On CIC-IDS2017 packet captures, a client that only delays, pads and inserts its own packets changes 62 of 76 flow features; 25 of them are not changed by attackers that edit features directly, mostly because a delay pushes the connection past a timeout and splits its flow record. We model this split formally, derive its probability in closed form from clean packet timestamps, and give a condition for monotone certificates to survive, which unbounded delays violate; the predicted split rates match re-extraction across ten exporter timeout configurations (correlation 0.999). The split disappears only with a 30-minute active timeout and no inactive timeout. We then test eight defences and an undefended detector against held-out attackers at a false-positive rate of 10^-3. Every one exceeds 10^-3 false alarms on benign traffic altered by at least one attacker, and a detector restricted to the features a feature-space threat model calls safe loses half its recall to packet-level attackers. When defences instead learn from a packet-level attacker, their recall against a second, unseen packet-level attacker rises by 0.17 to 0.40, and a combined defence that learns from both kinds of attacker keeps 0.639 or more against every attacker within the false-alarm target. Threat models for flow-based detection should be derived from packets under the deployed exporter configuration.
