# Reference verification

Checked on 2026-11-29. DOIs were resolved through the Crossref REST API (`https://api.crossref.org/works/<DOI>`); arXiv ids through the arXiv API (`https://export.arxiv.org/api/query?id_list=<id>`). Keys follow `refs.bib`. The bibliography has 37 entries: 22 verified via DOI and 15 via arXiv id. No entry was added without a verified record. Dropped candidates are listed at the end.

## Verified and cited

| Key | Identifier | Verified metadata (source) |
|---|---|---|
| sharafaldin2018 | 10.5220/0006639801080116 | Crossref: Sharafaldin, Habibi Lashkari, Ghorbani; ICISSP 2018, pp. 108-116 |
| engelen2021 | 10.1109/SPW53761.2021.00009 | Crossref: Engelen, Rimmer, Joosen; IEEE SPW 2021, pp. 7-12. **The DOI in the lit review (10.1109/SPW53761.2021.00039) resolves to an unrelated demo paper; corrected.** |
| lanvin2023 | 10.1007/978-3-031-31108-6_2 | Crossref: Lanvin, Gimenez, Han, Majorczyk, Mé, Totel; LNCS 2023, pp. 18-33 |
| chen2016xgboost | 10.1145/2939672.2939785 | Crossref: Chen, Guestrin; KDD 2016, pp. 785-794 |
| liu2008iforest | 10.1109/ICDM.2008.17 | Crossref: Liu, Ting, Zhou; ICDM 2008, pp. 413-422 |
| wilcoxon1945 | 10.2307/3001968 | Crossref: Wilcoxon; Biometrics Bulletin vol 1 (6), p. 80 (Crossref gives a single page) |
| saltelli2002 | 10.1016/S0010-4655(02)00280-1 | Crossref: Saltelli; Computer Physics Communications 145(2), 280-297 |
| sobol2001 | 10.1016/S0378-4754(00)00270-6 | Crossref: Sobol'; Mathematics and Computers in Simulation 55(1-3), 271-280 |
| angelopoulos2021 | arXiv:2107.07511 | arXiv: Angelopoulos, Bates (2021) |
| apruzzese2022dtrap | 10.1145/3469659 | Crossref: Apruzzese, Andreolini, Ferretti, Marchetti, Colajanni; DTRAP 3(3), 1-19 |
| apruzzese2023sok | 10.1109/EuroSP57164.2023.00042 | Crossref: Apruzzese, Laskov, Schneider; EuroS&P 2023, pp. 592-614. **Lit review listed more authors; Crossref lists three. Crossref used.** |
| apruzzese2022gradients | 10.1109/SaTML54575.2023.00031 | Crossref (2026-11-29): Apruzzese, Anderson, Dambra, Freeman, Pierazzi, Roundy; SaTML 2023, pp. 339-364. Replaces the earlier arXiv:2212.14315 entry. |
| pierazzi2020 | 10.1109/SP40000.2020.00073 | Crossref: Pierazzi, Pendlebury, Cortellazzi, Cavallaro; S&P 2020, pp. 1332-1349 |
| cortellazzi2025 | 10.1145/3742895 | Crossref: Cortellazzi, Quiring, Arp, Pendlebury, Pierazzi, Cavallaro; ACM TOPS 28(4) 2025 |
| chernikova2022 | 10.1145/3544746 | Crossref: Chernikova, Oprea; ACM TOPS 25(4), 1-34 |
| sheatsley2022 | 10.3233/JCS-210094 | Crossref: Sheatsley, Papernot, Weisman, Verma, McDaniel; J. Computer Security 30(5), 727-752 |
| teuffenbach2020 | 10.1007/978-3-030-57321-8_17 | Crossref: Teuffenbach, Piatkowska, Smith; LNCS CD-MAKE 2020, pp. 301-320. Crossref has no publisher field; bib warning only. |
| hashemi2019 | 10.1145/3359992.3366642 | Crossref: Hashemi, Cusack, Keller; CoNEXT Big-DAMA 2019, pp. 14-21 |
| vitorino2022a2pm | 10.3390/fi14040108 | Crossref: Vitorino, Oliveira, Praça; Future Internet 14(4), 108. **The lit review had this DOI as "not independently resolved"; now resolved.** |
| vitorino2024benchmark | arXiv:2402.16912 | arXiv: Vitorino, Silva, Maia, Praça (2024) |
| vitorino2024feature | arXiv:2404.04188 | arXiv: Vitorino, Silva, Maia, Praça (2024) |
| elshehaby2024 | arXiv:2409.07448 | arXiv: elShehaby, Matrawy (2024; v4 June 2025 per lit review, not used) |
| elshehaby2023 | arXiv:2306.05494 | arXiv: elShehaby, Matrawy (2023) |
| domico2026 | arXiv:2602.10299 | arXiv: Domico, Noirot Ferrand, McDaniel (2026) |
| zaro2026 | arXiv:2611.00713 | arXiv: Zaro (2026). Title: "Adversarial Robustness Is Not Zero-Day Generalization: A Controlled Evaluation of Flow-Based Intrusion Detectors on Corrected CIC-IDS2017" |
| debicha2023review | arXiv:2303.07003 | arXiv: Debicha, Cochez, Kenaza, Debatty, Dricot, Mees (2023) |
| debicha2023tad | 10.1016/j.future.2022.08.011 | Crossref: Debicha, Bauwens, Debatty, Dricot, Kenaza, Mees; FGCS 138, 185-197 (2023) |
| debicha2023advbot | 10.1016/j.cose.2023.103176 | Crossref: Debicha, Cochez, Kenaza, Debatty, Dricot, Mees; Computers & Security 129 (2023) |
| tafreshian2025 | arXiv:2502.15561 | arXiv: Tafreshian, Zhang (2025) |
| kurakin2016 | arXiv:1611.01236 | arXiv: Kurakin, Goodfellow, Bengio (2016) |
| wong2020 | arXiv:2001.03994 | arXiv: Wong, Rice, Kolter (2020) |
| raghunathan2019 | arXiv:1906.06032 | arXiv: Raghunathan, Xie, Yang, Duchi, Liang (2019) |
| bostani2024 | arXiv:2412.18218 | arXiv: Bostani, Cortellazzi, Arp, Pierazzi, Moonsamy, Cavallaro (2024) |
| labacacastro2021 | arXiv:2102.06747 | arXiv: Labaca-Castro et al. (2021). **Only the abstract/search snippet was checked; the claim in the text is restricted to what the lit review records. Re-read before submission.** |
| geirhos2020 | 10.1038/s42256-020-00257-z | Crossref: Geirhos et al.; Nature Machine Intelligence 2(11), 665-673 |
| lisy2014 | 10.1007/978-3-662-44851-9_16 | Crossref: Lisý, Kessl, Pevný; ECML PKDD 2014, pp. 240-255 |
| schlenker2017 | 10.24963/ijcai.2017/54 | Crossref: Schlenker et al.; IJCAI 2017, pp. 381-387 |

## Dropped or corrected

| Item | Reason |
|---|---|
| Holm 1979 (now cited as holm1979) | Crossref: no record found (earlier searches). JSTOR stable URL https://www.jstor.org/stable/4615733 returned a bot-challenge page to curl (HTTP 200, title "Client Challenge"), so the page could not be resolved. Entry added with metadata supplied by the coordinator: S. Holm, Scandinavian Journal of Statistics 6(2), 65-70, 1979. Status: partly verified (not resolved). |
| Laszka et al. (AAAI workshop 2017, alert prioritisation) | No verifiable record found. Dropped. |
| Vovk et al. (2005), *Algorithmic Learning in a Random World*, DOI 10.1007/b106715 | Crossref record has no author field. Dropped in favour of Angelopoulos and Bates (arXiv). |
| Brückner and Scheffer (KDD 2011) | Lit review DOI 10.1145/2020408.2020421 resolves to an unrelated paper (GLMNET). Dropped. |
| Debicha et al., "Adversarial training for deep learning-based IDS" (ICSNC 2021) | Not located in the lit review and not verified. Dropped. |
| Han et al. (arXiv 2005.07519) | Existence verified; not read in full and not cited. |
| elShehaby and Matrawy (arXiv 2605.18666, 2026) | Existence verified; draft status unknown; not cited. |
| Hossain and Moriano (arXiv 2602.02781) | Not checked; not cited. |
| Engelen et al. DOI 10.1109/SPW53761.2021.00039 (lit review) | Wrong DOI; replaced by the verified 10.1109/SPW53761.2021.00009. |
| SoK author list (lit review) | Corrected to the Crossref author list. |
