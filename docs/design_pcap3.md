# Design: more packet datasets, with a screening stage

Status: design v1, 2026-11-30. This design extends [`design_pcap2.md`](design_pcap2.md), which added CSE-CIC-IDS2018 and
CIC-IoT2023 and the model families lgbm, cat and mlp.

## Lessons from design_pcap2

CSE-CIC-IDS2018 failed in a specific way:
- benign and attack traffic were captured at different vantage points;
- a detector that sees only the columns no generator can change (`xgb_robust`) already reached recall 1.0;
- the dataset therefore could not test client-side evasion.

CIC-IoT2023 failed differently: its labelled flows did not show the attack's behaviour.

Every new dataset therefore passes a cheap **screening stage** before the full run. Only datasets that pass all
screens are run in full. A dataset that fails is reported in a screening table, with its evidence.

**Rule.** The method stays fixed: extractor, generator P, attackers, defenders, protocol, statistics, the replication
checks F1–F3, and the four model families (xgb with its full defender set; lgbm, cat and mlp with base,
adv_naive_G1, adv_sym_G1G2 and adv_sym_P). Only the data change. Every deviation is recorded.

## 1. Candidates (from the source survey of 2026-11-30)

Order of work, with sources that can be fetched non-interactively:

| # | dataset | source | files | families of interest |
|---|---|---|---|---|
| D1 | CIC-IDS2017 Wednesday | HF `bencorn/CICIDS2017` `pcaps/Wednesday-workingHours.pcap` (13.4 GB) | 1 pcap | DoS slowloris, DoS Slowhttptest, DoS Hulk, DoS GoldenEye |
| D2 | CIC-IDS2017 Thursday | same mirror, `pcaps/Thursday-WorkingHours.pcap` (8.3 GB) | 1 pcap | Web Attack Brute Force, XSS, Sql Injection (Infiltration only if at least 500 connection flows) |
| D3 | HIKARI-2021 | Zenodo record 5199540 (CC-BY) | `BRUTEFORCE_XML` Monday (271 MB) and Saturday (645 MB), `BRUTEFORCE_HTTPS` Sunday (712 MB), `ALLFLOWMETER_HIKARI2021.csv.zip` | Bruteforce (HTTPS), Bruteforce-XML |
| D4 | TON_IoT (network) | HF `mtasfi/ton-iot-with-pcap-payload` | one pcap each of password, XSS, injection and backdoor, plus the matching `Network_dataset_*.csv` | password, xss, injection, backdoor |
| D5 | CTU-13 | `mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-{46,52,48,53}/` truncated pcaps (bz2) | 4 scenarios, plus their `.binetflow` labels | botnet C2 (one family per malware) |
| D6 | Zenodo 24560977 (2026) | `Dataset.zip` (1.09 GB, CC-BY) | brute-force, slowloris, slowread, rudy and benign members | slow DoS, brute force |

**Notes on D1 and D2.** They extend CIC-IDS2017 with new attack families from the same capture environment. They are
reported as **CIC-IDS2017 (Wed/Thu)**, a separate analysis, and never as a new dataset.

**Excluded.** The survey found these gated or unusable here:
- UNSW-NB15, ISCX-IDS2012, Edge-IIoTset, 5G-NIDD and the CIC-DDoS2019 pcaps (behind a registration form or a login, or
  carrying only flood attacks);
- every dataset whose benign and attack traffic were captured separately.

Record each exclusion and its reason.

## 2. Screening stage (for each dataset)

**S0. Provenance.** Record the URL, size and SHA-256 of every file. Raw captures are deleted after the cache is built.
Do not delete the CIC-IDS2017 Tuesday and Friday captures.

**S1. Label join and validation.**
- D1 and D2: the CIC-IDS2017 join, unchanged (`idsbench.pcap.label`), using the CIC CSV of that day. Measure the
  shift as before. The attack match rate must be at least 90%.
- D3: join on the direction-free 5-tuple to the HIKARI CSV (`originh`, `originp`, `responh`, `responp`). The CSV has no
  timestamp, so when a 5-tuple occurs more than once, use the flow duration as a tie-break. A flow whose candidate
  labels conflict is dropped and counted. `Background` is unlabelled and is excluded; `Benign` is benign.
- D4: join on the 5-tuple and `ts` to the TON_IoT CSV, with a tolerance of 1 s. `label` 0 is benign; `type` names the
  family.
- D5: join on the 5-tuple and `StartTime` to the Argus `binetflow`, with a tolerance of 1 s. `flow=From-Botnet` and
  `To-Botnet` labels are attack; `Normal` is benign; `Background` is excluded. The payload is truncated, so lengths
  must come from the IP total length and never from the capture length. Verify that the extractor already does this,
  and test it.
- D6: read the per-scenario CSV and the logs, find the attacker IP from the logs, and use rule labels as in
  `label2018`.

Every dataset then gets a **behaviour check** (G3 from `labeliot`):
- brute force: client payload above 0 in at least 50% of flows;
- slow DoS: flow duration above the dataset's benign median in at least 50% of flows;
- web attacks: client payload above 0 in at least 90% of flows;
- C2: at least 2 distinct connection times per infected host.

**S2. Population.** Connection flows and dedup, as before. A family needs at least 300 connection flows after dedup.
A dataset needs at least one family that passes.

**S3. Vantage.**
- For each attack family, report the share of its flows whose capture file also contains at least 1,000 benign
  connection flows.
- Below 0.9, the dataset fails as captured separately.
- Report the UDP share and the single-feature AUROC of `Init_Win_bytes_forward` for benign and each family, as in
  `confound.py`.

**S4. Separability precondition** (protocol item 6). Run 3 seeds on the full split protocol with `xgb` and
`xgb_robust`, where xgb_robust uses the P-invariant columns derived as in the main study. The dataset is
**interpretable** if xgb_robust's macro clean recall at FPR 1e-3 is at most 0.8 × xgb's. Otherwise it is reported as
a negative control, with no full run.

**Screening outputs.**
- `results/screen/<dataset>/screen.json` and `SUMMARY.md`;
- one table across datasets in `results/screen/SUMMARY.md` that also includes CIC-IDS2017 Tue/Fri, CSE-CIC-IDS2018 and
  CIC-IoT2023, with the reasons they passed or failed.

## 3. Full run (only datasets that pass S1–S4)

- The same as the 2018 replication: `idsbench.pcap.replicate` with xgb and its full defender set, plus lgbm, cat and
  mlp, at 10 seeds.
- Outputs go to `results/pcap_<dataset>/`.
- Then regenerate `results/replication/{SUMMARY.md, cross_dataset.csv, replication_checks.csv}` with every
  interpretable dataset, and a separate block for negative controls.

**Compute.** Datasets run sequentially, one process, nohup, logged to the scratchpad.
- Budget: about 12 h for full runs.
- Fallbacks, in this order:
  1. 5 seeds for lgbm, cat and mlp;
  2. 150 E4 flows per family;
  3. skip mlp on that dataset.

  Record whichever fallback is used.

**Disk.** About 21 GB is free. Fetch one dataset at a time, build the cache, then delete the raw files. D1 (13.4 GB)
must be downloaded alone, with nothing else pending.

## 4. Implementation

- **Code.** Reuse `sources`, `extract`, `build2018.load_dataset`, `replicate` and `confound`. Add:
  - `idsbench.pcap.screen` for S1–S4 and the screening table;
  - one label module per new source: `label_hikari.py`, `label_toniot.py`, `label_ctu.py` and `label_z24560977.py`;
  - D1 and D2 reuse `label.py` with day parameters.
- **Tests.**
  - Each new label join on synthetic flows: a 5-tuple without a timestamp and its duration tie-break; ts tolerance;
    Background excluded.
  - The truncated-capture length rule.
  - The vantage and separability rules on synthetic data.
  - Existing tests must still pass.
- **Order of work.**
  1. Screen D3, D5, D6 and D4 first, because they are small.
  2. Then D1, then D2.
  3. Full runs for the datasets that pass, in the order they pass.
  4. Report the screening table before launching the full runs.
