# Design: replication on more datasets and a second model family

Status: design v1, 2026-11-30. This design extends [`design_pcap.md`](design_pcap.md) (v2), which used CIC-IDS2017
packets only.

Pre-submission review named three desk-reject risks:
- one packet dataset, two days of CIC-IDS2017;
- one model family (XGBoost);
- an older dataset whose labels and extractor are known to have problems.

This study adds:
1. CSE-CIC-IDS2018 at packet level, as the main replication;
2. a CIC-IoT2023 packet-level subset, as a different-domain replication, subject to a go/no-go gate;
3. a second model family (random forest) on every dataset;
4. LightGBM, only if the compute budget allows.

**Rule.** The method stays fixed: the same extractor, generator P, attackers, defenders, protocol and statistics. Only
the data and the model change. Any deviation from that rule is recorded in the SUMMARY.

## 1. Data

### 1.1 CSE-CIC-IDS2018 (packets)

**Source.** The official public S3 bucket `cse-cic-ids2018` (region ca-central-1), folder `Original Network Traffic and
Log data/<day>/pcap.zip`.
- Each zip holds one pcap per host (450 members on 14-02). Use `remotezip` (HTTP range requests) to fetch only the
  members needed, so the whole 40–60 GB zip is never downloaded.
- Record the S3 key, the zip member name, the size and the SHA-256 of every extracted member.

**Days and families.** Victims and attackers follow the published CSE-CIC-IDS2018 description. Verify each from the
traffic before use.

| day | families | victim |
|---|---|---|
| Wed 14-02 | FTP-BruteForce, SSH-Bruteforce | 172.31.69.25 |
| Thu 15-02 | DoS-GoldenEye, DoS-Slowloris | 172.31.69.25 |
| Fri 16-02 | DoS-SlowHTTPTest, DoS-Hulk | 172.31.69.25 |
| Thu 22-02 and Fri 23-02 | Brute Force-Web, Brute Force-XSS, SQL Injection | 172.31.69.28 |
| Fri 02-03 | Bot (Ares) | infected internal hosts, talking to the external C2 |

Excluded:
- Tue 20-02: its archive is `.rar`, which cannot be read by range requests.
- DDoS on 21-02: attack traffic comes from many reflectors or bots, so the client-side model applies poorly.
- Infiltration (28-02, 01-03): its labels are known to be noisy.

All exclusions are recorded.

**Benign.** Per day, the victim-host pcap (its benign sessions) plus a random sample of 8 ordinary host pcaps, seeded
and recorded. Cap 300,000 benign connection flows per day.

**Labels.** The 2018 CSVs mostly lack 5-tuples, so the CIC-IDS2017 join does not carry over. Labels are rule-based
instead:
- a flow is labelled attack when it falls in the published attack window and its endpoints match the attack's
  attacker and victim pattern on the attack port (ports 21 and 22 for brute force, 80 for DoS and web, 8080 or the C2
  for Bot);
- other flows are labelled benign.

**Validate the labels against the CIC CSVs** (`data/cicids2018/raw`):
- compare per-minute counts by (destination port, label) with the CSV rows;
- report the correlation and the ratio;
- for days whose CSV carries Src IP and Flow ID, also run the 5-tuple join and report the agreement.

**Gate.** If the per-minute attack counts correlate below 0.8 with the CSV for a family, drop that family and record
it.

### 1.2 CIC-IoT2023 (packets, go/no-go)

**Source.** The Hugging Face mirror `bencorn/CIC-IoT-2023`, folder `PCAP/`. Record the SHA-256 digests. The local CSV
copy in `data/ciciot2023` gives label context.

**Families,** restricted to connection-oriented attacks that a client controls:
- dictionary brute force;
- SQL injection, XSS, command injection, uploading attack, browser hijacking;
- backdoor malware;
- reconnaissance (only if the flows are connections, not probes).

DDoS and DoS floods are excluded, because their attackers do not need connections.

**Labels.**
- CIC-IoT2023 has one pcap per attack, but each file also contains background traffic.
- Identify the attacker IP(s) for each attack file. A good attacker candidate is a host whose traffic is far more
  frequent in that file than in the benign files. Label only the flows between the attacker and the target.
- The benign files give the benign flows.

**Gate** (go/no-go, report the evidence in either case):
- the attacker IP must be identifiable with at least 95% of the attack-port flows in the file coming from one or two
  hosts;
- each family must have at least 300 connection flows after dedup.

Otherwise drop the family or the dataset, and record it.

## 2. Models

- **xgb** (unchanged).
- **rf**: a random forest with 300 trees and min_samples_leaf 1, using `class_weight="balanced_subsample"` on the same
  features. The score is the class probability (or the mean leaf value). The conformal and plateau threshold works
  unchanged.
- Each defender variant is built on both bases. For rf the variants are:
  - rf (clean);
  - rf_robust;
  - rf_adv_naive_G1;
  - rf_adv_sym_G1;
  - rf_adv_sym_G1G2;
  - rf_adv_sym_P.

  The attack copies are greedy against **the same base model**, rf for the rf family.
- Attackers: greedy and strong use rf's score; transfer uses copies built on xgb.
- **Compute fallback,** in this order:
  1. the strong attacker for rf only runs on 5 levels and 1 restart (as now);
  2. if still over budget, 150 E4 flows per family for rf;
  3. if still over budget, 5 seeds for rf.

  Record whichever fallback is used.

### 2.1 Revised model set (v1.1, 2026-11-30; replaces the random forest)

A random forest is another tree ensemble, so it adds little diversity over XGBoost. The model families are now:

| family | type | settings |
|---|---|---|
| `xgb` | gradient-boosted trees (reference) | unchanged |
| `lgbm` | LightGBM, leaf-wise boosted trees | 500 trees, num_leaves 63, learning rate 0.05 |
| `cat` | CatBoost, oblivious boosted trees | 500 iterations, depth 6 |
| `mlp` | deep MLP | 3 hidden layers (256-128-64), ReLU, batch norm, dropout 0.1, Adam |
| `ftt` | FT-Transformer for tabular data (Gorishniy et al., 2021) | d = 64, 3 blocks, 4 heads |

All of these are trained on CPU unless that does not fit the budget.

**Inputs for the neural models.**
- Apply a signed-log transform (`sign(x)·log1p(|x|)`), then standardise with the training mean and std.
- The score is the attack logit.

**Training for the neural models.**
- The training set is benign plus attack, with class-balanced weighting.
- Hold out 10% of the training rows for early stopping (patience 3, at most 30 epochs).
- Use batch size 1024, and a fixed seed per run.

The conformal and plateau threshold is unchanged for every family.

**Defenders.** For each new family, build:
- the clean base;
- `adv_naive_G1`;
- `adv_sym_G1G2`;
- `adv_sym_P`.

These four are enough to test F1–F3. xgb keeps its full set of defenders. Attack copies for augmentation are greedy
against the same family's base model.

**Attackers.**
- greedy and strong (5 levels, 1 restart) query the family's own score;
- transfer uses copies built on xgb.

**Compute.**
- Sequence: CSE-CIC-IDS2018 first with every family, then CIC-IDS2017 with the new families, then CIC-IoT2023 if it
  passes the gate.
- Fallback order for the new families:
  1. 5 seeds instead of 10;
  2. 150 E4 flows per family;
  3. drop `ftt` on the dataset that would exceed the budget.

  Record whichever fallback is used.
- Neural training may use Google Colab GPU through `google-colab-cli` only if CPU training of `ftt` exceeds 20 min per
  fit. Otherwise use CPU.

## 3. Evaluation

**Per dataset** (CIC-IDS2017 packets reused from caches, CSE-CIC-IDS2018 packets, CIC-IoT2023 packets if it passes
the gate) **and per model family:**
- clean recall;
- worst-case recall under G1, G2 and P;
- mutated-benign FPR, per seed with bootstrap CIs;
- realism AUROCs;
- per-family tables;
- the connection-flow population;
- dedup before the split;
- 10 seeds;
- FPR 1e-3 as the headline, plus the full grid.

**Cross-dataset summary table** (the new headline for the paper). Rows are (dataset × model × defender). Columns are:
- clean recall;
- worst G1, worst G2 and worst P;
- P-mutated-benign FPR relative to the clean base model of the same family;
- whether the three key findings replicate, as booleans with a stated rule:
  - **(F1) collapse:** the base model's worst P is below 0.5·clean;
  - **(F2) fingerprint:** adv_naive_G1's P-mutated-benign FPR is above the base model's on at least 8 of 10 seeds;
  - **(F3) generator specificity:** for adv_sym_G1G2, worst P is below 0.8·worst G1G2, and adv_sym_P's worst G1 is
    below 0.8·its worst P.

Write all three replication checks out explicitly, including the ones that fail. **A finding that does not replicate
is reported as such.**

## 4. Implementation

- **Code.** Reuse `idsbench.pcap`. Add `idsbench.pcap.sources` (S3 remotezip and Hugging Face fetch, with provenance),
  dataset-specific label modules `label2018.py` and `labeliot.py`, and a model registry so the rf family plugs into
  defenders and attackers.
- **Disk.**
  - About 31 GB is free.
  - Fetch members one day at a time, build the cache, then delete the raw member pcaps and keep the SHA-256 and
    caches.
  - Do not delete the CIC-IDS2017 captures.
- **Outputs.**
  - `results/pcap2018/` and `results/pcapiot/`, with the same layout as `results/pcap/`.
  - rf results for CIC-IDS2017 go in `results/pcap/rf/`.
  - The cross-dataset table goes in `results/replication/SUMMARY.md`.
- **Tests.**
  - The rule labels on synthetic flows.
  - The remotezip member fetch, mocked.
  - The rf defender plugs in, and attacker monotonicity holds for rf.
  - Existing tests must still pass.
- **Run.** One process, nohup, logged to the scratchpad. Budget about 8 h in total. Report the projected runtime
  after the quick run, before launching the full run.
