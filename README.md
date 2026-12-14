# PFCP invariants: cross-testbed detection of N4 attacks in the 5G core

Code and derived data for the paper
**"Specification invariants detect PFCP attacks across 5G core implementations where learned traffic models fail"**
(Ali Mansour Al-madani and Xu Ying, Hunan University).

The repository contains a stateful N4 (PFCP) monitor that checks six provenance invariants derived from 3GPP TS 29.244, the scripts that extract PFCP messages from the public captures, the learned baselines, and the scripts that produce every table and figure of the paper.

## Datasets (download separately)

| Dataset | Core | Source | Licence |
|---|---|---|---|
| SANCUS 5GC PFCP Intrusion Detection Dataset | Open5GS (2022) | Zenodo record 7888347 | CC BY 4.0 |
| 5G-Attacks | Open5GS on Kubernetes (2025) | github.com/clem272001/5G-Attacks | Apache 2.0 |
| CTD5G | free5GC v4.0 (2025) | Zenodo record 15853959 | GPL-3.0 |

The raw captures are not redistributed here. `work/tab_*.parquet` holds the derived per-request tables (labels, attack family and all features), so every experiment can be rerun without the captures. The two SANCUS tables (`tab_k3y.parquet`, `tab_k3y_cold.parquet`) are stored as folders of five parts to stay within the file-size limit; `pandas.read_parquet` reads each folder as one table, so the code needs no change.

## Layout

```
code/
  extract.sh        tshark export: one row per PFCP message
  ctd_filter.py     stream CTD5G captures from the archive, keep UDP/8805
  pfcp_state.py     the stateful N4 monitor (association table, sequence
                    streams, session table, pending transactions)
  build_tables.py   per-request tables with labels for the three datasets
  feats.py          feature families and the invariant checks I1-I6, A1
  exp_audit.py      dataset composition and single-feature shortcuts
  exp_transfer.py   within-dataset and cross-testbed detection
  exp_oneclass.py   benign-only (Isolation Forest) baselines
  exp_evasion.py    recall when an attacker avoids given invariants
  make_tables.py    LaTeX tables and number macros
  fig_results.py    result figures
work/               derived tables and result files
figs/               figures
paper/figs/         TikZ source of the overview figure
```

## Reproducing the results

```bash
pip install -r requirements.txt
cd code
# optional, from the raw captures (needs tshark >= 4.2):
#   ./extract.sh <capture.pcap> ../work/msg/<name>.tsv
#   python3 build_tables.py 5gatt ctd k3y            # session table at capture start
#   COLD=1 python3 build_tables.py 5gatt ctd k3y     # cold-start variant
python3 exp_audit.py
python3 exp_transfer.py && COLD=1 python3 exp_transfer.py
python3 exp_oneclass.py
python3 exp_evasion.py
python3 make_tables.py
python3 fig_results.py
```

`K3Y` is the internal name of the SANCUS dataset in file names.

## Invariants

| | Violation |
|---|---|
| I1 | sequence number outside the incumbent stream of its source |
| I2 | session request sent by a user-plane node or to a control-plane node |
| I3 | establishment request whose CP F-SEID names another address than the sender |
| I4 | modification or deletion of an unknown session |
| I5 | request from a peer without association or earlier requests |
| I6 | request rejected by the UPF |
| A1 | request unanswered (availability, reported separately) |

## Funding

Natural Science Foundation of Hunan Province, China (Grant No. 2024JJ5095).

## Licence

MIT (code). Derived tables follow the licences of the source datasets.
