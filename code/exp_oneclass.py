"""Benign-only anomaly detection across testbeds (Isolation Forest).

Train on the benign requests of one testbed, score every testbed.
Writes work/res_oneclass.csv.
"""
import warnings
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from feats import load, families, W, SUF
from exp_transfer import metrics, thr_at_fpr

warnings.filterwarnings('ignore')
FAMS = ['Packet fields', 'Window statistics', 'Protocol state + response']
names = ['5G-Attacks', 'CTD5G', 'K3Y']
data = {n: load(n) for n in names}
rows = []
for src in ['5G-Attacks', 'CTD5G']:
    ds = data[src]
    for fam in FAMS:
        cols = families(ds)[fam]
        b = ds[ds.y == 0]
        for seed in [0, 1, 2]:
            sc = RobustScaler().fit(b[cols])
            m = IsolationForest(n_estimators=200, random_state=seed, n_jobs=1).fit(sc.transform(b[cols]))
            thr = thr_at_fpr(-m.score_samples(sc.transform(b[cols])))
            for tgt in names:
                dt = data[tgt]
                s = -m.score_samples(sc.transform(dt[cols]))
                r = metrics(dt.y.values, s, thr)
                rows.append(dict(source=src, target=tgt, family=fam, seed=seed,
                                 setting='within' if tgt == src else 'cross', **r))
r = pd.DataFrame(rows)
r.to_csv(W + f'res_oneclass{SUF}.csv', index=False)
pd.set_option('display.width', 200)
print(r.groupby(['source', 'target', 'family'])[['auc', 'tpr', 'fpr']].mean().round(3))
