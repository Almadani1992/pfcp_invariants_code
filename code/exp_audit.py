"""Dataset audit: single-feature shortcuts and composition.

Writes work/audit_single.csv and work/audit_composition.csv.
"""
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score
from feats import load, families, invariants, W

rows = []
comp = []
for nm in ['5G-Attacks', 'CTD5G', 'K3Y']:
    d = load(nm)
    comp.append(dict(dataset=nm, captures=d.capture.nunique(), requests=len(d),
                     benign=int((d.y == 0).sum()), attack=int(d.y.sum()),
                     benign_est=int(((d.y == 0) & (d.kind == 'EST')).sum()),
                     benign_mod=int(((d.y == 0) & (d.kind == 'MOD')).sum()),
                     benign_del=int(((d.y == 0) & (d.kind == 'DEL')).sum()),
                     families=';'.join(sorted(d.loc[d.y == 1, 'family'].unique()))))
    if (d.y == 0).sum() < 200:
        continue
    cols = families(d)['Packet fields'] + ['F_ip_hdr_len'] + families(d)['Window statistics']
    for c in cols:
        x = d[c].astype(float).fillna(-1)
        if x.nunique() < 2:
            continue
        a = roc_auc_score(d.y, x)
        rows.append(dict(dataset=nm, feature=c, auc=max(a, 1 - a)))
s = pd.DataFrame(rows).sort_values(['dataset', 'auc'], ascending=[True, False])
s.to_csv(W + 'audit_single.csv', index=False)
pd.DataFrame(comp).to_csv(W + 'audit_composition.csv', index=False)
print(pd.DataFrame(comp).to_string())
for nm, g in s.groupby('dataset'):
    print(nm); print(g.head(8).round(3).to_string(index=False))
