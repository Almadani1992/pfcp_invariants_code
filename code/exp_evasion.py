"""Attack recall of the invariant monitor under evasion assumptions.

Each scenario removes the invariants an attacker of that capability could
avoid; recall = share of attack requests that still violate one or more of
the remaining invariants.  Writes work/evasion.csv.
"""
import pandas as pd
from feats import load, invariants, W

SCEN = {
    'All checks': ['I1', 'I2', 'I3', 'I4', 'I5', 'I6'],
    'Without I1 (in-stream sequence numbers)': ['I2', 'I3', 'I4', 'I5', 'I6'],
    'Without I4 (only existing sessions)': ['I1', 'I2', 'I3', 'I5', 'I6'],
    'Without I6 (well-formed, accepted requests)': ['I1', 'I2', 'I3', 'I4', 'I5'],
    'On-path insider (no I1, I3, I5)': ['I2', 'I4', 'I6'],
    'State-consistent insider (no I1, I3, I4, I5, I6)': ['I2'],
}
rows = []
for nm in ['5G-Attacks', 'CTD5G', 'K3Y']:
    d = load(nm)
    I = invariants(d)
    for sc, cols in SCEN.items():
        hit = I[cols].sum(axis=1) > 0
        for fam, g in d[d.y == 1].groupby('family'):
            rows.append(dict(dataset=nm, scenario=sc, family=fam, n=len(g),
                             recall=float(hit[g.index].mean())))
        rows.append(dict(dataset=nm, scenario=sc, family='ALL', n=int(d.y.sum()),
                         recall=float(hit[d.y == 1].mean()),
                         benign_flag=float(hit[d.y == 0].mean()) if (d.y == 0).sum() > 200 else None))
r = pd.DataFrame(rows)
r.to_csv(W + 'evasion.csv', index=False)
pd.set_option('display.width', 200)
print(r[r.family == 'ALL'].pivot(index='scenario', columns='dataset', values='recall').round(3))
print(r[r.family != 'ALL'].pivot_table(index=['dataset', 'family'], columns='scenario', values='recall').round(2).to_string())
