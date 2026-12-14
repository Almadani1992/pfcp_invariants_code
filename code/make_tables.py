"""LaTeX tables and number macros for Paper 10, generated from result files."""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))

import json
import numpy as np
import pandas as pd
from feats import load, invariants, rule_score

Wk = _os.path.join(ROOT, 'work') + '/'
G = _os.path.join(ROOT, 'paper', 'gen') + '/'
M = {}


def pct(x, d=1):
    v = 100 * x
    return '100' if round(v, d) == 100 else f'{v:.{d}f}'


# ---------------- Table 1: datasets
comp = pd.read_csv(Wk + 'audit_composition.csv').set_index('dataset')
single = pd.read_csv(Wk + 'audit_single.csv')
info = {
    '5G-Attacks': ('Open5GS, Kubernetes', '2025', 'Est.\\ flood, deletion, modification, PDN-0, restoration-TEID',
                   'IP timestamp option on attack packets; sequence number (AUC 1.000)'),
    'CTD5G': ('free5GC v4.0, UERANSIM', '2025', 'Est.\\ flood, deletion, DROP, DUPL, SEID fuzzing',
              'message-priority flag (AUC 1.000)'),
    'K3Y': ('Open5GS, UERANSIM', '2022', 'Est.\\ flood, deletion, DROP, DUPL',
            '7 benign session requests in 16 h'),
}
L = []
for nm in ['5G-Attacks', 'CTD5G', 'K3Y']:
    c = comp.loc[nm]
    impl, yr, att, sc = info[nm]
    L.append(f"{'SANCUS' if nm == 'K3Y' else nm} & {impl} & {yr} & {int(c.captures)} & {int(c.benign):,} & {int(c.attack):,} & {att} & {sc} \\\\")
open(G + 'tab_datasets.tex', 'w').write('\n'.join(L) + '\n')
for nm, k in [('5G-Attacks', 'FG'), ('CTD5G', 'CT'), ('K3Y', 'KY')]:
    c = comp.loc[nm]
    M[f'{k}ben'] = f"{int(c.benign):,}"; M[f'{k}att'] = f"{int(c.attack):,}"
    M[f'{k}req'] = f"{int(c.requests):,}"; M[f'{k}cap'] = str(int(c.captures))
for nm, k in [('5G-Attacks', 'FG'), ('CTD5G', 'CT')]:
    g = single[single.dataset == nm].set_index('feature').auc
    M[f'{k}aucSeq'] = f"{g.get('F_seqno', np.nan):.3f}"
    M[f'{k}aucHdr'] = f"{g.get('F_ip_hdr_len', np.nan):.3f}"
    M[f'{k}aucMP'] = f"{g.get('F_mp', np.nan):.3f}"

# ---------------- Table 2: cross-testbed results
c = pd.read_csv(Wk + 'res_cross.csv')
w = pd.read_csv(Wk + 'res_within.csv')
fams = ['Packet fields', 'Window statistics', 'Fields + window', 'Protocol state',
        'Protocol state + response', 'All features', 'Specification rules']
fl = {'Packet fields': 'Packet fields', 'Window statistics': 'Window statistics',
      'Fields + window': 'Fields + window', 'Protocol state': 'Protocol state',
      'Protocol state + response': 'State + response', 'All features': 'All features',
      'Specification rules': 'Invariant monitor (no training)'}


def ms(s, d=3, scale=1.0, best=False):
    m, sd = s.mean() * scale, s.std() * scale
    fmt = f'{{:.{d}f}}'
    txt = fmt.format(m) if (np.isnan(sd) or sd < 0.5 * 10 ** (-d)) else f"{fmt.format(m)}$\\pm${fmt.format(sd)}"
    return txt


L = []
for f in fams:
    row = [fl[f]]
    wv = w[w.family == f]
    for nm in ['5G-Attacks', 'CTD5G']:
        row.append(ms(wv[wv.dataset == nm].auc))
    for a, b in [('5G-Attacks', 'CTD5G'), ('CTD5G', '5G-Attacks')]:
        g = c[(c.source == a) & (c.target == b) & (c.family == f)]
        row += [ms(g.auc), ms(g.tpr, 1, 100), ms(g.fpr, 1, 100)]
    for a in ['5G-Attacks', 'CTD5G']:
        g = c[(c.source == a) & (c.target == 'K3Y') & (c.family == f)]
        row.append(ms(g.tpr, 1, 100))
    L.append(' & '.join(row) + ' \\\\')
    if f == 'All features':
        L.append('\\midrule')
open(G + 'tab_cross.tex', 'w').write('\n'.join(L) + '\n')


def getc(a, b, f, col):
    return c[(c.source == a) & (c.target == b) & (c.family == f)][col].mean()


for a, b, k in [('5G-Attacks', 'CTD5G', 'FC'), ('CTD5G', '5G-Attacks', 'CF')]:
    for f, kk in [('Packet fields', 'Fld'), ('Window statistics', 'Win'), ('Fields + window', 'FW'),
                  ('Protocol state', 'St'), ('Protocol state + response', 'StR'),
                  ('All features', 'All'), ('Specification rules', 'Rul')]:
        M[f'{k}auc{kk}'] = f"{getc(a, b, f, 'auc'):.3f}"
        M[f'{k}tpr{kk}'] = pct(getc(a, b, f, 'tpr'))
        M[f'{k}fpr{kk}'] = pct(getc(a, b, f, 'fpr'))
for a, k in [('5G-Attacks', 'FK'), ('CTD5G', 'CK')]:
    for f, kk in [('Packet fields', 'Fld'), ('Protocol state', 'St'), ('Protocol state + response', 'StR'),
                  ('All features', 'All'), ('Specification rules', 'Rul'), ('Window statistics', 'Win')]:
        M[f'{k}tpr{kk}'] = pct(getc(a, 'K3Y', f, 'tpr'))
for nm, k in [('5G-Attacks', 'FG'), ('CTD5G', 'CT')]:
    for f, kk in [('Packet fields', 'Fld'), ('Protocol state', 'St'), ('Specification rules', 'Rul'),
                  ('Window statistics', 'Win')]:
        M[f'{k}within{kk}'] = f"{w[(w.dataset == nm) & (w.family == f)].auc.mean():.3f}"

# ---------------- invariant monitor: recall / benign flags, crash split, cold start
for suf, tag in [('', ''), ('_cold', 'Cold')]:
    import feats
    feats.SUF = suf
    for nm, k in [('5G-Attacks', 'FG'), ('CTD5G', 'CT'), ('K3Y', 'KY')]:
        d = feats.load(nm); s = feats.rule_score(d) > 0
        M[f'{k}rulTpr{tag}'] = pct(s[d.y == 1].mean())
        if (d.y == 0).sum() > 100:
            M[f'{k}rulFpr{tag}'] = pct(s[d.y == 0].mean(), 2)
        if nm == '5G-Attacks':
            crash = d.capture.str.contains('pdn|cve', case=False)
            M[f'FGrulFprUp{tag}'] = pct(s[(d.y == 0) & ~crash].mean(), 2)
            M[f'FGrulFprCrash{tag}'] = pct(s[(d.y == 0) & crash].mean(), 1)
            M['FGcrashBen'] = f"{int(((d.y == 0) & crash).sum()):,}"
            M['FGupBen'] = f"{int(((d.y == 0) & ~crash).sum()):,}"
feats.SUF = ''
# unanswered share of the benign flags under UPF crash
d = load('5G-Attacks'); I = invariants(d)
crash = d.capture.str.contains('pdn|cve', case=False)
flag = I[['I1', 'I2', 'I3', 'I4', 'I5', 'I6']].sum(axis=1) > 0
bf = (d.y == 0) & crash & flag
M['FGcrashUnans'] = pct(I.loc[bf, 'A1'].mean(), 0)
M['FGcrashIfour'] = pct(I.loc[bf, 'I4'].mean(), 0)

# ---------------- evasion
e = pd.read_csv(Wk + 'evasion.csv'); e = e[e.family == 'ALL']
for nm, k in [('5G-Attacks', 'FG'), ('CTD5G', 'CT'), ('K3Y', 'KY')]:
    for sc, kk in [('Without I1 (in-stream sequence numbers)', 'NoI'), ('On-path insider (no I1, I3, I5)', 'Onpath'),
                   ('State-consistent insider (no I1, I3, I4, I5, I6)', 'Cons')]:
        M[f'{k}ev{kk}'] = pct(e[(e.dataset == nm) & (e.scenario == sc)].recall.values[0])

# ---------------- one-class
o = pd.read_csv(Wk + 'res_oneclass.csv').groupby(['source', 'target', 'family'])[['auc', 'tpr', 'fpr']].mean()
for a, b, k in [('CTD5G', '5G-Attacks', 'OCF'), ('5G-Attacks', 'CTD5G', 'OFC'), ('CTD5G', 'CTD5G', 'OCC'),
                ('5G-Attacks', '5G-Attacks', 'OFF')]:
    for f, kk in [('Packet fields', 'Fld'), ('Window statistics', 'Win'), ('Protocol state + response', 'StR')]:
        M[f'{k}auc{kk}'] = f"{o.loc[(a, b, f), 'auc']:.3f}"
        M[f'{k}tpr{kk}'] = pct(o.loc[(a, b, f), 'tpr'])
M['OCmaxTpr'] = pct(max(o.xs('Protocol state + response', level=2).tpr.max(), o.xs('Packet fields', level=2).tpr.max(),
                        o.xs('Window statistics', level=2).tpr.max()))

# ---------------- throughput
t = json.load(open(Wk + 'throughput.json'))
r = [v['msgs_per_s'] for v in t.values()]
M['thrMin'] = f"{min(r):,}"; M['thrMax'] = f"{max(r):,}"

# ---------------- invariant firing numbers for text
for nm, k in [('5G-Attacks', 'FG'), ('CTD5G', 'CT'), ('K3Y', 'KY')]:
    d = load(nm); I = invariants(d)
    for col in ['I1', 'I3', 'I4', 'I5', 'I6', 'A1']:
        cname = col.replace('1', 'one').replace('3', 'three').replace('4', 'four').replace('5', 'five').replace('6', 'six')
        M[f'{k}ben{cname}'] = pct(I.loc[d.y == 0, col].mean(), 2) if (d.y == 0).sum() > 100 else '--'
d = load('5G-Attacks'); I = invariants(d)
M['FGfloodUnans'] = pct(I.loc[d.family == 'EST_FLOOD', 'A1'].mean(), 0)

with open(G + 'macros.tex', 'w') as fh:
    for k, v in M.items():
        fh.write(f'\\newcommand{{\\{k}}}{{{v}}}\n')
print(len(M), 'macros'); print(open(G + 'tab_cross.tex').read())
