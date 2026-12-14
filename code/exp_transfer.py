"""Within-dataset and cross-testbed detection of PFCP session attacks.

Writes work/res_within.csv and work/res_cross.csv.
"""
import sys
import warnings
import numpy as np
import pandas as pd
import lightgbm as lgb
from sklearn.metrics import roc_auc_score, average_precision_score
from feats import load, families, rule_score, W, SUF

warnings.filterwarnings('ignore')
SEEDS = [0, 1, 2]
MIN_BENIGN = 200          # below this, a target's false-alarm rate is not reported


def model(seed):
    return lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31,
                              min_child_samples=20, subsample=0.8, subsample_freq=1,
                              colsample_bytree=0.8, class_weight='balanced',
                              random_state=seed, verbose=-1, n_jobs=1)


def thr_at_fpr(score_benign, fpr=0.01):
    return np.quantile(score_benign, 1 - fpr) if len(score_benign) else np.inf


def metrics(y, s, thr):
    out = {'n': len(y), 'n_att': int(y.sum()), 'n_ben': int((y == 0).sum())}
    if 0 < y.sum() < len(y):
        out['auc'] = roc_auc_score(y, s)
        out['ap'] = average_precision_score(y, s)
    else:
        out['auc'] = out['ap'] = np.nan
    out['tpr'] = float((s[y == 1] > thr).mean()) if y.sum() else np.nan
    out['fpr'] = float((s[y == 0] > thr).mean()) if (y == 0).sum() >= MIN_BENIGN else np.nan
    return out


def groups_within(d):
    """Folds by capture; benign-only captures are spread over the folds."""
    caps = d['capture'].unique()
    att_caps = [c for c in caps if d.loc[d.capture == c, 'y'].sum() > 0]
    ben_caps = [c for c in caps if c not in att_caps]
    k = len(att_caps)
    fold = {c: i for i, c in enumerate(att_caps)}
    for j, c in enumerate(ben_caps):
        fold[c] = j % k
    return d['capture'].map(fold).values, k


def run_within(names):
    rows = []
    for nm in names:
        d = load(nm)
        fams = families(d)
        g, k = groups_within(d)
        for fam, cols in fams.items():
            for seed in SEEDS:
                s = np.zeros(len(d))
                for f in range(k):
                    tr, te = g != f, g == f
                    if d.y[tr].nunique() < 2:
                        continue
                    m = model(seed).fit(d.loc[tr, cols], d.y[tr])
                    s[te] = m.predict_proba(d.loc[te, cols])[:, 1]
                r = metrics(d.y.values, s, 0.5)
                rows.append(dict(dataset=nm, family=fam, seed=seed, **r))
        r = metrics(d.y.values, rule_score(d).values, 0.5)
        rows.append(dict(dataset=nm, family='Specification rules', seed=0, **r))
        print(nm, 'done', flush=True)
    return pd.DataFrame(rows)


def run_cross(names):
    data = {nm: load(nm) for nm in names}
    rows = []
    for src in [n for n in names if n != 'K3Y']:
        ds = data[src]
        fams = families(ds)
        for tgt in names:
            if tgt == src:
                continue
            dt = data[tgt]
            for fam, cols in fams.items():
                cols = [c for c in cols if c in dt.columns]
                for seed in SEEDS:
                    m = model(seed).fit(ds[cols], ds.y)
                    s_src = m.predict_proba(ds[cols])[:, 1]
                    thr = thr_at_fpr(s_src[ds.y.values == 0])
                    s = m.predict_proba(dt[cols])[:, 1]
                    r = metrics(dt.y.values, s, thr)
                    # per attack family detection at the source threshold
                    for fa, gg in dt[dt.y == 1].groupby('family'):
                        r[f'tpr_{fa}'] = float((s[gg.index] > thr).mean())
                    rows.append(dict(source=src, target=tgt, family=fam, seed=seed, **r))
            # rules need no training: threshold = at least one violation
            sc = rule_score(dt).values
            r = metrics(dt.y.values, sc, 0.5)
            for fa, gg in dt[dt.y == 1].groupby('family'):
                r[f'tpr_{fa}'] = float((sc[gg.index] > 0.5).mean())
            rows.append(dict(source=src, target=tgt, family='Specification rules', seed=0, **r))
            print(src, '->', tgt, flush=True)
    return pd.DataFrame(rows)


if __name__ == '__main__':
    names = ['5G-Attacks', 'CTD5G', 'K3Y']
    # K3Y holds 7 benign session requests: test-only (attack recall)
    w = run_within(['5G-Attacks', 'CTD5G'])
    w.to_csv(W + f'res_within{SUF}.csv', index=False)
    c = run_cross(names)
    c.to_csv(W + f'res_cross{SUF}.csv', index=False)
    pd.set_option('display.width', 200)
    print(w.groupby(['dataset', 'family'])[['auc', 'ap']].mean().round(3))
    print(c.groupby(['source', 'target', 'family'])[['auc', 'tpr', 'fpr']].mean().round(3))
