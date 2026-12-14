"""Result figures for Paper 10 (MATLAB-like style)."""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))

import sys
sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from style import *
import numpy as np
import pandas as pd
from feats import load, invariants

Wk = _os.path.join(ROOT, 'work') + '/'
NICE = {'F_seqno': 'Sequence number', 'F_ip_hdr_len': 'IP header length',
        'F_has_fteid': 'F-TEID present', 'F_seid': 'Header SEID', 'W_n_hb': 'Heartbeats in window',
        'W_n_est': 'Establishments in window', 'W_n': 'Messages in window', 'W_bytes': 'Bytes in window',
        'F_mp': 'Message-priority flag', 'W_n_resp': 'Responses in window',
        'W_mean_size': 'Mean size in window', 'W_n_seid': 'SEIDs in window', 'F_ie81': 'IE 81 count',
        'F_ttl': 'IP TTL', 'F_pfcp_len': 'PFCP length', 'F_ip_len': 'IP length'}


def fig_shortcuts():
    s = pd.read_csv(Wk + 'audit_single.csv')
    fig, axs = plt.subplots(1, 2, figsize=(FULL, 1.9))
    for ax, (nm, tag) in zip(axs, [('5G-Attacks', '(a) 5G-Attacks (Open5GS)'),
                                   ('CTD5G', '(b) CTD5G (free5GC)')]):
        g = s[s.dataset == nm].head(6).iloc[::-1]
        cols = [HB[1] if f.startswith('F_') else HB[0] for f in g.feature]
        for i, (v, (c, h)) in enumerate(zip(g.auc, cols)):
            ax.barh(i, v, color=c, hatch=h, edgecolor='black', lw=0.5, height=0.62)
            ax.text(v + 0.005, i, f'{v:.3f}', va='center', fontsize=6.5)
        ax.set_yticks(range(len(g)))
        ax.set_yticklabels([NICE.get(f, f) for f in g.feature])
        ax.set_xlim(0.5, 1.06); ax.set_xlabel('Single-feature AUC (within dataset)')
        ax.set_title(tag, fontsize=7.5, pad=3)
    from matplotlib.patches import Patch
    h = [Patch(fc=HB[1][0], hatch=HB[1][1], ec='black', lw=0.5, label='Packet field'),
         Patch(fc=HB[0][0], hatch=HB[0][1], ec='black', lw=0.5, label='Window statistic')]
    fig.legend(handles=h, loc='upper center', ncol=2, bbox_to_anchor=(0.5, 1.13),
               frameon=True, edgecolor='black', fancybox=False)
    plt.tight_layout(w_pad=1.5); save(fig, 'fig_shortcuts')


FAMS = ['Packet fields', 'Window statistics', 'Fields + window', 'Protocol state',
        'Protocol state + response', 'Specification rules']
FLAB = ['Packet\nfields', 'Window\nstatistics', 'Fields +\nwindow', 'Protocol\nstate',
        'State +\nresponse', 'Specification\nrules']


def fig_transfer():
    w = pd.read_csv(Wk + 'res_within.csv').groupby(['dataset', 'family']).auc.agg(['mean', 'std'])
    c = pd.read_csv(Wk + 'res_cross.csv')
    cg = c.groupby(['source', 'target', 'family'])[['auc', 'fpr', 'tpr']].agg(['mean', 'std'])
    settings = [('w', '5G-Attacks', None, 'Within 5G-Attacks'), ('w', 'CTD5G', None, 'Within CTD5G'),
                ('c', '5G-Attacks', 'CTD5G', '5G-Attacks $\\rightarrow$ CTD5G'),
                ('c', 'CTD5G', '5G-Attacks', 'CTD5G $\\rightarrow$ 5G-Attacks')]
    fig, axs = plt.subplots(1, 2, figsize=(FULL, 2.25), gridspec_kw=dict(width_ratios=[1.55, 1]))
    ax = axs[0]
    x = np.arange(len(FAMS)); bw = 0.2
    for j, (kind, a, b, lab) in enumerate(settings):
        m, sd = [], []
        for f in FAMS:
            if kind == 'w':
                v = w.loc[(a, f)]; m.append(v['mean']); sd.append(0 if np.isnan(v['std']) else v['std'])
            else:
                v = cg.loc[(a, b, f)]; m.append(v[('auc', 'mean')]); sd.append(np.nan_to_num(v[('auc', 'std')]))
        ax.bar(x + (j - 1.5) * bw, m, bw, yerr=sd, color=HB[j][0], hatch=HB[j][1], edgecolor='black',
               lw=0.5, label=lab, error_kw=dict(lw=0.6, capsize=1.5))
    ax.axhline(0.5, color='black', lw=0.6, ls=':')
    ax.set_xticks(x); ax.set_xticklabels(FLAB, fontsize=6.6)
    ax.set_ylim(0, 1.05); ax.set_ylabel('AUC')
    leg(ax, loc='lower center', ncol=4, fontsize=6.2, bbox_to_anchor=(0.5, 1.01))
    ax.text(0.01, 0.03, '(a)', transform=ax.transAxes, fontsize=7)
    # (b) false-alarm rate on the target at the source operating point
    ax = axs[1]
    pairs = [('5G-Attacks', 'CTD5G', '5G-Attacks $\\rightarrow$ CTD5G'),
             ('CTD5G', '5G-Attacks', 'CTD5G $\\rightarrow$ 5G-Attacks')]
    for j, (a, b, lab) in enumerate(pairs):
        raw = [100 * cg.loc[(a, b, f)][('fpr', 'mean')] for f in FAMS]
        m = [max(v, 0.05) for v in raw]
        ax.bar(x + (j - 0.5) * 0.36, m, 0.36, color=HB[j + 2][0], hatch=HB[j + 2][1],
               edgecolor='black', lw=0.5, label=lab)
        for xi, v in zip(x + (j - 0.5) * 0.36, raw):
            ax.text(xi, max(v, 0.05) * 1.25, '0' if v == 0 else (f'{v:.1f}' if v < 10 else f'{v:.0f}'),
                    ha='center', fontsize=5.4)
    ax.set_yscale('log'); ax.set_ylim(0.05, 300)
    ax.set_xticks(x); ax.set_xticklabels(['Fields', 'Window', 'Fields+\nwindow', 'State', 'State+\nresp.',
                                          'Spec.\nrules'], fontsize=6.2, rotation=0)
    ax.set_ylabel('False alarms on target (%)')
    leg(ax, loc='lower center', ncol=2, fontsize=6.0, bbox_to_anchor=(0.5, 1.01))
    ax.text(0.01, 0.92, '(b)', transform=ax.transAxes, fontsize=7)
    plt.tight_layout(w_pad=1.0); save(fig, 'fig_transfer')


def fig_invariants():
    names = ['5G-Attacks', 'CTD5G', 'K3Y']
    order = {'BENIGN': 0, 'EST_FLOOD': 1, 'DEL_FLOOD': 2, 'MOD_DROP': 3, 'MOD_DUPL': 4,
             'MOD_OTHER': 5, 'PDN0': 6, 'RESTORE_TEID': 7}
    FAMN = {'BENIGN': 'Benign', 'EST_FLOOD': 'Establishment flood', 'DEL_FLOOD': 'Deletion flood',
            'MOD_DROP': 'Modification (DROP)', 'MOD_DUPL': 'Modification (DUPL)',
            'MOD_OTHER': 'SEID fuzzing', 'PDN0': 'PDN-0 fault', 'RESTORE_TEID': 'Restoration-TEID'}
    rows, labs, ns = [], [], []
    for nm in names:
        d = load(nm); I = invariants(d)
        I['P'] = (I[['I1', 'I2', 'I3', 'I4', 'I5', 'I6']].sum(axis=1) > 0).astype(int)
        t = I.groupby(d.family).mean()
        n = d.family.value_counts()
        for fam in sorted(t.index, key=lambda z: order[z]):
            rows.append(t.loc[fam, ['I1', 'I2', 'I3', 'I4', 'I5', 'I6', 'A1', 'P']].values)
            labs.append(f"{'SANCUS' if nm == 'K3Y' else nm}: {FAMN[fam]}"); ns.append(n[fam])
    M = np.array(rows, dtype=float)
    fig, ax = plt.subplots(figsize=(COL * 1.25, 3.3))
    im = ax.imshow(M, cmap='Blues', vmin=0, vmax=1, aspect='auto')
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            v = M[i, j]
            txt = ('0' if v == 0 else '1' if v == 1 else '>.99' if v >= 0.995
                   else f'{v:.2f}' if v >= 0.01 else '<.01')
            ax.text(j, i, txt, ha='center', va='center', fontsize=5.6,
                    color='white' if v > 0.6 else 'black')
    ax.set_xticks(range(8)); ax.set_xticklabels(['I1', 'I2', 'I3', 'I4', 'I5', 'I6', 'A1', 'Any I'], fontsize=6.5)
    ax.set_yticks(range(len(labs))); ax.set_yticklabels([f'{l} ({n:,})' for l, n in zip(labs, ns)], fontsize=5.8)
    ax.axvline(6.5, color='black', lw=0.8); ax.axvline(5.5, color='black', lw=0.5, ls='--')
    b = np.cumsum([sum(1 for l in labs if l.startswith('SANCUS' if nm == 'K3Y' else nm)) for nm in names])[:-1]
    for y in b:
        ax.axhline(y - 0.5, color='black', lw=0.8)
    ax.tick_params(top=False, right=False)
    cb = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02); cb.ax.tick_params(labelsize=6)
    cb.set_label('Share of requests flagged', fontsize=6.5)
    save(fig, 'fig_invariants')


def fig_robust():
    e = pd.read_csv(Wk + 'evasion.csv')
    e = e[e.family == 'ALL']
    sc = ['All checks', 'Without I1 (in-stream sequence numbers)', 'Without I4 (only existing sessions)',
          'Without I6 (well-formed, accepted requests)', 'On-path insider (no I1, I3, I5)',
          'State-consistent insider (no I1, I3, I4, I5, I6)']
    sl = ['All\nchecks', 'No I1', 'No I4', 'No I6', 'On-path\ninsider', 'State-\nconsistent']
    fig, axs = plt.subplots(1, 2, figsize=(FULL, 2.0), gridspec_kw=dict(width_ratios=[1.35, 1]))
    ax = axs[0]; x = np.arange(len(sc)); bw = 0.26
    for j, nm in enumerate(['5G-Attacks', 'CTD5G', 'K3Y']):
        v = [e[(e.dataset == nm) & (e.scenario == s)].recall.values[0] for s in sc]
        ax.bar(x + (j - 1) * bw, v, bw, color=HB[j][0], hatch=HB[j][1], edgecolor='black', lw=0.5,
               label='SANCUS' if nm == 'K3Y' else nm)
        for xi, vi in zip(x + (j - 1) * bw, v):
            if vi < 0.05:
                ax.text(xi, vi + 0.02, f'{vi:.2f}'.replace('0.00', '0'), ha='center', fontsize=5.4)
    ax.set_xticks(x); ax.set_xticklabels(sl, fontsize=6.4); ax.set_ylim(0, 1.15)
    ax.set_ylabel('Attack recall'); leg(ax, loc='upper right', ncol=3, fontsize=6.2)
    ax.text(0.01, 0.92, '(a)', transform=ax.transAxes, fontsize=7)
    # (b) session-table initialisation: snapshot vs cold start (specification rules)
    ax = axs[1]
    import feats
    vals = {}
    for mode in ['snap', 'cold']:
        feats.SUF = '' if mode == 'snap' else '_cold'
        for nm in ['5G-Attacks', 'CTD5G']:
            d = feats.load(nm); s = feats.rule_score(d) > 0
            crash = d.capture.str.contains('pdn|cve', case=False) if nm == '5G-Attacks' else d.capture == '__'
            vals[(mode, nm, 'all')] = 100 * s[d.y == 0].mean()
            vals[(mode, nm, 'up')] = 100 * s[(d.y == 0) & (~crash)].mean()
    feats.SUF = ''
    groups = [('5G-Attacks', 'all', '5G-Attacks\nall captures'), ('5G-Attacks', 'up', '5G-Attacks\nUPF running'),
              ('CTD5G', 'all', 'CTD5G\nall captures')]
    x = np.arange(len(groups))
    for j, (mode, lab) in enumerate([('snap', 'Table at capture start'), ('cold', 'Cold start')]):
        v = [max(vals[(mode, a, b)], 1e-2) for a, b, _ in groups]
        ax.bar(x + (j - 0.5) * 0.36, v, 0.36, color=HB[j + 3][0], hatch=HB[j + 3][1], edgecolor='black', lw=0.5, label=lab)
        for xi, vi in zip(x + (j - 0.5) * 0.36, v):
            ax.text(xi, vi * 1.15, f'{vi:.2f}' if vi < 1 else f'{vi:.1f}', ha='center', fontsize=5.6)
    ax.set_yscale('log'); ax.set_ylim(0.05, 200)
    ax.set_xticks(x); ax.set_xticklabels([g[2] for g in groups], fontsize=6.2)
    ax.set_ylabel('Benign requests flagged (%)'); leg(ax, loc='upper right', fontsize=6.0)
    ax.text(0.01, 0.92, '(b)', transform=ax.transAxes, fontsize=7)
    plt.tight_layout(w_pad=1.0); save(fig, 'fig_robust')


if __name__ == '__main__':
    fig_shortcuts(); fig_transfer(); fig_invariants(); fig_robust()
    print('ok')
