"""Build per-request feature tables for the three PFCP datasets.

Outputs work/tab_<dataset>.parquet with columns:
  dataset, capture, t, kind, y (1 = attack), family, F_*, W_*, S_*, R_*
"""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))

import glob
import os
import sys
import numpy as np
import pandas as pd
import pfcp_state as P
SNAP = os.environ.get('COLD', '0') != '1'
SUF = '' if SNAP else '_cold'

W = _os.path.join(ROOT, 'work') + '/'
M = W + 'msg/'


def family_from_rows(g):
    """Name an attack episode from its own requests."""
    k = g['kind'].value_counts()
    top = k.index[0]
    if top == 'EST':
        return 'EST_FLOOD'
    if top == 'DEL':
        return 'DEL_FLOOD'
    if g['F_dupl'].mean() > 0.5:
        return 'MOD_DUPL'
    if g['F_drop'].mean() > 0.5:
        return 'MOD_DROP'
    return 'MOD_OTHER'


def fivegatt():
    rows = []
    for f in sorted(glob.glob(M + '5gatt_*.tsv')):
        cap = os.path.basename(f)[6:-4]
        raw, r = P.run(f, snapshot=SNAP)
        if len(r) == 0:
            continue
        r['y'] = (r['F_ip_hdr_len'] > 20).astype(int)
        if 'cve' in cap.lower():
            # dataset rule for PFCP Restoration-TEID (CVE-2025-29646):
            # an F-TEID above 1024*4*16 in the CVE capture
            r.loc[r['_teid_max'] > 1024 * 4 * 16, 'y'] = 1
        lc = cap.lower()
        fam = ('EST_FLOOD' if ('flood' in lc or 'dos' in lc) else
               'DEL_FLOOD' if 'deletion' in lc else
               'MOD_DROP' if 'modification' in lc else
               'PDN0' if 'pdn' in lc else
               'RESTORE_TEID' if 'cve' in lc else 'NONE')
        r['family'] = np.where(r['y'] == 1, fam, 'BENIGN')
        r['capture'] = cap
        rows.append(r)
    d = pd.concat(rows, ignore_index=True)
    d['dataset'] = '5G-Attacks'
    return d


def ctd():
    pairs = {1: 2, 2: 3, 3: 4, 4: 1}
    rows = []
    for o, p in pairs.items():
        a = pd.read_csv(M + f'ctd_both_original_{o}.tsv', sep='\t', dtype=str,
                        keep_default_na=False)
        evil_frames = set(a.loc[(a['ip.src'] == '10.100.200.66') |
                                (a['ip.dst'] == '10.100.200.66'), 'frame.number'])
        # processed and original are aligned row by row (checked); map by row
        raw, r = P.run(M + f'ctd_both_processed_{p}.tsv', snapshot=SNAP)
        b = pd.read_csv(M + f'ctd_both_processed_{p}.tsv', sep='\t', dtype=str,
                        keep_default_na=False)
        b['evil'] = [fn in evil_frames for fn in a['frame.number']]
        evil_by_frame = dict(zip(b['frame.number'].astype(int), b['evil']))
        r['y'] = r['frame'].map(evil_by_frame).fillna(False).astype(int)
        r['capture'] = f'both_{o}'
        # episodes: consecutive attack requests from one (rewritten) source
        r['family'] = 'BENIGN'
        att = r[r.y == 1]
        ep = (att['src'] != att['src'].shift()).cumsum()
        for _, g in att.groupby(ep):
            r.loc[g.index, 'family'] = family_from_rows(g)
        rows.append(r)
    for f in sorted(glob.glob(M + 'ctd_benign_processed_*.tsv')):
        raw, r = P.run(f, snapshot=SNAP)
        r['y'] = 0
        r['family'] = 'BENIGN'
        r['capture'] = os.path.basename(f)[4:-4]
        rows.append(r)
    d = pd.concat(rows, ignore_index=True)
    d['dataset'] = 'CTD5G'
    return d


def k3y():
    rows = []
    for f in sorted(glob.glob(M + 'k3y_*.tsv')):
        cap = os.path.basename(f)[4:-4]
        raw, r = P.run(f, snapshot=SNAP)
        # the malicious SMF is the peer that sends the bulk of session requests
        # but never appears in the legitimate SMF capture; identify it as the
        # address sending most session requests (verified against MSMF.pcap)
        src_counts = r['src'].value_counts()
        evil = src_counts.index[0]
        r['y'] = (r['src'] == evil).astype(int)
        lc = cap.lower()
        fam = ('EST_FLOOD' if 'establishment' in lc else 'DEL_FLOOD' if 'deletion' in lc
               else 'MOD_DUPL' if 'dupl' in lc else 'MOD_DROP')
        r['family'] = np.where(r['y'] == 1, fam, 'BENIGN')
        r['capture'] = cap
        r['_evil_ip'] = evil
        rows.append(r)
    d = pd.concat(rows, ignore_index=True)
    d['dataset'] = 'K3Y'
    return d


if __name__ == '__main__':
    which = sys.argv[1:] or ['5gatt', 'ctd', 'k3y']
    fn = {'5gatt': fivegatt, 'ctd': ctd, 'k3y': k3y}
    for w in which:
        d = fn[w]()
        d = d.drop(columns=[c for c in d.columns if c.startswith('_') and c not in ('_evil_ip', '_teid_max')])
        d.to_parquet(W + f'tab_{w}{SUF}.parquet')
        print(w, len(d), d.y.sum(), d.groupby('family').size().to_dict())
