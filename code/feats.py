"""Feature families and shared helpers."""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))

import numpy as np
import pandas as pd

W = _os.path.join(ROOT, 'work') + '/'
DATASETS = {'5G-Attacks': 'tab_5gatt.parquet', 'CTD5G': 'tab_ctd.parquet',
            'K3Y': 'tab_k3y.parquet'}
IMPL = {'5G-Attacks': 'Open5GS (2025)', 'CTD5G': 'free5GC v4.0', 'K3Y': 'Open5GS (2022)'}

# label marker in 5G-Attacks: kept out of every family, audited separately
LEAK = ['F_ip_hdr_len']
DROP_STATE = ['S_peer_assoc']          # association set-up precedes most captures


import os
SUF = '_cold' if os.environ.get('COLD', '0') == '1' else ''


def load(name):
    d = pd.read_parquet(W + DATASETS[name].replace('.parquet', SUF + '.parquet'))
    d['kind_mod'] = (d['kind'] == 'MOD').astype(int)
    d['kind_del'] = (d['kind'] == 'DEL').astype(int)
    d['kind_est'] = (d['kind'] == 'EST').astype(int)
    return d


def families(d):
    F = [c for c in d.columns if c.startswith('F_') and c not in LEAK]
    Wn = [c for c in d.columns if c.startswith('W_')]
    S = [c for c in d.columns if c.startswith('S_') and c not in DROP_STATE]
    S = S + ['kind_mod', 'kind_del', 'kind_est']
    R = ['R_reject', 'R_cause_ctx', 'R_noresp', 'R_unreach']
    return {
        'Packet fields': F,
        'Window statistics': Wn,
        'Fields + window': F + Wn,
        'Protocol state': S,
        'Protocol state + response': S + R,
        'All features': F + Wn + S + R,
    }


INV_NAMES = ['I1 Sequence outside the sender stream', 'I2 Role inversion',
             'I3 F-SEID address differs from sender', 'I4 Unknown session',
             'I5 Peer without association', 'I6 Rejected by the UPF']


def invariants(d):
    """Binary N4 invariant checks per request (columns I1..I6, A1)."""
    sess = d['kind'] != 'EST'
    out = pd.DataFrame(index=d.index)
    out['I1'] = ((d['S_seq_back'] + d['S_seq_bigjump'] + d['S_seq_newstream']
                  + d['S_seq_reuse']) > 0).astype(int)
    out['I2'] = ((d['S_role_viol'] + d['S_dst_role_viol']) > 0).astype(int)
    out['I3'] = ((d['kind'] == 'EST') & (d['S_fseid_ip_match'] == 0)).astype(int)
    out['I4'] = (sess & (d['S_ref_known'] == 0)).astype(int)
    out['I5'] = (d['S_peer_known'] == 0).astype(int)
    out['I6'] = d['R_reject'].astype(int)
    out['A1'] = ((d['R_noresp'] + d['R_unreach']) > 0).astype(int)
    return out


def rule_score(d, availability=False):
    """Training-free score: number of violated provenance invariants."""
    I = invariants(d)
    cols = ['I1', 'I2', 'I3', 'I4', 'I5', 'I6'] + (['A1'] if availability else [])
    return I[cols].sum(axis=1).astype(float)
