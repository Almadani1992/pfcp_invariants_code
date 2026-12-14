"""Stateful N4 (PFCP) monitor.

Reads the per-message TSV written by extract.sh and returns one row per
PFCP session-management request (Establishment 50, Modification 52,
Deletion 54).  Each row carries three feature families:

  F_* : packet-field features (what single-packet IDSs use)
  W_* : window statistics over the preceding 10 s of N4 traffic
  S_* : protocol-state features from the association / session tables,
        per-peer sequence tracking and the matched response

All S_* features are computed causally (request-time features use only
earlier messages; the R_* subset adds the matched response).
"""
import numpy as np
import pandas as pd
from collections import defaultdict, deque

REQ_TYPES = {50: 'EST', 52: 'MOD', 54: 'DEL'}
RESP_OF = {50: 51, 52: 53, 54: 55, 1: 2, 5: 6, 7: 8, 9: 10, 56: 57}
NODE_REQ = {1, 5, 7, 9}          # heartbeat, association setup/update/release
SEQ_MOD = 1 << 24
STREAM_GAP = 1000                # max forward step within one sender's stream
SILENCE = 120.0                  # s without any message from a peer
COMMON_IES = [10, 21, 39, 44, 57, 60, 96, 1, 3, 2, 4, 5, 6, 7, 8, 9, 11, 19,
              20, 22, 42, 56, 81, 84, 108, 109]


def _ints(x, base=10):
    if not isinstance(x, str) or x == '':
        return []
    out = []
    for t in x.split(';'):
        t = t.strip()
        if t == '':
            continue
        try:
            out.append(int(t, 16) if t.startswith('0x') else int(t, base))
        except ValueError:
            pass
    return out


def _first(x):
    if not isinstance(x, str) or x == '':
        return ''
    return x.split(';')[0]


def _flag(x):
    if not isinstance(x, str) or x == '':
        return 0
    return int(any(t == 'True' or t == '1' for t in x.split(';')))


def load_tsv(path):
    df = pd.read_csv(path, sep='\t', dtype=str, keep_default_na=False,
                     on_bad_lines='skip')
    # a frame may carry several PFCP messages (rare); keep the first type
    df['t'] = pd.to_numeric(df['frame.time_epoch'], errors='coerce')
    df['mtype'] = df['pfcp.msg_type'].map(lambda s: int(_first(s)) if _first(s).isdigit() else -1)
    df = df[df['mtype'] >= 0].sort_values(['t', 'frame.number'], kind='stable')
    return df.reset_index(drop=True)


def seq_delta(a, b):
    d = (a - b) % SEQ_MOD
    if d > SEQ_MOD // 2:
        d -= SEQ_MOD
    return d


def initial_sessions(df):
    """Sessions that exist when the capture starts.

    A deployed monitor runs continuously and knows every session.  A capture
    starts mid-stream, so sessions created earlier are recovered here: a
    modification or deletion that the UPF accepts for an SEID whose
    establishment was not captured before it.
    """
    est = set(); seeds = {}
    req = {}
    for r in df.itertuples(index=False):
        rd = r._asdict(); m = rd['mtype']
        src = str(rd.get('ip_src')); dst = str(rd.get('ip_dst'))
        if ';' in src:
            continue
        sq = _ints(rd.get('pfcp_seqno', '')); sq = sq[0] if sq else -1
        seids = _ints(rd.get('pfcp_seid', ''))
        if m in (50, 52, 54):
            req[(src, dst, sq)] = (m, seids[0] if seids else None)
        elif m in (51, 53, 55):
            q = req.pop((dst, src, sq), None)
            c = _ints(rd.get('pfcp_cause', ''))
            if q is None or not c or c[0] != 1:
                continue
            if q[0] == 50 and len(seids) > 1:
                est.add(seids[1])
            elif q[0] in (52, 54) and q[1] is not None and q[1] not in est \
                    and q[1] not in seeds:
                seeds[q[1]] = dst
    return list(seeds.items())


def build(df, window=10.0, snapshot=True):
    """Return a DataFrame with one row per session request."""
    peers = {}                       # ip -> dict(assoc, node_id, rts, last_seq, first_t)
    sess = {}                        # up_seid -> dict(owner, cp_ip, cp_seid, t_est, n_mod, ue)
    dead = {}                        # up_seid -> deletion time
    pending = {}                     # (src, dst, seq) -> row index in out
    hist = deque()                   # (t, mtype, size, src, seid)
    req_hist = defaultdict(deque)    # src -> deque of session-request times
    last_key = {}                    # (src, mtype, seid) -> t  (duplicates)
    ue_in_use = {}                   # ue ip -> up_seid
    out = []
    up_nodes, cp_nodes = set(), set()
    if snapshot:
        for h, owner in initial_sessions(df):
            sess[h] = dict(owner=owner, cp_seid=None, t_est=df['t'].iloc[0],
                           n_mod=0, ue=None)

    for r in df.itertuples(index=False):
        rd = r._asdict()
        t = rd['t']; m = rd['mtype']
        src = rd.get('ip_src'); dst = rd.get('ip_dst')
        if ';' in str(src):
            # ICMP error quoting a PFCP request: the peer is unreachable
            ins = str(src).split(';')[-1]; ind = str(dst).split(';')[-1]
            sq = _ints(rd.get('pfcp_seqno', ''))
            pend = pending.get((ins, ind, sq[0] if sq else -1))
            if pend is not None and pend[0] == 'sess':
                out[pend[1]]['R_unreach'] = 1
            continue
        seq = _ints(rd.get('pfcp_seqno', ''))
        seq = seq[0] if seq else -1
        seids = _ints(rd.get('pfcp_seid', ''))
        s_flag = _flag(rd.get('pfcp_s', ''))
        hseid = seids[0] if (s_flag and seids) else None
        _l = str(rd.get('ip_len', '')).split(';')[0]
        size = int(_l) if _l.isdigit() else 0
        cause = _ints(rd.get('pfcp_cause', ''))
        cause = cause[0] if cause else -1

        # ---------------- window statistics (before adding this message) --
        while hist and hist[0][0] < t - window:
            hist.popleft()

        p = peers.setdefault(src, dict(assoc=0, node_id='', rts=None,
                                       last_seq=None, first_t=t, n_req=0, last_t=t))
        # PFCP path failure: after a long silence the peer may have restarted,
        # so its sequence counter is no longer comparable
        if t - p.get('last_t', t) > SILENCE:
            p['last_seq'] = None
        p['last_t'] = t

        is_req = m in REQ_TYPES or m in NODE_REQ
        if is_req:
            # ------------- sequence tracking (all requests share a counter).
            # One address can carry several senders (spoofing), so requests
            # are assigned to sequence streams; deviations are measured from
            # the incumbent stream, i.e. the longest-running one.
            streams = p.setdefault('streams', [])
            streams[:] = [z for z in streams if t - z['t_last'] <= SILENCE]
            inc = min(streams, key=lambda z: z['t_first']) if streams else None
            if inc is None:
                dseq = 0; seq_first = 1
            else:
                dseq = seq_delta(seq, inc['last']); seq_first = 0
            home = None
            for z in streams:
                dz = seq_delta(seq, z['last'])
                if 0 <= dz <= STREAM_GAP:
                    home = z; break
            cur_key = (m, _first(rd.get('pfcp_seid', '')))
            seq_reuse = int(home is not None and seq == home['last']
                            and home.get('key') not in (None, cur_key))
            if home is None:
                home = dict(last=seq, t_first=t, t_last=t, key=cur_key)
                streams.append(home)
            else:
                home['last'] = seq; home['t_last'] = t; home['key'] = cur_key
            new_stream = int(inc is not None and home is not inc)
        if m in NODE_REQ:
            nid = _first(rd.get('pfcp_node_id_ipv4', '')) or _first(rd.get('pfcp_node_id_fqdn', ''))
            rts = _first(rd.get('pfcp_recovery_time_stamp', ''))
            if m == 5:
                p['assoc_req'] = 1
            if nid:
                p['node_id_seen'] = nid
            if rts:
                p['rts_last'] = rts
            p['last_seq'] = seq
            p['n_req'] += 1
            pending[(src, dst, seq)] = ('node', m, src)
        elif m in REQ_TYPES:
            ws = np.array([h[1] for h in hist]) if hist else np.array([], dtype=int)
            wsz = np.array([h[2] for h in hist]) if hist else np.array([])
            wt = np.array([h[0] for h in hist]) if hist else np.array([])
            row = dict(t=t, src=src, dst=dst, mtype=m, kind=REQ_TYPES[m],
                       frame=int(_first(rd.get('frame_number', '0')) or 0))
            # ---- packet-field features
            iet = _ints(rd.get('pfcp_ie_type', ''))
            row.update({
                'F_mtype': m,
                'F_ip_hdr_len': int(_first(rd.get('ip_hdr_len', '20')) or 20),
                'F_ip_len': size,
                'F_ttl': int(_first(rd.get('ip_ttl', '64')) or 64),
                'F_udp_len': int(_first(rd.get('udp_length', '0')) or 0),
                'F_pfcp_len': (_ints(rd.get('pfcp_length', '')) or [0])[0],
                'F_mp': _flag(rd.get('pfcp_mp_flag', '')),
                'F_seqno': seq,
                'F_seid': hseid if hseid is not None else -1,
                'F_n_ie': len(iet),
                'F_n_pdr': len(_ints(rd.get('pfcp_pdr_id', ''))),
                'F_n_far': len(_ints(rd.get('pfcp_far_id', ''))),
                'F_drop': _flag(rd.get('pfcp_apply_action_drop', '')),
                'F_forw': _flag(rd.get('pfcp_apply_action_forw', '')),
                'F_buff': _flag(rd.get('pfcp_apply_action_buff', '')),
                'F_nocp': _flag(rd.get('pfcp_apply_action_nocp', '')),
                'F_dupl': _flag(rd.get('pfcp_apply_action_dupl', '')),
                'F_has_ueip': int(bool(_first(rd.get('pfcp_ue_ip_addr_ipv4', '')))),
                'F_has_fteid': int(bool(_first(rd.get('pfcp_f_teid_teid', '')))),
                '_teid_max': max(_ints(rd.get('pfcp_f_teid_teid', '')) or [-1]),
            })
            for ie in COMMON_IES:
                row[f'F_ie{ie}'] = iet.count(ie)
            # ---- window statistics (flow-style)
            n = len(ws)
            row.update({
                'W_n': n,
                'W_n_est': int((ws == 50).sum()), 'W_n_mod': int((ws == 52).sum()),
                'W_n_del': int((ws == 54).sum()), 'W_n_hb': int(((ws == 1) | (ws == 2)).sum()),
                'W_n_resp': int(np.isin(ws, [51, 53, 55]).sum()),
                'W_bytes': float(wsz.sum()) if n else 0.0,
                'W_mean_size': float(wsz.mean()) if n else 0.0,
                'W_iat_mean': float(np.diff(wt).mean()) if n > 2 else window,
                'W_iat_std': float(np.diff(wt).std()) if n > 2 else 0.0,
                'W_n_seid': len({h[4] for h in hist if h[4] is not None}),
            })
            # ---- protocol-state features (request time)
            S = {}
            S['S_peer_assoc'] = int(p.get('assoc_ok', 0))
            S['S_peer_known'] = int(p['n_req'] > 0 or p.get('assoc_ok', 0) == 1)
            S['S_seq_first'] = seq_first
            S['S_seq_back'] = int(not seq_first and dseq < 0)
            S['S_seq_repeat'] = int(not seq_first and dseq == 0)
            S['S_seq_jump'] = float(np.log1p(abs(dseq))) if not seq_first else 0.0
            S['S_seq_bigjump'] = int(not seq_first and abs(dseq) > STREAM_GAP)
            S['S_seq_newstream'] = new_stream
            S['S_seq_reuse'] = seq_reuse
            # session-table references
            if m == 50:
                fseid_ip = _first(rd.get('pfcp_f_seid_ipv4', ''))
                cp_seid = seids[1] if len(seids) > 1 else (seids[0] if seids and not s_flag else None)
                ue = _first(rd.get('pfcp_ue_ip_addr_ipv4', ''))
                S['S_ref_known'] = 1
                S['S_ref_dead'] = 0
                S['S_owner_match'] = 1
                S['S_fseid_ip_match'] = int(fseid_ip == src) if fseid_ip else 0
                S['S_cpseid_reuse'] = int(any(v['cp_seid'] == cp_seid and v['owner'] == src
                                             for v in sess.values())) if cp_seid is not None else 0
                S['S_ue_in_use'] = int(ue in ue_in_use) if ue else 0
                S['S_sess_age'] = 0.0
                S['S_sess_nmod'] = 0.0
                row['_cp_seid'] = cp_seid; row['_ue'] = ue
            else:
                s = sess.get(hseid)
                S['S_ref_known'] = int(s is not None)
                S['S_ref_dead'] = int(s is None and hseid in dead)
                S['S_owner_match'] = int(s is not None and s['owner'] == src)
                S['S_fseid_ip_match'] = 1
                S['S_cpseid_reuse'] = 0
                S['S_ue_in_use'] = 0
                S['S_sess_age'] = float(np.log1p(t - s['t_est'])) if s is not None else -1.0
                S['S_sess_nmod'] = float(np.log1p(s['n_mod'])) if s is not None else -1.0
            k = (src, m, row.get('_cp_seid') if m == 50 else hseid)
            S['S_dup_1s'] = int(k in last_key and t - last_key[k] < 1.0)
            last_key[k] = t
            # burst ratio: session requests from this peer in the last 1 s vs last 60 s
            q = req_hist[src]
            while q and q[0] < t - 60:
                q.popleft()
            n1 = sum(1 for x in q if x >= t - 1.0)
            S['S_burst'] = float(np.log1p(n1) - np.log1p(len(q) / 60.0))
            S['S_req_per_sess'] = float(np.log1p(n1) - np.log1p(len(sess)))
            q.append(t)
            # roles learned from earlier traffic: CP nodes send session requests,
            # UP nodes answer them
            S['S_role_viol'] = int(src in up_nodes)
            S['S_dst_role_viol'] = int(dst in cp_nodes and dst not in up_nodes)
            row.update(S)
            row['_hseid'] = hseid
            pending[(src, dst, seq)] = ('sess', len(out), src)
            out.append(row)
            p['last_seq'] = seq
            p['n_req'] += 1
        else:
            # ---------------- responses: update tables, attach outcome
            key = (dst, src, seq)
            if m in (51, 53, 55) and (dst, src, seq) in pending:
                up_nodes.add(src); cp_nodes.add(dst)
            pend = pending.pop(key, None)
            if pend is not None:
                if pend[0] == 'node':
                    if m == 6 and cause == 1:      # association setup accepted
                        peers[dst]['assoc_ok'] = 1
                    if m in (2, 6):
                        peers[dst]['hb_ok'] = 1
                else:
                    i = pend[1]; rq = out[i]
                    rq['R_cause_ok'] = int(cause == 1)
                    rq['R_reject'] = int(cause != 1)
                    rq['R_cause_ctx'] = int(cause == 65)
                    rq['R_cause'] = cause
                    rq['R_rtt'] = float(np.log1p(1e3 * max(t - rq['t'], 0)))
                    if rq['mtype'] == 50 and cause == 1:
                        up = seids[1] if len(seids) > 1 else None
                        if up is not None:
                            sess[up] = dict(owner=rq['src'], cp_seid=rq.get('_cp_seid'),
                                            t_est=rq['t'], n_mod=0, ue=rq.get('_ue'))
                            if rq.get('_ue'):
                                ue_in_use[rq['_ue']] = up
                    elif rq['mtype'] == 52 and cause == 1:
                        h = rq['_hseid']
                        if h in sess:
                            sess[h]['n_mod'] += 1
                        else:   # session from before the capture: learn it
                            sess[h] = dict(owner=rq['src'], cp_seid=None, t_est=rq['t'],
                                           n_mod=1, ue=None)
                    elif rq['mtype'] == 54 and cause == 1:
                        h = rq['_hseid']
                        s = sess.pop(h, None)
                        dead[h] = t
                        if s is not None and s.get('ue'):
                            ue_in_use.pop(s['ue'], None)
        hist.append((t, m, size, src, hseid))

    res = pd.DataFrame(out)
    for c in ['R_cause_ok', 'R_cause_ctx', 'R_rtt', 'R_reject', 'R_unreach']:
        if c not in res:
            res[c] = np.nan
    res['R_noresp'] = res['R_cause_ok'].isna().astype(int)
    res['R_cause_ok'] = res['R_cause_ok'].fillna(0)
    res['R_cause_ctx'] = res['R_cause_ctx'].fillna(0)
    res['R_rtt'] = res['R_rtt'].fillna(-1)
    res['R_reject'] = res['R_reject'].fillna(0)
    res['R_unreach'] = res['R_unreach'].fillna(0)
    return res


def run(path, snapshot=True):
    df = load_tsv(path)
    df.columns = [c.replace('.', '_') for c in df.columns]
    return df, build(df, snapshot=snapshot)
