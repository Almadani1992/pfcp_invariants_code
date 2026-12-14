#!/bin/bash
# Export PFCP messages (one row per PFCP message) from a pcap to TSV.
# usage: extract.sh in.pcap out.tsv
in="$1"; out="$2"
F="frame.number frame.time_epoch ip.src ip.dst ip.hdr_len ip.len ip.ttl udp.srcport udp.dstport udp.length pfcp.msg_type pfcp.s pfcp.mp_flag pfcp.length pfcp.seid pfcp.seqno pfcp.cause pfcp.node_id_type pfcp.node_id_ipv4 pfcp.node_id_fqdn pfcp.f_seid.ipv4 pfcp.recovery_time_stamp pfcp.apply_action.drop pfcp.apply_action.forw pfcp.apply_action.buff pfcp.apply_action.nocp pfcp.apply_action.dupl pfcp.ue_ip_addr_ipv4 pfcp.f_teid.teid pfcp.f_teid.ipv4_addr pfcp.pdr_id pfcp.far_id pfcp.ie_type pfcp.response_to gtp.teid"
args=""; hdr=""
for f in $F; do args="$args -e $f"; hdr="$hdr$f\t"; done
printf "${hdr%\\t}\n" > "$out"
tshark -r "$in" -Y "pfcp" -T fields $args -E separator=/t -E occurrence=a -E aggregator=';' 2>/dev/null >> "$out"
