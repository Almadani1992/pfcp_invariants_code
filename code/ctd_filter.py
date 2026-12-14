"""Stream CTD5G pcaps out of the zip and keep only PFCP (UDP/8805) packets.

usage: python3 ctd_filter.py CTD5G.zip <member> <out.pcap>
"""
import sys
import zipfile
import dpkt

zpath, member, out = sys.argv[1:4]
z = zipfile.ZipFile(zpath)
n_in = n_out = 0
with z.open(member) as fh, open(out, 'wb') as fo:
    rd = dpkt.pcap.Reader(fh)
    wr = dpkt.pcap.Writer(fo, linktype=rd.datalink(), nano=getattr(rd, '_nano', False))
    for ts, buf in rd:
        n_in += 1
        try:
            eth = dpkt.ethernet.Ethernet(buf)
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP):
                continue
            udp = ip.data
            if not isinstance(udp, dpkt.udp.UDP):
                continue
            if udp.sport == 8805 or udp.dport == 8805:
                wr.writepkt(buf, ts)
                n_out += 1
        except Exception:
            continue
print(member, n_in, n_out)
