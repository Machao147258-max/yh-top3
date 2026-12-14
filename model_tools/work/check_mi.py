# -*- coding: utf-8 -*-
"""打印 v14 struct[2006] (MaterialInstanceConstant) 逐属性解析"""
import struct

d = open(r"C:\Users\20751\Desktop\绝区0\异环UE5\work\v14.usmap", "rb").read()
p = 12
nc, = struct.unpack_from('<I', d, p); p += 4
names = []
for i in range(nc):
    l = d[p]; p += 1
    names.append(d[p:p+l].decode()); p += l
ec, = struct.unpack_from('<I', d, p); p += 4
sc, = struct.unpack_from('<I', d, p); p += 4

def parse_type(p, dep=0):
    t = d[p]; p += 1
    if t == 8:  tt, p = parse_type(p, dep+1); return ('arr', tt), p
    if t == 24:
        k, p = parse_type(p, dep+1); v, p = parse_type(p, dep+1); return ('map', k, v), p
    if t == 25: tt, p = parse_type(p, dep+1); return ('set', tt), p
    if t == 28: tt, p = parse_type(p, dep+1); return ('opt', tt), p
    if t == 9:
        n, = struct.unpack_from('<I', d, p); p += 4
        return ('struct', names[n] if n < nc else f'<OOB {n}>'), p
    if t == 26:
        a, p = parse_type(p, dep+1)
        n, = struct.unpack_from('<I', d, p); p += 4
        return ('enum', a, names[n] if n < nc else f'<OOB {n}>'), p
    return ('s', t), p

for si in range(sc):
    nm, sup = struct.unpack_from('<II', d, p); p += 8
    pc, spc = struct.unpack_from('<HH', d, p); p += 4
    if si == 2006:
        print(f"struct[{si}] nm={nm} sup={sup} pc={pc} spc={spc} @start={p-12}")
        print(f"  name={names[nm] if nm < nc else '<OOB>'} sup={names[sup] if sup < nc else '<OOB>'}")
        for j in range(spc):
            start = p
            idx, = struct.unpack_from('<H', d, p); p += 2
            ad = d[p]; p += 1
            pn, = struct.unpack_from('<I', d, p); p += 4
            try:
                tree, p = parse_type(p)
                print(f"  [{idx}] ad={ad} {names[pn] if pn < nc else '<OOB %d>' % pn} {tree}")
            except Exception as e:
                print(f"  [{idx}] ad={ad} name@{start+3}={pn} ERROR {e}")
                print(f"  raw @ {start}: {d[start:start+48].hex()}")
                break
        print(f"  end @ {p}")
        break
