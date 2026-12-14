# -*- coding: utf-8 -*-
"""模拟 C# UsmapParser 解析 v14, 定位 nameLut 越界"""
import struct

d = open(r"C:\Users\20751\Desktop\绝区0\异环UE5\work\v14.usmap", "rb").read()
p = 12
nc, = struct.unpack_from('<I', d, p); p += 4
names = []
for i in range(nc):
    l = d[p]; p += 1
    names.append(d[p:p+l].decode('utf-8')); p += l
ec, = struct.unpack_from('<I', d, p); p += 4
sc, = struct.unpack_from('<I', d, p); p += 4
print(f"nc={nc} ec={ec} sc={sc} names_end@{p}")

def parse_type(p):
    t = d[p]; p += 1
    if t == 8:  tt, p = parse_type(p); return ('arr', tt), p
    if t == 24:
        k, p = parse_type(p); v, p = parse_type(p); return ('map', k, v), p
    if t == 25: tt, p = parse_type(p); return ('set', tt), p
    if t == 28: tt, p = parse_type(p); return ('opt', tt), p
    if t == 9:
        n, = struct.unpack_from('<I', d, p); p += 4
        if n >= nc: raise SystemExit(f"OOB struct name {n} @ {p-4}")
        return ('struct', names[n]), p
    if t == 26:
        a, p = parse_type(p)
        n, = struct.unpack_from('<I', d, p); p += 4
        if n >= nc: raise SystemExit(f"OOB enum name {n} @ {p-4}")
        return ('enum', a, names[n]), p
    return ('s', t), p

for si in range(sc):
    nm, sup = struct.unpack_from('<II', d, p); p += 8
    pc, spc = struct.unpack_from('<HH', d, p); p += 4
    if nm >= nc: raise SystemExit(f"OOB struct name {nm} @ {p-8}")
    try:
        for j in range(spc):
            idx, = struct.unpack_from('<H', d, p); p += 2
            ad = d[p]; p += 1
            pn, = struct.unpack_from('<I', d, p); p += 4
            if pn >= nc: raise SystemExit(f"OOB prop name {pn} struct[{si}]={names[nm]} @ {p-4}")
            tree, p = parse_type(p)
    except SystemExit:
        raise
    except Exception as e:
        raise SystemExit(f"struct[{si}] {names[nm] if nm < nc else nm} parse error @ {p}: {e}")
    if si == sc - 1:
        print(f"last struct {names[nm]} parsed, end @ {p}, file len {len(d)}")
print("ALL OK")
