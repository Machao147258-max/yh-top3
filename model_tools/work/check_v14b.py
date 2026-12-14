# -*- coding: utf-8 -*-
"""正确顺序解析 v14 全部结构, 定位 OOB / 与 v13 的非预期差异"""
import struct


def parse_file(f):
    d = open(f, "rb").read()
    p = 12
    nc, = struct.unpack_from('<I', d, p); p += 4
    names = []
    for i in range(nc):
        l = d[p]; p += 1
        names.append(d[p:p+l].decode()); p += l
    ec, = struct.unpack_from('<I', d, p); p += 4
    sc, = struct.unpack_from('<I', d, p); p += 4

    def parse_type(p):
        t = d[p]; p += 1
        if t == 8:  tt, p = parse_type(p); return ('arr', tt), p
        if t == 24:
            k, p = parse_type(p); v, p = parse_type(p); return ('map', k, v), p
        if t == 25: tt, p = parse_type(p); return ('set', tt), p
        if t == 28: tt, p = parse_type(p); return ('opt', tt), p
        if t == 9:
            n, = struct.unpack_from('<I', d, p); p += 4
            if n >= nc: raise ValueError(f"OOB struct ref {n} @ {p-4}")
            return ('struct', names[n]), p
        if t == 26:
            a, p = parse_type(p)
            n, = struct.unpack_from('<I', d, p); p += 4
            if n >= nc: raise ValueError(f"OOB enum ref {n} @ {p-4}")
            return ('enum', a, names[n]), p
        return ('s', t), p

    out = []
    for si in range(sc):
        nm, sup = struct.unpack_from('<II', d, p); p += 8
        pc, spc = struct.unpack_from('<HH', d, p); p += 4
        if nm >= nc or (sup and sup >= nc):
            raise ValueError(f"struct[{si}] OOB name nm={nm} sup={sup} @ {p-8}")
        props = []
        for j in range(spc):
            start = p
            idx, = struct.unpack_from('<H', d, p); p += 2
            ad = d[p]; p += 1
            pn, = struct.unpack_from('<I', d, p); p += 4
            if pn >= nc:
                raise ValueError(f"struct[{si}]={names[nm]} prop[{j}] OOB name {pn} @ {start}")
            tree, p = parse_type(p)
            props.append((idx, ad, names[pn], tree))
        out.append((names[nm], names[sup] if sup else None, pc, spc, props))
    return out, p, len(d)


s14, end14, len14 = parse_file('v14.usmap')
print(f"v14 parsed ALL: {len(s14)} structs, end={end14}, len={len(len14 and '') or len14}")
mi = s14[2006]
print(f"MI: {mi[0]} pc={mi[2]} spc={mi[3]}")
for pr in mi[4][-4:]:
    print("  ", pr)
print("tail structs:", [s[0] for s in s14[-3:]])
mti = [s for s in s14 if s[0] == 'MaterialTextureInfo'][0]
print("MaterialTextureInfo:", mti[2], mti[3], mti[4])
