# -*- coding: utf-8 -*-
"""并排模拟解析 v13(rt) 与 v14, 找第一个结构级差异"""
import struct


def load_header(f):
    d = open(f, "rb").read()
    p = 12
    nc, = struct.unpack_from('<I', d, p); p += 4
    names = []
    for i in range(nc):
        l = d[p]; p += 1
        names.append(d[p:p+l].decode()); p += l
    ec, = struct.unpack_from('<I', d, p); p += 4
    sc, = struct.unpack_from('<I', d, p); p += 4
    return d, p, names, sc


def parse_type(d, p, names):
    t = d[p]; p += 1
    if t == 8:  tt, p = parse_type(d, p, names); return ('arr', tt), p
    if t == 24:
        k, p = parse_type(d, p, names); v, p = parse_type(d, p, names); return ('map', k, v), p
    if t == 25: tt, p = parse_type(d, p, names); return ('set', tt), p
    if t == 28: tt, p = parse_type(d, p, names); return ('opt', tt), p
    if t == 9:
        n, = struct.unpack_from('<I', d, p); p += 4
        return ('struct', names[n] if n < len(names) else f'<OOB{n}>'), p
    if t == 26:
        a, p = parse_type(d, p, names)
        n, = struct.unpack_from('<I', d, p); p += 4
        return ('enum', a, names[n] if n < len(names) else f'<OOB{n}>'), p
    return ('s', t), p


dA, pA, nA, scA = load_header('_rt_test.usmap')
dB, pB, nB, scB = load_header('v14.usmap')
print(f"rt: sc={scA}  v14: sc={scB}")

for si in range(scA):
    nmA, supA = struct.unpack_from('<II', dA, pA); pA += 8
    nmB, supB = struct.unpack_from('<II', dB, pB); pB += 8
    pcA, spcA = struct.unpack_from('<HH', dA, pA); pA += 4
    pcB, spcB = struct.unpack_from('<HH', dB, pB); pB += 4
    if (nmA, supA, pcA, spcA) != (nmB, supB, pcB, spcB):
        print(f"FIRST DIFF struct[{si}]: rt={nA[nmA]}/{nA[supA] if supA else '-'}/{pcA}/{spcA}"
              f"  v14={nB[nmB]}/{nB[supB] if supB else '-'}/{pcB}/{spcB}")
        break
    for j in range(spcA):
        iA, = struct.unpack_from('<H', dA, pA); pA += 2
        adA = dA[pA]; pA += 1
        pnA, = struct.unpack_from('<I', dA, pA); pA += 4
        tA, pA = parse_type(dA, pA, nA)
        iB, = struct.unpack_from('<H', dB, pB); pB += 2
        adB = dB[pB]; pB += 1
        pnB, = struct.unpack_from('<I', dB, pB); pB += 4
        tB, pB = parse_type(dB, pB, nB)
        if (iA, adA, nA[pnA], tA) != (iB, adB, nB[pnB], tB):
            print(f"FIRST DIFF prop struct[{si}]={nA[nmA]} prop[{j}]:")
            print(f"  rt : [{iA}] ad={adA} {nA[pnA]} {tA}")
            print(f"  v14: [{iB}] ad={adB} {nB[pnB] if pnB < len(nB) else pnB} {tB}")
            si = scA + 9
            break
    if si > scA:
        break
else:
    print("no diff in shared structs")
