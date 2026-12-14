# -*- coding: utf-8 -*-
"""三个残余失败的现场解码:
1) MI_Anomaly_035: MaterialOverrideNanite @~1088
2) weapon_01: StaticMaterials->MeshUVChannelInfo @~6173
3) M_Mat_05: Material 属性流 (bUsedAsSpecialEngineMaterial 报 71)
"""
import struct
import usmaplib

W = r"C:\Users\20751\Desktop\绝区0\异环UE5\work"
m = usmaplib.load(W + r"\v14.usmap")
idx = {s[0]: s for s in m["structs"]}


def dump_struct(name):
    s = idx.get(name)
    if not s:
        print(f"{name}: <missing>")
        return
    print(f"--- {name} pc={s[2]} spc={s[3]}")
    for p in s[4]:
        print(f"    [{p[0]}] {p[2]:30s} {p[3]}")


for n in ("MaterialOverrideNanite", "MeshUVChannelInfo", "StaticMaterial", "Material"):
    dump_struct(n)


def hdr(d, p):
    u, = struct.unpack_from("<H", d, p)
    return dict(skip=u & 0x7F, z=(u >> 7) & 1, last=(u >> 8) & 1, val=(u >> 9) & 0x7F)


def hx(d, a, b):
    for base in range(a, b, 16):
        row = d[base:base + 16]
        print(f"  {base:5d}: {row.hex():32s} {''.join(chr(c) if 32 <= c < 127 else '.' for c in row)}")


print("\n=== 1) MI_Anomaly_035 @1080-1150 ===")
d1 = open(W + r"\d_anomaly35.bin", "rb").read()
hx(d1, 1050, 1150)

print("\n=== 2) weapon_01 @6100-6260 ===")
d2 = open(W + r"\d_weapon01.bin", "rb").read()
hx(d2, 6100, 6260)

print("\n=== 3) M_Mat_05 @2600-2790 (报错 @2750) ===")
d3 = open(W + r"\d_mmat05.bin", "rb").read()
hx(d3, 2600, 2790)
