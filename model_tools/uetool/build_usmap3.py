# -*- coding: utf-8 -*-
"""usmap 构建器 v3

关键修正:
  1) 属性表里 flags==0 的条目是"容器元素类型描述符"，不是真属性 -> 剔除，作为 inner
  2) 带 transient / editor-only 标志的属性不进序列化流 -> 按 mask 过滤
  3) inner 类型从描述符取，能拿到真实的 struct/class 名
用法: py build_usmap3.py <mask_hex> <out.usmap>
"""
import json
import os
import sys
import capstone
from elfbase import Elf
import usmaplib

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

MASK = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0
OUT = sys.argv[2] if len(sys.argv) > 2 else r"D:\ue_work\nte5.usmap"

BL_CLASS = 0x29B09FC
BL_STRUCT = 0x29B07A8

def dec_adrp(w, pc):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20):
        imm -= (1 << 21)
    return (pc & ~0xFFF) + (imm << 12)

def _u16(va, n=96):
    o = e.va2off(va)
    if o is None:
        return None
    raw = D[o:o + n * 2]
    out = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0:
            break
        if c < 0x20 or c > 0x7E:
            return None
        out.append(chr(c))
    return "".join(out) if len(out) >= 2 else None

_c = {}

def type_of(tc):
    """Z_Construct 地址 -> ('class'|'struct', name)"""
    if not tc:
        return None, None
    if tc in _c:
        return _c[tc]
    o = e.va2off(tc)
    if o is None:
        _c[tc] = (None, None)
        return _c[tc]
    adrp, xr, blt = {}, {}, None
    for i in md.disasm(D[o:o + 70 * 4], tc):
        p = [x.strip() for x in i.op_str.split(",")] if i.op_str else []
        if i.mnemonic == "adrp" and len(p) == 2:
            adrp[p[0]] = dec_adrp(int.from_bytes(i.bytes, "little"), i.address)
        elif i.mnemonic == "add" and len(p) == 3 and p[1] in adrp and p[2].startswith("#"):
            xr[p[0]] = adrp[p[1]] + int(p[2][1:], 16)
        elif i.mnemonic == "bl":
            try:
                blt = int(i.op_str.lstrip("#"), 16)
            except Exception:
                blt = None
            break
    kind = name = None
    t = xr.get("x1")
    if blt == BL_CLASS:
        kind = "class"
        if t:
            name = _u16(t) or e.cstr(t, 80)
    elif blt == BL_STRUCT:
        kind = "struct"
        if t:
            nv = e.q(t + 0x18)
            name = e.cstr(nv, 120) if nv else None
    else:
        if t:
            nv = e.q(t + 0x18)
            s = e.cstr(nv, 120) if nv else None
            if s and s.replace("_", "").isalnum():
                kind, name = "struct", s
    _c[tc] = (kind, name)
    return _c[tc]

def read_props(pa, limit=600):
    out = []
    for i in range(limit):
        ptr = e.q(pa + i * 8)
        if not ptr:
            break
        np_ = e.q(ptr)
        nm = e.cstr(np_, 120) if np_ else None
        if not nm:
            break
        w18 = e.u32(ptr + 0x18) or 0
        out.append({"n": nm, "t": w18 & 0x3F, "tc": e.q(ptr + 0x38) or 0,
                    "fl": e.q(ptr + 0x10) or 0})
    return out

TYPEMAP = {
    0: 0,    # Byte
    1: 0,    # Byte
    2: 23,   # Int8
    3: 2,    # Int
    4: 21,   # Int64
    5: 20,   # UInt16
    6: 19,   # UInt32
    7: 18,   # UInt64
    8: 2,    # UnsizedInt
    9: 19,   # UnsizedUInt
    10: 3,   # Float
    11: 7,   # Double
    12: 1,   # Bool
    13: 17,  # SoftObject
    14: 14,  # WeakObject
    15: 15,  # LazyObject
    16: 4,   # Object
    17: 31,  # Class
    18: 4,   # Object
    19: 12,  # Interface
    20: 5,   # Name
    21: 10,  # Str
    22: 8,   # Array
    23: 24,  # Map
    24: 25,  # Set
    25: 9,   # Struct
    26: 6,   # Delegate
    27: 32,  # MulticastInlineDelegate
    28: 13,  # MulticastDelegate
    29: 11,  # Text
    30: 26,  # Enum
}

def tree_of(t, tc):
    """单条属性描述 -> usmap type tree"""
    ut = TYPEMAP.get(t, 0xFF)
    if ut == 0xFF:
        return None
    if ut == 9:
        kind, nm = type_of(tc)
        return ("struct", nm) if nm else None
    if ut == 26:
        kind, nm = type_of(tc)
        return ("enum", ("s", 0), nm or "None")
    return ("s", ut)

def build(props):
    """属性列表 -> [(index, name, tree)]，处理 shadow / 过滤
    index 采用原始数组位置（shadow 也占位），与 UE FProperty 序号对齐
    """
    inner = {}
    out = []
    for pos, p in enumerate(props):
        n = p["n"]
        if p["fl"] == 0:
            inner[n] = p            # 元素类型描述符，同时作为属性占位输出
        if n.endswith("_Key") or n.endswith("_Value"):
            continue
        if MASK and (p["fl"] & MASK):
            continue
        t = p["t"]
        ut = TYPEMAP.get(t, 0xFF)
        if ut == 0xFF:
            continue
        if ut in (8, 25):           # Array / Set
            sh = inner.get(n)
            sub = tree_of(sh["t"], sh["tc"]) if sh else None
            if sub is None:
                sub = ("s", 0)
            out.append((pos, n, ("arr" if ut == 8 else "set", sub)))
        elif ut == 24:              # Map
            out.append((pos, n, ("map", ("s", 0), ("s", 0))))
        else:
            tr = tree_of(t, p["tc"])
            if tr is None:
                continue
            out.append((pos, n, tr))
    return out

# ---------- 数据源 ----------
allt = {x["name"]: x for x in json.load(open(r"D:\ue_work\all_types.json", encoding="utf-8"))}
reflect = json.load(open(r"D:\ue_work\reflect.json", encoding="utf-8"))
super_map = json.load(open(r"D:\ue_work\super_map.json", encoding="utf-8"))

types = {}
for nm, x in allt.items():
    types[nm] = {"kind": x["kind"], "super": x.get("super"), "props": x["props"]}

# reflect 里的类：用 pa 重新读（带 flags）
for c in reflect:
    nm = c.get("cls")
    if not nm or not c.get("pa"):
        continue
    props = read_props(c["pa"])
    if not props:
        continue
    rec = types.setdefault(nm, {"kind": "class", "super": super_map.get(nm), "props": []})
    rec["props"] = props
    if not rec.get("super"):
        rec["super"] = super_map.get(nm)

for nm, t in types.items():
    if not t.get("super"):
        t["super"] = super_map.get(nm)

nprops = sum(1 for t in types.values() if build(t["props"]))
print(f"mask={MASK:#x} types={len(types)} with_props={nprops}")

m = usmaplib.load(r"D:\ue_work\nte3.orig.usmap")
m["structs"] = []
for nm, t in types.items():
    sup = t["super"]
    if sup == nm:
        sup = None
    ents = [[i, 1, pn, tr] for i, pn, tr in build(t["props"])]
    m["structs"].append([nm, sup, len(ents), len(ents), ents])

n = usmaplib.save(m, OUT)
print(f"saved {OUT} {n:,} B  structs={len(m['structs'])}")
sm = next((s for s in m["structs"] if s[0] == "SkeletalMesh"), None)
if sm:
    print("SkeletalMesh:", sm[1], len(sm[4]), [p[2] for p in sm[4][:12]])
