# -*- coding: utf-8 -*-
"""给 Texture2D 构造属性表并 probe，验证 cooked 属性链顺序。

用法: py patch_tex.py <out.usmap> <spec>
spec 形式: "12+5" = SRA(0xc437498)12 条 + T2D(0xc445de0)5 条
           "0+12+5" = 空 + Texture 12 条 + T2D 5 条
"""
import sys
import capstone
from elfbase import Elf
import usmaplib

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

BL_CLASS = 0x29B09FC
BL_STRUCT = 0x29B07A8

TYPEMAP = {
    0: 0, 1: 0, 2: 23, 3: 2, 4: 21, 5: 20, 6: 19, 7: 18, 8: 2, 9: 19,
    10: 3, 11: 7, 12: 1, 13: 17, 14: 14, 15: 15, 16: 4, 17: 31, 18: 4,
    19: 12, 20: 5, 21: 10, 22: 8, 23: 24, 24: 25, 25: 9, 26: 6, 27: 32,
    28: 13, 29: 11, 30: 26,
}
T_ARRAY, T_MAP, T_SET, T_STRUCT, T_ENUM = 22, 23, 24, 25, 30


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


_tc = {}


def type_of(tc):
    if not tc:
        return None, None
    if tc in _tc:
        return _tc[tc]
    o = e.va2off(tc)
    if o is None:
        _tc[tc] = (None, None)
        return _tc[tc]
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
    _tc[tc] = (kind, name)
    return _tc[tc]


def read_props(pa, limit=200):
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
        w30 = e.u32(ptr + 0x30) or 0
        out.append({"n": nm, "t": w18 & 0x3F, "tc": e.q(ptr + 0x38) or 0,
                    "fl": e.q(ptr + 0x10) or 0, "dim": (w30 & 0xFF) or 1})
    return out


def tree_of(t, tc):
    ut = TYPEMAP.get(t, 0xFF)
    if ut == 0xFF:
        return None
    if ut == 9:
        k, nm = type_of(tc)
        return ("struct", nm) if nm else None
    if ut == 26:
        k, nm = type_of(tc)
        return ("enum", ("s", 0), nm or "None")
    return ("s", ut)


def build(props):
    n = len(props)
    inner_of, kv, skip = {}, {}, set()
    for i, p in enumerate(props):
        nm = p["n"]
        if nm.endswith("_Key") or nm.endswith("_Value"):
            skip.add(i)
            continue
        if nm == "UnderlyingType" and i + 1 < n and props[i + 1]["t"] == T_ENUM:
            skip.add(i)
            continue
        if i + 1 < n and props[i + 1]["n"] == nm and props[i + 1]["t"] in (T_ARRAY, T_MAP, T_SET):
            inner_of[i + 1] = p
            skip.add(i)
    for i, p in enumerate(props):
        if p["t"] != T_MAP:
            continue
        kv[p["n"]] = (next((q for q in props if q["n"] == p["n"] + "_Key"), None),
                      next((q for q in props if q["n"] == p["n"] + "_Value"), None))
    out = []
    for i, p in enumerate(props):
        if i in skip:
            continue
        nm, t = p["n"], p["t"]
        if t in (T_ARRAY, T_SET):
            sh = inner_of.get(i)
            sub = tree_of(sh["t"], sh["tc"]) if sh else None
            ent = (nm, ("arr" if t == T_ARRAY else "set", sub or ("s", 0)))
        elif t == T_MAP:
            k, v = kv.get(nm, (None, None))
            ent = (nm, ("map", (tree_of(k["t"], k["tc"]) if k else None) or ("s", 0),
                        (tree_of(v["t"], v["tc"]) if v else None) or ("s", 0)))
        else:
            tr = tree_of(t, p["tc"])
            if tr is None:
                continue
            ent = (nm, tr)
        for _ in range(p.get("dim", 1) or 1):
            out.append(ent)
    return out


SRA_PA = 0xc437498
T2D_PA = 0xc445de0
TEX_PA = 0xc445378

if __name__ == "__main__":
    out = sys.argv[1]
    spec = sys.argv[2] if len(sys.argv) > 2 else "12+5"
    parts = [int(x) for x in spec.split("+")]
    segs = {2: [SRA_PA, T2D_PA], 3: [SRA_PA, TEX_PA, T2D_PA]}[len(parts)]
    chosen = segs
    props = []
    for pa, cnt in zip(chosen, parts):
        if cnt == 0:
            continue
        raw = read_props(pa)[:cnt]
        props += raw
    built = build(props)
    print(f"spec={spec} raw={len(props)} built={len(built)}")
    for i, (nm, tr) in enumerate(built):
        print(f"  [{i:2d}] {nm:40s} {tr}")

    m = usmaplib.load(r"D:\ue_work\v9.usmap")
    for s in m["structs"]:
        if s[0] == "Texture2D":
            s[2] = len(built)
            s[3] = len(built)
            s[4] = [[i, 1, nm, tr] for i, (nm, tr) in enumerate(built)]
    usmaplib.save(m, out)
    print("saved", out)
