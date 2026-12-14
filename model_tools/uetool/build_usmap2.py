# -*- coding: utf-8 -*-
"""合并 reflect.json（属性可靠） + all_types.json（类型覆盖全） -> usmap

规则:
  - 类型集合 = all_types 的类 + 结构体，再并入 reflect 里有的
  - 属性表 = reflect 有就用 reflect 的，否则用 all_types 的
  - 父类   = all_types 解析出的，回退 super_map.json
  - 属性类型 tree 直接构造后交给 usmaplib 写出（字节级可靠）
"""
import json
import sys
import capstone
from elfbase import Elf
import usmaplib

e = Elf()
D = e.data
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False

BL_CLASS = 0x29B09FC   # GetPrivateStaticClass
BL_STRUCT = 0x29B07A8  # ConstructUScriptStruct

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

def _asc(va, n=160):
    return e.cstr(va, n)

_ctor_cache = {}

def analyze_ctor(va, maxinsn=70):
    """tc 函数地址 -> ('class'|'struct', name)"""
    if va in _ctor_cache:
        return _ctor_cache[va]
    o = e.va2off(va)
    if o is None:
        _ctor_cache[va] = (None, None)
        return _ctor_cache[va]
    adrp, xr = {}, {}
    blt = None
    for i in md.disasm(D[o:o + maxinsn * 4], va):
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
    if blt == BL_CLASS:
        kind = "class"
        t = xr.get("x1")
        if t:
            name = _u16(t) or _asc(t)
    elif blt == BL_STRUCT:
        kind = "struct"
        t = xr.get("x1")
        if t:
            nv = e.q(t + 0x18)
            name = _asc(nv) if nv else None
    else:
        t = xr.get("x1")
        if t:
            nv = e.q(t + 0x18)
            s = _asc(nv) if nv else None
            if s and s.replace("_", "").isalnum():
                kind, name = "struct", s
    _ctor_cache[va] = (kind, name)
    return _ctor_cache[va]

TYPEMAP = {
    0: 0, 1: 0, 2: 21, 3: 2, 4: 19, 5: 18, 6: 17, 7: 16, 8: 2, 9: 17,
    10: 3, 11: 7, 12: 1, 13: 15, 14: 14, 15: 15, 16: 4, 17: 29, 18: 4,
    19: 12, 20: 5, 21: 10, 22: 8, 23: 22, 24: 23, 25: 9, 26: 6, 27: 30,
    28: 13, 29: 11, 30: 24,
}

def build_props(props):
    """源属性表 -> [(name, tree)]"""
    last = {}
    order = []
    for p in props:
        n = p["n"]
        if n.endswith("_Key") or n.endswith("_Value"):
            continue
        last[n] = p
        if n not in order:
            order.append(n)
    out = []
    for n in order:
        p = last[n]
        t = p.get("t", 0)
        tc = p.get("tc") or 0
        ut = TYPEMAP.get(t, 0xFF)
        if ut == 0xFF:
            continue
        kind = nm = None
        if tc:
            kind, nm = analyze_ctor(tc)
        if ut == 9:                       # Struct
            if not nm:
                continue
            out.append((n, ("struct", nm)))
        elif ut == 8:                     # Array
            out.append((n, ("arr", _inner(t, kind, nm))))
        elif ut == 23:                    # Set
            out.append((n, ("set", _inner(t, kind, nm))))
        elif ut == 22:                    # Map
            out.append((n, ("map", ("s", 0), ("s", 0))))
        elif ut == 24:                    # Enum
            out.append((n, ("enum", ("s", 0), nm or "None")))
        else:
            out.append((n, ("s", ut)))
    return out

def _inner(t, kind, nm):
    # 数组/集合的元素类型：源表里同名 m=1 记录给出，这里退化为通用
    if kind == "struct" and nm:
        return ("struct", nm)
    return ("s", 0)

# ---------------- 合并 ----------------
allt = json.load(open(r"D:\ue_work\all_types.json", encoding="utf-8"))
reflect = json.load(open(r"D:\ue_work\reflect.json", encoding="utf-8"))
super_map = json.load(open(r"D:\ue_work\super_map.json", encoding="utf-8"))

ref_props = {}
for c in reflect:
    if c.get("cls") and c.get("props"):
        ref_props.setdefault(c["cls"], c["props"])

types = {}
for x in allt:
    nm = x["name"]
    if nm in types:
        continue
    types[nm] = {"kind": x["kind"], "super": x.get("super"), "props": x["props"]}

for nm, props in ref_props.items():
    if nm in types:
        types[nm]["props"] = props          # reflect 属性更可靠
    else:
        types[nm] = {"kind": "class", "super": super_map.get(nm), "props": props}

for nm, t in types.items():
    if not t["super"]:
        t["super"] = super_map.get(nm)

print(f"types {len(types)}  with props {sum(1 for t in types.values() if t['props'])}")

# ---------------- 输出 ----------------
m = usmaplib.load(r"D:\ue_work\nte3.orig.usmap")
m["structs"] = []
for nm, t in types.items():
    sup = t["super"]
    if sup == nm:
        sup = None
    props = build_props(t["props"])
    if not props and not sup:
        pass
    entries = []
    for i, (pn, tree) in enumerate(props):
        entries.append([i, 1, pn, tree])
    m["structs"].append([nm, sup, len(entries), len(entries), entries])

n = usmaplib.save(m, r"D:\ue_work\nte4.usmap")
print(f"saved nte4.usmap {n:,} B  structs={len(m['structs'])}")
for k in ("SkeletalMesh", "SkinnedAsset", "MeshNaniteSettings", "SkeletalMeshLODInfo", "Texture2D"):
    t = types.get(k)
    print(f"  {k:22s} super={str(t['super']) if t else '-':22s} props={len(t['props']) if t else 0}")
